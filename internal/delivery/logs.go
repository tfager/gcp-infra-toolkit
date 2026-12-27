package delivery

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/tfager/gcp-infra-toolkit/contract"
	"github.com/tfager/gcp-infra-toolkit/internal/run"
)

var (
	severities   = []string{"DEFAULT", "DEBUG", "INFO", "NOTICE", "WARNING", "ERROR", "CRITICAL", "ALERT", "EMERGENCY"}
	sincePattern = regexp.MustCompile(`^[1-9][0-9]*[smhd]$`)
	// Cloud Run revision and execution names.
	namePattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)
)

// LogsRequest selects a workload's log entries.
type LogsRequest struct {
	Env, Workload, Revision, Since, Severity, Container, Execution string
	Follow                                                         bool
}

func (req LogsRequest) validate(binding contract.Binding) (contract.Workload, error) {
	var problems []error
	add := func(format string, args ...any) { problems = append(problems, fmt.Errorf(format, args...)) }

	if _, found := binding.Environments[req.Env]; !found {
		add("-env must be one of %v", binding.EnvironmentNames())
	}
	var workload contract.Workload
	ids := make([]string, 0, len(binding.Workloads))
	for _, candidate := range binding.Workloads {
		ids = append(ids, candidate.ID)
		if candidate.ID == req.Workload {
			workload = candidate
		}
	}
	if workload.ID == "" {
		add("-workload must be one of %v", ids)
	} else {
		if req.Container != "" {
			components := []string{workload.ID}
			for _, sidecar := range workload.Sidecars {
				components = append(components, sidecar.ID)
			}
			if !slices.Contains(components, req.Container) {
				add("-container must be one of %v", components)
			}
		}
		if workload.Profile == "job" && req.Revision != "" {
			add("-revision does not apply to job workloads")
		}
		if workload.Profile != "job" && req.Execution != "" {
			add("-execution applies only to job workloads")
		}
	}
	if !sincePattern.MatchString(req.Since) {
		add("-since %q must look like 30m, 6h or 2d", req.Since)
	}
	if req.Severity != "" && !slices.Contains(severities, strings.ToUpper(req.Severity)) {
		add("-severity must be one of %v", severities)
	}
	for _, name := range []string{req.Revision, req.Execution} {
		if name != "" && !namePattern.MatchString(name) {
			add("%q is not a Cloud Run resource name", name)
		}
	}
	if req.Follow && req.Since != "1h" {
		add("-since does not apply with -follow")
	}
	return workload, errors.Join(problems...)
}

type cloudRunResource struct {
	Metadata struct {
		Name string `json:"name"`
	} `json:"metadata"`
	Status struct {
		LatestReadyRevisionName string `json:"latestReadyRevisionName"`
		Traffic                 []struct {
			RevisionName   string `json:"revisionName"`
			LatestRevision bool   `json:"latestRevision"`
			Percent        int    `json:"percent"`
		} `json:"traffic"`
	} `json:"status"`
}

func (resource cloudRunResource) servingRevisions() []string {
	var revisions []string
	for _, target := range resource.Status.Traffic {
		if target.Percent <= 0 {
			continue
		}
		name := target.RevisionName
		if target.LatestRevision {
			name = resource.Status.LatestReadyRevisionName
		}
		if name != "" && !slices.Contains(revisions, name) {
			revisions = append(revisions, name)
		}
	}
	return revisions
}

// discover finds the one Cloud Run service or job labelled for the workload.
func (d *Delivery) discover(
	ctx context.Context, kind string, placement ManifestEnvironment, application, workload string,
) (cloudRunResource, error) {
	filter := fmt.Sprintf("metadata.labels.application=%s AND metadata.labels.workload=%s", application, workload)
	raw, err := d.output(ctx, "gcloud", "run", kind, "list", "--project="+placement.GCPProject,
		"--region="+placement.Region, "--filter="+filter, "--format=json")
	if err != nil {
		return cloudRunResource{}, fmt.Errorf("listing Cloud Run %s: %w", kind, err)
	}
	var found []cloudRunResource
	if err := json.Unmarshal(raw, &found); err != nil {
		return cloudRunResource{}, fmt.Errorf("parsing Cloud Run %s: %w", kind, err)
	}
	if len(found) != 1 {
		return cloudRunResource{}, fmt.Errorf("found %d Cloud Run %s labelled application=%s, workload=%s in %s/%s; want 1",
			len(found), kind, application, workload, placement.GCPProject, placement.Region)
	}
	return found[0], nil
}

// Logs reads or follows a workload's Cloud Run logs.
func (d *Delivery) Logs(ctx context.Context, req LogsRequest) error {
	binding, err := d.Binding()
	if err != nil {
		return err
	}
	workload, err := req.validate(binding)
	if err != nil {
		return UsageError{err}
	}
	manifest, _, err := d.manifest(ctx)
	if err != nil {
		return err
	}
	placement, err := manifest.environment(req.Env)
	if err != nil {
		return err
	}

	var clauses []string
	var target string
	if workload.Profile == "job" {
		job, err := d.discover(ctx, "jobs", placement, binding.Application, req.Workload)
		if err != nil {
			return err
		}
		clauses = []string{`resource.type="cloud_run_job"`, fmt.Sprintf("resource.labels.job_name=%q", job.Metadata.Name)}
		if req.Execution != "" {
			clauses = append(clauses, fmt.Sprintf(`labels."run.googleapis.com/execution_name"=%q`, req.Execution))
		}
		target = job.Metadata.Name
	} else {
		service, err := d.discover(ctx, "services", placement, binding.Application, req.Workload)
		if err != nil {
			return err
		}
		revisions := []string{req.Revision}
		if req.Revision == "" {
			revisions = service.servingRevisions()
		}
		if len(revisions) == 0 {
			return fmt.Errorf("service %s has no traffic-serving revision", service.Metadata.Name)
		}
		quoted := make([]string, len(revisions))
		for index, revision := range revisions {
			quoted[index] = fmt.Sprintf("%q", revision)
		}
		clauses = []string{
			`resource.type="cloud_run_revision"`,
			fmt.Sprintf("resource.labels.service_name=%q", service.Metadata.Name),
			fmt.Sprintf("resource.labels.revision_name=(%s)", strings.Join(quoted, " OR ")),
		}
		target = service.Metadata.Name + ", revisions " + strings.Join(revisions, ", ")
	}
	if req.Severity != "" {
		clauses = append(clauses, "severity>="+strings.ToUpper(req.Severity))
	}
	if req.Container != "" {
		clauses = append(clauses, fmt.Sprintf("labels.container_name=%q", req.Container))
	}
	filter := strings.Join(clauses, " AND ")

	fmt.Fprintf(d.Stderr, "%s/%s in %s (%s)\n", req.Env, req.Workload, placement.GCPProject, target)
	format := "--format=value(timestamp,severity,labels.container_name,jsonPayload.event," +
		"jsonPayload.message,textPayload,httpRequest.status,httpRequest.requestUrl)"
	args := []string{"logging", "read", filter, "--project=" + placement.GCPProject,
		"--freshness=" + req.Since, "--order=asc", format}
	if req.Follow {
		args = []string{"beta", "logging", "tail", filter, "--project=" + placement.GCPProject, format}
	}
	command := run.Command{Name: "gcloud", Args: args, Dir: d.Root, Stdout: d.Stdout, Stderr: d.Stderr}
	if err := d.Runner.Run(ctx, command); err != nil {
		return fmt.Errorf("reading logs: %w", err)
	}
	return nil
}
