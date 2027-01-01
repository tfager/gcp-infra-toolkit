// Command platform verifies an application's platform binding and delivers its
// candidates. Application identity comes from platform.yaml in -root; anything
// else application-specific is a flag.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/tfager/gcp-infra-toolkit/contract"
	"github.com/tfager/gcp-infra-toolkit/evidence"
	"github.com/tfager/gcp-infra-toolkit/internal/delivery"
	"github.com/tfager/gcp-infra-toolkit/internal/run"
)

const usage = `usage: platform <command> [flags]

  verify            check the binding, configuration, API, documents and exceptions
  canonical-config  print one environment's canonical configuration
  resolve           print the binding with built artifacts filled in
  candidate         build, push and record every component from a clean commit
  verify-candidate  check HEAD's candidate against its record and the registry
  adopt             rebuild HEAD's candidate from an approved evidence record
  publish-config    publish one environment's configuration, pinned by digest
  stack             create or select an environment's Pulumi stack
  preview           pulumi preview of the candidate
  up                pulumi up of the candidate (prod also needs CONFIRM=prod)
  revision          print the revision serving all traffic
  execute           run a deployed job and wait for it (prod also needs CONFIRM=prod)
  evidence          create, store, fetch or check a promotion evidence record
  plan-summary      summarize pulumi preview --json from standard input
  logs              read a workload's logs
  publish-digests   record deployed image digests in repository variables

platform <command> -h lists a command's flags.
`

type app struct {
	stdin          io.Reader
	stdout, stderr io.Writer
	runner         run.Runner
	today          time.Time
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := app{stdin: os.Stdin, stdout: os.Stdout, stderr: os.Stderr, runner: run.Exec{}}.run(ctx, os.Args[1:])
	stop()
	os.Exit(code)
}

// run returns 0 on success, 1 on failure and 2 for a usage mistake.
func (a app) run(ctx context.Context, args []string) int {
	if len(args) == 0 {
		fmt.Fprint(a.stderr, usage)
		return 2
	}
	name, args := args[0], args[1:]
	if name == "evidence" {
		if len(args) == 0 || !slices.Contains([]string{"create", "store", "fetch", "check"}, args[0]) {
			fmt.Fprintln(a.stderr, "usage: platform evidence create|store|fetch|check [flags]")
			return 2
		}
		name, args = name+" "+args[0], args[1:]
	}
	err := a.command(ctx, name, args)
	var mistake delivery.UsageError
	switch {
	case err == nil || errors.Is(err, flag.ErrHelp):
		return 0
	case errors.As(err, &mistake):
		fmt.Fprintf(a.stderr, "platform %s: %v\n", name, err)
		return 2
	default:
		fmt.Fprintf(a.stderr, "platform %s failed:\n%v\n", name, err)
		return 1
	}
}

// listFlag collects a repeated flag.
type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error { *l = append(*l, v); return nil }

// require reports the named flags that were left empty.
func require(flags *flag.FlagSet, names ...string) error {
	var missing []string
	for _, name := range names {
		if value := flags.Lookup(name).Value.String(); value == "" || value == "0" {
			missing = append(missing, "-"+name)
		}
	}
	if len(missing) > 0 {
		return delivery.Usagef("%s required", strings.Join(missing, ", "))
	}
	return nil
}

func (a app) command(ctx context.Context, name string, args []string) error {
	flags := flag.NewFlagSet("platform "+name, flag.ContinueOnError)
	flags.SetOutput(a.stderr)

	// Flags every command accepts, so that an application can pass one set of
	// declarations to all of them.
	d := &delivery.Delivery{Runner: a.runner, Stdout: a.stdout, Stderr: a.stderr, Today: a.today}
	var secretKeys, noConfig, routes, components, extra listFlag
	flags.StringVar(&d.Root, "root", ".", "repository root")
	flags.Var(&secretKeys, "secret-keys", "<component>=<file>[:<pattern>] declaring its accepted keys (repeat)")
	flags.Var(&noConfig, "no-config", "sidecar that must not receive configuration (repeat)")
	openAPI := flags.String("openapi", "", "OpenAPI document to check")
	flags.Var(&routes, "route", "served route: a path or config.<setting> (repeat)")
	flags.Var(&components, "component", "<id>=<Dockerfile>:<context> for a declared component (repeat)")
	flags.Var(&extra, "extra-image", "<id>=<Dockerfile>:<context> for a test-only image (repeat)")
	flags.StringVar(&d.InfraDir, "infra-dir", "", "thin stack directory (default infra/<app>-infra)")
	flags.StringVar(&d.ManifestBucket, "manifest-bucket", delivery.DefaultManifestBucket, "platform manifest bucket")

	// Command flags.
	var (
		env, workload, digest, commit, repository, out, file, candidate, previewFile, record, binding string
		resolved                                                                                      bool
		logs                                                                                          delivery.LogsRequest
		test                                                                                          evidence.TestVerification
		artifacts                                                                                     listFlag
	)
	envFlag := func() { flags.StringVar(&env, "env", "", "environment") }
	switch name {
	case "verify":
		flags.StringVar(&binding, "binding", contract.BindingPath, "binding to verify")
		flags.BoolVar(&resolved, "resolved", false, "reject placeholder artifact values")
	case "canonical-config":
		envFlag()
		flags.StringVar(&workload, "workload", "", "workload whose configuration to print")
	case "resolve":
		flags.StringVar(&commit, "commit", "", "source commit (40 hex)")
		flags.StringVar(&repository, "repository", "", "artifact repository")
		flags.Var(&artifacts, "artifact", "<id>=<digest>,<attestation> for each component (repeat)")
	case "candidate", "verify-candidate", "plan-summary":
	case "adopt":
		flags.StringVar(&record, "record", "", "approved evidence record")
	case "publish-config", "stack", "preview", "up", "publish-digests":
		envFlag()
	case "revision":
		envFlag()
		flags.StringVar(&workload, "workload", "", "workload (default: the only service)")
	case "execute":
		envFlag()
		flags.StringVar(&workload, "workload", "", "job workload to run; arguments after -- go to the job")
	case "evidence create", "evidence check":
		flags.StringVar(&candidate, "candidate", "", "candidate directory")
		flags.StringVar(&previewFile, "preview", "", "production pulumi preview --json output")
		if name == "evidence check" {
			flags.StringVar(&record, "record", "", "the approved record")
			flags.StringVar(&digest, "digest", "", "the approved record's digest")
			break
		}
		flags.StringVar(&out, "out", "", "where to write the record")
		flags.StringVar(&test.Revision, "test-revision", "", "verified test revision")
		flags.Int64Var(&test.Configuration.Generation, "test-config-generation", 0, "test configuration generation")
		flags.StringVar(&test.Configuration.Digest, "test-config-digest", "", "test configuration digest")
		flags.Int64Var(&test.RunID, "test-run-id", 0, "delivery run ID")
		flags.IntVar(&test.RunAttempt, "test-run-attempt", 0, "delivery run attempt")
		flags.StringVar(&test.RunURL, "test-run-url", "", "delivery run URL")
		flags.StringVar(&test.Result, "test-result", "", "candidate verification result")
	case "evidence store":
		flags.StringVar(&file, "record", "", "record to store")
		flags.StringVar(&digest, "digest", "", "its digest")
	case "evidence fetch":
		flags.StringVar(&digest, "digest", "", "approved digest")
		flags.StringVar(&out, "out", "", "where to write the record")
	case "logs":
		envFlag()
		flags.StringVar(&logs.Workload, "workload", "", "workload ID")
		flags.StringVar(&logs.Revision, "revision", "", "one revision instead of the traffic-serving ones")
		flags.StringVar(&logs.Since, "since", "1h", "how far back to read, e.g. 30m, 6h, 2d")
		flags.StringVar(&logs.Severity, "severity", "", "minimum severity")
		flags.StringVar(&logs.Container, "container", "", "only this component's logs")
		flags.StringVar(&logs.Execution, "execution", "", "one job execution")
		flags.BoolVar(&logs.Follow, "follow", false, "stream new entries")
	default:
		return delivery.Usagef("unknown command\n%s", usage)
	}
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return delivery.UsageError{Err: err}
	}
	if (name == "preview" || name == "up" || name == "execute") && flags.NArg() > 0 {
		// Arguments after the flags go to pulumi or to the job.
	} else if flags.NArg() > 0 {
		return delivery.Usagef("unexpected arguments %v", flags.Args())
	}

	d.Checks = contract.Checks{NoConfig: noConfig, OpenAPI: *openAPI, Routes: routes}
	for _, value := range secretKeys {
		component, source, err := contract.ParseSecretKeySource(value)
		if err != nil {
			return delivery.UsageError{Err: err}
		}
		if d.Checks.SecretKeys == nil {
			d.Checks.SecretKeys = map[string]contract.SecretKeySource{}
		}
		d.Checks.SecretKeys[component] = source
	}
	for _, group := range []struct {
		values listFlag
		into   *[]delivery.Image
	}{{components, &d.Components}, {extra, &d.Extra}} {
		for _, value := range group.values {
			image, err := delivery.ParseImage(value)
			if err != nil {
				return delivery.UsageError{Err: err}
			}
			*group.into = append(*group.into, image)
		}
	}

	switch name {
	case "verify":
		return a.verify(d, binding, resolved)
	case "canonical-config":
		if err := require(flags, "env"); err != nil {
			return err
		}
		configuration, err := d.Configuration(workload)
		if err != nil {
			return err
		}
		document, err := contract.CanonicalConfig(d.Root, configuration.Schema,
			contract.ConfigPath(configuration.Source, env))
		if err != nil {
			return err
		}
		fmt.Fprintf(a.stdout, "%s\n", document)
		return nil
	case "resolve":
		if err := require(flags, "commit", "repository", "artifact"); err != nil {
			return err
		}
		return a.resolve(d, commit, repository, artifacts)
	case "candidate":
		return d.Candidate(ctx)
	case "verify-candidate":
		return d.VerifyCandidate(ctx)
	case "adopt":
		if err := require(flags, "record"); err != nil {
			return err
		}
		return d.Adopt(ctx, record)
	case "publish-config":
		if err := require(flags, "env"); err != nil {
			return err
		}
		return d.PublishConfig(ctx, env)
	case "stack":
		if err := require(flags, "env"); err != nil {
			return err
		}
		_, err := d.Stack(ctx, env)
		return err
	case "preview", "up":
		if err := require(flags, "env"); err != nil {
			return err
		}
		return d.Pulumi(ctx, name, env, flags.Args())
	case "revision":
		if err := require(flags, "env"); err != nil {
			return err
		}
		return d.Revision(ctx, env, workload)
	case "execute":
		if err := require(flags, "env", "workload"); err != nil {
			return err
		}
		return d.Execute(ctx, env, workload, flags.Args())
	case "publish-digests":
		if err := require(flags, "env"); err != nil {
			return err
		}
		return d.PublishDigests(ctx, env)
	case "logs":
		logs.Env = env
		if err := require(flags, "env", "workload"); err != nil {
			return err
		}
		return d.Logs(ctx, logs)
	case "plan-summary":
		return a.planSummary()
	case "evidence store":
		if err := require(flags, "record", "digest"); err != nil {
			return err
		}
		return d.StoreEvidence(ctx, file, digest)
	case "evidence fetch":
		if err := require(flags, "digest", "out"); err != nil {
			return err
		}
		return d.FetchEvidence(ctx, digest, out)
	default: // evidence create and check
		required := []string{"candidate", "preview"}
		if name == "evidence create" {
			required = append(required, "out")
		} else {
			required = append(required, "record", "digest")
		}
		if err := require(flags, required...); err != nil {
			return err
		}
		preview, err := os.ReadFile(previewFile)
		if err != nil {
			return err
		}
		versions, err := d.SecretVersionsFile()
		if err != nil {
			return err
		}
		in := evidence.Inputs{
			Root: d.Root, CandidateDir: candidate, SecretVersionsFile: versions,
			Preview: preview, Checks: d.Checks, Today: a.today,
		}
		if name == "evidence create" {
			return a.createEvidence(in, test, out)
		}
		return a.checkEvidence(in, record, digest)
	}
}

func (a app) verify(d *delivery.Delivery, binding string, resolved bool) error {
	report, err := contract.Verify(contract.Options{
		Root: d.Root, Binding: binding, Resolved: resolved, Today: a.today, Checks: d.Checks,
	})
	if report.Application != "" {
		fmt.Fprintf(a.stdout, "application %s: binding schema %d\n", report.Application, report.Schema)
		for _, workload := range report.Workloads {
			fmt.Fprintf(a.stdout, "  workload %s: %s, contract %d, components %s\n",
				workload.ID, workload.Profile, workload.Contract, strings.Join(workload.Components, ", "))
		}
		fmt.Fprintf(a.stdout, "  exceptions: %d\n", len(report.Exceptions))
		for _, exception := range report.Exceptions {
			constraint, _, _ := strings.Cut(exception.Constraint, ": ")
			fmt.Fprintf(a.stdout, "    - %s\n", constraint)
		}
		if report.Placeholder {
			fmt.Fprintln(a.stdout, "  artifacts: placeholders (resolved by CI for each candidate)")
		}
	}
	if err != nil {
		return err
	}
	fmt.Fprintln(a.stdout, "contract verification passed")
	return nil
}

func (a app) resolve(d *delivery.Delivery, commit, repository string, artifacts []string) error {
	built := map[string]contract.ResolvedArtifact{}
	for _, value := range artifacts {
		id, rest, found := strings.Cut(value, "=")
		digest, attestation, pair := strings.Cut(rest, ",")
		if !found || !pair || id == "" {
			return delivery.Usagef("-artifact %q is not <id>=<digest>,<attestation>", value)
		}
		if _, duplicate := built[id]; duplicate {
			return delivery.Usagef("component %q given twice", id)
		}
		built[id] = contract.ResolvedArtifact{Digest: digest, Attestation: attestation, Repository: repository + "/" + id}
	}
	draft, err := os.ReadFile(d.Root + "/" + contract.BindingPath)
	if err != nil {
		return err
	}
	resolved, err := contract.Resolve(draft, commit, built)
	if err != nil {
		return err
	}
	_, err = a.stdout.Write(resolved)
	return err
}

// planSummary prints a preview's planned operations as Markdown.
func (a app) planSummary() error {
	preview, err := io.ReadAll(a.stdin)
	if err != nil {
		return err
	}
	summary, err := evidence.SummarizePreview(preview)
	if err != nil {
		return err
	}
	fmt.Fprintf(a.stdout, "### Production preview\n\n%d planned operation(s), summary `%s`:\n\n",
		len(summary.Steps), summary.SHA256)
	for _, step := range summary.Steps {
		fmt.Fprintf(a.stdout, "- `%s`\n", step)
	}
	fmt.Fprintln(a.stdout)
	return nil
}

func (a app) createEvidence(in evidence.Inputs, test evidence.TestVerification, out string) error {
	versions, err := os.ReadFile(in.SecretVersionsFile)
	if err != nil {
		return err
	}
	var stacks map[string]map[string]string
	if err := json.Unmarshal(versions, &stacks); err != nil {
		return fmt.Errorf("parsing %s: %w", in.SecretVersionsFile, err)
	}
	test.SecretVersions = stacks["test"]
	in.Test = test
	record, err := evidence.Build(in)
	if err != nil {
		return fmt.Errorf("building evidence: %w", err)
	}
	data, digest, err := evidence.Encode(record)
	if err != nil {
		return err
	}
	// A record a promotion would refuse is not written.
	if _, err := evidence.Decode(data, digest); err != nil {
		return err
	}
	if err := os.WriteFile(out, data, 0o600); err != nil {
		return err
	}
	fmt.Fprintln(a.stdout, digest)
	return nil
}

func (a app) checkEvidence(in evidence.Inputs, recordFile, digest string) error {
	data, err := os.ReadFile(recordFile)
	if err != nil {
		return err
	}
	approved, err := evidence.Decode(data, digest)
	if err != nil {
		return fmt.Errorf("approval refused: %w", err)
	}
	in.Test = approved.Test
	rebuilt, err := evidence.Build(in)
	if err != nil {
		return fmt.Errorf("approval refused: reconstructing evidence: %w", err)
	}
	if mismatches := approved.Mismatches(rebuilt); len(mismatches) > 0 {
		return fmt.Errorf("approval refused: the candidate differs from the approved record in %s",
			strings.Join(mismatches, ", "))
	}
	fmt.Fprintf(a.stdout, "candidate %s matches approved record %s\n", approved.SourceCommit, digest)
	return nil
}
