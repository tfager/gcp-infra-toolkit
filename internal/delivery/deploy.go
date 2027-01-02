package delivery

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/tfager/gcp-infra-toolkit/contract"
	"github.com/tfager/gcp-infra-toolkit/evidence"
	"github.com/tfager/gcp-infra-toolkit/internal/run"
)

// Configuration returns the one configuration declaration that every workload
// shares, or that of the named workload.
func (d *Delivery) Configuration(workload string) (contract.Configuration, error) {
	binding, err := d.Binding()
	if err != nil {
		return contract.Configuration{}, err
	}
	var selected *contract.Configuration
	for _, candidate := range binding.Workloads {
		if workload != "" && candidate.ID != workload {
			continue
		}
		configuration := candidate.Configuration
		if selected != nil && (selected.Source != configuration.Source || selected.Schema != configuration.Schema) {
			return contract.Configuration{}, errors.New(
				"workloads use different configuration documents, which delivery does not support yet")
		}
		selected = &configuration
	}
	if selected == nil {
		return contract.Configuration{}, Usagef("no workload %q in the binding", workload)
	}
	return *selected, nil
}

// PublishConfig publishes env's canonical configuration under its digest and
// writes the stack's candidate inputs.
func (d *Delivery) PublishConfig(ctx context.Context, env string) error {
	if err := d.requireEnv(env); err != nil {
		return err
	}
	commit, dir, err := d.requireCandidate(ctx)
	if err != nil {
		return err
	}
	manifest, err := d.candidateManifest(ctx, dir)
	if err != nil {
		return err
	}
	placement, err := manifest.environment(env)
	if err != nil {
		return err
	}
	configuration, err := d.Configuration("")
	if err != nil {
		return err
	}
	source := contract.ConfigPath(configuration.Source, env)
	canonical, err := contract.CanonicalConfig(d.Root, configuration.Schema, source)
	if err != nil {
		return err
	}
	canonical = append(canonical, '\n')
	configFile := "config-" + env + ".json"
	if err := os.WriteFile(d.path(dir, configFile), canonical, 0o644); err != nil {
		return err
	}
	sum := sha256.Sum256(canonical)
	digest := hex.EncodeToString(sum[:])
	binding, err := d.Binding()
	if err != nil {
		return err
	}
	// The contract addresses each workload's copy of the document as
	// <workload>/sha256-<digest>/config.json, so workloads sharing one
	// document each get their own object and generation.
	generations := map[string]int64{}
	for _, workload := range binding.Workloads {
		object := fmt.Sprintf("gs://%s/%s/sha256-%s/config.json", placement.ConfigurationBucket, workload.ID, digest)
		generation, err := d.publishObject(ctx, object, dir+"/"+configFile, canonical, source)
		if err != nil {
			return err
		}
		generations[workload.ID] = generation
	}

	inputs := map[string]any{
		"platform_file": "platform.resolved.yaml", "manifest_file": "manifest.json", "config_file": configFile,
		"config_generations": generations, "config_digest": digest,
	}
	// A single workload's inputs keep the one-pin form existing stacks read.
	if len(binding.Workloads) == 1 {
		inputs["config_generation"] = generations[binding.Workloads[0].ID]
	}
	// Test-only images reach the test stack as <id>_digest.
	if env == "test" {
		for _, image := range d.Extra {
			var component evidence.Component
			if err := readJSON(d.path(dir, image.ID+".json"), &component); err != nil {
				return err
			}
			inputs[strings.ReplaceAll(image.ID, "-", "_")+"_digest"] = component.Digest
		}
	}
	if err := writeJSON(d.path(dir, "inputs-"+env+".json"), inputs); err != nil {
		return err
	}

	// The stack reads bin/deploy/<env>/inputs-<env>.json, so its committed
	// configuration does not change per candidate.
	if err := os.MkdirAll(d.path("bin", "deploy"), 0o755); err != nil {
		return err
	}
	link := d.path("bin", "deploy", env)
	if info, err := os.Lstat(link); err == nil {
		if info.Mode()&fs.ModeSymlink == 0 {
			return fmt.Errorf("%s exists and is not a symlink", link)
		}
		if err := os.Remove(link); err != nil {
			return err
		}
	}
	if err := os.Symlink(filepath.Join("..", "candidate", commit), link); err != nil {
		return err
	}
	d.logf("published gs://%s/<workload>/sha256-%s/config.json (generations %v); bin/deploy/%s is candidate %s",
		placement.ConfigurationBucket, digest, generations, env, commit)
	return nil
}

func (d *Delivery) getenv(key string) string {
	if d.Getenv != nil {
		return d.Getenv(key)
	}
	return os.Getenv(key)
}

// pulumiEnvironment is the current environment pointed at the platform backend.
func pulumiEnvironment(env string, placement ManifestEnvironment) []string {
	set := map[string]string{
		"PULUMI_BACKEND_URL": placement.PulumiBackendURL,
		"GOPRIVATE":          "github.com/tfager/*",
		"GIT_CONFIG_COUNT":   "1",
		"GIT_CONFIG_KEY_0":   "credential.https://github.com.helper",
		"GIT_CONFIG_VALUE_0": "!gh auth git-credential",
	}
	// common-test keeps the Compute Engine API disabled.
	if env == "test" {
		set["PULUMI_GCP_SKIP_REGION_VALIDATION"] = "true"
	}
	environment := []string{}
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		if _, replaced := set[key]; replaced || key == "PULUMI_CONFIG_PASSPHRASE" || key == "PULUMI_CONFIG_PASSPHRASE_FILE" {
			continue
		}
		environment = append(environment, entry)
	}
	keys := make([]string, 0, len(set))
	for key := range set {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	for _, key := range keys {
		environment = append(environment, key+"="+set[key])
	}
	return environment
}

func (d *Delivery) infraDir() (string, error) {
	if d.InfraDir != "" {
		return d.InfraDir, nil
	}
	binding, err := d.Binding()
	if err != nil {
		return "", err
	}
	return filepath.Join("infra", binding.Application+"-infra"), nil
}

// SecretVersionsFile is the thin stack's reviewed secret versions.
func (d *Delivery) SecretVersionsFile() (string, error) {
	dir, err := d.infraDir()
	if err != nil {
		return "", err
	}
	return d.path(dir, "secret-versions.json"), nil
}

// pulumi runs pulumi in the thin stack's directory on env's backend.
func (d *Delivery) pulumi(ctx context.Context, environment []string, stdout io.Writer, args ...string) error {
	dir, err := d.infraDir()
	if err != nil {
		return err
	}
	command := run.Command{
		Name: "pulumi", Args: args, Dir: d.path(dir), Env: environment, Stdout: stdout, Stderr: d.Stderr,
	}
	if err := d.Runner.Run(ctx, command); err != nil {
		return fmt.Errorf("pulumi %s: %w", strings.Join(args, " "), err)
	}
	return nil
}

// publishObject uploads canonical to the digest-addressed object unless it
// exists, checks the stored bytes and returns the object's generation.
func (d *Delivery) publishObject(ctx context.Context, object, file string, canonical []byte, source string) (int64, error) {
	// Digest-addressed objects are write-once: an existing one already holds
	// these bytes, and the precondition refuses to overwrite it.
	if _, err := d.output(ctx, "gcloud", "storage", "objects", "describe", object); err != nil {
		if err := d.stream(ctx, "gcloud", "storage", "cp", "--if-generation-match=0",
			"--content-type=application/json", file, object); err != nil {
			return 0, err
		}
	}
	stored, err := d.output(ctx, "gcloud", "storage", "cat", object)
	if err != nil {
		return 0, err
	}
	if !bytes.Equal(stored, canonical) {
		return 0, fmt.Errorf("%s does not hold the canonical %s", object, source)
	}
	raw, err := d.output(ctx, "gcloud", "storage", "objects", "describe", object, "--format=value(generation)")
	if err != nil {
		return 0, err
	}
	generation, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("generation of %s: %w", object, err)
	}
	return generation, nil
}

// Stack creates or selects env's stack on the platform backend, and returns
// the environment pulumi needs.
func (d *Delivery) Stack(ctx context.Context, env string) ([]string, error) {
	if err := d.requireEnv(env); err != nil {
		return nil, err
	}
	manifest, _, err := d.manifest(ctx)
	if err != nil {
		return nil, err
	}
	placement, err := manifest.environment(env)
	if err != nil {
		return nil, err
	}
	environment := pulumiEnvironment(env, placement)
	if err := d.pulumi(ctx, environment, d.Stderr, "stack", "select", env, "--non-interactive"); err != nil {
		if err := d.pulumi(ctx, environment, d.Stderr, "stack", "init", env,
			"--secrets-provider", "gcpkms://"+placement.KMSKey, "--non-interactive"); err != nil {
			return nil, err
		}
	}
	dir, err := d.infraDir()
	if err != nil {
		return nil, err
	}
	root, err := filepath.Rel(dir, ".")
	if err != nil {
		return nil, err
	}
	inputs := filepath.Join(root, "bin", "deploy", env, "inputs-"+env+".json")
	var current bytes.Buffer
	// An unset key is an error, which means it needs setting.
	if err := d.pulumi(ctx, environment, &current, "config", "get", "inputsFile", "--stack", env); err != nil ||
		strings.TrimSpace(current.String()) != inputs {
		if err := d.pulumi(ctx, environment, d.Stderr, "config", "set", "inputsFile", inputs, "--stack", env); err != nil {
			return nil, err
		}
	}
	return environment, nil
}

// Pulumi runs `pulumi preview` or `pulumi up` of HEAD's candidate. A prod up
// also needs CONFIRM=prod.
func (d *Delivery) Pulumi(ctx context.Context, verb, env string, extra []string) error {
	if verb != "preview" && verb != "up" {
		return Usagef("unknown pulumi operation %q", verb)
	}
	if err := d.requireEnv(env); err != nil {
		return err
	}
	if verb == "up" && env == "prod" && d.getenv("CONFIRM") != "prod" {
		return errors.New("prod up requires CONFIRM=prod")
	}
	_, dir, err := d.requireCandidate(ctx)
	if err != nil {
		return err
	}
	if _, err := os.Stat(d.path(dir, "inputs-"+env+".json")); err != nil {
		return fmt.Errorf("no published configuration for %s; run platform publish-config -env %s", env, env)
	}
	environment, err := d.Stack(ctx, env)
	if err != nil {
		return err
	}
	args := []string{verb, "--non-interactive", "--stack", env}
	if verb == "up" {
		args = append(args, "--yes") // running `up` is the approval
	}
	return d.pulumi(ctx, environment, d.Stdout, append(args, extra...)...)
}

// Revision prints the revision serving all of env's traffic.
func (d *Delivery) Revision(ctx context.Context, env, workload string) error {
	if err := d.requireEnv(env); err != nil {
		return err
	}
	binding, err := d.Binding()
	if err != nil {
		return err
	}
	if workload == "" {
		var services []string
		for _, candidate := range binding.Workloads {
			if candidate.Profile == "http-service" {
				services = append(services, candidate.ID)
			}
		}
		if len(services) != 1 {
			return Usagef("-workload must name one of %v", services)
		}
		workload = services[0]
	}
	manifest, _, err := d.manifest(ctx)
	if err != nil {
		return err
	}
	placement, err := manifest.environment(env)
	if err != nil {
		return err
	}
	service, err := d.discover(ctx, "services", placement, binding.Application, workload)
	if err != nil {
		return err
	}
	var serving []string
	for _, target := range service.Status.Traffic {
		if target.Percent == 100 {
			name := target.RevisionName
			if target.LatestRevision && name == "" {
				name = service.Status.LatestReadyRevisionName
			}
			serving = append(serving, name)
		}
	}
	if len(serving) != 1 || serving[0] == "" {
		return errors.New("traffic is not on exactly one revision")
	}
	fmt.Fprintln(d.Stdout, serving[0])
	return nil
}

// jobArgPattern admits only flag-shaped job arguments, which gcloud passes
// through its comma-separated --args.
var jobArgPattern = regexp.MustCompile(`^-{1,2}[a-z][a-z0-9-]*$`)

// Execute runs env's deployed job for workload and waits for the execution to
// finish. A prod execution also needs CONFIRM=prod.
func (d *Delivery) Execute(ctx context.Context, env, workload string, args []string) error {
	if err := d.requireEnv(env); err != nil {
		return err
	}
	binding, err := d.Binding()
	if err != nil {
		return err
	}
	var jobs []string
	for _, candidate := range binding.Workloads {
		if candidate.Profile == "job" {
			jobs = append(jobs, candidate.ID)
		}
	}
	if !slices.Contains(jobs, workload) {
		return Usagef("-workload must name one of the job workloads %v", jobs)
	}
	for _, arg := range args {
		if !jobArgPattern.MatchString(arg) {
			return Usagef("job argument %q is not a flag such as -known-state", arg)
		}
	}
	if env == "prod" && d.getenv("CONFIRM") != "prod" {
		return errors.New("a prod execution requires CONFIRM=prod")
	}
	manifest, _, err := d.manifest(ctx)
	if err != nil {
		return err
	}
	placement, err := manifest.environment(env)
	if err != nil {
		return err
	}
	job, err := d.discover(ctx, "jobs", placement, binding.Application, workload)
	if err != nil {
		return err
	}
	command := []string{"run", "jobs", "execute", job.Metadata.Name,
		"--project=" + placement.GCPProject, "--region=" + placement.Region, "--wait"}
	if len(args) > 0 {
		command = append(command, "--args="+strings.Join(args, ","))
	}
	if err := d.stream(ctx, "gcloud", command...); err != nil {
		return fmt.Errorf("job %s: %w", job.Metadata.Name, err)
	}
	return nil
}
