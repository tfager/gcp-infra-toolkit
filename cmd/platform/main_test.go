package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/tfager/gcp-infra-toolkit/internal/run"
	"github.com/tfager/gcp-infra-toolkit/internal/timbotfixture"
)

const (
	repository = "europe-north1-docker.pkg.dev/gcp-infra-tfager/timbot"
	manifest   = `{"application": "timbot", "artifact_repository": "` + repository + `", "environments": [
		{"name": "test", "gcp_project": "common-test-514113", "region": "europe-north1",
		 "configuration_bucket": "cfg-test", "pulumi_backend_url": "gs://state-test", "kms_key": "projects/p/test"},
		{"name": "prod", "gcp_project": "timbot-491609", "region": "europe-north1",
		 "configuration_bucket": "cfg-prod", "pulumi_backend_url": "gs://state-prod", "kms_key": "projects/p/prod"}]}`
)

// checkArgs are the flags Timbot would pass to every command.
var checkArgs = []string{
	"-secret-keys", `timbot=internal/config/secrets.go:(?s)\nconst \(\n\tEnv.*?\n\)`,
	"-secret-keys", "keep-mcp=keep-mcp/launch.py",
	"-no-config", "keep-mcp",
	"-openapi", "api/openapi.yaml",
	"-route", "/webhook",
	"-route", "config.notification_dispatch_path",
	"-route", "config.notification_reconcile_path",
}

var imageArgs = []string{
	"-component", "timbot=Dockerfile:.",
	"-component", "keep-mcp=keep-mcp/Dockerfile:keep-mcp",
	"-extra-image", "telegram-mock=Dockerfile.telegram-mock:.",
}

// cloud fakes git, docker, gcloud, pulumi and gh.
type cloud struct {
	root      string
	dirty     bool
	objects   map[string][]byte
	variables map[string]string
	// attestation overrides what the registry reports for an image.
	attestation map[string]string
	pulumi      [][]string
	pulumiEnv   []string
	commands    []string
	failList    bool
	failExecute bool
}

func digestOf(id string) string {
	return "sha256:" + strings.Repeat(fmt.Sprintf("%x", len(id)%16), 64)
}

func attestationOf(id string) string { return "sha256:" + strings.Repeat("a", 63) + digestOf(id)[7:8] }

func argument(args []string, flag string) string {
	if index := slices.Index(args, flag); index >= 0 && index+1 < len(args) {
		return args[index+1]
	}
	return ""
}

func (c *cloud) Run(_ context.Context, command run.Command) error {
	args := command.Args
	line := command.Name + " " + strings.Join(args, " ")
	c.commands = append(c.commands, line)
	write := func(format string, values ...any) {
		if command.Stdout != nil {
			fmt.Fprintf(command.Stdout, format, values...)
		}
	}
	switch {
	case line == "git rev-parse HEAD":
		write("%s\n", timbotfixture.Commit)
	case line == "git status --porcelain":
		if c.dirty {
			write(" M main.go\n")
		}
	case strings.HasPrefix(line, "docker buildx inspect "), strings.HasPrefix(line, "docker buildx create "):
	case strings.HasPrefix(line, "docker buildx build "):
		id := filepath.Base(strings.Split(argument(args, "-t"), ":")[0])
		return os.WriteFile(filepath.Join(command.Dir, argument(args, "--metadata-file")),
			fmt.Appendf(nil, `{"containerimage.digest": %q}`, digestOf(id)), 0o644)
	case strings.HasPrefix(line, "docker buildx imagetools inspect --raw "):
		image, _, _ := strings.Cut(args[len(args)-1], "@")
		id := filepath.Base(image)
		attestation := attestationOf(id)
		if override, found := c.attestation[id]; found {
			attestation = override
		}
		write(`{"manifests": [{"digest": "sha256:x"}, {"digest": %q,
			"annotations": {"vnd.docker.reference.type": "attestation-manifest"}}]}`, attestation)
	case strings.HasPrefix(line, "gcloud storage cat "):
		object := args[2]
		if strings.HasSuffix(object, "/timbot/v1/manifest.json") {
			write("%s", manifest)
			break
		}
		data, found := c.objects[object]
		if !found {
			return errors.New("not found")
		}
		write("%s", data)
	case strings.HasPrefix(line, "gcloud storage objects describe "):
		if _, found := c.objects[args[3]]; !found {
			return errors.New("not found")
		}
		write("1765000000000001\n")
	case strings.HasPrefix(line, "gcloud storage cp "):
		source, object := args[len(args)-2], args[len(args)-1]
		if _, found := c.objects[object]; found {
			return errors.New("precondition failed")
		}
		if !filepath.IsAbs(source) {
			source = filepath.Join(command.Dir, source)
		}
		data, err := os.ReadFile(source)
		c.objects[object] = data
		return err
	case strings.HasPrefix(line, "gcloud run jobs list "):
		write(`[{"metadata": {"name": "timbot-test-migrations"}}]`)
	case strings.HasPrefix(line, "gcloud run jobs execute "):
		if c.failExecute {
			return errors.New("execution failed")
		}
	case strings.HasPrefix(line, "gcloud run services list "):
		write(`[{"metadata": {"name": "timbot-test-timbot"}, "status": {"latestReadyRevisionName": "rev-2",
			"traffic": [{"latestRevision": true, "percent": 100}]}}]`)
	case strings.HasPrefix(line, "gcloud logging read "):
		write("entry\n")
	case command.Name == "pulumi":
		c.pulumi, c.pulumiEnv = append(c.pulumi, args), command.Env
		if args[0] == "config" && args[1] == "get" {
			return errors.New("no such key")
		}
		if args[0] == "preview" {
			write(`{"steps": []}`)
		}
	case line == "gh variable list --json name,value":
		if c.failList {
			return errors.New("HTTP 502")
		}
		var list []map[string]string
		for name, value := range c.variables {
			list = append(list, map[string]string{"name": name, "value": value})
		}
		data, _ := json.Marshal(list)
		write("%s", data)
	case strings.HasPrefix(line, "gh variable set "):
		c.variables[args[2]] = argument(args, "--body")
	default:
		return fmt.Errorf("unexpected command %q", line)
	}
	return nil
}

func newCloud(t *testing.T) *cloud {
	t.Helper()
	return &cloud{
		root: timbotfixture.Copy(t), objects: map[string][]byte{},
		variables: map[string]string{}, attestation: map[string]string{},
	}
}

// platform runs one CLI command with Timbot's flags.
func (c *cloud) platform(t *testing.T, command string, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	full := strings.Fields(command)
	full = append(full, "-root", c.root)
	full = append(full, checkArgs...)
	full = append(full, args...)
	code := app{
		stdin: strings.NewReader(""), stdout: &stdout, stderr: &stderr, runner: c, today: timbotfixture.Today,
	}.run(context.Background(), full)
	return code, stdout.String(), stderr.String()
}

func (c *cloud) must(t *testing.T, command string, args ...string) string {
	t.Helper()
	code, stdout, stderr := c.platform(t, command, args...)
	if code != 0 {
		t.Fatalf("platform %s = %d\n%s", command, code, stderr)
	}
	return stdout
}

func (c *cloud) mustFail(t *testing.T, want int, message, command string, args ...string) {
	t.Helper()
	code, _, stderr := c.platform(t, command, args...)
	if code != want || !strings.Contains(stderr, message) {
		t.Fatalf("platform %s = %d, want %d with %q\n%s", command, code, want, message, stderr)
	}
}

func (c *cloud) candidate(t *testing.T) string {
	t.Helper()
	c.must(t, "candidate", imageArgs...)
	return filepath.Join(c.root, "bin", "candidate", timbotfixture.Commit)
}

func TestUsageErrorsExitTwo(t *testing.T) {
	t.Parallel()

	for _, args := range [][]string{
		{}, {"nonsense"}, {"evidence"}, {"evidence", "delete"},
		{"verify", "-nope"}, {"verify", "stray"}, {"verify", "-secret-keys", "x"}, {"verify", "-component", "x"},
		{"canonical-config"}, {"resolve"}, {"adopt"}, {"publish-config"}, {"stack"}, {"preview"}, {"up"},
		{"revision"}, {"publish-digests"}, {"logs"},
		{"evidence", "create"}, {"evidence", "store"}, {"evidence", "fetch"}, {"evidence", "check"},
	} {
		var stderr bytes.Buffer
		code := app{stdout: io.Discard, stderr: &stderr, runner: &cloud{}}.run(context.Background(), args)
		if code != 2 {
			t.Errorf("platform %v = %d, want 2\n%s", args, code, stderr.String())
		}
	}
}

func TestVerifyExitCodes(t *testing.T) {
	t.Parallel()

	c := newCloud(t)
	out := c.must(t, "verify")
	for _, want := range []string{"application timbot", "workload timbot", "keep-mcp", "exceptions: 4"} {
		if !strings.Contains(out, want) {
			t.Errorf("verify output lacks %q:\n%s", want, out)
		}
	}
	c.mustFail(t, 1, "placeholder artifact values", "verify", "-resolved")
	timbotfixture.Replace(t, c.root, "platform.yaml", "2027-03-01", "2026-12-01")
	c.mustFail(t, 1, "expired on 2026-12-01", "verify")
}

func TestCandidateRefusesADirtyTree(t *testing.T) {
	t.Parallel()

	c := newCloud(t)
	c.dirty = true
	c.mustFail(t, 1, "uncommitted changes", "candidate", imageArgs...)
	for _, command := range c.commands {
		if strings.HasPrefix(command, "docker ") {
			t.Fatalf("ran %q on a dirty tree", command)
		}
	}
	c.dirty = false
	c.mustFail(t, 2, "no -component given for keep-mcp", "candidate", "-component", "timbot=Dockerfile:.")
}

func TestCandidateThenVerify(t *testing.T) {
	t.Parallel()

	c := newCloud(t)
	dir := c.candidate(t)
	resolved := timbotfixture.Read(t, dir, "platform.resolved.yaml")
	if !strings.Contains(resolved, digestOf("timbot")) || strings.Contains(resolved, "telegram-mock") {
		t.Fatalf("resolved binding:\n%s", resolved)
	}
	c.must(t, "verify-candidate", imageArgs...)

	c.attestation["keep-mcp"] = "sha256:other"
	c.mustFail(t, 1, "not the recorded", "verify-candidate", imageArgs...)
	delete(c.attestation, "keep-mcp")

	timbotfixture.Replace(t, dir, "platform.resolved.yaml", digestOf("keep-mcp"), "sha256:"+strings.Repeat("9", 64))
	c.mustFail(t, 1, "differs from the binding resolved", "verify-candidate", imageArgs...)
}

func TestPublishConfigAndPulumi(t *testing.T) {
	t.Parallel()

	c := newCloud(t)
	c.mustFail(t, 1, "no candidate", "publish-config", "-env", "test")
	dir := c.candidate(t)
	c.mustFail(t, 1, "no published configuration", "preview", "-env", "test")
	c.mustFail(t, 2, "-env must be one of", "publish-config", "-env", "staging")
	c.must(t, "publish-config", append([]string{"-env", "test"}, imageArgs...)...)
	c.must(t, "publish-config", append([]string{"-env", "test"}, imageArgs...)...) // an existing object is reused

	var inputs map[string]any
	if err := json.Unmarshal([]byte(timbotfixture.Read(t, dir, "inputs-test.json")), &inputs); err != nil {
		t.Fatal(err)
	}
	if inputs["telegram_mock_digest"] != digestOf("telegram-mock") || inputs["config_generation"] != 1765000000000001.0 {
		t.Fatalf("inputs = %v", inputs)
	}
	linked := timbotfixture.Read(t, c.root, "bin/deploy/test/inputs-test.json")
	if !strings.Contains(linked, "config-test.json") {
		t.Fatalf("bin/deploy/test does not point at the candidate: %s", linked)
	}

	if err := os.MkdirAll(filepath.Join(c.root, "infra", "timbot-infra"), 0o755); err != nil {
		t.Fatal(err)
	}
	if out := c.must(t, "preview", "-env", "test", "--", "--json"); out != `{"steps": []}` {
		t.Fatalf("preview output = %q", out)
	}
	last := c.pulumi[len(c.pulumi)-1]
	if want := "preview --non-interactive --stack test --json"; strings.Join(last, " ") != want {
		t.Fatalf("pulumi args = %v", last)
	}
	for _, want := range []string{"PULUMI_BACKEND_URL=gs://state-test", "PULUMI_GCP_SKIP_REGION_VALIDATION=true"} {
		if !slices.Contains(c.pulumiEnv, want) {
			t.Errorf("pulumi environment lacks %s", want)
		}
	}
	configured := slices.ContainsFunc(c.pulumi, func(args []string) bool {
		return strings.Join(args, " ") == "config set inputsFile ../../bin/deploy/test/inputs-test.json --stack test"
	})
	if !configured {
		t.Errorf("inputsFile not set: %v", c.pulumi)
	}
}

func TestProdUpNeedsConfirmation(t *testing.T) {
	c := newCloud(t)
	c.candidate(t)
	c.must(t, "publish-config", "-env", "prod")
	t.Setenv("CONFIRM", "")
	c.mustFail(t, 1, "CONFIRM=prod", "up", "-env", "prod")
	if len(c.pulumi) != 0 {
		t.Fatalf("pulumi ran without confirmation: %v", c.pulumi)
	}
	t.Setenv("CONFIRM", "prod")
	c.must(t, "up", "-env", "prod")
	if last := strings.Join(c.pulumi[len(c.pulumi)-1], " "); last != "up --non-interactive --stack prod --yes" {
		t.Fatalf("pulumi args = %s", last)
	}
}

func TestEvidenceLifecycle(t *testing.T) {
	t.Parallel()

	c := newCloud(t)
	dir := c.candidate(t)
	c.must(t, "publish-config", "-env", "prod")
	timbotfixture.Write(t, c.root, "infra/timbot-infra/secret-versions.json",
		`{"test": {"runtime": "1"}, "prod": {"runtime": "1", "keep": "1"}}`)
	preview := filepath.Join(c.root, "preview.json")
	timbotfixture.Write(t, c.root, "preview.json", `{"steps": [{"op": "update", "urn": "urn:x"}]}`)
	record := filepath.Join(c.root, "record.json")
	digest := strings.TrimSpace(c.must(t, "evidence create", "-candidate", dir, "-preview", preview, "-out", record,
		"-test-revision", "rev-1", "-test-run-id", "5", "-test-result", "success"))

	c.must(t, "evidence store", "-record", record, "-digest", digest)
	c.mustFail(t, 1, "precondition failed", "evidence store", "-record", record, "-digest", digest)
	fetched := filepath.Join(c.root, "fetched.json")
	c.must(t, "evidence fetch", "-digest", digest, "-out", fetched)
	c.must(t, "evidence check", "-record", fetched, "-digest", digest, "-candidate", dir, "-preview", preview)

	// Adopting the record reproduces the candidate without test-only images.
	if err := os.RemoveAll(filepath.Join(c.root, "bin")); err != nil {
		t.Fatal(err)
	}
	c.must(t, "adopt", append([]string{"-record", fetched}, imageArgs...)...)

	c.must(t, "publish-config", "-env", "prod")
	timbotfixture.Replace(t, c.root, "infra/timbot-infra/secret-versions.json", `"keep": "1"`, `"keep": "2"`)
	c.mustFail(t, 1, "differs from the approved record in secret_versions",
		"evidence check", "-record", fetched, "-digest", digest, "-candidate", dir, "-preview", preview)
}

func TestPublishDigestsKeepsTheOtherEnvironment(t *testing.T) {
	t.Parallel()

	c := newCloud(t)
	c.candidate(t)
	c.must(t, "publish-config", append([]string{"-env", "test"}, imageArgs...)...)
	c.must(t, "publish-config", "-env", "prod")
	old := repository + "/timbot@sha256:" + strings.Repeat("0", 64)
	c.variables["TIMBOT_DEPLOYED_DIGESTS"] = `{"prod": ["` + old + `"]}`

	c.must(t, "publish-digests", append([]string{"-env", "test"}, imageArgs...)...)
	var deployed map[string][]string
	if err := json.Unmarshal([]byte(c.variables["TIMBOT_DEPLOYED_DIGESTS"]), &deployed); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(deployed["prod"], []string{old}) || len(deployed["test"]) != 3 {
		t.Fatalf("deployed = %v", deployed)
	}
	if union := strings.Split(c.variables["TRIVY_IMAGE_DIGESTS"], "\n"); len(union) != 4 {
		t.Fatalf("union = %v", union)
	}

	// The same images in prod are listed once.
	c.must(t, "publish-digests", append([]string{"-env", "prod"}, imageArgs...)...)
	if union := strings.Split(c.variables["TRIVY_IMAGE_DIGESTS"], "\n"); len(union) != 3 {
		t.Fatalf("union = %v", union)
	}

	before := c.variables["TIMBOT_DEPLOYED_DIGESTS"]
	c.failList = true
	c.mustFail(t, 1, "HTTP 502", "publish-digests", "-env", "test")
	if c.variables["TIMBOT_DEPLOYED_DIGESTS"] != before {
		t.Fatal("a failed read changed the variable")
	}
}

func TestRevisionAndLogs(t *testing.T) {
	t.Parallel()

	c := newCloud(t)
	if out := c.must(t, "revision", "-env", "test"); out != "rev-2\n" {
		t.Fatalf("revision = %q", out)
	}
	if out := c.must(t, "logs", "-env", "test", "-workload", "timbot", "-severity", "warning"); out != "entry\n" {
		t.Fatalf("logs = %q", out)
	}
	last := c.commands[len(c.commands)-1]
	for _, want := range []string{`revision_name=("rev-2")`, "severity>=WARNING", "--freshness=1h"} {
		if !strings.Contains(last, want) {
			t.Errorf("logs command lacks %s: %s", want, last)
		}
	}
	c.mustFail(t, 2, "-since", "logs", "-env", "test", "-workload", "timbot", "-since", "yesterday")
	c.mustFail(t, 2, "-workload must be one of", "logs", "-env", "test", "-workload", "nope")
}

// withJob adds a job workload that shares the service's configuration, as
// Invault's migrations job does.
func withJob(t *testing.T, c *cloud) {
	t.Helper()
	path := filepath.Join(c.root, "platform.yaml")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	zero := "sha256:" + strings.Repeat("0", 64)
	job := `  - id: migrations
    contract: 1
    profile: job
    capabilities: []
    artifact:
      kind: oci-image
      digest: ` + zero + `
      source_repository: tfager/timbot
      source_commit: "` + strings.Repeat("0", 40) + `"
      media_type: application/vnd.oci.image.manifest.v1+json
      sbom: oci://migrations@` + zero + `
      provenance: oci://migrations@` + zero + `
    resources:
      cpu: "1"
      memory: 512Mi
    configuration:
      source: config/{environment}.json
      schema: config/schema.json
      secret_bundles: []
      secret_keys: []
    execution:
      shutdown_grace: 10s
    job:
      timeout: 10m
      retry:
        mode: never
        limit: 0
        backoff: 10s
      allow_overlap: false
    sidecars: []
    apis: []
`
	text := strings.Replace(string(raw), "\nexceptions:", "\n"+job+"exceptions:", 1)
	if text == string(raw) {
		t.Fatal("fixture platform.yaml has no exceptions section to insert before")
	}
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestPublishConfigPinsEachWorkload(t *testing.T) {
	t.Parallel()

	c := newCloud(t)
	withJob(t, c)
	jobArgs := append(slices.Clone(imageArgs), "-component", "migrations=Dockerfile:.")
	c.must(t, "candidate", jobArgs...)
	c.must(t, "publish-config", append([]string{"-env", "test"}, jobArgs...)...)
	dir := filepath.Join(c.root, "bin", "candidate", timbotfixture.Commit)

	var inputs map[string]any
	if err := json.Unmarshal([]byte(timbotfixture.Read(t, dir, "inputs-test.json")), &inputs); err != nil {
		t.Fatal(err)
	}
	generations, _ := inputs["config_generations"].(map[string]any)
	if len(generations) != 2 || generations["timbot"] == nil || generations["migrations"] == nil {
		t.Fatalf("config_generations = %v", inputs["config_generations"])
	}
	if _, single := inputs["config_generation"]; single {
		t.Error("two workloads must not get a single config_generation")
	}
	digest, _ := inputs["config_digest"].(string)
	for _, workload := range []string{"timbot", "migrations"} {
		object := "gs://cfg-test/" + workload + "/sha256-" + digest + "/config.json"
		if _, found := c.objects[object]; !found {
			t.Errorf("no object %s; have %d objects", object, len(c.objects))
		}
	}
}

func TestPublishConfigKeepsTheSinglePinForOneWorkload(t *testing.T) {
	t.Parallel()

	c := newCloud(t)
	dir := c.candidate(t)
	c.must(t, "publish-config", append([]string{"-env", "test"}, imageArgs...)...)
	var inputs map[string]any
	if err := json.Unmarshal([]byte(timbotfixture.Read(t, dir, "inputs-test.json")), &inputs); err != nil {
		t.Fatal(err)
	}
	generations, _ := inputs["config_generations"].(map[string]any)
	if inputs["config_generation"] != 1765000000000001.0 || generations["timbot"] != 1765000000000001.0 {
		t.Fatalf("inputs = %v", inputs)
	}
}

func TestExecute(t *testing.T) {
	t.Parallel()

	c := newCloud(t)
	withJob(t, c)
	c.must(t, "execute", "-env", "test", "-workload", "migrations", "--", "-known-state")
	last := c.commands[len(c.commands)-1]
	want := "gcloud run jobs execute timbot-test-migrations --project=common-test-514113 --region=europe-north1 --wait --args=-known-state"
	if last != want {
		t.Fatalf("command = %q\nwant      %q", last, want)
	}
	c.mustFail(t, 2, "job workloads [migrations]", "execute", "-env", "test", "-workload", "timbot")
	c.mustFail(t, 2, "is not a flag", "execute", "-env", "test", "-workload", "migrations", "--", "a,b")
	c.mustFail(t, 1, "CONFIRM=prod", "execute", "-env", "prod", "-workload", "migrations")
	c.failExecute = true
	c.mustFail(t, 1, "execution failed", "execute", "-env", "test", "-workload", "migrations")
}
