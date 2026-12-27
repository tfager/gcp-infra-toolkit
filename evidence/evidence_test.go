package evidence_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/tfager/gcp-infra-toolkit/contract"
	"github.com/tfager/gcp-infra-toolkit/evidence"
	"github.com/tfager/gcp-infra-toolkit/internal/timbotfixture"
)

const previewFixture = `{"steps": [
  {"op": "same", "urn": "urn:pulumi:prod::timbot-infra::pulumi:providers:gcp::gcp"},
  {"op": "update", "urn": "urn:pulumi:prod::timbot-infra::gcp:cloudrunv2/service:Service::service"},
  {"op": "create", "urn": "urn:pulumi:prod::timbot-infra::gcp:cloudtasks/queueIamMember:QueueIamMember::q"}
]}`

func TestSummarizePreviewIgnoresUnchangedAndOrder(t *testing.T) {
	summary, err := evidence.SummarizePreview([]byte(previewFixture))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"create urn:pulumi:prod::timbot-infra::gcp:cloudtasks/queueIamMember:QueueIamMember::q",
		"update urn:pulumi:prod::timbot-infra::gcp:cloudrunv2/service:Service::service",
	}
	if !slices.Equal(summary.Steps, want) {
		t.Errorf("steps = %q, want %q", summary.Steps, want)
	}

	var doc map[string][]map[string]string
	if err := json.Unmarshal([]byte(previewFixture), &doc); err != nil {
		t.Fatal(err)
	}
	slices.Reverse(doc["steps"])
	reordered, _ := json.Marshal(doc)
	again, err := evidence.SummarizePreview(reordered)
	if err != nil {
		t.Fatal(err)
	}
	if again.SHA256 != summary.SHA256 {
		t.Error("reordering the preview changed its summary digest")
	}

	changed := strings.Replace(previewFixture, `"op": "update"`, `"op": "replace"`, 1)
	other, err := evidence.SummarizePreview([]byte(changed))
	if err != nil {
		t.Fatal(err)
	}
	if other.SHA256 == summary.SHA256 {
		t.Error("a replacement instead of an update kept the same summary digest")
	}
}

func TestSummarizePreviewRejectsMalformedOutput(t *testing.T) {
	for name, input := range map[string]string{
		"not JSON":   "Previewing update (prod)",
		"no steps":   `{"changeSummary": {}}`,
		"step no op": `{"steps": [{"urn": "urn:x"}]}`,
	} {
		if _, err := evidence.SummarizePreview([]byte(input)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// candidate writes a candidate directory and production inputs the way the
// delivery commands do, inside a copy of the fixture repository.
func candidate(t *testing.T) evidence.Inputs {
	t.Helper()
	root := timbotfixture.Copy(t)
	rel := filepath.Join("bin", "candidate", timbotfixture.Commit)
	resolved, err := contract.Resolve(
		[]byte(timbotfixture.Read(t, root, contract.BindingPath)), timbotfixture.Commit, timbotfixture.Artifacts())
	if err != nil {
		t.Fatal(err)
	}
	timbotfixture.Write(t, root, filepath.Join(rel, "platform.resolved.yaml"), string(resolved))
	timbotfixture.Write(t, root, filepath.Join(rel, "inputs-prod.json"),
		`{"config_generation": 1765000000000000, "config_digest": "ab12"}`)
	timbotfixture.Write(t, root, "secret-versions.json", `{"prod": {"runtime": "1", "keep": "1"}}`)
	return evidence.Inputs{
		Root:               root,
		CandidateDir:       filepath.Join(root, rel),
		SecretVersionsFile: filepath.Join(root, "secret-versions.json"),
		Preview:            []byte(previewFixture),
		Test: evidence.TestVerification{
			Revision: "timbot-test-timbot-00007-abc", RunID: 42, RunAttempt: 1, Result: "success",
		},
		Checks: timbotfixture.Checks(),
		Today:  timbotfixture.Today,
	}
}

func golden(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// The goldens were written by Timbot's own platformcontract package at
// tfager/timbot@20dbf3d, so that stored promotion records stay valid.
func TestOutputsMatchTimbotByteForByte(t *testing.T) {
	t.Parallel()

	in := candidate(t)
	resolved := timbotfixture.Read(t, in.CandidateDir, "platform.resolved.yaml")
	if resolved != golden(t, "resolved.yaml") {
		t.Error("resolved binding differs from the golden")
	}
	record, err := evidence.Build(in)
	if err != nil {
		t.Fatal(err)
	}
	data, digest, err := evidence.Encode(record)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != golden(t, "evidence.json") || digest+"\n" != golden(t, "evidence.digest") {
		t.Errorf("evidence record differs from the golden:\n%s", data)
	}
}

func TestBuildEvidenceBindsTheCandidate(t *testing.T) {
	in := candidate(t)
	e, err := evidence.Build(in)
	if err != nil {
		t.Fatal(err)
	}
	artifacts := timbotfixture.Artifacts()
	if e.SourceCommit != timbotfixture.Commit || e.Application != "timbot" || e.WorkloadContract != 1 {
		t.Errorf("identity = %s %s %d", e.Application, e.SourceCommit, e.WorkloadContract)
	}
	if e.Repository != "europe-north1-docker.pkg.dev/gcp-infra-tfager/timbot" {
		t.Errorf("repository = %s", e.Repository)
	}
	for id, a := range artifacts {
		if e.Components[id] != (evidence.Component{Digest: a.Digest, Attestation: a.Attestation}) {
			t.Errorf("component %s = %+v", id, e.Components[id])
		}
	}
	if len(e.Exceptions) == 0 || e.SecretVersions["runtime"] != "1" || e.Configuration.Digest != "ab12" {
		t.Errorf("exceptions %v, secret versions %v, configuration %+v", e.Exceptions, e.SecretVersions, e.Configuration)
	}
	if len(e.ProductionPreview.Steps) != 2 {
		t.Errorf("preview steps = %v", e.ProductionPreview.Steps)
	}
}

func TestEvidenceRoundTripAndApprovedDigest(t *testing.T) {
	in := candidate(t)
	e, err := evidence.Build(in)
	if err != nil {
		t.Fatal(err)
	}
	data, digest, err := evidence.Encode(e)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := evidence.Decode(data, digest)
	if err != nil {
		t.Fatal(err)
	}
	if m := e.Mismatches(decoded); len(m) != 0 {
		t.Errorf("round trip changed %v", m)
	}

	altered := strings.Replace(string(data), `"runtime": "1"`, `"runtime": "2"`, 1)
	if _, err := evidence.Decode([]byte(altered), digest); err == nil {
		t.Error("an altered record was accepted under the approved digest")
	}

	failed := e
	failed.Test.Result = "failure"
	data, digest, _ = evidence.Encode(failed)
	if _, err := evidence.Decode(data, digest); err == nil {
		t.Error("a record without successful test verification was accepted")
	}
}

func TestMismatchesDetectsEveryAlteredInput(t *testing.T) {
	in := candidate(t)
	approved, err := evidence.Build(in)
	if err != nil {
		t.Fatal(err)
	}
	clone := func() evidence.Record {
		data, _, _ := evidence.Encode(approved)
		var e evidence.Record
		if err := json.Unmarshal(data, &e); err != nil {
			t.Fatal(err)
		}
		return e
	}
	alterations := map[string]func(*evidence.Record){
		"components": func(e *evidence.Record) {
			e.Components["keep-mcp"] = evidence.Component{Digest: "sha256:" + strings.Repeat("9", 64), Attestation: "x"}
		},
		"source_commit":      func(e *evidence.Record) { e.SourceCommit = strings.Repeat("1", 40) },
		"configuration":      func(e *evidence.Record) { e.Configuration.Generation++ },
		"secret_versions":    func(e *evidence.Record) { e.SecretVersions["keep"] = "2" },
		"production_preview": func(e *evidence.Record) { e.ProductionPreview.SHA256 = "00" },
		"exceptions":         func(e *evidence.Record) { e.Exceptions = e.Exceptions[1:] },
		"binding_sha256":     func(e *evidence.Record) { e.BindingSHA256 = "00" },
	}
	for field, alter := range alterations {
		rebuilt := clone()
		alter(&rebuilt)
		if m := approved.Mismatches(rebuilt); !slices.Equal(m, []string{field}) {
			t.Errorf("altering %s: mismatches = %v", field, m)
		}
	}
	rebuilt := clone()
	rebuilt.Test = evidence.TestVerification{}
	if m := approved.Mismatches(rebuilt); len(m) != 0 {
		t.Errorf("test verification is not reconstructed, yet mismatches = %v", m)
	}
}
