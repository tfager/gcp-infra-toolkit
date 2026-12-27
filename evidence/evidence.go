// Package evidence creates and checks the content-addressed record a production
// promotion is approved against.
package evidence

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/tfager/gcp-infra-toolkit/contract"
)

var digestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// Schema is the version of the promotion evidence record format.
const Schema = 1

// Record is the immutable promotion evidence record: everything a
// production promotion is bound to. Its content digest is what the owner
// approves; a promotion reconstructs every bound field and refuses to run
// when any differs.
type Record struct {
	Schema       int    `json:"schema"`
	Application  string `json:"application"`
	SourceCommit string `json:"source_commit"`
	// Repository is the artifact repository; component images are
	// <repository>/<id>@<digest>.
	Repository string `json:"artifact_repository"`
	// Components maps each declared component to its image and attestation
	// (SBOM and provenance) digests.
	Components       map[string]Component `json:"components"`
	BindingSHA256    string               `json:"binding_sha256"`
	WorkloadContract int                  `json:"workload_contract"`
	Exceptions       []string             `json:"exceptions"`
	// Configuration and SecretVersions are the production inputs.
	Configuration  ConfigPin         `json:"configuration"`
	SecretVersions map[string]string `json:"secret_versions"`
	// Test records the candidate verification this record rests on. It is
	// produced by the test deployment, not reconstructed by the promotion.
	Test              TestVerification `json:"test"`
	ProductionPreview PlanSummary      `json:"production_preview"`
}

// Component is one built image.
type Component struct {
	Digest      string `json:"digest"`
	Attestation string `json:"attestation"`
}

// ConfigPin is a published configuration document's object pin.
type ConfigPin struct {
	Generation int64  `json:"generation"`
	Digest     string `json:"digest"`
}

// TestVerification identifies the successful test deployment and
// verification of the candidate.
type TestVerification struct {
	// Revision is the Cloud Run revision the verification ran against.
	Revision       string            `json:"revision"`
	Configuration  ConfigPin         `json:"configuration"`
	SecretVersions map[string]string `json:"secret_versions"`
	// Run is the delivery workflow run that deployed and verified it.
	RunID      int64  `json:"run_id"`
	RunAttempt int    `json:"run_attempt"`
	RunURL     string `json:"run_url"`
	Result     string `json:"result"`
}

// PlanSummary is the order-independent set of resource operations a Pulumi
// preview plans, without unchanged resources.
type PlanSummary struct {
	Steps  []string `json:"steps"`
	SHA256 string   `json:"sha256"`
}

// SummarizePreview reduces `pulumi preview --json` output to its planned
// operations, one "<op> <urn>" line each, sorted.
func SummarizePreview(preview []byte) (PlanSummary, error) {
	var doc struct {
		Steps []struct {
			Op  string `json:"op"`
			URN string `json:"urn"`
		} `json:"steps"`
	}
	if err := json.Unmarshal(preview, &doc); err != nil {
		return PlanSummary{}, fmt.Errorf("parsing pulumi preview JSON: %w", err)
	}
	if doc.Steps == nil {
		return PlanSummary{}, errors.New("pulumi preview JSON has no steps")
	}
	steps := []string{}
	for _, step := range doc.Steps {
		if step.Op == "" || step.URN == "" {
			return PlanSummary{}, errors.New("pulumi preview step without op or urn")
		}
		if step.Op != "same" {
			steps = append(steps, step.Op+" "+step.URN)
		}
	}
	slices.Sort(steps)
	sum := sha256.Sum256([]byte(strings.Join(steps, "\n")))
	return PlanSummary{Steps: steps, SHA256: hex.EncodeToString(sum[:])}, nil
}

// Encode returns the record's canonical bytes and their digest.
func Encode(e Record) ([]byte, string, error) {
	data, err := json.MarshalIndent(e, "", "  ")
	if err != nil {
		return nil, "", err
	}
	data = append(data, '\n')
	return data, contentDigest(data), nil
}

// Decode parses a record and checks that it has the approved digest.
func Decode(data []byte, digest string) (Record, error) {
	if got := contentDigest(data); got != digest {
		return Record{}, fmt.Errorf("evidence record digest is %s, not the approved %s", got, digest)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var e Record
	if err := decoder.Decode(&e); err != nil {
		return Record{}, fmt.Errorf("parsing evidence record: %w", err)
	}
	if e.Schema != Schema {
		return Record{}, fmt.Errorf("evidence schema %d is not %d", e.Schema, Schema)
	}
	if e.Test.Result != "success" || e.Test.Revision == "" || e.Test.RunID == 0 {
		return Record{}, errors.New("evidence record has no successful test verification")
	}
	return e, nil
}

func contentDigest(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Inputs locates what a record is built from.
type Inputs struct {
	// Root is the repository root.
	Root string
	// CandidateDir holds platform.resolved.yaml and inputs-prod.json.
	CandidateDir string
	// SecretVersionsFile maps stack -> bundle -> exact version.
	SecretVersionsFile string
	// Preview is the production `pulumi preview --json` output.
	Preview []byte
	Test    TestVerification
	// Checks are the application's contract verification inputs.
	Checks contract.Checks
	// Today is used for exception expiry; zero means the current date.
	Today time.Time
}

// Build assembles a record from a candidate directory, the committed
// production secret versions, and a production preview.
func Build(in Inputs) (Record, error) {
	resolved, err := os.ReadFile(filepath.Join(in.CandidateDir, "platform.resolved.yaml"))
	if err != nil {
		return Record{}, err
	}
	rel, err := filepath.Rel(in.Root, filepath.Join(in.CandidateDir, "platform.resolved.yaml"))
	if err != nil {
		return Record{}, err
	}
	report, err := contract.Verify(contract.Options{
		Root: in.Root, Binding: rel, Resolved: true, Today: in.Today, Checks: in.Checks,
	})
	if err != nil {
		return Record{}, err
	}
	binding, err := contract.LoadBinding(in.Root, rel)
	if err != nil {
		return Record{}, err
	}
	// The record binds one commit, one contract version and one production
	// configuration document.
	first := binding.Workloads[0]
	for _, workload := range binding.Workloads[1:] {
		if workload.Contract != first.Contract {
			return Record{}, fmt.Errorf("workloads %s and %s use different contract versions", first.ID, workload.ID)
		}
		if workload.Configuration.Source != first.Configuration.Source {
			return Record{}, fmt.Errorf("workloads %s and %s use different configuration documents", first.ID, workload.ID)
		}
	}
	e := Record{
		Schema:           Schema,
		Application:      binding.Application,
		SourceCommit:     first.Artifact.SourceCommit,
		Components:       map[string]Component{},
		BindingSHA256:    strings.TrimPrefix(contentDigest(resolved), "sha256:"),
		WorkloadContract: first.Contract,
		Exceptions:       []string{},
		Test:             in.Test,
	}
	add := func(id string, a contract.Artifact) error {
		repository, attestation, ok := splitOCIRef(a.SBOM, id)
		if !ok || a.Provenance != a.SBOM {
			return fmt.Errorf("component %s: unexpected SBOM/provenance reference %q", id, a.SBOM)
		}
		if e.Repository != "" && e.Repository != repository {
			return fmt.Errorf("component %s is in %s, not %s", id, repository, e.Repository)
		}
		if a.SourceCommit != e.SourceCommit {
			return fmt.Errorf("component %s was built from %s, not %s", id, a.SourceCommit, e.SourceCommit)
		}
		e.Repository = repository
		e.Components[id] = Component{Digest: a.Digest, Attestation: attestation}
		return nil
	}
	for _, workload := range binding.Workloads {
		if err := add(workload.ID, workload.Artifact); err != nil {
			return Record{}, err
		}
		for _, sidecar := range workload.Sidecars {
			if err := add(sidecar.ID, sidecar.Artifact); err != nil {
				return Record{}, err
			}
		}
	}
	for _, exception := range report.Exceptions {
		e.Exceptions = append(e.Exceptions, exception.Constraint)
	}
	slices.Sort(e.Exceptions)

	if e.Configuration, err = readConfigPin(filepath.Join(in.CandidateDir, "inputs-prod.json")); err != nil {
		return Record{}, err
	}
	var versions map[string]map[string]string
	if err := readJSONFile(in.SecretVersionsFile, &versions); err != nil {
		return Record{}, err
	}
	if e.SecretVersions = versions["prod"]; len(e.SecretVersions) == 0 {
		return Record{}, fmt.Errorf("%s has no prod versions", in.SecretVersionsFile)
	}
	if e.ProductionPreview, err = SummarizePreview(in.Preview); err != nil {
		return Record{}, err
	}
	return e, nil
}

// Mismatches lists every bound field in which a reconstructed record differs
// from the approved one. The test verification is not reconstructed.
func (e Record) Mismatches(rebuilt Record) []string {
	var out []string
	check := func(field string, same bool) {
		if !same {
			out = append(out, field)
		}
	}
	check("schema", e.Schema == rebuilt.Schema)
	check("application", e.Application == rebuilt.Application)
	check("source_commit", e.SourceCommit == rebuilt.SourceCommit)
	check("artifact_repository", e.Repository == rebuilt.Repository)
	check("components", maps.Equal(e.Components, rebuilt.Components))
	check("binding_sha256", e.BindingSHA256 == rebuilt.BindingSHA256)
	check("workload_contract", e.WorkloadContract == rebuilt.WorkloadContract)
	check("exceptions", slices.Equal(e.Exceptions, rebuilt.Exceptions))
	check("configuration", e.Configuration == rebuilt.Configuration)
	check("secret_versions", maps.Equal(e.SecretVersions, rebuilt.SecretVersions))
	check("production_preview", e.ProductionPreview.SHA256 == rebuilt.ProductionPreview.SHA256)
	return out
}

// splitOCIRef splits oci://<repository>/<id>@<digest>.
func splitOCIRef(ref, id string) (repository, digest string, ok bool) {
	rest, found := strings.CutPrefix(ref, "oci://")
	if !found {
		return "", "", false
	}
	image, digest, found := strings.Cut(rest, "@")
	if !found || !digestPattern.MatchString(digest) {
		return "", "", false
	}
	repository, found = strings.CutSuffix(image, "/"+id)
	return repository, digest, found
}

func readConfigPin(path string) (ConfigPin, error) {
	var inputs struct {
		ConfigGeneration int64  `json:"config_generation"`
		ConfigDigest     string `json:"config_digest"`
	}
	if err := readJSONFile(path, &inputs); err != nil {
		return ConfigPin{}, err
	}
	if inputs.ConfigGeneration == 0 || inputs.ConfigDigest == "" {
		return ConfigPin{}, fmt.Errorf("%s has no configuration pin", path)
	}
	return ConfigPin{Generation: inputs.ConfigGeneration, Digest: inputs.ConfigDigest}, nil
}

func readJSONFile(path string, into any) error {
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, into); err != nil {
		return fmt.Errorf("parsing %s: %w", path, err)
	}
	return nil
}
