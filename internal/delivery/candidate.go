package delivery

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strings"

	"github.com/tfager/gcp-infra-toolkit/contract"
	"github.com/tfager/gcp-infra-toolkit/evidence"
)

// images returns every image to build, after checking that Components matches
// the binding exactly.
func (d *Delivery) images() ([]Image, error) {
	binding, err := d.Binding()
	if err != nil {
		return nil, err
	}
	declared := binding.ComponentIDs()
	var given []string
	for _, image := range d.Components {
		if !slices.Contains(declared, image.ID) {
			return nil, Usagef("-component %s is not declared in the binding; use -extra-image", image.ID)
		}
		if slices.Contains(given, image.ID) {
			return nil, Usagef("component %s given twice", image.ID)
		}
		given = append(given, image.ID)
	}
	for _, id := range declared {
		if !slices.Contains(given, id) {
			return nil, Usagef("no -component given for %s", id)
		}
	}
	for _, image := range d.Extra {
		if slices.Contains(declared, image.ID) || slices.Contains(given, image.ID) {
			return nil, Usagef("-extra-image %s is already a component", image.ID)
		}
		given = append(given, image.ID)
	}
	return append(slices.Clone(d.Components), d.Extra...), nil
}

// attestation returns the digest of the one attestation manifest of an image
// index in the registry.
func (d *Delivery) attestation(ctx context.Context, reference string) (string, error) {
	raw, err := d.output(ctx, "docker", "buildx", "imagetools", "inspect", "--raw", reference)
	if err != nil {
		return "", err
	}
	var index struct {
		Manifests []struct {
			Digest      string            `json:"digest"`
			Annotations map[string]string `json:"annotations"`
		} `json:"manifests"`
	}
	if err := json.Unmarshal(raw, &index); err != nil {
		return "", fmt.Errorf("parsing the index of %s: %w", reference, err)
	}
	var found []string
	for _, manifest := range index.Manifests {
		if manifest.Annotations["vnd.docker.reference.type"] == "attestation-manifest" {
			found = append(found, manifest.Digest)
		}
	}
	if len(found) != 1 {
		return "", fmt.Errorf("%s has %d attestation manifests, want exactly one", reference, len(found))
	}
	return found[0], nil
}

// Candidate builds, pushes and records every image from one clean commit and
// writes the resolved binding.
func (d *Delivery) Candidate(ctx context.Context) error {
	images, err := d.images()
	if err != nil {
		return err
	}
	binding, err := d.Binding()
	if err != nil {
		return err
	}
	status, err := d.output(ctx, "git", "status", "--porcelain")
	if err != nil {
		return err
	}
	if len(bytes.TrimSpace(status)) != 0 {
		return errors.New("the working tree has uncommitted changes; a candidate is one commit")
	}
	commit, err := d.head(ctx)
	if err != nil {
		return err
	}
	// Fail before building anything if the draft binding is not valid.
	if _, err := contract.Verify(contract.Options{Root: d.Root, Today: d.Today, Checks: d.Checks}); err != nil {
		return err
	}
	dir := candidateDir(commit)
	manifest, err := d.candidateManifest(ctx, dir)
	if err != nil {
		return err
	}

	builder := binding.Application + "-attest"
	if _, err := d.output(ctx, "docker", "buildx", "inspect", builder); err != nil {
		if err := d.stream(ctx, "docker", "buildx", "create", "--name", builder, "--driver", "docker-container"); err != nil {
			return err
		}
	}
	for _, image := range images {
		repository := manifest.ArtifactRepository + "/" + image.ID
		d.logf("building %s:%s", repository, commit)
		metadata := dir + "/" + image.ID + ".metadata.json"
		if err := d.stream(ctx, "docker", "buildx", "build", "--builder", builder, "--platform", "linux/amd64",
			"--sbom=true", "--provenance=mode=max", "--push", "--metadata-file", metadata,
			"-t", repository+":"+commit, "-f", image.Dockerfile, image.Context); err != nil {
			return err
		}
		var built struct {
			Digest string `json:"containerimage.digest"`
		}
		if err := readJSON(d.path(metadata), &built); err != nil {
			return err
		}
		if !digestPattern.MatchString(built.Digest) {
			return fmt.Errorf("%s: build reported digest %q", image.ID, built.Digest)
		}
		attestation, err := d.attestation(ctx, repository+"@"+built.Digest)
		if err != nil {
			return err
		}
		record := evidence.Component{Digest: built.Digest, Attestation: attestation}
		if err := writeJSON(d.path(dir, image.ID+".json"), record); err != nil {
			return err
		}
	}

	if err := d.writeResolved(manifest, commit); err != nil {
		return err
	}
	if err := d.checkRecord(manifest, commit); err != nil {
		return err
	}
	d.logf("candidate %s resolved in %s", commit, dir)
	return nil
}

// resolved returns the committed binding resolved with the candidate's records.
func (d *Delivery) resolved(manifest Manifest, commit string) ([]byte, error) {
	binding, err := d.Binding()
	if err != nil {
		return nil, err
	}
	built := map[string]contract.ResolvedArtifact{}
	for _, id := range binding.ComponentIDs() {
		var component evidence.Component
		if err := readJSON(d.path(candidateDir(commit), id+".json"), &component); err != nil {
			return nil, err
		}
		built[id] = contract.ResolvedArtifact{
			Digest: component.Digest, Attestation: component.Attestation,
			Repository: manifest.ArtifactRepository + "/" + id,
		}
	}
	draft, err := os.ReadFile(d.path(contract.BindingPath))
	if err != nil {
		return nil, err
	}
	return contract.Resolve(draft, commit, built)
}

func (d *Delivery) writeResolved(manifest Manifest, commit string) error {
	resolved, err := d.resolved(manifest, commit)
	if err != nil {
		return err
	}
	return os.WriteFile(d.path(candidateDir(commit), "platform.resolved.yaml"), resolved, 0o644)
}

// checkRecord fails unless the resolved binding is exactly what the recorded
// digests, commit and repository produce, and passes resolved verification.
func (d *Delivery) checkRecord(manifest Manifest, commit string) error {
	path := candidateDir(commit) + "/platform.resolved.yaml"
	written, err := os.ReadFile(d.path(path))
	if err != nil {
		return err
	}
	want, err := d.resolved(manifest, commit)
	if err != nil {
		return err
	}
	if !bytes.Equal(want, written) {
		return fmt.Errorf("%s differs from the binding resolved from the candidate record for %s", path, commit)
	}
	_, err = contract.Verify(contract.Options{
		Root: d.Root, Binding: path, Resolved: true, Today: d.Today, Checks: d.Checks,
	})
	return err
}

// requireCandidate returns HEAD and its candidate directory, which must exist.
func (d *Delivery) requireCandidate(ctx context.Context) (string, string, error) {
	commit, err := d.head(ctx)
	if err != nil {
		return "", "", err
	}
	dir := candidateDir(commit)
	if _, err := os.Stat(d.path(dir, "platform.resolved.yaml")); err != nil {
		return "", "", fmt.Errorf("no candidate for %s; run platform candidate", commit)
	}
	return commit, dir, nil
}

// VerifyCandidate checks HEAD's candidate against its record and the registry.
func (d *Delivery) VerifyCandidate(ctx context.Context) error {
	commit, dir, err := d.requireCandidate(ctx)
	if err != nil {
		return err
	}
	manifest, err := d.candidateManifest(ctx, dir)
	if err != nil {
		return err
	}
	if err := d.checkRecord(manifest, commit); err != nil {
		return err
	}
	binding, err := d.Binding()
	if err != nil {
		return err
	}
	ids := binding.ComponentIDs()
	// An adopted candidate has no test-only images.
	for _, image := range d.Extra {
		if _, err := os.Stat(d.path(dir, image.ID+".json")); errors.Is(err, fs.ErrNotExist) {
			continue
		}
		ids = append(ids, image.ID)
	}
	for _, id := range ids {
		var recorded evidence.Component
		if err := readJSON(d.path(dir, id+".json"), &recorded); err != nil {
			return err
		}
		reference := manifest.ArtifactRepository + "/" + id + "@" + recorded.Digest
		found, err := d.attestation(ctx, reference)
		if err != nil {
			return err
		}
		if found != recorded.Attestation {
			return fmt.Errorf("%s in the registry carries attestation %s, not the recorded %s",
				reference, found, recorded.Attestation)
		}
	}
	d.logf("candidate %s matches its record and the registry", commit)
	return nil
}

// Adopt rebuilds HEAD's candidate directory from an approved evidence record,
// without building anything.
func (d *Delivery) Adopt(ctx context.Context, recordFile string) error {
	commit, err := d.head(ctx)
	if err != nil {
		return err
	}
	var record evidence.Record
	if err := readJSON(recordFile, &record); err != nil {
		return err
	}
	if record.SourceCommit != commit {
		return fmt.Errorf("the record is for %s, not the checked-out %s", record.SourceCommit, commit)
	}
	dir := candidateDir(commit)
	manifest, err := d.candidateManifest(ctx, dir)
	if err != nil {
		return err
	}
	if record.Repository != manifest.ArtifactRepository {
		return errors.New("the record's artifact repository is not the manifest's")
	}
	binding, err := d.Binding()
	if err != nil {
		return err
	}
	for _, id := range binding.ComponentIDs() {
		component, found := record.Components[id]
		if !found {
			return fmt.Errorf("the record has no component %s", id)
		}
		if err := writeJSON(d.path(dir, id+".json"), component); err != nil {
			return err
		}
	}
	if len(record.Components) != len(binding.ComponentIDs()) {
		return fmt.Errorf("the record has components the binding does not declare: %s",
			strings.Join(binding.ComponentIDs(), ", "))
	}
	if err := d.writeResolved(manifest, commit); err != nil {
		return err
	}
	return d.VerifyCandidate(ctx)
}
