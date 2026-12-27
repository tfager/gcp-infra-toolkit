package delivery

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/tfager/gcp-infra-toolkit/evidence"
)

// Promotion evidence lives in the production configuration bucket, where the
// production deployment identity may create objects but never overwrite or
// delete them, under its content digest.
func (d *Delivery) evidenceObject(ctx context.Context, digest string) (string, error) {
	if !digestPattern.MatchString(digest) {
		return "", Usagef("-digest must be sha256:<64 hex>")
	}
	binding, err := d.Binding()
	if err != nil {
		return "", err
	}
	manifest, _, err := d.manifest(ctx)
	if err != nil {
		return "", err
	}
	prod, err := manifest.environment("prod")
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("gs://%s/%s/evidence/%s.json",
		prod.ConfigurationBucket, binding.Application, strings.Replace(digest, ":", "-", 1)), nil
}

func sha256Digest(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// StoreEvidence writes a record, write-once.
func (d *Delivery) StoreEvidence(ctx context.Context, file, digest string) error {
	data, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	if got := sha256Digest(data); got != digest {
		return fmt.Errorf("%s has digest %s, not %s", file, got, digest)
	}
	object, err := d.evidenceObject(ctx, digest)
	if err != nil {
		return err
	}
	// gcloud runs in the repository root.
	if file, err = filepath.Abs(file); err != nil {
		return err
	}
	// The precondition refuses to overwrite an existing object.
	if err := d.stream(ctx, "gcloud", "storage", "cp", "--if-generation-match=0",
		"--content-type=application/json", file, object); err != nil {
		return err
	}
	d.logf("stored %s", object)
	return nil
}

// FetchEvidence reads an approved record and checks its digest.
func (d *Delivery) FetchEvidence(ctx context.Context, digest, file string) error {
	object, err := d.evidenceObject(ctx, digest)
	if err != nil {
		return err
	}
	data, err := d.output(ctx, "gcloud", "storage", "cat", object)
	if err != nil {
		return err
	}
	if _, err := evidence.Decode(data, digest); err != nil {
		return err
	}
	return os.WriteFile(file, data, 0o600)
}

// PublishDigests records the images deployed to env for the scheduled Trivy
// scan. <APP>_DEPLOYED_DIGESTS keeps each environment's images, and
// TRIVY_IMAGE_DIGESTS is their newline-separated union.
func (d *Delivery) PublishDigests(ctx context.Context, env string) error {
	if err := d.requireEnv(env); err != nil {
		return err
	}
	binding, err := d.Binding()
	if err != nil {
		return err
	}
	deployed := d.path("bin", "deploy", env)
	var manifest Manifest
	if err := readJSON(deployed+"/manifest.json", &manifest); err != nil {
		return fmt.Errorf("no deployed candidate in bin/deploy/%s: %w", env, err)
	}
	ids := binding.ComponentIDs()
	// Test-only images run only in test.
	if env == "test" {
		for _, image := range d.Extra {
			ids = append(ids, image.ID)
		}
	}
	images := make([]string, 0, len(ids))
	for _, id := range ids {
		var component evidence.Component
		if err := readJSON(deployed+"/"+id+".json", &component); err != nil {
			return err
		}
		if !digestPattern.MatchString(component.Digest) {
			return fmt.Errorf("%s is not pinned by digest", id)
		}
		images = append(images, manifest.ArtifactRepository+"/"+id+"@"+component.Digest)
	}

	variable := strings.ToUpper(strings.ReplaceAll(binding.Application, "-", "_")) + "_DEPLOYED_DIGESTS"
	// Listing distinguishes an absent variable from a failed read, which must
	// not erase the other environment's entries.
	raw, err := d.output(ctx, "gh", "variable", "list", "--json", "name,value")
	if err != nil {
		return err
	}
	var variables []struct{ Name, Value string }
	if err := json.Unmarshal(raw, &variables); err != nil {
		return fmt.Errorf("parsing repository variables: %w", err)
	}
	current := map[string][]string{}
	for _, candidate := range variables {
		if candidate.Name == variable {
			if err := json.Unmarshal([]byte(candidate.Value), &current); err != nil {
				return fmt.Errorf("parsing %s: %w", variable, err)
			}
		}
	}
	current[env] = images
	var union []string
	for _, entries := range current {
		union = append(union, entries...)
	}
	slices.Sort(union)
	union = slices.Compact(union)
	encoded, err := json.Marshal(current)
	if err != nil {
		return err
	}
	for _, update := range [][2]string{{variable, string(encoded)}, {"TRIVY_IMAGE_DIGESTS", strings.Join(union, "\n")}} {
		if err := d.stream(ctx, "gh", "variable", "set", update[0], "--body", update[1]); err != nil {
			return err
		}
	}
	d.logf("%s now scans:\n  %s", env, strings.Join(images, "\n  "))
	return nil
}
