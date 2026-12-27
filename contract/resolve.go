package contract

import (
	"bytes"
	"fmt"
	"regexp"
	"slices"

	"gopkg.in/yaml.v3"
)

// ResolvedArtifact is one component's built evidence.
type ResolvedArtifact struct {
	// Digest is the pushed OCI image index digest that Cloud Run deploys.
	Digest string
	// Attestation is the digest of the index's attestation manifest, which
	// carries the SBOM and the provenance.
	Attestation string
	// Repository is the image repository, without tag or digest.
	Repository string
}

// IndexMediaType is the media type of a pushed multi-manifest image index.
const IndexMediaType = "application/vnd.oci.image.index.v1+json"

var (
	commitPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)
	digestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// Resolve returns the binding with every component's placeholder artifact
// replaced by its built evidence and the source commit. Comments and layout
// are preserved. Every component must be resolved, and no unknown one given.
func Resolve(binding []byte, commit string, artifacts map[string]ResolvedArtifact) ([]byte, error) {
	if !commitPattern.MatchString(commit) {
		return nil, fmt.Errorf("commit %q is not a 40-character hex SHA", commit)
	}
	for id, artifact := range artifacts {
		if !digestPattern.MatchString(artifact.Digest) || !digestPattern.MatchString(artifact.Attestation) {
			return nil, fmt.Errorf("component %q: digest and attestation must be sha256:<64 hex>", id)
		}
		if artifact.Repository == "" {
			return nil, fmt.Errorf("component %q: repository is required", id)
		}
	}

	var document yaml.Node
	if err := yaml.Unmarshal(binding, &document); err != nil {
		return nil, fmt.Errorf("parsing binding: %w", err)
	}
	if len(document.Content) != 1 {
		return nil, fmt.Errorf("binding is not one YAML document")
	}
	var resolved []string
	for _, workload := range sequence(mapping(document.Content[0], "workloads")) {
		components := []*yaml.Node{workload}
		components = append(components, sequence(mapping(workload, "sidecars"))...)
		for _, component := range components {
			id := scalar(mapping(component, "id"))
			artifact, found := artifacts[id]
			if !found {
				return nil, fmt.Errorf("no built artifact given for component %q", id)
			}
			node := mapping(component, "artifact")
			if node == nil {
				return nil, fmt.Errorf("component %q has no artifact", id)
			}
			attestation := "oci://" + artifact.Repository + "@" + artifact.Attestation
			for key, value := range map[string]string{
				"digest": artifact.Digest, "source_commit": commit, "media_type": IndexMediaType,
				"sbom": attestation, "provenance": attestation,
			} {
				field := mapping(node, key)
				if field == nil {
					return nil, fmt.Errorf("component %q artifact has no %s", id, key)
				}
				field.Value, field.Style = value, 0
				if key == "source_commit" {
					field.Style = yaml.DoubleQuotedStyle
				}
			}
			resolved = append(resolved, id)
		}
	}
	for id := range artifacts {
		if !slices.Contains(resolved, id) {
			return nil, fmt.Errorf("component %q is not declared in the binding", id)
		}
	}

	var out bytes.Buffer
	encoder := yaml.NewEncoder(&out)
	encoder.SetIndent(2)
	if err := encoder.Encode(&document); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func mapping(node *yaml.Node, key string) *yaml.Node {
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}
	for index := 0; index+1 < len(node.Content); index += 2 {
		if node.Content[index].Value == key {
			return node.Content[index+1]
		}
	}
	return nil
}

func sequence(node *yaml.Node) []*yaml.Node {
	if node == nil || node.Kind != yaml.SequenceNode {
		return nil
	}
	return node.Content
}

func scalar(node *yaml.Node) string {
	if node == nil {
		return ""
	}
	return node.Value
}
