// Package delivery implements the platform CLI's candidate, deployment,
// evidence storage and digest publication commands on docker, gcloud, pulumi,
// git and gh.
package delivery

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/tfager/gcp-infra-toolkit/contract"
	"github.com/tfager/gcp-infra-toolkit/internal/run"
)

// DefaultManifestBucket holds the platform manifests written by gcp-infra.
const DefaultManifestBucket = "gcp-infra-tfager-platform-manifests-100284610647"

var (
	commitPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)
	digestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// UsageError is a mistake in how a command was invoked.
type UsageError struct{ Err error }

func (e UsageError) Error() string { return e.Err.Error() }

// Usagef returns a UsageError.
func Usagef(format string, args ...any) error {
	return UsageError{fmt.Errorf(format, args...)}
}

// Image is how one component is built.
type Image struct {
	ID         string
	Dockerfile string
	Context    string
}

// ParseImage parses "<id>=<Dockerfile>:<context>".
func ParseImage(value string) (Image, error) {
	id, rest, found := strings.Cut(value, "=")
	dockerfile, buildContext, pair := strings.Cut(rest, ":")
	if !found || !pair || id == "" || dockerfile == "" || buildContext == "" {
		return Image{}, fmt.Errorf("%q is not <id>=<Dockerfile>:<context>", value)
	}
	return Image{ID: id, Dockerfile: dockerfile, Context: buildContext}, nil
}

// Delivery runs commands for one application repository.
type Delivery struct {
	Root           string
	Runner         run.Runner
	Stdout, Stderr io.Writer
	ManifestBucket string
	Checks         contract.Checks
	// Components builds each declared component; Extra builds test-only images
	// that are pushed and recorded but are not platform.yaml components.
	Components []Image
	Extra      []Image
	// InfraDir is the thin stack's directory; empty means infra/<app>-infra.
	InfraDir string
	// Getenv reads the environment; nil means os.Getenv.
	Getenv func(string) string
	// Today is used for exception expiry; zero means the current date.
	Today time.Time

	binding *contract.Binding
}

// Binding loads platform.yaml once.
func (d *Delivery) Binding() (contract.Binding, error) {
	if d.binding == nil {
		binding, err := contract.LoadBinding(d.Root, contract.BindingPath)
		if err != nil {
			return contract.Binding{}, err
		}
		d.binding = &binding
	}
	return *d.binding, nil
}

func (d *Delivery) requireEnv(env string) error {
	binding, err := d.Binding()
	if err != nil {
		return err
	}
	if _, found := binding.Environments[env]; !found {
		return Usagef("-env must be one of %v", binding.EnvironmentNames())
	}
	return nil
}

func (d *Delivery) logf(format string, args ...any) {
	fmt.Fprintf(d.Stderr, "platform: "+format+"\n", args...)
}

// output runs a tool in the repository and returns its standard output.
func (d *Delivery) output(ctx context.Context, name string, args ...string) ([]byte, error) {
	return run.Output(ctx, d.Runner, d.Stderr, run.Command{Name: name, Args: args, Dir: d.Root})
}

// stream runs a tool in the repository with its output on stderr.
func (d *Delivery) stream(ctx context.Context, name string, args ...string) error {
	command := run.Command{Name: name, Args: args, Dir: d.Root, Stdout: d.Stderr, Stderr: d.Stderr}
	if err := d.Runner.Run(ctx, command); err != nil {
		return fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return nil
}

func (d *Delivery) head(ctx context.Context) (string, error) {
	out, err := d.output(ctx, "git", "rev-parse", "HEAD")
	if err != nil {
		return "", err
	}
	commit := strings.TrimSpace(string(out))
	if !commitPattern.MatchString(commit) {
		return "", fmt.Errorf("git returned %q, not a commit", commit)
	}
	return commit, nil
}

// candidateDir is relative to the repository root.
func candidateDir(commit string) string {
	return filepath.Join("bin", "candidate", commit)
}

func (d *Delivery) path(parts ...string) string {
	return filepath.Join(append([]string{d.Root}, parts...)...)
}

// Manifest is the part of the platform manifest the commands read.
type Manifest struct {
	Application        string                `json:"application"`
	ArtifactRepository string                `json:"artifact_repository"`
	Environments       []ManifestEnvironment `json:"environments"`
}

// ManifestEnvironment is one environment's platform resources.
type ManifestEnvironment struct {
	Name                string `json:"name"`
	GCPProject          string `json:"gcp_project"`
	Region              string `json:"region"`
	ConfigurationBucket string `json:"configuration_bucket"`
	PulumiBackendURL    string `json:"pulumi_backend_url"`
	KMSKey              string `json:"kms_key"`
}

// manifest reads the application's published manifest, returning it and its
// bytes.
func (d *Delivery) manifest(ctx context.Context) (Manifest, []byte, error) {
	binding, err := d.Binding()
	if err != nil {
		return Manifest{}, nil, err
	}
	bucket := d.ManifestBucket
	if bucket == "" {
		bucket = DefaultManifestBucket
	}
	object := fmt.Sprintf("gs://%s/%s/v1/manifest.json", bucket, binding.Application)
	raw, err := d.output(ctx, "gcloud", "storage", "cat", object)
	if err != nil {
		return Manifest{}, nil, fmt.Errorf("reading platform manifest: %w", err)
	}
	var manifest Manifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return Manifest{}, nil, fmt.Errorf("parsing platform manifest %s: %w", object, err)
	}
	if manifest.Application != binding.Application {
		return Manifest{}, nil, fmt.Errorf("manifest %s is for application %q", object, manifest.Application)
	}
	return manifest, raw, nil
}

func (m Manifest) environment(name string) (ManifestEnvironment, error) {
	for _, candidate := range m.Environments {
		if candidate.Name == name {
			return candidate, nil
		}
	}
	return ManifestEnvironment{}, fmt.Errorf("the platform manifest has no environment %q", name)
}

// candidateManifest saves the manifest into a candidate directory.
func (d *Delivery) candidateManifest(ctx context.Context, dir string) (Manifest, error) {
	manifest, raw, err := d.manifest(ctx)
	if err != nil {
		return Manifest{}, err
	}
	if manifest.ArtifactRepository == "" {
		return Manifest{}, errors.New("manifest has no artifact_repository")
	}
	if err := os.MkdirAll(d.path(dir), 0o755); err != nil {
		return Manifest{}, err
	}
	return manifest, os.WriteFile(d.path(dir, "manifest.json"), raw, 0o644)
}

func writeJSON(path string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

func readJSON(path string, into any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, into); err != nil {
		return fmt.Errorf("parsing %s: %w", path, err)
	}
	return nil
}
