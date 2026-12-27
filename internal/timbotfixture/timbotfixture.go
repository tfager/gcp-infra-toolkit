// Package timbotfixture copies the Timbot-derived fixture repository that the
// toolkit's tests run against.
package timbotfixture

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/tfager/gcp-infra-toolkit/contract"
)

// Commit is the source commit of the fixture candidate.
const Commit = "5a27ed0c1b2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f"

// Today is a date on which every fixture exception is current.
var Today = time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)

// Checks are the flags Timbot passes, as data.
func Checks() contract.Checks {
	return contract.Checks{
		SecretKeys: map[string]contract.SecretKeySource{
			"timbot":   {File: "internal/config/secrets.go", Pattern: regexp.MustCompile(`(?s)\nconst \(\n\tEnv.*?\n\)`)},
			"keep-mcp": {File: "keep-mcp/launch.py"},
		},
		NoConfig: []string{"keep-mcp"},
		OpenAPI:  "api/openapi.yaml",
		Routes: []string{
			"/webhook", "config.notification_dispatch_path", "config.notification_reconcile_path",
		},
	}
}

// Artifacts are the fixture candidate's built components.
func Artifacts() map[string]contract.ResolvedArtifact {
	const repository = "europe-north1-docker.pkg.dev/gcp-infra-tfager/timbot/"
	return map[string]contract.ResolvedArtifact{
		"timbot": {
			Digest:      "sha256:1f3a5c7e9b2d4f6a8c0e1b3d5f7a9c2e4b6d8f0a1c3e5b7d9f2a4c6e8b0d1f3a",
			Attestation: "sha256:2a4c6e8b0d1f3a5c7e9b2d4f6a8c0e1b3d5f7a9c2e4b6d8f0a1c3e5b7d9f2a4c",
			Repository:  repository + "timbot",
		},
		"keep-mcp": {
			Digest:      "sha256:3b5d7f9a2c4e6b8d0f1a3c5e7b9d2f4a6c8e0b1d3f5a7c9e2b4d6f8a0c1e3b5d",
			Attestation: "sha256:4c6e8b0d1f3a5c7e9b2d4f6a8c0e1b3d5f7a9c2e4b6d8f0a1c3e5b7d9f2a4c6e",
			Repository:  repository + "keep-mcp",
		},
	}
}

// Copy returns a temporary copy of the fixture repository.
func Copy(t testing.TB) string {
	t.Helper()
	_, here, _, _ := runtime.Caller(0)
	source := filepath.Join(filepath.Dir(here), "..", "..", "contract", "testdata", "timbot")
	root := t.TempDir()
	if err := os.CopyFS(root, os.DirFS(source)); err != nil && err != fs.ErrExist {
		t.Fatal(err)
	}
	return root
}

// Write writes a repository file, creating its directory.
func Write(t testing.TB, root, file, contents string) {
	t.Helper()
	path := filepath.Join(root, file)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(contents), 0o644); err != nil {
		t.Fatal(err)
	}
}

// Read returns a repository file.
func Read(t testing.TB, root, file string) string {
	t.Helper()
	contents, err := os.ReadFile(filepath.Join(root, file))
	if err != nil {
		t.Fatal(err)
	}
	return string(contents)
}

// Replace replaces every occurrence of old, which must be present.
func Replace(t testing.TB, root, file, old, replacement string) {
	t.Helper()
	contents := Read(t, root, file)
	if !strings.Contains(contents, old) {
		t.Fatalf("%s does not contain %q", file, old)
	}
	Write(t, root, file, strings.ReplaceAll(contents, old, replacement))
}
