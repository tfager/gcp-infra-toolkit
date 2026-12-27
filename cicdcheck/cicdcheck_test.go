package cicdcheck_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tfager/gcp-infra-toolkit/cicdcheck"
)

// fixture copies Timbot's workflows.
func fixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if err := os.CopyFS(root, os.DirFS(filepath.Join("testdata", "timbot"))); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestTimbotWorkflowsPass(t *testing.T) {
	t.Parallel()

	cicdcheck.Run(t, fixture(t), cicdcheck.Options{})
}

func TestEachViolationFails(t *testing.T) {
	t.Parallel()

	const (
		pullRequest = ".github/workflows/pull-request.yml"
		delivery    = ".github/workflows/delivery.yml"
		promote     = ".github/workflows/promote.yml"
		action      = ".github/actions/platform-login/action.yml"
		checkout    = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"
	)
	for name, test := range map[string]struct{ file, old, new, want string }{
		"unpinned action":            {pullRequest, checkout, "actions/checkout@v4", `pull-request.yml: job verify step 1 (actions/checkout@v4): action "actions/checkout@v4" is not pinned`},
		"unpinned action in action":  {action, "google-github-actions/auth@", "google-github-actions/auth@v3 #", "is not pinned"},
		"checkout keeps credentials": {pullRequest, "persist-credentials: false", "persist-credentials: true", "persist-credentials"},
		"pull_request_target":        {pullRequest, "  pull_request:\n", "  pull_request_target:\n", "pull_request_target runs untrusted code"},
		"PR reads a secret":          {pullRequest, "run: make lint", "run: make lint ${{ secrets.TOKEN }}", `mentions "secrets."`},
		"PR mints a token":           {pullRequest, "  contents: read\n", "  contents: read\n  id-token: write\n", "grants write permissions"},
		"PR uses an environment":     {pullRequest, "    timeout-minutes: 20\n", "    timeout-minutes: 20\n    environment: test\n", "uses a deployment environment"},
		"PR without permissions":     {pullRequest, "permissions:\n  contents: read\n", "", "must declare read-only permissions"},
		"WIF without environment":    {delivery, "    environment: test # pushes", "    # pushes", "job candidate can mint a WIF token without"},
		"login for other environment": {delivery, "    environment: test # pushes", "    environment: prod # pushes",
			`logs in to test from GitHub environment "prod"`},
		"push deploys production": {delivery, "run: make platform-up ENV=test", "run: make platform-up ENV=prod", "outside the prod environment"},
		"promotion on push":       {promote, "on:\n", "on:\n  push:\n", "only trigger must be workflow_dispatch"},
		"owner not checked":       {promote, `$TRIGGERING_ACTOR == "$OWNER"`, `-n $TRIGGERING_ACTOR`, "actor other than the owner"},
		"actor spoofed":           {promote, "ACTOR: ${{ github.actor }}", "ACTOR: ${{ github.repository_owner }}", "actor other than the owner"},
		"promotion skips the check": {promote, "    needs: [evidence, test-still-verified]\n", "",
			"actor other than the owner"},
		"promotion runs after failure": {promote, "    needs: [evidence, test-still-verified]\n",
			"    needs: [evidence, test-still-verified]\n    if: always()\n", "actor other than the owner"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			root := fixture(t)
			path := filepath.Join(root, test.file)
			contents, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(contents), test.old) {
				t.Fatalf("%s does not contain %q", test.file, test.old)
			}
			if err := os.WriteFile(path, []byte(strings.Replace(string(contents), test.old, test.new, 1)), 0o644); err != nil {
				t.Fatal(err)
			}
			violations, err := cicdcheck.Check(root, cicdcheck.Options{})
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(strings.Join(violations, "\n"), test.want) {
				t.Fatalf("violations = %q, want one containing %q", violations, test.want)
			}
		})
	}
}
