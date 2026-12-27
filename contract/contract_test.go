package contract_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tfager/gcp-infra-toolkit/contract"
	"github.com/tfager/gcp-infra-toolkit/internal/timbotfixture"
)

func options(root string, resolved bool) contract.Options {
	return contract.Options{Root: root, Resolved: resolved, Today: timbotfixture.Today, Checks: timbotfixture.Checks()}
}

func TestVerifyAcceptsDraftBinding(t *testing.T) {
	t.Parallel()

	report, err := contract.Verify(options(timbotfixture.Copy(t), false))
	if err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
	if report.Application != "timbot" || len(report.Workloads) != 1 || !report.Placeholder {
		t.Fatalf("report = %+v", report)
	}
	if got := strings.Join(report.Workloads[0].Components, ","); got != "timbot,keep-mcp" {
		t.Fatalf("components = %s", got)
	}
}

func TestVerifyRejectsChecksForUndeclaredComponents(t *testing.T) {
	t.Parallel()

	opts := options(timbotfixture.Copy(t), false)
	opts.NoConfig = []string{"keepmcp"}
	if _, err := contract.Verify(opts); err == nil || !strings.Contains(err.Error(), `"keepmcp"`) {
		t.Fatalf("Verify() error = %v, want the unknown component named", err)
	}
}

func TestParseSecretKeySource(t *testing.T) {
	t.Parallel()

	component, source, err := contract.ParseSecretKeySource(`app=a/b.go:(?s)const \(.*?\)`)
	if err != nil || component != "app" || source.File != "a/b.go" || source.Pattern == nil {
		t.Fatalf("ParseSecretKeySource() = %q, %+v, %v", component, source, err)
	}
	for _, bad := range []string{"app", "=file", "app=", "app=file:("} {
		if _, _, err := contract.ParseSecretKeySource(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestVerifyRejectsInvalidRepositories(t *testing.T) {
	t.Parallel()

	resolvedDigest := "sha256:" + strings.Repeat("a", 64)
	tests := []struct {
		name     string
		resolved bool
		mutate   func(t *testing.T, root string)
		wantErr  string
	}{
		{
			name: "binding fails platform schema",
			mutate: func(t *testing.T, root string) {
				timbotfixture.Replace(t, root, contract.BindingPath, "profile: http-service", "profile: daemon")
			},
			wantErr: "does not match the platform schema",
		},
		{
			name: "unknown binding field",
			mutate: func(t *testing.T, root string) {
				timbotfixture.Replace(t, root, contract.BindingPath, "apis: []", "apis: []\n    owner: me")
			},
			wantErr: "does not match the platform schema",
		},
		{
			name: "manifest names another application",
			mutate: func(t *testing.T, root string) {
				timbotfixture.Replace(t, root, contract.BindingPath, "timbot/v1", "other/v1")
			},
			wantErr: `platform_manifest is "other/v1"`,
		},
		{
			name: "secret keys drift from the executable",
			mutate: func(t *testing.T, root string) {
				timbotfixture.Replace(t, root, contract.BindingPath, "        - TIMBOT_KNOWLEDGE_GITHUB_TOKEN\n", "")
			},
			wantErr: "missing [TIMBOT_KNOWLEDGE_GITHUB_TOKEN], extra []",
		},
		{
			name: "sidecar secret keys drift from its launcher",
			mutate: func(t *testing.T, root string) {
				timbotfixture.Replace(t, root, "keep-mcp/launch.py",
					`SECRET_KEYS = ("GOOGLE_EMAIL", "GOOGLE_MASTER_TOKEN")`,
					`SECRET_KEYS = ("GOOGLE_EMAIL", "GOOGLE_MASTER_TOKEN", "TELEGRAM_BOT_TOKEN")`)
			},
			wantErr: "missing [TELEGRAM_BOT_TOKEN], extra []",
		},
		{
			name: "sidecar receives Timbot's configuration",
			mutate: func(t *testing.T, root string) {
				timbotfixture.Replace(t, root, contract.BindingPath, "        config: false\n", "        config: true\n")
			},
			wantErr: `sidecar "keep-mcp" must not receive the workload's configuration`,
		},
		{
			name: "sidecar shares Timbot's secret bundle",
			mutate: func(t *testing.T, root string) {
				timbotfixture.Replace(t, root, contract.BindingPath, "          - keep\n", "          - runtime\n")
			},
			wantErr: `sidecar "keep-mcp" shares secret bundle "runtime"`,
		},
		{
			name:     "placeholder in resolved binding",
			resolved: true,
			mutate:   func(t *testing.T, root string) {},
			wantErr:  "placeholder artifact values",
		},
		{
			name:     "one placeholder left in resolved binding",
			resolved: true,
			mutate: func(t *testing.T, root string) {
				// Resolve only the primary digest; the sidecar keeps placeholders.
				contents, _ := os.ReadFile(filepath.Join(root, contract.BindingPath))
				resolved := strings.Replace(string(contents), "sha256:"+strings.Repeat("0", 64), resolvedDigest, 1)
				timbotfixture.Write(t, root, contract.BindingPath, resolved)
			},
			wantErr: "placeholder artifact values",
		},
		{
			name: "sidecar shares the runtime bundle",
			mutate: func(t *testing.T, root string) {
				timbotfixture.Replace(t, root, contract.BindingPath, "secret_bundles:\n          - keep", "secret_bundles:\n          - runtime")
			},
			wantErr: `sidecar "keep-mcp" shares secret bundle "runtime"`,
		},
		{
			name: "source without environment token",
			mutate: func(t *testing.T, root string) {
				timbotfixture.Replace(t, root, contract.BindingPath, "config/{environment}.json", "config/test.json")
			},
			wantErr: "must contain {environment}",
		},
		{
			name: "configuration missing required field",
			mutate: func(t *testing.T, root string) {
				timbotfixture.Replace(t, root, "config/test.json", `"bot_name": "Timbot test",`, "")
			},
			wantErr: "config/test.json does not match config/schema.json",
		},
		{
			name: "configuration contains a secret",
			mutate: func(t *testing.T, root string) {
				timbotfixture.Replace(t, root, "config/prod.json", `"bot_name"`, `"telegram_bot_token": "x", "bot_name"`)
			},
			wantErr: "config/prod.json does not match",
		},
		{
			name: "configuration schema declares a secret key",
			mutate: func(t *testing.T, root string) {
				secretProperty := `"webhook_secret": { "type": "string" }, "bot_name": {`
				timbotfixture.Replace(t, root, "config/schema.json", `"bot_name": {`, secretProperty)
			},
			wantErr: "declares secret key WEBHOOK_SECRET",
		},
		{
			name:    "configuration file missing",
			mutate:  func(t *testing.T, root string) { os.Remove(filepath.Join(root, "config/prod.json")) },
			wantErr: "reading config/prod.json",
		},
		{
			name: "configuration with duplicate key",
			mutate: func(t *testing.T, root string) {
				timbotfixture.Replace(t, root, "config/test.json", `"bot_name"`, `"bot_name": "a", "bot_name"`)
			},
			wantErr: "duplicate key $.bot_name",
		},
		{
			name: "configuration placed in another project",
			mutate: func(t *testing.T, root string) {
				timbotfixture.Replace(t, root, "config/test.json", "common-test-514113", "timbot-491609")
			},
			wantErr: "but platform.yaml places test",
		},
		{
			name: "incomplete knowledge settings",
			mutate: func(t *testing.T, root string) {
				timbotfixture.Replace(t, root, "config/prod.json", `"knowledge_repository_name": "wiki",`, "")
			},
			wantErr: "config/prod.json does not match",
		},
		{
			name: "expired exception",
			mutate: func(t *testing.T, root string) {
				timbotfixture.Replace(t, root, contract.BindingPath, "2027-03-01", "2026-12-01")
			},
			wantErr: "exception 1 (Workload contract, API contracts) expired on 2026-12-01",
		},
		{
			name: "exception without review date",
			mutate: func(t *testing.T, root string) {
				timbotfixture.Replace(t, root, contract.BindingPath, "Review by 2027-03-01, or relocate", "Relocate")
			},
			wantErr: "has no review date",
		},
		{
			name: "specification missing a route",
			mutate: func(t *testing.T, root string) {
				timbotfixture.Replace(t, root, "api/openapi.yaml", "  /internal/notify/reconcile:\n", "  /internal/notify/reconcile-old:\n")
			},
			wantErr: "differ from config/",
		},
		{
			name: "configuration moves a route",
			mutate: func(t *testing.T, root string) {
				timbotfixture.Replace(t, root, "config/prod.json", `"/internal/notify/dispatch"`, `"/internal/notify/send"`)
			},
			wantErr: "differ from config/prod.json routes",
		},
		{
			name: "operation without operationId",
			mutate: func(t *testing.T, root string) {
				timbotfixture.Replace(t, root, "api/openapi.yaml", "operationId: dispatchNotification", "summary2: x")
			},
			wantErr: "has no operationId",
		},
		{
			name:    "missing required document",
			mutate:  func(t *testing.T, root string) { os.Remove(filepath.Join(root, "docs/architecture.md")) },
			wantErr: "docs/architecture.md is missing",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			root := timbotfixture.Copy(t)
			tt.mutate(t, root)
			_, err := contract.Verify(options(root, tt.resolved))
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("Verify() error = %v, want %q", err, tt.wantErr)
			}
		})
	}
}

func TestCanonicalConfigIsStable(t *testing.T) {
	t.Parallel()

	root := timbotfixture.Copy(t)
	for _, env := range []string{"prod", "test"} {
		path := contract.ConfigPath("config/{environment}.json", env)
		first, err := contract.CanonicalConfig(root, "config/schema.json", filepath.ToSlash(path))
		if err != nil {
			t.Fatalf("%s: %v", env, err)
		}
		timbotfixture.Write(t, root, path, string(first))
		second, err := contract.CanonicalConfig(root, "config/schema.json", path)
		if err != nil || string(first) != string(second) {
			t.Fatalf("%s canonical form is not stable: %v", env, err)
		}
	}
}
