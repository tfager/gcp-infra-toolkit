package secretfile

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var declared = Options{Keys: []string{"API_TOKEN", "DB_PASSWORD"}}

func write(t *testing.T, contents string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "secrets.env")
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func envOf(values map[string]string) func(string) (string, bool) {
	return func(key string) (string, bool) {
		value, found := values[key]
		return value, found
	}
}

func TestParseTakesShellSyntaxLiterally(t *testing.T) {
	t.Parallel()

	got, err := Parse([]byte("# comment\n\nA=123:abc=def\n" +
		"B=\"$(id)\" `id` ${HOME} # not a comment\nC=export X=y\nD=\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"A": "123:abc=def",
		"B": "\"$(id)\" `id` ${HOME} # not a comment",
		"C": "export X=y",
		"D": "",
	}
	if !maps.Equal(got, want) {
		t.Fatalf("Parse() = %q, want %q", got, want)
	}
}

func TestLoadRejectsBadBundlesWithoutEchoingValues(t *testing.T) {
	t.Parallel()

	for name, raw := range map[string]string{
		"export prefix":    "export API_TOKEN=v4lue\n",
		"lowercase key":    "api_token=v4lue\n",
		"leading digit":    "1KEY=v4lue\n",
		"no equals":        "API_TOKEN\n",
		"space before key": " API_TOKEN=v4lue\n",
		"space in key":     "API_TOKEN =v4lue\n",
		"duplicate key":    "API_TOKEN=v4lue\nAPI_TOKEN=v4lue\n",
		"CRLF":             "API_TOKEN=v4lue\r\n",
		"NUL":              "API_TOKEN=v4\x00lue\n",
		"invalid UTF-8":    "API_TOKEN=v4lue\xff\n",
		"whitespace line":  "API_TOKEN=v4lue\n  \n",
		"undeclared key":   "OTHER_KEY=v4lue\n",
	} {
		_, err := Load(write(t, raw), declared)
		if err == nil {
			t.Errorf("%s: Load() accepted %q", name, raw)
		} else if strings.Contains(err.Error(), "v4") {
			t.Errorf("%s: error %q echoes a value", name, err)
		}
	}
	_, err := Load(write(t, "OTHER_KEY=v4lue\n"), declared)
	if err == nil || !strings.Contains(err.Error(), "OTHER_KEY") {
		t.Errorf("Load() error = %v, want the undeclared key named", err)
	}
	if _, err := Load(t.TempDir(), declared); err == nil {
		t.Error("Load() accepted an unreadable bundle")
	}
}

func TestEnvironmentOverrideIsOptIn(t *testing.T) {
	t.Parallel()

	path := write(t, "API_TOKEN=from-file\n")
	t.Run("off", func(t *testing.T) {
		secrets, err := Load(path, declared)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := secrets.Require("API_TOKEN"); err != nil || got != "from-file" {
			t.Fatalf("Require() = %q, %v", got, err)
		}
	})
	t.Run("on", func(t *testing.T) {
		options := declared
		options.LookupEnv = envOf(map[string]string{"API_TOKEN": "from-env", "UNRELATED": "x"})
		secrets, err := Load(path, options)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := secrets.Require("API_TOKEN"); err != nil || got != "from-env" {
			t.Fatalf("Require() = %q, %v", got, err)
		}
		if _, err := secrets.Require("DB_PASSWORD"); err == nil {
			t.Fatal("Require() accepted an unset key")
		}
		if _, err := secrets.Require("UNRELATED"); err == nil {
			t.Fatal("Require() accepted an undeclared key")
		}
	})
}

func TestMissingBundleIsEmpty(t *testing.T) {
	t.Parallel()

	secrets, err := Load(filepath.Join(t.TempDir(), "absent"), declared)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := secrets.Require("API_TOKEN"); err == nil {
		t.Fatal("Require() accepted an unset key")
	}
}

func TestSecretsNeverFormatValues(t *testing.T) {
	t.Parallel()

	secrets, err := Load(write(t, "API_TOKEN=s3cr3t\n"), declared)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []any{secrets, &secrets, struct{ s Secrets }{secrets}, []Secrets{secrets}} {
		for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q", "%d"} {
			if out := fmt.Sprintf(format, value); strings.Contains(out, "s3cr3t") ||
				strings.Contains(out, "733363723374") {
				t.Errorf("%s leaks: %s", format, out)
			}
		}
	}
	wrapped := fmt.Errorf("request failed: %w", errors.New("GET /bots3cr3t/send: EOF"))
	got := secrets.Redact(wrapped)
	if strings.Contains(got.Error(), "s3cr3t") || !strings.Contains(got.Error(), "bot[REDACTED]/send") {
		t.Fatalf("Redact() = %v", got)
	}
	plain := errors.New("no secrets here")
	if secrets.Redact(plain) != plain || secrets.Redact(nil) != nil {
		t.Fatal("Redact() changed an error without secrets")
	}
}
