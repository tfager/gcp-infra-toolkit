package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// DefaultSecretsPath is where the platform mounts Timbot's secret bundle.
const DefaultSecretsPath = "/platform/secrets/secrets.env"

// Secret keys Timbot accepts. platform.yaml declares the same list.
const (
	EnvToken                = "TELEGRAM_BOT_TOKEN"
	EnvWebhookSecret        = "WEBHOOK_SECRET"
	EnvKnowledgeGitHubToken = "TIMBOT_KNOWLEDGE_GITHUB_TOKEN"
)

// SecretKeys lists every secret key Timbot accepts, in declaration order.
var SecretKeys = []string{EnvToken, EnvWebhookSecret, EnvKnowledgeGitHubToken}

var (
	secretKeyPattern     = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)
	webhookSecretPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,256}$`)
)

// Secrets holds resolved secret values. It never formats its values.
type Secrets struct {
	values map[string]string
	source string
}

// LoadSecrets resolves every declared key: a same-named environment variable
// wins when present (local development only), otherwise the bundle at path. A
// missing bundle file is an empty bundle; Require reports keys that stay unset.
func LoadSecrets(path string, lookupEnv func(string) (string, bool)) (Secrets, error) {
	bundle := map[string]string{}
	raw, err := os.ReadFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return Secrets{}, fmt.Errorf("reading secret bundle: %w", err)
	default:
		bundle, err = ParseBundle(raw)
		if err != nil {
			return Secrets{}, fmt.Errorf("secret bundle %s: %w", path, err)
		}
	}
	for key := range bundle {
		if !slices.Contains(SecretKeys, key) {
			return Secrets{}, fmt.Errorf("secret bundle %s: undeclared key %s", path, key)
		}
	}
	for _, key := range SecretKeys {
		if value, found := lookupEnv(key); found {
			bundle[key] = value
		}
	}
	return Secrets{values: bundle, source: path}, nil
}

// ParseBundle parses the platform secret bundle grammar: blank lines, full-line
// "#" comments, and KEY=value lines whose value is everything after the first
// "=". Nothing is quoted, escaped, interpolated, or exported.
func ParseBundle(raw []byte) (map[string]string, error) {
	if !utf8.Valid(raw) {
		return nil, errors.New("not valid UTF-8")
	}
	text := strings.TrimSuffix(string(raw), "\n")
	values := map[string]string{}
	if text == "" {
		return values, nil
	}
	for index, line := range strings.Split(text, "\n") {
		number := index + 1
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.ContainsAny(line, "\x00\r") {
			return nil, fmt.Errorf("line %d contains NUL or a carriage return", number)
		}
		key, value, found := strings.Cut(line, "=")
		if !found || !secretKeyPattern.MatchString(key) {
			return nil, fmt.Errorf("line %d is not KEY=value with a key matching %s", number, secretKeyPattern)
		}
		if _, duplicate := values[key]; duplicate {
			return nil, fmt.Errorf("line %d repeats key %s", number, key)
		}
		values[key] = value
	}
	return values, nil
}

// Require returns a declared secret, failing when it is unset or empty.
func (s Secrets) Require(key string) (string, error) {
	if !slices.Contains(SecretKeys, key) {
		return "", fmt.Errorf("secret %s is not declared", key)
	}
	if value := s.values[key]; value != "" {
		return value, nil
	}
	return "", fmt.Errorf("secret %s is not set in %s or the environment", key, s.source)
}

// Webhook returns the Telegram bot token and webhook secret token.
func (s Secrets) Webhook() (token, webhookSecret string, err error) {
	token, tokenErr := s.Require(EnvToken)
	webhookSecret, secretErr := s.Require(EnvWebhookSecret)
	if secretErr == nil && !webhookSecretPattern.MatchString(webhookSecret) {
		secretErr = fmt.Errorf("secret %s must be 1-256 characters of A-Z, a-z, 0-9, _ and -", EnvWebhookSecret)
	}
	if err := errors.Join(tokenErr, secretErr); err != nil {
		return "", "", err
	}
	return token, webhookSecret, nil
}

// Redact returns err with every non-empty secret value replaced. Client
// libraries embed request URLs in errors, and the Telegram API URL contains
// the bot token.
func Redact(err error, values ...string) error {
	if err == nil {
		return nil
	}
	message := err.Error()
	redacted := message
	for _, value := range values {
		if value != "" {
			redacted = strings.ReplaceAll(redacted, value, "[REDACTED]")
		}
	}
	if redacted == message {
		return err
	}
	return errors.New(redacted)
}

// GoString keeps secret values out of %#v formatting.
func (s Secrets) GoString() string { return "config.Secrets{…}" }

// String keeps secret values out of %v formatting.
func (s Secrets) String() string { return "config.Secrets{…}" }
