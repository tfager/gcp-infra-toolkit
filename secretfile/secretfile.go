// Package secretfile reads a mounted platform secret bundle. The bundle is
// KEY=value data: nothing is quoted, escaped, interpolated or executed. Errors
// and formatted output never contain secret values.
package secretfile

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

var keyPattern = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)

// Options declares what a workload accepts from its bundle.
type Options struct {
	// Keys lists every secret key the workload declares in platform.yaml.
	Keys []string
	// LookupEnv, when set, lets an environment variable named after a declared
	// key override the bundle. Set it only for local development.
	LookupEnv func(string) (string, bool)
}

// Secrets holds resolved secret values.
type Secrets struct {
	keys   []string
	source string
	// A function, so that fmt can print only an address when Secrets sits in
	// an unexported field, where it cannot call Format.
	values func() map[string]string
}

// Load reads the bundle at path. A missing file is an empty bundle; Require
// reports keys that stay unset.
func Load(path string, options Options) (Secrets, error) {
	values := map[string]string{}
	raw, err := os.ReadFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return Secrets{}, fmt.Errorf("reading secret bundle: %w", err)
	default:
		values, err = Parse(raw)
		if err != nil {
			return Secrets{}, fmt.Errorf("secret bundle %s: %w", path, err)
		}
	}
	for key := range values {
		if !slices.Contains(options.Keys, key) {
			return Secrets{}, fmt.Errorf("secret bundle %s: undeclared key %s", path, key)
		}
	}
	if options.LookupEnv != nil {
		for _, key := range options.Keys {
			if value, found := options.LookupEnv(key); found {
				values[key] = value
			}
		}
	}
	return Secrets{keys: slices.Clone(options.Keys), source: path, values: func() map[string]string { return values }}, nil
}

// Parse parses the bundle grammar: blank lines, full-line "#" comments, and
// KEY=value lines whose value is everything after the first "=".
func Parse(raw []byte) (map[string]string, error) {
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
		if !found || !keyPattern.MatchString(key) {
			return nil, fmt.Errorf("line %d is not KEY=value with a key matching %s", number, keyPattern)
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
	if !slices.Contains(s.keys, key) {
		return "", fmt.Errorf("secret %s is not declared", key)
	}
	if value := s.values()[key]; value != "" {
		return value, nil
	}
	return "", fmt.Errorf("secret %s is not set in %s or the environment", key, s.source)
}

// Redact returns err with every loaded secret value replaced. Client libraries
// can embed request URLs, and therefore credentials, in errors.
func (s Secrets) Redact(err error) error {
	if s.values == nil {
		return err
	}
	var values []string
	for _, value := range s.values() {
		values = append(values, value)
	}
	return Redact(err, values...)
}

// Format keeps secret values out of every fmt verb.
func (s Secrets) Format(state fmt.State, _ rune) {
	_, _ = state.Write([]byte("secretfile.Secrets{…}"))
}

// Redact returns err with every non-empty value replaced. An err that contains
// none of them is returned unchanged; otherwise the wrapped chain is dropped,
// because it would still carry the value.
func Redact(err error, values ...string) error {
	if err == nil {
		return nil
	}
	// Longest first, so a value containing another is replaced whole.
	ordered := slices.Clone(values)
	slices.SortFunc(ordered, func(a, b string) int { return len(b) - len(a) })
	message := err.Error()
	redacted := message
	for _, value := range ordered {
		if value != "" {
			redacted = strings.ReplaceAll(redacted, value, "[REDACTED]")
		}
	}
	if redacted == message {
		return err
	}
	return errors.New(redacted)
}
