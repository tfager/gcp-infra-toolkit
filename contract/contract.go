// Package contract validates an application's platform binding, runtime
// configuration and API specification against the platform workload contract.
// Everything application-specific comes from the binding and from Checks.
package contract

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/tfager/gcp-infra-toolkit/jsondoc"
)

const (
	// BindingPath is the repository-relative platform binding.
	BindingPath = "platform.yaml"
	// EnvironmentToken is expanded in configuration.source for each environment.
	EnvironmentToken = "{environment}"
)

// platformSchema is a copy of tfager/gcp-infra's schemas/platform-v2.schema.json;
// gcp-infra's lint checks that the pinned toolkit release carries the same bytes.
//
//go:embed platform-v2.schema.json
var platformSchema []byte

// RequiredDocuments must exist for every application.
var RequiredDocuments = []string{"README.md", "docs/architecture.md", "docs/infra.md"}

var (
	// defaultKeyDeclaration matches a Python SECRET_KEYS tuple.
	defaultKeyDeclaration = regexp.MustCompile(`(?m)^SECRET_KEYS = \(([^)]*)\)`)
	quotedKeyPattern      = regexp.MustCompile(`["']([A-Z][A-Z0-9_]*)["']`)
	zeroDigestPattern     = regexp.MustCompile(`(^|[^0-9a-f])0{40}(0{24})?($|[^0-9a-f])`)
	datePattern           = regexp.MustCompile(`\b\d{4}-\d{2}-\d{2}\b`)
)

// SecretKeySource is the file that declares the secret keys a component's image
// accepts.
type SecretKeySource struct {
	File string
	// Pattern delimits the declaration within File; the quoted upper-case
	// strings in its matches are the keys. Nil means a Python SECRET_KEYS tuple.
	Pattern *regexp.Regexp
}

// ParseSecretKeySource parses "<component>=<file>[:<pattern>]".
func ParseSecretKeySource(value string) (string, SecretKeySource, error) {
	component, rest, found := strings.Cut(value, "=")
	file, expression, hasPattern := strings.Cut(rest, ":")
	if !found || component == "" || file == "" {
		return "", SecretKeySource{}, fmt.Errorf("%q is not <component>=<file>[:<pattern>]", value)
	}
	source := SecretKeySource{File: file}
	if hasPattern {
		pattern, err := regexp.Compile(expression)
		if err != nil {
			return "", SecretKeySource{}, fmt.Errorf("secret key pattern %q: %w", expression, err)
		}
		source.Pattern = pattern
	}
	return component, source, nil
}

// Checks are the application-specific inputs of a verification.
type Checks struct {
	// SecretKeys maps a component ID to the source of its accepted keys.
	SecretKeys map[string]SecretKeySource
	// NoConfig lists sidecars that must not receive the configuration.
	NoConfig []string
	// OpenAPI is the repository-relative API document, if the application has one.
	OpenAPI string
	// Routes, with OpenAPI, are the routes the workload serves. The document's
	// paths must equal them in every environment. A route is a literal path, or
	// "config.<setting>" to read it from that environment's configuration,
	// falling back to the configuration schema's default.
	Routes []string
}

// Options controls one verification run.
type Options struct {
	// Root is the repository root; relative paths resolve against it.
	Root string
	// Binding overrides BindingPath, for example with a CI-resolved candidate binding.
	Binding string
	// Resolved rejects placeholder artifact values.
	Resolved bool
	// Today is used for exception expiry; zero means the current date.
	Today time.Time
	Checks
}

// Report summarizes a successful verification.
type Report struct {
	Application string
	Schema      int
	Workloads   []WorkloadReport
	Exceptions  []Exception
	Placeholder bool
}

// WorkloadReport describes one workload and its components.
type WorkloadReport struct {
	ID         string
	Profile    string
	Contract   int
	Components []string
}

// Binding is the subset of platform.yaml that semantic checks need. The JSON
// schema validates the complete document.
type Binding struct {
	Schema           int                    `yaml:"schema"`
	Application      string                 `yaml:"application"`
	PlatformManifest string                 `yaml:"platform_manifest"`
	Environments     map[string]Environment `yaml:"environments"`
	Workloads        []Workload             `yaml:"workloads"`
	Exceptions       []Exception            `yaml:"exceptions"`
}

// EnvironmentNames returns the declared environments, sorted.
func (b Binding) EnvironmentNames() []string {
	names := make([]string, 0, len(b.Environments))
	for name := range b.Environments {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// ComponentIDs returns every workload and sidecar ID in declaration order.
func (b Binding) ComponentIDs() []string {
	var ids []string
	for _, workload := range b.Workloads {
		ids = append(ids, workload.ID)
		for _, sidecar := range workload.Sidecars {
			ids = append(ids, sidecar.ID)
		}
	}
	return ids
}

// Environment is one declared placement.
type Environment struct {
	GCPProject string `yaml:"gcp_project"`
	Region     string `yaml:"region"`
}

// Workload is one declared workload.
type Workload struct {
	ID            string        `yaml:"id"`
	Contract      int           `yaml:"contract"`
	Profile       string        `yaml:"profile"`
	Artifact      Artifact      `yaml:"artifact"`
	Configuration Configuration `yaml:"configuration"`
	Sidecars      []Sidecar     `yaml:"sidecars"`
}

// Artifact identifies one immutable component artifact.
type Artifact struct {
	Digest       string `yaml:"digest"`
	SourceCommit string `yaml:"source_commit"`
	SBOM         string `yaml:"sbom"`
	Provenance   string `yaml:"provenance"`
}

// Configuration declares a workload's configuration and secrets.
type Configuration struct {
	Source        string   `yaml:"source"`
	Schema        string   `yaml:"schema"`
	SecretBundles []string `yaml:"secret_bundles"`
	SecretKeys    []string `yaml:"secret_keys"`
}

// Sidecar is a subordinate component.
type Sidecar struct {
	ID            string   `yaml:"id"`
	Artifact      Artifact `yaml:"artifact"`
	Config        bool     `yaml:"config"`
	SecretBundles []string `yaml:"secret_bundles"`
	SecretKeys    []string `yaml:"secret_keys"`
}

// Exception is a recorded contract deviation.
type Exception struct {
	Constraint    string `yaml:"constraint"`
	Consequence   string `yaml:"consequence"`
	Owner         string `yaml:"owner"`
	ReviewTrigger string `yaml:"review_trigger"`
}

// Verify validates the binding, every environment's configuration, and the API
// specification. It returns all problems found, joined.
func Verify(opts Options) (Report, error) {
	if opts.Today.IsZero() {
		opts.Today = time.Now()
	}
	bindingPath := opts.Binding
	if bindingPath == "" {
		bindingPath = BindingPath
	}

	binding, err := LoadBinding(opts.Root, bindingPath)
	if err != nil {
		return Report{}, err
	}

	var problems []error
	add := func(format string, args ...any) { problems = append(problems, fmt.Errorf(format, args...)) }

	if want := binding.Application + "/v1"; binding.PlatformManifest != want {
		add("platform_manifest is %q, want %q", binding.PlatformManifest, want)
	}

	report := Report{Application: binding.Application, Schema: binding.Schema, Exceptions: binding.Exceptions}
	componentIDs := map[string]bool{}
	for _, workload := range binding.Workloads {
		if componentIDs[workload.ID] {
			add("component ID %q is duplicated", workload.ID)
		}
		componentIDs[workload.ID] = true
		components := []string{workload.ID}
		artifacts := []Artifact{workload.Artifact}
		problems = append(problems, verifySecretKeys(opts, workload.ID, workload.Configuration.SecretKeys)...)

		for _, sidecar := range workload.Sidecars {
			if componentIDs[sidecar.ID] {
				add("component ID %q is duplicated", sidecar.ID)
			}
			componentIDs[sidecar.ID] = true
			components = append(components, sidecar.ID)
			artifacts = append(artifacts, sidecar.Artifact)
			for _, bundle := range sidecar.SecretBundles {
				if slices.Contains(workload.Configuration.SecretBundles, bundle) {
					add("sidecar %q shares secret bundle %q with workload %q", sidecar.ID, bundle, workload.ID)
				}
			}
			for _, key := range sidecar.SecretKeys {
				if slices.Contains(workload.Configuration.SecretKeys, key) {
					add("sidecar %q shares secret key %q with workload %q", sidecar.ID, key, workload.ID)
				}
			}
			if sidecar.Config && slices.Contains(opts.NoConfig, sidecar.ID) {
				add("sidecar %q must not receive the workload's configuration", sidecar.ID)
			}
			problems = append(problems, verifySecretKeys(opts, sidecar.ID, sidecar.SecretKeys)...)
		}

		for _, artifact := range artifacts {
			if hasPlaceholder(artifact) {
				report.Placeholder = true
				if opts.Resolved {
					add("workload %q has placeholder artifact values in a resolved binding", workload.ID)
					break
				}
			}
		}

		problems = append(problems, verifyConfiguration(opts.Root, binding, workload)...)
		report.Workloads = append(report.Workloads, WorkloadReport{
			ID: workload.ID, Profile: workload.Profile, Contract: workload.Contract, Components: components,
		})
	}

	// A check naming an undeclared component would otherwise pass silently.
	named := slices.Clone(opts.NoConfig)
	for component := range opts.SecretKeys {
		named = append(named, component)
	}
	slices.Sort(named)
	for _, component := range slices.Compact(named) {
		if !componentIDs[component] {
			add("a check names component %q, which the binding does not declare", component)
		}
	}

	problems = append(problems, verifyExceptions(binding.Exceptions, opts.Today)...)
	if opts.OpenAPI != "" {
		problems = append(problems, verifyAPISpec(opts, binding)...)
	} else if len(opts.Routes) > 0 {
		add("routes need an OpenAPI document")
	}
	for _, document := range RequiredDocuments {
		if _, err := os.Stat(filepath.Join(opts.Root, document)); err != nil {
			add("required document %s is missing", document)
		}
	}

	return report, errors.Join(problems...)
}

// LoadBinding parses a binding and validates it against the platform schema.
func LoadBinding(root, path string) (Binding, error) {
	raw, err := os.ReadFile(filepath.Join(root, path))
	if err != nil {
		return Binding{}, fmt.Errorf("reading binding: %w", err)
	}

	var document any
	if err := yaml.Unmarshal(raw, &document); err != nil {
		return Binding{}, fmt.Errorf("parsing binding %s: %w", path, err)
	}
	asJSON, err := json.Marshal(document)
	if err != nil {
		return Binding{}, fmt.Errorf("binding %s is not JSON-compatible: %w", path, err)
	}
	schema, err := jsondoc.CompileSchema("platform-v2.schema.json", platformSchema)
	if err != nil {
		return Binding{}, err
	}
	if err := schema.Validate(asJSON); err != nil {
		return Binding{}, fmt.Errorf("binding %s does not match the platform schema: %w", path, err)
	}

	var binding Binding
	if err := yaml.Unmarshal(raw, &binding); err != nil {
		return Binding{}, fmt.Errorf("decoding binding %s: %w", path, err)
	}
	return binding, nil
}

// CanonicalConfig validates a configuration document against its schema and
// returns it in canonical form (see jsondoc.Canonicalize).
func CanonicalConfig(root, schemaPath, configPath string) ([]byte, error) {
	raw, err := os.ReadFile(filepath.Join(root, configPath))
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", configPath, err)
	}
	canonical, err := jsondoc.Canonicalize(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", configPath, err)
	}
	rawSchema, err := os.ReadFile(filepath.Join(root, schemaPath))
	if err != nil {
		return nil, fmt.Errorf("reading schema: %w", err)
	}
	schema, err := jsondoc.CompileSchema(filepath.ToSlash(schemaPath), rawSchema)
	if err != nil {
		return nil, err
	}
	if err := schema.Validate(canonical); err != nil {
		return nil, fmt.Errorf("%s does not match %s: %w", configPath, schemaPath, err)
	}
	return canonical, nil
}

func hasPlaceholder(artifact Artifact) bool {
	for _, value := range []string{artifact.Digest, artifact.SourceCommit, artifact.SBOM, artifact.Provenance} {
		if zeroDigestPattern.MatchString(value) {
			return true
		}
	}
	return false
}

// ConfigPath returns the repository-relative configuration document for env.
func ConfigPath(source, env string) string {
	return strings.ReplaceAll(source, EnvironmentToken, env)
}

// verifySecretKeys checks that a component's declared secret keys are exactly
// those its source accepts.
func verifySecretKeys(opts Options, component string, declared []string) []error {
	source, found := opts.SecretKeys[component]
	if !found {
		return nil
	}
	raw, err := os.ReadFile(filepath.Join(opts.Root, source.File))
	if err != nil {
		return []error{fmt.Errorf("component %q: %w", component, err)}
	}
	pattern := source.Pattern
	if pattern == nil {
		pattern = defaultKeyDeclaration
	}
	declarations := pattern.FindAll(raw, -1)
	var accepted []string
	for _, declaration := range declarations {
		for _, key := range quotedKeyPattern.FindAllSubmatch(declaration, -1) {
			accepted = append(accepted, string(key[1]))
		}
	}
	if len(accepted) == 0 {
		return []error{fmt.Errorf("component %q: %s declares no secret keys matching %s", component, source.File, pattern)}
	}
	missing, extra := difference(accepted, declared), difference(declared, accepted)
	if len(missing)+len(extra) == 0 {
		return nil
	}
	return []error{fmt.Errorf("component %q secret_keys differ from %s: missing %v, extra %v",
		component, source.File, missing, extra)}
}

// difference returns the sorted members of a that are not in b.
func difference(a, b []string) []string {
	var result []string
	for _, value := range a {
		if !slices.Contains(b, value) {
			result = append(result, value)
		}
	}
	slices.Sort(result)
	return slices.Compact(result)
}

func verifyConfiguration(root string, binding Binding, workload Workload) []error {
	var problems []error
	add := func(format string, args ...any) { problems = append(problems, fmt.Errorf(format, args...)) }

	configuration := workload.Configuration
	if !strings.Contains(configuration.Source, EnvironmentToken) && len(binding.Environments) > 1 {
		add("workload %q configuration.source must contain %s", workload.ID, EnvironmentToken)
	}
	properties, err := schemaProperties(root, configuration.Schema)
	if err != nil {
		return append(problems, fmt.Errorf("workload %q: %w", workload.ID, err))
	}
	secretKeys := slices.Clone(configuration.SecretKeys)
	for _, sidecar := range workload.Sidecars {
		secretKeys = append(secretKeys, sidecar.SecretKeys...)
	}
	for _, key := range secretKeys {
		if _, found := properties[strings.ToLower(key)]; found {
			add("configuration schema %s declares secret key %s as a setting", configuration.Schema, key)
		}
	}

	for _, env := range binding.EnvironmentNames() {
		placement := binding.Environments[env]
		path := ConfigPath(configuration.Source, env)
		canonical, err := CanonicalConfig(root, configuration.Schema, path)
		if err != nil {
			add("workload %q %s configuration: %w", workload.ID, env, err)
			continue
		}
		var settings map[string]any
		if err := json.Unmarshal(canonical, &settings); err != nil {
			add("workload %q %s configuration: %w", workload.ID, env, err)
			continue
		}
		for _, check := range []struct{ setting, want string }{
			{"gcp_project", placement.GCPProject},
			{"gcp_region", placement.Region},
		} {
			if got, found := settings[check.setting]; found && got != check.want {
				add("%s sets %s %q, but platform.yaml places %s with %q", path, check.setting, got, env, check.want)
			}
		}
	}
	return problems
}

type schemaProperty struct {
	Default any `json:"default"`
}

// schemaProperties returns the schema's top-level properties by lower-case name.
func schemaProperties(root, schemaPath string) (map[string]schemaProperty, error) {
	raw, err := os.ReadFile(filepath.Join(root, schemaPath))
	if err != nil {
		return nil, fmt.Errorf("reading configuration schema: %w", err)
	}
	var schema struct {
		Properties map[string]schemaProperty `json:"properties"`
	}
	if err := json.Unmarshal(raw, &schema); err != nil {
		return nil, fmt.Errorf("parsing configuration schema %s: %w", schemaPath, err)
	}
	properties := make(map[string]schemaProperty, len(schema.Properties))
	for name, property := range schema.Properties {
		properties[strings.ToLower(name)] = property
	}
	return properties, nil
}

func verifyExceptions(exceptions []Exception, today time.Time) []error {
	var problems []error
	day := today.Format(time.DateOnly)
	for index, exception := range exceptions {
		name, _, _ := strings.Cut(exception.Constraint, ": ")
		label := fmt.Sprintf("exception %d (%s)", index+1, name)
		dates := datePattern.FindAllString(exception.ReviewTrigger, -1)
		if len(dates) == 0 {
			problems = append(problems, fmt.Errorf("%s has no review date (YYYY-MM-DD) in review_trigger", label))
			continue
		}
		for _, date := range dates {
			if _, err := time.Parse(time.DateOnly, date); err != nil {
				problems = append(problems, fmt.Errorf("%s has invalid review date %s", label, date))
			} else if date < day {
				problems = append(problems, fmt.Errorf("%s expired on %s", label, date))
			}
		}
	}
	return problems
}
