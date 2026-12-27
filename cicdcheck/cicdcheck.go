// Package cicdcheck asserts the security boundaries of an application's GitHub
// Actions workflows. Call Run from a test in the application repository.
package cicdcheck

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

var (
	pinnedAction = regexp.MustCompile(`^[\w.-]+/[\w./-]+@[0-9a-f]{40}$`)
	pinnedDocker = regexp.MustCompile(`^docker://.+@sha256:[0-9a-f]{64}$`)
	// productionCommands are how the platform tooling changes production.
	productionCommands = []*regexp.Regexp{
		regexp.MustCompile(`\bup\s+prod\b`),
		regexp.MustCompile(`\bup\b[^\n]*\s-env[\s=]+prod\b`),
		regexp.MustCompile(`\bplatform-up\b[^\n]*\bENV=prod\b`),
		regexp.MustCompile(`\bCONFIRM=prod\b`),
		regexp.MustCompile(`\bpulumi\s+up\b[^\n]*\bprod\b`),
	}
	// ownerChecks must all appear in a step that authorizes a promotion.
	ownerChecks = []string{`$ACTOR == "$OWNER"`, `$TRIGGERING_ACTOR == "$OWNER"`, "refs/heads/main"}
	ownerEnv    = map[string]string{
		"ACTOR":            "${{ github.actor }}",
		"TRIGGERING_ACTOR": "${{ github.triggering_actor }}",
		"OWNER":            "${{ github.repository_owner }}",
	}
)

// trivyWorkflow is gcp-infra's reusable scan. Its WIF provider admits only this
// workflow, so a job calling it may mint a token without an environment.
const trivyWorkflow = "tfager/gcp-infra/.github/workflows/trivy.yml@"

// Options adds application-specific knowledge to the checks.
type Options struct {
	// ProductionCommands match further commands that change production.
	ProductionCommands []*regexp.Regexp
}

type step struct {
	Name string            `yaml:"name"`
	ID   string            `yaml:"id"`
	Uses string            `yaml:"uses"`
	With map[string]any    `yaml:"with"`
	Env  map[string]string `yaml:"env"`
	Run  string            `yaml:"run"`
}

type job struct {
	Needs       any    `yaml:"needs"`
	If          string `yaml:"if"`
	Environment any    `yaml:"environment"`
	Permissions any    `yaml:"permissions"`
	Uses        string `yaml:"uses"`
	Secrets     any    `yaml:"secrets"`
	Steps       []step `yaml:"steps"`
}

type workflow struct {
	On          any               `yaml:"on"`
	Permissions any               `yaml:"permissions"`
	Env         map[string]string `yaml:"env"`
	Jobs        map[string]job    `yaml:"jobs"`
}

// Run reports every violation in the repository at root as a test error.
func Run(t testing.TB, root string, options Options) {
	t.Helper()
	violations, err := Check(root, options)
	if err != nil {
		t.Fatal(err)
	}
	for _, violation := range violations {
		t.Error(violation)
	}
}

// Check returns the violations in root's workflows and local composite
// actions, each naming the file, job and step.
func Check(root string, options Options) ([]string, error) {
	var violations []string
	paths, err := filepath.Glob(filepath.Join(root, ".github", "workflows", "*.y*ml"))
	if err != nil {
		return nil, err
	}
	if len(paths) == 0 {
		return nil, fmt.Errorf("no workflows under %s", root)
	}
	for _, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		var w workflow
		if err := yaml.Unmarshal(raw, &w); err != nil {
			return nil, fmt.Errorf("parsing %s: %w", path, err)
		}
		checker := checker{file: filepath.Base(path), workflow: w, raw: string(raw), options: options}
		checker.check()
		violations = append(violations, checker.violations...)
	}
	actions, err := checkActions(root)
	if err != nil {
		return nil, err
	}
	return append(violations, actions...), nil
}

func checkActions(root string) ([]string, error) {
	var violations []string
	directory := filepath.Join(root, ".github", "actions")
	err := filepath.WalkDir(directory, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || (entry.Name() != "action.yml" && entry.Name() != "action.yaml") {
			return err
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var action struct {
			Runs struct {
				Steps []step `yaml:"steps"`
			} `yaml:"runs"`
		}
		if err := yaml.Unmarshal(raw, &action); err != nil {
			return fmt.Errorf("parsing %s: %w", path, err)
		}
		relative, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		for index, s := range action.Runs.Steps {
			if s.Uses != "" && !pinned(s.Uses) {
				violations = append(violations, fmt.Sprintf("%s: step %s: action %q is not pinned to a full commit SHA",
					relative, stepName(index, s), s.Uses))
			}
		}
		return nil
	})
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return violations, err
}

func pinned(uses string) bool {
	return strings.HasPrefix(uses, "./") || pinnedAction.MatchString(uses) || pinnedDocker.MatchString(uses)
}

func stepName(index int, s step) string {
	for _, name := range []string{s.Name, s.ID, s.Uses} {
		if name != "" {
			return fmt.Sprintf("%d (%s)", index+1, name)
		}
	}
	return fmt.Sprint(index + 1)
}

type checker struct {
	file       string
	workflow   workflow
	raw        string
	options    Options
	violations []string
}

func (c *checker) fail(format string, args ...any) {
	c.violations = append(c.violations, c.file+": "+fmt.Sprintf(format, args...))
}

func (c *checker) triggers() []string {
	switch on := c.workflow.On.(type) {
	case string:
		return []string{on}
	case []any:
		var names []string
		for _, name := range on {
			names = append(names, fmt.Sprint(name))
		}
		return names
	case map[string]any:
		names := make([]string, 0, len(on))
		for name := range on {
			names = append(names, name)
		}
		slices.Sort(names)
		return names
	}
	return nil
}

// writes returns the scopes a permissions value can write. An absent value
// inherits, so it writes nothing of its own.
func writes(permissions any) []string {
	switch value := permissions.(type) {
	case string:
		if value == "write-all" {
			return []string{"id-token", "contents"}
		}
	case map[string]any:
		var scopes []string
		for scope, level := range value {
			if level == "write" {
				scopes = append(scopes, scope)
			}
		}
		slices.Sort(scopes)
		return scopes
	}
	return nil
}

func environment(value any) string {
	switch environment := value.(type) {
	case string:
		return environment
	case map[string]any:
		name, _ := environment["name"].(string)
		return name
	}
	return ""
}

func needs(j job) []string {
	switch value := j.Needs.(type) {
	case string:
		return []string{value}
	case []any:
		var names []string
		for _, name := range value {
			names = append(names, fmt.Sprint(name))
		}
		return names
	}
	return nil
}

func (c *checker) check() {
	triggers := c.triggers()
	if slices.Contains(triggers, "pull_request_target") {
		c.fail("pull_request_target runs untrusted code with secrets")
	}
	if slices.Contains(writes(c.workflow.Permissions), "id-token") {
		c.fail("workflow-level id-token permission; grant it per job")
	}
	pullRequest := slices.Contains(triggers, "pull_request") || slices.Contains(triggers, "pull_request_target")
	if pullRequest {
		c.checkCredentialFree()
	}

	ids := make([]string, 0, len(c.workflow.Jobs))
	for id := range c.workflow.Jobs {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		c.checkJob(id, c.workflow.Jobs[id])
		c.checkProduction(id, triggers)
	}
}

func (c *checker) checkJob(id string, j job) {
	permissions := j.Permissions
	if permissions == nil {
		permissions = c.workflow.Permissions
	}
	mints := slices.Contains(writes(permissions), "id-token")
	name := environment(j.Environment)
	if mints && name == "" && !strings.HasPrefix(j.Uses, trivyWorkflow) {
		c.fail("job %s can mint a WIF token without a GitHub environment", id)
	}
	if j.Uses != "" && !pinned(j.Uses) {
		c.fail("job %s: reusable workflow %q is not pinned to a full commit SHA", id, j.Uses)
	}
	for index, s := range j.Steps {
		if s.Uses == "" {
			continue
		}
		if !pinned(s.Uses) {
			c.fail("job %s step %s: action %q is not pinned to a full commit SHA", id, stepName(index, s), s.Uses)
		}
		if strings.HasPrefix(s.Uses, "actions/checkout@") && s.With["persist-credentials"] != false {
			c.fail("job %s step %s: checkout must set persist-credentials: false", id, stepName(index, s))
		}
		// A login names the environment whose identity it takes.
		if requested, found := s.With["environment"]; found && strings.Contains(s.Uses, "platform-login") &&
			fmt.Sprint(requested) != name {
			c.fail("job %s step %s: logs in to %v from GitHub environment %q", id, stepName(index, s), requested, name)
		}
	}
}

// checkCredentialFree applies to workflows that run untrusted changes.
func (c *checker) checkCredentialFree() {
	if c.workflow.Permissions == nil {
		c.fail("a pull-request workflow must declare read-only permissions")
	}
	if scopes := writes(c.workflow.Permissions); len(scopes) > 0 {
		c.fail("pull-request workflow grants write permissions %v", scopes)
	}
	for id, j := range c.workflow.Jobs {
		if scopes := writes(j.Permissions); len(scopes) > 0 {
			c.fail("pull-request job %s grants write permissions %v", id, scopes)
		}
		if j.Environment != nil {
			c.fail("pull-request job %s uses a deployment environment", id)
		}
		if j.Secrets != nil {
			c.fail("pull-request job %s passes secrets", id)
		}
		for index, s := range j.Steps {
			if strings.HasPrefix(s.Uses, "google-github-actions/") || strings.Contains(s.Uses, "platform-login") {
				c.fail("pull-request job %s step %s signs in to the cloud", id, stepName(index, s))
			}
		}
	}
	// Comments may discuss what is forbidden.
	var document yaml.Node
	if err := yaml.Unmarshal([]byte(c.raw), &document); err != nil {
		c.fail("parsing: %v", err)
		return
	}
	var walk func(*yaml.Node)
	walk = func(node *yaml.Node) {
		if node.Kind == yaml.ScalarNode {
			for _, forbidden := range []string{"secrets.", "secrets[", "workload_identity", "GOOGLE_", "CLOUDSDK_", "gcloud "} {
				if strings.Contains(node.Value, forbidden) {
					c.fail("line %d: pull-request workflow mentions %q", node.Line, forbidden)
				}
			}
		}
		for _, child := range node.Content {
			walk(child)
		}
	}
	walk(&document)
}

func (c *checker) deploysProduction(j job) bool {
	patterns := append(slices.Clone(productionCommands), c.options.ProductionCommands...)
	for _, s := range j.Steps {
		if s.Env["CONFIRM"] == "prod" || c.workflow.Env["CONFIRM"] == "prod" {
			return true
		}
		script := strings.ReplaceAll(s.Run, "\\\n", " ")
		for _, pattern := range patterns {
			if pattern.MatchString(script) {
				return true
			}
		}
	}
	return false
}

// authorizes reports whether a job stops everyone but the owner on main.
func authorizes(j job) bool {
	if j.If != "" {
		return false
	}
	for _, s := range j.Steps {
		if s.Env["ACTOR"] != ownerEnv["ACTOR"] || s.Env["TRIGGERING_ACTOR"] != ownerEnv["TRIGGERING_ACTOR"] ||
			s.Env["OWNER"] != ownerEnv["OWNER"] {
			continue
		}
		if !slices.ContainsFunc(ownerChecks, func(check string) bool { return !strings.Contains(s.Run, check) }) {
			return true
		}
	}
	return false
}

// gated reports whether job id runs only after an authorizing job succeeded.
func (c *checker) gated(id string, seen map[string]bool) bool {
	j := c.workflow.Jobs[id]
	// These conditions run a job even when what it needs has failed.
	for _, override := range []string{"always()", "failure()", "cancelled()"} {
		if strings.Contains(j.If, override) {
			return false
		}
	}
	if authorizes(j) {
		return true
	}
	seen[id] = true
	return slices.ContainsFunc(needs(j), func(next string) bool { return !seen[next] && c.gated(next, seen) })
}

func (c *checker) checkProduction(id string, triggers []string) {
	if !c.deploysProduction(c.workflow.Jobs[id]) {
		return
	}
	if !slices.Equal(triggers, []string{"workflow_dispatch"}) {
		c.fail("job %s deploys production, so the only trigger must be workflow_dispatch, not %v", id, triggers)
	}
	if environment(c.workflow.Jobs[id].Environment) != "prod" {
		c.fail("job %s deploys production outside the prod environment", id)
	}
	if !c.gated(id, map[string]bool{}) {
		c.fail("job %s can deploy production for an actor other than the owner: "+
			"it must depend on a step that checks ACTOR, TRIGGERING_ACTOR and main", id)
	}
}
