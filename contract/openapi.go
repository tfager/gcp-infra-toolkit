package contract

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

var httpMethods = []string{"get", "put", "post", "delete", "options", "head", "patch", "trace"}

// configRoutePrefix marks a route read from the configuration.
const configRoutePrefix = "config."

type openAPIDocument struct {
	OpenAPI string                                 `yaml:"openapi"`
	Paths   map[string]map[string]openAPIOperation `yaml:"paths"`
}

type openAPIOperation struct {
	OperationID string         `yaml:"operationId"`
	Responses   map[string]any `yaml:"responses"`
}

// verifyAPISpec checks the OpenAPI document's structure and, when routes are
// given, that its paths are exactly the routes of every environment.
func verifyAPISpec(opts Options, binding Binding) []error {
	var problems []error
	add := func(format string, args ...any) { problems = append(problems, fmt.Errorf(format, args...)) }

	raw, err := os.ReadFile(filepath.Join(opts.Root, opts.OpenAPI))
	if err != nil {
		return []error{fmt.Errorf("reading API specification: %w", err)}
	}
	var spec openAPIDocument
	if err := yaml.Unmarshal(raw, &spec); err != nil {
		return []error{fmt.Errorf("parsing %s: %w", opts.OpenAPI, err)}
	}
	if !strings.HasPrefix(spec.OpenAPI, "3.1.") {
		add("%s uses OpenAPI %q, want 3.1.x", opts.OpenAPI, spec.OpenAPI)
	}

	specified := make([]string, 0, len(spec.Paths))
	operationIDs := map[string]bool{}
	for path, item := range spec.Paths {
		specified = append(specified, path)
		for method, operation := range item {
			if !slices.Contains(httpMethods, method) {
				continue
			}
			if operation.OperationID == "" {
				add("%s %s %s has no operationId", opts.OpenAPI, strings.ToUpper(method), path)
			} else if operationIDs[operation.OperationID] {
				add("%s operationId %q is duplicated", opts.OpenAPI, operation.OperationID)
			}
			operationIDs[operation.OperationID] = true
			if len(operation.Responses) == 0 {
				add("%s %s %s has no responses", opts.OpenAPI, strings.ToUpper(method), path)
			}
		}
	}
	slices.Sort(specified)

	if len(opts.Routes) == 0 {
		return problems
	}
	for _, workload := range binding.Workloads {
		// Only services have routes.
		if workload.Profile != "http-service" {
			continue
		}
		for _, env := range binding.EnvironmentNames() {
			path := ConfigPath(workload.Configuration.Source, env)
			routes, err := resolveRoutes(opts, workload.Configuration.Schema, path)
			if err != nil {
				add("%s routes: %w", path, err)
				continue
			}
			if !slices.Equal(routes, specified) {
				add("%s paths %v differ from %s routes %v", opts.OpenAPI, specified, path, routes)
			}
		}
	}
	return problems
}

// resolveRoutes returns the sorted, distinct routes of one environment.
func resolveRoutes(opts Options, schemaPath, configPath string) ([]string, error) {
	properties, err := schemaProperties(opts.Root, schemaPath)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(filepath.Join(opts.Root, configPath))
	if err != nil {
		return nil, err
	}
	var settings map[string]any
	if err := json.Unmarshal(raw, &settings); err != nil {
		return nil, err
	}
	routes := make([]string, 0, len(opts.Routes))
	for _, route := range opts.Routes {
		if setting, found := strings.CutPrefix(route, configRoutePrefix); found {
			value, set := settings[setting]
			if !set {
				value = properties[strings.ToLower(setting)].Default
			}
			path, ok := value.(string)
			if !ok {
				return nil, fmt.Errorf("setting %s has no string value or default", setting)
			}
			route = path
		}
		routes = append(routes, route)
	}
	slices.Sort(routes)
	return slices.Compact(routes), nil
}
