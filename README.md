# gcp-infra-toolkit

Application-neutral delivery tooling and workload runtime packages, versioned
separately from the private Pulumi `components` module in
`tfager/gcp-infra`. It must not depend on Pulumi; a test enforces this.

This module is public so that applications can link its runtime packages and
build their images and pull-request checks without credentials. It holds no
secrets; its test fixtures are a copy of Timbot's non-secret declarations.

## Runtime packages

| Package | Purpose |
|---|---|
| `jsondoc` | Canonical JSON and JSON Schema 2020-12 validation. |
| `secretfile` | Parse a mounted `KEY=value` secret bundle as data, with declared keys, opt-in local environment override and redaction. |
| `oidcauth` | Admit one Google service account to a route. |
| `lifecycle` | `$PORT`, `/livez`, `/readyz`, Cloud Logging JSON logs and a SIGTERM drain. |

While draining, `lifecycle` keeps the listener open so that health endpoints
answer, and responds 503 to new application requests.

## Delivery tooling

| Package | Purpose |
|---|---|
| `cmd/platform` | CLI that verifies a binding, builds and records candidates, deploys them, binds promotion evidence and publishes digests. |
| `contract` | Binding, configuration, API, document and exception checks; resolves a binding. |
| `evidence` | Content-addressed promotion evidence records. |
| `cicdcheck` | Workflow security checks, run from an application's tests. |

Run a released CLI from the application repository (`platform` lists the
commands, `platform <command> -h` their flags):

```sh
go run github.com/tfager/gcp-infra-toolkit/cmd/platform@v0.1.0 verify
```

Application identity comes from `platform.yaml`. Everything else specific to an
application is a flag, and every command accepts these:

| Flag | Meaning |
|---|---|
| `-secret-keys <component>=<file>[:<pattern>]` | The component's `secret_keys` must equal the quoted upper-case names in the pattern's matches (default: a Python `SECRET_KEYS` tuple). |
| `-no-config <sidecar>` | The sidecar must not receive the configuration. |
| `-openapi <file>`, `-route <path or config.setting>` | Check the API document, and that its paths are the served routes in every environment. |
| `-component <id>=<Dockerfile>:<context>` | How to build each declared component (`candidate`). |
| `-extra-image <id>=<Dockerfile>:<context>` | A test-only image, recorded and passed to the test stack as `<id>_digest`. |

Pass the same `-extra-image` flags to `candidate`, `verify-candidate`,
`publish-config` and `publish-digests`. Arguments after `--` on `preview` and
`up` go to Pulumi. A prod `up` needs `CONFIRM=prod`.

`execute -env <env> -workload <job> [-- <flags>]` runs the environment's
deployed job and waits for the execution, failing if it fails. Arguments after
`--` must be flags such as `-known-state`; they replace the job's arguments for
that execution. A prod execution needs `CONFIRM=prod`. `revision`, `logs` and
`execute` find a workload's Cloud Run service or job by its `application` and
`workload` labels, so stacks may choose the resource names.

Delivery supports one configuration document per application: workloads must
share their `configuration.source` and `schema`. `publish-config` publishes a
copy for each workload at `<workload>/sha256-<digest>/config.json`, as the
workload contract addresses it, and writes their generations to the stack
inputs as `config_generations`. Inputs for a single workload also keep
`config_generation`, so stacks on `components/v0.3.0` or earlier still load
them. Checks that only make sense for one application, such as which
environment may use a mock service, stay in that application's tests.

```go
func TestWorkflows(t *testing.T) {
	cicdcheck.Run(t, "../..", cicdcheck.Options{})
}
```

## Toolchain

The Go version is pinned in [`go.mod`](go.mod), matching the modules in
this repository. An application that depends on this module needs at least that
version.

## Releasing

Releases are immutable Semantic Versioning tags. From a clean, merged `main`:

```sh
go test ./...
git tag vX.Y.Z
git push origin vX.Y.Z
```

Never move or delete a published tag; release a new version instead.
