"""Starts the Keep MCP server from the platform's Keep-only secret bundle.

The third-party keep-mcp package reads its credentials with os.getenv. The
platform delivers deployed secrets only as a read-only file, so this launcher
parses that bundle as data and copies the declared keys into its own process
environment before starting the server. A same-named environment variable
wins, which keeps local `docker run -e GOOGLE_EMAIL ...` working; deployed
revisions never set one. See the file-delivery exception in platform.yaml.
"""

import os
import sys

BUNDLE_PATH = "/platform/secrets/secrets.env"
# Keep in step with the keep-mcp sidecar's secret_keys in platform.yaml;
# make verify-contract compares them.
SECRET_KEYS = ("GOOGLE_EMAIL", "GOOGLE_MASTER_TOKEN")
HOST = "0.0.0.0"
PORT = 3000


class BundleError(ValueError):
    """A bundle problem. Messages never contain secret values."""


def _valid_key(key):
    return (
        key != ""
        and "A" <= key[0] <= "Z"
        and all("A" <= c <= "Z" or "0" <= c <= "9" or c == "_" for c in key)
    )


def parse_bundle(raw):
    """Parses the platform bundle grammar: blank lines, full-line "#"
    comments, and KEY=value lines whose value is everything after the first
    "=". Nothing is quoted, escaped, interpolated, or exported."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise BundleError("not valid UTF-8") from None
    if text.endswith("\n"):
        text = text[:-1]
    values = {}
    if text == "":
        return values
    for number, line in enumerate(text.split("\n"), start=1):
        if line == "" or line.startswith("#"):
            continue
        if "\x00" in line or "\r" in line:
            raise BundleError(f"line {number} contains NUL or a carriage return")
        key, separator, value = line.partition("=")
        if not separator or not _valid_key(key):
            raise BundleError(f"line {number} is not KEY=value with a key matching [A-Z][A-Z0-9_]*")
        if key in values:
            raise BundleError(f"line {number} repeats key {key}")
        values[key] = value
    return values


def resolve(path, environ):
    """Returns the declared secrets: environment first, then the bundle. A
    missing bundle is empty; every declared key must end up non-empty."""
    try:
        with open(path, "rb") as bundle:
            values = parse_bundle(bundle.read())
    except FileNotFoundError:
        values = {}
    except OSError as error:
        raise BundleError(f"reading secret bundle {path}: {error.strerror}") from None
    except BundleError as error:
        raise BundleError(f"secret bundle {path}: {error}") from None
    for key in values:
        if key not in SECRET_KEYS:
            raise BundleError(f"secret bundle {path}: undeclared key {key}")
    for key in SECRET_KEYS:
        if key in environ:
            values[key] = environ[key]
    missing = [key for key in SECRET_KEYS if not values.get(key)]
    if missing:
        raise BundleError(f"secret {', '.join(missing)} is not set in {path} or the environment")
    return values


def main():
    try:
        secrets = resolve(BUNDLE_PATH, os.environ)
    except BundleError as error:
        print(f"keep-mcp: invalid secrets: {error}", file=sys.stderr)
        return 1
    os.environ.update(secrets)
    # Timbot edits the pre-existing "Ostoslista" checklist, which lacks
    # keep-mcp's ownership label. Safe only because the sidecar is reachable
    # from localhost inside the revision.
    os.environ["UNSAFE_MODE"] = "true"

    from server.cli import mcp  # imported late: tests run without keep-mcp installed

    mcp.settings.host = HOST
    mcp.settings.port = PORT
    mcp.run(transport="sse")  # uvicorn drains and exits on SIGTERM
    return 0


if __name__ == "__main__":
    sys.exit(main())
