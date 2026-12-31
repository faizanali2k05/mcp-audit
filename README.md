# mcp-lintguard

**A static linter and security scanner for [MCP](https://modelcontextprotocol.io) (Model Context Protocol) servers.**

[![PyPI version](https://img.shields.io/pypi/v/mcp-lintguard?color=blue&logo=pypi&logoColor=white)](https://pypi.org/project/mcp-lintguard/)
[![Python versions](https://img.shields.io/pypi/pyversions/mcp-lintguard)](https://pypi.org/project/mcp-lintguard/)
[![CI](https://github.com/faizanali2k05/mcp-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/faizanali2k05/mcp-audit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)](https://github.com/astral-sh/ruff)

`mcp-lintguard` reads your MCP server's **source code** and flags two classes of problem before they ship:

- **Tool-quality issues** that make models pick the wrong tool — missing or thin descriptions, untyped parameters, weak schemas, generic names.
- **Security anti-patterns** that turn a tool into an attack surface — command injection, code injection (`eval`/`exec`), path traversal, SSRF, and unsafe deserialization from user-controlled endpoint input.

It's **pure standard library** (no runtime dependencies), it **never imports or runs your code** (safe in CI), and it's fast enough to run on every commit.

## Install

Before the first PyPI release, use the repository:

```bash
pip install git+https://github.com/faizanali2k05/mcp-audit.git
```

After publication, install the distribution from PyPI:

```bash
pip install mcp-lintguard
# or: uv tool install mcp-lintguard
```

The Python import namespace is `mcp_lintguard`.

## Usage

```bash
# lint the current project
mcp-lintguard

# lint specific paths
mcp-lintguard src/ server.py

# security rules only
mcp-lintguard --select security

# machine-readable output for tooling
mcp-lintguard --format json

# SARIF 2.1.0 for code scanning
mcp-lintguard --format sarif src/ > mcp-lintguard.sarif

# fail CI on warnings too, not just errors
mcp-lintguard --strict
```

Example output:

```
server.py:12:4: MCP105 tool 'run' calls subprocess.run with shell=True; avoid the shell or pass an argument list.
server.py:12:4: MCP101 tool 'run': parameter 'cmd' flows into subprocess.run; possible command injection.
server.py:11:0: MCP001 tool 'run' has no description; the model cannot tell when to use it.
server.py:11:0: MCP006 tool name 'run' is generic; use a specific, descriptive name.

3 error(s), 4 warning(s), 1 info across 1 file(s), 5 tool(s).
```

`mcp-lintguard` exits non-zero when an error is found (or on any finding with
`--strict`). Missing inputs, unreadable files, empty scans and syntax failures
also fail the scan, even when selecting only security rules.

## Rules

| Code | Severity | Category | What it catches |
|------|----------|----------|-----------------|
| MCP000 | error | quality | Missing input, unreadable file, empty scan or syntax error |
| MCP001 | error | quality | Tool/resource/prompt has no description at all |
| MCP002 | warning | quality | Description too short to guide selection |
| MCP003 | warning | quality | Tool parameter has no type annotation |
| MCP004 | warning | quality | Tool has no return type annotation |
| MCP005 | info | quality | Tool parameters aren't documented in the docstring |
| MCP006 | warning | quality | Generic tool name (`run`, `do`, `process`, …) |
| MCP007 | info | quality | Too many tools in one file (selection degrades) |
| MCP008 | warning | quality | Duplicate registered tool name on the same server expression |
| MCP101 | error | security | User input flows into a shell/command execution |
| MCP102 | error | security | User input flows into `eval()`/`exec()`/`compile()` |
| MCP103 | warning | security | User input used as a filesystem path (path traversal) |
| MCP104 | warning | security | User input used as an outbound request URL (SSRF) |
| MCP105 | error | security | `subprocess` called with `shell=True` inside an endpoint |
| MCP106 | error | security | Untrusted input passed to pickle-like or explicitly unsafe YAML deserialization |

Run `mcp-lintguard --list-rules` to print this table from the CLI.

### Suppressing a finding

Use an inline `# noqa` comment, optionally scoped to specific codes:

```python
@mcp.tool()
def legacy(cmd: str) -> str:  # noqa: MCP101
    ...
```

Or ignore a rule project-wide: `mcp-lintguard --ignore MCP005,MCP007`.

## How it works

The scanner recognises decorated FastMCP / MCP-SDK tools, resources and
prompts using Python's AST. It resolves explicit absolute import aliases
and tracks input through simple local assignments. Security rules distinguish
URL arguments from request payloads and inspect common file-path receivers.

**Limitations:** this is a conservative, intraprocedural heuristic, not a
security proof. It does not execute or import the scanned code. Dynamic
registration, shadowed imports, helper-function flows, container mutation,
custom clients and runtime validation may not be understood. Assignments
are flow-insensitive, so overwritten variables may remain marked as tainted.
A clean result does not establish that a server is secure. Review findings
and supplement static review with runtime controls and testing.

## Use in CI (GitHub Actions)

```yaml
name: mcp-lintguard
on: [push, pull_request]
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: { python-version: "3.12" }
      - run: pip install git+https://github.com/faizanali2k05/mcp-audit.git
      - run: mcp-lintguard src/
```

## Where it fits

`mcp-lintguard` is a **static, author-side** tool: it audits the code you're writing. It's complementary to runtime scanners that inspect installed servers' behaviour — use `mcp-lintguard` in your own repo's CI, and a runtime scanner when consuming third-party servers.

### Publish a release

The repository includes a manually triggered GitHub Actions workflow,
`.github/workflows/publish.yml`. Configure a pending PyPI Trusted Publisher
for project `mcp-lintguard`, owner `faizanali2k05`, repository `mcp-audit`, workflow `publish.yml`,
and environment `pypi`. Protect that environment, confirm package-name
availability, and trigger the workflow from `main` only after reviewing the
tests and version. See [PyPI Trusted Publishing](https://docs.pypi.org/trusted-publishers/creating-a-project-through-oidc/).

## Contributing

Issues and PRs welcome — new rules especially. See [`CHANGELOG.md`](CHANGELOG.md) for release history.

## License

[MIT](LICENSE)

