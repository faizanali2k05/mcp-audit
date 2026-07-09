# mcp-audit

**A static linter and security scanner for [MCP](https://modelcontextprotocol.io) (Model Context Protocol) servers.**

[![PyPI version](https://img.shields.io/pypi/v/mcp-audit?color=blue&logo=pypi&logoColor=white)](https://pypi.org/project/mcp-audit/)
[![Python versions](https://img.shields.io/pypi/pyversions/mcp-audit)](https://pypi.org/project/mcp-audit/)
[![CI](https://github.com/faizanali/mcp-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/faizanali/mcp-audit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)](https://github.com/astral-sh/ruff)

`mcp-audit` reads your MCP server's **source code** and flags two classes of problem before they ship:

- **Tool-quality issues** that make models pick the wrong tool — missing or thin descriptions, untyped parameters, weak schemas, generic names.
- **Security anti-patterns** that turn a tool into an attack surface — command injection, code injection (`eval`/`exec`), path traversal, and SSRF from user-controlled tool input.

It's **pure standard library** (no runtime dependencies), it **never imports or runs your code** (safe in CI), and it's fast enough to run on every commit.

> **Why this matters.** Tool descriptions directly drive selection accuracy — teams have moved tool-selection success from ~60% to ~100% by improving descriptions alone. And MCP security is genuinely bad: independent testing has found command-injection flaws in a large share of real-world servers. `mcp-audit` catches both from the author's side, at dev time.

## Install

```bash
pip install mcp-audit
# or, with uv:
uv tool install mcp-audit
```

## Usage

```bash
# lint the current project
mcp-audit

# lint specific paths
mcp-audit src/ server.py

# security rules only
mcp-audit --select security

# machine-readable output for tooling
mcp-audit --format json

# fail CI on warnings too, not just errors
mcp-audit --strict
```

Example output:

```
server.py:12:4: MCP105 tool 'run' calls subprocess.run with shell=True; avoid the shell or pass an argument list.
server.py:12:4: MCP101 tool 'run': parameter 'cmd' flows into subprocess.run; possible command injection.
server.py:11:0: MCP001 tool 'run' has no description; the model cannot tell when to use it.
server.py:11:0: MCP006 tool name 'run' is generic; use a specific, descriptive name.

3 error(s), 4 warning(s), 1 info across 1 file(s), 5 tool(s).
```

`mcp-audit` exits non-zero when any **error** is found (or on any finding with `--strict`), so it drops straight into CI.

## Rules

| Code | Severity | Category | What it catches |
|------|----------|----------|-----------------|
| MCP001 | error | quality | Tool/resource/prompt has no description at all |
| MCP002 | warning | quality | Description too short to guide selection |
| MCP003 | warning | quality | Tool parameter has no type annotation |
| MCP004 | warning | quality | Tool has no return type annotation |
| MCP005 | info | quality | Tool parameters aren't documented in the docstring |
| MCP006 | warning | quality | Generic tool name (`run`, `do`, `process`, …) |
| MCP007 | info | quality | Too many tools in one file (selection degrades) |
| MCP101 | error | security | User input flows into a shell/command execution |
| MCP102 | error | security | User input flows into `eval()`/`exec()`/`compile()` |
| MCP103 | warning | security | User input used as a filesystem path (path traversal) |
| MCP104 | warning | security | User input used as an outbound request URL (SSRF) |
| MCP105 | error | security | `subprocess` called with `shell=True` inside a tool |

Run `mcp-audit --list-rules` to print this table from the CLI.

### Suppressing a finding

Use an inline `# noqa` comment, optionally scoped to specific codes:

```python
@mcp.tool()
def legacy(cmd: str) -> str:  # noqa: MCP101
    ...
```

Or ignore a rule project-wide: `mcp-audit --ignore MCP005,MCP007`.

## How it works

`mcp-audit` recognises the FastMCP / MCP-SDK convention — endpoints declared with a `@<server>.tool`, `@<server>.resource`, or `@<server>.prompt` decorator — by parsing the AST. Security rules use **best-effort static taint tracking**: a finding fires only when a tool's user-controlled parameter visibly reaches a dangerous call. This favours precision (few false positives) over completeness. It is a linter, not a proof system — treat a clean run as "no obvious issues," not "provably safe."

## Use in CI (GitHub Actions)

```yaml
name: mcp-audit
on: [push, pull_request]
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: { python-version: "3.12" }
      - run: pip install mcp-audit
      - run: mcp-audit src/
```

## Where it fits

`mcp-audit` is a **static, author-side** tool: it audits the code you're writing. It's complementary to runtime scanners that inspect installed servers' behaviour — use `mcp-audit` in your own repo's CI, and a runtime scanner when consuming third-party servers.

## Contributing

Issues and PRs welcome — new rules especially. See [`CHANGELOG.md`](CHANGELOG.md) for release history.

## License

[MIT](LICENSE)
