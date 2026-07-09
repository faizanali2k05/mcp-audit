# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-07-06
### Added
- Initial release.
- AST-based detection of MCP tools, resources and prompts (FastMCP / MCP-SDK decorators).
- Quality rules MCP001–MCP007 (descriptions, type annotations, naming, tool count).
- Security rules MCP101–MCP105 (command injection, code injection, path traversal, SSRF, `shell=True`).
- CLI with text/JSON output, `--select`/`--ignore`, `--strict`, and `# noqa` suppression.
- Zero runtime dependencies; typed (`py.typed`).
