# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]
### Changed
- Rename the distribution, CLI, and import namespace to mcp-lintguard / mcp_lintguard before the first PyPI release.
### Added
- SARIF 2.1.0 output for code scanning.
- MCP008 duplicate registered names and MCP106 unsafe deserialization checks.
- Manual Trusted Publishing workflow with separate build and publish jobs.

### Fixed
- Resolve imported aliases and propagate possible input taint through local assignments.
- Inspect URL arguments rather than unrelated request payloads; inspect path receivers.
- Fail closed on invalid paths, empty scans and parsing errors.
- Parse noqa directives from actual comments; recognise explicitly typed framework Context arguments.
- Correct project metadata and repository links.

## [0.1.0] - 2026-07-06
### Added
- Initial release.
- AST-based detection of MCP tools, resources and prompts (FastMCP / MCP-SDK decorators).
- Quality rules MCP001–MCP007 (descriptions, type annotations, naming, tool count).
- Security rules MCP101–MCP105 (command injection, code injection, path traversal, SSRF, `shell=True`).
- CLI with text/JSON output, `--select`/`--ignore`, `--strict`, and `# noqa` suppression.
- Zero runtime dependencies; typed (`py.typed`).

