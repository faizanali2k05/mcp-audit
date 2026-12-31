"""Orchestration: discover files, parse them, run rules, and filter results."""

from __future__ import annotations

import ast
import io
import re
import tokenize
from dataclasses import dataclass, field
from pathlib import Path

from . import rules
from .detection import Module, find_endpoints
from .models import RULES, Diagnostic, Severity

_SKIP_DIRS = {
    ".git",
    "__pycache__",
    ".venv",
    "venv",
    "env",
    "node_modules",
    "build",
    "dist",
    ".mypy_cache",
    ".ruff_cache",
    ".pytest_cache",
    ".tox",
    "site-packages",
    ".eggs",
}

_NOQA_RE = re.compile(
    r"^#\s*noqa\b(?:\s*:\s*(?P<codes>MCP\d{3}\b(?:\s*,\s*MCP\d{3}\b)*))?",
    re.IGNORECASE,
)


@dataclass
class LintConfig:
    min_description_length: int = 20
    max_tools: int = 25
    select: frozenset[str] = field(default_factory=frozenset)
    ignore: frozenset[str] = field(default_factory=frozenset)


def _matches(code: str, selectors: frozenset[str]) -> bool:
    """Match a code against exact codes, category prefixes (MCP0/MCP1), or names."""
    if code in selectors:
        return True
    cat = "security" if code.startswith("MCP1") else "quality"
    if cat in {s.lower() for s in selectors}:
        return True
    return any(s and code.startswith(s) for s in selectors)


def _enabled(code: str, config: LintConfig) -> bool:
    if config.select and not _matches(code, config.select):
        return False
    return not (config.ignore and _matches(code, config.ignore))


def _noqa_map(source: str) -> dict[int, set[str] | None]:
    """Map line number -> suppressed codes (None means suppress everything on the line)."""
    out: dict[int, set[str] | None] = {}
    try:
        tokens = tokenize.generate_tokens(io.StringIO(source).readline)
        for token in tokens:
            if token.type != tokenize.COMMENT:
                continue
            m = _NOQA_RE.match(token.string)
            if not m:
                continue
            codes = m.group("codes")
            if codes:
                out[token.start[0]] = {c.strip().upper() for c in codes.split(",")}
            elif not token.string[m.end() :].lstrip().startswith(":"):
                out[token.start[0]] = None
    except (tokenize.TokenError, IndentationError):
        pass
    return out


def _suppressed(d: Diagnostic, noqa: dict[int, set[str] | None]) -> bool:
    if d.line not in noqa:
        return False
    codes = noqa[d.line]
    return codes is None or d.code in codes


def discover_files(paths: list[str]) -> list[Path]:
    files: list[Path] = []
    seen: set[Path] = set()

    def add(p: Path) -> None:
        rp = p.resolve()
        if rp not in seen and p.suffix == ".py":
            seen.add(rp)
            files.append(p)

    for raw in paths:
        p = Path(raw)
        if p.is_file():
            add(p)
        elif p.is_dir():
            for sub in sorted(p.rglob("*.py")):
                if any(part in _SKIP_DIRS for part in sub.parts):
                    continue
                add(sub)
    return files


def lint_source(path: str, source: str, config: LintConfig) -> list[Diagnostic]:
    try:
        tree = ast.parse(source, filename=path)
    except SyntaxError as exc:
        d = Diagnostic(
            path=path,
            line=exc.lineno or 1,
            col=(exc.offset or 1) - 1,
            code="MCP000",
            message=f"could not parse file: {exc.msg}",
            severity=Severity.ERROR,
        )
        return [d]

    module = Module(path=path, tree=tree, endpoints=find_endpoints(tree))
    diags = rules.run_all(module, config.min_description_length, config.max_tools)

    noqa = _noqa_map(source)
    diags = [d for d in diags if _enabled(d.code, config) and not _suppressed(d, noqa)]
    return rules.dedupe(sorted(diags, key=rules.sort_key))


def lint_file(path: Path, config: LintConfig) -> list[Diagnostic]:
    try:
        with tokenize.open(path) as handle:
            source = handle.read()
    except (OSError, UnicodeError, SyntaxError) as exc:
        return [
            Diagnostic(
                path=str(path),
                line=1,
                col=0,
                code="MCP000",
                message=f"could not read file: {exc}",
                severity=Severity.ERROR,
            )
        ]
    return lint_source(str(path), source, config)


@dataclass
class Report:
    diagnostics: list[Diagnostic]
    files_checked: int
    tools_checked: int

    def counts(self) -> dict[str, int]:
        c = {"error": 0, "warning": 0, "info": 0}
        for d in self.diagnostics:
            c[d.severity.value] += 1
        return c


def lint_paths(paths: list[str], config: LintConfig) -> Report:
    files = discover_files(paths)
    all_diags: list[Diagnostic] = []
    for raw in paths:
        p = Path(raw)
        if not p.exists() or (p.is_file() and p.suffix != ".py"):
            all_diags.append(
                Diagnostic(raw, 1, 0, "MCP000", "not a Python file or directory", Severity.ERROR)
            )
    if not files and not all_diags:
        all_diags.append(
            Diagnostic(
                str(paths[0]) if paths else ".",
                1,
                0,
                "MCP000",
                "no Python files discovered",
                Severity.ERROR,
            )
        )
    tools = 0
    for f in files:
        try:
            with tokenize.open(f) as handle:
                source = handle.read()
            tree = ast.parse(source, filename=str(f))
            tools += len([e for e in find_endpoints(tree) if e.kind == "tool"])
        except (OSError, UnicodeError, SyntaxError):
            pass
        all_diags.extend(lint_file(f, config))
    return Report(diagnostics=all_diags, files_checked=len(files), tools_checked=tools)


def rule_table() -> list[str]:
    """Human-readable list of all rules (for `mcp-lintguard --list-rules`)."""
    lines = []
    for code, rule in RULES.items():
        lines.append(f"{code}  [{rule.severity.value:<7}] {rule.category:<8} {rule.summary}")
    return lines
