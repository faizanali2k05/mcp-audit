"""Core data models for mcp-lintguard: diagnostics, severities, and the rule registry."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class Severity(str, Enum):
    """Severity of a diagnostic, ordered error > warning > info."""

    ERROR = "error"
    WARNING = "warning"
    INFO = "info"


@dataclass(frozen=True)
class Diagnostic:
    """A single finding at a location in a file."""

    path: str
    line: int
    col: int
    code: str
    message: str
    severity: Severity
    symbol: str = ""  # the tool / function name the finding relates to

    def format_text(self) -> str:
        loc = f"{self.path}:{self.line}:{self.col}"
        return f"{loc}: {self.code} {self.message}"

    def to_dict(self) -> dict[str, object]:
        return {
            "path": self.path,
            "line": self.line,
            "col": self.col,
            "code": self.code,
            "message": self.message,
            "severity": self.severity.value,
            "symbol": self.symbol,
        }


@dataclass(frozen=True)
class Rule:
    """Metadata describing a single lint rule."""

    code: str
    name: str
    category: str  # "quality" or "security"
    severity: Severity
    summary: str


# Central registry — the single source of truth for every rule mcp-lintguard ships.
RULES: dict[str, Rule] = {
    r.code: r
    for r in [
        # ---- parse ----
        Rule(
            "MCP000",
            "syntax-error",
            "quality",
            Severity.ERROR,
            "Input could not be discovered, read or parsed.",
        ),
        # ---- quality ----
        Rule(
            "MCP001",
            "missing-description",
            "quality",
            Severity.ERROR,
            "Tool/resource/prompt has no description (no docstring and no description= argument).",
        ),
        Rule(
            "MCP002",
            "short-description",
            "quality",
            Severity.WARNING,
            "Description is too short to guide reliable tool selection.",
        ),
        Rule(
            "MCP003",
            "missing-param-type",
            "quality",
            Severity.WARNING,
            "Tool parameter has no type annotation, producing a weak input schema.",
        ),
        Rule(
            "MCP004",
            "missing-return-type",
            "quality",
            Severity.WARNING,
            "Tool has no return type annotation.",
        ),
        Rule(
            "MCP005",
            "undocumented-params",
            "quality",
            Severity.INFO,
            "Tool has parameters but the docstring does not document them.",
        ),
        Rule(
            "MCP006",
            "generic-tool-name",
            "quality",
            Severity.WARNING,
            "Tool name is generic and gives the model little signal for selection.",
        ),
        Rule(
            "MCP007",
            "too-many-tools",
            "quality",
            Severity.INFO,
            "File defines many tools; large tool counts degrade selection accuracy.",
        ),
        Rule(
            "MCP008",
            "duplicate-tool-name",
            "quality",
            Severity.WARNING,
            "Multiple tools declare the same registered name on the same server expression.",
        ),
        # ---- security ----
        Rule(
            "MCP101",
            "command-injection",
            "security",
            Severity.ERROR,
            "User-controlled tool input flows into a shell/command execution call.",
        ),
        Rule(
            "MCP102",
            "code-injection",
            "security",
            Severity.ERROR,
            "User-controlled tool input flows into eval()/exec()/compile().",
        ),
        Rule(
            "MCP103",
            "path-traversal",
            "security",
            Severity.WARNING,
            "User-controlled tool input flows into a filesystem path without visible validation.",
        ),
        Rule(
            "MCP104",
            "ssrf",
            "security",
            Severity.WARNING,
            "User-controlled tool input flows into an outbound HTTP request URL.",
        ),
        Rule(
            "MCP105",
            "shell-true",
            "security",
            Severity.ERROR,
            "subprocess call uses shell=True inside a tool.",
        ),
        Rule(
            "MCP106",
            "unsafe-deserialization",
            "security",
            Severity.ERROR,
            "User-controlled input reaches an unsafe deserialization call.",
        ),
    ]
}
