"""Detect MCP tool / resource / prompt definitions from a parsed AST.

mcp-lintguard is a *static* analyzer: it never imports user code. It recognises the
FastMCP / MCP-SDK decorator convention, where endpoints are declared with a
decorator whose attribute is ``tool``, ``resource`` or ``prompt`` — for example
``@mcp.tool``, ``@mcp.tool(...)``, ``@app.tool()`` or ``@server.resource(...)``.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass, field

FunctionNode = ast.FunctionDef | ast.AsyncFunctionDef

_ENDPOINT_ATTRS = {"tool", "resource", "prompt"}
# Parameters that frameworks inject and that are not user-controlled input.
_INJECTED_PARAMS = {"self", "cls"}


def _decorator_kind(dec: ast.expr) -> str | None:
    """Return 'tool' | 'resource' | 'prompt' if ``dec`` is an MCP endpoint decorator."""
    target = dec.func if isinstance(dec, ast.Call) else dec
    if isinstance(target, ast.Attribute) and target.attr in _ENDPOINT_ATTRS:
        return target.attr
    return None


@dataclass
class Endpoint:
    """A detected MCP endpoint (tool, resource or prompt)."""

    node: FunctionNode
    kind: str  # tool | resource | prompt
    decorator: ast.expr  # the Call or Attribute decorator node

    @property
    def name(self) -> str:
        return self.node.name

    @property
    def exposed_name(self) -> str:
        """Literal registered name, falling back to the Python function name."""
        if isinstance(self.decorator, ast.Call):
            for kw in self.decorator.keywords:
                if (
                    kw.arg == "name"
                    and isinstance(kw.value, ast.Constant)
                    and isinstance(kw.value.value, str)
                ):
                    return kw.value.value
        return self.name

    @property
    def receiver(self) -> str:
        target = self.decorator.func if isinstance(self.decorator, ast.Call) else self.decorator
        return ast.unparse(target.value) if isinstance(target, ast.Attribute) else ""

    @property
    def lineno(self) -> int:
        return self.node.lineno

    @property
    def col(self) -> int:
        return self.node.col_offset

    @property
    def args(self) -> list[ast.arg]:
        a = self.node.args
        return [*a.posonlyargs, *a.args, *a.kwonlyargs]

    @property
    def user_params(self) -> list[ast.arg]:
        """Parameters that carry user-controlled input (excludes self/ctx/...)."""
        # A name alone does not prove that the framework injects a context.
        # Only exclude the conventional Context annotation (best effort).
        return [
            a
            for a in self.args
            if a.arg not in _INJECTED_PARAMS
            and not (
                a.annotation is not None
                and ast.unparse(a.annotation).strip("'\"").rsplit(".", 1)[-1] == "Context"
            )
        ]

    @property
    def user_param_names(self) -> set[str]:
        return {a.arg for a in self.user_params}

    @property
    def docstring(self) -> str | None:
        return ast.get_docstring(self.node)

    def description(self) -> str | None:
        """Description from a ``description=`` decorator argument, else the docstring."""
        if isinstance(self.decorator, ast.Call):
            for kw in self.decorator.keywords:
                if kw.arg != "description":
                    continue
                val = kw.value
                if isinstance(val, ast.Constant) and isinstance(val.value, str):
                    return val.value
        return self.docstring


@dataclass
class Module:
    """A parsed module and the endpoints found in it."""

    path: str
    tree: ast.Module
    endpoints: list[Endpoint] = field(default_factory=list)

    @property
    def tools(self) -> list[Endpoint]:
        return [e for e in self.endpoints if e.kind == "tool"]


def find_endpoints(tree: ast.Module) -> list[Endpoint]:
    """Walk a module and return every MCP endpoint found."""
    found: list[Endpoint] = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for dec in node.decorator_list:
                kind = _decorator_kind(dec)
                if kind is not None:
                    found.append(Endpoint(node=node, kind=kind, decorator=dec))
                    break
    return found
