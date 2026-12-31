"""Lint rules for MCP endpoints — quality (MCP0xx) and security (MCP1xx).

Security rules use best-effort static taint tracking: a finding is raised only
when a user-controlled parameter of a tool visibly flows into a dangerous call.
This favours precision (few false positives) over completeness; it is a linter,
not a proof system.
"""

from __future__ import annotations

import ast
from collections.abc import Iterable

from .detection import Endpoint, Module
from .models import Diagnostic, Severity

# Names that signal a tool is doing too little to help the model choose it.
_GENERIC_NAMES = {
    "run",
    "do",
    "execute",
    "exec",
    "process",
    "handle",
    "call",
    "action",
    "task",
    "func",
    "function",
    "main",
    "go",
    "start",
    "invoke",
    "perform",
}

_DOC_PARAM_HEADERS = ("args:", "arguments:", "parameters:", "params:", ":param")


def _diag(
    ep: Endpoint, path: str, line: int, col: int, code: str, message: str, severity: Severity
) -> Diagnostic:
    return Diagnostic(
        path=path, line=line, col=col, code=code, message=message, severity=severity, symbol=ep.name
    )


# --------------------------------------------------------------------------- #
# Static-analysis helpers
# --------------------------------------------------------------------------- #
def _func_name(func: ast.expr) -> str:
    """Return a dotted call name, e.g. 'subprocess.run', 'os.system', 'open'."""
    parts: list[str] = []
    node: ast.expr = func
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    parts.reverse()
    return ".".join(parts)


def _scope_nodes(body: Iterable[ast.stmt]) -> Iterable[ast.AST]:
    """Walk one execution scope, excluding function/class/lambda definitions."""
    stack: list[ast.AST] = list(reversed(list(body)))
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        yield node
        stack.extend(reversed(list(ast.iter_child_nodes(node))))


def _import_aliases(nodes: Iterable[ast.AST]) -> dict[str, str]:
    aliases: dict[str, str] = {}
    for node in nodes:
        if isinstance(node, ast.Import):
            for alias in node.names:
                aliases[alias.asname or alias.name.split(".")[0]] = (
                    alias.name if alias.asname else alias.name.split(".")[0]
                )
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            for alias in node.names:
                if alias.name != "*":
                    aliases[alias.asname or alias.name] = f"{node.module}.{alias.name}"
    return aliases


def _resolve_name(func: ast.expr, aliases: dict[str, str]) -> str:
    name = _func_name(func)
    root, sep, tail = name.partition(".")
    return aliases.get(root, root) + sep + tail


def _tainted_param(node: ast.AST | None, taint: dict[str, str]) -> str | None:
    """Return the source parameter referenced by an expression, if known."""
    if node is None:
        return None
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name) and sub.id in taint:
            return taint[sub.id]
    return None


def _local_taint(nodes: list[ast.AST], params: set[str]) -> dict[str, str]:
    """Conservative, flow-insensitive propagation through simple assignments.

    Retain possible taint across branches. No interprocedural or sanitizer proof.
    """
    taint = {name: name for name in sorted(params)}
    assignments: list[tuple[ast.expr, ast.expr]] = []
    for node in nodes:
        if isinstance(node, ast.Assign):
            assignments.extend((target, node.value) for target in node.targets)
        elif (
            isinstance(node, (ast.AnnAssign, ast.NamedExpr, ast.AugAssign))
            and node.value is not None
        ):
            assignments.append((node.target, node.value))
    changed = True
    while changed:
        changed = False
        for target, value in assignments:
            if not isinstance(target, ast.Name) or target.id in taint:
                continue
            origin = _tainted_param(value, taint)
            if origin is not None:
                taint[target.id] = origin
                changed = True
    return taint


def _argument(call: ast.Call, position: int, *keywords: str) -> ast.expr | None:
    for kw in call.keywords:
        if kw.arg in keywords:
            return kw.value
    return call.args[position] if position < len(call.args) else None


def _has_shell_true(call: ast.Call) -> bool:
    for kw in call.keywords:
        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
            return True
    return False


_CMD_SUBPROCESS = {
    "run",
    "call",
    "Popen",
    "check_output",
    "check_call",
    "getoutput",
    "getstatusoutput",
}
_FILE_ATTRS = {"read_text", "write_text", "read_bytes", "write_bytes"}
_OS_FILE_ATTRS = {"remove", "unlink", "rename", "replace"}
_HTTP_ROOTS = {"requests", "httpx", "aiohttp", "urllib3"}
_HTTP_ATTRS = {"get", "post", "put", "delete", "patch", "head", "options", "request"}


def _is_command_exec(name: str) -> bool:
    last = name.rsplit(".", 1)[-1]
    if name in ("os.system", "os.popen"):
        return True
    return name.startswith("subprocess.") and last in _CMD_SUBPROCESS


def _is_file_open(name: str) -> bool:
    last = name.rsplit(".", 1)[-1]
    if name in ("open", "builtins.open", "io.open"):
        return True
    if last in _FILE_ATTRS or last == "open":
        return True
    return bool(name.startswith("os.") and last in _OS_FILE_ATTRS)


def _is_http(name: str) -> bool:
    root = name.split(".", 1)[0]
    last = name.rsplit(".", 1)[-1]
    if name in ("urllib.request.urlopen",) or last == "urlopen":
        return True
    return bool(root in _HTTP_ROOTS and last in _HTTP_ATTRS)


# --------------------------------------------------------------------------- #
# Quality rules (MCP0xx)
# --------------------------------------------------------------------------- #
def check_quality(module: Module, min_description_length: int, max_tools: int) -> list[Diagnostic]:
    out: list[Diagnostic] = []
    path = module.path

    registered: set[tuple[str, str]] = set()
    for ep in module.endpoints:
        desc = ep.description()
        if not desc or not desc.strip():
            out.append(
                _diag(
                    ep,
                    path,
                    ep.lineno,
                    ep.col,
                    "MCP001",
                    f"{ep.kind} '{ep.name}' has no description; the model cannot tell "
                    f"when to use it.",
                    Severity.ERROR,
                )
            )
        elif len(desc.strip()) < min_description_length:
            out.append(
                _diag(
                    ep,
                    path,
                    ep.lineno,
                    ep.col,
                    "MCP002",
                    f"{ep.kind} '{ep.name}' description is only {len(desc.strip())} chars; "
                    f"aim for >= {min_description_length} to guide tool selection.",
                    Severity.WARNING,
                )
            )

        if ep.kind != "tool":
            continue

        # MCP006 generic name
        if ep.exposed_name.lower() in _GENERIC_NAMES:
            out.append(
                _diag(
                    ep,
                    path,
                    ep.lineno,
                    ep.col,
                    "MCP006",
                    f"tool name '{ep.exposed_name}' is generic; use a specific, descriptive name.",
                    Severity.WARNING,
                )
            )

        # MCP008 duplicate registered name on the same server expression.
        key = (ep.receiver, ep.exposed_name)
        if key in registered:
            out.append(
                _diag(
                    ep,
                    path,
                    ep.lineno,
                    ep.col,
                    "MCP008",
                    f"duplicate tool name '{ep.exposed_name}' on '{ep.receiver}'; "
                    "choose a unique registered name.",
                    Severity.WARNING,
                )
            )
        registered.add(key)

        # MCP003 param type annotations
        for a in ep.user_params:
            if a.annotation is None:
                out.append(
                    _diag(
                        ep,
                        path,
                        a.lineno,
                        a.col_offset,
                        "MCP003",
                        f"parameter '{a.arg}' of tool '{ep.name}' has no type annotation.",
                        Severity.WARNING,
                    )
                )

        # MCP004 return type
        if ep.node.returns is None:
            out.append(
                _diag(
                    ep,
                    path,
                    ep.lineno,
                    ep.col,
                    "MCP004",
                    f"tool '{ep.name}' has no return type annotation.",
                    Severity.WARNING,
                )
            )

        # MCP005 undocumented params
        if ep.user_params and desc:
            low = desc.lower()
            documents = any(h in low for h in _DOC_PARAM_HEADERS) or all(
                a.arg in low for a in ep.user_params
            )
            if not documents:
                out.append(
                    _diag(
                        ep,
                        path,
                        ep.lineno,
                        ep.col,
                        "MCP005",
                        f"tool '{ep.name}' does not document its parameters in the docstring.",
                        Severity.INFO,
                    )
                )

    # MCP007 too many tools in one file
    n_tools = len(module.tools)
    if n_tools > max_tools:
        first = module.tools[0]
        out.append(
            _diag(
                first,
                path,
                1,
                0,
                "MCP007",
                f"file defines {n_tools} tools (> {max_tools}); consider splitting the "
                f"server to keep tool selection accurate.",
                Severity.INFO,
            )
        )
    return out


# --------------------------------------------------------------------------- #
# Security rules (MCP1xx) — MCP endpoints
# --------------------------------------------------------------------------- #
def check_security(module: Module) -> list[Diagnostic]:
    out: list[Diagnostic] = []
    path = module.path

    module_aliases = _import_aliases(_scope_nodes(module.tree.body))
    for ep in module.endpoints:
        nodes = list(_scope_nodes(ep.node.body))
        taint = _local_taint(nodes, ep.user_param_names)
        aliases = module_aliases | _import_aliases(nodes)
        for call in (n for n in nodes if isinstance(n, ast.Call)):
            name = _resolve_name(call.func, aliases)
            if not name:
                continue
            line, col = call.lineno, call.col_offset

            if _is_command_exec(name):
                if _has_shell_true(call):
                    out.append(
                        _diag(
                            ep,
                            path,
                            line,
                            col,
                            "MCP105",
                            f"{ep.kind} '{ep.name}' calls {name} with shell=True; "
                            "avoid shell execution.",
                            Severity.ERROR,
                        )
                    )
                p = _tainted_param(_argument(call, 0, "args", "command", "cmd"), taint)
                if p is not None:
                    out.append(
                        _diag(
                            ep,
                            path,
                            line,
                            col,
                            "MCP101",
                            f"{ep.kind} '{ep.name}': parameter '{p}' flows into {name}; possible "
                            f"command injection. Validate input or avoid shell execution.",
                            Severity.ERROR,
                        )
                    )

            elif name in (
                "eval",
                "exec",
                "compile",
                "builtins.eval",
                "builtins.exec",
                "builtins.compile",
            ):
                p = _tainted_param(_argument(call, 0, "source", "object"), taint)
                if p is not None:
                    out.append(
                        _diag(
                            ep,
                            path,
                            line,
                            col,
                            "MCP102",
                            f"{ep.kind} '{ep.name}': parameter '{p}' flows into {name}(); possible "
                            f"code injection.",
                            Severity.ERROR,
                        )
                    )

            elif name in {
                "pickle.load",
                "pickle.loads",
                "dill.load",
                "dill.loads",
                "cloudpickle.load",
                "cloudpickle.loads",
                "yaml.unsafe_load",
            }:
                p = _tainted_param(_argument(call, 0, "data", "file", "stream"), taint)
                if p is not None:
                    out.append(
                        _diag(
                            ep,
                            path,
                            line,
                            col,
                            "MCP106",
                            f"{ep.kind} '{ep.name}': parameter '{p}' reaches {name}; "
                            "avoid unsafe deserialization of untrusted input.",
                            Severity.ERROR,
                        )
                    )

            elif _is_file_open(name):
                last = name.rsplit(".", 1)[-1]
                if isinstance(call.func, ast.Attribute) and (
                    last in _FILE_ATTRS
                    or (last == "open" and name not in ("builtins.open", "io.open"))
                ):
                    p = _tainted_param(call.func.value, taint)
                else:
                    p = _tainted_param(_argument(call, 0, "file", "path", "src"), taint)
                    if p is None and last in ("rename", "replace"):
                        p = _tainted_param(_argument(call, 1, "dst"), taint)
                if p is not None:
                    out.append(
                        _diag(
                            ep,
                            path,
                            line,
                            col,
                            "MCP103",
                            f"{ep.kind} '{ep.name}': parameter '{p}' is used as a filesystem path "
                            f"in {name}; possible path traversal. Resolve and confine the path.",
                            Severity.WARNING,
                        )
                    )

            elif _is_http(name):
                position = 1 if name.rsplit(".", 1)[-1] == "request" else 0
                p = _tainted_param(_argument(call, position, "url"), taint)
                if p is not None:
                    out.append(
                        _diag(
                            ep,
                            path,
                            line,
                            col,
                            "MCP104",
                            f"{ep.kind} '{ep.name}': parameter '{p}' is used as a request URL in "
                            f"{name}; possible SSRF. Allowlist hosts before fetching.",
                            Severity.WARNING,
                        )
                    )
    return out


def run_all(module: Module, min_description_length: int, max_tools: int) -> list[Diagnostic]:
    diags: list[Diagnostic] = []
    diags.extend(check_quality(module, min_description_length, max_tools))
    diags.extend(check_security(module))
    return diags


def sort_key(d: Diagnostic) -> tuple[str, int, int, str]:
    return (d.path, d.line, d.col, d.code)


def dedupe(diags: Iterable[Diagnostic]) -> list[Diagnostic]:
    seen: set[tuple[str, int, int, str, str]] = set()
    out: list[Diagnostic] = []
    for d in diags:
        key = (d.path, d.line, d.col, d.code, d.message)
        if key not in seen:
            seen.add(key)
            out.append(d)
    return out
