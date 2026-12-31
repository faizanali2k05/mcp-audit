"""Tests for mcp-lintguard."""

from __future__ import annotations

from pathlib import Path

import pytest

from mcp_lintguard import LintConfig, find_endpoints, lint_source
from mcp_lintguard.cli import main
from mcp_lintguard.linter import lint_file

FIXTURES = Path(__file__).parent / "fixtures"


def codes(source: str, config: LintConfig | None = None) -> list[str]:
    return [d.code for d in lint_source("<test>", source, config or LintConfig())]


# --------------------------------------------------------------------------- #
# Detection
# --------------------------------------------------------------------------- #
def test_detects_tool_decorators():
    import ast

    src = (
        "@mcp.tool()\n"
        "def a(x: int) -> int:\n    '...'\n    return x\n"
        "@app.tool\n"
        "def b(x: int) -> int:\n    '...'\n    return x\n"
        "@srv.resource('r://x')\n"
        "def c() -> str:\n    '...'\n    return 'x'\n"
    )
    eps = find_endpoints(ast.parse(src))
    kinds = sorted(e.kind for e in eps)
    assert kinds == ["resource", "tool", "tool"]


def test_ignores_plain_functions():
    src = "def helper(x):\n    return x\n"
    assert codes(src) == []


# --------------------------------------------------------------------------- #
# Quality rules
# --------------------------------------------------------------------------- #
def test_missing_description_is_error():
    src = "@mcp.tool()\ndef sum_two(a: int, b: int) -> int:\n    return a + b\n"
    assert "MCP001" in codes(src)


def test_short_description_warns():
    src = "@mcp.tool()\ndef sum_two(a: int, b: int) -> int:\n    'add'\n    return a + b\n"
    cs = codes(src)
    assert "MCP002" in cs and "MCP001" not in cs


def test_untyped_param_and_missing_return():
    src = (
        "@mcp.tool()\ndef sum_two(a, b):\n    'add two numbers together nicely'\n    return a + b\n"
    )
    cs = codes(src)
    assert cs.count("MCP003") == 2
    assert "MCP004" in cs


def test_generic_name_warns():
    src = "@mcp.tool()\ndef run(target: str) -> str:\n    'do the thing with the target value'\n    return target\n"
    assert "MCP006" in codes(src)


def test_good_server_is_clean():
    diags = lint_file(FIXTURES / "good_server.py", LintConfig())
    assert diags == [], [d.format_text() for d in diags]


# --------------------------------------------------------------------------- #
# Security rules
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize(
    "body, expected",
    [
        (
            "import subprocess\n@mcp.tool()\ndef t(cmd: str) -> None:\n    'run a shell command for the user'\n    subprocess.run(cmd, shell=True)\n",
            {"MCP101", "MCP105"},
        ),
        (
            "import os\n@mcp.tool()\ndef t(name: str) -> None:\n    'remove a file chosen by the user'\n    os.system('rm ' + name)\n",
            {"MCP101"},
        ),
        (
            "@mcp.tool()\ndef t(expr: str) -> int:\n    'evaluate the arithmetic expression'\n    return eval(expr)\n",
            {"MCP102"},
        ),
        (
            "@mcp.tool()\ndef t(path: str) -> str:\n    'read the given file from disk'\n    return open(path).read()\n",
            {"MCP103"},
        ),
        (
            "import requests\n@mcp.tool()\ndef t(url: str) -> str:\n    'fetch the given URL over http'\n    return requests.get(url).text\n",
            {"MCP104"},
        ),
    ],
)
def test_security_rules(body, expected):
    assert expected.issubset(set(codes(body)))


def test_safe_call_not_flagged():
    # constant command, no user param -> no injection finding
    src = (
        "import subprocess\n@mcp.tool()\ndef t(flag: bool) -> None:\n"
        "    'list the current working directory contents'\n"
        "    subprocess.run(['ls', '-la'])\n"
    )
    cs = codes(src)
    assert "MCP101" not in cs and "MCP105" not in cs


# --------------------------------------------------------------------------- #
# Suppression + selection
# --------------------------------------------------------------------------- #
def test_noqa_blanket_suppresses_line():
    src = "@mcp.tool()\ndef sum_two(a: int, b: int) -> int:  # noqa\n    return a + b\n"
    assert "MCP001" not in codes(src)


def test_noqa_specific_code():
    src = "@mcp.tool()\ndef sum_two(a: int, b: int) -> int:  # noqa: MCP001\n    return a + b\n"
    assert "MCP001" not in codes(src)


def test_ignore_config():
    src = "@mcp.tool()\ndef sum_two(a: int, b: int) -> int:\n    return a + b\n"
    cfg = LintConfig(ignore=frozenset({"MCP001"}))
    assert "MCP001" not in codes(src, cfg)


def test_select_only_security():
    src = "import os\n@mcp.tool()\ndef run(name):\n    os.system('rm ' + name)\n"
    cfg = LintConfig(select=frozenset({"security"}))
    cs = codes(src, cfg)
    assert cs and all(c.startswith("MCP1") for c in cs)


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def test_cli_exit_code_on_errors(capsys):
    rc = main([str(FIXTURES / "bad_server.py")])
    assert rc == 1
    out = capsys.readouterr().out
    assert "MCP101" in out


def test_cli_clean_exit(capsys):
    rc = main([str(FIXTURES / "good_server.py")])
    assert rc == 0
