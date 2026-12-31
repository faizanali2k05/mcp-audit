"""Regression coverage for static security analysis and reporting."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from mcp_lintguard import LintConfig, lint_source
from mcp_lintguard.cli import main
from mcp_lintguard.linter import lint_paths


def findings(body: str, imports: str = "", param: str = "value: str") -> set[str]:
    source = (
        imports + "\n@mcp.tool()\ndef inspect_input(" + param + ") -> None:\n"
        "    'Inspect the supplied value for the user.'\n"
        + "\n".join("    " + line for line in body.splitlines())
    )
    return {d.code for d in lint_source("example.py", source, LintConfig())}


@pytest.mark.parametrize(
    ("imports", "body", "expected"),
    [
        ("import subprocess as sp", "local = value\nsp.run(local)", "MCP101"),
        ("from subprocess import run as invoke", "invoke(args=value)", "MCP101"),
        ("from os import system as execute", "a = value\nb = a\nexecute(b)", "MCP101"),
        ("import builtins as b", "b.eval(value)", "MCP102"),
        ("from pathlib import Path", "Path(value).read_text()", "MCP103"),
        ("from pathlib import Path", "p = Path(value)\np.read_text()", "MCP103"),
        ("", "open(file=value)", "MCP103"),
        ("import os", "os.rename('fixed', value)", "MCP103"),
        ("import requests as req", "url = value\nreq.get(url=url)", "MCP104"),
        ("from httpx import request", "request('GET', value)", "MCP104"),
    ],
)
def test_alias_and_assignment_detection(imports: str, body: str, expected: str) -> None:
    assert expected in findings(body, imports)


def test_http_payload_not_url() -> None:
    assert "MCP104" not in findings(
        "requests.post('https://example.invalid', json={'text': value})", "import requests"
    )


def test_file_write_payload_not_path() -> None:
    assert "MCP103" not in findings(
        "Path('/tmp/fixed').write_text(value)", "from pathlib import Path"
    )


def test_scope_excludes_nested_function() -> None:
    assert "MCP102" not in findings("def helper():\n    eval(value)\nreturn None")


def test_context_name_is_not_automatically_trusted() -> None:
    assert "MCP102" in findings("eval(context)", param="context: str")


def test_resource_endpoint_security() -> None:
    source = "@mcp.resource('file://{name}')\ndef read(name: str):\n    return open(name)\n"
    assert "MCP103" in {d.code for d in lint_source("resource.py", source, LintConfig())}


def test_noqa_inside_string_is_not_suppression() -> None:
    assert "MCP102" in findings("eval(value + '# noqa: MCP102')")


def test_noqa_scoped_comment_with_explanation() -> None:
    assert "MCP102" not in findings("eval(value)  # noqa: MCP102  # reviewed")


def test_malformed_noqa_does_not_suppress() -> None:
    assert "MCP102" in findings("eval(value)  # noqa: WRONG")


def test_missing_path_and_empty_directory_fail(tmp_path: Path) -> None:
    assert main([str(tmp_path / "missing.py"), "--select", "security"]) == 1
    assert main([str(tmp_path)]) == 1


def test_security_filter_reports_parse_errors() -> None:
    config = LintConfig(select=frozenset({"security"}))
    assert [d.code for d in lint_source("broken.py", "def (", config)] == ["MCP000"]


def test_source_encoding_cookie(tmp_path: Path) -> None:
    path = tmp_path / "latin.py"
    path.write_bytes("# coding: latin-1\n# café\n".encode("latin-1"))
    report = lint_paths([str(path)], LintConfig())
    assert report.files_checked == 1
    assert report.diagnostics == []


def test_sarif_format(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "scan me.py"
    path.write_text("@mcp.tool()\ndef example():\n    pass\n")
    assert main([str(path), "--format", "sarif"]) == 1
    output = json.loads(capsys.readouterr().out)
    assert output["version"] == "2.1.0"
    run = output["runs"][0]
    assert run["tool"]["driver"]["name"] == "mcp-lintguard"
    result = next(item for item in run["results"] if item["ruleId"] == "MCP001")
    assert result["level"] == "error"
    assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].endswith(
        "scan%20me.py"
    )


def test_unsafe_deserialization_alias() -> None:
    assert "MCP106" in findings("data = value\nload(data)", "from pickle import loads as load")


def test_safe_yaml_loader_not_flagged() -> None:
    assert "MCP106" not in findings("yaml.safe_load(value)", "import yaml")


def test_registered_tool_name_and_duplicate() -> None:
    source = (
        "@mcp.tool(name='lookup_customer')\ndef run():\n    'Look up a customer by identifier.'\n"
        "@mcp.tool(name='lookup_customer')\ndef another():\n    'Look up a customer by identifier.'\n"
        "@other.tool(name='lookup_customer')\ndef third():\n    'Look up a customer.'\n"
    )
    codes = [d.code for d in lint_source("example.py", source, LintConfig())]
    assert codes.count("MCP008") == 1
    assert "MCP006" not in codes
