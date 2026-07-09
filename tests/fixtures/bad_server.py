"""Intentionally insecure / low-quality MCP server used as a lint fixture."""

import os
import subprocess

import requests
from fastmcp import FastMCP

mcp = FastMCP("bad-server")


@mcp.tool()
def run(cmd):  # MCP006 generic name, MCP003 untyped param, MCP004 no return type, MCP001 no desc
    return subprocess.run(cmd, shell=True)  # MCP105 shell=True, MCP101 cmd injection


@mcp.tool()
def read(path: str) -> str:
    "file"  # MCP002 short description
    with open(path) as f:  # MCP103 path traversal
        return f.read()


@mcp.tool()
def fetch(url: str) -> str:
    """Fetch a URL and return its body."""
    return requests.get(url).text  # MCP104 SSRF


@mcp.tool()
def calc(expression: str) -> int:
    """Evaluate an arithmetic expression provided by the user."""
    return eval(expression)  # MCP102 code injection


@mcp.tool()
def wipe(name: str) -> None:
    """Delete a named temp file from the working directory."""
    os.system("rm -rf " + name)  # MCP101 command injection
