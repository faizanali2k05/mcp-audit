"""A clean, well-documented MCP server used as a lint fixture (expects zero findings)."""

import shutil
from pathlib import Path

from fastmcp import FastMCP

mcp = FastMCP("good-server")

ALLOWED_ROOT = Path("/srv/data").resolve()


@mcp.tool()
def celsius_to_fahrenheit(celsius: float) -> float:
    """Convert a temperature in degrees Celsius to degrees Fahrenheit.

    Args:
        celsius: The temperature in degrees Celsius.
    """
    return celsius * 9 / 5 + 32


@mcp.tool()
def word_count(text: str) -> int:
    """Count the number of whitespace-separated words in the given text.

    Args:
        text: The text whose words should be counted.
    """
    return len(text.split())


@mcp.tool()
def free_disk_bytes(mount_point: str) -> int:
    """Return the number of free bytes on the filesystem for a mount point.

    Args:
        mount_point: An absolute path identifying the filesystem to inspect.
    """
    usage = shutil.disk_usage(mount_point)
    return usage.free
