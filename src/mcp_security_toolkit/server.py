"""A local MCP server that exposes open-source security scanners as tools.

The server speaks MCP over stdio (via FastMCP), so any MCP client — the
Inspector, a local Ollama model through Cline/ollmcp, or Claude — can spawn it
and call the tools below. Each tool wraps an open-source scanner and returns
structured JSON, so the agent reasons over machine-readable findings.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("mcp-security-toolkit")

# Generous ceiling: a filesystem scan of a large repo can take a while, but we
# never want a wedged scanner to hang the client forever.
_SCAN_TIMEOUT_SECONDS = 600


def _require(binary: str) -> None:
    """Raise a clear error if ``binary`` is not installed / on PATH."""
    if shutil.which(binary) is None:
        raise RuntimeError(
            f"`{binary}` is not installed or not on PATH. "
            f"Install it first (see the README Prerequisites)."
        )


def _resolve(path: str) -> Path:
    """Expand, resolve and existence-check a user-supplied path."""
    target = Path(path).expanduser().resolve()
    if not target.exists():
        raise FileNotFoundError(f"path does not exist: {target}")
    return target


@mcp.tool()
def trivy_fs_scan(
    path: str,
    severity: str = "HIGH,CRITICAL",
    ignore_unfixed: bool = True,
) -> dict[str, Any]:
    """Scan a local filesystem path for known vulnerabilities with Trivy.

    Args:
        path: Directory or file to scan (absolute, or relative to the server's
            working directory).
        severity: Comma-separated severities to report, e.g. "CRITICAL" or
            "HIGH,CRITICAL".
        ignore_unfixed: Skip vulnerabilities that have no fix available
            (cuts noise you can't act on).

    Returns:
        The parsed Trivy JSON report.
    """
    target = _resolve(path)
    _require("trivy")

    cmd = ["trivy", "fs", "--format", "json", "--quiet", "--severity", severity]
    if ignore_unfixed:
        cmd.append("--ignore-unfixed")
    cmd.append(str(target))

    proc = subprocess.run(
        cmd, capture_output=True, text=True, timeout=_SCAN_TIMEOUT_SECONDS
    )
    if not proc.stdout.strip():
        raise RuntimeError(
            f"trivy produced no output (exit {proc.returncode}): {proc.stderr.strip()}"
        )
    return json.loads(proc.stdout)


@mcp.tool()
def gitleaks_scan(path: str) -> dict[str, Any]:
    """Scan a local path for hard-coded secrets / credentials with Gitleaks.

    Scans the directory as plain files (it does not require a git history), so it
    works on any checkout or unpacked archive.

    Args:
        path: Directory to scan (absolute, or relative to the server's working
            directory).

    Returns:
        A dict with ``count`` (number of findings) and ``findings`` (the raw
        Gitleaks JSON report).
    """
    target = _resolve(path)
    _require("gitleaks")

    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp) / "gitleaks.json"
        cmd = [
            "gitleaks",
            "dir",
            str(target),
            "--report-format",
            "json",
            "--report-path",
            str(report),
            # Exit 0 even when leaks are found: "leaks found" is a successful
            # scan, not a tool failure.
            "--exit-code",
            "0",
        ]
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=_SCAN_TIMEOUT_SECONDS
        )
        if not report.exists():
            raise RuntimeError(
                f"gitleaks failed (exit {proc.returncode}): {proc.stderr.strip()}"
            )
        findings = json.loads(report.read_text() or "[]")

    return {"count": len(findings), "findings": findings}


def main() -> None:
    """Console-script entry point: run the server over stdio."""
    mcp.run()


if __name__ == "__main__":
    main()
