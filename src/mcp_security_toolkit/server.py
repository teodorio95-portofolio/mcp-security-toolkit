"""A local MCP server that exposes open-source security scanners as tools.

The server speaks MCP over stdio (via FastMCP), so any MCP client — the
Inspector, a local Ollama model through Cline/ollmcp, or Claude — can spawn it
and call the tools below. Each tool wraps an open-source scanner and returns
structured JSON, so the agent reasons over machine-readable findings.

Scanners that can produce huge reports (Checkov, Semgrep) return a *compact*,
filtered summary instead of the raw output: only the findings that matter,
trimmed to a few fields and capped at ``max_findings``, so the JSON stays small
enough for an LLM's context window.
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

# Default cap on how many findings a tool returns, to keep the JSON small enough
# for a model's context window. The full count is always reported separately.
_DEFAULT_MAX_FINDINGS = 50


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


@mcp.tool()
def checkov_scan(
    path: str,
    max_findings: int = _DEFAULT_MAX_FINDINGS,
) -> dict[str, Any]:
    """Scan Infrastructure-as-Code for misconfigurations with Checkov.

    Covers Terraform, Kubernetes manifests, Dockerfiles, Helm, CloudFormation,
    etc. Returns a *compact* summary — only the failed checks, trimmed to the
    fields that matter and capped at ``max_findings`` — so the JSON stays small.

    Args:
        path: Directory to scan.
        max_findings: Maximum number of failed checks to return. The rest are
            still counted in ``summary``, just omitted from ``findings``.

    Returns:
        A dict with ``summary`` (failed/passed counts), ``shown``, ``truncated``
        and ``findings`` (the compact list of failed checks).
    """
    target = _resolve(path)
    _require("checkov")

    # --compact drops the inline code blocks from the JSON (the biggest source of
    # bloat); --quiet silences the banner on stderr.
    cmd = [
        "checkov",
        "--directory",
        str(target),
        "--output",
        "json",
        "--compact",
        "--quiet",
    ]
    proc = subprocess.run(
        cmd, capture_output=True, text=True, timeout=_SCAN_TIMEOUT_SECONDS
    )
    if not proc.stdout.strip():
        raise RuntimeError(
            f"checkov produced no output (exit {proc.returncode}): {proc.stderr.strip()}"
        )
    raw = json.loads(proc.stdout)

    # Checkov returns a single object for one framework, or a list when several
    # frameworks are detected in the same tree. Normalise to a list.
    blocks = raw if isinstance(raw, list) else [raw]

    findings: list[dict[str, Any]] = []
    failed_total = 0
    passed_total = 0
    for block in blocks:
        results = block.get("results", {})
        passed_total += len(results.get("passed_checks", []))
        block_failed = results.get("failed_checks", [])
        failed_total += len(block_failed)
        for c in block_failed:
            findings.append(
                {
                    "id": c.get("check_id"),
                    "name": c.get("check_name"),
                    "file": c.get("file_path"),
                    "lines": c.get("file_line_range"),
                    "resource": c.get("resource"),
                    "severity": c.get("severity"),
                    "guideline": c.get("guideline"),
                }
            )

    return {
        "summary": {"failed": failed_total, "passed": passed_total},
        "shown": min(len(findings), max_findings),
        "truncated": len(findings) > max_findings,
        "findings": findings[:max_findings],
    }


@mcp.tool()
def semgrep_scan(
    path: str,
    config: str = "auto",
    severity: str = "ERROR,WARNING",
    max_findings: int = _DEFAULT_MAX_FINDINGS,
) -> dict[str, Any]:
    """Run static analysis (SAST) on source code with Semgrep.

    Returns a *compact* summary — each finding trimmed to id/path/line/severity/
    message, filtered by severity and capped at ``max_findings`` — so the JSON
    stays small.

    Args:
        path: Directory or file to scan.
        config: Semgrep ruleset. "auto" picks rules by language (fetches them
            from the registry on first use, so it needs network once); or a
            registry pack like "p/security-audit", or a local path to rules.
        severity: Comma-separated severities to keep (ERROR, WARNING, INFO).
        max_findings: Maximum number of findings to return. The full number is
            still reported in ``count``.

    Returns:
        A dict with ``count``, ``shown``, ``truncated`` and ``findings``.
    """
    target = _resolve(path)
    _require("semgrep")

    wanted = {s.strip().upper() for s in severity.split(",") if s.strip()}
    cmd = ["semgrep", "scan", "--json", "--quiet", "--config", config, str(target)]
    proc = subprocess.run(
        cmd, capture_output=True, text=True, timeout=_SCAN_TIMEOUT_SECONDS
    )
    if not proc.stdout.strip():
        raise RuntimeError(
            f"semgrep produced no output (exit {proc.returncode}): {proc.stderr.strip()}"
        )
    raw = json.loads(proc.stdout)

    findings: list[dict[str, Any]] = []
    for r in raw.get("results", []):
        extra = r.get("extra", {})
        sev = (extra.get("severity") or "").upper()
        if wanted and sev not in wanted:
            continue
        findings.append(
            {
                "id": r.get("check_id"),
                "path": r.get("path"),
                "line": r.get("start", {}).get("line"),
                "severity": sev,
                "message": extra.get("message"),
            }
        )

    return {
        "count": len(findings),
        "shown": min(len(findings), max_findings),
        "truncated": len(findings) > max_findings,
        "findings": findings[:max_findings],
    }


def main() -> None:
    """Console-script entry point: run the server over stdio."""
    mcp.run()


if __name__ == "__main__":
    main()
