"""Smoke tests — they don't require the scanner binaries to be installed."""

import pytest

from mcp_security_toolkit import server


def test_server_is_named():
    assert server.mcp.name == "mcp-security-toolkit"


def test_all_tools_are_callable():
    for name in ("trivy_fs_scan", "gitleaks_scan", "checkov_scan", "semgrep_scan"):
        assert callable(getattr(server, name))


def test_require_raises_on_missing_binary():
    with pytest.raises(RuntimeError):
        server._require("definitely-not-a-real-binary-xyz")


def test_resolve_raises_on_missing_path():
    with pytest.raises(FileNotFoundError):
        server._resolve("/no/such/path/should/ever/exist/xyz")


def test_resolve_returns_existing_path(tmp_path):
    assert server._resolve(str(tmp_path)) == tmp_path.resolve()
