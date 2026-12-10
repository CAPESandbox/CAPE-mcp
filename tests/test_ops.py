"""Unit tests for opt-in SSH/deploy operations tools (cape_mcp.ops)."""

from __future__ import annotations

import asyncio
import hashlib
import json
from pathlib import Path
from typing import Any, Callable, Dict, List, Tuple

import pytest

from cape_mcp import ops


class _DummyMCP:
    def __init__(self) -> None:
        self.tools: Dict[str, Callable[..., Any]] = {}

    def tool(self):
        def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
            self.tools[func.__name__] = func
            return func

        return decorator


def test_is_ops_enabled_default_false(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("CAPE_ENABLE_OPS_TOOLS", raising=False)
    assert ops.is_ops_enabled() is False
    monkeypatch.setenv("CAPE_ENABLE_OPS_TOOLS", "true")
    assert ops.is_ops_enabled() is True


def test_register_ops_tools_respects_section_filter() -> None:
    dummy = _DummyMCP()
    ops.register_ops_tools(dummy, lambda section: section in ("ops_nodes", "ops_yara"))
    assert sorted(dummy.tools.keys()) == ["ops_check_yara", "ops_list_nodes"]


def test_host_allowlist_and_injection_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CAPE_SSH_HOSTS", "worker-1,worker-2")
    monkeypatch.delenv("CAPE_DISTRIBUTED_API_URL", raising=False)
    dummy = _DummyMCP()
    ops.register_ops_tools(dummy, lambda _: True)

    res_unlisted = json.loads(asyncio.run(dummy.tools["ops_check_yara"]("evil-host")))
    assert "not in the configured allowlist" in res_unlisted["error"]

    res_inject = json.loads(asyncio.run(dummy.tools["ops_check_yara"]("worker-1;id")))
    assert "Invalid host syntax" in res_inject["error"]


def test_ops_check_yara_success(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CAPE_SSH_HOSTS", "worker-1")
    monkeypatch.setenv("CAPE_ROOT", "/opt/CAPEv2")
    monkeypatch.setenv("CAPE_VENV_PYTHON", "/opt/CAPEv2/.venv/bin/python")
    calls: List[Tuple[str, str]] = []

    async def fake_ssh(host: str, remote_cmd: str, timeout: float = 60.0) -> Tuple[int, str, str]:
        calls.append((host, remote_cmd))
        return 0, "YARA_OK\n", ""

    monkeypatch.setattr(ops, "_ssh_exec", fake_ssh)
    dummy = _DummyMCP()
    ops.register_ops_tools(dummy, lambda _: True)

    res = json.loads(asyncio.run(dummy.tools["ops_check_yara"]("worker-1")))
    assert res["ok"] is True
    assert calls[0][0] == "worker-1"
    assert "File.init_yara(raise_exception=True)" in calls[0][1]


def test_ops_install_wheel_flow_and_validation(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    whl = tmp_path / "demo_pkg-1.0.0-py3-none-any.whl"
    whl.write_bytes(b"PK\x03\x04dummy-wheel")
    expected_sha = hashlib.sha256(whl.read_bytes()).hexdigest()

    monkeypatch.setenv("CAPE_SSH_HOSTS", "worker-1")
    monkeypatch.setenv("CAPE_ALLOWED_WHEEL_DIR", str(tmp_path))

    async def fake_scp(local_path: Path, host: str, remote_path: str, timeout: float = 60.0) -> Tuple[int, str, str]:
        assert local_path == whl.resolve()
        assert host == "worker-1"
        assert remote_path.endswith(whl.name)
        return 0, "", ""

    async def fake_ssh(host: str, remote_cmd: str, timeout: float = 60.0) -> Tuple[int, str, str]:
        if "sha256sum" in remote_cmd:
            return 0, f"{expected_sha}\n", ""
        if "pip install" in remote_cmd:
            return 0, "Installed demo-pkg\n", ""
        if "import_module" in remote_cmd:
            return 0, "1.0.0\n", ""
        raise AssertionError(f"Unexpected remote_cmd: {remote_cmd}")

    monkeypatch.setattr(ops, "_scp_upload", fake_scp)
    monkeypatch.setattr(ops, "_ssh_exec", fake_ssh)

    dummy = _DummyMCP()
    ops.register_ops_tools(dummy, lambda _: True)

    res = json.loads(asyncio.run(dummy.tools["ops_install_wheel"]("worker-1", str(whl), "demo_pkg")))
    assert res["ok"] is True
    assert res["sha256"] == expected_sha
    assert res["import_check"]["ok"] is True
    assert res["import_check"]["version"] == "1.0.0"

    # Reject invalid import_check identifier
    bad_ident = json.loads(asyncio.run(dummy.tools["ops_install_wheel"]("worker-1", str(whl), "os;id")))
    assert "Invalid import_check" in bad_ident["error"]


def test_ops_restart_and_logs_allowlists(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CAPE_SSH_HOSTS", "worker-1")
    dummy = _DummyMCP()
    ops.register_ops_tools(dummy, lambda _: True)

    bad_svc = json.loads(asyncio.run(dummy.tools["ops_restart_service"]("worker-1", "sshd")))
    assert "not in allowlist" in bad_svc["error"]

    bad_log = json.loads(asyncio.run(dummy.tools["ops_get_logs"]("worker-1", log_file="../../etc/passwd")))
    assert "Invalid log_file" in bad_log["error"]


def test_ops_reprocess_and_deploy_dry_run_default(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    deploy_sh = tmp_path / "deploy.sh"
    deploy_sh.write_text("#!/bin/bash\nexit 0\n")
    deploy_sh.chmod(0o755)

    monkeypatch.setenv("CAPE_SSH_HOSTS", "worker-1")
    monkeypatch.setenv("CAPE_DEPLOY_SCRIPT", str(deploy_sh))
    captured: List[List[str]] = []

    async def fake_subproc(argv: List[str], timeout: float = 60.0) -> Tuple[int, str, str]:
        captured.append(argv)
        return 0, "ok\n", ""

    monkeypatch.setattr(ops, "_run_subprocess", fake_subproc)
    dummy = _DummyMCP()
    ops.register_ops_tools(dummy, lambda _: True)

    bad_tid = json.loads(asyncio.run(dummy.tools["ops_reprocess_task"]("worker-1", 0)))
    assert "Invalid task_id" in bad_tid["error"]

    res = json.loads(asyncio.run(dummy.tools["ops_deploy"]("worker-1")))
    assert res["ok"] is True
    assert res["dry_run"] is True
    assert "--dry-run" in captured[0]
    assert "--verify" in captured[0]


def test_resolve_api_base_url_with_and_without_tunnel(monkeypatch: pytest.MonkeyPatch) -> None:
    # Without CAPE_API_SSH_TUNNEL, API URL passes through untouched.
    monkeypatch.delenv("CAPE_API_SSH_TUNNEL", raising=False)
    assert asyncio.run(ops.resolve_api_base_url("http://10.0.0.5:8000/apiv2")) == "http://10.0.0.5:8000/apiv2"

    # With CAPE_API_SSH_TUNNEL set, host/port is rewritten to loopback while preserving path.
    monkeypatch.setenv("CAPE_API_SSH_TUNNEL", "cape-main:8000")

    async def fake_ensure(spec: str) -> int:
        assert spec == "cape-main:8000"
        return 43210

    monkeypatch.setattr(ops._api_tunnel, "ensure_started", fake_ensure)
    assert asyncio.run(ops.resolve_api_base_url("https://cape.example/apiv2")) == "http://127.0.0.1:43210/apiv2"

    # Invalid tunnel spec raises ValueError.
    with pytest.raises(ValueError):
        ops._ApiSshTunnel._parse_tunnel_spec("bad host;id:8000")
    with pytest.raises(ValueError):
        ops._ApiSshTunnel._parse_tunnel_spec("cape-main:99999")

