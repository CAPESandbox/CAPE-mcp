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
    monkeypatch.setenv("CAPE_SSH_USER", "cape")
    monkeypatch.delenv("CAPE_USER", raising=False)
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
    assert "sudo" not in calls[0][1]

    # When SSH user differs (or is auto), wrap with sudo -n -u <CAPE_USER> -H sh -c
    monkeypatch.setenv("CAPE_SSH_USER", "auto")
    res_auto = json.loads(asyncio.run(dummy.tools["ops_check_yara"]("worker-1")))
    assert res_auto["ok"] is True
    assert "sudo -n -u cape -H sh -c" in calls[1][1]

    # Custom CAPE_USER is honored; invalid syntax falls back to cape
    monkeypatch.setenv("CAPE_USER", "cuckoo")
    asyncio.run(dummy.tools["ops_check_yara"]("worker-1"))
    assert "sudo -n -u cuckoo -H sh -c" in calls[2][1]

    monkeypatch.setenv("CAPE_USER", "cape;id")
    asyncio.run(dummy.tools["ops_check_yara"]("worker-1"))
    assert "sudo -n -u cape -H sh -c" in calls[3][1]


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


def test_api_ssh_tunnel_formats_target_for_auto_and_explicit_user(monkeypatch: pytest.MonkeyPatch) -> None:
    captured_argvs: List[Tuple[str, ...]] = []

    class _FakeProc:
        def __init__(self) -> None:
            self.returncode = None

        def terminate(self) -> None:
            self.returncode = 0

        async def wait(self) -> int:
            return 0

    class _FakeWriter:
        def close(self) -> None:
            pass

        async def wait_closed(self) -> None:
            pass

    async def fake_exec(*argv: str, **kwargs: Any) -> _FakeProc:
        captured_argvs.append(argv)
        return _FakeProc()

    async def fake_open_connection(host: str, port: int) -> Tuple[None, _FakeWriter]:
        return None, _FakeWriter()

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)
    monkeypatch.setattr(asyncio, "open_connection", fake_open_connection)
    monkeypatch.delenv("CAPE_SSH_CONTROL_PATH", raising=False)

    tunnel = ops._ApiSshTunnel()
    monkeypatch.setenv("CAPE_SSH_USER", "auto")
    asyncio.run(tunnel.ensure_started("cape-main:8000"))
    assert captured_argvs[-1][-1] == "cape-main"

    tunnel.close_sync()
    monkeypatch.setenv("CAPE_SSH_USER", "cape")
    asyncio.run(tunnel.ensure_started("cape-main:8000"))
    assert captured_argvs[-1][-1] == "cape@cape-main"
    tunnel.close_sync()

    # Even with CAPE_SSH_CONTROL_PATH set, ControlMaster=no and ControlPath=none must precede
    # ControlMaster=auto / ControlPath=<path> (OpenSSH first-match-wins) so ssh -N stays attached.
    monkeypatch.setenv("CAPE_SSH_CONTROL_PATH", "~/.ssh/c-%C")
    asyncio.run(tunnel.ensure_started("cape-main:8000"))
    argv = list(captured_argvs[-1])
    assert argv.index("ControlMaster=no") < argv.index("ControlMaster=auto")
    assert argv.index("ControlPath=none") < argv.index("ControlPath=~/.ssh/c-%C")
    tunnel.close_sync()


def test_ops_fleet_health_detects_drift(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CAPE_SSH_HOSTS", "worker-1")

    async def fake_ssh(host: str, remote_cmd: str, timeout: float = 60.0) -> Tuple[int, str, str]:
        return 0, (
            "KERNEL=6.8.0-1070-gcp\n"
            "BOOT=vmlinuz-6.8.0-1077-gcp\n"
            "KERNELS=linux-image-6.8.0-1070-gcp,linux-image-6.8.0-1077-gcp,\n"
            "REBOOT=yes\n"
            "HELD=\n"
            "QEMU=ii/9.2.0\n"
            "UPGRADABLE=qemu,\n"
            "APT_CACHE=64K\n"
            "TCP_MIGRATE=0\n"
            "DISK_ROOT=55% (120G free)\n"
            "SVC=cape-web:disabled/activating\n"
            "SVC=uwsgi:enabled/active\n"
            "PORT8000=LISTEN 0 2056 0.0.0.0:8000 users:((\"uwsgi\",pid=10,fd=5))\n"
        ), ""

    monkeypatch.setattr(ops, "_ssh_exec", fake_ssh)
    dummy = _DummyMCP()
    ops.register_ops_tools(dummy, lambda _: True)

    res = json.loads(asyncio.run(dummy.tools["ops_fleet_health"]()))
    host_info = res["hosts"][0]
    assert host_info["reachable"] is True
    assert host_info["reboot_required"] is True
    issues = " | ".join(host_info["issues"])
    assert "qemu is installed but NOT held" in issues
    assert "net.ipv4.tcp_migrate_req=0" in issues
    assert "legacy uwsgi is listening on port 8000" in issues
    assert "cape-web is disabled/activating" in issues
    assert "multiple kernels installed" in issues


def test_ops_service_action_and_legacy_uwsgi_guard(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CAPE_SSH_HOSTS", "worker-1")
    calls: List[str] = []

    async def fake_ssh(host: str, remote_cmd: str, timeout: float = 60.0) -> Tuple[int, str, str]:
        calls.append(remote_cmd)
        return 0, "ENABLED=disabled\nACTIVE=inactive\n", ""

    monkeypatch.setattr(ops, "_ssh_exec", fake_ssh)
    dummy = _DummyMCP()
    ops.register_ops_tools(dummy, lambda _: True)

    # Legacy uwsgi cannot be started or enabled
    bad_uwsgi = json.loads(asyncio.run(dummy.tools["ops_service_action"]("worker-1", "uwsgi", "start")))
    assert "only allows status/stop/disable" in bad_uwsgi["error"]

    # Legacy uwsgi can be disabled
    ok_uwsgi = json.loads(asyncio.run(dummy.tools["ops_service_action"]("worker-1", "uwsgi", "disable")))
    assert ok_uwsgi["ok"] is True
    assert "systemctl disable uwsgi" in calls[-1]

    # New allowlisted services (cape-dist, cape-pubsub) accepted
    ok_dist = json.loads(asyncio.run(dummy.tools["ops_service_action"]("worker-1", "cape-dist", "enable")))
    assert ok_dist["ok"] is True
    assert "systemctl enable cape-dist" in calls[-1]


def test_host_admin_and_disabled_ops_toggles(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("CAPE_ENABLE_HOST_ADMIN_TOOLS", raising=False)
    monkeypatch.delenv("CAPE_DISABLED_OPS_TOOLS", raising=False)
    dummy = _DummyMCP()
    ops.register_ops_tools(dummy, lambda _: True)
    assert "ops_fleet_health" in dummy.tools
    assert "ops_patch_host" not in dummy.tools
    assert "ops_reboot_host" not in dummy.tools
    assert "ops_ensure_sysctl" not in dummy.tools

    monkeypatch.setenv("CAPE_ENABLE_HOST_ADMIN_TOOLS", "true")
    monkeypatch.setenv("CAPE_DISABLED_OPS_TOOLS", "ops_reboot_host,ops_deploy")
    dummy2 = _DummyMCP()
    ops.register_ops_tools(dummy2, lambda _: True)
    assert "ops_patch_host" in dummy2.tools
    assert "ops_ensure_sysctl" in dummy2.tools
    assert "ops_reboot_host" not in dummy2.tools
    assert "ops_deploy" not in dummy2.tools


def test_ops_patch_host_refuses_unheld_qemu(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CAPE_SSH_HOSTS", "worker-1")
    monkeypatch.setenv("CAPE_ENABLE_HOST_ADMIN_TOOLS", "true")

    async def fake_ssh(host: str, remote_cmd: str, timeout: float = 60.0) -> Tuple[int, str, str]:
        if "QEMU_STATE=" in remote_cmd:
            return 0, "QEMU_STATE=ii\nRUNNING=6.8.0-1070-gcp\nKERNELS=linux-image-6.8.0-1070-gcp,\n", ""
        raise AssertionError(f"Should not execute apt-get when qemu is unheld: {remote_cmd}")

    monkeypatch.setattr(ops, "_ssh_exec", fake_ssh)
    dummy = _DummyMCP()
    ops.register_ops_tools(dummy, lambda _: True)

    res = json.loads(asyncio.run(dummy.tools["ops_patch_host"]("worker-1", dry_run=False)))
    assert res["ok"] is False
    assert "qemu is installed but NOT held" in res["error"]


def test_ops_patch_host_custom_kernel_packages(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CAPE_SSH_HOSTS", "worker-1")
    monkeypatch.setenv("CAPE_ENABLE_HOST_ADMIN_TOOLS", "true")
    monkeypatch.setenv("CAPE_KERNEL_PACKAGES", "linux-generic,linux-headers-generic")
    calls: List[str] = []

    async def fake_ssh(host: str, remote_cmd: str, timeout: float = 60.0) -> Tuple[int, str, str]:
        calls.append(remote_cmd)
        if "QEMU_STATE=" in remote_cmd:
            return 0, "QEMU_STATE=hi\nRUNNING=6.8.0-1070-generic\nKERNELS=linux-image-6.8.0-1070-generic,\n", ""
        return 0, "ok\n", ""

    monkeypatch.setattr(ops, "_ssh_exec", fake_ssh)
    dummy = _DummyMCP()
    ops.register_ops_tools(dummy, lambda _: True)

    res = json.loads(asyncio.run(dummy.tools["ops_patch_host"]("worker-1", stage_kernel=True, dry_run=False)))
    assert res["ok"] is True
    assert "linux-generic linux-headers-generic" in calls[-1]


def test_ops_ensure_sysctl_and_reboot_no_wait(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CAPE_SSH_HOSTS", "worker-1")
    monkeypatch.setenv("CAPE_ENABLE_HOST_ADMIN_TOOLS", "true")
    calls: List[str] = []

    async def fake_ssh(host: str, remote_cmd: str, timeout: float = 60.0) -> Tuple[int, str, str]:
        calls.append(remote_cmd)
        if "tcp_migrate_req" in remote_cmd:
            return 0, "net.ipv4.tcp_migrate_req = 1\n1\n", ""
        return 0, "Running timer\n", ""

    monkeypatch.setattr(ops, "_ssh_exec", fake_ssh)
    dummy = _DummyMCP()
    ops.register_ops_tools(dummy, lambda _: True)

    sys_res = json.loads(asyncio.run(dummy.tools["ops_ensure_sysctl"]("worker-1")))
    assert sys_res["ok"] is True
    assert sys_res["tcp_migrate_req"] == "1"

    reb_res = json.loads(asyncio.run(dummy.tools["ops_reboot_host"]("worker-1", wait_and_verify=False)))
    assert reb_res["ok"] is True
    assert reb_res["reboot_scheduled"] is True
    assert "systemd-run --on-active=2s systemctl reboot" in calls[-1]


