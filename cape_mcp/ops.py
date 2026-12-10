"""Optional SSH / deployment operations tools for CAPE MCP Server.

Disabled by default; enable explicitly via ``CAPE_ENABLE_OPS_TOOLS=true``.
All host-targeted commands enforce a strict host allowlist (``CAPE_SSH_HOSTS``
and optional ``CAPE_DISTRIBUTED_API_URL``) and use fixed parameterized command
templates with ``BatchMode=yes`` SSH (no arbitrary remote shell execution).
"""

from __future__ import annotations

import asyncio
import atexit
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import socket
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import httpx

_SAFE_HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$")
_SAFE_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*$")
_SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_DEFAULT_ALLOWED_SERVICES = ("cape-processor", "cape", "cape-rooter", "cape-web")


def is_ops_enabled() -> bool:
    """Return True only when CAPE_ENABLE_OPS_TOOLS is explicitly enabled."""
    return os.environ.get("CAPE_ENABLE_OPS_TOOLS", "false").strip().lower() in ("1", "true", "yes")


def _get_ssh_user() -> str:
    return os.environ.get("CAPE_SSH_USER", "cape").strip() or "cape"


def _get_cape_root() -> str:
    return os.environ.get("CAPE_ROOT", "/opt/CAPEv2").rstrip("/") or "/opt/CAPEv2"


def _get_venv_python() -> str:
    default_py = f"{_get_cape_root()}/.venv/bin/python"
    return os.environ.get("CAPE_VENV_PYTHON", default_py).strip() or default_py


def _get_allowed_services() -> List[str]:
    raw = os.environ.get("CAPE_ALLOWED_SERVICES", "")
    if raw.strip():
        return [s.strip() for s in raw.split(",") if s.strip() and _SAFE_FILENAME_RE.match(s.strip())]
    return list(_DEFAULT_ALLOWED_SERVICES)


def _get_static_hosts() -> List[str]:
    raw = os.environ.get("CAPE_SSH_HOSTS", "")
    hosts: List[str] = []
    for item in raw.split(","):
        h = item.strip()
        if h and _SAFE_HOST_RE.match(h) and h not in hosts:
            hosts.append(h)
    return hosts


async def _discover_distributed_hosts() -> List[str]:
    """Query optional CAPE distributed API (e.g. http://master:9003/node) for active nodes."""
    url = os.environ.get("CAPE_DISTRIBUTED_API_URL", "").strip()
    if not url:
        return []
    hosts: List[str] = []
    try:
        async with httpx.AsyncClient(timeout=3.0) as client:
            resp = await client.get(url)
            resp.raise_for_status()
            payload = resp.json()
        for node in payload.get("nodes", []):
            node_url = str(node.get("url", ""))
            # Extract hostname from http(s)://host:port/...
            if "://" in node_url:
                host_port = node_url.split("://", 1)[1].split("/", 1)[0]
                host = host_port.split(":", 1)[0].strip()
                if host and _SAFE_HOST_RE.match(host) and host not in hosts:
                    hosts.append(host)
    except Exception:
        return []
    return hosts


async def get_allowed_hosts() -> List[str]:
    """Return deduplicated allowlisted hosts (static CAPE_SSH_HOSTS + distributed API)."""
    hosts = _get_static_hosts()
    for h in await _discover_distributed_hosts():
        if h not in hosts:
            hosts.append(h)
    return hosts


def _build_ssh_base_args(is_scp: bool = False) -> List[str]:
    connect_timeout = os.environ.get("CAPE_SSH_CONNECT_TIMEOUT", "5").strip() or "5"
    args: List[str] = [
        "-o", "BatchMode=yes",
        "-o", f"ConnectTimeout={connect_timeout}",
    ]
    identity = os.environ.get("CAPE_SSH_IDENTITY_FILE", "").strip()
    if identity:
        args.extend(["-i", identity])
    port = os.environ.get("CAPE_SSH_PORT", "").strip()
    if port.isdigit():
        args.extend(["-P" if is_scp else "-p", port])
    control_path = os.environ.get("CAPE_SSH_CONTROL_PATH", "").strip()
    if control_path:
        args.extend([
            "-o", "ControlMaster=auto",
            "-o", "ControlPersist=600",
            "-o", f"ControlPath={control_path}",
        ])
    return args


async def _run_subprocess(argv: List[str], timeout: float = 60.0) -> Tuple[int, str, str]:
    """Execute a subprocess without shell interpolation and return (rc, stdout, stderr)."""
    proc = await asyncio.create_subprocess_exec(
        *argv,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.communicate()
        return 124, "", f"Command timed out after {timeout:.0f}s"
    return (
        proc.returncode if proc.returncode is not None else 1,
        stdout_b.decode("utf-8", errors="replace"),
        stderr_b.decode("utf-8", errors="replace"),
    )


async def _ssh_exec(host: str, remote_cmd: str, timeout: float = 60.0) -> Tuple[int, str, str]:
    target = f"{_get_ssh_user()}@{host}"
    argv = ["ssh", *_build_ssh_base_args(is_scp=False), target, "--", remote_cmd]
    return await _run_subprocess(argv, timeout=timeout)


async def _scp_upload(local_path: Path, host: str, remote_path: str, timeout: float = 60.0) -> Tuple[int, str, str]:
    target = f"{_get_ssh_user()}@{host}:{remote_path}"
    argv = ["scp", "-B", *_build_ssh_base_args(is_scp=True), str(local_path), target]
    return await _run_subprocess(argv, timeout=timeout)


def _validate_host(host: str, allowed_hosts: List[str]) -> Optional[str]:
    if not host or not _SAFE_HOST_RE.match(host):
        return f"Invalid host syntax: {host!r}"
    if host not in allowed_hosts:
        return (
            f"Host {host!r} is not in the configured allowlist. "
            f"Allowed hosts: {allowed_hosts}. Set CAPE_SSH_HOSTS or CAPE_DISTRIBUTED_API_URL."
        )
    return None


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class _ApiSshTunnel:
    """Lazy, auto-reconnecting local SSH port forward for CAPE API v2."""

    def __init__(self) -> None:
        self._lock: Optional[asyncio.Lock] = None
        self._proc: Optional[asyncio.subprocess.Process] = None
        self._local_port: Optional[int] = None
        self._spec: str = ""
        atexit.register(self.close_sync)

    def close_sync(self) -> None:
        proc = self._proc
        self._proc = None
        self._local_port = None
        if proc is not None and proc.returncode is None:
            try:
                proc.terminate()
            except Exception:
                pass

    @staticmethod
    def _pick_free_port() -> int:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            return int(s.getsockname()[1])

    @staticmethod
    def _parse_tunnel_spec(spec: str) -> Tuple[str, int]:
        raw = spec.strip()
        if ":" in raw:
            host, port_s = raw.rsplit(":", 1)
            if not port_s.isdigit() or not (1 <= int(port_s) <= 65535):
                raise ValueError(f"Invalid CAPE_API_SSH_TUNNEL port: {spec!r}")
            port = int(port_s)
        else:
            host, port = raw, 8000
        host = host.strip()
        if not host or not _SAFE_HOST_RE.match(host):
            raise ValueError(f"Invalid CAPE_API_SSH_TUNNEL host: {spec!r}")
        return host, port

    async def ensure_started(self, spec: str) -> int:
        if self._lock is None:
            self._lock = asyncio.Lock()
        async with self._lock:
            if (
                self._proc is not None
                and self._proc.returncode is None
                and self._local_port is not None
                and self._spec == spec
            ):
                return self._local_port

            self.close_sync()
            host, remote_port = self._parse_tunnel_spec(spec)
            local_port = self._pick_free_port()
            target = f"{_get_ssh_user()}@{host}"
            argv = [
                "ssh",
                "-N",
                "-o", "ExitOnForwardFailure=yes",
                *_build_ssh_base_args(is_scp=False),
                "-L", f"127.0.0.1:{local_port}:127.0.0.1:{remote_port}",
                target,
            ]
            proc = await asyncio.create_subprocess_exec(
                *argv,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.PIPE,
            )

            # Wait up to 5s for local loopback forward to accept connections.
            deadline = asyncio.get_running_loop().time() + 5.0
            while asyncio.get_running_loop().time() < deadline:
                if proc.returncode is not None:
                    err_b = await proc.stderr.read() if proc.stderr else b""
                    raise RuntimeError(
                        f"SSH API tunnel to {target} exited ({proc.returncode}): "
                        f"{err_b.decode('utf-8', errors='replace').strip()}"
                    )
                try:
                    reader, writer = await asyncio.wait_for(
                        asyncio.open_connection("127.0.0.1", local_port), timeout=0.25
                    )
                    writer.close()
                    await writer.wait_closed()
                    self._proc = proc
                    self._local_port = local_port
                    self._spec = spec
                    return local_port
                except OSError:
                    await asyncio.sleep(0.1)

            proc.terminate()
            await proc.wait()
            raise RuntimeError(f"Timed out waiting for SSH API tunnel to {target} on 127.0.0.1:{local_port}")


_api_tunnel = _ApiSshTunnel()


async def resolve_api_base_url(api_url: str) -> str:
    """Return `api_url` unchanged unless `CAPE_API_SSH_TUNNEL` is set.

    When `CAPE_API_SSH_TUNNEL` (e.g. `cape-main:8000`) is configured, lazily opens
    a local SSH forward on `127.0.0.1:<ephemeral_port>` and rewrites only the
    scheme/host/port while preserving the API path (e.g. `/apiv2`).
    """
    tunnel_spec = os.environ.get("CAPE_API_SSH_TUNNEL", "").strip()
    if not tunnel_spec:
        return api_url
    local_port = await _api_tunnel.ensure_started(tunnel_spec)
    parsed = urlparse(api_url)
    path = parsed.path or "/apiv2"
    return f"http://127.0.0.1:{local_port}{path}"


def register_ops_tools(mcp: Any, check_enabled: Callable[[str], bool]) -> None:
    """Register opt-in SSH/deploy operations tools onto the FastMCP server."""

    def ops_tool(section: str):
        def decorator(func):
            if check_enabled(section):
                return mcp.tool()(func)
            return func
        return decorator

    @ops_tool("ops_nodes")
    async def ops_list_nodes(check_reachability: bool = True, package_filter: str = "") -> str:
        """
        List allowlisted CAPE nodes and optionally check SSH reachability, UPX version,
        and installed Python packages matching `package_filter` (e.g. 'tcr_unpackers').
        """
        hosts = await get_allowed_hosts()
        if not hosts:
            return json.dumps({
                "error": "No hosts configured. Set CAPE_SSH_HOSTS or CAPE_DISTRIBUTED_API_URL.",
                "hosts": [],
            }, indent=2)

        if not check_reachability:
            return json.dumps({"hosts": [{"host": h} for h in hosts]}, indent=2)

        if package_filter and not _SAFE_FILENAME_RE.match(package_filter):
            return json.dumps({"error": f"Invalid package_filter: {package_filter!r}"}, indent=2)

        venv_py = shlex.quote(_get_venv_python())
        probe_cmd = (
            "printf 'HOST=%s\\n' \"$(hostname)\"; "
            "printf 'UPX=%s\\n' \"$(upx --version 2>/dev/null | head -n 1 || echo missing)\"; "
            f"if command -v uv >/dev/null 2>&1; then uv pip list --python {venv_py} --format=json 2>/dev/null || echo '[]'; "
            f"else {venv_py} -m pip list --format=json 2>/dev/null || echo '[]'; fi"
        )

        async def _probe(host: str) -> Dict[str, Any]:
            rc, out, err = await _ssh_exec(host, probe_cmd, timeout=15.0)
            entry: Dict[str, Any] = {"host": host, "reachable": rc == 0}
            if rc != 0:
                entry["error"] = err.strip() or f"ssh exited with code {rc}"
                return entry
            lines = out.splitlines()
            pkg_json_lines: List[str] = []
            for line in lines:
                if line.startswith("HOST="):
                    entry["remote_hostname"] = line.split("=", 1)[1].strip()
                elif line.startswith("UPX="):
                    entry["upx_version"] = line.split("=", 1)[1].strip()
                else:
                    pkg_json_lines.append(line)
            try:
                pkgs = json.loads("\n".join(pkg_json_lines) or "[]")
                if package_filter:
                    flt = package_filter.lower()
                    pkgs = [p for p in pkgs if flt in str(p.get("name", "")).lower()]
                entry["packages"] = pkgs
            except Exception:
                entry["packages_raw"] = "\n".join(pkg_json_lines)[:500]
            return entry

        results = await asyncio.gather(*(_probe(h) for h in hosts))
        return json.dumps({"hosts": results}, indent=2)

    @ops_tool("ops_yara")
    async def ops_check_yara(host: str) -> str:
        """
        Verify YARA compilation (`File.init_yara(raise_exception=True)`) on an allowlisted CAPE node.
        """
        allowed = await get_allowed_hosts()
        err_msg = _validate_host(host, allowed)
        if err_msg:
            return json.dumps({"error": err_msg}, indent=2)

        cape_root = shlex.quote(_get_cape_root())
        venv_py = shlex.quote(_get_venv_python())
        py_snippet = (
            "from lib.cuckoo.common.objects import File, HAVE_YARA_X; "
            "assert HAVE_YARA_X, 'yara-x not available'; "
            "File.init_yara(raise_exception=True); "
            "assert File.yara_initialized and 'binaries' in File.yara_rules and 'CAPE' in File.yara_rules; "
            "print('YARA_OK')"
        )
        remote_cmd = f"cd {cape_root} && {venv_py} -c {shlex.quote(py_snippet)}"
        rc, out, err = await _ssh_exec(host, remote_cmd, timeout=60.0)
        return json.dumps({
            "host": host,
            "ok": rc == 0 and "YARA_OK" in out,
            "returncode": rc,
            "stdout": out.strip()[-2000:],
            "stderr": err.strip()[-2000:],
        }, indent=2)

    @ops_tool("ops_install_wheel")
    async def ops_install_wheel(host: str, wheel_path: str, import_check: str = "") -> str:
        """
        Upload a local `.whl` file to an allowlisted CAPE node, verify SHA256,
        install it into the CAPE venv (`uv pip install`), and optionally verify an import.
        """
        allowed = await get_allowed_hosts()
        err_msg = _validate_host(host, allowed)
        if err_msg:
            return json.dumps({"error": err_msg}, indent=2)

        local_whl = Path(wheel_path).expanduser().resolve()
        if not local_whl.is_file() or local_whl.suffix != ".whl":
            return json.dumps({"error": f"Wheel file not found or not a .whl: {wheel_path}"}, indent=2)
        if not _SAFE_FILENAME_RE.match(local_whl.name):
            return json.dumps({"error": f"Unsafe wheel filename: {local_whl.name!r}"}, indent=2)

        allowed_dir = os.environ.get("CAPE_ALLOWED_WHEEL_DIR", "").strip()
        if allowed_dir:
            base = Path(allowed_dir).expanduser().resolve()
            try:
                local_whl.relative_to(base)
            except ValueError:
                return json.dumps({"error": f"Wheel must reside under CAPE_ALLOWED_WHEEL_DIR ({base})"}, indent=2)

        if import_check and not _SAFE_IDENT_RE.match(import_check):
            return json.dumps({"error": f"Invalid import_check module name: {import_check!r}"}, indent=2)

        local_sha = _sha256_file(local_whl)
        cape_root = _get_cape_root()
        remote_whl = f"{cape_root}/{local_whl.name}"

        rc, out, err = await _scp_upload(local_whl, host, remote_whl, timeout=60.0)
        if rc != 0:
            return json.dumps({
                "host": host,
                "ok": False,
                "stage": "scp",
                "returncode": rc,
                "stderr": err.strip()[-2000:],
            }, indent=2)

        q_whl = shlex.quote(remote_whl)
        q_py = shlex.quote(_get_venv_python())
        verify_sha_cmd = f"sha256sum {q_whl} | cut -d' ' -f1"
        rc, sha_out, err = await _ssh_exec(host, verify_sha_cmd, timeout=15.0)
        remote_sha = sha_out.strip()
        if rc != 0 or remote_sha != local_sha:
            return json.dumps({
                "host": host,
                "ok": False,
                "stage": "sha256_verify",
                "local_sha256": local_sha,
                "remote_sha256": remote_sha,
                "stderr": err.strip()[-1000:],
            }, indent=2)

        pkg_name = shlex.quote(local_whl.name.split("-", 1)[0])
        install_cmd = (
            f"UV_BIN=$(command -v uv 2>/dev/null || ([ -x /usr/local/bin/uv ] && echo /usr/local/bin/uv) || "
            f"([ -x \"$HOME/.local/bin/uv\" ] && echo \"$HOME/.local/bin/uv\") || true); "
            f"if [ -n \"$UV_BIN\" ]; then \"$UV_BIN\" pip install --python {q_py} --reinstall-package {pkg_name} {q_whl}; "
            f"else {q_py} -m pip install --upgrade {q_whl} && {q_py} -m pip install --force-reinstall --no-deps {q_whl}; fi"
        )
        rc, inst_out, inst_err = await _ssh_exec(host, install_cmd, timeout=120.0)
        result: Dict[str, Any] = {
            "host": host,
            "ok": rc == 0,
            "wheel": local_whl.name,
            "sha256": local_sha,
            "returncode": rc,
            "stdout": inst_out.strip()[-2000:],
            "stderr": inst_err.strip()[-2000:],
        }
        if rc != 0 or not import_check:
            return json.dumps(result, indent=2)

        check_snippet = (
            f"import importlib; m = importlib.import_module({import_check!r}); "
            "print(getattr(m, '__version__', 'imported'))"
        )
        rc2, chk_out, chk_err = await _ssh_exec(
            host, f"{q_py} -c {shlex.quote(check_snippet)}", timeout=30.0
        )
        result["import_check"] = {
            "module": import_check,
            "ok": rc2 == 0,
            "version": chk_out.strip(),
            "stderr": chk_err.strip()[-1000:],
        }
        result["ok"] = result["ok"] and (rc2 == 0)
        return json.dumps(result, indent=2)

    @ops_tool("ops_restart")
    async def ops_restart_service(host: str, service: str = "cape-processor") -> str:
        """
        Restart an allowlisted CAPE systemd service via `sudo -n systemctl restart` and verify it is active.
        """
        allowed = await get_allowed_hosts()
        err_msg = _validate_host(host, allowed)
        if err_msg:
            return json.dumps({"error": err_msg}, indent=2)

        allowed_services = _get_allowed_services()
        if service not in allowed_services:
            return json.dumps({
                "error": f"Service {service!r} not in allowlist: {allowed_services}",
            }, indent=2)

        q_svc = shlex.quote(service)
        cmd = (
            f"sudo -n systemctl restart {q_svc} && sleep 5 && "
            f"systemctl is-active {q_svc} && "
            f"journalctl -u {q_svc} -n 20 --no-pager"
        )
        rc, out, err = await _ssh_exec(host, cmd, timeout=45.0)
        return json.dumps({
            "host": host,
            "service": service,
            "ok": rc == 0,
            "returncode": rc,
            "stdout": out.strip()[-3000:],
            "stderr": err.strip()[-2000:],
        }, indent=2)

    @ops_tool("ops_logs")
    async def ops_get_logs(
        host: str,
        service: str = "cape-processor",
        lines: int = 80,
        log_file: str = "",
    ) -> str:
        """
        Read recent systemd journal logs for an allowlisted CAPE service, or tail a log filename under `<CAPE_ROOT>/log/`.
        """
        allowed = await get_allowed_hosts()
        err_msg = _validate_host(host, allowed)
        if err_msg:
            return json.dumps({"error": err_msg}, indent=2)

        clamped_lines = max(1, min(int(lines), 500))
        if log_file:
            if not _SAFE_FILENAME_RE.match(log_file):
                return json.dumps({"error": f"Invalid log_file basename: {log_file!r}"}, indent=2)
            target_log = shlex.quote(f"{_get_cape_root()}/log/{log_file}")
            cmd = f"tail -n {clamped_lines} {target_log}"
        else:
            allowed_services = _get_allowed_services()
            if service not in allowed_services:
                return json.dumps({
                    "error": f"Service {service!r} not in allowlist: {allowed_services}",
                }, indent=2)
            cmd = f"journalctl -u {shlex.quote(service)} -n {clamped_lines} --no-pager"

        rc, out, err = await _ssh_exec(host, cmd, timeout=20.0)
        return json.dumps({
            "host": host,
            "ok": rc == 0,
            "returncode": rc,
            "output": out[-8000:],
            "stderr": err.strip()[-1000:],
        }, indent=2)

    @ops_tool("ops_reprocess")
    async def ops_reprocess_task(host: str, task_id: int) -> str:
        """
        Run `utils/process.py -r <task_id>` directly on an allowlisted CAPE node.
        """
        allowed = await get_allowed_hosts()
        err_msg = _validate_host(host, allowed)
        if err_msg:
            return json.dumps({"error": err_msg}, indent=2)

        if not isinstance(task_id, int) or task_id <= 0:
            return json.dumps({"error": f"Invalid task_id: {task_id!r}"}, indent=2)

        q_root = shlex.quote(_get_cape_root())
        q_py = shlex.quote(_get_venv_python())
        cmd = f"cd {q_root} && {q_py} utils/process.py -r {task_id}"
        rc, out, err = await _ssh_exec(host, cmd, timeout=180.0)
        return json.dumps({
            "host": host,
            "task_id": task_id,
            "ok": rc == 0,
            "returncode": rc,
            "stdout": out.strip()[-4000:],
            "stderr": err.strip()[-2000:],
        }, indent=2)

    @ops_tool("ops_deploy")
    async def ops_deploy(
        target: str,
        dry_run: bool = True,
        install_wheels: bool = False,
        verify: bool = True,
        restart: bool = False,
        static_nodes: bool = False,
    ) -> str:
        """
        Invoke the configured local CAPE deploy script (`CAPE_DEPLOY_SCRIPT`).
        Defaults to `dry_run=True` so changes can be inspected before applying.
        """
        script_env = os.environ.get("CAPE_DEPLOY_SCRIPT", "").strip()
        if not script_env:
            return json.dumps({"error": "CAPE_DEPLOY_SCRIPT environment variable is not set."}, indent=2)
        script_path = Path(script_env).expanduser().resolve()
        if not script_path.is_file():
            return json.dumps({"error": f"Deploy script not found: {script_path}"}, indent=2)

        if target not in ("all", "workers"):
            allowed = await get_allowed_hosts()
            parts = [p.strip() for p in target.split(",") if p.strip()]
            if not parts:
                return json.dumps({"error": f"Empty target: {target!r}"}, indent=2)
            for h in parts:
                err_msg = _validate_host(h, allowed)
                if err_msg:
                    return json.dumps({"error": err_msg}, indent=2)

        argv: List[str] = [str(script_path), target]
        if dry_run:
            argv.append("--dry-run")
        if install_wheels:
            argv.append("--install-wheels")
        if verify:
            argv.append("--verify")
        if restart:
            argv.append("--restart")
        if static_nodes:
            argv.append("--static")

        rc, out, err = await _run_subprocess(argv, timeout=300.0)
        return json.dumps({
            "target": target,
            "dry_run": dry_run,
            "ok": rc == 0,
            "returncode": rc,
            "stdout": out.strip()[-6000:],
            "stderr": err.strip()[-2000:],
        }, indent=2)
