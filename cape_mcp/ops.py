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
_DEFAULT_ALLOWED_SERVICES = (
    "cape-processor",
    "cape",
    "cape-rooter",
    "cape-web",
    "cape-dist",
    "cape-fstab",
    "cape-pubsub",
)
_LEGACY_DISABLE_ONLY_SERVICES = ("uwsgi",)
_ALLOWED_SERVICE_ACTIONS = ("status", "start", "stop", "restart", "reload", "enable", "disable")
_SAFE_KERNEL_VER_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+-[0-9]+$")
_HOST_ADMIN_SECTIONS = frozenset({"ops_patch", "ops_reboot", "ops_sysctl"})
_DEFAULT_KERNEL_METAPACKAGES = (
    "linux-gcp",
    "linux-image-gcp",
    "linux-headers-gcp",
    "linux-aws",
    "linux-image-aws",
    "linux-headers-aws",
    "linux-azure",
    "linux-image-azure",
    "linux-headers-azure",
    "linux-generic-hwe-24.04",
    "linux-generic-hwe-22.04",
    "linux-generic",
    "linux-image-generic",
    "linux-headers-generic",
)


def is_host_admin_enabled() -> bool:
    """Return True only when CAPE_ENABLE_HOST_ADMIN_TOOLS is explicitly enabled."""
    return os.environ.get("CAPE_ENABLE_HOST_ADMIN_TOOLS", "false").strip().lower() in ("1", "true", "yes")


def _get_disabled_ops_tools() -> set[str]:
    raw = os.environ.get("CAPE_DISABLED_OPS_TOOLS", "")
    return {s.strip() for s in raw.split(",") if s.strip()}


def _get_kernel_packages() -> List[str]:
    raw = os.environ.get("CAPE_KERNEL_PACKAGES", "").strip()
    if not raw:
        return []
    parts = [p.strip() for p in re.split(r"[\s,]+", raw) if p.strip()]
    return [p for p in parts if _SAFE_FILENAME_RE.match(p)]


def _get_ssh_concurrency() -> int:
    raw = os.environ.get("CAPE_SSH_MAX_CONCURRENCY", "3").strip()
    return max(1, min(int(raw), 16)) if raw.isdigit() else 3


def is_ops_enabled() -> bool:
    """Return True only when CAPE_ENABLE_OPS_TOOLS is explicitly enabled."""
    return os.environ.get("CAPE_ENABLE_OPS_TOOLS", "false").strip().lower() in ("1", "true", "yes")


def _get_ssh_user() -> str:
    raw = os.environ.get("CAPE_SSH_USER", "cape").strip()
    if raw.lower() in ("auto", "ssh_config", "-"):
        return ""
    return raw or "cape"


def _get_cape_user() -> str:
    raw = os.environ.get("CAPE_USER", "cape").strip()
    if raw and _SAFE_FILENAME_RE.match(raw):
        return raw
    return "cape"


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


def _format_ssh_target(host: str) -> str:
    user = _get_ssh_user()
    return f"{user}@{host}" if user else host


async def _ssh_exec(host: str, remote_cmd: str, timeout: float = 60.0) -> Tuple[int, str, str]:
    target = _format_ssh_target(host)
    argv = ["ssh", *_build_ssh_base_args(is_scp=False), target, "--", remote_cmd]
    return await _run_subprocess(argv, timeout=timeout)


async def _scp_upload(local_path: Path, host: str, remote_path: str, timeout: float = 60.0) -> Tuple[int, str, str]:
    target = f"{_format_ssh_target(host)}:{remote_path}"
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
            target = _format_ssh_target(host)
            argv = [
                "ssh",
                "-N",
                "-o", "ExitOnForwardFailure=yes",
                # Disable ControlMaster/ControlPersist (OpenSSH is first-match-wins) so the
                # foreground -N -L tunnel stays attached to self._proc instead of exiting 0.
                "-o", "ControlMaster=no",
                "-o", "ControlPath=none",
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

    disabled = _get_disabled_ops_tools()
    host_admin_enabled = is_host_admin_enabled()

    def ops_tool(section: str):
        def decorator(func):
            if section in _HOST_ADMIN_SECTIONS and not host_admin_enabled:
                return func
            if section in disabled or func.__name__ in disabled:
                return func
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

        sem = asyncio.Semaphore(_get_ssh_concurrency())

        async def _probe_limited(host: str) -> Dict[str, Any]:
            async with sem:
                return await _probe(host)

        results = await asyncio.gather(*(_probe_limited(h) for h in hosts))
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
        inner_cmd = f"cd {cape_root} && {venv_py} -c {shlex.quote(py_snippet)}"
        cape_user = _get_cape_user()
        if _get_ssh_user() == cape_user:
            remote_cmd = inner_cmd
        else:
            q_user = shlex.quote(cape_user)
            remote_cmd = (
                f'if [ "$(id -un)" = {q_user} ]; then {inner_cmd}; '
                f"else sudo -n -u {q_user} -H sh -c {shlex.quote(inner_cmd)}; fi"
            )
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

    @ops_tool("ops_health")
    async def ops_fleet_health(hosts: str = "") -> str:
        """
        Read-only fleet health audit across allowlisted CAPE nodes: running vs boot kernel,
        installed kernels, reboot-required flag, held packages (qemu), upgradable count,
        apt cache size, net.ipv4.tcp_migrate_req sysctl, CAPE systemd unit enabled/active
        states, port 8000 listener conflicts (e.g. legacy uwsgi), and root disk usage.
        """
        allowed = await get_allowed_hosts()
        if not allowed:
            return json.dumps({
                "error": "No hosts configured. Set CAPE_SSH_HOSTS or CAPE_DISTRIBUTED_API_URL.",
                "hosts": [],
            }, indent=2)

        target_hosts: List[str]
        if hosts.strip():
            target_hosts = [h.strip() for h in hosts.split(",") if h.strip()]
            for h in target_hosts:
                err_msg = _validate_host(h, allowed)
                if err_msg:
                    return json.dumps({"error": err_msg}, indent=2)
        else:
            target_hosts = allowed

        services = [*_get_allowed_services(), *_LEGACY_DISABLE_ONLY_SERVICES]
        svc_list = " ".join(shlex.quote(s) for s in services)
        probe_cmd = (
            "printf 'KERNEL=%s\\n' \"$(uname -r)\"; "
            "printf 'BOOT=%s\\n' \"$(readlink /boot/vmlinuz 2>/dev/null || echo unknown)\"; "
            "printf 'KERNELS=%s\\n' \"$(dpkg -l 'linux-image-[0-9]*' 2>/dev/null | awk '/^ii/{print $2}' | tr '\\n' ',')\"; "
            "printf 'REBOOT=%s\\n' \"$(test -f /var/run/reboot-required && echo yes || echo no)\"; "
            "printf 'HELD=%s\\n' \"$(apt-mark showhold 2>/dev/null | tr '\\n' ',')\"; "
            "printf 'QEMU=%s\\n' \"$(dpkg -l qemu 2>/dev/null | awk '/^(ii|hi)/{print $1\"/\"$3}' | head -n 1)\"; "
            "printf 'UPGRADABLE=%s\\n' \"$(apt list --upgradable 2>/dev/null | tail -n +2 | awk -F/ '{print $1}' | tr '\\n' ',')\"; "
            "printf 'APT_CACHE=%s\\n' \"$(du -sh /var/cache/apt/archives 2>/dev/null | awk '{print $1}')\"; "
            "printf 'TCP_MIGRATE=%s\\n' \"$(sysctl -n net.ipv4.tcp_migrate_req 2>/dev/null || echo unknown)\"; "
            "printf 'DISK_ROOT=%s\\n' \"$(df -h / 2>/dev/null | awk 'NR==2{print $5\" (\"$4\" free)\"}')\"; "
            f"for s in {svc_list}; do "
            "e=$(systemctl is-enabled \"$s\" 2>/dev/null || echo none); "
            "a=$(systemctl is-active \"$s\" 2>/dev/null || echo inactive); "
            "printf 'SVC=%s:%s/%s\\n' \"$s\" \"$e\" \"$a\"; "
            "done; "
            "printf 'PORT8000=%s\\n' \"$(ss -tlnp 2>/dev/null | grep ':8000 ' | tr '\\n' ';')\""
        )

        sem = asyncio.Semaphore(_get_ssh_concurrency())

        async def _probe_host(host: str) -> Dict[str, Any]:
            async with sem:
                rc, out, err = await _ssh_exec(host, probe_cmd, timeout=20.0)
            entry: Dict[str, Any] = {"host": host, "reachable": rc == 0}
            if rc != 0:
                entry["error"] = err.strip() or f"ssh exited with code {rc}"
                return entry

            svc_map: Dict[str, str] = {}
            for line in out.splitlines():
                if "=" not in line:
                    continue
                k, v = line.split("=", 1)
                v = v.strip()
                if k == "KERNEL":
                    entry["running_kernel"] = v
                elif k == "BOOT":
                    entry["boot_target"] = v
                elif k == "KERNELS":
                    entry["installed_kernels"] = [x for x in v.split(",") if x]
                elif k == "REBOOT":
                    entry["reboot_required"] = v == "yes"
                elif k == "HELD":
                    entry["held_packages"] = [x for x in v.split(",") if x]
                elif k == "QEMU":
                    entry["qemu"] = v or "not-installed"
                elif k == "UPGRADABLE":
                    entry["upgradable"] = [x for x in v.split(",") if x]
                elif k == "APT_CACHE":
                    entry["apt_cache"] = v
                elif k == "TCP_MIGRATE":
                    entry["tcp_migrate_req"] = v
                elif k == "DISK_ROOT":
                    entry["disk_root"] = v
                elif k == "PORT8000":
                    entry["port_8000"] = v
                elif k == "SVC" and ":" in v:
                    sname, sstate = v.split(":", 1)
                    if sstate != "none/inactive":
                        svc_map[sname] = sstate
            entry["services"] = svc_map

            issues: List[str] = []
            if entry.get("qemu", "").startswith("ii/"):
                issues.append("qemu is installed but NOT held (apt-mark hold qemu)")
            if entry.get("reboot_required"):
                issues.append("reboot required")
            running = entry.get("running_kernel", "")
            boot = entry.get("boot_target", "")
            if running and boot and running not in boot:
                issues.append(f"running kernel ({running}) differs from boot target ({boot})")
            kernels = entry.get("installed_kernels", [])
            if len(kernels) > 1:
                issues.append(f"multiple kernels installed: {kernels}")
            if entry.get("tcp_migrate_req") == "0":
                issues.append("net.ipv4.tcp_migrate_req=0 (Granian worker respawn drops queued connections)")
            if "uwsgi" in entry.get("port_8000", ""):
                issues.append("legacy uwsgi is listening on port 8000")
            for sname, sstate in svc_map.items():
                if sname == "uwsgi":
                    if "active" in sstate or "enabled" in sstate:
                        issues.append(f"legacy uwsgi unit is {sstate}")
                else:
                    if "activating" in sstate:
                        issues.append(f"{sname} is stuck/restarting ({sstate})")
                    if sname == "cape-web" and sstate.startswith("disabled/"):
                        issues.append(f"cape-web is {sstate} (will not auto-start on reboot)")
            entry["issues"] = issues
            return entry

        results = await asyncio.gather(*(_probe_host(h) for h in target_hosts))
        return json.dumps({"hosts": results}, indent=2)

    @ops_tool("ops_restart")
    async def ops_service_action(
        host: str,
        service: str,
        action: str = "status",
    ) -> str:
        """
        Manage an allowlisted CAPE systemd service (`status`, `start`, `stop`, `restart`,
        `reload`, `enable`, `disable`). Legacy `uwsgi` is restricted to `status`, `stop`, `disable`.
        """
        allowed = await get_allowed_hosts()
        err_msg = _validate_host(host, allowed)
        if err_msg:
            return json.dumps({"error": err_msg}, indent=2)

        if action not in _ALLOWED_SERVICE_ACTIONS:
            return json.dumps({
                "error": f"Invalid action {action!r}. Allowed: {list(_ALLOWED_SERVICE_ACTIONS)}",
            }, indent=2)

        allowed_services = _get_allowed_services()
        if service in _LEGACY_DISABLE_ONLY_SERVICES:
            if action not in ("status", "stop", "disable"):
                return json.dumps({
                    "error": f"Legacy service {service!r} only allows status/stop/disable.",
                }, indent=2)
        elif service not in allowed_services:
            return json.dumps({
                "error": f"Service {service!r} not in allowlist: {allowed_services}",
            }, indent=2)

        q_svc = shlex.quote(service)
        if action == "status":
            cmd = (
                f"printf 'ENABLED=%s\\n' \"$(systemctl is-enabled {q_svc} 2>&1 || true)\"; "
                f"printf 'ACTIVE=%s\\n' \"$(systemctl is-active {q_svc} 2>&1 || true)\"; "
                f"systemctl status {q_svc} --no-pager -n 15 2>&1 || true"
            )
        else:
            cmd = (
                f"sudo -n systemctl {action} {q_svc} && "
                f"printf 'ENABLED=%s\\n' \"$(systemctl is-enabled {q_svc} 2>&1 || true)\"; "
                f"printf 'ACTIVE=%s\\n' \"$(systemctl is-active {q_svc} 2>&1 || true)\""
            )
        rc, out, err = await _ssh_exec(host, cmd, timeout=45.0)
        return json.dumps({
            "host": host,
            "service": service,
            "action": action,
            "ok": rc == 0,
            "returncode": rc,
            "stdout": out.strip()[-3000:],
            "stderr": err.strip()[-2000:],
        }, indent=2)

    @ops_tool("ops_sysctl")
    async def ops_ensure_sysctl(host: str, dry_run: bool = False) -> str:
        """
        Ensure `net.ipv4.tcp_migrate_req = 1` is persisted in `/etc/sysctl.d/99-cape-granian.conf`
        and loaded on an allowlisted CAPE node (for zero-drop Granian worker respawns on Linux 5.14+).
        """
        allowed = await get_allowed_hosts()
        err_msg = _validate_host(host, allowed)
        if err_msg:
            return json.dumps({"error": err_msg}, indent=2)

        if dry_run:
            cmd = "sysctl -n net.ipv4.tcp_migrate_req 2>&1"
        else:
            cmd = (
                "printf 'net.ipv4.tcp_migrate_req = 1\\n' | sudo -n tee /etc/sysctl.d/99-cape-granian.conf >/dev/null && "
                "sudo -n sysctl -p /etc/sysctl.d/99-cape-granian.conf && "
                "sysctl -n net.ipv4.tcp_migrate_req"
            )
        rc, out, err = await _ssh_exec(host, cmd, timeout=20.0)
        val = out.strip().splitlines()[-1].strip() if out.strip() else ""
        return json.dumps({
            "host": host,
            "dry_run": dry_run,
            "ok": rc == 0 and (dry_run or val == "1"),
            "tcp_migrate_req": val,
            "returncode": rc,
            "stderr": err.strip()[-1000:],
        }, indent=2)

    @ops_tool("ops_patch")
    async def ops_patch_host(
        host: str,
        stage_kernel: bool = False,
        purge_old_kernels: bool = False,
        dry_run: bool = True,
    ) -> str:
        """
        Safely patch an allowlisted Ubuntu CAPE host via `apt-get upgrade` (never `dist-upgrade`).
        Refuses to mutate if `qemu` is installed and not held (`apt-mark hold qemu`).
        Optionally pre-stages `linux-gcp`/`linux-image-gcp`/`linux-headers-gcp` (`stage_kernel=True`)
        and/or purges superseded non-running kernels (`purge_old_kernels=True`). Defaults to `dry_run=True`.
        """
        allowed = await get_allowed_hosts()
        err_msg = _validate_host(host, allowed)
        if err_msg:
            return json.dumps({"error": err_msg}, indent=2)

        # Pre-check: verify qemu hold status before any apt mutation.
        pre_cmd = (
            "printf 'QEMU_STATE=%s\\n' \"$(dpkg -l qemu 2>/dev/null | awk '/^(ii|hi)/{print $1}' | head -n 1)\"; "
            "printf 'RUNNING=%s\\n' \"$(uname -r)\"; "
            "printf 'KERNELS=%s\\n' \"$(dpkg -l 'linux-image-[0-9]*' 2>/dev/null | awk '/^ii/{print $2}' | tr '\\n' ',')\""
        )
        rc, pre_out, pre_err = await _ssh_exec(host, pre_cmd, timeout=15.0)
        if rc != 0:
            return json.dumps({
                "host": host,
                "ok": False,
                "stage": "precheck",
                "returncode": rc,
                "stderr": pre_err.strip()[-1000:],
            }, indent=2)

        qemu_state = ""
        running_kernel = ""
        installed_kernels: List[str] = []
        for line in pre_out.splitlines():
            if line.startswith("QEMU_STATE="):
                qemu_state = line.split("=", 1)[1].strip()
            elif line.startswith("RUNNING="):
                running_kernel = line.split("=", 1)[1].strip()
            elif line.startswith("KERNELS="):
                installed_kernels = [k for k in line.split("=", 1)[1].strip().split(",") if k]

        if qemu_state == "ii" and not dry_run:
            return json.dumps({
                "host": host,
                "ok": False,
                "error": "Refusing to patch: qemu is installed but NOT held. Run `sudo apt-mark hold qemu` first.",
            }, indent=2)

        if dry_run:
            cmd = (
                "sudo -n apt-get update -q >/dev/null 2>&1; "
                "apt-get -s upgrade | grep -E '^(Inst |The following packages have been kept back|^[0-9]+ upgraded)' | head -n 60"
            )
            rc, out, err = await _ssh_exec(host, cmd, timeout=60.0)
            return json.dumps({
                "host": host,
                "dry_run": True,
                "ok": rc == 0,
                "qemu_held": qemu_state != "ii",
                "running_kernel": running_kernel,
                "installed_kernels": installed_kernels,
                "stdout": out.strip()[-4000:],
                "stderr": err.strip()[-1000:],
            }, indent=2)

        steps: List[str] = [
            "sudo -n apt-get update -q",
            "sudo -n DEBIAN_FRONTEND=noninteractive apt-get upgrade -y "
            "-o Dpkg::Options::='--force-confdef' -o Dpkg::Options::='--force-confold'",
        ]
        if stage_kernel:
            configured_pkgs = _get_kernel_packages()
            if configured_pkgs:
                q_kpkgs = " ".join(shlex.quote(p) for p in configured_pkgs)
                steps.append(
                    "sudo -n DEBIAN_FRONTEND=noninteractive apt-get install -y "
                    "-o Dpkg::Options::='--force-confdef' -o Dpkg::Options::='--force-confold' "
                    f"{q_kpkgs}"
                )
            else:
                q_candidates = " ".join(shlex.quote(p) for p in _DEFAULT_KERNEL_METAPACKAGES)
                steps.append(
                    f"KPKGS=$(dpkg-query -W -f='${{Package}} ${{Status}}\\n' {q_candidates} 2>/dev/null "
                    "| awk '/install ok installed/{print $1}' | tr '\\n' ' '); "
                    "if [ -n \"$KPKGS\" ]; then "
                    "sudo -n DEBIAN_FRONTEND=noninteractive apt-get install -y "
                    "-o Dpkg::Options::='--force-confdef' -o Dpkg::Options::='--force-confold' $KPKGS; fi"
                )
        if purge_old_kernels and running_kernel:
            # Determine superseded non-running kernels (never purge running or latest installed).
            running_pkg = f"linux-image-{running_kernel}"
            keep = {running_pkg}
            if installed_kernels:
                keep.add(sorted(installed_kernels)[-1])
            purge_globs: List[str] = []
            for kpkg in installed_kernels:
                if kpkg in keep:
                    continue
                ver = kpkg.removeprefix("linux-image-").rsplit("-", 1)[0]
                if _SAFE_KERNEL_VER_RE.match(ver):
                    purge_globs.append(shlex.quote(f"linux-*-{ver}*"))
            if purge_globs:
                steps.append(
                    f"sudo -n DEBIAN_FRONTEND=noninteractive apt-get purge -y {' '.join(purge_globs)}"
                )
        steps.append("sudo -n DEBIAN_FRONTEND=noninteractive apt-get autoremove --purge -y")
        steps.append("sudo -n apt-get clean")

        rc, out, err = await _ssh_exec(host, " && ".join(steps), timeout=300.0)
        return json.dumps({
            "host": host,
            "dry_run": False,
            "stage_kernel": stage_kernel,
            "purge_old_kernels": purge_old_kernels,
            "ok": rc == 0,
            "returncode": rc,
            "stdout": out.strip()[-4000:],
            "stderr": err.strip()[-2000:],
        }, indent=2)

    @ops_tool("ops_reboot")
    async def ops_reboot_host(
        host: str,
        wait_and_verify: bool = True,
        timeout_sec: int = 180,
    ) -> str:
        """
        Schedule a clean reboot on an allowlisted CAPE node via `systemd-run --on-active=2s systemctl reboot`.
        When `wait_and_verify=True`, waits for SSH recovery and reports the booted kernel and active CAPE services.
        """
        allowed = await get_allowed_hosts()
        err_msg = _validate_host(host, allowed)
        if err_msg:
            return json.dumps({"error": err_msg}, indent=2)

        rc, out, err = await _ssh_exec(host, "sudo -n systemd-run --on-active=2s systemctl reboot", timeout=15.0)
        if rc != 0:
            return json.dumps({
                "host": host,
                "ok": False,
                "stage": "schedule_reboot",
                "returncode": rc,
                "stderr": err.strip()[-1000:],
            }, indent=2)

        if not wait_and_verify:
            return json.dumps({"host": host, "ok": True, "reboot_scheduled": True}, indent=2)

        clamped_timeout = max(30, min(int(timeout_sec), 600))
        await asyncio.sleep(15.0)
        deadline = asyncio.get_running_loop().time() + clamped_timeout
        verify_cmd = (
            "printf 'KERNEL=%s\\n' \"$(uname -r)\"; "
            "printf 'UPTIME=%s\\n' \"$(uptime -p)\"; "
            "for s in cape cape-processor cape-rooter cape-web; do "
            "printf 'SVC=%s:%s\\n' \"$s\" \"$(systemctl is-active \"$s\" 2>/dev/null || echo inactive)\"; "
            "done"
        )
        while asyncio.get_running_loop().time() < deadline:
            vrc, vout, _ = await _ssh_exec(host, verify_cmd, timeout=10.0)
            if vrc == 0 and "KERNEL=" in vout:
                info: Dict[str, Any] = {"host": host, "ok": True, "services": {}}
                for line in vout.splitlines():
                    if line.startswith("KERNEL="):
                        info["running_kernel"] = line.split("=", 1)[1].strip()
                    elif line.startswith("UPTIME="):
                        info["uptime"] = line.split("=", 1)[1].strip()
                    elif line.startswith("SVC=") and ":" in line:
                        sname, sstate = line.split("=", 1)[1].split(":", 1)
                        info["services"][sname] = sstate.strip()
                return json.dumps(info, indent=2)
            await asyncio.sleep(10.0)

        return json.dumps({
            "host": host,
            "ok": False,
            "error": f"Host did not return via SSH within {clamped_timeout}s after reboot",
        }, indent=2)
