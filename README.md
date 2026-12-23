# CAPE MCP Server

A standalone [Model Context Protocol (MCP)](https://modelcontextprotocol.io/) server for interacting with [CAPE Sandbox](https://github.com/CAPESandbox/CAPEv2). This allows LLMs and agents to directly query CAPE Sandbox APIs.

## Installation

```bash
pip install cape-mcp
```

## Configuration

The server requires environment variables to connect to your CAPE Sandbox instance.

*   `CAPE_API_URL`: The URL of your CAPE Sandbox API v2 (e.g., `http://127.0.0.1:8000/apiv2`).
*   `CAPE_API_TOKEN`: Your API token (if authentication is enabled).
*   `CAPE_API_TOKEN_REQUIRED`: Set to `true` if your CAPE instance enforces API tokens globally.
*   `CAPE_ENABLED_MCP_TOOLS`: (Optional) A comma-separated list of tools to enable. By default, all are enabled.

## Usage

You can run the server directly:

```bash
export CAPE_API_URL="http://127.0.0.1:8000/apiv2"
export CAPE_API_TOKEN="your_token_here"
cape-mcp
```

### Claude Desktop

To use this with Claude Desktop, add it to your `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "cape-sandbox": {
      "command": "cape-mcp",
      "env": {
        "CAPE_API_URL": "http://127.0.0.1:8000/apiv2",
        "CAPE_API_TOKEN": "your_token_here"
      }
    }
  }
}
```

## Optional SSH / Deployment Operations Tools

Operations tools (`ops_list_nodes`, `ops_fleet_health`, `ops_check_yara`, `ops_install_wheel`, `ops_restart_service`, `ops_service_action`, `ops_get_logs`, `ops_reprocess_task`, `ops_deploy`) are **disabled by default**. Enable them explicitly with `CAPE_ENABLE_OPS_TOOLS=true`.

Host-level OS administration tools (`ops_patch_host`, `ops_reboot_host`, `ops_ensure_sysctl`) require an additional explicit opt-in via `CAPE_ENABLE_HOST_ADMIN_TOOLS=true` (default: `false`). Individual ops tools or sections can also be turned off via `CAPE_DISABLED_OPS_TOOLS`.

*   `CAPE_ENABLE_OPS_TOOLS`: Set to `true` to register SSH/deploy tools (default: `false`).
*   `CAPE_ENABLE_HOST_ADMIN_TOOLS`: Set to `true` to register OS patch/reboot/sysctl tools (`ops_patch_host`, `ops_reboot_host`, `ops_ensure_sysctl`; default: `false`).
*   `CAPE_DISABLED_OPS_TOOLS`: Optional comma-separated list of ops tool or section names to disable (e.g., `ops_reboot_host,ops_deploy`).
*   `CAPE_SSH_HOSTS`: Comma-separated host allowlist (required unless `CAPE_DISTRIBUTED_API_URL` is set).
*   `CAPE_DISTRIBUTED_API_URL`: Optional CAPE distributed `/node` endpoint to merge into the host allowlist.
*   `CAPE_SSH_USER`: SSH username (default: `cape`; set to `auto` to use the `User` from `~/.ssh/config`).
*   `CAPE_USER`: Remote CAPE service user for `ops_check_yara` via `sudo -n -u` when the SSH user differs (default: `cape`).
*   `CAPE_SSH_MAX_CONCURRENCY`: Max concurrent SSH probes for fleet tools (default: `3`).
*   `CAPE_ROOT`: Remote CAPE root directory (default: `/opt/CAPEv2`).
*   `CAPE_VENV_PYTHON`: Remote virtualenv Python path (default: `<CAPE_ROOT>/.venv/bin/python`).
*   `CAPE_ALLOWED_SERVICES`: Comma-separated allowlisted systemd services (default: `cape-processor,cape,cape-rooter,cape-web,cape-dist,cape-fstab,cape-pubsub`; legacy `uwsgi` allows `status`/`stop`/`disable` only).
*   `CAPE_KERNEL_PACKAGES`: Optional space/comma-separated kernel metapackages for `ops_patch_host(stage_kernel=True)` (default: auto-detects installed `linux-gcp`/`linux-aws`/`linux-azure`/`linux-generic*` metapackages).
*   `CAPE_ALLOWED_WHEEL_DIR`: Optional local directory restriction for `ops_install_wheel`.
*   `CAPE_DEPLOY_SCRIPT`: Optional path to local `deploy.sh` invoked by `ops_deploy` (defaults to `dry_run=true`).
*   `CAPE_API_SSH_TUNNEL`: Optional `host[:remote_port]` (default port `8000`) to automatically manage a local SSH port-forward (`127.0.0.1:<ephemeral>` -> `127.0.0.1:<remote_port>`) for CAPE API v2 calls when the API is loopback-only or behind an SSO proxy. Leave unset when `CAPE_API_URL` is directly reachable.
*   `CAPE_SSH_IDENTITY_FILE`, `CAPE_SSH_PORT`, `CAPE_SSH_CONTROL_PATH`, `CAPE_SSH_CONNECT_TIMEOUT`: Optional non-interactive SSH settings (`BatchMode=yes` is always enforced).
