# NPM MCP Server

MCP server for [Nginx Proxy Manager](https://nginxproxymanager.com/) - manage your reverse proxy through AI assistants.

## Quick Start (Docker)

The easiest way to run the NPM MCP server - no cloning required!

```bash
# Download the compose file
curl -O https://raw.githubusercontent.com/b3nw/nginx-proxy-manager-mcp/main/compose.yaml

# Edit the environment variables, then start
docker compose up -d
```

Or run directly:

```bash
docker run -d \
  --name npm-mcp \
  -p 8000:8000 \
  -e NPM_API_URL=http://your-npm:81/api \
  -e NPM_IDENTITY=admin@example.com \
  -e NPM_SECRET=yourpassword \
  -e NPM_MCP_TRANSPORT=http \
  ghcr.io/b3nw/nginx-proxy-manager-mcp:latest
```

## Installation (Local)

```bash
# Using uv (recommended)
uv pip install -e .

# Or with pip
pip install -e .
```

## Configuration

Copy `env.example` to `.env` and configure:

```env
NPM_API_URL=http://your-npm-instance:81/api
NPM_IDENTITY=admin@example.com
NPM_SECRET=yourpassword

# Optional: Server settings
NPM_MCP_PORT=8000
NPM_MCP_TRANSPORT=stdio  # or "http"

# Optional: Default values for create_proxy_host (JSON)
NPM_PROXY_DEFAULTS='{"certificate_id": 24, "ssl_forced": true}'
```

### Environment Variables

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `NPM_API_URL` | Yes | `http://localhost:81/api` | NPM API endpoint |
| `NPM_IDENTITY` | Yes | - | NPM user email |
| `NPM_SECRET` | Yes | - | NPM user password |
| `NPM_MCP_HOST` | No | `0.0.0.0` | MCP server bind address |
| `NPM_MCP_PORT` | No | `8000` | MCP server port |
| `NPM_MCP_TRANSPORT` | No | `stdio` | Transport mode (`stdio` or `http`) |
| `NPM_MCP_ENABLE_DESTRUCTIVE_TOOLS` | No | `false` | Enable write/destructive tools (create, update, delete, enable, disable) |
| `NPM_MCP_AUTH_TOKEN` | No | - | Bearer token required for HTTP transport clients |
| `NPM_PROXY_DEFAULTS` | No | `{}` | JSON defaults for `create_proxy_host` |
| `NPM_INSTANCES` | No | - | JSON map of named NPM instances for multi-instance mode (see below) |
| `NPM_DEFAULT_INSTANCE` | No | - | Name of the default instance for unnamed tool calls (defaults to the first instance in `NPM_INSTANCES`) |

### NPM_PROXY_DEFAULTS Keys

Configure default values for proxy host creation:

```bash
NPM_PROXY_DEFAULTS='{"certificate_id": 24, "ssl_forced": true, "block_exploits": true}'
```

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `forward_scheme` | string | `"http"` | Backend protocol (`http` or `https`) |
| `certificate_id` | int | `0` | SSL certificate ID (use `list_certificates` to find) |
| `ssl_forced` | bool | `true` | Force HTTPS redirect |
| `hsts_enabled` | bool | `true` | Enable HSTS |
| `hsts_subdomains` | bool | `false` | Include subdomains in HSTS |
| `http2_support` | bool | `true` | Enable HTTP/2 |
| `block_exploits` | bool | `true` | Enable common exploit blocking |
| `allow_websocket_upgrade` | bool | `true` | Allow WebSocket connections |
| `access_list_id` | int | `0` | Access list ID (use `list_access_lists` to find) |
| `advanced_config` | string | `""` | Custom nginx configuration block |

### Multi-Instance Mode

Manage multiple NPM servers from a single MCP instance by setting `NPM_INSTANCES`:

```bash
NPM_INSTANCES='{"prod":{"api_url":"http://npm-prod:81/api","identity":"admin@prod.com","secret":"x"},"staging":{"api_url":"http://npm-staging:81/api","identity":"admin@staging.com","secret":"y"}}'
```

Each instance object supports: `api_url` (required), `identity` (required), `secret` (required), `proxy_defaults` (optional). Legacy `log_dir` keys are ignored cleanly.

When `NPM_INSTANCES` is set, single-instance settings (`NPM_API_URL`, `NPM_IDENTITY`, `NPM_SECRET`) are ignored. Every tool gains an optional `instance` parameter - omit it to target the explicit `NPM_DEFAULT_INSTANCE` (or the first configured instance in `NPM_INSTANCES` if unset).

Use the `list_instances` tool to see all available instances.

## Usage

### Stdio Mode (for Claude Desktop, etc.)

```bash
npm-mcp
# or
python -m npm_mcp.main --transport stdio
```

### HTTP Mode (for remote agents)

```bash
npm-mcp --transport http
# Starts server on http://0.0.0.0:8000
```

### Claude Desktop Configuration

Add to your `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "npm": {
      "command": "npm-mcp",
      "env": {
        "NPM_API_URL": "http://localhost:81/api",
        "NPM_IDENTITY": "admin@example.com",
        "NPM_SECRET": "yourpassword"
      }
    }
  }
}
```

## Available Tools

| Tool | Description |
|------|-------------|
| `list_proxy_hosts` | List all proxy hosts |
| `get_proxy_host_details` | Get full config for a specific host |
| `get_proxy_host_logs` | Retrieve nginx access/error logs for a proxy host via NPM's log API (requires NPM >= 2.16.0) |
| `get_system_health` | Check NPM version and status |
| `search_audit_logs` | Query audit log entries |
| `list_certificates` | List SSL certificates |
| `list_access_lists` | List access lists for authentication/IP restrictions |
| `create_proxy_host` | Create a new proxy host (supports custom locations in v0.0.7+) |
| `update_proxy_host` | Update an existing proxy host (v0.0.3+, custom locations in v0.0.7+) |
| `delete_proxy_host` | Delete a proxy host permanently (v0.0.4+) |
| `enable_proxy_host` | Enable (bring online) a disabled proxy host (v0.0.4+) |
| `disable_proxy_host` | Disable (take offline) a proxy host without deleting it (v0.0.4+) |
| `create_certificate` | Provision a new Let's Encrypt SSL certificate (v0.0.3+, NPM 2.x compatible) |

## Managing Proxy Host Lifecycle

Beyond creating and updating hosts, the server can delete a host outright or
toggle a host on and off without losing its configuration. Find the host ID
with `list_proxy_hosts` first.

```text
# Take a host offline temporarily (config is preserved)
disable_proxy_host(42)

# Bring it back online
enable_proxy_host(42)

# Permanently remove a host (cannot be undone)
delete_proxy_host(42)
```

Notes:

- `enable_proxy_host` / `disable_proxy_host` map to NPM's
  `POST /nginx/proxy-hosts/{id}/enable` and `/disable` endpoints. If the host
  is already in the requested state, NPM returns an HTTP 400 error
  (e.g. `Host is already enabled`), which the tool surfaces as an API error.
- `delete_proxy_host` maps to `DELETE /nginx/proxy-hosts/{id}` and is
  destructive — the reverse proxy stops serving the host's domains
  immediately. Recreate it with `create_proxy_host` if you need it back.

## Custom Location Blocks (v0.0.7+)

Both `create_proxy_host` and `update_proxy_host` support configuring custom Nginx location blocks (e.g. for path-based routing or auth guards):

```python
locations = [
    {
        "path": "/api",
        "forward_scheme": "http",  # "http" or "https"
        "forward_host": "10.0.0.50",
        "forward_port": 3000,
        "forward_path": "/api",  # optional backend path prefix
        "advanced_config": "",  # optional per-location nginx directives
        "access_list_id": 0,  # optional access list ID
    }
]

create_proxy_host(
    domain_names=["app.example.com"],
    forward_host="10.0.0.10",
    forward_port=8080,
    locations=locations,
)
```

**Location Preservation on Updates:**
* When updating a proxy host with `update_proxy_host`, existing custom locations are **preserved by default** when `locations` is omitted.
* To replace the entire locations list, pass a new `locations=[...]` list.
* To remove all custom locations from a host, pass an empty list: `locations=[]`.

## Log Access

`get_proxy_host_logs` reads proxy host access and error logs directly through Nginx Proxy Manager's built-in log viewer API (`GET /api/logs/tail` and `GET /api/logs/sources`), introduced in **NPM v2.16.0**.

- **No volume mount required:** Log retrieval works purely over the NPM HTTP API — no shared `/data/logs` mount is needed.
- **Requirements:** Nginx Proxy Manager `>= 2.16.0` and an NPM user with the `logs:list` permission (admin users have this by default). On NPM `< 2.16.0`, the tool reports that the log API is unavailable (`HTTP 404`).
- **Limits:** `lines` is clamped to `1..1000` (default `100`), and `search` accepts up to `200` characters (case-insensitive plain-text match applied by NPM).
- **Verifying availability:** Call `get_system_health` — it probes `GET /api/logs/sources` and reports whether the log API is available and permitted.

> **Breaking change (disk log reading removed):** Direct disk-based log reading (`NPM_LOG_DIR` and per-instance `log_dir` in `NPM_INSTANCES`) has been removed in favor of NPM's official log API. If existing deployments still set `NPM_LOG_DIR` in the environment or `"log_dir"` inside `NPM_INSTANCES`, those legacy settings are safely ignored at startup.

## Development

```bash
# Install with dev dependencies
uv pip install -e ".[dev]"

# Run tests
pytest

# Lint
ruff check src/
```

## Contributors

See [CONTRIBUTORS.md](CONTRIBUTORS.md) for the list of individuals who have contributed to `nginx-proxy-manager-mcp`.

## License

MIT
