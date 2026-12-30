"""Tests for the server module and its FastMCP initialization."""


def test_server_imports():
    """Ensure that the server and mcp instance can be imported without errors."""
    from npm_mcp.server import mcp

    assert mcp is not None
    assert mcp.name == "npm-mcp"


def test_server_http_app():
    """Ensure that the http_app can be retrieved without AttributeError."""
    from npm_mcp.server import mcp

    app = mcp.http_app()
    assert app is not None


# ---------------------------------------------------------------------------
# HSTS / HTTP/2 parameters on create/update/details
# ---------------------------------------------------------------------------

import json  # noqa: E402

import pytest  # noqa: E402

from npm_mcp import server  # noqa: E402
from npm_mcp.config import NpmInstance  # noqa: E402
from npm_mcp.models import ProxyHost  # noqa: E402


def _tool_fn(tool):
    """Return the underlying coroutine function of a FastMCP tool.

    Depending on the FastMCP version, ``@mcp.tool()`` returns either the
    original function or a ``FunctionTool`` wrapping it.
    """
    return getattr(tool, "fn", tool)


def _make_host(**overrides) -> ProxyHost:
    data = {
        "id": 7,
        "created_on": "2024-01-01T00:00:00Z",
        "modified_on": "2024-01-01T00:00:00Z",
        "owner_user_id": 1,
        "domain_names": ["app.example.com"],
        "forward_host": "192.168.1.100",
        "forward_port": 8080,
        "forward_scheme": "http",
        "enabled": True,
        "ssl_forced": True,
        "hsts_enabled": True,
        "hsts_subdomains": True,
        "http2_support": True,
    }
    data.update(overrides)
    return ProxyHost(**data)


class _FakeClient:
    """Records the kwargs the server tools hand to the NPM client."""

    def __init__(self):
        self.update_kwargs = None
        self.create_kwargs = None

    async def get_proxy_host(self, host_id):
        return _make_host()

    async def update_proxy_host(self, host_id, **kwargs):
        self.update_kwargs = kwargs
        return _make_host()

    async def create_proxy_host(self, **kwargs):
        self.create_kwargs = kwargs
        return _make_host()


@pytest.fixture
def fake_client(monkeypatch):
    client = _FakeClient()
    instance = NpmInstance(
        name="default",
        api_url="http://localhost:81/api",
        identity="a@b",
        secret="x",
        proxy_defaults={"hsts_enabled": False, "http2_support": False},
    )
    monkeypatch.setattr(server, "_resolve", lambda _name: (client, instance))
    monkeypatch.setattr(server, "_check_destructive", lambda: None)
    return client


async def test_update_forwards_hsts_and_http2(fake_client):
    result = await _tool_fn(server.update_proxy_host)(
        host_id=7, hsts_enabled=True, hsts_subdomains=False, http2_support=True
    )
    assert "Successfully updated" in result
    assert fake_client.update_kwargs == {
        "hsts_enabled": True,
        "hsts_subdomains": False,  # explicit False must be forwarded, not dropped
        "http2_support": True,
    }


async def test_update_omits_unset_hsts_and_http2(fake_client):
    await _tool_fn(server.update_proxy_host)(host_id=7, forward_port=9090)
    assert fake_client.update_kwargs == {"forward_port": 9090}


async def test_create_uses_explicit_hsts_and_http2(fake_client):
    await _tool_fn(server.create_proxy_host)(
        domain_names=["app.example.com"],
        forward_host="10.0.0.1",
        forward_port=80,
        hsts_enabled=True,
        hsts_subdomains=True,
        http2_support=True,
    )
    assert fake_client.create_kwargs["hsts_enabled"] is True
    assert fake_client.create_kwargs["hsts_subdomains"] is True
    assert fake_client.create_kwargs["http2_support"] is True


async def test_create_falls_back_to_instance_defaults(fake_client):
    await _tool_fn(server.create_proxy_host)(
        domain_names=["app.example.com"],
        forward_host="10.0.0.1",
        forward_port=80,
    )
    # Instance proxy_defaults override the built-in defaults; the rest come
    # from DEFAULT_PROXY_SETTINGS.
    assert fake_client.create_kwargs["hsts_enabled"] is False
    assert fake_client.create_kwargs["http2_support"] is False
    assert fake_client.create_kwargs["hsts_subdomains"] is False


async def test_details_include_hsts_subdomains(fake_client):
    result = await _tool_fn(server.get_proxy_host_details)(host_id=7)
    details = json.loads(result)
    assert details["ssl"]["hsts_enabled"] is True
    assert details["ssl"]["hsts_subdomains"] is True
    assert details["ssl"]["http2_support"] is True


# ---------------------------------------------------------------------------
# Upstream log API tools (get_proxy_host_logs & get_system_health)
# ---------------------------------------------------------------------------

from npm_mcp.exceptions import (  # noqa: E402
    NpmApiError,
    NpmAuthenticationError,
    NpmConnectionError,
    NpmNotFoundError,
)
from npm_mcp.models import (  # noqa: E402
    HealthStatus,
    LogHostSource,
    LogHostSources,
    LogSources,
    LogTailResult,
)


class _LogApiFakeClient:
    """Fake NPM client for testing log API tool integration."""

    def __init__(
        self,
        *,
        host: ProxyHost | None = None,
        host_error: Exception | None = None,
        tail_result: LogTailResult | None = None,
        tail_error: Exception | None = None,
        sources_result: LogSources | None = None,
        sources_error: Exception | None = None,
        auth_error: Exception | None = None,
    ):
        self.host = host or _make_host()
        self.host_error = host_error
        self.tail_result = tail_result or LogTailResult(
            lines=["200 GET /"], size=12, truncated=False, exists=True
        )
        self.tail_error = tail_error
        self.sources_result = sources_result or LogSources(
            hosts=LogHostSources(
                proxy=[LogHostSource(id=7, label="app.example.com")],
                stream=[LogHostSource(id=1, label="Port 5432 -> 192.0.2.5:5432")],
            )
        )
        self.sources_error = sources_error
        self.auth_error = auth_error
        self.tail_calls: list[tuple[tuple, dict]] = []
        self.sources_called = False

    async def get_status(self) -> HealthStatus:
        return HealthStatus(status="online", version={"major": "2", "minor": "16", "revision": "0"})

    async def _ensure_authenticated(self) -> None:
        if self.auth_error:
            raise self.auth_error

    async def get_settings(self) -> list:
        return [{"id": "default-site"}]

    async def get_proxy_host(self, host_id: int) -> ProxyHost:
        if self.host_error:
            raise self.host_error
        return self.host

    async def get_log_tail(self, *args, **kwargs) -> LogTailResult:
        self.tail_calls.append((args, kwargs))
        if self.tail_error:
            raise self.tail_error
        return self.tail_result

    async def get_log_sources(self) -> LogSources:
        self.sources_called = True
        if self.sources_error:
            raise self.sources_error
        return self.sources_result


def _bind_log_api_client(monkeypatch, client: _LogApiFakeClient) -> None:
    instance = NpmInstance(
        name="default",
        api_url="http://localhost:81/api",
        identity="admin@example.com",
        secret="secret",
    )
    monkeypatch.setattr(server, "_resolve", lambda _name: (client, instance))


@pytest.mark.parametrize("log_type", ["access", "error"])
async def test_get_proxy_host_logs_success(monkeypatch, log_type):
    client = _LogApiFakeClient(
        tail_result=LogTailResult(
            lines=[f"sample {log_type} line 1", f"sample {log_type} line 2"],
            size=4096,
            truncated=False,
            exists=True,
        )
    )
    _bind_log_api_client(monkeypatch, client)

    output = await _tool_fn(server.get_proxy_host_logs)(
        host_id=7, log_type=log_type, lines=50, search="sample"
    )
    assert f"Proxy host [7] app.example.com - {log_type} log" in output
    assert "Size: 4096 bytes" in output
    assert "Filter: 'sample'" in output
    assert "Showing 2 line(s) (up to 50):" in output
    assert f"sample {log_type} line 1" in output
    assert client.tail_calls == [
        (
            ("host",),
            {
                "host_type": "proxy",
                "host_id": 7,
                "channel": log_type,
                "lines": 50,
                "search": "sample",
            },
        )
    ]


async def test_get_proxy_host_logs_clamps_lines_and_omits_empty_search(monkeypatch):
    client = _LogApiFakeClient()
    _bind_log_api_client(monkeypatch, client)

    await _tool_fn(server.get_proxy_host_logs)(host_id=7, lines=5000, search="")
    assert client.tail_calls[-1][1]["lines"] == 1000
    assert client.tail_calls[-1][1]["search"] is None

    await _tool_fn(server.get_proxy_host_logs)(host_id=7, lines=0)
    assert client.tail_calls[-1][1]["lines"] == 1


async def test_get_proxy_host_logs_validates_inputs_before_calling_api(monkeypatch):
    client = _LogApiFakeClient()
    _bind_log_api_client(monkeypatch, client)

    out_type = await _tool_fn(server.get_proxy_host_logs)(host_id=7, log_type="combined")
    assert "Invalid log_type" in out_type

    out_host = await _tool_fn(server.get_proxy_host_logs)(host_id=0)
    assert "Invalid host_id" in out_host

    out_lines = await _tool_fn(server.get_proxy_host_logs)(host_id=7, lines=True)
    assert "Invalid lines" in out_lines

    out_search = await _tool_fn(server.get_proxy_host_logs)(host_id=7, search="a" * 201)
    assert "maximum length is 200" in out_search

    assert client.tail_calls == []


async def test_get_proxy_host_logs_exists_false(monkeypatch):
    client = _LogApiFakeClient(
        tail_result=LogTailResult(lines=[], size=0, truncated=False, exists=False)
    )
    _bind_log_api_client(monkeypatch, client)

    output = await _tool_fn(server.get_proxy_host_logs)(host_id=7, log_type="error")
    assert "Proxy host [7] app.example.com - error log" in output
    assert "log file does not exist yet" in output


async def test_get_proxy_host_logs_empty_vs_no_search_match_vs_truncated(monkeypatch):
    client_empty = _LogApiFakeClient(
        tail_result=LogTailResult(lines=[], size=0, truncated=False, exists=True)
    )
    _bind_log_api_client(monkeypatch, client_empty)
    out_empty = await _tool_fn(server.get_proxy_host_logs)(host_id=7, log_type="error")
    assert "(log file is empty)" in out_empty

    out_empty_search = await _tool_fn(server.get_proxy_host_logs)(
        host_id=7, log_type="error", search="timeout"
    )
    assert "(log file is empty; no entries matching 'timeout')" in out_empty_search

    client_nomatch = _LogApiFakeClient(
        tail_result=LogTailResult(lines=[], size=2048, truncated=True, exists=True)
    )
    _bind_log_api_client(monkeypatch, client_nomatch)
    out_nomatch = await _tool_fn(server.get_proxy_host_logs)(
        host_id=7, log_type="access", search="502"
    )
    assert "exceeded NPM's per-request scan limit" in out_nomatch
    assert "(no matching log entries found)" in out_nomatch


async def test_get_proxy_host_logs_404_tail_reports_npm_version_requirement(monkeypatch):
    client = _LogApiFakeClient(tail_error=NpmNotFoundError("Resource not found: /logs/tail"))
    _bind_log_api_client(monkeypatch, client)

    output = await _tool_fn(server.get_proxy_host_logs)(host_id=7)
    assert "HTTP 404" in output
    assert "2.16.0" in output


async def test_get_proxy_host_logs_404_host_not_confused_with_missing_log_api(monkeypatch):
    client = _LogApiFakeClient(
        host_error=NpmNotFoundError("Resource not found: /nginx/proxy-hosts/999")
    )
    _bind_log_api_client(monkeypatch, client)

    output = await _tool_fn(server.get_proxy_host_logs)(host_id=999)
    assert "Proxy host [999] not found." in output
    assert "2.16.0" not in output


async def test_get_proxy_host_logs_403_reports_logs_list_permission(monkeypatch):
    client = _LogApiFakeClient(tail_error=NpmApiError("Forbidden", status_code=403))
    _bind_log_api_client(monkeypatch, client)

    output = await _tool_fn(server.get_proxy_host_logs)(host_id=7)
    assert "HTTP 403" in output
    assert "logs:list" in output


async def test_get_system_health_reports_log_api_available(monkeypatch):
    client = _LogApiFakeClient()
    _bind_log_api_client(monkeypatch, client)

    output = await _tool_fn(server.get_system_health)()
    assert "Log API: \u2705 (available \u2014 1 proxy host(s), 2 total host source(s))" in output
    assert client.sources_called is True


async def test_get_system_health_handles_log_api_404_and_403_and_errors(monkeypatch):
    client_404 = _LogApiFakeClient(
        sources_error=NpmNotFoundError("Resource not found: /logs/sources")
    )
    _bind_log_api_client(monkeypatch, client_404)
    out_404 = await _tool_fn(server.get_system_health)()
    assert "Log API: \u274c (unavailable \u2014 requires NPM >= 2.16.0)" in out_404

    client_403 = _LogApiFakeClient(sources_error=NpmApiError("Access Denied", status_code=403))
    _bind_log_api_client(monkeypatch, client_403)
    out_403 = await _tool_fn(server.get_system_health)()
    assert "Log API: \u274c (permission denied \u2014 requires logs:list permission)" in out_403

    client_conn = _LogApiFakeClient(sources_error=NpmConnectionError("timed out"))
    _bind_log_api_client(monkeypatch, client_conn)
    out_conn = await _tool_fn(server.get_system_health)()
    assert "Log API: \u274c (connection error: timed out)" in out_conn

    client_auth = _LogApiFakeClient(auth_error=NpmAuthenticationError("bad creds"))
    _bind_log_api_client(monkeypatch, client_auth)
    out_auth = await _tool_fn(server.get_system_health)()
    assert "Authenticated: \u274c" in out_auth
    assert "Log API: \u274c (not checked \u2014 authentication failed)" in out_auth
    assert client_auth.sources_called is False
