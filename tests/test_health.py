"""Regression tests for the /health endpoint and Docker curl healthcheck probe."""

from __future__ import annotations

import http.server
import shutil
import socketserver
import subprocess
import threading
import time
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from npm_mcp.config import settings
from npm_mcp.main import create_http_app

REPO_ROOT = Path(__file__).resolve().parent.parent

CURL_PROBE_ARGS = [
    "curl",
    "--fail",
    "--silent",
    "--show-error",
    "--output",
    "/dev/null",
    "--location",
    "--max-redirs",
    "0",
    "--connect-timeout",
    "2",
    "--max-time",
    "5",
]


class _StubHTTPHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def do_GET(self) -> None:  # noqa: N802
        routes: dict[str, tuple[int, dict[str, str], bytes]] = {
            "/health": (200, {"Content-Type": "text/plain"}, b"ok"),
            "/redirect": (302, {"Location": "/health"}, b""),
            "/unauthorized": (401, {}, b"unauthorized"),
            "/missing": (404, {}, b"not found"),
            "/error": (500, {}, b"server error"),
            "/unavailable": (503, {}, b"unavailable"),
        }
        if self.path == "/slow":
            time.sleep(2.5)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")
            return
        status, headers, body = routes.get(self.path, (404, {}, b""))
        self.send_response(status)
        for key, value in headers.items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)


def _run_probe(url: str, max_time: str = "5") -> subprocess.CompletedProcess[str]:
    cmd = [*CURL_PROBE_ARGS[:-2], "--max-time", max_time, url]
    return subprocess.run(cmd, capture_output=True, text=True, check=False)


class TestHealthEndpoint:
    def test_health_returns_200_without_auth_or_sessions(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(settings, "mcp_auth_token", None)
        app = create_http_app()
        with TestClient(app) as client:
            resp = client.get("/health")
            assert resp.status_code == 200
            assert resp.text == "ok"
            assert "mcp-session-id" not in {k.lower() for k in resp.headers}

    def test_health_bypasses_bearer_auth(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(settings, "mcp_auth_token", "probe-test-token")
        app = create_http_app()
        with TestClient(app) as client:
            health = client.get("/health")
            assert health.status_code == 200
            assert health.text == "ok"

            unauth_mcp = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "ping"})
            assert unauth_mcp.status_code == 401


class TestHealthcheckArtifacts:
    def test_dockerfile_uses_exec_curl_probe(self) -> None:
        dockerfile = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
        assert 'CMD ["curl",' in dockerfile
        assert "http://127.0.0.1:8000/health" in dockerfile
        assert "--max-redirs" in dockerfile
        assert "python -c" not in dockerfile

    def test_compose_uses_exec_curl_probe(self) -> None:
        compose = (REPO_ROOT / "compose.yaml").read_text(encoding="utf-8")
        assert "http://127.0.0.1:8000/health" in compose
        assert "CMD-SHELL" not in compose
        assert "python" not in compose.split("healthcheck:", maxsplit=1)[1]


@pytest.mark.skipif(shutil.which("curl") is None, reason="curl binary not installed")
class TestCurlHealthProbeBehavior:
    def test_probe_succeeds_on_200_and_fails_on_errors_and_unreachable(self) -> None:
        with socketserver.TCPServer(("127.0.0.1", 0), _StubHTTPHandler) as srv:
            port = srv.server_address[1]
            thread = threading.Thread(target=srv.serve_forever, daemon=True)
            thread.start()
            try:
                ok = _run_probe(f"http://127.0.0.1:{port}/health")
                assert ok.returncode == 0
                assert ok.stdout == ""

                for path in ("/redirect", "/unauthorized", "/missing", "/error", "/unavailable"):
                    res = _run_probe(f"http://127.0.0.1:{port}{path}")
                    assert res.returncode != 0, f"Expected failure for {path}"

                slow = _run_probe(f"http://127.0.0.1:{port}/slow", max_time="1")
                assert slow.returncode == 28
            finally:
                srv.shutdown()

        # Server socket is now closed: probe MUST fail with connection refused
        refused = _run_probe(f"http://127.0.0.1:{port}/health")
        assert refused.returncode != 0
