"""Tests for NpmClient."""

import json

import pytest

from npm_mcp.client import NpmClient
from npm_mcp.exceptions import NpmApiError, NpmAuthenticationError


@pytest.fixture
def mock_token_response():
    """Mock token response data."""
    return {
        "token": "test-jwt-token",
        "expires": "2099-12-31T23:59:59Z",
    }


@pytest.fixture
def mock_proxy_hosts():
    """Mock proxy hosts response."""
    return [
        {
            "id": 1,
            "created_on": "2024-01-01T00:00:00Z",
            "modified_on": "2024-01-01T00:00:00Z",
            "owner_user_id": 1,
            "domain_names": ["example.com"],
            "forward_host": "192.168.1.100",
            "forward_port": 8080,
            "forward_scheme": "http",
            "enabled": True,
            "ssl_forced": False,
        }
    ]


@pytest.fixture
def mock_access_lists():
    """Mock access lists response."""
    return [
        {
            "id": 1,
            "created_on": "2024-01-01T00:00:00Z",
            "modified_on": "2024-01-01T00:00:00Z",
            "owner_user_id": 1,
            "name": "Admin Only",
            "satisfy_any": False,
            "pass_auth": True,
        },
        {
            "id": 2,
            "created_on": "2024-01-02T00:00:00Z",
            "modified_on": "2024-01-02T00:00:00Z",
            "owner_user_id": 1,
            "name": "Internal Network",
            "satisfy_any": True,
            "pass_auth": False,
        },
    ]


@pytest.fixture
def mock_created_proxy_host():
    """Mock response for created proxy host."""
    return {
        "id": 42,
        "created_on": "2024-01-15T10:00:00Z",
        "modified_on": "2024-01-15T10:00:00Z",
        "owner_user_id": 1,
        "domain_names": ["newapp.example.com"],
        "forward_host": "10.0.0.50",
        "forward_port": 3000,
        "forward_scheme": "http",
        "enabled": True,
        "ssl_forced": True,
        "certificate_id": 24,
        "block_exploits": True,
        "allow_websocket_upgrade": True,
        "access_list_id": 0,
        "advanced_config": "",
    }


class TestNpmClientAuth:
    """Test authentication logic."""

    @pytest.mark.asyncio
    async def test_login_success(self, httpx_mock, mock_token_response):
        """Test successful login."""
        httpx_mock.add_response(
            method="POST",
            url="http://localhost:81/api/tokens",
            json=mock_token_response,
        )

        async with NpmClient(
            base_url="http://localhost:81/api",
            identity="test@test.com",
            secret="password",
        ) as client:
            result = await client.login()

            assert result.token == "test-jwt-token"
            assert client._token == "test-jwt-token"

    @pytest.mark.asyncio
    async def test_login_npmplus_cookie_token(self, httpx_mock):
        """NPMPlus returns only {"expires": ...} and sets the token as a
        signed __Host-Http-token cookie (issue #21). The cookie credential
        must stay in the jar and never leak into a Bearer header."""
        httpx_mock.add_response(
            method="POST",
            url="https://npm.example.com/api/tokens",
            json={"expires": "2099-12-31T23:59:59Z"},
            headers={
                "Set-Cookie": (
                    "__Host-Http-token=s%3Acookie-jwt.abc123; "
                    "Path=/; HttpOnly; Secure; SameSite=Strict"
                )
            },
        )

        async with NpmClient(
            base_url="https://npm.example.com/api",
            identity="test@test.com",
            secret="password",
        ) as client:
            result = await client.login()

            assert result.token is None
            assert client._token is None
            assert client._cookie_auth is True
            assert client._token_expires is not None
            # httpx persisted the cookie for subsequent requests
            assert client._client.cookies.get("__Host-Http-token")

    @pytest.mark.asyncio
    async def test_login_npmplus_http_url_rejected(self, httpx_mock):
        """Over plain HTTP the Secure cookie is stored by httpx but never
        sent, so cookie auth cannot work; login must fail closed with a
        clear error instead of reporting success (R1-P2)."""
        httpx_mock.add_response(
            method="POST",
            url="http://localhost:81/api/tokens",
            json={"expires": "2099-12-31T23:59:59Z"},
            headers={
                "Set-Cookie": (
                    "__Host-Http-token=s%3Acookie-jwt.abc123; "
                    "Path=/; HttpOnly; Secure; SameSite=Strict"
                )
            },
        )

        async with NpmClient(
            base_url="http://localhost:81/api",
            identity="test@test.com",
            secret="password",
        ) as client:
            with pytest.raises(NpmAuthenticationError, match="HTTPS NPM_API_URL"):
                await client.login()
            assert client._token is None
            assert client._cookie_auth is False

    @pytest.mark.asyncio
    async def test_login_npmplus_stale_jar_cookie_not_trusted(self, httpx_mock):
        """A 200 login response without a body token and without a fresh
        Set-Cookie must not be rescued by a cookie left in the shared jar
        by a previous login (R1-P3)."""
        async with NpmClient(
            base_url="https://npm.example.com/api",
            identity="test@test.com",
            secret="password",
        ) as client:
            # Simulate a previous session's cookie persisting in the jar
            client._client.cookies.set(
                "__Host-Http-token", "s%3Aold-jwt.old", domain="npm.example.com"
            )
            httpx_mock.add_response(
                method="POST",
                url="https://npm.example.com/api/tokens",
                json={"expires": "2099-12-31T23:59:59Z"},
            )
            with pytest.raises(NpmApiError, match="no token was returned"):
                await client.login()
            assert client._cookie_auth is False

    @pytest.mark.asyncio
    async def test_login_npmplus_cookie_sent_on_requests(self, httpx_mock, mock_proxy_hosts):
        """After NPMPlus login, the persisted cookie must be sent on API
        requests and no Authorization header may carry the credential."""
        httpx_mock.add_response(
            method="POST",
            url="https://npm.example.com/api/tokens",
            json={"expires": "2099-12-31T23:59:59Z"},
            headers={
                "Set-Cookie": (
                    "__Host-Http-token=s%3Acookie-jwt.abc123; "
                    "Path=/; HttpOnly; Secure; SameSite=Strict"
                )
            },
        )
        httpx_mock.add_response(
            method="GET",
            url="https://npm.example.com/api/nginx/proxy-hosts?expand=owner%2Ccertificate",
            json=mock_proxy_hosts,
        )

        async with NpmClient(
            base_url="https://npm.example.com/api",
            identity="test@test.com",
            secret="password",
        ) as client:
            hosts = await client.get_proxy_hosts()

            assert len(hosts) == 1
            api_requests = [r for r in httpx_mock.get_requests() if r.url.path != "/api/tokens"]
            assert len(api_requests) == 1
            req = api_requests[0]
            cookie_header = req.headers.get("cookie", "")
            assert "__Host-Http-token=s%3Acookie-jwt.abc123" in cookie_header
            # P2 regression guard: the cookie credential must never be sent
            # as a Bearer header.
            assert "s%3Acookie-jwt" not in req.headers.get("authorization", "")

    @pytest.mark.asyncio
    async def test_status_probe_does_not_send_session_cookie(self, httpx_mock):
        """The unauthenticated GET / status probe may hit a different app
        behind the same hostname; it must neither send nor update the
        NPMPlus session cookie (R2-P2)."""
        httpx_mock.add_response(
            method="POST",
            url="https://npm.example.com/api/tokens",
            json={"expires": "2099-12-31T23:59:59Z"},
            headers={
                "Set-Cookie": (
                    "__Host-Http-token=s%3Acookie-jwt.abc123; "
                    "Path=/; HttpOnly; Secure; SameSite=Strict"
                )
            },
        )
        httpx_mock.add_response(
            method="GET",
            url="https://npm.example.com/",
            json={"version": {"version": "2.12.0", "title": "Nginx Proxy Manager"}},
            headers={"Set-Cookie": "__Host-Http-token=s%3Aother-app; Path=/; Secure"},
        )

        async with NpmClient(
            base_url="https://npm.example.com/api",
            identity="test@test.com",
            secret="password",
        ) as client:
            await client.login()
            status = await client.get_status()

            assert status.version == {
                "version": "2.12.0",
                "title": "Nginx Proxy Manager",
            }
            probe = [r for r in httpx_mock.get_requests() if r.url.path == "/"]
            assert len(probe) == 1
            assert "cookie" not in probe[0].headers
            assert "authorization" not in probe[0].headers
            # The probe response must not overwrite the API session cookie
            assert client._client.cookies.get("__Host-Http-token") == "s%3Acookie-jwt.abc123"

    @pytest.mark.asyncio
    async def test_login_npmplus_uppercase_https_scheme(self, httpx_mock):
        """An uppercase HTTPS:// API URL is still HTTPS; the Secure-cookie
        check must use the parsed scheme, not a case-sensitive prefix."""
        httpx_mock.add_response(
            method="POST",
            url="https://npm.example.com/api/tokens",
            json={"expires": "2099-12-31T23:59:59Z"},
            headers={
                "Set-Cookie": (
                    "__Host-Http-token=s%3Acookie-jwt.abc123; "
                    "Path=/; HttpOnly; Secure; SameSite=Strict"
                )
            },
        )

        async with NpmClient(
            base_url="HTTPS://npm.example.com/api",
            identity="test@test.com",
            secret="password",
        ) as client:
            await client.login()

            assert client._token is None
            assert client._cookie_auth is True

    @pytest.mark.asyncio
    async def test_login_no_token_in_body_or_cookie_raises(self, httpx_mock):
        """A 200 login with no token in body and no __Host-Http-token
        cookie is a protocol error and must raise, not store None."""
        httpx_mock.add_response(
            method="POST",
            url="http://localhost:81/api/tokens",
            json={"expires": "2099-12-31T23:59:59Z"},
        )

        async with NpmClient(
            base_url="http://localhost:81/api",
            identity="test@test.com",
            secret="password",
        ) as client:
            with pytest.raises(NpmApiError, match="no token was returned"):
                await client.login()

    @pytest.mark.asyncio
    async def test_login_invalid_credentials(self, httpx_mock):
        """Test login with invalid credentials."""
        httpx_mock.add_response(
            method="POST",
            url="http://localhost:81/api/tokens",
            status_code=401,
        )

        async with NpmClient(
            base_url="http://localhost:81/api",
            identity="test@test.com",
            secret="wrong",
        ) as client:
            with pytest.raises(NpmAuthenticationError):
                await client.login()

    @pytest.mark.asyncio
    async def test_missing_credentials(self):
        """Test that missing credentials raises error."""
        async with NpmClient(
            base_url="http://localhost:81/api",
            identity="",
            secret="",
        ) as client:
            with pytest.raises(NpmAuthenticationError, match="must be configured"):
                await client.login()


class TestNpmClientEndpoints:
    """Test API endpoint methods."""

    @pytest.mark.asyncio
    async def test_get_proxy_hosts(self, httpx_mock, mock_token_response, mock_proxy_hosts):
        """Test fetching proxy hosts."""
        httpx_mock.add_response(
            method="POST",
            url="http://localhost:81/api/tokens",
            json=mock_token_response,
        )
        httpx_mock.add_response(
            method="GET",
            url="http://localhost:81/api/nginx/proxy-hosts?expand=owner%2Ccertificate",
            json=mock_proxy_hosts,
        )

        async with NpmClient(
            base_url="http://localhost:81/api",
            identity="test@test.com",
            secret="password",
        ) as client:
            hosts = await client.get_proxy_hosts()

            assert len(hosts) == 1
            assert hosts[0].id == 1
            assert hosts[0].domain_names == ["example.com"]
            assert hosts[0].forward_host == "192.168.1.100"

    @pytest.mark.asyncio
    async def test_get_access_lists(self, httpx_mock, mock_token_response, mock_access_lists):
        """Test fetching access lists."""
        httpx_mock.add_response(
            method="POST",
            url="http://localhost:81/api/tokens",
            json=mock_token_response,
        )
        httpx_mock.add_response(
            method="GET",
            url="http://localhost:81/api/nginx/access-lists",
            json=mock_access_lists,
        )

        async with NpmClient(
            base_url="http://localhost:81/api",
            identity="test@test.com",
            secret="password",
        ) as client:
            access_lists = await client.get_access_lists()

            assert len(access_lists) == 2
            assert access_lists[0].id == 1
            assert access_lists[0].name == "Admin Only"
            assert access_lists[0].pass_auth is True
            assert access_lists[1].id == 2
            assert access_lists[1].name == "Internal Network"
            assert access_lists[1].satisfy_any is True

    @pytest.mark.asyncio
    async def test_create_proxy_host(
        self, httpx_mock, mock_token_response, mock_created_proxy_host
    ):
        """Test creating a proxy host."""
        httpx_mock.add_response(
            method="POST",
            url="http://localhost:81/api/tokens",
            json=mock_token_response,
        )
        httpx_mock.add_response(
            method="POST",
            url="http://localhost:81/api/nginx/proxy-hosts",
            json=mock_created_proxy_host,
            status_code=201,
        )

        async with NpmClient(
            base_url="http://localhost:81/api",
            identity="test@test.com",
            secret="password",
        ) as client:
            host = await client.create_proxy_host(
                domain_names=["newapp.example.com"],
                forward_host="10.0.0.50",
                forward_port=3000,
                certificate_id=24,
                ssl_forced=True,
            )

            assert host.id == 42
            assert host.domain_names == ["newapp.example.com"]
            assert host.forward_host == "10.0.0.50"
            assert host.forward_port == 3000
            assert host.ssl_forced is True
            assert host.certificate_id == 24

    @pytest.mark.asyncio
    async def test_api_error_no_double_prefix(self, httpx_mock, mock_token_response):
        """Test that API errors don't have a duplicated 'API error:' prefix."""
        httpx_mock.add_response(
            method="POST",
            url="http://localhost:81/api/tokens",
            json=mock_token_response,
        )
        httpx_mock.add_response(
            method="GET",
            url="http://localhost:81/api/nginx/proxy-hosts?expand=owner%2Ccertificate",
            json={"error": {"message": "Something went wrong"}},
            status_code=400,
        )

        async with NpmClient(
            base_url="http://localhost:81/api",
            identity="test@test.com",
            secret="password",
        ) as client:
            with pytest.raises(NpmApiError) as exc_info:
                await client.get_proxy_hosts()

            msg = str(exc_info.value)
            assert msg.count("API error") == 0, f"Client should not prefix error: {msg}"


MOCK_HOST_WITH_LOCATIONS = {
    "id": 7,
    "created_on": "2024-01-01T00:00:00Z",
    "modified_on": "2024-01-01T00:00:00Z",
    "owner_user_id": 1,
    "domain_names": ["app.example.com"],
    "forward_host": "192.168.1.100",
    "forward_port": 8080,
    "forward_scheme": "http",
    "enabled": True,
    "ssl_forced": False,
    "advanced_config": "",
    # No ``access_list_id`` on locations — the field is omitted when unset.
    "locations": [
        {
            "path": "/",
            "forward_scheme": "http",
            "forward_host": "192.168.1.100",
            "forward_port": 8080,
            "advanced_config": "auth_request /guard;\n",
        },
        {
            "path": "/api",
            "forward_scheme": "http",
            "forward_host": "192.168.1.100",
            "forward_port": 8080,
            "forward_path": "/api",
            "advanced_config": "",
        },
    ],
}


def _api_request_body(httpx_mock, method):
    """Return the parsed JSON body of the last API request with a method.

    Filters by method because the login POST is also recorded.
    """

    requests = httpx_mock.get_requests(method=method)
    api_requests = [r for r in requests if "/tokens" not in str(r.url)]
    assert api_requests, f"no {method} API request recorded"
    return json.loads(api_requests[-1].content)


class TestProxyHostLocations:
    """Test custom locations support on proxy hosts."""

    @pytest.mark.asyncio
    async def test_location_model_parses_all_fields(self, httpx_mock, mock_token_response):
        """Location model keeps forward_path and access_list_id."""
        from npm_mcp.models import ProxyHost

        host = ProxyHost(**MOCK_HOST_WITH_LOCATIONS)
        assert host.locations is not None and len(host.locations) == 2
        assert host.locations[0].advanced_config == "auth_request /guard;\n"
        assert host.locations[1].forward_path == "/api"
        # Absent access_list_id defaults to None, not 0.
        assert host.locations[1].access_list_id is None

        host_with_acl = ProxyHost(
            **{
                **MOCK_HOST_WITH_LOCATIONS,
                "locations": [{**MOCK_HOST_WITH_LOCATIONS["locations"][0], "access_list_id": 5}],
            }
        )
        assert host_with_acl.locations is not None
        assert host_with_acl.locations[0].access_list_id == 5

    @pytest.mark.asyncio
    async def test_create_with_locations(
        self, httpx_mock, mock_token_response, mock_created_proxy_host
    ):
        """Create sends the locations list in the POST body."""

        httpx_mock.add_response(
            method="POST",
            url="http://localhost:81/api/tokens",
            json=mock_token_response,
        )
        httpx_mock.add_response(
            method="POST",
            url="http://localhost:81/api/nginx/proxy-hosts",
            json=mock_created_proxy_host,
            status_code=201,
        )

        locations = [
            {
                "path": "/api",
                "forward_scheme": "http",
                "forward_host": "10.0.0.50",
                "forward_port": 3000,
                "forward_path": "/api",
                "advanced_config": "",
                "access_list_id": 0,
            }
        ]

        async with NpmClient(
            base_url="http://localhost:81/api",
            identity="test@test.com",
            secret="password",
        ) as client:
            await client.create_proxy_host(
                domain_names=["newapp.example.com"],
                forward_host="10.0.0.50",
                forward_port=3000,
                locations=locations,
            )

            assert _api_request_body(httpx_mock, "POST")["locations"] == locations

    @pytest.mark.asyncio
    async def test_create_without_locations_omits_key(
        self, httpx_mock, mock_token_response, mock_created_proxy_host
    ):
        """Create without locations must not send the key at all."""

        httpx_mock.add_response(
            method="POST",
            url="http://localhost:81/api/tokens",
            json=mock_token_response,
        )
        httpx_mock.add_response(
            method="POST",
            url="http://localhost:81/api/nginx/proxy-hosts",
            json=mock_created_proxy_host,
            status_code=201,
        )

        async with NpmClient(
            base_url="http://localhost:81/api",
            identity="test@test.com",
            secret="password",
        ) as client:
            await client.create_proxy_host(
                domain_names=["newapp.example.com"],
                forward_host="10.0.0.50",
                forward_port=3000,
            )

            assert "locations" not in _api_request_body(httpx_mock, "POST")

    @pytest.mark.asyncio
    async def test_update_preserves_locations_when_omitted(self, httpx_mock, mock_token_response):
        """Update without locations must re-send the existing list (no drop)."""
        httpx_mock.add_response(
            method="POST",
            url="http://localhost:81/api/tokens",
            json=mock_token_response,
        )
        httpx_mock.add_response(
            method="GET",
            url="http://localhost:81/api/nginx/proxy-hosts/7?expand=owner%2Ccertificate",
            json=MOCK_HOST_WITH_LOCATIONS,
        )
        httpx_mock.add_response(
            method="PUT",
            url="http://localhost:81/api/nginx/proxy-hosts/7",
            json=MOCK_HOST_WITH_LOCATIONS,
        )

        async with NpmClient(
            base_url="http://localhost:81/api",
            identity="test@test.com",
            secret="password",
        ) as client:
            await client.update_proxy_host(7, forward_port=9090)

            body = _api_request_body(httpx_mock, "PUT")
            assert body["forward_port"] == 9090
            assert body["locations"] == MOCK_HOST_WITH_LOCATIONS["locations"]
            # The preserved payload must not inject access_list_id when unset.
            for loc in body["locations"]:
                assert "access_list_id" not in loc

    @pytest.mark.asyncio
    async def test_update_replaces_locations_when_provided(self, httpx_mock, mock_token_response):
        """An explicit locations list replaces the existing one entirely."""
        httpx_mock.add_response(
            method="POST",
            url="http://localhost:81/api/tokens",
            json=mock_token_response,
        )
        httpx_mock.add_response(
            method="GET",
            url="http://localhost:81/api/nginx/proxy-hosts/7?expand=owner%2Ccertificate",
            json=MOCK_HOST_WITH_LOCATIONS,
        )
        httpx_mock.add_response(
            method="PUT",
            url="http://localhost:81/api/nginx/proxy-hosts/7",
            json=MOCK_HOST_WITH_LOCATIONS,
        )

        replacement = [
            {
                "path": "/new",
                "forward_scheme": "http",
                "forward_host": "192.168.1.200",
                "forward_port": 9000,
                "advanced_config": "",
                "access_list_id": 0,
            }
        ]

        async with NpmClient(
            base_url="http://localhost:81/api",
            identity="test@test.com",
            secret="password",
        ) as client:
            await client.update_proxy_host(7, locations=replacement)

            body = _api_request_body(httpx_mock, "PUT")
            assert body["locations"] == replacement

    @pytest.mark.asyncio
    async def test_update_preserves_access_list_id_when_set(self, httpx_mock, mock_token_response):
        """Preserved locations keep an explicitly set access_list_id."""
        host_with_acl = {
            **MOCK_HOST_WITH_LOCATIONS,
            "locations": [{**MOCK_HOST_WITH_LOCATIONS["locations"][0], "access_list_id": 5}],
        }
        httpx_mock.add_response(
            method="POST",
            url="http://localhost:81/api/tokens",
            json=mock_token_response,
        )
        httpx_mock.add_response(
            method="GET",
            url="http://localhost:81/api/nginx/proxy-hosts/7?expand=owner%2Ccertificate",
            json=host_with_acl,
        )
        httpx_mock.add_response(
            method="PUT",
            url="http://localhost:81/api/nginx/proxy-hosts/7",
            json=host_with_acl,
        )

        async with NpmClient(
            base_url="http://localhost:81/api",
            identity="test@test.com",
            secret="password",
        ) as client:
            await client.update_proxy_host(7, forward_port=9090)

            body = _api_request_body(httpx_mock, "PUT")
            assert body["locations"][0]["access_list_id"] == 5

    @pytest.mark.asyncio
    async def test_update_empty_locations_clears_list(self, httpx_mock, mock_token_response):
        """Passing locations=[] sends an empty list to clear existing ones."""
        httpx_mock.add_response(
            method="POST",
            url="http://localhost:81/api/tokens",
            json=mock_token_response,
        )
        httpx_mock.add_response(
            method="GET",
            url="http://localhost:81/api/nginx/proxy-hosts/7?expand=owner%2Ccertificate",
            json=MOCK_HOST_WITH_LOCATIONS,
        )
        httpx_mock.add_response(
            method="PUT",
            url="http://localhost:81/api/nginx/proxy-hosts/7",
            json={**MOCK_HOST_WITH_LOCATIONS, "locations": []},
        )

        async with NpmClient(
            base_url="http://localhost:81/api",
            identity="test@test.com",
            secret="password",
        ) as client:
            await client.update_proxy_host(7, locations=[])

            body = _api_request_body(httpx_mock, "PUT")
            assert body["locations"] == []


@pytest.fixture
def mock_created_certificate():
    """Mock response for created certificate."""
    return {
        "id": 7,
        "created_on": "2024-01-15T10:00:00Z",
        "modified_on": "2024-01-15T10:00:00Z",
        "owner_user_id": 1,
        "provider": "letsencrypt",
        "nice_name": "app.example.com",
        "domain_names": ["app.example.com"],
        "expires_on": "2024-04-15T10:00:00Z",
        "meta": {"dns_challenge": False},
    }


def _certificate_payload(httpx_mock) -> dict:
    """Return the JSON payload sent to POST /nginx/certificates."""
    requests = [
        r for r in httpx_mock.get_requests(method="POST") if r.url.path == "/api/nginx/certificates"
    ]
    assert len(requests) == 1
    return json.loads(requests[0].content)


class TestNpmClientCertificates:
    """Test certificate creation (issue #17: NPM 2.x meta schema)."""

    @pytest.fixture(autouse=True)
    def _mock_api(self, httpx_mock, mock_token_response, mock_created_certificate):
        httpx_mock.add_response(
            method="POST",
            url="http://localhost:81/api/tokens",
            json=mock_token_response,
        )
        httpx_mock.add_response(
            method="POST",
            url="http://localhost:81/api/nginx/certificates",
            json=mock_created_certificate,
            status_code=201,
        )

    @staticmethod
    def _client() -> NpmClient:
        return NpmClient(
            base_url="http://localhost:81/api",
            identity="test@test.com",
            secret="password",
        )

    @pytest.mark.asyncio
    async def test_create_certificate_payload(self, httpx_mock):
        """Payload must only contain meta keys accepted by NPM 2.x."""
        async with self._client() as client:
            await client.create_certificate(domain_names=["app.example.com"])

        payload = _certificate_payload(httpx_mock)
        assert payload == {
            "domain_names": ["app.example.com"],
            "meta": {"dns_challenge": False},
            "provider": "letsencrypt",
        }
        assert "letsencrypt_email" not in payload["meta"]
        assert "letsencrypt_agree" not in payload["meta"]

    @pytest.mark.asyncio
    async def test_create_certificate_with_deprecated_email(self, httpx_mock):
        """Deprecated email argument is accepted but never sent."""
        async with self._client() as client:
            await client.create_certificate(
                domain_names=["app.example.com"], email="test@example.com"
            )

        payload = _certificate_payload(httpx_mock)
        assert "letsencrypt_email" not in payload["meta"]
        assert "email" not in payload["meta"]
        assert "letsencrypt_email" not in payload
        assert "email" not in payload
        assert "test@example.com" not in json.dumps(payload)

    @pytest.mark.asyncio
    async def test_create_certificate_dns_challenge(self, httpx_mock):
        """dns_challenge flag is forwarded in meta."""
        async with self._client() as client:
            await client.create_certificate(domain_names=["app.example.com"], dns_challenge=True)

        payload = _certificate_payload(httpx_mock)
        assert payload["meta"] == {"dns_challenge": True}

    @pytest.mark.asyncio
    async def test_create_certificate_response_parsing(self):
        """Response is parsed into a Certificate model."""
        async with self._client() as client:
            cert = await client.create_certificate(domain_names=["app.example.com"])

        assert cert.id == 7
        assert cert.domain_names == ["app.example.com"]
        assert cert.provider == "letsencrypt"
        assert cert.nice_name == "app.example.com"
        assert cert.owner_user_id == 1
        assert cert.expires_on is not None
        assert cert.expires_on.strftime("%Y-%m-%d") == "2024-04-15"
        assert cert.meta == {"dns_challenge": False}


def _audit_entries(count):
    """Build ``count`` audit log entries, newest first (as NPM returns them)."""
    return [
        {
            "id": count - i,
            "created_on": "2024-01-01T00:00:00Z",
            "modified_on": "2024-01-01T00:00:00Z",
            "user_id": 1,
            "object_type": "proxy-host",
            "object_id": count - i,
            "action": "updated",
        }
        for i in range(count)
    ]


class TestAuditLog:
    """NPM ignores limit/offset on /audit-log, so the client paginates locally."""

    @pytest.fixture(autouse=True)
    def _mock_login(self, httpx_mock, mock_token_response):
        httpx_mock.add_response(
            method="POST",
            url="http://localhost:81/api/tokens",
            json=mock_token_response,
        )

    async def _fetch(self, httpx_mock, total, **kwargs):
        httpx_mock.add_response(
            method="GET",
            url="http://localhost:81/api/audit-log",
            json=_audit_entries(total),
        )
        async with NpmClient(
            base_url="http://localhost:81/api",
            identity="test@test.com",
            secret="password",
        ) as client:
            return await client.get_audit_log(**kwargs)

    @pytest.mark.asyncio
    async def test_limit_is_applied(self, httpx_mock):
        entries = await self._fetch(httpx_mock, total=10, limit=3)
        assert [e.id for e in entries] == [10, 9, 8]

    @pytest.mark.asyncio
    async def test_offset_is_applied(self, httpx_mock):
        entries = await self._fetch(httpx_mock, total=10, limit=3, offset=2)
        assert [e.id for e in entries] == [8, 7, 6]

    @pytest.mark.asyncio
    async def test_limit_larger_than_available(self, httpx_mock):
        entries = await self._fetch(httpx_mock, total=4, limit=50)
        assert len(entries) == 4

    @pytest.mark.asyncio
    async def test_offset_past_end_returns_empty(self, httpx_mock):
        entries = await self._fetch(httpx_mock, total=4, limit=10, offset=10)
        assert entries == []

    @pytest.mark.asyncio
    async def test_no_pagination_params_sent(self, httpx_mock):
        await self._fetch(httpx_mock, total=3, limit=1, offset=1)
        api_requests = [
            r for r in httpx_mock.get_requests(method="GET") if "/audit-log" in str(r.url)
        ]
        assert api_requests and not api_requests[0].url.params

    @pytest.mark.httpx_mock(assert_all_responses_were_requested=False)
    @pytest.mark.asyncio
    async def test_negative_limit_rejected(self, httpx_mock):
        with pytest.raises(ValueError, match="limit must be non-negative"):
            await self._fetch(httpx_mock, total=10, limit=-1)

    @pytest.mark.httpx_mock(assert_all_responses_were_requested=False)
    @pytest.mark.asyncio
    async def test_negative_offset_rejected(self, httpx_mock):
        with pytest.raises(ValueError, match="offset must be non-negative"):
            await self._fetch(httpx_mock, total=10, limit=1, offset=-2)


class TestUpstreamLogApi:
    """Test official upstream NPM >= 2.16.0 log viewer API endpoints."""

    @staticmethod
    def _client() -> NpmClient:
        return NpmClient(
            base_url="http://localhost:81/api",
            identity="test@example.com",
            secret="password",
        )

    @pytest.mark.asyncio
    async def test_get_log_sources_success(self, httpx_mock, mock_token_response):
        httpx_mock.add_response(
            method="POST",
            url="http://localhost:81/api/tokens",
            json=mock_token_response,
        )
        httpx_mock.add_response(
            method="GET",
            url="http://localhost:81/api/logs/sources",
            json={
                "system": {"label": "System"},
                "letsencrypt": {"label": "Let's Encrypt"},
                "hosts": {
                    "proxy": [{"id": 1, "label": "app.example.com"}],
                    "redirection": [{"id": 2, "label": "old.example.com"}],
                    "dead": [],
                    "stream": [{"id": 3, "label": "Port 5432 -> 192.0.2.5:5432"}],
                },
            },
        )

        async with self._client() as client:
            sources = await client.get_log_sources()

        assert sources.system.label == "System"
        assert sources.letsencrypt.label == "Let's Encrypt"
        assert len(sources.hosts.proxy) == 1
        assert sources.hosts.proxy[0].id == 1
        assert sources.hosts.proxy[0].label == "app.example.com"
        assert len(sources.hosts.redirection) == 1
        assert sources.hosts.dead == []
        assert len(sources.hosts.stream) == 1

    @pytest.mark.asyncio
    async def test_get_log_sources_404_raises_not_found(self, httpx_mock, mock_token_response):
        from npm_mcp.exceptions import NpmNotFoundError

        httpx_mock.add_response(
            method="POST",
            url="http://localhost:81/api/tokens",
            json=mock_token_response,
        )
        httpx_mock.add_response(
            method="GET",
            url="http://localhost:81/api/logs/sources",
            status_code=404,
            json={"error": {"message": "Not Found"}},
        )

        async with self._client() as client:
            with pytest.raises(NpmNotFoundError):
                await client.get_log_sources()

    @pytest.mark.asyncio
    async def test_get_log_sources_403_raises_api_error(self, httpx_mock, mock_token_response):
        httpx_mock.add_response(
            method="POST",
            url="http://localhost:81/api/tokens",
            json=mock_token_response,
        )
        httpx_mock.add_response(
            method="GET",
            url="http://localhost:81/api/logs/sources",
            status_code=403,
            json={"error": {"message": "Access Denied"}},
        )

        async with self._client() as client:
            with pytest.raises(NpmApiError) as exc_info:
                await client.get_log_sources()
        assert exc_info.value.status_code == 403

    @pytest.mark.asyncio
    async def test_get_log_tail_host_params_and_response(self, httpx_mock, mock_token_response):
        httpx_mock.add_response(
            method="POST",
            url="http://localhost:81/api/tokens",
            json=mock_token_response,
        )
        httpx_mock.add_response(
            method="GET",
            url=(
                "http://localhost:81/api/logs/tail?"
                "type=host&host_type=proxy&host_id=7&channel=access&lines=250&search=502"
            ),
            json={
                "lines": ["200 GET /health", "502 GET /api"],
                "size": 8192,
                "truncated": True,
                "exists": True,
            },
        )

        async with self._client() as client:
            res = await client.get_log_tail(
                "host",
                host_type="proxy",
                host_id=7,
                channel="access",
                lines=250,
                search="502",
            )

        assert res.lines == ["200 GET /health", "502 GET /api"]
        assert res.size == 8192
        assert res.truncated is True
        assert res.exists is True

    @pytest.mark.asyncio
    async def test_get_log_tail_system_with_level_and_omits_empty_search(
        self, httpx_mock, mock_token_response
    ):
        httpx_mock.add_response(
            method="POST",
            url="http://localhost:81/api/tokens",
            json=mock_token_response,
        )
        httpx_mock.add_response(
            method="GET",
            url="http://localhost:81/api/logs/tail?type=system&lines=50&level=ERROR",
            json={"lines": ["ERROR line"], "size": 128, "truncated": False, "exists": True},
        )

        async with self._client() as client:
            res = await client.get_log_tail("system", lines=50, level="error", search="")

        assert res.lines == ["ERROR line"]
        tail_req = [r for r in httpx_mock.get_requests(method="GET") if "/logs/tail" in str(r.url)]
        assert len(tail_req) == 1
        assert "search" not in tail_req[0].url.params

    @pytest.mark.asyncio
    async def test_get_log_tail_letsencrypt_exists_false(self, httpx_mock, mock_token_response):
        httpx_mock.add_response(
            method="POST",
            url="http://localhost:81/api/tokens",
            json=mock_token_response,
        )
        httpx_mock.add_response(
            method="GET",
            url="http://localhost:81/api/logs/tail?type=letsencrypt",
            json={"lines": [], "size": 0, "truncated": False, "exists": False},
        )

        async with self._client() as client:
            res = await client.get_log_tail("letsencrypt")

        assert res.exists is False
        assert res.lines == []
        assert res.size == 0

    @pytest.mark.asyncio
    async def test_get_log_tail_validation_errors(self):
        async with self._client() as client:
            with pytest.raises(ValueError, match="Invalid log_type"):
                await client.get_log_tail("invalid")

            with pytest.raises(ValueError, match="Invalid host_type"):
                await client.get_log_tail("host", host_type="other", host_id=1, channel="access")

            with pytest.raises(ValueError, match="Invalid host_id"):
                await client.get_log_tail("host", host_type="proxy", host_id=0, channel="access")

            with pytest.raises(ValueError, match="Invalid host_id"):
                await client.get_log_tail("host", host_type="proxy", host_id=True, channel="access")

            with pytest.raises(ValueError, match="Invalid channel"):
                await client.get_log_tail("host", host_type="proxy", host_id=1, channel="combined")

            with pytest.raises(ValueError, match="only valid when log_type='host'"):
                await client.get_log_tail("system", host_type="proxy")

            with pytest.raises(ValueError, match="Invalid lines"):
                await client.get_log_tail(
                    "host", host_type="proxy", host_id=1, channel="access", lines=0
                )

            with pytest.raises(ValueError, match="Invalid lines"):
                await client.get_log_tail(
                    "host", host_type="proxy", host_id=1, channel="access", lines=1001
                )

            with pytest.raises(ValueError, match="Invalid lines"):
                await client.get_log_tail(
                    "host", host_type="proxy", host_id=1, channel="access", lines=True
                )

            with pytest.raises(ValueError, match="only valid when log_type='system'"):
                await client.get_log_tail(
                    "host", host_type="proxy", host_id=1, channel="access", level="ERROR"
                )

            with pytest.raises(ValueError, match="Invalid level"):
                await client.get_log_tail("system", level="TRACE")

            with pytest.raises(ValueError, match="at most 200 characters"):
                await client.get_log_tail(
                    "host", host_type="proxy", host_id=1, channel="access", search="x" * 201
                )
