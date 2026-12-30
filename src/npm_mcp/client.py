"""Async HTTP client for Nginx Proxy Manager API."""

import logging
from datetime import UTC, datetime, timedelta

import httpx

from .config import settings
from .exceptions import (
    NpmApiError,
    NpmAuthenticationError,
    NpmConnectionError,
    NpmNotFoundError,
)
from .models import (
    AccessList,
    AuditLogEntry,
    Certificate,
    HealthStatus,
    LogSources,
    LogTailResult,
    ProxyHost,
    Setting,
    TokenResponse,
)

logger = logging.getLogger(__name__)

# Official upstream NPM >= 2.16.0 log viewer API constraints
LOG_TYPES = ("system", "letsencrypt", "host")
LOG_HOST_TYPES = ("proxy", "redirection", "dead", "stream")
LOG_CHANNELS = ("access", "error")
LOG_LEVELS = ("INFO", "WARN", "ERROR", "DEBUG", "SUCCESS", "FATAL", "COMPLETE")
LOG_MIN_LINES = 1
LOG_MAX_LINES = 1000
LOG_MAX_SEARCH_LENGTH = 200


class NpmClient:
    """Async client for interacting with the NPM API."""

    def __init__(
        self,
        base_url: str | None = None,
        identity: str | None = None,
        secret: str | None = None,
        timeout: float = 30.0,
    ):
        """Initialize the NPM client.

        Args:
            base_url: NPM API base URL (defaults to settings)
            identity: NPM user email (defaults to settings)
            secret: NPM user password (defaults to settings)
            timeout: Request timeout in seconds
        """
        self.base_url = (base_url or settings.api_url).rstrip("/")
        self._identity = identity or settings.identity
        self._secret = secret or settings.secret
        self._token: str | None = None
        self._token_expires: datetime | None = None
        self._cookie_auth = False
        self._client = httpx.AsyncClient(timeout=timeout)
        # Separate cookie-less client for the unauthenticated status probe:
        # GET / may be routed to a different app on the same hostname, so it
        # must never send (or overwrite) the NPMPlus session cookie.
        self._probe_client = httpx.AsyncClient(timeout=timeout)

    async def __aenter__(self) -> "NpmClient":
        """Async context manager entry."""
        return self

    async def __aexit__(self, *args) -> None:
        """Async context manager exit."""
        await self.close()

    async def close(self) -> None:
        """Close the HTTP clients."""
        await self._client.aclose()
        await self._probe_client.aclose()

    # -------------------------------------------------------------------------
    # Authentication
    # -------------------------------------------------------------------------

    async def login(self) -> TokenResponse:
        """Authenticate with NPM and obtain a JWT token.

        Returns:
            TokenResponse with token and expiration

        Raises:
            NpmAuthenticationError: If credentials are invalid
            NpmConnectionError: If NPM is unreachable
        """
        if not self._identity or not self._secret:
            raise NpmAuthenticationError("NPM_IDENTITY and NPM_SECRET must be configured")

        try:
            response = await self._client.post(
                f"{self.base_url}/tokens",
                json={"identity": self._identity, "secret": self._secret},
            )
        except httpx.ConnectError as e:
            raise NpmConnectionError(f"Failed to connect to NPM at {self.base_url}: {e}") from e
        except httpx.TimeoutException as e:
            raise NpmConnectionError(f"Connection to NPM timed out: {e}") from e

        if response.status_code == 401:
            raise NpmAuthenticationError("Invalid credentials")

        if response.status_code != 200:
            raise NpmApiError(f"Login failed: {response.text}", status_code=response.status_code)

        data = response.json()

        # Stock NPM returns {"token": <jwt>, "expires": ...} in the body and
        # authenticates via the Authorization header. NPMPlus (2026-10-22+)
        # returns only {"expires": ...} and sets the JWT as a signed
        # `__Host-Http-token` cookie; it ignores the Authorization header
        # entirely. httpx persists the Set-Cookie from this response and
        # replays it on subsequent requests, so for NPMPlus we ride the
        # cookie jar and never put the cookie credential in a header.
        token_response = TokenResponse(**data)

        self._token = token_response.token
        self._token_expires = token_response.expires
        self._cookie_auth = False

        if not self._token:
            # Only trust a cookie delivered by THIS login response, not one
            # left over in the shared jar by a previous session.
            cookie_token = response.cookies.get("__Host-Http-token")
            if cookie_token:
                if response.request.url.scheme != "https":
                    raise NpmAuthenticationError(
                        "NPMPlus returned the token as a Secure "
                        "__Host-Http-token cookie; cookie authentication "
                        "requires an HTTPS NPM_API_URL"
                    )
                # Keep the credential in the cookie jar only. The jar now
                # holds the cookie from this response; httpx sends it on
                # subsequent requests. _token stays None so no Bearer
                # header is ever set with this value.
                self._cookie_auth = True
        if not self._token and not self._cookie_auth:
            raise NpmApiError(
                "Login succeeded but no token was returned in the body or "
                "as the __Host-Http-token cookie",
                status_code=response.status_code,
            )

        logger.info("Successfully authenticated with NPM")
        return token_response

    def _is_token_valid(self) -> bool:
        """Check if the current token is still valid (with 1 min buffer)."""
        if not self._token and not self._cookie_auth:
            return False
        if not self._token_expires:
            return False
        buffer = timedelta(minutes=1)
        return datetime.now(UTC) < (self._token_expires - buffer)

    async def _ensure_authenticated(self) -> None:
        """Ensure we have a valid token, refreshing if needed."""
        if not self._is_token_valid():
            await self.login()

    # -------------------------------------------------------------------------
    # Base Request Handler
    # -------------------------------------------------------------------------

    async def _request(
        self,
        method: str,
        endpoint: str,
        **kwargs,
    ) -> httpx.Response:
        """Make an authenticated request to the NPM API.

        Args:
            method: HTTP method (GET, POST, PUT, DELETE)
            endpoint: API endpoint path (e.g., "/proxy-hosts")
            **kwargs: Additional arguments passed to httpx

        Returns:
            httpx.Response object

        Raises:
            NpmAuthenticationError: If authentication fails
            NpmConnectionError: If NPM is unreachable
            NpmNotFoundError: If resource not found
            NpmApiError: For other API errors
        """
        await self._ensure_authenticated()

        headers = kwargs.pop("headers", {})
        if self._token:
            # Stock NPM: Bearer token auth. In NPMPlus cookie mode _token
            # stays None and httpx sends the persisted __Host-Http-token
            # cookie instead; the credential never appears in a header.
            headers["Authorization"] = f"Bearer {self._token}"

        url = f"{self.base_url}{endpoint}"

        try:
            response = await self._client.request(method, url, headers=headers, **kwargs)
        except httpx.ConnectError as e:
            raise NpmConnectionError(f"Failed to connect to NPM: {e}") from e
        except httpx.TimeoutException as e:
            raise NpmConnectionError(f"Request to NPM timed out: {e}") from e

        # Handle 401 - try to re-authenticate once
        if response.status_code == 401:
            logger.info("Token expired, re-authenticating...")
            await self.login()
            if self._token:
                headers["Authorization"] = f"Bearer {self._token}"
            response = await self._client.request(method, url, headers=headers, **kwargs)

            if response.status_code == 401:
                raise NpmAuthenticationError("Re-authentication failed")

        # Handle other error responses
        if response.status_code == 404:
            raise NpmNotFoundError(f"Resource not found: {endpoint}")

        if response.status_code >= 400:
            raise NpmApiError(response.text, status_code=response.status_code)

        return response

    # -------------------------------------------------------------------------
    # API Endpoints
    # -------------------------------------------------------------------------

    async def get_status(self) -> HealthStatus:
        """Get NPM health/status information."""
        # Status endpoint doesn't require auth
        try:
            response = await self._probe_client.get(f"{self.base_url.replace('/api', '')}/")
            return HealthStatus(status="online", version=response.json().get("version"))
        except Exception:
            # Fallback - try authenticated endpoint
            await self._ensure_authenticated()
            return HealthStatus(status="online")

    async def get_proxy_hosts(self, expand: str = "owner,certificate") -> list[ProxyHost]:
        """Get all proxy hosts.

        Args:
            expand: Comma-separated list of relations to expand

        Returns:
            List of ProxyHost objects
        """
        response = await self._request("GET", "/nginx/proxy-hosts", params={"expand": expand})
        data = response.json()
        return [ProxyHost(**host) for host in data]

    async def get_proxy_host(self, host_id: int, expand: str = "owner,certificate") -> ProxyHost:
        """Get a specific proxy host by ID.

        Args:
            host_id: The proxy host ID
            expand: Comma-separated list of relations to expand

        Returns:
            ProxyHost object
        """
        response = await self._request(
            "GET", f"/nginx/proxy-hosts/{host_id}", params={"expand": expand}
        )
        return ProxyHost(**response.json())

    async def get_certificates(self) -> list[Certificate]:
        """Get all SSL certificates."""
        response = await self._request("GET", "/nginx/certificates")
        data = response.json()
        return [Certificate(**cert) for cert in data]

    async def get_certificate(self, cert_id: int) -> Certificate:
        """Get a specific certificate by ID."""
        response = await self._request("GET", f"/nginx/certificates/{cert_id}")
        return Certificate(**response.json())

    async def get_settings(self) -> list[Setting]:
        """Get all NPM settings."""
        response = await self._request("GET", "/settings")
        data = response.json()
        return [Setting(**s) for s in data]

    async def get_audit_log(
        self,
        limit: int = 100,
        offset: int = 0,
    ) -> list[AuditLogEntry]:
        """Get audit log entries.

        NPM's ``GET /audit-log`` ignores ``limit`` and ``offset`` query
        parameters and always returns the most recent entries (newest first,
        capped by NPM itself). Pagination is therefore applied client-side.

        Args:
            limit: Maximum number of entries to return
            offset: Number of entries to skip

        Returns:
            List of AuditLogEntry objects

        Raises:
            ValueError: If limit or offset is negative
        """
        if limit < 0:
            raise ValueError(f"limit must be non-negative, got {limit}")
        if offset < 0:
            raise ValueError(f"offset must be non-negative, got {offset}")
        response = await self._request("GET", "/audit-log")
        data = response.json()
        entries = [AuditLogEntry(**entry) for entry in data]
        return entries[offset : offset + limit]

    async def get_access_lists(self) -> list[AccessList]:
        """Get all access lists."""
        response = await self._request("GET", "/nginx/access-lists")
        data = response.json()
        return [AccessList(**item) for item in data]

    async def get_log_sources(self) -> LogSources:
        """List available log sources via ``GET /api/logs/sources`` (NPM >= 2.16.0)."""
        response = await self._request("GET", "/logs/sources")
        return LogSources(**response.json())

    async def get_log_tail(
        self,
        log_type: str,
        *,
        host_type: str | None = None,
        host_id: int | None = None,
        channel: str | None = None,
        lines: int | None = None,
        level: str | None = None,
        search: str | None = None,
    ) -> LogTailResult:
        """Tail a log source via ``GET /api/logs/tail`` (NPM >= 2.16.0).

        Args:
            log_type: ``"system"``, ``"letsencrypt"``, or ``"host"``.
            host_type: Required when ``log_type="host"``
                (``"proxy"``, ``"redirection"``, ``"dead"``, or ``"stream"``).
            host_id: Required when ``log_type="host"`` (positive integer >= 1).
            channel: Required when ``log_type="host"`` (``"access"`` or ``"error"``).
            lines: Optional number of lines to return (1..1000; NPM defaults to 200).
            level: Optional log level filter (only valid when ``log_type="system"``).
            search: Optional case-insensitive plain-text search (1..200 chars).

        Returns:
            LogTailResult with lines, size, truncated, and exists flags.

        Raises:
            ValueError: If parameters violate upstream API constraints.
            NpmNotFoundError: If NPM does not expose ``/api/logs/tail`` (NPM < 2.16.0).
            NpmApiError: For permission errors (403) or other API errors.
        """
        if log_type not in LOG_TYPES:
            raise ValueError(f"Invalid log_type {log_type!r}: must be one of {LOG_TYPES}")

        params: dict[str, str | int] = {"type": log_type}

        if log_type == "host":
            if host_type not in LOG_HOST_TYPES:
                raise ValueError(
                    f"Invalid host_type {host_type!r}: must be one of {LOG_HOST_TYPES}"
                )
            if isinstance(host_id, bool) or not isinstance(host_id, int) or host_id < 1:
                raise ValueError(f"Invalid host_id {host_id!r}: must be an integer >= 1")
            if channel not in LOG_CHANNELS:
                raise ValueError(f"Invalid channel {channel!r}: must be one of {LOG_CHANNELS}")
            params["host_type"] = host_type
            params["host_id"] = host_id
            params["channel"] = channel
        else:
            if host_type is not None or host_id is not None or channel is not None:
                raise ValueError(
                    "host_type, host_id, and channel are only valid when log_type='host'"
                )

        if lines is not None:
            if (
                isinstance(lines, bool)
                or not isinstance(lines, int)
                or not (LOG_MIN_LINES <= lines <= LOG_MAX_LINES)
            ):
                raise ValueError(
                    f"Invalid lines {lines!r}: must be an integer between "
                    f"{LOG_MIN_LINES} and {LOG_MAX_LINES}"
                )
            params["lines"] = lines

        if level is not None:
            if log_type != "system":
                raise ValueError("level filter is only valid when log_type='system'")
            normalized_level = level.upper()
            if normalized_level not in LOG_LEVELS:
                raise ValueError(f"Invalid level {level!r}: must be one of {LOG_LEVELS}")
            params["level"] = normalized_level

        if search:
            if len(search) > LOG_MAX_SEARCH_LENGTH:
                raise ValueError(
                    f"search must be at most {LOG_MAX_SEARCH_LENGTH} characters (got {len(search)})"
                )
            params["search"] = search

        response = await self._request("GET", "/logs/tail", params=params)
        return LogTailResult(**response.json())

    async def create_proxy_host(
        self,
        domain_names: list[str],
        forward_host: str,
        forward_port: int,
        forward_scheme: str = "http",
        certificate_id: int | None = None,
        ssl_forced: bool = True,
        hsts_enabled: bool = True,
        hsts_subdomains: bool = False,
        http2_support: bool = True,
        block_exploits: bool = True,
        caching_enabled: bool = False,
        allow_websocket_upgrade: bool = True,
        access_list_id: int = 0,
        advanced_config: str = "",
        meta: dict | None = None,
        locations: list[dict] | None = None,
    ) -> ProxyHost:
        """Create a new proxy host.

        Args:
            domain_names: List of domain names for this host
            forward_host: Backend host to forward to
            forward_port: Backend port to forward to
            forward_scheme: http or https
            certificate_id: SSL certificate ID (0 for none, use list_certificates to find)
            ssl_forced: Force SSL/HTTPS
            hsts_enabled: Enable HSTS
            hsts_subdomains: Include subdomains in HSTS
            http2_support: Enable HTTP/2
            block_exploits: Enable exploit blocking
            caching_enabled: Enable caching
            allow_websocket_upgrade: Allow WebSocket upgrades
            access_list_id: Access list ID (0 for none, use list_access_lists to find)
            advanced_config: Custom nginx configuration
            meta: Additional metadata
            locations: Custom location blocks. Each dict accepts path,
                forward_scheme, forward_host, forward_port, forward_path,
                advanced_config, and access_list_id. Omitted when None.

        Returns:
            Created ProxyHost object
        """
        payload = {
            "domain_names": domain_names,
            "forward_host": forward_host,
            "forward_port": forward_port,
            "forward_scheme": forward_scheme,
            "certificate_id": certificate_id or 0,
            "ssl_forced": ssl_forced,
            "hsts_enabled": hsts_enabled,
            "hsts_subdomains": hsts_subdomains,
            "http2_support": http2_support,
            "block_exploits": block_exploits,
            "caching_enabled": caching_enabled,
            "allow_websocket_upgrade": allow_websocket_upgrade,
            "access_list_id": access_list_id,
            "advanced_config": advanced_config,
            "meta": meta or {},
        }
        if locations is not None:
            payload["locations"] = locations

        response = await self._request("POST", "/nginx/proxy-hosts", json=payload)
        return ProxyHost(**response.json())

    async def update_proxy_host(
        self,
        host_id: int,
        **kwargs,
    ) -> ProxyHost:
        """Update an existing proxy host.

        Args:
            host_id: The proxy host ID to update
            **kwargs: Fields to update (same as create_proxy_host)

        Returns:
            Updated ProxyHost object
        """
        # Get existing host to merge with updates
        existing = await self.get_proxy_host(host_id)
        payload = {
            "domain_names": existing.domain_names,
            "forward_host": existing.forward_host,
            "forward_port": existing.forward_port,
            "forward_scheme": existing.forward_scheme,
            "certificate_id": existing.certificate_id or 0,
            "ssl_forced": existing.ssl_forced,
            "hsts_enabled": existing.hsts_enabled,
            "hsts_subdomains": existing.hsts_subdomains,
            "http2_support": existing.http2_support,
            "block_exploits": existing.block_exploits,
            "caching_enabled": existing.caching_enabled,
            "allow_websocket_upgrade": existing.allow_websocket_upgrade,
            "access_list_id": existing.access_list_id,
            "advanced_config": existing.advanced_config,
            "meta": existing.meta,
        }
        # Preserve existing custom locations: NPM replaces the whole list
        # on PUT, so omitting the key would drop them. An explicit
        # ``locations`` kwarg replaces the list entirely.
        # Omit ``access_list_id`` unless explicitly set to a positive id.
        if existing.locations:
            payload["locations"] = [
                {
                    k: v
                    for k, v in loc.model_dump(exclude_none=True).items()
                    if k != "access_list_id" or (v is not None and v > 0)
                }
                for loc in existing.locations
            ]
        payload.update({k: v for k, v in kwargs.items() if v is not None})

        response = await self._request("PUT", f"/nginx/proxy-hosts/{host_id}", json=payload)
        return ProxyHost(**response.json())

    async def delete_proxy_host(self, host_id: int) -> bool:
        """Delete a proxy host by ID.

        Calls ``DELETE /nginx/proxy-hosts/{id}``. The reverse proxy stops
        serving the host's domains immediately and the configuration is
        removed. This is destructive and cannot be undone.

        Args:
            host_id: The proxy host ID to delete

        Returns:
            True if NPM reported the host was deleted

        Raises:
            NpmNotFoundError: If the proxy host does not exist
            NpmApiError: For other API errors
        """
        response = await self._request("DELETE", f"/nginx/proxy-hosts/{host_id}")
        # NPM returns the JSON literal `true` on a successful delete.
        return bool(response.json())

    async def enable_proxy_host(self, host_id: int) -> bool:
        """Enable (bring online) a proxy host by ID.

        Calls ``POST /nginx/proxy-hosts/{id}/enable``. If the host is already
        enabled, NPM responds with HTTP 400 ("Host is already enabled"), which
        raises NpmApiError.

        Args:
            host_id: The proxy host ID to enable

        Returns:
            True if NPM reported the host was enabled

        Raises:
            NpmNotFoundError: If the proxy host does not exist
            NpmApiError: For other API errors
        """
        response = await self._request("POST", f"/nginx/proxy-hosts/{host_id}/enable")
        # NPM returns the JSON literal `true` on success.
        return bool(response.json())

    async def disable_proxy_host(self, host_id: int) -> bool:
        """Disable (take offline) a proxy host by ID.

        Calls ``POST /nginx/proxy-hosts/{id}/disable``. The host's
        configuration is preserved; the reverse proxy simply stops serving
        its domains until it is re-enabled. If the host is already disabled,
        NPM responds with HTTP 400 ("Host is already disabled"), which raises
        NpmApiError.

        Args:
            host_id: The proxy host ID to disable

        Returns:
            True if NPM reported the host was disabled

        Raises:
            NpmNotFoundError: If the proxy host does not exist
            NpmApiError: For other API errors
        """
        response = await self._request("POST", f"/nginx/proxy-hosts/{host_id}/disable")
        # NPM returns the JSON literal `true` on success.
        return bool(response.json())

    async def create_certificate(
        self,
        domain_names: list[str],
        email: str = "",
        provider: str = "letsencrypt",
        dns_challenge: bool = False,
    ) -> Certificate:
        """Create/provision a new SSL certificate.

        Args:
            domain_names: List of domain names for the certificate
            email: Deprecated and unused; kept for backward compatibility.
                NPM 2.x obtains the Let's Encrypt email from the authenticated
                user account and rejects it in the request meta.
            provider: Certificate provider (default: "letsencrypt")
            dns_challenge: Use DNS challenge instead of HTTP (default: False)

        Returns:
            Created Certificate object
        """
        payload = {
            "domain_names": domain_names,
            "meta": {"dns_challenge": dns_challenge},
            "provider": provider,
        }

        response = await self._request("POST", "/nginx/certificates", json=payload)
        return Certificate(**response.json())
