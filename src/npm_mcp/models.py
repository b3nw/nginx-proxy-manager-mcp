"""Pydantic models for NPM API responses."""

from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class ForwardScheme(StrEnum):
    """Backend protocol for proxy forwarding."""

    HTTP = "http"
    HTTPS = "https"


class TokenResponse(BaseModel):
    """Response from the login/token endpoint.

    Stock NPM returns the JWT in the body. NPMPlus (2026-10-22+) returns
    only ``{"expires": ...}`` in the body and sets the token as a signed
    ``__Host-Http-token`` cookie instead, so ``token`` may be absent.
    """

    token: str | None = None
    expires: datetime


class UserMeta(BaseModel):
    """User metadata in responses."""

    nickname: str | None = None
    avatar: str | None = None


class Owner(BaseModel):
    """Proxy host owner information."""

    id: int | None = None
    created_on: datetime | None = None
    modified_on: datetime | None = None
    is_disabled: bool = False
    email: str | None = None
    name: str = ""
    nickname: str = ""
    avatar: str = ""
    roles: list[str] = Field(default_factory=list)


class AccessList(BaseModel):
    """Access list for authentication/IP restrictions."""

    id: int
    created_on: datetime
    modified_on: datetime
    owner_user_id: int = 0
    name: str
    satisfy_any: bool = False
    pass_auth: bool = False


class Certificate(BaseModel):
    """SSL Certificate information."""

    id: int | None = None
    created_on: datetime | None = None
    modified_on: datetime | None = None
    owner_user_id: int | None = None
    provider: str = ""
    nice_name: str = ""
    domain_names: list[str] = Field(default_factory=list)
    expires_on: datetime | None = None
    meta: dict[str, Any] = Field(default_factory=dict)


class ProxyHostLocation(BaseModel):
    """Custom location configuration for a proxy host."""

    path: str
    forward_host: str | None = None
    forward_port: int | None = None
    forward_scheme: str | None = None
    forward_path: str | None = None
    advanced_config: str = ""
    access_list_id: int | None = None


class ProxyHost(BaseModel):
    """Proxy host configuration."""

    id: int
    created_on: datetime
    modified_on: datetime
    owner_user_id: int
    domain_names: list[str]
    forward_host: str
    forward_port: int
    forward_scheme: str = "http"
    certificate_id: int | None = None
    ssl_forced: bool = False
    hsts_enabled: bool = False
    hsts_subdomains: bool = False
    http2_support: bool = False
    block_exploits: bool = False
    caching_enabled: bool = False
    allow_websocket_upgrade: bool = False
    access_list_id: int = 0
    advanced_config: str = ""
    enabled: bool = True
    meta: dict[str, Any] = Field(default_factory=dict)
    locations: list[ProxyHostLocation] | None = None
    # Optional expanded relations
    owner: Owner | None = None
    certificate: Certificate | None = None


class ProxyHostSummary(BaseModel):
    """Summarized proxy host for list responses."""

    id: int
    domain_names: list[str]
    forward_host: str
    forward_port: int
    forward_scheme: str
    enabled: bool
    ssl_forced: bool
    certificate_id: int | None = None


class HealthStatus(BaseModel):
    """System health/status response."""

    status: str
    version: dict[str, str] | None = None


class Setting(BaseModel):
    """NPM setting entry."""

    id: str
    name: str
    description: str
    value: Any
    meta: dict[str, Any] = Field(default_factory=dict)


class AuditLogEntry(BaseModel):
    """Audit log entry."""

    id: int
    created_on: datetime
    modified_on: datetime
    user_id: int
    object_type: str
    object_id: int
    action: str
    meta: dict[str, Any] = Field(default_factory=dict)


class LogTailResult(BaseModel):
    """Response from GET /api/logs/tail (NPM >= 2.16.0)."""

    lines: list[str] = Field(default_factory=list)
    size: int = 0
    truncated: bool = False
    exists: bool = False


class LogSourceLabel(BaseModel):
    """Label descriptor for a singleton log source."""

    label: str = ""


class LogHostSource(BaseModel):
    """Selectable host entry returned by GET /api/logs/sources."""

    id: int
    label: str = ""


class LogHostSources(BaseModel):
    """Per-host-type log source lists returned by GET /api/logs/sources."""

    proxy: list[LogHostSource] = Field(default_factory=list)
    redirection: list[LogHostSource] = Field(default_factory=list)
    dead: list[LogHostSource] = Field(default_factory=list)
    stream: list[LogHostSource] = Field(default_factory=list)


class LogSources(BaseModel):
    """Response from GET /api/logs/sources (NPM >= 2.16.0)."""

    system: LogSourceLabel = Field(default_factory=LogSourceLabel)
    letsencrypt: LogSourceLabel = Field(default_factory=LogSourceLabel)
    hosts: LogHostSources = Field(default_factory=LogHostSources)
