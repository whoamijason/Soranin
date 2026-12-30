"""Domain ports (Protocols) enforcing inward Dependency Inversion."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from soranin.domain.enums import ProviderStatus, TargetType
from soranin.domain.models import InvestigationReport, ProviderMetadata, ProviderResult
from soranin.domain.targets import EmailTarget, PhoneTarget, Target


@dataclass(frozen=True)
class HttpResponse:
    """Transport-agnostic HTTP response DTO."""

    status: int
    text: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    url: str = ""
    error: str | None = None
    from_cache: bool = False

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300


@dataclass(frozen=True)
class PhoneParseResult:
    """Offline phone numbering plan metadata DTO."""

    e164: str
    country_iso: str
    calling_code: str
    national_number: str
    formatted_international: str
    formatted_national: str
    region_description: str
    original_carrier: str
    line_type: str
    timezones: tuple[str, ...]
    is_valid_number: bool
    is_possible_number: bool


@dataclass(frozen=True)
class SearchHit:
    """Normalized web search / dork result."""

    title: str
    url: str
    snippet: str
    backend: str
    query: str


@dataclass(frozen=True)
class SearchBatchResult:
    """Result from executing a search query via a search backend."""

    hits: tuple[SearchHit, ...] = ()
    backend_used: str = ""
    status: ProviderStatus = ProviderStatus.NOT_FOUND
    error: str | None = None


@dataclass(frozen=True)
class InvestigationEvent:
    """Progress event emitted by the orchestrator for CLI/TUI subscribers."""

    event_type: str
    message: str
    provider_id: str | None = None
    status: ProviderStatus | None = None
    findings_count: int = 0
    payload: dict[str, Any] = field(default_factory=dict)


@runtime_checkable
class SettingsPort(Protocol):
    """Read-only configuration port exposed to providers and orchestrator."""

    @property
    def results_dir(self) -> Path: ...

    @property
    def cache_db_path(self) -> Path: ...

    @property
    def cache_ttl_seconds(self) -> int: ...

    @property
    def max_concurrency(self) -> int: ...

    @property
    def provider_timeout_seconds(self) -> float: ...

    @property
    def proxies(self) -> tuple[str, ...]: ...

    @property
    def user_agents(self) -> tuple[str, ...]: ...

    def get_secret(self, key: str) -> str | None: ...


@runtime_checkable
class CachePort(Protocol):
    """TTL cache abstraction for HTTP and provider responses."""

    def get(self, key: str) -> dict[str, Any] | None: ...
    def set(self, key: str, value: dict[str, Any], ttl_seconds: int | None = None) -> None: ...
    def prune_expired(self) -> int: ...


@runtime_checkable
class HttpClientPort(Protocol):
    """Resilient HTTP client port."""

    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        params: dict[str, Any] | None = None,
        data: Any = None,
        json_body: dict[str, Any] | None = None,
        timeout_seconds: float = 12.0,
        use_cache: bool = True,
        cache_key: str | None = None,
        allow_redirects: bool = True,
        contains_secrets: bool = False,
    ) -> HttpResponse: ...

    async def close(self) -> None: ...


@runtime_checkable
class PhoneParserPort(Protocol):
    """Offline phone parser port (implemented via libphonenumber)."""

    def parse(self, raw_phone: str) -> PhoneParseResult | None: ...


@runtime_checkable
class SearchBackendPort(Protocol):
    """Search engine abstraction for dorks (SearXNG -> ddgs -> Serper -> SerpApi)."""

    @property
    def backend_id(self) -> str: ...

    def is_available(self, settings: SettingsPort) -> bool: ...

    async def search(
        self,
        query: str,
        *,
        max_results: int = 8,
        http_client: HttpClientPort,
        settings: SettingsPort,
        use_cache: bool = True,
    ) -> SearchBatchResult: ...


@dataclass(frozen=True)
class ExecutionContext:
    """Per-run dependency container injected into providers."""

    http_client: HttpClientPort
    settings: SettingsPort
    search_backend: SearchBackendPort | None = None
    phone_parser: PhoneParserPort | None = None
    use_cache: bool = True
    pivot_usernames: tuple[str, ...] = ()


@runtime_checkable
class OSINTProvider(Protocol):
    """Contract implemented by every Soranin OSINT data provider."""

    metadata: ProviderMetadata

    def is_available(self, settings: SettingsPort) -> bool: ...

    async def collect(
        self,
        target: Target,
        context: ExecutionContext,
    ) -> ProviderResult: ...


@runtime_checkable
class ReportExporterPort(Protocol):
    """Contract implemented by JSON, CSV, TXT, and Markdown exporters."""

    @property
    def filename(self) -> str: ...

    def export(self, report: InvestigationReport, output_dir: Path) -> Path: ...


@runtime_checkable
class EventSinkPort(Protocol):
    """Observer receiving live investigation events."""

    def emit(self, event: InvestigationEvent) -> None: ...


__all__ = [
    "CachePort",
    "EmailTarget",
    "EventSinkPort",
    "ExecutionContext",
    "HttpClientPort",
    "HttpResponse",
    "InvestigationEvent",
    "OSINTProvider",
    "PhoneParseResult",
    "PhoneParserPort",
    "PhoneTarget",
    "ReportExporterPort",
    "SearchBackendPort",
    "SearchBatchResult",
    "SearchHit",
    "SettingsPort",
    "Target",
    "TargetType",
]
