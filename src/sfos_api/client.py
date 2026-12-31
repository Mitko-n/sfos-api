"""Lightweight SFOS API client implementation.

A zero-overhead, Python 3.12+ client that uses StrEnum domain classes for endpoints
and eliminates the Endpoint dataclass and monolithic Endpoints registry.
"""

from __future__ import annotations

import configparser
import contextlib
import logging
import re
import ssl
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from itertools import batched
from os import PathLike
from pathlib import Path
from types import TracebackType
from typing import IO, Any, Final, Self
from urllib.parse import quote

import httpx
from httpx_retries import Retry, RetryTransport

from ._patch import PatchOp, compute_patch_delta, normalize_json
from ._spec_metadata import (
    COLLECTION_QUERY_PARAMS,
    CURSOR_PAGINATED_ENDPOINTS,
    DELETE_BATCH_LIMITS,
    ENDPOINT_DELETE_FILTERS,
    NON_PAGINATED_COLLECTION_ENDPOINTS,
    SINGLE_DELETE_ONLY_ENDPOINTS,
)
from .exceptions import (
    AuthenticationError,
    AuthorizationError,
    BadGatewayError,
    BadRequestError,
    ConflictError,
    GatewayTimeoutError,
    InternalServerError,
    NotFoundError,
    RateLimitError,
    ServiceUnavailableError,
    SFOSApiError,
    SFOSConnectionError,
    SFOSTimeoutError,
    UnprocessableEntityError,
)
from .types import BatchDeleteItemResult, BatchDeleteResponse, MovePayload

# Module-level logger for audit trail and debugging
logger = logging.getLogger(__name__)

type ClientEventHooks = Mapping[str, Sequence[Callable[..., Any]]]

DEFAULT_PORT: Final[int] = 4444
DEFAULT_VERIFY_SSL: Final[bool] = False
DEFAULT_TIMEOUT: Final[float] = 30.0
DEFAULT_MAX_RETRIES: Final[int] = 5
RETRY_STATUSES: Final[tuple[int, ...]] = (429, 502, 503, 504)
DEFAULT_PAGE_SIZE: Final[int] = 100
DEFAULT_MAX_PAGINATION_PAGES: Final[int] = 1000


def _build_retry_transport(
    max_retries: int,
    transport: httpx.BaseTransport | None = None,
) -> RetryTransport:
    """Build a retry transport for transient read-timeout and gateway responses."""
    retry = Retry(
        total=max_retries,
        allowed_methods={"HEAD", "GET", "OPTIONS", "TRACE"},
        status_forcelist=set(RETRY_STATUSES),
        backoff_factor=0.5,
        backoff_jitter=1.0,
        max_backoff_wait=120.0,
        respect_retry_after_header=True,
    )
    return RetryTransport(transport=transport, retry=retry)


def _normalize_event_hooks(
    event_hooks: ClientEventHooks | None,
) -> dict[str, list[Callable[..., Any]]] | None:
    """Copy HTTPX event hooks and reject unsupported event names."""
    if event_hooks is None:
        return None
    unknown_events = set(event_hooks) - {"request", "response"}
    if unknown_events:
        raise ValueError(f"Unsupported HTTP event hook(s): {sorted(unknown_events)}")
    return {event: list(hooks) for event, hooks in event_hooks.items()}


def _strip_ini_quotes(value: str | None) -> str | None:
    """Strip optional matching surrounding quotes from an INI value."""
    if value is None:
        return None
    stripped = value.strip()
    if len(stripped) >= 2 and stripped[0] == stripped[-1] and stripped[0] in ("'", '"'):
        return stripped[1:-1]
    return stripped


def _parse_verify_ssl(value: str) -> bool | str:
    """Parse INI verify_ssl value as bool or CA bundle file path."""
    cleaned = _strip_ini_quotes(value) or ""
    if not cleaned:
        return DEFAULT_VERIFY_SSL
    lowered = cleaned.lower()
    if lowered in {"true", "1", "yes"}:
        return True
    if lowered in {"false", "0", "no"}:
        return False
    return cleaned


def _resolve_ssl_verify(value: bool | str | ssl.SSLContext) -> bool | ssl.SSLContext:
    """Convert CA bundle file paths to an SSLContext to avoid httpx deprecation warnings."""
    if isinstance(value, str):
        return ssl.create_default_context(cafile=value)
    return value


def _parse_retry_after(value: str | None) -> float | None:
    """Parse a numeric or RFC 9110 HTTP-date Retry-After header into non-negative seconds."""
    if not value:
        return None
    stripped = value.strip()
    if not stripped:
        return None
    try:
        return max(0.0, float(stripped))
    except ValueError:
        pass
    try:
        dt = parsedate_to_datetime(stripped)
    except (TypeError, ValueError):
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return max(0.0, (dt - datetime.now(UTC)).total_seconds())


# Matches OpenAPI path template placeholders such as {idOrName}, {id}, {name}, {floodAttackType}
_PLACEHOLDER_RE: Final[re.Pattern[str]] = re.compile(r"\{([^}/]+)\}")

# Query filters accepted by filter-mode delete(). Anything else is rejected to prevent a
# mistyped filter from being ignored server-side and matching (then deleting) every item.
ALLOWED_DELETE_FILTERS: Final[frozenset[str]] = frozenset({"nameContains", "nameNotEquals"})

_UPLOAD_CONTENT_TYPES: Final[dict[str, str]] = {
    ".csv": "text/csv",
    ".txt": "text/plain",
}

# Bulk deletion constants (Sophos REST API defaults to max 50 items per /delete request,
# with endpoint-specific OpenAPI maxItems overrides imported from _spec_metadata).
DELETE_BATCH_SIZE: Final[int] = 50
DELETE_MAX_MATCHES: Final[int | None] = None


class SFOSClient:
    """Synchronous HTTPS client for the Sophos Firewall OS (SFOS) Configuration REST API.

    Provides resource-scoped HTTP operations (get, post, patch, delete), field/item-scoped
    compare-and-modify helpers (create_fields, update_fields, delete_fields), convenience
    wrappers (upload, move, test_connection), OpenAPI-aware auto-pagination, and context
    manager support for automatic session cleanup.
    """

    DELETE_BATCH_SIZE: int = DELETE_BATCH_SIZE
    DELETE_MAX_MATCHES: int | None = DELETE_MAX_MATCHES
    DELETE_BATCH_LIMITS: Mapping[str, int] = DELETE_BATCH_LIMITS
    MAX_PAGINATION_PAGES: int = DEFAULT_MAX_PAGINATION_PAGES

    def __init__(
        self,
        host: str | None = None,
        api_key: str | None = None,
        *,
        config_path: str | PathLike[str] | None = None,
        profile: str = "firewall",
        port: int | None = None,
        verify_ssl: bool | str | ssl.SSLContext | None = None,
        timeout: float | httpx.Timeout | None = None,
        transport: httpx.BaseTransport | None = None,
        max_retries: int | None = None,
        strict_query_validation: bool = False,
        event_hooks: ClientEventHooks | None = None,
    ) -> None:
        """Initialize the SFOS client with explicit settings or an INI profile.

        Args:
            host: Firewall IPv4/IPv6 address or hostname without protocol scheme.
            api_key: Bearer token generated in SFOS WebAdmin (Administration > API).
            config_path: Optional path to an INI configuration file.
            profile: INI section name to load when `config_path` is provided (default: "firewall").
            port: WebAdmin HTTPS port (default: 4444).
            verify_ssl: TLS certificate verification flag, CA bundle path, or ssl.SSLContext (default: False).
            timeout: Request timeout in seconds or an httpx.Timeout instance (default: 30.0).
            transport: Optional custom httpx.BaseTransport (for example, httpx.MockTransport).
            max_retries: Maximum retries for transient read responses (429, 502, 503, 504).
                Mutating requests are not automatically retried (default: 5).
            strict_query_validation: Validate collection read query parameters against OpenAPI.
            event_hooks: Optional HTTPX request/response hooks; do not log credentials or sensitive bodies.

        Raises:
            FileNotFoundError: If `config_path` is provided and does not exist.
            ValueError: If `profile` is missing, required credentials are missing/empty,
                `max_retries` is negative, or `host` includes a protocol scheme.

        """
        if config_path is not None:
            resolved_path = Path(config_path).expanduser()
            if not resolved_path.is_file():
                raise FileNotFoundError(f"Config file not found: {config_path}")
            parser = configparser.ConfigParser()
            parser.read(resolved_path, encoding="utf-8")
            if profile not in parser:
                raise ValueError(f"Profile '{profile}' not found in {config_path}")
            section = parser[profile]
            if host is None:
                host = _strip_ini_quotes(section.get("host"))
            if api_key is None:
                api_key = _strip_ini_quotes(section.get("api_key"))
            if port is None:
                raw_port = _strip_ini_quotes(section.get("port"))
                if raw_port:
                    port = int(raw_port)
            if verify_ssl is None and section.get("verify_ssl") is not None:
                verify_ssl = _parse_verify_ssl(section["verify_ssl"])
            if timeout is None:
                raw_timeout = _strip_ini_quotes(section.get("timeout"))
                if raw_timeout:
                    timeout = float(raw_timeout)
            if max_retries is None:
                raw_retries = _strip_ini_quotes(section.get("max_retries"))
                if raw_retries:
                    max_retries = int(raw_retries)

        resolved_max_retries = DEFAULT_MAX_RETRIES if max_retries is None else max_retries
        if resolved_max_retries < 0:
            raise ValueError("max_retries must be non-negative")

        if host is None:
            raise ValueError("host must be provided explicitly or via config file")
        if "://" in host:
            raise ValueError("Do not include a protocol in host; HTTPS is enforced.")
        clean_host = host.strip()
        if not clean_host:
            raise ValueError("host must not be empty")
        if api_key is None:
            raise ValueError("api_key must be provided explicitly or via config file")
        if not api_key:
            raise ValueError("api_key must not be empty")

        resolved_port = DEFAULT_PORT if port is None else port
        resolved_verify_ssl: bool | str | ssl.SSLContext = DEFAULT_VERIFY_SSL if verify_ssl is None else verify_ssl
        resolved_timeout: float | httpx.Timeout = DEFAULT_TIMEOUT if timeout is None else timeout

        self.strict_query_validation = strict_query_validation
        self.max_retries = resolved_max_retries
        if resolved_verify_ssl is False and transport is None:
            logger.warning(
                "TLS certificate verification is disabled for the SFOS client; enable verify_ssl or provide a trusted CA bundle for production."
            )
        host_for_url = f"[{clean_host}]" if ":" in clean_host and not clean_host.startswith("[") else clean_host
        authority = f"{host_for_url}:{resolved_port}"
        self.base_url = f"https://{authority}/api/firewall-config/v1/"
        effective_transport = (
            transport if transport is not None else httpx.HTTPTransport(verify=_resolve_ssl_verify(resolved_verify_ssl))
        )
        self._client = httpx.Client(
            base_url=self.base_url,
            headers={"Accept": "application/json", "Authorization": f"Bearer {api_key}"},
            timeout=resolved_timeout,
            transport=_build_retry_transport(resolved_max_retries, effective_transport),
            event_hooks=_normalize_event_hooks(event_hooks),
        )

    def __enter__(self) -> Self:
        """Enter the runtime context and return the client instance."""
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        """Exit the runtime context and close the HTTP session."""
        self.close()

    def close(self) -> None:
        """Close the underlying HTTP session."""
        self._client.close()

    @staticmethod
    def _clean_params(params: Mapping[str, Any] | None) -> dict[str, Any] | None:
        """Remove None values from query parameters dictionary."""
        if params is None:
            return None
        clean = {k: v for k, v in params.items() if v is not None}
        return clean or None

    @classmethod
    def _resolve_path(cls, endpoint: str, id_or_name: str | None = None) -> str:
        """Resolve the full API path for a given endpoint and optional resource identifier.

        Any single path template placeholder (e.g. {idOrName}, {id}, {name},
        {floodAttackType}) is substituted with the URL-encoded id_or_name. Endpoints
        without a placeholder get /{id_or_name} appended.
        """
        placeholders = _PLACEHOLDER_RE.findall(endpoint)
        if len(placeholders) > 1:
            raise ValueError(
                f"Endpoint '{endpoint}' has multiple path parameters {placeholders}; only one is supported."
            )

        if id_or_name is None:
            if placeholders:
                raise ValueError(f"Endpoint '{endpoint}' requires 'id_or_name' (path parameter '{placeholders[0]}').")
            return endpoint

        if not id_or_name:
            raise ValueError("id_or_name must not be empty")

        quoted = quote(str(id_or_name), safe="")
        if placeholders:
            return _PLACEHOLDER_RE.sub(lambda _: quoted, endpoint, count=1)

        return f"{endpoint.rstrip('/')}/{quoted}"

    DEFAULT_ERROR_MESSAGES: Final[dict[int, str]] = {
        400: "Bad request.",
        401: "Authentication required.",
        403: "Authorization required.",
        404: "Not found.",
        409: "Conflict.",
        422: "Unprocessable entity.",
        429: "Too many requests / rate limit exceeded.",
        500: "Internal server error.",
        502: "Bad gateway.",
        503: "Service unavailable.",
        504: "Gateway timeout.",
    }

    ERROR_MAP: Final[dict[int, type[SFOSApiError]]] = {
        400: BadRequestError,
        401: AuthenticationError,
        403: AuthorizationError,
        404: NotFoundError,
        409: ConflictError,
        422: UnprocessableEntityError,
        429: RateLimitError,
        500: InternalServerError,
        502: BadGatewayError,
        503: ServiceUnavailableError,
        504: GatewayTimeoutError,
    }

    @classmethod
    def _error_details(cls, response: httpx.Response) -> tuple[str, str | None, str | int | None, Any]:
        """Extract error details from an HTTP response."""
        default_message = cls.DEFAULT_ERROR_MESSAGES.get(
            response.status_code, response.reason_phrase or "Unexpected error."
        )
        try:
            body = response.json()
        except ValueError:
            body = response.text
        if isinstance(body, dict):
            error = body.get("error")
            message = str(body.get("message") or error or default_message)
            code = body.get("code")
        else:
            error, code = None, None
            message = str(body or default_message)
        return message, error, code, body

    @classmethod
    def _raise_for_error(cls, response: httpx.Response) -> None:
        """Raise an appropriate exception based on the HTTP response status code."""
        if not response.is_error:
            return
        message, error, code, body = cls._error_details(response)
        try:
            request_url: str | None = str(response.url)
        except RuntimeError:
            request_url = None
        exc_cls = cls.ERROR_MAP.get(
            response.status_code, InternalServerError if response.status_code >= 500 else SFOSApiError
        )
        if exc_cls is RateLimitError:
            retry_after = _parse_retry_after(response.headers.get("retry-after"))
            raise RateLimitError(
                message,
                retry_after=retry_after,
                status_code=response.status_code,
                error=error,
                code=code,
                response_body=body,
                request_url=request_url,
            )
        raise exc_cls(
            message,
            status_code=response.status_code,
            error=error,
            code=code,
            response_body=body,
            request_url=request_url,
        )

    # =========================================================================
    # Low-Level Transport & Protocol Execution
    # =========================================================================

    def request(
        self,
        method: str,
        endpoint: str,
        *,
        id_or_name: str | None = None,
        params: Mapping[str, Any] | None = None,
        json: Any = None,
        data: Mapping[str, Any] | None = None,
        files: Any = None,
        headers: Mapping[str, str] | None = None,
    ) -> Any:
        """Send a raw HTTP request to the firewall API.

        Args:
            method: HTTP method (GET, POST, PATCH, DELETE).
            endpoint: Target API path relative to /api/firewall-config/v1/.
            id_or_name: Optional resource identifier substituted into or appended to endpoint.
            params: Optional query string parameters (None values are stripped).
            json: Optional JSON-serializable request body.
            data: Optional form fields dictionary for multipart/form requests.
            files: Optional multipart files mapping/sequence forwarded to httpx.
            headers: Optional per-request HTTP headers.

        Returns:
            Decoded JSON response, plain text string, or None on 204 No Content.

        Raises:
            ValueError: If json is combined with files or data, or path resolution fails.
            SFOSTimeoutError: If the HTTP request times out.
            SFOSConnectionError: If a network or HTTP transport error occurs.
            SFOSApiError: If the firewall returns an HTTP 4xx or 5xx error response.

        """
        if json is not None and (files is not None or data is not None):
            raise ValueError("Cannot combine 'json' with multipart 'files' or form 'data'.")
        method = method.upper()
        clean_endpoint = self._resolve_path(endpoint, id_or_name).lstrip("/")
        logger.debug("%s %s", method, clean_endpoint)
        try:
            response = self._client.request(
                method,
                clean_endpoint,
                params=self._clean_params(params),
                json=json,
                data=dict(data) if data is not None else None,
                files=files,
                headers=headers,
            )
        except httpx.TimeoutException as err:
            raise SFOSTimeoutError(
                f"Request to '{clean_endpoint}' timed out: {err}", request_url=clean_endpoint
            ) from err
        except httpx.HTTPError as err:
            raise SFOSConnectionError(
                f"Connection failure communicating with firewall at '{clean_endpoint}': {err}",
                request_url=clean_endpoint,
            ) from err
        self._raise_for_error(response)
        if response.status_code == 204 or not response.content:
            return None
        content_type = response.headers.get("content-type", "").lower()
        if "json" in content_type or not content_type:
            try:
                return response.json()
            except ValueError:
                return response.text
        return response.text

    # =========================================================================
    # Core CRUD Methods
    # =========================================================================

    def post(
        self,
        endpoint: str,
        data: Mapping[str, Any] | None = None,
        *,
        id_or_name: str | None = None,
        params: Mapping[str, Any] | None = None,
    ) -> Any:
        """Create a new resource or invoke a JSON or body-less action.

        For multipart/form-data file uploads (e.g. SpoofProtection.TRUSTED_MACS_IMPORT),
        use `upload()` or low-level `request("POST", ..., files=...)`.

        Args:
            endpoint: API endpoint string or StrEnum domain member (e.g. Network.ZONES).
            data: Optional dictionary containing JSON request payload data.
            id_or_name: Optional resource identifier for item-scoped actions or parameterized paths.
            params: Optional query parameters dictionary.

        Returns:
            Decoded response from the firewall (or None if 204 No Content).

        """
        path = self._resolve_path(endpoint, id_or_name)
        return self.request("POST", path, params=params, json=normalize_json(data) if data is not None else None)

    @staticmethod
    def _normalize_endpoint(endpoint: str) -> str:
        """Normalize an endpoint path to a leading-slash form without trailing slashes."""
        stripped = endpoint.strip("/")
        return f"/{stripped}" if stripped else "/"

    def _max_pagination_pages(self) -> int:
        limit = self.MAX_PAGINATION_PAGES
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
            raise ValueError("MAX_PAGINATION_PAGES must be a positive integer")
        return limit

    def _read_cursor_pages(self, endpoint: str, first: dict[str, Any], base_query: dict[str, Any]) -> dict[str, Any]:
        """Follow keyset/cursor pagination (fromKey / nextKey) until exhausted."""
        max_pages = self._max_pagination_pages()
        items = list(first["items"])
        first_pages = dict(first.get("pages") or {})
        pages = dict(first_pages)
        seen_keys: set[str] = set()
        next_key = pages.get("nextKey")
        pages_fetched = 1

        while next_key:
            key_str = str(next_key)
            if key_str in seen_keys:
                break
            if pages_fetched >= max_pages:
                raise RuntimeError(f"Pagination exceeded MAX_PAGINATION_PAGES={max_pages} for '{endpoint}'")
            seen_keys.add(key_str)
            page = self.request("GET", endpoint, params={**base_query, "fromKey": key_str})
            pages_fetched += 1
            if not isinstance(page, dict):
                break
            page_items = page.get("items")
            if isinstance(page_items, list):
                items.extend(page_items)
            next_pages = page.get("pages")
            if isinstance(next_pages, dict):
                pages = dict(next_pages)
                next_key = pages.get("nextKey")
            else:
                next_key = None

        result = dict(first)
        result["items"] = items
        merged_pages = {**first_pages, **pages, "size": len(items)}
        merged_pages["nextKey"] = next_key or None
        result["pages"] = merged_pages
        return result

    def _read_numbered_pages(self, endpoint: str, first: dict[str, Any], page_query: dict[str, Any]) -> dict[str, Any]:
        """Aggregate remaining numbered pages when total page count exceeds 1."""
        pages = first.get("pages")
        if not isinstance(pages, dict):
            return first

        total_pages = int(pages.get("total", 1))
        if total_pages <= 1:
            return first

        max_pages = self._max_pagination_pages()
        if total_pages > max_pages:
            raise RuntimeError(f"Pagination exceeded MAX_PAGINATION_PAGES={max_pages} for '{endpoint}'")

        items = list(first["items"])
        for page_num in range(2, total_pages + 1):
            page = self.request("GET", endpoint, params={**page_query, "page": page_num})
            if isinstance(page, dict):
                page_items = page.get("items")
                if isinstance(page_items, list):
                    items.extend(page_items)

        result = dict(first)
        result["items"] = items
        result["pages"] = {
            "current": 1,
            "size": len(items),
            "maxSize": pages.get("maxSize", 100),
            "total": total_pages,
        }
        if "items" in pages:
            result["pages"]["items"] = pages["items"]
        return result

    def get(
        self,
        endpoint: str,
        id_or_name: str | None = None,
        params: Mapping[str, Any] | None = None,
        **kwargs: Any,
    ) -> Any:
        """Read a single resource or a collection with OpenAPI-aware auto-pagination.

        Auto-pagination is enabled for collection reads when page, pageTotal, and
        fromKey are omitted. Both numbered pagination (page / pages.total) and
        cursor/keyset pagination (fromKey / pages.nextKey) are supported; non-paginated
        OpenAPI endpoints are queried once without injecting page/pageSize.

        Args:
            endpoint: API endpoint string or StrEnum domain member (e.g. Network.ZONES).
            id_or_name: Resource identifier or name for single resource read (default: None).
            params: Optional dictionary of query parameters.
            **kwargs: Optional query parameters as keyword arguments (merged with params).

        Returns:
            Single resource dictionary or combined results from all pages.

        """
        query = {**(params or {}), **kwargs}

        # Single resource or parameterized path
        if id_or_name:
            invalid = {"page", "pageSize", "pageTotal", "fromKey"} & query.keys()
            if invalid:
                raise ValueError(
                    f"Pagination parameters are not supported when reading a single resource: {sorted(invalid)}"
                )
            path = self._resolve_path(endpoint, id_or_name)
            return self.request("GET", path, params=query or None)

        # Collection (ensures no unresolved path parameters are present)
        self._resolve_path(endpoint)

        norm_endpoint = self._normalize_endpoint(endpoint)
        if self.strict_query_validation and query:
            self._validate_read_query(norm_endpoint, query)

        # Explicit paging requested by caller
        explicit_paging = bool({"page", "pageTotal", "fromKey"} & query.keys())
        if explicit_paging:
            return self.request("GET", endpoint, params=query or None)

        if norm_endpoint in NON_PAGINATED_COLLECTION_ENDPOINTS or norm_endpoint in CURSOR_PAGINATED_ENDPOINTS:
            base_query = dict(query)
            first = self.request("GET", endpoint, params=base_query or None)
        else:
            page_size = max(1, min(int(query.get("pageSize", DEFAULT_PAGE_SIZE)), 100))
            base_query = {**query, "page": 1, "pageSize": page_size, "pageTotal": True}
            first = self.request("GET", endpoint, params=base_query)

        if not isinstance(first, dict) or not isinstance(first.get("items"), list):
            return first

        pages = first.get("pages")
        if isinstance(pages, dict) and pages.get("nextKey"):
            return self._read_cursor_pages(endpoint, first, query)
        return self._read_numbered_pages(endpoint, first, base_query)

    def patch(self, endpoint: str, id_or_name: str | None = None, *, data: Mapping[str, Any]) -> Any:
        """Apply a raw resource-scoped JSON Merge Patch (RFC 7396) in one PATCH request.

        Sends `data` as-is (lists are replaced in full). For field/item-scoped
        compare-and-modify updates that preserve unlisted fields and sibling list items,
        use `create_fields()`, `update_fields()`, or `delete_fields()`.

        Args:
            endpoint: API endpoint string or StrEnum domain member (e.g. Network.ADDRESSES_IPV4).
            id_or_name: Resource identifier or name (omit or pass None for singleton settings).
            data: Dictionary of resource attributes to merge-patch.

        Returns:
            Decoded response from the firewall (or None if 204 No Content).

        Raises:
            ValueError: If id_or_name is an empty string or required by a path template.

        """
        path = self._resolve_path(endpoint, id_or_name)
        return self.request("PATCH", path, json=normalize_json(data))

    def _patch_with_compare(
        self,
        endpoint: str,
        id_or_name: str | None = None,
        *,
        data: Mapping[str, Any],
        op: PatchOp,
    ) -> Any:
        """Fetch current resource state, compute a field/item-scoped delta, and PATCH if changed."""
        path = self._resolve_path(endpoint, id_or_name)

        current = self.request("GET", path)
        if not isinstance(current, dict):
            raise TypeError(f"Expected JSON object from GET '{path}', got {type(current).__name__}.")

        delta = compute_patch_delta(current, data, op=op)
        if not delta:
            return current
        return self.request("PATCH", path, json=delta)

    def create_fields(
        self,
        endpoint: str,
        id_or_name: str | None = None,
        *,
        data: Mapping[str, Any],
    ) -> Any:
        """Add-only field/item-scoped update via idempotent GET + minimal PATCH.

        Operates strictly on the supplied fields and list items inside an existing
        resource or singleton (requires the target resource to exist): adds missing
        or `None` fields, fills missing or `None` subkeys inside matching dict list
        items (by `"name"`, then `"id"`), and appends unseen scalar or keyless-dict
        list items without overwriting existing non-`None` values. Skips `PATCH` and
        returns `current` if nothing changed.

        Args:
            endpoint: API endpoint string or StrEnum domain member.
            id_or_name: Resource identifier or name (omit or pass None for singleton settings).
            data: Fields and/or list items to add inside the target resource.

        Returns:
            Updated firewall response, or `current` if no changes were needed.

        Raises:
            ValueError: If switching a mutually exclusive `"any"` block (use `patch()` instead).

        """
        return self._patch_with_compare(
            endpoint,
            id_or_name,
            data=data,
            op="create",
        )

    def update_fields(
        self,
        endpoint: str,
        id_or_name: str | None = None,
        *,
        data: Mapping[str, Any],
    ) -> Any:
        """Field/item-scoped update via idempotent GET + minimal PATCH.

        Operates strictly on the supplied fields and list items inside a single
        resource or singleton (never replaces whole lists blindly like `patch()`):
        updates present fields, adds missing/`None` fields, merges matching dict
        list items recursively (by `"name"`, then `"id"`), and appends unseen scalar
        or keyless-dict list items while leaving unlisted fields and sibling list items
        untouched. Skips `PATCH` and returns `current` if nothing changed.

        Args:
            endpoint: API endpoint string or StrEnum domain member.
            id_or_name: Resource identifier or name (omit or pass None for singleton settings).
            data: Fields and/or list items to add or update inside the target resource.

        Returns:
            Updated firewall response, or `current` if no changes were needed.

        Raises:
            ValueError: If switching a mutually exclusive `"any"` block (use `patch()` instead).

        """
        return self._patch_with_compare(
            endpoint,
            id_or_name,
            data=data,
            op="update",
        )

    def delete_fields(
        self,
        endpoint: str,
        id_or_name: str | None = None,
        *,
        data: Mapping[str, Any],
    ) -> Any:
        """Field/item-scoped removal via idempotent GET + minimal PATCH (never sends HTTP DELETE).

        Always executes HTTP `PATCH` on the target resource — it never deletes the
        resource itself or any referenced firewall objects (for whole-resource deletion,
        use `delete()`). Present leaf fields are cleared via RFC 7396 `None` (`null`)
        when `data[key]` is `None` or matches the current value; list items matching
        entries in `data` are detached from the list while missing/unlisted fields and
        sibling items are not touched. Skips `PATCH` and returns `current` if nothing changed.

        Args:
            endpoint: API endpoint string or StrEnum domain member.
            id_or_name: Resource identifier or name (omit or pass None for singleton settings).
            data: Present fields to clear and/or list items to detach from existing lists.

        Returns:
            Updated firewall response, or `current` if no changes were needed.

        Raises:
            ValueError: If attempting to clear protected top-level keys (`id`, `name`,
                `createdAt`, `updatedAt`) or switching a mutually exclusive `"any"` block
                (use `patch()` instead).

        """
        return self._patch_with_compare(
            endpoint,
            id_or_name,
            data=data,
            op="delete",
        )

    @staticmethod
    def _validate_name_filters(params: Mapping[str, Any]) -> None:
        """Reject requests that combine mutually exclusive name filters."""
        if "nameContains" in params and "nameNotEquals" in params:
            raise ValueError(
                "Sophos REST API does not allow 'nameContains' and 'nameNotEquals' together. "
                "Specify at most one name filter per request."
            )

    @staticmethod
    def _validate_read_query(norm_endpoint: str, query: Mapping[str, Any]) -> None:
        """Validate GET collection query parameters against OpenAPI when strict mode is enabled."""
        if norm_endpoint not in COLLECTION_QUERY_PARAMS:
            return
        allowed = COLLECTION_QUERY_PARAMS[norm_endpoint]
        if norm_endpoint in CURSOR_PAGINATED_ENDPOINTS:
            allowed = allowed | {"fromKey"}
        unknown = query.keys() - allowed
        if unknown:
            raise ValueError(
                f"Unsupported query parameter(s) {sorted(unknown)} for '{norm_endpoint}'. Allowed: {sorted(allowed)}."
            )
        SFOSClient._validate_name_filters(query)

    @staticmethod
    def _validate_delete_filters(norm_endpoint: str, filter_params: Mapping[str, Any]) -> None:
        """Validate query filters against the endpoint's OpenAPI delete-filter allowance."""
        allowed_filters = ENDPOINT_DELETE_FILTERS.get(norm_endpoint, ALLOWED_DELETE_FILTERS)
        if not allowed_filters:
            raise ValueError(
                f"Endpoint '{norm_endpoint}' does not support query-filter deletion; pass 'id_or_name' or 'items'."
            )
        unknown = filter_params.keys() - allowed_filters
        if unknown:
            raise ValueError(
                f"Unsupported delete filter(s) {sorted(unknown)}. Allowed filters: {sorted(allowed_filters)}."
            )
        SFOSClient._validate_name_filters(filter_params)

    @staticmethod
    def _format_delete_error(err: SFOSApiError) -> dict[str, Any]:
        """Build a standardized per-item error entry for delete() aggregation."""
        err_obj: dict[str, Any] = {
            "error": err.error or type(err).__name__,
            "message": str(err),
        }
        if err.code is not None:
            err_obj["code"] = err.code
        return err_obj

    @staticmethod
    def _extract_deleted_flag(api_resp: Any) -> bool:
        """Extract the boolean deletion outcome from a single-item DELETE response."""
        return bool(api_resp.get("deleted", True)) if isinstance(api_resp, dict) else True

    def _delete_batches(self, delete_path: str, targets: list[dict[str, Any]], chunk_size: int) -> BatchDeleteResponse:
        """Execute POST .../delete in OpenAPI-bounded chunks and aggregate results."""
        aggregated_items: list[BatchDeleteItemResult] = []
        total_errors = 0

        for raw_chunk in batched(targets, chunk_size):
            chunk = list(raw_chunk)
            try:
                api_resp = self.request("POST", delete_path, json={"items": chunk})
            except SFOSApiError as err:
                err_obj = self._format_delete_error(err)
                aggregated_items.extend([{"item": t, "error": err_obj} for t in chunk])
                total_errors += len(chunk)
                continue

            if isinstance(api_resp, dict):
                chunk_items = api_resp.get("items")
                if isinstance(chunk_items, list):
                    aggregated_items.extend(chunk_items)
                else:
                    aggregated_items.extend([{"item": t, "deleted": True} for t in chunk])

                err_summary = api_resp.get("errors")
                reported_errors = 0
                if isinstance(err_summary, dict) and "total" in err_summary:
                    reported_errors = int(err_summary["total"])
                elif isinstance(err_summary, list):
                    reported_errors = len(err_summary)
                item_errors = sum(
                    1
                    for item in chunk_items or []
                    if isinstance(item, dict) and (item.get("deleted") is False or "error" in item)
                )
                total_errors += max(reported_errors, item_errors)
            else:
                aggregated_items.extend([{"item": t, "deleted": True} for t in chunk])

        return {"items": aggregated_items, "errors": {"total": total_errors}}

    def _delete_sequential(self, endpoint: str, targets: list[dict[str, Any]]) -> BatchDeleteResponse:
        """Execute sequential DELETE /{idOrName} calls for endpoints lacking POST .../delete."""
        aggregated_items: list[BatchDeleteItemResult] = []
        total_errors = 0

        for target in targets:
            identifier = target.get("name") or target.get("id")
            if not identifier:
                raise ValueError(f"Cannot delete target without 'name' or 'id': {target!r}")
            path = self._resolve_path(endpoint, str(identifier))
            try:
                api_resp = self.request("DELETE", path)
            except SFOSApiError as err:
                aggregated_items.append({"item": target, "error": self._format_delete_error(err)})
                total_errors += 1
            else:
                deleted_flag = self._extract_deleted_flag(api_resp)
                aggregated_items.append({"item": target, "deleted": deleted_flag})
                if not deleted_flag:
                    total_errors += 1

        return {"items": aggregated_items, "errors": {"total": total_errors}}

    def delete(
        self,
        endpoint: str,
        id_or_name: str | None = None,
        params: Mapping[str, Any] | None = None,
        *,
        items: Sequence[str | Mapping[str, Any]] | None = None,
        **kwargs: Any,
    ) -> BatchDeleteResponse:
        """Delete whole resource(s) from the firewall via HTTP DELETE or chunked POST .../delete.

        Resource-scoped deletion (to clear leaf fields or detach list items inside an
        existing resource via HTTP PATCH, use `delete_fields()`). Batch deletes chunk
        automatically to min(DELETE_BATCH_SIZE, spec_maxItems) where DELETE_BATCH_LIMITS
        supplies endpoint-specific OpenAPI maxItems overrides (default 50).
        Endpoints without a POST .../delete batch route fall back sequentially to DELETE /{idOrName}.

        Supported deletion modes:
          1. Single resource deletion via HTTP DELETE (id_or_name).
          2. Explicit batch deletion via items.
          3. Query-filter deletion via params or kwargs validated against endpoint-specific OpenAPI filters
             (e.g. nameContains/nameNotEquals, type for Network.SERVICES, name for
             Waf.PROTECTION_POLICIES, filter for IpsecVpn.SITE_TO_SITE_FAILOVER_GROUPS).

        Args:
            endpoint: API endpoint string or StrEnum domain member (e.g. Network.ADDRESSES_IPV4).
            id_or_name: Resource identifier or name for single resource deletion (default: None).
            params: Optional query filter parameters dictionary.
            items: Sequence of resource identifiers (strings) or item dictionaries for batch deletion.
            **kwargs: Optional query filter parameters validated per endpoint.

        Returns:
            A dictionary matching the standard Sophos batch delete API response:
            {"items": [{"item": {...}, "deleted": True}, ...], "errors": {"total": int}}.

        Raises:
            ValueError: If mutually exclusive modes, unsupported filters, or target limits are exceeded.

        """
        filter_params = {**(params or {}), **kwargs}

        has_id = bool(id_or_name)
        has_items = items is not None
        has_filters = bool(filter_params)

        # Enforce mutual exclusivity among the 3 modes
        selected_modes = int(has_id) + int(has_items) + int(has_filters)
        if selected_modes != 1:
            raise ValueError(
                "Provide exactly one deletion mode: single resource ('id_or_name'), explicit batch ('items'), or query filters ('params' / filter kwargs)."
            )

        norm_endpoint = self._normalize_endpoint(endpoint)
        base = endpoint.rstrip("/")
        delete_path = base if base.endswith("/delete") else f"{base}/delete"
        spec_limit = self.DELETE_BATCH_LIMITS.get(norm_endpoint, 50)
        chunk_size = max(1, min(self.DELETE_BATCH_SIZE, spec_limit))

        # Mode 1: Single Resource Deletion
        if id_or_name:
            item_entry = {"name": id_or_name}
            path = self._resolve_path(endpoint, id_or_name)
            api_resp = self.request("DELETE", path)
            deleted_flag = self._extract_deleted_flag(api_resp)
            return {
                "items": [{"item": item_entry, "deleted": deleted_flag}],
                "errors": {"total": int(not deleted_flag)},
            }

        # Mode 2: Filter-based Discovery or Mode 3: Explicit Batch List
        if has_filters:
            self._validate_delete_filters(norm_endpoint, filter_params)
            search_res = self.get(endpoint, params=filter_params)
            raw_items = search_res.get("items", []) if isinstance(search_res, dict) else []
            targets: list[dict[str, Any]] = [
                {"name": x["name"]} if "name" in x else {"id": x["id"]}
                for x in raw_items
                if isinstance(x, dict) and ("name" in x or "id" in x)
            ]
        else:
            if not items:
                raise ValueError("items must not be empty")
            targets = [{"name": itm} if isinstance(itm, str) else dict(itm) for itm in items]

        # Circuit breaker safety check
        if self.DELETE_MAX_MATCHES is not None and len(targets) > self.DELETE_MAX_MATCHES:
            raise ValueError(
                f"Refusing to delete {len(targets)} items: exceeds DELETE_MAX_MATCHES={self.DELETE_MAX_MATCHES}."
            )

        if not targets:
            return {"items": [], "errors": {"total": 0}}

        if norm_endpoint in SINGLE_DELETE_ONLY_ENDPOINTS:
            return self._delete_sequential(endpoint, targets)
        return self._delete_batches(delete_path, targets, chunk_size)

    # =========================================================================
    # Convenience Wrappers
    # =========================================================================

    def upload(
        self,
        endpoint: str,
        file: str | PathLike[str] | IO[bytes] | bytes,
        *,
        field_name: str = "file",
        filename: str | None = None,
        content_type: str | None = None,
        id_or_name: str | None = None,
        params: Mapping[str, Any] | None = None,
        form_data: Mapping[str, Any] | None = None,
    ) -> Any:
        """Upload a file using multipart/form-data (e.g. SpoofProtection.TRUSTED_MACS_IMPORT).

        Args:
            endpoint: Target upload endpoint (e.g. SpoofProtection.TRUSTED_MACS_IMPORT).
            file: Local file path, open binary file-like object, or raw file bytes.
            field_name: Multipart form field name (default: "file").
            filename: Optional filename override sent in Content-Disposition.
            content_type: Optional MIME type override (inferred for .csv / .txt when omitted).
            id_or_name: Optional path identifier if the target path is parameterized.
            params: Optional query parameters dictionary.
            form_data: Optional additional multipart form fields.

        Returns:
            Decoded response from the firewall.

        """
        with contextlib.ExitStack() as stack:
            file_handle: IO[bytes] | bytes
            if isinstance(file, (str, PathLike)):
                file_path = Path(file)
                resolved_name = filename or file_path.name
                file_handle = stack.enter_context(file_path.open("rb"))
            else:
                resolved_name = (
                    filename or "upload.csv"
                    if isinstance(file, bytes)
                    else filename or Path(str(getattr(file, "name", "upload.csv"))).name
                )
                file_handle = file

            resolved_type = content_type or _UPLOAD_CONTENT_TYPES.get(
                Path(resolved_name).suffix.lower(), "application/octet-stream"
            )
            path = self._resolve_path(endpoint, id_or_name)
            return self.request(
                "POST",
                path,
                params=params,
                data=form_data,
                files={field_name: (resolved_name, file_handle, resolved_type)},
            )

    def move(self, endpoint: str, data: MovePayload | Mapping[str, Any]) -> Any:
        """Reposition a rule or route within an ordered rulebase using the 'move' action.

        Directly issues a POST request to f"{endpoint}/move".

        Args:
            endpoint: Rule or route endpoint (e.g. Firewall.RULES_IPV4, Nat.RULES_IPV4,
                SdWan.ROUTES_IPV4, TlsInspection.RULES_IPV4).
            data: Move specification containing name (or id for TlsInspection.RULES_IPV4),
                position ("top", "bottom", "before", or "after"), and
                referenceItem (required when position is "before" or "after").

        Returns:
            Decoded response from the firewall.

        """
        path = f"{endpoint.rstrip('/')}/move"
        return self.post(path, data)

    def test_connection(
        self,
        endpoint: str,
        data: Mapping[str, Any] | None = None,
        *,
        params: Mapping[str, Any] | None = None,
    ) -> Any:
        """Test connection to an authentication server, SMS gateway, or threat feed.

        Directly issues a POST request to f"{endpoint}/test-connection".

        Args:
            endpoint: Base server or service endpoint (e.g. Authentication.SERVERS_ACTIVE_DIRECTORY,
                Authentication.SERVERS_LDAP, Authentication.SERVERS_RADIUS,
                Authentication.SERVERS_TACACS, Authentication.SERVERS_GENERIC_IDP_SSO,
                Authentication.GUEST_USER_SETTINGS_SMS_GATEWAYS,
                ActiveThreatResponse.THIRDPARTY_THREAT_FEEDS).
            data: Optional dictionary containing server parameters matching the endpoint's
                OpenAPI test-connection request schema.
            params: Optional query parameters dictionary.

        Returns:
            Decoded response from the firewall indicating connection test outcome.

        """
        path = f"{endpoint.rstrip('/')}/test-connection"
        return self.post(path, data, params=params)


__all__ = ["DEFAULT_MAX_PAGINATION_PAGES", "SFOSClient"]
