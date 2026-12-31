# Firewall API - Error Handling Guide <a id="top"></a>

[![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](../LICENSE)
[![Development Status: Beta 0.9.5](https://img.shields.io/badge/Status-Beta%200.9.5-orange.svg)](https://pypi.org/project/sfos-api/)
[![Code Style: Ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)](https://github.com/astral-sh/ruff)

Practical guide to handling HTTP errors, transport failures, batch `delete()` partial failures, unified `parse_error()` / `parse_errors()` helpers, and pre-flight validation errors in **`sfos-api`**.

For the complete attribute and status-code reference tables, see [API Reference — Exception Hierarchy](./api_reference.md#exception-hierarchy).

---

## 1. Exception Hierarchy Overview

All HTTP and transport errors raised by `SFOSClient` and `SFOSRestClient` inherit from `SFOSApiError`:

```text
SFOSApiError
 ├── BadRequestError            (HTTP 400)
 ├── AuthenticationError        (HTTP 401)
 ├── AuthorizationError         (HTTP 403)
 ├── NotFoundError              (HTTP 404)
 ├── ConflictError              (HTTP 409)
 ├── UnprocessableEntityError   (HTTP 422)
 ├── RateLimitError             (HTTP 429; exposes e.retry_after)
 ├── SFOSConnectionError        (HTTP transport / TLS / DNS failure)
 ├── SFOSTimeoutError           (Connect / read / write timeout)
 └── InternalServerError        (HTTP 500+)
      ├── UnexpectedError       (HTTP 500 subtype)
      ├── BadGatewayError       (HTTP 502)
      ├── ServiceUnavailableError (HTTP 503)
      └── GatewayTimeoutError   (HTTP 504)
```

Every `SFOSApiError` exposes `e.message`, `e.status_code`, `e.error`, `e.code`, `e.response_body`, `e.request_url`, and `e.error_info` (a standardized [`SFOSApiErrorInfo`](./api_reference.md#types-and-constants)).

---

## 2. Granular Catching Patterns

### Idempotent Create-or-Update (`ConflictError` & `NotFoundError`)

```python
from sfos_api import ConflictError, Network, NotFoundError, SFOSApiError, SFOSClient

with SFOSClient("192.168.1.1", "your-api-key", verify_ssl=True) as client:
    host_payload = {
        "name": "Branch_Gateway",
        "type": "ipv4Address",
        "ipv4Address": "10.200.1.1",
        "description": "Primary edge gateway",
    }

    try:
        client.post(Network.ADDRESSES_IPV4, host_payload)
    except ConflictError as e:
        # 409: object already exists -> update instead
        print(f"Already exists (code={e.code}); updating description...")
        client.patch(Network.ADDRESSES_IPV4, "Branch_Gateway", data={"description": host_payload["description"]})
    except NotFoundError:
        print("Parent resource or endpoint not found.")
    except SFOSApiError as e:
        print(f"Firewall rejected request [HTTP {e.status_code}]: {e.message}")
```

### Validation & Payload Rejections (`BadRequestError`, `UnprocessableEntityError`)

```python
from sfos_api import BadRequestError, Network, SFOSClient, UnprocessableEntityError

with SFOSClient("192.168.1.1", "your-api-key", verify_ssl=True) as client:
    try:
        client.post(
            Network.ADDRESSES_IPV4,
            {"name": "Invalid_Host", "type": "ipv4Address", "ipv4Address": "999.999.999.999"},
        )
    except (BadRequestError, UnprocessableEntityError) as e:
        print(f"Invalid payload [HTTP {e.status_code}]: {e.message}")
        print("Raw firewall response:", e.response_body)
```

### Authentication & Permissions (`AuthenticationError`, `AuthorizationError`)

```python
from sfos_api import AuthenticationError, AuthorizationError, Network, SFOSClient

with SFOSClient("192.168.1.1", "your-api-key", verify_ssl=True) as client:
    try:
        client.get(Network.ZONES)
    except AuthenticationError as e:
        # 401: invalid, expired, or missing Bearer token
        print(f"Authentication failed: {e.message}")
    except AuthorizationError as e:
        # 403: API key's admin profile lacks privileges for this domain
        print(f"Permission denied: {e.message}")
```

### Rate Limiting (`RateLimitError` & `retry_after`)

Read (`GET`) requests automatically retry up to `max_retries` (default `5`) on `429`, `502`, `503`, and `504`, honoring `Retry-After`. Mutating requests (`POST`, `PATCH`, `DELETE`) are **not** automatically retried to avoid duplicating configuration changes; if retries are exhausted or a mutation is throttled, `RateLimitError` is raised:

```python
import time

from sfos_api import Network, RateLimitError, SFOSClient

with SFOSClient("192.168.1.1", "your-api-key", verify_ssl=True) as client:
    try:
        client.post(Network.ADDRESSES_IPV4, {"name": "App_Host", "type": "ipv4Address", "ipv4Address": "10.0.1.25"})
    except RateLimitError as e:
        wait = e.retry_after if e.retry_after is not None else 5.0
        print(f"Rate limited (HTTP 429). Retry after {wait}s: {e.message}")
        time.sleep(wait)
```

### Network & Timeout Failures (`SFOSConnectionError`, `SFOSTimeoutError`)

```python
from sfos_api import Network, SFOSClient, SFOSConnectionError, SFOSTimeoutError

with SFOSClient("192.168.1.1", "your-api-key", verify_ssl=True, timeout=10.0) as client:
    try:
        client.get(Network.ZONES)
    except SFOSTimeoutError as e:
        print(f"Firewall did not respond in time: {e.message}")
    except SFOSConnectionError as e:
        # e.g. refused port 4444, DNS failure, or untrusted self-signed certificate with verify_ssl=True
        print(f"TLS/network connection error: {e.message}")
```

---

## 3. Unified Error Parsing (`parse_error`, `parse_errors`, `SFOSApiErrorInfo`)

`parse_error()` and `parse_errors()` normalize raised `SFOSApiError` exceptions, raw error dictionaries, lists, and batch `delete()` responses into immutable [`SFOSApiErrorInfo`](./api_reference.md#types-and-constants) objects.

### Inspecting a Raised Exception (`e.error_info` / `parse_error`)

```python
from sfos_api import Network, SFOSApiError, SFOSClient, parse_error

with SFOSClient("192.168.1.1", "your-api-key", verify_ssl=True) as client:
    try:
        client.get(Network.ADDRESSES_IPV4, "NonExistent_Host")
    except SFOSApiError as e:
        info = parse_error(e)  # equivalent to e.error_info
        print(info)  # formatted: [HTTP 404] notFound: ...
        print(info.to_dict())
```

### Handling Partial Failures in Batch `client.delete()` (`parse_errors`)

> [!IMPORTANT]
> Explicit batch (`items=[...]`) and query-filter `client.delete()` calls **return** an aggregated response dictionary `{"items": [...], "errors": {"total": N}}` instead of raising an exception when individual items fail (for example, an object still referenced by a firewall rule). Always check `result["errors"]["total"]` or call `parse_errors(result)`.

```python
from sfos_api import Network, SFOSClient, parse_errors

with SFOSClient("192.168.1.1", "your-api-key", verify_ssl=True) as client:
    result = client.delete(Network.ADDRESSES_IPV4, items=["Host_In_Use", "Host_Unused"])

    if result["errors"]["total"] > 0:
        for err in parse_errors(result):
            print(f"Failed to delete '{err.resource_id}': [{err.error}] {err.message}")
            # Structured dict for logging / JSON output:
            # err.to_dict()
```

---

## 4. Pre-Flight Client Exceptions (`ValueError`, `TypeError`, `FileNotFoundError`)

Several validation checks run **client-side before any HTTP request is sent** (and one type check runs on invalid `GET` responses in field/item-scoped helpers (`create_fields()` / `update_fields()` / `delete_fields()`)). These raise standard Python exceptions and do **not** inherit from `SFOSApiError`:

| Exception | When It Is Raised |
|---|---|
| `FileNotFoundError` | `config_path=` does not exist on disk. |
| `ValueError` | Missing `profile` / `host` / `api_key`, `http://` passed in `host`, negative `max_retries`, missing required `id_or_name` for a parameterized path, combining `json` with `files`/`data`, mutually exclusive or empty `delete()` modes, disallowed query filters (`strict_query_validation=True` or `delete()` filter checks), `nameContains` + `nameNotEquals` combined, `DELETE_MAX_MATCHES` exceeded, field/item-scoped `create_fields()` / `update_fields()` / `delete_fields()` attempting to switch a mutually exclusive `"any"` block (`use patch()` instead), or `delete_fields()` attempting to clear a protected top-level key (`id`, `name`, `createdAt`, `updatedAt`). |
| `TypeError` | Field/item-scoped helper (`create_fields()` / `update_fields()` / `delete_fields()`) receives a non-JSON-object response (such as a list) from `GET`. |

---

## 5. Interactive Demo Notebook

Run the end-to-end interactive walkthrough in [examples/error_handling.ipynb](../examples/error_handling.ipynb), which exercises `NotFoundError`, `ConflictError`, `BadRequestError`, batch `delete()` partial failures with `parse_errors()`, pre-flight `FileNotFoundError` / `ValueError`, and simulated `401` / `403` / `429` / timeout / connection errors.

[↑ Back to Top](#top)
