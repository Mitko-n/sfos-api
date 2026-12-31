# Firewall API - API Reference <a id="top"></a>

[![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](../LICENSE)
[![Development Status: Beta 0.9.5](https://img.shields.io/badge/Status-Beta%200.9.5-orange.svg)](https://pypi.org/project/sfos-api/)
[![Code Style: Ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)](https://github.com/astral-sh/ruff)

Complete technical reference for `SFOSClient`, the optional `SFOSRestClient` subclass, methods, parameters, invocation variants, and exception hierarchy.

The endpoint definitions and documented API operations are checked against the official Sophos Firewall Configuration OpenAPI specification (excluded from this repository). Its metadata lists [Sophos Firewall APIs](https://developer.sophos.com) as the contact and identifies the document as OpenAPI 3.0.0 and API version 1.0.0. This repository does not record the upstream revision or retrieval date, so the file should not be assumed to be the latest release. Actual availability can depend on firewall firmware.

The client serializes request bodies as JSON by default and supports `multipart/form-data` uploads (for `SpoofProtection.TRUSTED_MACS_IMPORT`) via `client.upload()` or `files=` on low-level `request()`. Payloads are not pre-validated against OpenAPI body schemas; opt-in `strict_query_validation=True` validates collection `GET` query parameter names.

---

## 🧭 Quick Navigation <a id="quick-navigation"></a>

| Category | Method / Topic | Description | Link |
|---|---|---|---|
| **Lifecycle** | **Client Initialization** | Configuration options, SSL, timeout, context manager | [Jump to Client Init](#client-initialization) |
| **Read** | **`client.get()`** | Auto-pagination, filtering, single-page, single-resource | [Jump to get()](#1-get) |
| **Create & Actions** | **`client.post()`** | Standard creation, standalone actions, and parameterized RPCs | [Jump to post()](#2-post) |
| **Update** | **`client.patch()`** | RFC 7396 JSON Merge Patch, singletons, clearing fields | [Jump to patch()](#3-patch) |
| **Field/Item-Scoped Edits** | **`client.create_fields()` / `update_fields()` / `delete_fields()`** | Field/item-scoped `GET` → `PATCH` (`create_fields`, `update_fields`, `delete_fields`) preserving siblings | [Jump to Field Helpers](#3b-patch-compare-helpers) |
| **REST/CRUD Client** | **`SFOSRestClient`** | Optional subclass adding `create`, `read`, `update` alongside `create_fields`/`update_fields`/`delete_fields` | [Jump to SFOSRestClient](#sfos-rest-client) |
| **Delete** | **`client.delete()`** | Resource-scoped deletion of whole object(s) (`DELETE` / `POST .../delete`) | [Jump to delete()](#4-delete) |
| **File Upload** | **`client.upload()`** | Multipart file upload (`SpoofProtection.TRUSTED_MACS_IMPORT`) | [Jump to upload()](#6b-upload) |
| **Rule Reordering** | **`client.move()`** | Direct rulebase reordering (`top`, `bottom`, `before`, `after`) | [Jump to move()](#5-move) |
| **Connection Test** | **`client.test_connection()`** | Direct connectivity & credential testing for directory/AAA servers | [Jump to test_connection()](#6-test_connection) |
| **Low-Level Transport** | **`client.request()`** | Low-level HTTP invocation, custom headers | [Jump to request()](#7-request) |
| **Session Lifecycle** | **`client.close()`** | Session lifecycle management | [Jump to close()](#8-close) |
| **Types & Constants** | **TypedDicts & Constants** | Payload/response `TypedDict` types and batch constants | [Jump to Types & Constants](#types-and-constants) |
| **Exceptions** | **Exception Hierarchy** | HTTP error mappings, error codes, `parse_error`/`parse_errors` | [Jump to Exceptions](#exception-hierarchy) |

**Jump to Section:** [🛠️ Client Initialization](#client-initialization) &nbsp;•&nbsp; [📌 Core CRUD & Actions](#core-crud-methods) &nbsp;•&nbsp; [🔄 Field/Item-Scoped Edits](#3b-patch-compare-helpers) &nbsp;•&nbsp; [🧩 SFOSRestClient](#sfos-rest-client) &nbsp;•&nbsp; [⚡ Convenience Wrappers](#convenience-wrappers) &nbsp;•&nbsp; [🔌 Low-Level & Lifecycle](#low-level-lifecycle-methods) &nbsp;•&nbsp; [📐 Types & Constants](#types-and-constants) &nbsp;•&nbsp; [🚨 Exception Hierarchy](#exception-hierarchy)

---

<a id="client-initialization"></a>
## 🛠️ Client Initialization & Lifecycle

```python
from sfos_api import SFOSClient

# Option A: Explicit credentials
client = SFOSClient(
    host="192.168.1.1",
    api_key="your-api-key",
    port=4444,
    verify_ssl=True,
    timeout=30.0,
)

# Option B: Load profile from an INI credentials file
client = SFOSClient(config_path=".credentials/config.ini", profile="firewall")
```

### Constructor Parameters

| Parameter | Type | Default | Description |
|---|---|:---:|---|
| `host` | `str \| None` | `None` | Firewall IP address or FQDN (**no protocol**; `https://` is enforced). Required explicitly or via `config_path`. |
| `api_key` | `str \| None` | `None` | API token generated in Sophos Firewall OS (SFOS) WebAdmin (`Administration > API`). Required explicitly or via `config_path`. |
| `config_path` | `str \| PathLike[str] \| None` | `None` | Optional path to an INI configuration file (e.g. `.credentials/config.ini`). |
| `profile` | `str` | `"firewall"` | INI section name to load when `config_path` is provided. |
| `port` | `int \| None` | `None` | WebAdmin REST API port. Defaults to `4444` (`DEFAULT_PORT`) when omitted and not set in INI. |
| `verify_ssl` | `bool \| str \| ssl.SSLContext \| None` | `None` | TLS certificate verification. Defaults to `False` (`DEFAULT_VERIFY_SSL`) when omitted and not set in INI; this emits a warning when the default transport is used. Pass `True`, a CA bundle path, or an `ssl.SSLContext` in production. |
| `timeout` | `float \| httpx.Timeout \| None` | `None` | HTTP timeout in seconds or `httpx.Timeout`. Defaults to `30.0` (`DEFAULT_TIMEOUT`) when omitted and not set in INI. |
| `transport` | `httpx.BaseTransport \| None` | `None` | Optional custom `httpx` transport (e.g. `httpx.MockTransport` for unit testing). |
| `max_retries` | `int \| None` | `None` | Maximum retries for transient read responses `429`, `502`, `503`, and `504`. Defaults to `5` (`DEFAULT_MAX_RETRIES`) when omitted and not set in INI. Mutating requests are not retried automatically. |
| `strict_query_validation` | `bool` | `False` | When `True`, `get()` collection calls validate query parameter names against OpenAPI-declared query params before sending GET requests. |
| `event_hooks` | `Mapping[str, Sequence[Callable[..., Any]]] \| None` | `None` | Optional HTTPX `request` and `response` hooks for observability or request customization. Hooks may see authorization headers and response data; avoid recording credentials or sensitive bodies. |

Retries apply only to `GET`, `HEAD`, `OPTIONS`, and `TRACE`: HTTP `429`, `502`, `503`, and `504` responses and transient transport failures. Mutating methods are not automatically retried. The default is five retries after the initial request; `max_retries=0` disables retrying. Backoff uses `backoff_factor=0.5`, full jitter (`backoff_jitter=1.0`), and a 120-second cap; valid `Retry-After` values take precedence.

For safe request/response logging without accessing `client._client`, pass `event_hooks=` with `request` and/or `response` callables (using `request.extensions["start_time"]` for timing and logging `request.url.path`, never `Authorization` headers or bodies). See [examples/event_hooks_audit.ipynb](../examples/event_hooks_audit.ipynb) and [examples/scripts/event_hooks_audit.py](../examples/scripts/event_hooks_audit.py).

<a id="ini-configuration-file"></a>
### INI Configuration File (`config.ini`)

Both `SFOSClient` and `SFOSRestClient` can load connection settings from an INI file via `config_path=` (supporting `~` home-directory expansion) and `profile=` (default `"firewall"`).

| INI Key | Expected Type / Accepted Values | Default if Omitted | Description |
|---|---|---|---|
| `host` | `str` (IPv4/IPv6/FQDN, no `https://`) | *Required* | Required in INI unless passed explicitly to `SFOSClient(host=...)`. |
| `api_key` | `str` | *Required* | Bearer token (`Administration > API`). Required unless passed via `api_key=`. |
| `port` | `int` | `4444` | WebAdmin REST API port (`DEFAULT_PORT`). |
| `verify_ssl` | `true`/`1`/`yes`, `false`/`0`/`no`, or CA bundle file path | `false` | Case-insensitive booleans or path to a PEM CA bundle (`ssl.SSLContext` is constructor-only); empty values fall back to `False`. |
| `timeout` | `float` | `30.0` | HTTP request timeout in seconds (`DEFAULT_TIMEOUT`). |
| `max_retries` | `int` (`>= 0`) | `5` | Maximum retries for transient `GET` responses (`429`, `502`, `503`, `504`); set `0` to disable retries. |

- **Precedence**: Explicit constructor keyword arguments always override values from the INI profile, which override library defaults.
- **Constructor-only options**: `transport` and `strict_query_validation` are only configured via constructor arguments.
- **Full-line comments only**: `configparser.ConfigParser()` does **not** strip inline `# ...` comments on value lines; place `#` comments on their own lines so numeric and token values parse cleanly.

```ini
# Place comments on their own lines (never inline after a value)
[firewall]
host = 192.168.1.1
api_key = your_sfos_api_key
port = 4444
verify_ssl = false
timeout = 30.0
max_retries = 5

[firewall_hq]
host = 10.0.1.1
api_key = your_hq_sfos_api_key
port = 4444
verify_ssl = /etc/ssl/certs/hq-ca.pem
timeout = 30.0
max_retries = 5
```

### Context Manager Pattern (Recommended)

`SFOSClient` supports Python's context manager protocol (`with` statement) to automatically close the underlying HTTP transport:

```python
from sfos_api import SFOSClient, Network

with SFOSClient("192.168.1.1", "your-api-key", port=4444, verify_ssl=True) as client:
    zones = client.get(Network.ZONES)
    print(f"Total zones: {len(zones['items'])}")
# Session is automatically closed upon block exit
```

[↑ Back to Quick Navigation](#quick-navigation) &nbsp;•&nbsp; [↑ Back to Top](#top)

---

<a id="core-crud-methods"></a>
<a id="client-methods"></a>
## 📌 Core CRUD Methods

The four generic CRUD methods (`get`, `post`, `patch`, `delete`) map client calls to HTTP operations. They handle base URL construction, RFC 3986 path encoding, omission of `None` query values, transparent collection auto-pagination, and RFC 7396 merge-patch semantics for `patch`. They do not validate resource payloads against every OpenAPI schema; use the official OpenAPI specification for operation-specific request and response shapes.

<a id="1-get"></a>
### 1. `client.get()`

Fetch a single resource, a filtered query, or an auto-paginated collection.

```python
client.get(
    endpoint: str,
    id_or_name: str | None = None,
    params: Mapping[str, Any] | None = None,
    **kwargs: Any,
) -> Any
```

#### Parameters

| Parameter | Type | Default | Description |
|---|---|:---:|---|
| `endpoint` | `str` | *Required* | Domain endpoint constant (e.g. `Network.ZONES`) or raw API path string. |
| `id_or_name` | `str \| None` | `None` | Identifier or name of a single resource. When provided, single resource lookup is performed. |
| `params` | `Mapping[str, Any] \| None` | `None` | Optional query parameters dictionary (e.g. `{"nameContains": "Server"}`). |
| `**kwargs` | `Any` | — | Additional query parameters passed as keyword arguments (merged with `params`). |

#### Supported Variants

##### Variant A: Transparent Auto-Pagination (Default for Collections)
When reading a paginated collection without specifying `page`, `pageTotal`, or `fromKey`, `client.get()` automatically discovers and aggregates all pages (handling both `page`/`pages.total` numbered pagination and `fromKey`/`pages.nextKey` cursor pagination). Non-paginated OpenAPI collection endpoints are queried once without adding `page`/`pageSize` parameters:

```python
# Fetches all network zones across all pages automatically
zones = client.get(Network.ZONES)
print(f"Retrieved {len(zones['items'])} zones across {zones['pages']['total']} page(s)")
```

##### Variant B: Auto-Pagination with Custom Batch Size
Controls the chunk size per HTTP request during auto-pagination (SFOS supports `1` to `100` per page):

```python
# Fetches all IPv4 firewall rules in chunks of 50 per request
rules = client.get(Firewall.RULES_IPV4, pageSize=50)
```

##### Variant C: Server-Side Query Filtering
Pass filter criteria via `params` or direct keyword arguments:

```python
# Filter using keyword arguments
servers = client.get(Network.ADDRESSES_IPV4, nameContains="Server")

# Filter using params dictionary
active_rules = client.get(
    Firewall.RULES_IPV4,
    params={"nameContains": "LAN_to_WAN", "pageSize": 25},
)
```

##### Variant D: Explicit Single-Page Fetch (Disables Auto-Pagination)
Specify `page` to retrieve only a specific single page:

```python
# Retrieves page 2 only (no subsequent pages fetched)
page_2 = client.get(Network.ADDRESSES_IPV4, page=2, pageSize=25)
print(f"Items on page 2: {len(page_2['items'])}")
```

##### Variant E: Single Resource Read by Name or ID
Pass the resource identifier or name as the second argument:

```python
# Fetch single zone
zone = client.get(Network.ZONES, "LAN")
print(f"Zone type: {zone['type']}")

# Fetch single host object
host = client.get(Network.ADDRESSES_IPV4, "Database_Master")
```

##### Variant F: Parameterized Path Sub-Resource Read
When an endpoint template contains path variables (e.g. `Logging.LOG_DESTINATIONS_SYSLOG_SERVERS_BY_ID_OR_NAME_LOGS` which maps to `/logging/log-destinations/syslog-servers/{idOrName}/logs`), pass the parent identifier as `id_or_name`:

```python
logs_config = client.get(Logging.LOG_DESTINATIONS_SYSLOG_SERVERS_BY_ID_OR_NAME_LOGS, "syslog-server-1")
```

[↑ Back to Quick Navigation](#quick-navigation) &nbsp;•&nbsp; [↑ Back to Top](#top)

---

<a id="2-post"></a>
### 2. `client.post()`

Create a new configuration resource on the firewall, invoke a standalone action, or execute a parameterized RPC action.

```python
client.post(
    endpoint: str,
    data: Mapping[str, Any] | None = None,
    *,
    id_or_name: str | None = None,
    params: Mapping[str, Any] | None = None,
) -> Any
```

#### Parameters

| Parameter | Type | Default | Description |
|---|---|:---:|---|
| `endpoint` | `str` | *Required* | Domain endpoint constant (e.g. `Network.ADDRESSES_IPV4`, `Authentication.ADMIN_USER_PASSWORD`) or raw path. |
| `data` | `Mapping[str, Any] \| None` | `None` | Optional resource attributes or action parameters sent as JSON body. |
| `id_or_name` | `str \| None` | `None` | Optional identifier for parameterized/nested paths (e.g. `{idOrName}`). |
| `params` | `Mapping[str, Any] \| None` | `None` | Optional query string parameters dictionary. |

#### Supported Variants

##### Variant A: Standard Collection Resource Creation
```python
new_host = client.post(
    Network.ADDRESSES_IPV4,
    {
        "name": "Web_Server_01",
        "ipv4Address": "192.0.2.50",
        "type": "ipv4Address",
        "description": "Primary web frontend",
    },
)
print("Host created successfully")
```

##### Variant B: Standalone Action RPC Execution
For action endpoints that perform operational commands directly via `POST`:

```python
# Change the built-in administrator password
client.post(
    Authentication.ADMIN_USER_PASSWORD,
    data={"currentPassword": "OldPassword!", "newPassword": "NewPassword!"},
)

# Hardware reset for cellular modem (no payload required)
client.post(Network.CELLULAR_WAN_RESET_MODEM)
```

##### Variant C: Parameterized In-Path Action RPC Execution
Substitutes `{idOrName}` in action templates seamlessly:

```python
# Query security groups from a specific Active Directory server
groups = client.post(
    Authentication.SERVERS_ACTIVE_DIRECTORY_BY_ID_OR_NAME_FETCH_GROUPS,
    id_or_name="HQ_Active_Directory",
)

# Trigger synchronization on a specific threat feed
client.post(
    ActiveThreatResponse.THIRDPARTY_THREAT_FEEDS_BY_ID_OR_NAME_SYNCHRONIZE,
    id_or_name="feed-01",
)
```

[↑ Back to Quick Navigation](#quick-navigation) &nbsp;•&nbsp; [↑ Back to Top](#top)


---

<a id="3-patch"></a>
### 3. `client.patch()`

Update an existing resource using **JSON Merge Patch (RFC 7396)** semantics via HTTP `PATCH`.

```python
client.patch(
    endpoint: str,
    id_or_name: str | None = None,
    *,
    data: Mapping[str, Any],
) -> Any
```

#### RFC 7396 Rules:
- Attributes present in `data` are overwritten or added.
- Attributes set to `None` (JSON `null`) are deleted or reset to firewall defaults.
- Omitted attributes remain completely untouched.

#### Parameters

| Parameter | Type | Default | Description |
|---|---|:---:|---|
| `endpoint` | `str` | *Required* | Domain endpoint constant (e.g. `Network.ADDRESSES_IPV4`) or raw path. |
| `id_or_name` | `str \| None` | `None` | Resource identifier or name. Required for collection items; omitted for singletons. |
| `data` | `Mapping[str, Any]` | *Required* | Dictionary of attributes to update. |

#### Supported Variants

##### Variant A: Update Identified Collection Resource
```python
# Updates only the description without overwriting IP address or other fields
client.patch(
    Network.ADDRESSES_IPV4,
    "Web_Server_01",
    data={"description": "Staging frontend node"},
)
```

##### Variant B: Reset / Clear Specific Fields
Pass `None` to clear optional attributes:

```python
client.patch(
    Network.ADDRESSES_IPV4,
    "Web_Server_01",
    data={"description": None},  # Clears description on firewall
)
```

##### Variant C: Singleton Resource Update (No ID)
For global singleton settings endpoints that don't have separate sub-items:

```python
client.patch(
    System.BACKUP_SETTINGS,
    data={"backupStorage": "local", "schedule": {"frequency": "daily", "hour": 2, "minute": 0}},
)
```

[↑ Back to Quick Navigation](#quick-navigation) &nbsp;•&nbsp; [↑ Back to Top](#top)

---

<a id="3b-patch-compare-helpers"></a>
### 3b. Field/Item-Scoped Compare-and-Modify Helpers (`create_fields`, `update_fields`, `delete_fields`)

SFOS `PATCH` follows RFC 7396 JSON Merge Patch, where nested dicts merge recursively but **arrays replace in full**. These three **field/item-scoped** helpers on `SFOSClient` (inherited directly by `SFOSRestClient`) perform an idempotent **`GET` → compare → minimal `PATCH`** cycle scoped strictly to the fields and list items you pass in `data` — leaving unlisted fields and sibling list items untouched, never re-sending read-only `GET` attributes (`id`, `createdAt`, `updatedAt`, etc.), and skipping `PATCH` completely when nothing changed.

```python
client.create_fields(endpoint, id_or_name=None, *, data) -> Any
client.update_fields(endpoint, id_or_name=None, *, data) -> Any
client.delete_fields(endpoint, id_or_name=None, *, data) -> Any
```

> [!IMPORTANT]
> **Resource-Scoped vs. Field/Item-Scoped Operations:**
> - **Resource-scoped (`patch()` / `update()`, `delete()`)**: Operate on whole resources. `patch()` / `update()` sends a single raw `PATCH` (overwriting whole lists); `delete()` sends HTTP `DELETE` or `POST .../delete` to destroy whole firewall object(s).
> - **Field/item-scoped (`create_fields()`, `update_fields()`, `delete_fields()`)**: Operate *only on fields and list items inside an existing resource or singleton* (requires the target resource to exist). **`delete_fields()` always sends HTTP `PATCH`, never HTTP `DELETE` — it never deletes the target resource itself or any referenced firewall objects** (for example, removing `Host_B` from an address group detaches it from the group list without deleting `Host_B`).

#### Quick Summary

| Method | Scope | Behavior | Not Listed |
|---|---|---|---|
| `create_fields()` | **Field/item-scoped** (`GET` → `PATCH`, add-only) | Adds missing/`None` fields, fills missing/`None` subkeys inside matching dict items (`name`/`id`), and appends unseen list items without overwriting existing non-`None` values | Not touched |
| `update_fields()` | **Field/item-scoped** (`GET` → `PATCH`) | Updates present fields, adds missing/`None` fields, merges matching dict items (`name`/`id`), and appends unseen scalar/keyless list items | Not touched |
| `delete_fields()` | **Field/item-scoped** (`GET` → `PATCH`, never `DELETE`) | Clears present leaf fields (`None`) and detaches matching list items from existing lists | Not touched |

#### Behavior Matrix

| Method | Scope & HTTP Calls | Adds missing fields / list items? | Updates present fields / matching list items? | Clears leaf fields / detaches list items? | No-op behavior |
|---|---|---|:---:|:---:|---|
| `patch()` / `update()` | Resource-scoped `PATCH` (1) | Yes | Yes *(replaces lists)* | Only via `None` | Still sends `PATCH` |
| `create_fields()` | Field/item-scoped `GET` → `PATCH` | **Yes** | No *(fills missing/`None` subkeys only)* | No | Skips `PATCH`, returns `current` |
| `update_fields()` | Field/item-scoped `GET` → `PATCH` | **Yes** | **Yes** *(preserves list siblings)* | No | Skips `PATCH`, returns `current` |
| `delete_fields()` | Field/item-scoped `GET` → `PATCH` | No | No | **Yes** *(detaches items only)* | Skips `PATCH`, returns `current` |

#### Field Presence Matrix

- **In your data**: the field (or list item) in the `data` you pass to the method.
- **On firewall**: the field (or list item) in the existing resource on the firewall.

| In your data | On firewall | `patch()` / `update()` | `create_fields()` | `update_fields()` | `delete_fields()` |
|---|---|---|---|---|---|
| `present` | `present` | overwrite *(replaces lists in full)* | **keep existing** *(fills missing/`None` subkeys only; skips matching list items)* | **update / merge** *(preserves list siblings)* | **clear leaf (`None`) / detach list item** |
| `present` | `missing` *(or `None`)* | add | **add** | **add** | skip — nothing to clear or detach |
| `missing` *(not listed)* | `present` | not touched *(list siblings dropped if parent list sent)* | **not touched** | **not touched** | **not touched** |
| `missing` | `missing` | — | — | — | — |

#### Parameters

| Parameter | Type | Default | Description |
|---|---|---:|---|
| `endpoint` | `str` | *Required* | Domain endpoint constant or raw API path. |
| `id_or_name` | `str \| None` | `None` | Resource identifier or name (omit or pass `None` for singletons). |
| `data` | `Mapping[str, Any]` | *Required* | Field/item-scoped payload specifying fields or list items to add (`create_fields`), update/add (`update_fields`), or clear/detach (`delete_fields`). Dict list items match by `"name"`, then `"id"`, then full-dict equality; scalar items match by value. |

#### Guardrails (`ValueError`)

To prevent accidental policy mode or resource-identity changes, the field/item-scoped helpers enforce two guardrails before sending `PATCH`:
- **Mutually exclusive `"any"` blocks (`create_fields`, `update_fields`, `delete_fields`)**: Raises `ValueError` when switching a mutually exclusive `oneOf` `"any"` block (`{"any": True}` ↔ selected objects). Use resource-scoped `patch()` / `update()` when intentionally switching that block.
- **Protected top-level keys (`delete_fields`)**: Raises `ValueError` when attempting to clear top-level `"id"`, `"name"`, `"createdAt"`, or `"updatedAt"`. Remove them from `data`, or use resource-scoped `delete()` to destroy the resource. Nested `"name"` keys (for example `{"schedule": {"name": "WorkHours"}}` or `{"ipv4Addresses": [{"name": "Host_B"}]}`) remain valid.

> [!TIP]
> To edit an entry inside a **keyless list of dicts** (items lacking `"name"` and `"id"`, such as `Network.SERVICES` `.services`), detach the old entry with `delete_fields()` and append the replacement with `create_fields()` / `update_fields()`, or replace the list wholesale with `patch()` / `update()`.

#### Examples

```python
# 1. Add-only field/item-scoped edit: fill schedule from None and append "DNS"
# without overwriting existing description or enabled state
client.create_fields(
    Firewall.RULES_IPV4,
    "allow-web",
    data={
        "description": "Ignored because description already exists",
        "schedule": {"name": "WorkHours"},
        "servicesOrGroups": {"services": [{"name": "DNS"}]},
    },
)

# 2. Field/item-scoped update: set description + disable a firewall rule in one idempotent pass,
# and append "DNS" without overwriting "HTTP"/"HTTPS"
client.update_fields(
    Firewall.RULES_IPV4,
    "allow-web",
    data={
        "description": "Disabled per CHG-1234",
        "enabled": False,
        "servicesOrGroups": {"services": [{"name": "DNS"}]},
    },
)

# 3. Item-scoped update inside a named list of dicts (preserves all other logComponents)
client.update_fields(
    Logging.LOG_DESTINATIONS_SYSLOG_SERVERS_BY_ID_OR_NAME_LOGS,
    "siem-01",
    data={"logComponents": [{"name": "anomaly", "enabled": False}]},
)

# 4. Field/item-scoped removal via PATCH (clears description and detaches Host_B without deleting Host_B)
client.delete_fields(
    Network.ADDRESS_GROUPS_IPV4,
    "internal-nets",
    data={"description": None, "ipv4Addresses": [{"name": "Host_B"}]},
)

# 5. Field-scoped update on nested singleton settings
client.update_fields(
    Web.SCAN_SETTINGS,
    data={"malwareAndContent": {"blockPua": True, "maxHttpScanFileSizeKb": 51200}},
)
```

> [!NOTE]
> Use resource-scoped `client.patch()` (or `client.update()` on `SFOSRestClient`) when intentionally replacing an entire list or switching mutually exclusive `oneOf` blocks (such as `{"any": True}` ↔ `{"ipv4Addresses": [...]}`).

[↑ Back to Quick Navigation](#quick-navigation) &nbsp;•&nbsp; [↑ Back to Top](#top)

---

<a id="4-delete"></a>
### 4. `client.delete()`

Delete one or multiple resources from the firewall.

```python
client.delete(
    endpoint: str,
    id_or_name: str | None = None,
    params: Mapping[str, Any] | None = None,
    *,
    items: Sequence[str | Mapping[str, Any]] | None = None,
    **kwargs: Any,
) -> dict[str, Any]
```

> [!IMPORTANT]
> Exactly one deletion mode must be provided:
> 1. Single resource identifier (`id_or_name`).
> 2. Explicit batch list (`items`).
> 3. Query filters (`params` or filter kwargs matching the endpoint's OpenAPI query filters).
>
> Providing more or less than one deletion mode raises a `ValueError`.
>
> **Filter Rule:** `nameContains` and `nameNotEquals` are **mutually exclusive** per Sophos REST API specification and cannot be combined together.
>
> **Filter Whitelist:** Query-filter deletions are validated per endpoint against OpenAPI-supported filters (`nameContains`/`nameNotEquals` by default, `type` on `Network.SERVICES`, `name` on `Waf.PROTECTION_POLICIES`, and `filter` on `IpsecVpn.SITE_TO_SITE_FAILOVER_GROUPS`). Endpoints without query filters in OpenAPI reject filter-mode `delete()`, raising a `ValueError` *before* any request is sent.

#### Parameters

| Parameter | Type | Default | Description |
|---|---|:---:|---|
| `endpoint` | `str` | *Required* | Domain endpoint constant or raw API path. |
| `id_or_name` | `str \| None` | `None` | Resource identifier or name for single resource deletion. |
| `params` | `Mapping[str, Any] \| None` | `None` | Optional query filter parameters dictionary (e.g. `{"nameContains": "Temp_"}`). Validated against endpoint-specific OpenAPI filters (`type` for `Network.SERVICES`, `name` for `Waf.PROTECTION_POLICIES`, `filter` for `IpsecVpn.SITE_TO_SITE_FAILOVER_GROUPS`). |
| `items` | `Sequence[str \| Mapping] \| None` | `None` | List of item strings (names/IDs) or item dictionaries for explicit batch deletion. Automatically chunked per OpenAPI `maxItems` (up to `DELETE_BATCH_SIZE`), or run sequentially via `DELETE /{idOrName}` on endpoints without a batch `/delete` route. |
| `**kwargs` | `Any` | — | Additional query filter keyword arguments validated per endpoint. |

> [!NOTE]
> **Limits, Fallbacks & Constants:**
> - `DELETE_BATCH_SIZE = 50`: Default upper batch size per `POST .../delete` request. Each request is capped at `min(DELETE_BATCH_SIZE, spec_maxItems)` using `DELETE_BATCH_LIMITS` (e.g., `5` for `Monitoring.NETFLOW_COLLECTORS`, `8` for `Network.DNS_REQUEST_ROUTES`, `10` for IPsec site-to-site connections, `16` for RADIUS SSO, `20` for CAs, `100`–`200` for syslog/routing/firewall and `1000` for `Waf.RULES` when `DELETE_BATCH_SIZE` is increased, defaulting to `50` elsewhere).
> - `SINGLE_DELETE_ONLY_ENDPOINTS`: Endpoints lacking `POST .../delete` (`DenialOfService.POLICIES`, `Network.INTERFACES_NETWORK_INTERFACES`, `Authentication.CLIENTS_TRANSPARENT_AUTH_SUITE_COLLECTORS`, `Authentication.CLIENTS_TRANSPARENT_AUTH_SUITE_VPN_SOURCE_NETWORKS`) automatically fall back to sequential `DELETE /{idOrName}` calls in `items` and filter modes.
> - `DELETE_MAX_MATCHES = None`: Optional safety guard threshold (disabled by default). If set (e.g., via `client.DELETE_MAX_MATCHES = 100`), a `ValueError` is raised before deletion if matched items exceed the threshold.

#### Supported Variants

##### Variant A: Single Resource Deletion
```python
# Sends HTTP DELETE /network/addresses/ipv4/Web_Server_01
client.delete(Network.ADDRESSES_IPV4, "Web_Server_01")
print("Host deleted")
```

##### Variant B: Batch Multi-Resource Deletion (Strings or Dictionaries)
Accepts either simple name/ID strings or dictionaries. If more than 50 items are passed, `delete()` automatically splits requests into chunks of up to 50:

```python
# Pass simple string names/IDs:
client.delete(
    Network.ADDRESSES_IPV4,
    items=["Old_Host_1", "Old_Host_2", "Old_Host_3"],
)

# Or pass dictionaries:
client.delete(
    Network.ADDRESSES_IPV4,
    items=[{"name": "Old_Host_1"}, {"name": "Old_Host_2"}],
)
print("Batch delete completed")
```

##### Variant C: Query Filter Deletion (`nameContains`, `nameNotEquals`, and service `type`)
Discovers matching resources on the firewall using auto-pagination and server-side filtering, then executes batch deletion:

```python
# Delete all IPv4 address objects containing "Temp_" in their name
client.delete(Network.ADDRESSES_IPV4, nameContains="Temp_")

# The `type` query filter is defined for Network.SERVICES only.
client.delete(
    Network.SERVICES,
    params={"nameContains": "Legacy_", "type": "tcpOrUdp"},
)
```

##### Variant D: Parameterized Resource Deletion
```python
# Deletes a nested sub-resource using template substitution
client.delete("/logging/log-destinations/syslog-servers/{idOrName}", "syslog-deprecated")
```

#### Client Return Structure
`delete()` returns a client-level normalized result. Single-resource deletion is normalized by the client. Explicit and filter-based batch deletion combine the firewall's per-batch results into one response; the aggregate is not a raw, unchanged Sophos response:

```python
{
    "items": [
        {"item": {"name": "Temp_Host_01"}, "deleted": True},
        {
            "item": {"name": "Temp_Host_02"},
            "error": {"error": "in_use", "message": "Object is referenced by firewall rule #4"},
        },
    ],
    "errors": {"total": 1},
}
```

[↑ Back to Quick Navigation](#quick-navigation) &nbsp;•&nbsp; [↑ Back to Top](#top)

---

<a id="convenience-wrappers"></a>
## ⚡ Convenience Wrappers

Convenience wrappers are high-level, domain-specific Python helpers for recurring administrative tasks. Instead of constructing raw URL strings and nested payloads manually, convenience wrappers provide typed arguments, validation, and intuitive parameter syntax. Under the hood, JSON convenience wrappers (`move`, `test_connection`) delegate through `client.post(...)`, while `upload()` sends `multipart/form-data` directly through `client.request("POST", ...)`.

| Wrapper Method | Direct Wire Route | Purpose | Supported Domains |
|---|---|---|---|
| **`client.move()`** | `POST {endpoint}/move` | Atomic rulebase priority reordering | `Firewall`, `Nat`, `SdWan`, `TlsInspection` |
| **`client.test_connection()`** | `POST {endpoint}/test-connection` | Non-persisting reachability & credential tests | `Authentication`, `ActiveThreatResponse` |
| **`client.upload()`** | `POST {endpoint}` (`multipart/form-data`) | Multipart CSV/TXT file uploads | `SpoofProtection.TRUSTED_MACS_IMPORT` |

---

<a id="5-move"></a>
### 5. `client.move()`

Reposition an ordered rule or route within an SFOS rulebase. SFOS evaluates rules sequentially from top to bottom; `move` allows precise, atomic rule priority reordering.

```python
client.move(endpoint: str, data: MovePayload | Mapping[str, Any]) -> Any
```

> [!NOTE]
> `client.move(endpoint, data)` directly issues an HTTP POST request to `f"{endpoint.rstrip('/')}/move"`.


#### Parameters

| Parameter | Type | Default | Description |
|---|---|:---:|---|
| `endpoint` | `str` | *Required* | Ordered rulebase endpoint constant (see supported list below). |
| `data` | `MovePayload \| Mapping[str, Any]` | *Required* | Move specification dictionary containing rule `name` (or `id` for `TlsInspection.RULES_IPV4`), `position`, and optional `referenceItem`. |

#### Move Payload Fields

| Field | Type | Allowed Values | Description |
|---|---|---|---|
| `name` | `str` | Rule name | The name of the rule/route to move (required for `Firewall`, `Nat`, `SdWan`; optional alternative to `id` on `TlsInspection.RULES_IPV4`). |
| `id` | `str` | UUID | Rule UUID (supported on `TlsInspection.RULES_IPV4` as an alternative to `name`). |
| `position` | `str` | `"top"`, `"bottom"`, `"before"`, `"after"` | New position target. |
| `referenceItem` | `dict` | `{"name": "<rule-name>"}` (or `{"id": "<uuid>"}` on `TlsInspection.RULES_IPV4`) | Anchor rule reference (required when `position` is `"before"` or `"after"`; omitted for `"top"` or `"bottom"`). |

#### Supported Rulebase Endpoints

| Domain | Supported Endpoints |
|---|---|
| **Firewall** | `Firewall.RULES_IPV4`, `Firewall.RULES_IPV6` |
| **NAT** | `Nat.RULES_IPV4`, `Nat.RULES_IPV6` |
| **SD-WAN** | `SdWan.ROUTES_IPV4`, `SdWan.ROUTES_IPV6` |
| **TLS Inspection** | `TlsInspection.RULES_IPV4` |

#### Supported Variants

##### Variant A: Move to Boundary (`"top"` or `"bottom"`)
```python
# Move urgent high-priority rule to the top
client.move(
    Firewall.RULES_IPV4,
    {
        "name": "rule-block-malware",
        "position": "top",
    },
)

# Move default catch-all rule to the bottom
client.move(
    Firewall.RULES_IPV4,
    {
        "name": "rule-default-drop",
        "position": "bottom",
    },
)
```

##### Variant B: Move Relative to Another Rule (`"before"` or `"after"`)
```python
# Place new rule immediately ahead of an existing rule
client.move(
    Firewall.RULES_IPV4,
    {
        "name": "rule-web-traffic",
        "position": "before",
        "referenceItem": {"name": "rule-general-outbound"},
    },
)
```

[↑ Back to Quick Navigation](#quick-navigation) &nbsp;•&nbsp; [↑ Back to Top](#top)

---

<a id="6-test_connection"></a>
### 6. `client.test_connection()`

Execute an on-demand connectivity and credential verification test against an external authentication server, SMS gateway, or third-party threat feed.

```python
client.test_connection(
    endpoint: str,
    data: Mapping[str, Any] | None = None,
    *,
    params: Mapping[str, Any] | None = None,
) -> Any
```

> [!NOTE]
> `client.test_connection(endpoint, data=data, params=params)` directly issues an HTTP POST request to `f"{endpoint.rstrip('/')}/test-connection"`.

#### Parameters

| Parameter | Type | Default | Description |
|---|---|:---:|---|
| `endpoint` | `str` | *Required* | Server or service endpoint constant (see supported list below). |
| `data` | `Mapping[str, Any] \| None` | `None` | Optional server parameters (e.g. host, port, credentials). |
| `params` | `Mapping[str, Any] \| None` | `None` | Optional query parameters. |

#### Supported Service Endpoints

| Domain | Supported Endpoints | Description |
|---|---|---|
| **Active Directory** | `Authentication.SERVERS_ACTIVE_DIRECTORY` | Test Active Directory domain controller authentication & LDAP bind |
| **LDAP** | `Authentication.SERVERS_LDAP` | Test OpenLDAP / directory server connection and search base |
| **RADIUS** | `Authentication.SERVERS_RADIUS` | Test RADIUS server port reachability and shared secret |
| **TACACS+** | `Authentication.SERVERS_TACACS` | Test TACACS+ server connection and admin authorization |
| **Generic IdP SSO** | `Authentication.SERVERS_GENERIC_IDP_SSO` | Test SAML / OIDC identity provider token endpoint |
| **SMS Gateway** | `Authentication.GUEST_USER_SETTINGS_SMS_GATEWAYS` | Test guest user OTP SMS delivery gateway |
| **Threat Feed** | `ActiveThreatResponse.THIRDPARTY_THREAT_FEEDS` | Test third-party threat feed URL reachability and format |

#### Example Usage

```python
# Test connection to an Active Directory domain controller
result = client.test_connection(
    Authentication.SERVERS_ACTIVE_DIRECTORY,
    data={
        "name": "CORP_AD",
        "serverAddress": {"ipv4Address": "10.0.1.10"},
        "connectionSecurity": "none",
        "port": 389,
        "netBIOSDomain": "CORP",
        "adminUsername": "ad_bind_user",
        "password": "example-password",
        "domainName": "corp.local",
        "searchQueries": ["dc=corp,dc=local"],
    },
)
print("AD Test Result:", result)

# Test connection to an LDAP server
result = client.test_connection(
    Authentication.SERVERS_LDAP,
    data={
        "name": "CORP_LDAP",
        "serverAddress": {"ipv4Address": "10.0.2.20"},
        "version": "3",
        "connectionSecurity": "ssl",
        "port": 636,
        "anonymousLogin": True,
        "authenticationAttribute": "uid",
        "userMapping": {"displayName": "displayName", "email": "mail"},
        "baseDN": "OU=Users,DC=corp,DC=local",
    },
)
```

[↑ Back to Quick Navigation](#quick-navigation) &nbsp;•&nbsp; [↑ Back to Top](#top)

---

<a id="6b-upload"></a>
### 6b. `client.upload()`

Upload a local file, binary stream, or raw bytes using `multipart/form-data` (for example `SpoofProtection.TRUSTED_MACS_IMPORT`).

```python
client.upload(
    endpoint: str,
    file: str | PathLike[str] | IO[bytes] | bytes,
    *,
    field_name: str = "file",
    filename: str | None = None,
    content_type: str | None = None,
    id_or_name: str | None = None,
    params: Mapping[str, Any] | None = None,
    form_data: Mapping[str, Any] | None = None,
) -> Any
```

```python
from sfos_api import SpoofProtection

result = client.upload(SpoofProtection.TRUSTED_MACS_IMPORT, "trusted_macs.csv")
print(f"Imported {result['summary']['imported']} / {result['summary']['total']} MACs")
```

[↑ Back to Quick Navigation](#quick-navigation) &nbsp;•&nbsp; [↑ Back to Top](#top)

---

<a id="low-level-lifecycle-methods"></a>
## 🔌 Low-Level Transport & Session Lifecycle

Methods for direct HTTP protocol interaction, custom header injection, unmodeled endpoint execution, and explicit socket disposal.

<a id="7-request"></a>
### 7. `client.request()`

Send a raw HTTP request directly to the firewall. Used for endpoints not covered by higher-level methods or for custom HTTP debugging.

```python
client.request(
    method: str,
    endpoint: str,
    *,
    id_or_name: str | None = None,
    params: Mapping[str, Any] | None = None,
    json: Any = None,
    data: Mapping[str, Any] | None = None,
    files: Any = None,
    headers: Mapping[str, str] | None = None,
) -> Any
```

#### Features:
- Automatically prefixes the firewall base URL (`https://{host}:{port}/api/firewall-config/v1/`).
- Resolves optional `id_or_name` placeholders or appends `/{id_or_name}`.
- Strips `None` values from `params`.
- Handles `204 No Content` gracefully by returning `None`.
- Parses JSON responses automatically (falling back to raw text on invalid JSON or non-JSON content).
- Evaluates HTTP response codes and raises appropriate `SFOSApiError` subclasses.

#### Supported Variants

##### Variant A: Low-Level GET with Custom Headers
```python
settings = client.request(
    "GET",
    "/administration/system-settings",
    headers={"X-Custom-Tracking": "audit-run-42"},
)
```

##### Variant B: Direct Custom POST / PUT
```python
raw_resp = client.request(
    "POST",
    "/network/custom-endpoint",
    json={"setting": True},
)
```

[↑ Back to Quick Navigation](#quick-navigation) &nbsp;•&nbsp; [↑ Back to Top](#top)

---

<a id="8-close"></a>
### 8. `client.close()`

Explicitly close the underlying `httpx.Client` connection pool.

```python
client = SFOSClient("192.168.1.1", "your-api-key", verify_ssl=True)
try:
    data = client.get(Network.ZONES)
finally:
    client.close()
```

[↑ Back to Quick Navigation](#quick-navigation) &nbsp;•&nbsp; [↑ Back to Top](#top)

---

<a id="sfos-rest-client"></a>
## 🧩 Optional REST/CRUD Client (`SFOSRestClient`)

`SFOSRestClient` is an optional subclass of `SFOSClient` (`isinstance(client, SFOSClient)` is `True`) that provides **resource-scoped** CRUD aliases (`create`, `read`, `update`, plus inherited `delete`) alongside the mirrored **field/item-scoped** helpers (`create_fields`, `update_fields`, `delete_fields`) and every native HTTP method (`get`, `post`, `patch`, `delete`, `upload`, `move`, `test_connection`) on the same instance.

It uses the exact same constructor parameters, INI `config_path` / `profile` loading, and context-manager lifecycle as `SFOSClient`.

### HTTP ↔ REST Method Mapping

| Scope | `SFOSRestClient` Method | Underlying `SFOSClient` Method | Behavior |
|---|---|---|---|
| **Resource-Scoped** | `create(...)` | `post(...)` | Create a whole resource or invoke an action (`POST`) |
| **Resource-Scoped** | `read(...)` | `get(...)` | Read a single resource or auto-paginated collection (`GET`) |
| **Resource-Scoped** | `update(...)` | `patch(...)` | Raw RFC 7396 merge patch (`PATCH`; replaces lists & `oneOf` `"any"` blocks) |
| **Resource-Scoped** | `delete(...)` *(inherited)* | `delete(...)` | Delete whole firewall resource(s) (`DELETE` / `POST .../delete`) |
| **Field/Item-Scoped** | `create_fields(...)` *(inherited)* | `create_fields(...)` | Add-only: fill missing/`None` fields and append unseen list items without overwriting existing non-`None` values (`GET` → `PATCH`) |
| **Field/Item-Scoped** | `update_fields(...)` *(inherited)* | `update_fields(...)` | Update/add fields and append/merge list items inside a resource; unlisted/siblings untouched (`GET` → `PATCH`) |
| **Field/Item-Scoped** | `delete_fields(...)` *(inherited)* | `delete_fields(...)` | Clear leaf fields (`None`) and detach matching list items via `PATCH` (never sends `DELETE`; rejects protected top-level keys) |

### Field Presence Matrix

See [Section 3b — Field Presence Matrix](#3b-patch-compare-helpers) for the complete `present` / `missing` / `not listed` behavior table shared identically across `SFOSClient` and `SFOSRestClient`.

### Mixed HTTP + REST Example

```python
from sfos_api import Firewall, Network, SFOSRestClient

with SFOSRestClient("192.168.1.1", "your-api-key") as client:
    # Resource-scoped calls: mix get()/read(), post()/create(), patch()/update() freely
    zones = client.get(Network.ZONES)
    rules = client.read(Firewall.RULES_IPV4)

    client.create(Network.ADDRESS_GROUPS_IPV4, {"name": "web-grp", "ipv4Addresses": [{"name": "Host_A"}]})
    client.update(Network.ADDRESS_GROUPS_IPV4, "web-grp", data={"description": "Web servers"})

    # Field/item-scoped calls (GET -> minimal PATCH; siblings untouched, never HTTP DELETE)
    client.update_fields(
        Network.ADDRESS_GROUPS_IPV4,
        "web-grp",
        data={"description": "Prod web servers", "ipv4Addresses": [{"name": "Host_B"}]},
    )
    client.delete_fields(
        Network.ADDRESS_GROUPS_IPV4,
        "web-grp",
        data={"ipv4Addresses": [{"name": "Host_A"}]},  # Detaches Host_A from group; Host_A still exists
    )

    # Resource-scoped delete destroys the group object itself
    client.delete(Network.ADDRESS_GROUPS_IPV4, "web-grp")
```

[↑ Back to Quick Navigation](#quick-navigation) &nbsp;•&nbsp; [↑ Back to Top](#top)

---

<a id="types-and-constants"></a>
## 📐 Types, Constants & Error Helpers

### Client & Batch Delete Constants

| Constant | Value | Description |
|---|---|---|
| `DEFAULT_MAX_RETRIES` | `5` | Default maximum retry attempts for transient read (`GET`) responses. |
| `DEFAULT_MAX_PAGINATION_PAGES` | `1000` | Default safety cap (`SFOSClient.MAX_PAGINATION_PAGES`) on cursor and numbered pagination pages. |
| `RETRY_STATUSES` | `(429, 502, 503, 504)` | HTTP status codes automatically retried on idempotent read requests. |
| `DELETE_BATCH_SIZE` | `50` | Default upper batch size per `POST .../delete` request (capped by endpoint `DELETE_BATCH_LIMITS`). |
| `DELETE_MAX_MATCHES` | `None` | Optional safety threshold (disabled by default); when set to an `int`, raises `ValueError` if matched items exceed the threshold. |

### Payload & Response TypedDicts

| Symbol | Kind | Description |
|---|---|---|
| `MovePosition` | `Literal["top", "bottom", "before", "after"]` | Allowed target positions for `client.move()`. |
| `MovePayload` | `TypedDict` | Payload accepted by `client.move()` (`position`, optional `name`, `id`, `referenceItem`). |
| `PagesInfo` | `TypedDict` | Pagination metadata (`current`, `size`, `maxSize`, `total`, `items`, `fromKey`, `nextKey`). |
| `PagedResponse` | `TypedDict` | Standard SFOS collection response (`items`, optional `pages: PagesInfo`). |
| `DeleteErrorSummary` | `TypedDict` | Error count summary (`total: int`) in batch delete responses. |
| `BatchDeleteItemResult` | `TypedDict` | Per-item outcome (`item`, optional `deleted`, optional `error`) in batch delete responses. |
| `BatchDeleteResponse` | `TypedDict` | Aggregated response returned by `client.delete()` (`items`, `errors`). |
| `ImportSummary` | `TypedDict` | Aggregate counters (`total`, `imported`, `errors`) returned by Trusted MAC import. |
| `ImportTrustedMacsResponse` | `TypedDict` | Response returned by `SpoofProtection.TRUSTED_MACS_IMPORT` (`summary`, `items`). |

### Error Parsing Helpers

| Helper / Type | Signature | Description |
|---|---|---|
| `SFOSApiErrorInfo` | `dataclass(frozen=True, slots=True)` | Immutable structured error summary (`message`, `error`, `code`, `status_code`, `resource_id`, `details`) with `.to_dict()`. |
| `parse_error` | `(target: Any) -> SFOSApiErrorInfo` | Convert an exception, error dictionary, batch response, or string into a normalized `SFOSApiErrorInfo`. |
| `parse_errors` | `(target: Any) -> list[SFOSApiErrorInfo]` | Extract all `SFOSApiErrorInfo` entries from a batch response, sequence, or exception. |

[↑ Back to Quick Navigation](#quick-navigation) &nbsp;•&nbsp; [↑ Back to Top](#top)

---

<a id="exception-hierarchy"></a>
## 🚨 Exception Hierarchy

All errors raised by `SFOSClient` derive from `SFOSApiError`. For a full practical walkthrough and runnable notebook, see the [Error Handling Guide](./error_handling.md) and [examples/error_handling.ipynb](../examples/error_handling.ipynb).

```text
SFOSApiError
 ├── BadRequestError            (HTTP 400)
 ├── AuthenticationError        (HTTP 401)
 ├── AuthorizationError         (HTTP 403)
 ├── NotFoundError              (HTTP 404)
 ├── ConflictError              (HTTP 409)
 ├── UnprocessableEntityError   (HTTP 422)
 ├── RateLimitError             (HTTP 429; exposes retry_after)
 ├── SFOSConnectionError        (HTTP transport / connection failure)
 ├── SFOSTimeoutError           (Connect / read / write timeout)
 └── InternalServerError        (HTTP 500+)
      ├── UnexpectedError       (HTTP 500 subtype)
      ├── BadGatewayError       (HTTP 502)
      ├── ServiceUnavailableError (HTTP 503)
      └── GatewayTimeoutError   (HTTP 504)
```

### Exception Attributes

Every `SFOSApiError` instance exposes structured attributes extracted directly from the firewall's error payload:

| Attribute | Type | Description |
|---|---|---|
| `e.message` | `str` | Human-readable error description. |
| `e.status_code` | `int \| None` | HTTP response status code (e.g. `404`, `409`). |
| `e.code` | `str \| int \| None` | SFOS-specific internal error code returned by the firewall. |
| `e.error` | `str \| None` | Short error identifier or category from firewall response. |
| `e.response_body` | `Any` | Full decoded JSON response body (or raw text) for deep debugging. |
| `e.request_url` | `str \| None` | URL associated with the failed request, if available. |
| `e.error_info` | `SFOSApiErrorInfo` | Standardized immutable error summary (`parse_error(e)`). |
| `e.retry_after` | `float \| None` | Parsed `Retry-After` seconds from numeric or RFC 9110 HTTP-date headers (available on `RateLimitError`). |

Unified helpers `parse_error(target)` and `parse_errors(target)` convert raised `SFOSApiError` exceptions, direct error dictionaries, or `client.delete()` / `POST .../delete` batch responses into `SFOSApiErrorInfo` instances.

### HTTP Status Code & Transport Mapping Table

| Status Code / Condition | Exception Class | Typical Cause |
|---|---|---|
| **`400`** | `BadRequestError` | Invalid JSON syntax, missing required fields, or value schema validation failure. |
| **`401`** | `AuthenticationError` | Missing, expired, or invalid API key. |
| **`403`** | `AuthorizationError` | API key lacks administrator permissions for the requested domain. |
| **`404`** | `NotFoundError` | The requested host, rule, or sub-resource does not exist on the firewall. |
| **`409`** | `ConflictError` | Resource with the same name already exists or is referenced by an active policy. |
| **`422`** | `UnprocessableEntityError` | Request payload is syntactically valid JSON but fails semantic validation. |
| **`429`** | `RateLimitError` | Too many requests / rate limit exceeded (`retry_after` populated from `Retry-After`). |
| **`500`** | `InternalServerError` | Firewall internal server error (`UnexpectedError` is available as a backwards-compatible subclass of `InternalServerError`). |
| **`502`** | `BadGatewayError` | Upstream gateway / proxy failure (`InternalServerError` subclass). |
| **`503`** | `ServiceUnavailableError` | Firewall service temporarily unavailable (`InternalServerError` subclass). |
| **`504`** | `GatewayTimeoutError` | Upstream gateway timeout (`InternalServerError` subclass). |
| **Other `5xx`** | `InternalServerError` | Any unmapped HTTP `5xx` server error. |
| **Network error** | `SFOSConnectionError` | Underlying `httpx` connection/transport error (TLS failure, refused connection, DNS). |
| **Timeout** | `SFOSTimeoutError` | Underlying `httpx` connect, read, or write timeout. |

### Recommended Error Handling Pattern

```python
from sfos_api import (
    BadRequestError,
    ConflictError,
    NotFoundError,
    SFOSApiError,
    SFOSClient,
    Network,
)

with SFOSClient("192.168.1.1", "api-key", verify_ssl=True) as client:
    try:
        client.post(
            Network.ADDRESSES_IPV4,
            {
                "name": "Branch_Gateway",
                "ipv4Address": "10.0.0.1",
                "type": "ipv4Address",
            },
        )
    except ConflictError as e:
        print(f"⚠️ Resource already exists (Code: {e.code}): {e}")
        # Graceful fallback: update existing resource instead
        client.patch(Network.ADDRESSES_IPV4, "Branch_Gateway", data={"ipv4Address": "10.0.0.1"})
    except BadRequestError as e:
        print(f"❌ Invalid parameters: {e}")
        print("Firewall response:", e.response_body)
    except NotFoundError as e:
        print(f"❌ Target not found: {e}")
    except SFOSApiError as e:
        print(f"❌ General SFOS API error [HTTP {e.status_code}]: {e}")
```

### Handling Auth, Rate Limits, and Transport Errors

```python
import time

from sfos_api import (
    AuthenticationError,
    AuthorizationError,
    Network,
    RateLimitError,
    SFOSClient,
    SFOSConnectionError,
    SFOSTimeoutError,
)

with SFOSClient("192.168.1.1", "api-key", verify_ssl=True) as client:
    try:
        client.post(Network.ADDRESSES_IPV4, {"name": "App_Host", "type": "ipv4Address", "ipv4Address": "10.0.1.25"})
    except (AuthenticationError, AuthorizationError) as e:
        print(f"❌ Auth/permission error [HTTP {e.status_code}]: {e.message}")
    except RateLimitError as e:
        wait = e.retry_after if e.retry_after is not None else 5.0
        print(f"⏳ Rate limited; retry after {wait}s")
        time.sleep(wait)
    except SFOSTimeoutError as e:
        print(f"⏱️ Request timed out: {e.message}")
    except SFOSConnectionError as e:
        print(f"🔌 Connection/TLS error: {e.message}")
```

### Unified Error Parsing & Batch `delete()` Partial Failures

```python
from sfos_api import Network, SFOSApiError, SFOSClient, parse_error, parse_errors

with SFOSClient("192.168.1.1", "api-key", verify_ssl=True) as client:
    # 1. Single raised exception -> SFOSApiErrorInfo
    try:
        client.get(Network.ADDRESSES_IPV4, "Missing_Host")
    except SFOSApiError as e:
        info = parse_error(e)  # equivalent to e.error_info
        print(info)  # [HTTP 404] ...
        print(info.to_dict())

    # 2. Batch delete() returns partial failures inside the response dict instead of raising
    del_res = client.delete(Network.ADDRESSES_IPV4, items=["Host_In_Use", "Temp_Host"])
    for err in parse_errors(del_res):
        print(f"❌ Could not delete '{err.resource_id}': {err.message}")
```

> [!NOTE]
> Client-side pre-flight checks (such as missing `config_path` raising `FileNotFoundError`, invalid `host`/`delete()`/query-filter/guardrail arguments raising `ValueError`, or non-object `GET` responses in `update_fields()` / `delete_fields()` raising `TypeError`) raise standard Python exceptions rather than `SFOSApiError`. See [Error Handling Guide](./error_handling.md#4-pre-flight-client-exceptions-valueerror-typeerror-filenotfounderror).

[↑ Back to Quick Navigation](#quick-navigation) &nbsp;•&nbsp; [↑ Back to Top](#top)
