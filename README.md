# Firewall API - Sophos Firewall OS REST API Client

[![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](./LICENSE)
[![Development Status: Beta 0.9.5](https://img.shields.io/badge/Status-Beta%200.9.5-orange.svg)](https://pypi.org/project/sfos-api/)
[![Code Style: Ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)](https://github.com/astral-sh/ruff)

A Python 3.12+ client for Sophos Firewall OS (SFOS) REST API using domain-grouped `StrEnum` classes.

**Beta 0.9.5 API:** Endpoint definitions and documentation are checked against the official Sophos Firewall Configuration OpenAPI specification (excluded from this repository; see the [Sophos Firewall API Reference](https://docs.sophos.com/nsg/sophos-firewall/rest-api/index.html)). Its metadata lists [Sophos Firewall APIs](https://developer.sophos.com) as the contact and identifies the document as OpenAPI 3.0.0 and API version 1.0.0. This repository does not record the upstream revision or retrieval date, so the file should not be assumed to be the latest release. Available operations may vary by firewall firmware.

---

## 🌟 Key Architecture & Features

`sfos_api` offers a lightweight architecture designed for developers who want IDE auto-completion and type safety without the overhead of heavy metadata classes.

| Feature | Firewall API (`sfos-api`) |
|---|---|
| **Architecture** | **Domain `StrEnum` classes** |
| **Endpoint Registry** | **27 Domain Classes** (`Network.*`, `Firewall.*`, `Nat.*`, etc.) |
| **Endpoint Types** | **Native `str` singletons via `StrEnum`** |
| **Runtime Overhead** | **Zero runtime overhead (strings)** |
| **IDE Autocomplete** | **Organized by domain: type `Firewall.` or `Network.`** |
| **JSON Serialization** | **Directly serializable as `str`** |
| **Core CRUD & Actions** | **`post` (resources & actions), `get`, `patch`, `delete`** (resource-scoped) |
| **Field/Item-Scoped Edits** | **`create_fields`, `update_fields`, `delete_fields`** (`GET` → `PATCH` inside a resource; preserves siblings, never `DELETE`) |
| **Optional REST Client** | **`SFOSRestClient`** (`create`, `read`, `update`, `delete`, plus inherited `create_fields`, `update_fields`, `delete_fields`) |
| **Convenience Wrappers** | **`upload` (multipart file upload), `move` (rule priority), `test_connection` (service diagnostics)** |
| **Low-Level & Lifecycle** | **`request` (custom HTTP), `close` (session teardown)** |
| **Auto-Pagination** | **Transparent multi-page fetch** |
| **Transport Resilience** | **Configurable bounded retries for transient `429` and `502`/`503`/`504` read responses** |


---

## 📦 Installation

```bash
pip install sfos-api
```

Or install in editable mode for local development:

```bash
git clone https://github.com/Mitko-n/sfos-api.git
cd sfos-api
pip install -e .
```

---

## 🚀 Quick Start

```python
from sfos_api import SFOSClient, Network, Firewall, Authentication

# Initialize client
with SFOSClient("192.168.1.1", "your-api-key") as client:
    # --- 1. Core CRUD Operations ---
    # Read zones (auto-paginated)
    zones = client.get(Network.ZONES)
    print(f"Total zones: {len(zones['items'])}")

    # Read firewall rules (custom page size)
    rules = client.get(Firewall.RULES_IPV4, pageSize=25)

    # Create a new host
    client.post(
        Network.ADDRESSES_IPV4,
        {"name": "Branch_Router", "ipv4Address": "10.200.1.1", "type": "ipv4Address"},
    )

    # Update host description (RFC 7396 JSON Merge Patch)
    client.patch(Network.ADDRESSES_IPV4, "Branch_Router", data={"description": "Primary edge gateway"})

    # --- 2. Convenience Wrappers (Rule Reordering & Service Testing) ---
    # Move a firewall rule to the top of the rulebase
    client.move(Firewall.RULES_IPV4, {"name": "Allow_Outbound", "position": "top"})

    # Test LDAP server connectivity and credentials
    client.test_connection(
        Authentication.SERVERS_LDAP,
        data={
            "name": "Corporate_LDAP",
            "serverAddress": {"ipv4Address": "10.0.10.5"},
            "version": "3",
            "connectionSecurity": "none",
            "port": 389,
            "anonymousLogin": True,
            "authenticationAttribute": "uid",
            "userMapping": {"displayName": "displayName", "email": "mail"},
            "baseDN": "OU=Users,DC=example,DC=com",
        },
    )

    # --- 3. Field/Item-Scoped Compare & Modify (GET -> minimal PATCH; siblings untouched) ---
    # Add-only: fills missing/None fields and appends unseen list items without overwriting existing values
    client.create_fields(
        Firewall.RULES_IPV4,
        "Allow_Outbound",
        data={"schedule": {"name": "WorkHours"}, "servicesOrGroups": {"services": [{"name": "DNS"}]}},
    )
    # Merge/update: updates present fields, adds missing/None fields, and merges/appends list items
    client.update_fields(
        Firewall.RULES_IPV4,
        "Allow_Outbound",
        data={"description": "Updated outbound rule"},
    )

    # --- 4. Resource Cleanup (Resource-Scoped Delete) ---
    client.delete(Network.ADDRESSES_IPV4, "Branch_Router")
```

### Optional REST/CRUD Style (`SFOSRestClient`)

If you prefer resource-scoped `create`/`read`/`update`/`delete` alongside the mirrored field/item-scoped helpers (`create_fields`, `update_fields`, `delete_fields` — all `GET` → `PATCH`, never HTTP `DELETE`) and native HTTP verbs on the same instance, use `SFOSRestClient` (an optional subclass of `SFOSClient`):

```python
from sfos_api import Network, SFOSRestClient

with SFOSRestClient("192.168.1.1", "your-api-key") as client:
    zones = client.read(Network.ZONES)  # same as client.get(Network.ZONES)
    client.create(Network.ADDRESS_GROUPS_IPV4, {"name": "Web_Tier", "ipv4Addresses": [{"name": "Web_1"}]})

    # Field/item-scoped (GET -> minimal PATCH): add-only, merge/update, or detach without deleting objects
    client.create_fields(
        Network.ADDRESS_GROUPS_IPV4,
        "Web_Tier",
        data={"description": "Default desc", "ipv4Addresses": [{"name": "Web_2"}]},
    )
    client.update_fields(Network.ADDRESS_GROUPS_IPV4, "Web_Tier", data={"description": "Updated desc"})
    client.delete_fields(Network.ADDRESS_GROUPS_IPV4, "Web_Tier", data={"ipv4Addresses": [{"name": "Web_1"}]})

    # Resource-scoped delete: destroys the Web_Tier group itself
    client.delete(Network.ADDRESS_GROUPS_IPV4, "Web_Tier")
```

---

## 📚 Domain StrEnum Organization

All 187 endpoint constants are grouped into 27 domain classes:

| Domain Class | Description | Example Endpoints |
|---|---|---|
| `Network` | Interfaces, IP addresses, zones, DNS, DHCP | `Network.ZONES`, `Network.ADDRESSES_IPV4`, `Network.INTERFACES_NETWORK_INTERFACES` |
| `Firewall` | IPv4 & IPv6 firewall rules and policy ordering | `Firewall.RULES_IPV4`, `Firewall.RULES_IPV6` |
| `Nat` | Source and destination NAT rules | `Nat.RULES_IPV4`, `Nat.RULES_IPV6` |
| `Authentication` | Users, groups, AD, LDAP, RADIUS, MFA | `Authentication.SERVERS_ACTIVE_DIRECTORY`, `Authentication.SERVERS_LDAP` |
| `Routing` | Static unicast/multicast routes, WAN gateways | `Routing.STATIC_UNICAST_ROUTES_IPV4`, `Routing.GATEWAYS_WAN_IPV4` |
| `SdWan` | Policy-based SD-WAN routing paths | `SdWan.ROUTES_IPV4`, `SdWan.ROUTES_IPV6` |
| `TlsInspection` | SSL/TLS decryption and inspection rules | `TlsInspection.RULES_IPV4`, `TlsInspection.DECRYPTION_PROFILES` |
| `System` | Backups, firmware, hotfixes, pattern updates | `System.BACKUP_SETTINGS`, `System.SECURITY_UPDATES` |
| ... and other domains | IPS, WAF, Wireless, VPN, DoS, Malware | See [Endpoints Reference](./docs/endpoints_reference.md) |

---

## 📖 Documentation Index

- [**Documentation Hub**](./docs/README.md) — Central documentation index for all guides and references.
- [**Getting Started**](./docs/getting_started.md) — Installation, API key setup, first `SFOSClient` script, and `SFOSRestClient` overview.
- [**API Reference**](./docs/api_reference.md) — Comprehensive technical reference: resource-scoped CRUD (`get`, `post`, `patch`, `delete`), field/item-scoped helpers (`create_fields`, `update_fields`, `delete_fields`), optional `SFOSRestClient` (`create`, `read`, `update`), convenience wrappers (`upload`, `move`, `test_connection`), low-level transport (`request`, `close`), types, and exceptions.
- [**Error Handling Guide**](./docs/error_handling.md) — Practical patterns for `SFOSApiError` subclasses, `parse_error`/`parse_errors`, batch `delete()` partial failures, and pre-flight validation errors.
- [**Endpoints Reference**](./docs/endpoints_reference.md) — Complete catalog of all 27 domains and 187 endpoint constants.
- [**Architecture & UML Specification**](./docs/architecture.md) — System architecture, Class, Use Case, Sequence, Activity, and State UML diagrams with Mermaid.
- [**Examples**](./examples/README.md) — Setup, safety notes, and OpenAPI cross-references for the sample scripts and notebooks.

---

## 🧪 Running Tests & Code Quality

```bash
# Run unit tests
pytest tests/ -v

# Lint, format & type check
ruff check .
ruff format --check .
pyright
```

---

## 📄 License & Legal Notice

This project (`src/sfos_api/`, `tests/`, `examples/`, `scripts/`, `README.md`, and `docs/`) is licensed under the MIT License — see [LICENSE](./LICENSE) and [NOTICE](./NOTICE) for full details.

- **Third-Party API Specification**: Third-party Sophos Firewall API specifications from the [Sophos Firewall API Reference](https://docs.sophos.com/nsg/sophos-firewall/rest-api/index.html) remain the property of **Sophos Ltd.**, are excluded from this repository and built Python wheels, and are not covered by the MIT License.
- **Trademarks & Non-Affiliation**: `sfos-api` is an independent, unofficial client library and is not affiliated with, endorsed by, or supported by Sophos Ltd. *Sophos* and *Sophos Firewall* are trademarks of Sophos Ltd.
