# Firewall API - Getting Started

[![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](../LICENSE)
[![Development Status: Beta 0.9.5](https://img.shields.io/badge/Status-Beta%200.9.5-orange.svg)](https://pypi.org/project/sfos-api/)
[![Code Style: Ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)](https://github.com/astral-sh/ruff)

Get up and running with **`sfos-api`** in minutes.

---

## 📦 Installation

Requires Python 3.12 or newer:

```bash
pip install sfos-api
```

Or install in editable mode from the repository:

```bash
pip install -e .
```

To also run the example notebooks with formatted output:

```bash
pip install -e ".[examples]"
```

---

## 🔐 SFOS API Key Setup

1. Sign in to Sophos Firewall WebAdmin (`https://<firewall-host>:4444`).
2. Navigate to **Administration > API** (or **Backup & firmware > API** depending on firmware).
3. Enable REST API access and generate an API key for an administrator profile with the required permissions.
4. Pass the firewall hostname/IP (without `https://`) and API key to `SFOSClient` — `port` defaults to `4444`, and `verify_ssl` defaults to `False` (set `verify_ssl=True` or a CA bundle path in production), or load your settings from `.credentials/config.ini` via `config_path=`.

---

## ⚙️ INI Configuration (`config.ini`)

Copy [.credentials/config.ini.example](../.credentials/config.ini.example) to `.credentials/config.ini` and populate your profile:

```ini
# Place comments on their own lines (Python configparser does not strip inline '#')
[firewall]
host = 192.168.1.1
api_key = your_sfos_api_key
port = 4444
verify_ssl = false
timeout = 30.0
max_retries = 5
```

Explicit keyword arguments passed to `SFOSClient(...)` override INI values, and INI values override defaults (`port=4444`, `verify_ssl=False`, `timeout=30.0`, `max_retries=5`). See [API Reference — INI Configuration](./api_reference.md#ini-configuration-file) for all supported keys and accepted `verify_ssl` values.

---

## 🚀 First Script

```python
from sfos_api import SFOSClient, Network, Firewall, ConflictError, SFOSApiError

# Or load credentials from INI: SFOSClient(config_path=".credentials/config.ini", profile="firewall")
with SFOSClient("192.168.1.1", "your-api-key", port=4444, verify_ssl=True) as client:
    # 1. Read all zones (auto-paginated)
    zones = client.get(Network.ZONES)
    print(f"Total zones: {len(zones['items'])}")

    # 2. Create an IPv4 host object (with idempotent ConflictError fallback)
    try:
        client.post(
            Network.ADDRESSES_IPV4,
            {"name": "Branch_Router", "ipv4Address": "10.200.1.1", "type": "ipv4Address"},
        )
    except ConflictError:
        # Update existing object if it already exists
        client.patch(
            Network.ADDRESSES_IPV4,
            "Branch_Router",
            data={"description": "Primary edge gateway"},
        )
    except SFOSApiError as e:
        print(f"API error [HTTP {e.status_code}]: {e.message}")

    # 3. Field/item-scoped update (GET -> compare -> minimal PATCH; preserves siblings)
    client.update_fields(
        Firewall.RULES_IPV4,
        "allow-web",
        data={"servicesOrGroups": {"services": [{"name": "DNS"}]}},
    )

    # 4. Read firewall rules with custom page size
    rules = client.get(Firewall.RULES_IPV4, pageSize=25)
    print(f"Rules fetched: {len(rules['items'])}")

    # 5. Delete the test host object
    client.delete(Network.ADDRESSES_IPV4, "Branch_Router")
```

> [!TIP]
> `verify_ssl` defaults to `False` for self-signed lab certificates; pass `verify_ssl=True` or a CA bundle path (`verify_ssl="/path/to/ca.pem"`) in production.

Read requests retry up to 5 times by default for `429`, `502`, `503`, and `504` responses, with `Retry-After` respected when provided. Set `max_retries=0` to disable retries or raise/lower the limit explicitly. Mutating requests are not automatically retried to avoid accidentally repeating configuration changes.

---

## 🧩 Optional REST/CRUD Client (`SFOSRestClient`)

Prefer resource-scoped names (`create`, `read`, `update`, `delete`) alongside the mirrored field/item-scoped helpers (`create_fields`, `update_fields`, `delete_fields` — all `GET` → `PATCH`, never HTTP `DELETE`) and native HTTP verbs (`get`, `post`, `patch`) on one client? Use `SFOSRestClient`, a direct subclass of `SFOSClient`:

```python
from sfos_api import Network, SFOSRestClient

with SFOSRestClient("192.168.1.1", "your-api-key", port=4444, verify_ssl=True) as client:
    # Mix read()/get() and create()/post() comfortably on one client
    zones = client.read(Network.ZONES)
    client.create(Network.ADDRESS_GROUPS_IPV4, {"name": "Web_Tier", "ipv4Addresses": [{"name": "Web_1"}]})

    # Field/item-scoped operations via PATCH (inherited from SFOSClient; siblings untouched)
    client.create_fields(
        Network.ADDRESS_GROUPS_IPV4,
        "Web_Tier",
        data={"description": "Default web servers", "ipv4Addresses": [{"name": "Web_2"}]},
    )
    client.update_fields(
        Network.ADDRESS_GROUPS_IPV4,
        "Web_Tier",
        data={"description": "Web servers"},
    )
    client.delete_fields(
        Network.ADDRESS_GROUPS_IPV4,
        "Web_Tier",
        data={"ipv4Addresses": [{"name": "Web_1"}]},  # Detaches Web_1 from group only
    )

    # Resource-scoped delete destroys the Web_Tier group itself
    client.delete(Network.ADDRESS_GROUPS_IPV4, "Web_Tier")
```

See the [API Reference](./api_reference.md#sfos-rest-client) for the full HTTP ↔ REST method table and Field Presence Matrix.

---

## 📚 Next Steps

- **[Docs Hub](./README.md)**: Full documentation index
- **[API Reference](./api_reference.md)**: Detailed `get`, `post`, `patch`, `delete` (resource-scoped), `create_fields`/`update_fields`/`delete_fields` (field/item-scoped), `SFOSRestClient`, `move`, `test_connection`, `upload`, and error helpers
- **[Error Handling Guide](./error_handling.md)**: Granular exception catching, `parse_error`/`parse_errors`, batch `delete()` partial failures, and pre-flight validation errors ([exception hierarchy](./api_reference.md#exception-hierarchy))
- **[Endpoints Reference](./endpoints_reference.md)**: Browse all 27 domain `StrEnum` classes (187 endpoints)
- **[Examples](../examples/README.md)**: Runnable quickstarts (`quickstart.py`, `rest_client_quickstart.py`) and domain notebooks
