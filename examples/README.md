# Firewall API - Interactive Examples & Notebooks

[![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](../LICENSE)
[![Development Status: Beta 0.9.5](https://img.shields.io/badge/Status-Beta%200.9.5-orange.svg)](https://pypi.org/project/sfos-api/)
[![Code Style: Ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)](https://github.com/astral-sh/ruff)

Executable Jupyter notebook examples and standalone Python scripts demonstrating the `sfos-api` client against Sophos Firewall OS (SFOS).

These Beta 0.9.5 examples use endpoint constants checked against the official Sophos Firewall Configuration OpenAPI specification (excluded from this repository). Its metadata lists [Sophos Firewall APIs](https://developer.sophos.com) as the contact and identifies the document as OpenAPI 3.0.0 and API version 1.0.0. This repository does not record the upstream revision or retrieval date, so the file should not be assumed to be the latest release. The operations supported by an appliance may vary by firmware version.

The [Endpoints Reference](../docs/endpoints_reference.md) maps each endpoint constant to its API path and supported methods. The examples demonstrate client behavior on top of those operations: for example, `get()` may paginate automatically and `delete()` may aggregate results across batches. These client conveniences are not additional OpenAPI operations.

> [!WARNING]
> The notebooks and quickstarts make real changes when run against a firewall, including creating and deleting objects, moving rules, and testing connectivity. Use a disposable or test appliance and review each cell before execution.

---

## 📁 Directory Organization

| File / Script | Description |
|---|---|
| [**`administration.ipynb`**](./administration.ipynb) | Administration resources (schedules, access profiles, permissions, API & system settings) |
| [**`ipv4_addresses.ipynb`**](./ipv4_addresses.ipynb) | IPv4 address CRUD operations using Domain StrEnum objects |
| [**`fqdns.ipynb`**](./fqdns.ipynb) | FQDN host definitions, wildcards, and domain queries |
| [**`ipv4_address_groups.ipynb`**](./ipv4_address_groups.ipynb) | Address groups and member management |
| [**`interfaces.ipynb`**](./interfaces.ipynb) | Network interface CRUD operations, filtering, and pagination |
| [**`zones.ipynb`**](./zones.ipynb) | Network zones (LAN, DMZ, WAN) creation and management |
| [**`services.ipynb`**](./services.ipynb) | TCP, UDP, ICMP custom services and port specifications |
| [**`service_groups.ipynb`**](./service_groups.ipynb) | Service group operations and membership |
| [**`ipv4_firewall_rules.ipynb`**](./ipv4_firewall_rules.ipynb) | Firewall rule creation, priority ordering, and logging |
| [**`ipv4_nat_rules.ipynb`**](./ipv4_nat_rules.ipynb) | IPv4 SNAT/DNAT rules, masquerading, and priority ordering (`client.move`) |
| [**`nested_parameterized_resources.ipynb`**](./nested_parameterized_resources.ipynb) | In-path substitution examples (syslog logs, AD groups, threat feeds, DoS) |
| [**`patch_operations.ipynb`**](./patch_operations.ipynb) | Resource-scoped `patch()` vs field/item-scoped `create_fields()`, `update_fields()` & `delete_fields()` (add-only, merge/update, remove-only; preserves siblings, never `DELETE`), plus keyless lists |
| [**`rest_client_operations.ipynb`**](./rest_client_operations.ipynb) | Optional `SFOSRestClient` resource CRUD (`create`, `read`, `update`, `delete`) with inherited field/item-scoped `create_fields()`, `update_fields()` & `delete_fields()` |
| [**`http_and_rest_combined.ipynb`**](./http_and_rest_combined.ipynb) | Side-by-side HTTP (`SFOSClient`) & REST (`SFOSRestClient`) resource CRUD + shared field/item-scoped `create_fields()`, `update_fields()` & `delete_fields()` |
| [**`error_handling.ipynb`**](./error_handling.ipynb) | Practical exception handling (`NotFoundError`, `ConflictError`, `BadRequestError`, `RateLimitError`, `parse_error`/`parse_errors`, pre-flight errors) |
| [**`event_hooks_audit.ipynb`**](./event_hooks_audit.ipynb) | Safe `event_hooks=` request/response audit logging and timing (offline mock + live read-only) |
| [**`web.ipynb`**](./web.ipynb) | Web filtering (URL groups, categories, content filters, exceptions, policies & scan settings) |
| [**`scripts/quickstart.py`**](./scripts/quickstart.py) | Standalone Python script for end-to-end CRUD lifecycle |
| [**`scripts/event_hooks_audit.py`**](./scripts/event_hooks_audit.py) | Standalone read-only example demonstrating safe `event_hooks=` request/response audit logging and timing |
| [**`scripts/rest_client_quickstart.py`**](./scripts/rest_client_quickstart.py) | Standalone Python script demonstrating resource-scoped `create`/`read`/`update`/`delete` + field/item-scoped `create_fields`/`update_fields`/`delete_fields` |

---

## 🚀 Quick Setup & Prerequisites

### 1. INI Configuration (`.credentials/config.ini`)

Copy the example configuration into `.credentials/config.ini` (for standalone clones) or configure the shared file at the workspace root:

```bash
cp .credentials/config.ini.example .credentials/config.ini
```

In the multi-repo workspace, `find_credentials_file()` automatically finds `../.credentials/config.ini` at the workspace root as well.

Edit `.credentials/config.ini` and populate the `[firewall]` section (or add additional named profiles such as `[firewall_hq]`):

```ini
# Place comments on their own lines (Python configparser does not strip inline '#')
[firewall]
# Required: firewall IP or hostname (without https://) and WebAdmin API key
host = 192.168.1.1
api_key = your_api_key_here
# Optional client settings (defaults: port=4444, verify_ssl=false, timeout=30.0, max_retries=5)
port = 4444
verify_ssl = false
timeout = 30.0
max_retries = 5
# Optional: used only by the AD test-connection step in quickstart.py & rest_client_quickstart.py
# ad_password = your_ad_password
```

See [API Reference — INI Configuration](../docs/api_reference.md#ini-configuration-file) for all supported keys, `verify_ssl` values (`true`/`1`/`yes`, `false`/`0`/`no`, or CA bundle path), and constructor override precedence. For a self-signed certificate, set `verify_ssl = false` only when you understand the risk. Do not commit `.credentials/config.ini` or put real credentials in notebooks, scripts, or source control. The supplied `config.ini.example` contains placeholders only.

### 2. Install Editable Package & Jupyter

```bash
# Install sfos-api in editable mode from workspace root
pip install -e ".[examples]"

# Install Jupyter notebook dependencies
pip install jupyter ipython
```

### 3. Launch Notebooks

You can run the notebooks directly inside **VS Code / Cursor** with the Jupyter extension, or launch the classic Jupyter server:

```bash
# Launch notebooks:
jupyter notebook examples/

# Or run the standalone scripts:
python examples/scripts/quickstart.py
python examples/scripts/event_hooks_audit.py
python examples/scripts/rest_client_quickstart.py
```

---

## 📚 Example Notebooks

The quickstarts (`quickstart.py` and `rest_client_quickstart.py`) map their main wire operations to these OpenAPI paths and methods:

| Quickstart operation | OpenAPI path | Method |
|---|---|---|
| Read zones | `/network/zones` | `GET` |
| Create / read / update / delete an IPv4 address | `/network/addresses/ipv4` and `/network/addresses/ipv4/{idOrName}` | `POST`, `GET`, `PATCH`, `DELETE` |
| Create / read / field-update / delete an IPv4 address group (`rest_client_quickstart.py`) | `/network/address-groups/ipv4` and `/network/address-groups/ipv4/{idOrName}` | `POST`, `GET`, `PATCH`, `DELETE` |
| Create / read / batch-delete two IPv4 firewall rules | `/firewall/rules/ipv4` and `/firewall/rules/ipv4/delete` | `POST`, `GET` |
| Exchange firewall rule positions | `/firewall/rules/ipv4/move` | `POST` |
| Test an Active Directory connection | `/authentication/servers/active-directory/test-connection` | `POST` |

`SpoofProtection.TRUSTED_MACS_IMPORT` requires `multipart/form-data`. The client supports this operation through `client.upload()` (or low-level `client.request("POST", ..., files=...)`); the current notebooks do not include a file-upload example. See the [API reference](../docs/api_reference.md#6b-upload).

For notebook-specific resource paths and methods, use the linked endpoint constants in each notebook and the Endpoints Reference crosswalk.

| Notebook | Domain | Key Operations Covered |
|---|---|---|
| [`administration.ipynb`](./administration.ipynb) | `Administration` | Schedules (recurring & one-time), access profiles, permissions, system messages, support access, system/API/portal settings |
| [`ipv4_addresses.ipynb`](./ipv4_addresses.ipynb) | `Network` | Single IP, ranges, subnets, lists, auto-pagination, filters |
| [`fqdns.ipynb`](./fqdns.ipynb) | `Network` | FQDN host definitions, wildcards, domain queries |
| [`ipv4_address_groups.ipynb`](./ipv4_address_groups.ipynb) | `Network` | Creating and updating address group members |
| [`interfaces.ipynb`](./interfaces.ipynb) | `Network` | VLAN interface creation, reading, updating, deleting, filtering |
| [`zones.ipynb`](./zones.ipynb) | `Network` | Creating, updating, and querying network zones (LAN, DMZ, WAN) |
| [`services.ipynb`](./services.ipynb) | `Network` | TCP, UDP, ICMP custom services and port specifications |
| [`service_groups.ipynb`](./service_groups.ipynb) | `Network` | Grouping multiple network services |
| [`ipv4_firewall_rules.ipynb`](./ipv4_firewall_rules.ipynb) | `Firewall` | Creating accept/drop rules, priority ordering (`client.move`), logging |
| [`ipv4_nat_rules.ipynb`](./ipv4_nat_rules.ipynb) | `Nat` | SNAT, DNAT, Masquerade, rule ordering (`client.move`) |
| [`nested_parameterized_resources.ipynb`](./nested_parameterized_resources.ipynb) | `Logging`, `Authentication`, `ActiveThreatResponse`, `DenialOfService` | In-path substitution: Syslog logs (`GET`/`PATCH`), AD `fetch-groups`, Threat feed `synchronize`, DoS attack stats |
| [`patch_operations.ipynb`](./patch_operations.ipynb) | `Firewall`, `Network`, `Administration` | Field/item-scoped `GET` → `PATCH`: resource-scoped `patch` vs `create_fields`, `update_fields`, `delete_fields` (never HTTP `DELETE`), keyless lists |
| [`rest_client_operations.ipynb`](./rest_client_operations.ipynb) | `Firewall`, `Network`, `Administration` | Optional `SFOSRestClient` resource CRUD (`create`, `read`, `update`, `delete`) + inherited field/item-scoped `create_fields`, `update_fields`, `delete_fields` |
| [`http_and_rest_combined.ipynb`](./http_and_rest_combined.ipynb) | `Firewall`, `Network` | Combined HTTP (`post`/`get`/`patch`) + REST (`create`/`read`/`update`) + shared field/item-scoped `create_fields`/`update_fields`/`delete_fields` + resource `delete` |
| [`error_handling.ipynb`](./error_handling.ipynb) | `Network` | Exception handling (`NotFoundError`, `ConflictError`, `BadRequestError`, `RateLimitError`, `SFOSConnectionError`, `SFOSTimeoutError`, `parse_error`/`parse_errors`, pre-flight errors) |
| [`web.ipynb`](./web.ipynb) | `Web` | URL groups, custom categories, user activities/notifications, content filters, bypass exceptions, web policies, scan settings |
