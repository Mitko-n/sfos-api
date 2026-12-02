# Firewall API - Documentation Hub

[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](../LICENSE)
[![Development Status: Beta 0.9.2](https://img.shields.io/badge/Status-Beta%200.9.2-orange.svg)](https://pypi.org/project/sfos-api/)
[![Code Style: Ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)](https://github.com/astral-sh/ruff)

Welcome to the documentation suite for **`sfos-api`** — a lightweight, synchronous Python 3.11+ client for Sophos Firewall OS (SFOS) Configuration REST API using domain-grouped `StrEnum` classes.

---

## 🧭 Core Documentation

| Guide | Purpose |
|---|---|
| **[Getting Started](./getting_started.md)** | Installation, SFOS API key setup, and first CRUD script |
| **[API Reference](./api_reference.md)** | Complete reference for `SFOSClient`, `SFOSRestClient`, field/item-scoped `update_fields`/`delete_fields`, `TypedDict` types, constants, and exceptions |
| **[Error Handling](./error_handling.md)** | Practical exception catching, `parse_error`/`parse_errors`, batch delete failures, and pre-flight validation errors |
| **[Architecture](./architecture.md)** | Internal design, `_patch` delta engine, `SFOSRestClient`, UML diagrams, pagination, and transport lifecycle |

---

## 📚 Endpoint & Example References

| Resource | Purpose |
|---|---|
| **[Endpoints Reference](./endpoints_reference.md)** | Complete catalog of all 27 domain `StrEnum` classes and 187 endpoint constants |
| **`OpenAPI Specification`** | Bundled Sophos Firewall Configuration OpenAPI 3.0.0 specification |
| **[Examples & Notebooks](../examples/README.md)** | Runnable HTTP & REST quickstarts, field/item-scoped patch notebooks, and combined comparison examples |

---

## 🔗 Related Resources

- **[Package README](../README.md)**: Overview, feature table, and quick start
- **[GitHub Profile](https://github.com/Mitko-n)**: More SDK repositories by Dimitar Nikolov
