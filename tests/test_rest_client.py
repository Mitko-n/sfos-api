"""Unit and integration tests for SFOSRestClient."""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

from sfos_api import (
    Firewall,
    Logging,
    Network,
    SFOSClient,
    SFOSRestClient,
    Web,
)


def _mock_rest_client(initial_by_path: dict[str, Any]) -> tuple[SFOSRestClient, list[tuple[str, str, Any]]]:
    """Create a mock SFOSRestClient backed by an in-memory path -> resource store."""
    recorded: list[tuple[str, str, Any]] = []
    store = dict(initial_by_path)

    def handler(request: httpx.Request) -> httpx.Response:
        rel_path = request.url.path.removeprefix("/api/firewall-config/v1")
        body = json.loads(request.content) if request.content else None
        recorded.append((request.method, rel_path, body))

        if request.method == "GET":
            if rel_path not in store:
                return httpx.Response(404, json={"error": "notFound", "message": "Not found", "code": 404})
            return httpx.Response(200, json=store[rel_path])

        if request.method == "POST":
            return httpx.Response(201, json={"created": body, "path": rel_path})

        if request.method == "PATCH":
            if rel_path not in store:
                return httpx.Response(404, json={"error": "notFound", "message": "Not found", "code": 404})
            return httpx.Response(200, json={"patched": body, "path": rel_path})

        if request.method == "DELETE":
            return httpx.Response(200, json={"deleted": True})

        return httpx.Response(200, json={})

    client = SFOSRestClient("sfos.example.com", "api-key", transport=httpx.MockTransport(handler))
    return client, recorded


def test_rest_client_inheritance_ini_and_context_manager(tmp_path):
    assert issubclass(SFOSRestClient, SFOSClient)

    ini_file = tmp_path / "config.ini"
    ini_file.write_text("[firewall]\nhost = 10.0.0.1\napi_key = tok\nport = 8443\n", encoding="utf-8")

    with SFOSRestClient(config_path=ini_file) as client:
        assert isinstance(client, SFOSClient)
        assert str(client._client.base_url) == "https://10.0.0.1:8443/api/firewall-config/v1/"


def test_rest_client_object_level_crud_lifecycle():
    client, calls = _mock_rest_client(
        {
            "/network/addresses/ipv4/Host_1": {"name": "Host_1", "ipv4Address": "198.51.100.10"},
            "/network/addresses/ipv4": {
                "items": [{"name": "Host_1", "ipv4Address": "198.51.100.10"}],
                "pages": {"current": 1, "total": 1, "size": 1, "maxSize": 100},
            },
        }
    )

    with client:
        created = client.create(
            Network.ADDRESSES_IPV4,
            {"name": "Host_1", "type": "ipv4Address", "ipv4Address": "198.51.100.10"},
        )
        assert created["created"]["name"] == "Host_1"

        single = client.read(Network.ADDRESSES_IPV4, "Host_1")
        assert single["ipv4Address"] == "198.51.100.10"

        collection = client.read(Network.ADDRESSES_IPV4, nameContains="Host_")
        assert len(collection["items"]) == 1

        updated = client.update(Network.ADDRESSES_IPV4, "Host_1", data={"description": "Raw patch"})
        assert updated["patched"] == {"description": "Raw patch"}

        deleted = client.delete(Network.ADDRESSES_IPV4, "Host_1")
        assert deleted == {"items": [{"item": {"name": "Host_1"}, "deleted": True}], "errors": {"total": 0}}

    assert [c[:2] for c in calls] == [
        ("POST", "/network/addresses/ipv4"),
        ("GET", "/network/addresses/ipv4/Host_1"),
        ("GET", "/network/addresses/ipv4"),
        ("PATCH", "/network/addresses/ipv4/Host_1"),
        ("DELETE", "/network/addresses/ipv4/Host_1"),
    ]


def test_rest_client_compare_and_update_operations():
    port_80 = {"protocol": "tcp", "sourcePort": {"from": 1, "to": 65535}, "destinationPort": {"from": 80, "to": 80}}
    port_443 = {"protocol": "tcp", "sourcePort": {"from": 1, "to": 65535}, "destinationPort": {"from": 443, "to": 443}}

    client, calls = _mock_rest_client(
        {
            "/firewall/rules/ipv4/allow-web": {
                "id": "r-1",
                "name": "allow-web",
                "description": "Allow web",
                "schedule": None,
                "servicesOrGroups": {"services": [{"name": "HTTP"}]},
            },
            "/logging/log-destinations/syslog-servers/siem-01/logs": {
                "logComponents": [
                    {"name": "firewallRules", "enabled": True},
                    {"name": "anomaly", "enabled": True},
                ]
            },
            "/web/scan-settings": {
                "malwareAndContent": {"scanEngine": "sophos", "blockPua": False},
            },
            "/network/services/Custom_Web": {
                "name": "Custom_Web",
                "services": [port_80],
            },
        }
    )

    with client:
        client.create_fields(
            Firewall.RULES_IPV4,
            "allow-web",
            data={
                "description": "Ignored existing value",
                "schedule": {"name": "WorkHours"},
                "servicesOrGroups": {"services": [{"name": "HTTP"}, {"name": "DNS"}]},
            },
        )
        client.update_fields(
            Firewall.RULES_IPV4,
            "allow-web",
            data={
                "description": "Updated rule description",
                "schedule": {"name": "WorkHours"},
                "servicesOrGroups": {"services": [{"name": "HTTP"}, {"name": "DNS"}]},
            },
        )
        client.update_fields(
            Logging.LOG_DESTINATIONS_SYSLOG_SERVERS_BY_ID_OR_NAME_LOGS,
            "siem-01",
            data={"logComponents": [{"name": "anomaly", "enabled": False}, {"name": "vpn", "enabled": True}]},
        )
        client.update_fields(
            Web.SCAN_SETTINGS,
            data={"malwareAndContent": {"blockPua": True, "maxHttpScanFileSizeKb": 51200}},
        )
        client.delete_fields(
            Firewall.RULES_IPV4,
            "allow-web",
            data={"description": None, "servicesOrGroups": {"services": [{"name": "HTTP"}]}},
        )
        client.update_fields(Network.SERVICES, "Custom_Web", data={"services": [port_80, port_443]})
        client.delete_fields(Network.SERVICES, "Custom_Web", data={"services": [port_80]})

    patch_bodies = [c[2] for c in calls if c[0] == "PATCH"]
    assert patch_bodies == [
        {
            "schedule": {"name": "WorkHours"},
            "servicesOrGroups": {"services": [{"name": "HTTP"}, {"name": "DNS"}]},
        },
        {
            "description": "Updated rule description",
            "schedule": {"name": "WorkHours"},
            "servicesOrGroups": {"services": [{"name": "HTTP"}, {"name": "DNS"}]},
        },
        {
            "logComponents": [
                {"name": "firewallRules", "enabled": True},
                {"name": "anomaly", "enabled": False},
                {"name": "vpn", "enabled": True},
            ]
        },
        {"malwareAndContent": {"blockPua": True, "maxHttpScanFileSizeKb": 51200}},
        {"description": None, "servicesOrGroups": {"services": []}},
        {"services": [port_80, port_443]},
        {"services": []},
    ]
    assert all(c[0] in {"GET", "PATCH"} for c in calls)


def test_rest_client_interoperability_with_http_methods():
    live_group = {
        "name": "web-grp",
        "description": "Initial",
        "ipv4Addresses": [{"name": "Host_A"}],
    }
    client, calls = _mock_rest_client({"/network/address-groups/ipv4/web-grp": live_group})

    with client:
        for legacy in (
            "patch_add",
            "patch_existing",
            "patch_merge",
            "patch_remove",
            "update_add",
            "update_existing",
            "update_merge",
            "update_remove",
            "change_fields",
            "add_fields",
            "replace_fields",
            "merge_fields",
            "remove_fields",
        ):
            assert not hasattr(client, legacy)

        # Mix HTTP and REST methods alongside inherited field/item-scoped helpers on one instance
        client.post(Network.ADDRESS_GROUPS_IPV4, {"name": "web-grp"})
        client.create(Network.ADDRESS_GROUPS_IPV4, {"name": "web-grp"})

        assert client.get(Network.ADDRESS_GROUPS_IPV4, "web-grp") == live_group
        assert client.read(Network.ADDRESS_GROUPS_IPV4, "web-grp") == live_group

        client.patch(Network.ADDRESS_GROUPS_IPV4, "web-grp", data={"description": "A"})
        client.update(Network.ADDRESS_GROUPS_IPV4, "web-grp", data={"description": "A"})

        client.update_fields(Network.ADDRESS_GROUPS_IPV4, "web-grp", data={"ipv4Addresses": [{"name": "Host_B"}]})

    assert calls[0] == calls[1]
    assert calls[2] == calls[3]
    assert calls[4] == calls[5]
    assert calls[6:] == [
        ("GET", "/network/address-groups/ipv4/web-grp", None),
        ("PATCH", "/network/address-groups/ipv4/web-grp", {"ipv4Addresses": [{"name": "Host_A"}, {"name": "Host_B"}]}),
    ]


def test_rest_client_guardrails_propagated():
    client, calls = _mock_rest_client(
        {
            "/firewall/rules/ipv4/any-rule": {
                "name": "any-rule",
                "sourceNetworks": {"any": True},
            },
        }
    )

    with client:
        for method in (client.create_fields, client.update_fields, client.delete_fields):
            with pytest.raises(ValueError, match=r"mutually exclusive 'any' block.*_fields\(\).*Use patch\(\)"):
                method(
                    Firewall.RULES_IPV4,
                    "any-rule",
                    data={"sourceNetworks": {"ipv4Addresses": [{"name": "Host_A"}]}},
                )

        with pytest.raises(ValueError, match=r"protected top-level key 'name' with delete_fields\(\)"):
            client.delete_fields(Firewall.RULES_IPV4, "any-rule", data={"name": "any-rule"})

    assert [c[0] for c in calls] == ["GET", "GET", "GET", "GET"]
