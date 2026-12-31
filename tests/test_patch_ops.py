"""Unit and integration tests for field/item-scoped update_fields and delete_fields operations."""

from __future__ import annotations

import json
from types import MappingProxyType
from typing import Any

import httpx
import pytest

from sfos_api import (
    Authentication,
    Firewall,
    Logging,
    Network,
    NotFoundError,
    SFOSClient,
    Web,
)
from sfos_api._patch import PROTECTED_DELETE_KEYS, compute_patch_delta, normalize_json


def test_normalize_json_handles_nested_mappings_and_sequences():
    nested = MappingProxyType(
        {
            "name": "rule-1",
            "tags": ("a", "b"),
            "nested": MappingProxyType({"items": (MappingProxyType({"k": 1}),), "raw": b"bytes"}),
        }
    )
    normalized = normalize_json(nested)
    assert normalized == {
        "name": "rule-1",
        "tags": ["a", "b"],
        "nested": {"items": [{"k": 1}], "raw": b"bytes"},
    }
    assert type(normalized) is dict
    assert type(normalized["nested"]) is dict
    assert type(normalized["nested"]["items"]) is list
    assert type(normalized["nested"]["items"][0]) is dict


def test_compute_patch_delta_scalars_and_bool_int_distinction():
    current = {"existing": "v1", "empty": None, "flag": True, "count": 1}
    data = {"existing": "v2", "empty": "filled", "new": "added", "flag": 1, "count": True}

    update_delta = compute_patch_delta(current, data, op="update")
    assert update_delta == {"existing": "v2", "empty": "filled", "new": "added", "flag": 1, "count": True}

    # delete_fields: None always clears existing key; matching value clears; mismatched value does not
    del_delta = compute_patch_delta(
        current,
        {"existing": None, "flag": True, "count": False, "missing": None, "empty": None},
        op="delete",
    )
    assert del_delta == {"existing": None, "flag": None}

    # Bool vs int must not match in delete_fields
    assert compute_patch_delta({"flag": True, "count": 1}, {"flag": 1, "count": True}, op="delete") == {}


def test_compute_patch_delta_deep_nested_dicts_and_immutability():
    current = {
        "id": "uuid-1",
        "updatedAt": "2026-11-30T00:00:00Z",
        "lvl1": {
            "untouched": "keep",
            "lvl2": {
                "existing": "old",
                "keepMe": 42,
            },
        },
    }
    data = {
        "lvl1": {
            "lvl2": {
                "existing": "new",
                "added": "val",
            },
        },
    }
    current_snap = json.dumps(current, sort_keys=True)
    data_snap = json.dumps(data, sort_keys=True)

    assert compute_patch_delta(current, data, op="update") == {"lvl1": {"lvl2": {"existing": "new", "added": "val"}}}
    assert compute_patch_delta(current, {"lvl1": {"lvl2": {"existing": None}}}, op="delete") == {
        "lvl1": {"lvl2": {"existing": None}}
    }
    assert compute_patch_delta(current, {"lvl1": None}, op="delete") == {"lvl1": None}

    # Inputs were not mutated
    assert json.dumps(current, sort_keys=True) == current_snap
    assert json.dumps(data, sort_keys=True) == data_snap


def test_compute_patch_delta_list_of_dicts_multifield():
    current = {
        "logComponents": [
            {"name": "firewallRules", "enabled": True, "extra": "keep"},
            {"name": "anomaly", "enabled": True, "extra": "keep2"},
        ]
    }

    # update: updates matching "anomaly" (including adding newField) AND appends "vpn"
    update_res = compute_patch_delta(
        current,
        {
            "logComponents": [
                {"name": "anomaly", "enabled": False, "newField": "added"},
                {"name": "vpn", "enabled": True},
            ]
        },
        op="update",
    )
    assert update_res == {
        "logComponents": [
            {"name": "firewallRules", "enabled": True, "extra": "keep"},
            {"name": "anomaly", "enabled": False, "extra": "keep2", "newField": "added"},
            {"name": "vpn", "enabled": True},
        ]
    }

    # delete: subset match (enabled=False does not match enabled=True, so anomaly stays)
    assert (
        compute_patch_delta(
            current,
            {"logComponents": [{"name": "anomaly", "enabled": False}]},
            op="delete",
        )
        == {}
    )
    # delete: by name only detaches matching entry while keeping siblings
    assert compute_patch_delta(
        current,
        {"logComponents": [{"name": "anomaly"}]},
        op="delete",
    ) == {
        "logComponents": [
            {"name": "firewallRules", "enabled": True, "extra": "keep"},
        ]
    }


def test_compute_patch_delta_id_fallback_keyless_lists_and_guardrails():
    # Fallback from "name" to "id"
    cur_id = {"rules": [{"id": "r1", "enabled": True}, {"id": "r2", "enabled": False}]}
    assert compute_patch_delta(
        cur_id,
        {"rules": [{"id": "r2", "enabled": True}, {"id": "r3", "enabled": True}]},
        op="update",
    ) == {
        "rules": [
            {"id": "r1", "enabled": True},
            {"id": "r2", "enabled": True},
            {"id": "r3", "enabled": True},
        ]
    }

    # Keyless list of dicts: update appends unseen items (deduped) and delete drops matching items
    cur_svc = {
        "services": [
            {"protocol": "tcp", "sourcePort": {"from": 1, "to": 65535}, "destinationPort": {"from": 80, "to": 80}},
        ]
    }
    https_entry = {
        "protocol": "tcp",
        "sourcePort": {"from": 1, "to": 65535},
        "destinationPort": {"from": 443, "to": 443},
    }
    assert compute_patch_delta(cur_svc, {"services": [cur_svc["services"][0], https_entry]}, op="update") == {
        "services": [cur_svc["services"][0], https_entry]
    }
    assert compute_patch_delta(cur_svc, {"services": [cur_svc["services"][0]]}, op="delete") == {"services": []}

    # Scalar lists: update appends unseen items and delete drops matching items
    cur_scalars = {"searchQueries": ["dc=hq,dc=local"]}
    assert compute_patch_delta(
        cur_scalars, {"searchQueries": ["dc=hq,dc=local", "dc=branch,dc=local"]}, op="update"
    ) == {"searchQueries": ["dc=hq,dc=local", "dc=branch,dc=local"]}
    assert compute_patch_delta(cur_scalars, {"searchQueries": ["dc=hq,dc=local"]}, op="delete") == {"searchQueries": []}

    # Mutually exclusive 'any' block switches raise ValueError for all field/item-scoped ops
    any_net = {"sourceNetworks": {"any": True}}
    sel_net = {"sourceNetworks": {"ipv4Addresses": [{"name": "Host_A"}]}}
    for op in ("create", "update", "delete"):
        with pytest.raises(
            ValueError, match=rf"mutually exclusive 'any' block at 'sourceNetworks' with {op}_fields\(\)"
        ):
            compute_patch_delta(any_net, sel_net, op=op)
        with pytest.raises(
            ValueError, match=rf"mutually exclusive 'any' block at 'sourceNetworks' with {op}_fields\(\)"
        ):
            compute_patch_delta(sel_net, any_net, op=op)
    # Same-side 'any' -> 'any' is allowed and is a no-op
    assert compute_patch_delta(any_net, {"sourceNetworks": {"any": True}}, op="create") == {}
    assert compute_patch_delta(any_net, {"sourceNetworks": {"any": True}}, op="update") == {}


def _mock_state_client(initial_by_path: dict[str, Any]) -> tuple[SFOSClient, list[tuple[str, str, Any]]]:
    """Create a mock SFOSClient backed by an in-memory path -> resource store."""
    recorded: list[tuple[str, str, Any]] = []
    store = dict(initial_by_path)

    def handler(request: httpx.Request) -> httpx.Response:
        rel_path = request.url.path.removeprefix("/api/firewall-config/v1")
        body = json.loads(request.content) if request.content else None
        recorded.append((request.method, rel_path, body))

        if request.method == "GET":
            if rel_path not in store:
                return httpx.Response(404, json={"error": "notFound", "message": "Resource not found", "code": 404})
            return httpx.Response(200, json=store[rel_path])

        if request.method == "PATCH":
            if rel_path not in store:
                return httpx.Response(404, json={"error": "notFound", "message": "Resource not found", "code": 404})
            return httpx.Response(200, json={"patched": body})

        return httpx.Response(200, json={"method": request.method, "body": body})

    client = SFOSClient("sfos.example.com", "api-key", transport=httpx.MockTransport(handler))
    return client, recorded


def test_update_fields_firewall_rule_excludes_readonly_and_updates_in_one_pass():
    live_rule = {
        "id": "rule-uuid-1",
        "createdAt": "2026-11-29T10:00:00Z",
        "updatedAt": "2026-11-30T10:00:00Z",
        "name": "allow-web",
        "description": "Allow web traffic",
        "enabled": True,
        "schedule": None,
        "servicesOrGroups": {"services": [{"name": "HTTP"}, {"name": "HTTPS"}]},
    }
    client, calls = _mock_state_client({"/firewall/rules/ipv4/allow-web": live_rule})

    with client:
        res = client.update_fields(
            Firewall.RULES_IPV4,
            "allow-web",
            data={
                "description": "Disabled per CHG-1234",
                "enabled": False,
                "schedule": {"name": "WorkHours"},
                "servicesOrGroups": {"services": [{"name": "HTTPS"}, {"name": "DNS"}]},
            },
        )

    assert [c[:2] for c in calls] == [
        ("GET", "/firewall/rules/ipv4/allow-web"),
        ("PATCH", "/firewall/rules/ipv4/allow-web"),
    ]
    sent_patch = calls[1][2]
    assert sent_patch == {
        "description": "Disabled per CHG-1234",
        "enabled": False,
        "schedule": {"name": "WorkHours"},
        "servicesOrGroups": {"services": [{"name": "HTTP"}, {"name": "HTTPS"}, {"name": "DNS"}]},
    }
    assert "id" not in sent_patch
    assert "updatedAt" not in sent_patch
    assert res == {"patched": sent_patch}


def test_update_fields_parameterized_syslog_logs():
    live_logs = {
        "logComponents": [
            {"name": "firewallRules", "enabled": True},
            {"name": "anomaly", "enabled": True},
        ]
    }
    client, calls = _mock_state_client({"/logging/log-destinations/syslog-servers/siem-01/logs": live_logs})

    with client:
        client.update_fields(
            Logging.LOG_DESTINATIONS_SYSLOG_SERVERS_BY_ID_OR_NAME_LOGS,
            "siem-01",
            data={
                "logComponents": [
                    {"name": "anomaly", "enabled": False},
                    {"name": "vpn", "enabled": True},
                ]
            },
        )

    assert [c[:2] for c in calls] == [
        ("GET", "/logging/log-destinations/syslog-servers/siem-01/logs"),
        ("PATCH", "/logging/log-destinations/syslog-servers/siem-01/logs"),
    ]
    assert calls[1][2] == {
        "logComponents": [
            {"name": "firewallRules", "enabled": True},
            {"name": "anomaly", "enabled": False},
            {"name": "vpn", "enabled": True},
        ]
    }


def test_delete_fields_address_group_list_and_leaf_key_sends_patch_only():
    live_group = {
        "id": "grp-uuid-9",
        "name": "internal-nets",
        "description": "Temporary lab group",
        "ipv4Addresses": [{"name": "Host_A"}, {"name": "Host_B"}, {"name": "Host_C"}],
    }
    client, calls = _mock_state_client({"/network/address-groups/ipv4/internal-nets": live_group})

    with client:
        client.delete_fields(
            Network.ADDRESS_GROUPS_IPV4,
            "internal-nets",
            data={
                "description": None,
                "ipv4Addresses": [{"name": "Host_B"}],
            },
        )

    assert [c[:2] for c in calls] == [
        ("GET", "/network/address-groups/ipv4/internal-nets"),
        ("PATCH", "/network/address-groups/ipv4/internal-nets"),
    ]
    assert calls[1][2] == {
        "description": None,
        "ipv4Addresses": [{"name": "Host_A"}, {"name": "Host_C"}],
    }


def test_update_fields_singleton_and_active_directory_scalar_list():
    scan_settings = {
        "malwareAndContent": {"scanEngine": "sophos", "blockPua": False, "maxHttpScanFileSizeKb": 10240},
        "httpsScanning": {"blockUnknownTlsProtocols": True},
    }
    ad_server = {
        "name": "Corp_AD",
        "userMapping": {"displayName": "cn", "email": "mail"},
        "searchQueries": ["dc=hq,dc=local"],
    }
    client, calls = _mock_state_client(
        {
            "/web/scan-settings": scan_settings,
            "/authentication/servers/active-directory/Corp_AD": ad_server,
        }
    )

    with client:
        client.update_fields(
            Web.SCAN_SETTINGS,
            data={"malwareAndContent": {"blockPua": True, "maxHttpScanFileSizeKb": 51200}},
        )
        client.update_fields(
            Authentication.SERVERS_ACTIVE_DIRECTORY,
            "Corp_AD",
            data={
                "userMapping": {"displayName": "displayName"},
                "searchQueries": ["dc=branch,dc=local"],
            },
        )

    assert calls[0][:2] == ("GET", "/web/scan-settings")
    assert calls[1] == (
        "PATCH",
        "/web/scan-settings",
        {"malwareAndContent": {"blockPua": True, "maxHttpScanFileSizeKb": 51200}},
    )
    assert calls[3] == (
        "PATCH",
        "/authentication/servers/active-directory/Corp_AD",
        {
            "userMapping": {"displayName": "displayName"},
            "searchQueries": ["dc=hq,dc=local", "dc=branch,dc=local"],
        },
    )


def test_fields_noop_skips_patch_request():
    live_rule = {
        "name": "allow-web",
        "description": "Allow web traffic",
        "servicesOrGroups": {"services": [{"name": "HTTP"}]},
    }
    client, calls = _mock_state_client({"/firewall/rules/ipv4/allow-web": live_rule})

    with client:
        res_update = client.update_fields(
            Firewall.RULES_IPV4,
            "allow-web",
            data={"description": "Allow web traffic", "servicesOrGroups": {"services": [{"name": "HTTP"}]}},
        )
        assert res_update == live_rule

        res_delete = client.delete_fields(
            Firewall.RULES_IPV4,
            "allow-web",
            data={"servicesOrGroups": {"services": [{"name": "DNS"}]}},
        )
        assert res_delete == live_rule

        assert [c[0] for c in calls] == ["GET", "GET"]


def test_fields_helpers_error_and_validation_cases():
    client, calls = _mock_state_client(
        {
            "/network/zones/list-resp": ["unexpected"],
            "/network/zones/z1": {"name": "z1"},
        }
    )
    with client:
        with pytest.raises(ValueError, match="id_or_name must not be empty"):
            client.update_fields(Network.ZONES, "", data={"description": "x"})

        with pytest.raises(NotFoundError):
            client.update_fields(Network.ZONES, "missing-zone", data={"description": "x"})
        assert [c[:2] for c in calls] == [("GET", "/network/zones/missing-zone")]

        with pytest.raises(TypeError, match="Expected JSON object"):
            client.delete_fields(Network.ZONES, "list-resp", data={"description": None})

        # Verify nested MappingProxyType works in post(), patch(), and update_fields()
        proxy_payload = MappingProxyType({"name": "z1", "nested": MappingProxyType({"k": ("a", "b")})})
        post_res = client.post(Network.ZONES, proxy_payload)
        assert post_res["body"] == {"name": "z1", "nested": {"k": ["a", "b"]}}
        patch_res = client.patch(Network.ZONES, "z1", data=proxy_payload)
        assert patch_res["patched"] == {"name": "z1", "nested": {"k": ["a", "b"]}}
        update_res = client.update_fields(Network.ZONES, "z1", data=proxy_payload)
        assert update_res["patched"] == {"nested": {"k": ["a", "b"]}}


def test_update_and_delete_fields_keyless_service_dicts():
    port_80 = {"protocol": "tcp", "sourcePort": {"from": 1, "to": 65535}, "destinationPort": {"from": 80, "to": 80}}
    port_443 = {"protocol": "tcp", "sourcePort": {"from": 1, "to": 65535}, "destinationPort": {"from": 443, "to": 443}}
    live_service = {"name": "Custom_Web", "services": [port_80]}
    client, calls = _mock_state_client({"/network/services/Custom_Web": live_service})

    with client:
        client.update_fields(Network.SERVICES, "Custom_Web", data={"services": [port_80, port_443]})
        assert calls[1][2] == {"services": [port_80, port_443]}

        client.delete_fields(Network.SERVICES, "Custom_Web", data={"services": [port_80]})
        assert calls[3][2] == {"services": []}


def test_fields_guardrails_reject_any_block_switches_before_patch():
    client, calls = _mock_state_client(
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

    # All failing calls stopped after GET; zero PATCH requests were sent
    assert [c[0] for c in calls] == ["GET", "GET", "GET"]


def test_compute_patch_delta_create_add_only_semantics():
    current = {
        "existing": "v1",
        "empty": None,
        "flagFalse": False,
        "zero": 0,
        "blank": "",
        "lvl1": {
            "untouched": "keep",
            "lvl2": {"existing": "old", "empty": None},
        },
        "logComponents": [
            {"name": "firewallRules", "enabled": True, "extra": "keep"},
            {"name": "anomaly", "enabled": True, "note": None},
        ],
        "rules": [{"id": "r1", "enabled": False}],
        "services": [
            {"protocol": "tcp", "sourcePort": {"from": 1, "to": 65535}, "destinationPort": {"from": 80, "to": 80}},
        ],
        "searchQueries": ["dc=hq,dc=local"],
        "emptyList": [],
    }
    data = {
        "existing": "overwrite-attempt",
        "empty": "filled",
        "new": "added",
        "flagFalse": True,
        "zero": 99,
        "blank": "non-empty",
        "ignoredNone": None,
        "lvl1": {
            "lvl2": {"existing": "overwrite-nested", "empty": "filled-nested", "added": "val"},
        },
        "logComponents": [
            {"name": "anomaly", "enabled": False, "note": "filled-note", "newSub": "added-sub"},
            {"name": "vpn", "enabled": True},
        ],
        "rules": [
            {"id": "r1", "enabled": True, "desc": "added"},
            {"id": "r2", "enabled": True},
        ],
        "services": [
            {"protocol": "tcp", "sourcePort": {"from": 1, "to": 65535}, "destinationPort": {"from": 80, "to": 80}},
            {"protocol": "tcp", "sourcePort": {"from": 1, "to": 65535}, "destinationPort": {"from": 443, "to": 443}},
        ],
        "searchQueries": ["dc=hq,dc=local", "dc=branch,dc=local"],
        "emptyList": ["first"],
    }
    current_snap = json.dumps(current, sort_keys=True)
    data_snap = json.dumps(data, sort_keys=True)

    delta = compute_patch_delta(current, data, op="create")
    assert delta == {
        "empty": "filled",
        "new": "added",
        "lvl1": {"lvl2": {"empty": "filled-nested", "added": "val"}},
        "logComponents": [
            {"name": "firewallRules", "enabled": True, "extra": "keep"},
            {"name": "anomaly", "enabled": True, "note": "filled-note", "newSub": "added-sub"},
            {"name": "vpn", "enabled": True},
        ],
        "rules": [
            {"id": "r1", "enabled": False, "desc": "added"},
            {"id": "r2", "enabled": True},
        ],
        "services": [
            {"protocol": "tcp", "sourcePort": {"from": 1, "to": 65535}, "destinationPort": {"from": 80, "to": 80}},
            {"protocol": "tcp", "sourcePort": {"from": 1, "to": 65535}, "destinationPort": {"from": 443, "to": 443}},
        ],
        "searchQueries": ["dc=hq,dc=local", "dc=branch,dc=local"],
        "emptyList": ["first"],
    }

    # Existing non-None values (including False, 0, "") and inputs remain untouched
    assert json.dumps(current, sort_keys=True) == current_snap
    assert json.dumps(data, sort_keys=True) == data_snap


def test_delete_fields_guards_protected_top_level_keys_only():
    live_rule = {
        "id": "rule-uuid-1",
        "name": "allow-web",
        "createdAt": "2026-11-29T10:00:00Z",
        "updatedAt": "2026-11-30T10:00:00Z",
        "description": "Allow web",
        "schedule": {"name": "WorkHours"},
        "servicesOrGroups": {"services": [{"name": "HTTP"}, {"name": "HTTPS"}]},
    }
    assert frozenset({"id", "name", "createdAt", "updatedAt"}) == PROTECTED_DELETE_KEYS

    for key in sorted(PROTECTED_DELETE_KEYS):
        for payload in ({key: None}, {key: live_rule[key]}):
            with pytest.raises(ValueError, match=rf"protected top-level key '{key}' with delete_fields\(\)"):
                compute_patch_delta(live_rule, payload, op="delete")

    client, calls = _mock_state_client({"/firewall/rules/ipv4/allow-web": live_rule})
    with client:
        for key in sorted(PROTECTED_DELETE_KEYS):
            with pytest.raises(ValueError, match=rf"protected top-level key '{key}' with delete_fields\(\)"):
                client.delete_fields(Firewall.RULES_IPV4, "allow-web", data={key: live_rule[key]})

        # Nested "name" inside dicts and lists remains valid
        client.delete_fields(
            Firewall.RULES_IPV4,
            "allow-web",
            data={
                "schedule": {"name": "WorkHours"},
                "servicesOrGroups": {"services": [{"name": "HTTP"}]},
            },
        )

    assert [c[0] for c in calls] == ["GET", "GET", "GET", "GET", "GET", "PATCH"]
    assert calls[-1][2] == {
        "schedule": {"name": None},
        "servicesOrGroups": {"services": [{"name": "HTTPS"}]},
    }


def test_create_fields_firewall_rule_syslog_and_error_cases():
    live_rule = {
        "id": "rule-uuid-1",
        "name": "allow-web",
        "description": "Existing description",
        "enabled": True,
        "schedule": None,
        "servicesOrGroups": {"services": [{"name": "HTTP"}, {"name": "HTTPS"}]},
    }
    live_logs = {
        "logComponents": [
            {"name": "firewallRules", "enabled": True},
            {"name": "anomaly", "enabled": True},
        ]
    }
    client, calls = _mock_state_client(
        {
            "/firewall/rules/ipv4/allow-web": live_rule,
            "/logging/log-destinations/syslog-servers/siem-01/logs": live_logs,
            "/network/zones/list-resp": ["unexpected"],
        }
    )

    with client:
        res_rule = client.create_fields(
            Firewall.RULES_IPV4,
            "allow-web",
            data={
                "description": "Should not overwrite",
                "enabled": False,
                "schedule": {"name": "WorkHours"},
                "servicesOrGroups": {"services": [{"name": "HTTPS"}, {"name": "DNS"}]},
            },
        )
        assert res_rule == {
            "patched": {
                "schedule": {"name": "WorkHours"},
                "servicesOrGroups": {"services": [{"name": "HTTP"}, {"name": "HTTPS"}, {"name": "DNS"}]},
            }
        }

        client.create_fields(
            Logging.LOG_DESTINATIONS_SYSLOG_SERVERS_BY_ID_OR_NAME_LOGS,
            "siem-01",
            data={
                "logComponents": [
                    {"name": "anomaly", "enabled": False},
                    {"name": "vpn", "enabled": True},
                ]
            },
        )
        assert calls[3] == (
            "PATCH",
            "/logging/log-destinations/syslog-servers/siem-01/logs",
            {
                "logComponents": [
                    {"name": "firewallRules", "enabled": True},
                    {"name": "anomaly", "enabled": True},
                    {"name": "vpn", "enabled": True},
                ]
            },
        )

        # No-op skips PATCH and returns current
        res_noop = client.create_fields(
            Firewall.RULES_IPV4,
            "allow-web",
            data={
                "description": "Different but ignored",
                "servicesOrGroups": {"services": [{"name": "HTTP"}]},
            },
        )
        assert res_noop == live_rule
        assert calls[4][0] == "GET"

        with pytest.raises(ValueError, match="id_or_name must not be empty"):
            client.create_fields(Network.ZONES, "", data={"description": "x"})

        with pytest.raises(NotFoundError):
            client.create_fields(Network.ZONES, "missing-zone", data={"description": "x"})

        with pytest.raises(TypeError, match="Expected JSON object"):
            client.create_fields(Network.ZONES, "list-resp", data={"description": "x"})

    assert [c[0] for c in calls] == ["GET", "PATCH", "GET", "PATCH", "GET", "GET", "GET"]
