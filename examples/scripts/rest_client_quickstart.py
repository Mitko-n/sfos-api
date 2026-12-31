"""End-to-end REST/CRUD quickstart demonstration using SFOSRestClient.

Demonstrates:
- SFOSRestClient initialization and context management
- Resource-scoped CRUD operations (create, read, update, delete)
- Field/item-scoped compare-and-modify helpers on nested dicts and lists of dicts
  (create_fields, update_fields, delete_fields — always GET -> PATCH, never HTTP DELETE)
- Rulebase reordering (move) and connectivity diagnostics (test_connection)
- Structured error handling

Requirements:
- `.credentials/config.ini` configured with a `[firewall]` section (`host`, `api_key`)
- `sfos-api` and `utils-api` installed (`pip install -e ".[examples]"`)
"""

from __future__ import annotations

import sys

from utils_api import find_credentials_file, load_ini_profile, print_data

from sfos_api import (
    Authentication,
    Firewall,
    Network,
    SFOSRestClient,
    parse_error,
)


def handle_example_error(e: Exception, action_desc: str = "operation", resource_name: str | None = None) -> None:
    """Print an informative error message for REST quickstart operations."""
    info = parse_error(e)
    target = f" '{resource_name or info.resource_id}'" if (resource_name or info.resource_id) else ""
    print(f"Error during {action_desc}{target}: {info.message}")


def main() -> None:
    """Run the end-to-end SFOSRestClient quickstart workflow."""
    print("==================================================")
    print(" Sophos Firewall OS (SFOS) REST API - SFOSRestClient")
    print(" Resource-Scoped CRUD & Field/Item-Scoped Operations")
    print("==================================================\n")

    try:
        config_path = find_credentials_file(start_dir=__file__)
        client = SFOSRestClient(config_path=config_path)
    except Exception as e:
        print(f"Configuration error: {e}")
        print("Please ensure .credentials/config.ini contains a [firewall] section with host and api_key.")
        sys.exit(1)

    host_names = ["Demo_Rest_Host_1", "Demo_Rest_Host_2", "Demo_Rest_Host_3"]
    host_payloads = [
        {"name": host_names[0], "type": "ipv4Address", "ipv4Address": "198.51.100.41"},
        {"name": host_names[1], "type": "ipv4Address", "ipv4Address": "198.51.100.42"},
        {"name": host_names[2], "type": "ipv4Address", "ipv4Address": "198.51.100.43"},
    ]
    group_name = "Demo_Rest_Group"
    allow_rule_name = "demo-rest-rule-allow-http"
    drop_rule_name = "demo-rest-rule-drop-telnet"

    allow_rule_payload = {
        "name": allow_rule_name,
        "description": "Quickstart REST demo allow HTTP/HTTPS rule",
        "ruleType": "firewall",
        "enabled": False,
        "action": "accept",
        "position": "top",
        "sourceZones": {"any": True},
        "sourceNetworks": {"ipv4Groups": [{"name": group_name}]},
        "destinationZones": {"any": True},
        "destinationNetworks": {"any": True},
        "servicesOrGroups": {"services": [{"name": "HTTP"}, {"name": "HTTPS"}]},
        "logTraffic": False,
    }

    drop_rule_payload = {
        "name": drop_rule_name,
        "description": "Quickstart REST demo drop Telnet rule",
        "ruleType": "firewall",
        "enabled": False,
        "action": "drop",
        "position": "after",
        "referenceItem": {"name": allow_rule_name},
        "sourceZones": {"any": True},
        "sourceNetworks": {"any": True},
        "destinationZones": {"any": True},
        "destinationNetworks": {"any": True},
        "servicesOrGroups": {"services": [{"name": "TELNET"}]},
        "logTraffic": True,
    }

    with client:
        # 1. READ COLLECTION (Auto-paginated)
        print("1. Reading network zones with read()...")
        try:
            zones = client.read(Network.ZONES)
            print_data(zones.get("items", []), include=["name", "type", "description"])
        except Exception as e:
            handle_example_error(e, "reading network zones")

        # 2. CREATE HOSTS & ADDRESS GROUP
        print("\n2. Creating test hosts and address group with create()...")
        try:
            for host in host_payloads:
                client.create(Network.ADDRESSES_IPV4, host)
            client.create(
                Network.ADDRESS_GROUPS_IPV4,
                {
                    "name": group_name,
                    "description": "Initial REST demo group",
                    "ipv4Addresses": [{"name": host_names[0]}, {"name": host_names[1]}],
                },
            )
            print_data(client.read(Network.ADDRESS_GROUPS_IPV4, group_name))
        except Exception as e:
            handle_example_error(e, "creating hosts and address group")

        # 3. RESOURCE-SCOPED UPDATE + FIELD/ITEM-SCOPED OPERATIONS ON GROUP
        print(f"\n3. Updating '{group_name}' via resource update() and field/item-scoped helpers...")
        try:
            # Resource-scoped raw RFC 7396 PATCH
            client.update(
                Network.ADDRESS_GROUPS_IPV4,
                group_name,
                data={"description": "Updated via raw update()"},
            )
            # Field/item-scoped create_fields(): add-only — keeps existing description, appends host-3
            client.create_fields(
                Network.ADDRESS_GROUPS_IPV4,
                group_name,
                data={"description": "Ignored because description exists", "ipv4Addresses": [{"name": host_names[2]}]},
            )
            # Field/item-scoped update_fields(): updates description without wiping siblings
            client.update_fields(
                Network.ADDRESS_GROUPS_IPV4,
                group_name,
                data={"description": "Updated via update_fields()"},
            )
            # Field/item-scoped delete_fields(): sends PATCH (never DELETE) to detach host-2 from group only
            group_res = client.delete_fields(
                Network.ADDRESS_GROUPS_IPV4,
                group_name,
                data={"ipv4Addresses": [{"name": host_names[1]}]},
            )
            print_data(group_res, include=["name", "description", "ipv4Addresses"])
        except Exception as e:
            handle_example_error(e, "updating address group fields", group_name)

        # 4. CREATE TWO FIREWALL RULES, EDIT FIELDS IN ONE PASS & REORDER
        print(f"\n4. Creating and modifying firewall rules ('{allow_rule_name}', '{drop_rule_name}')...")
        try:
            client.create(Firewall.RULES_IPV4, allow_rule_payload)
            client.create(Firewall.RULES_IPV4, drop_rule_payload)

            # Field/item-scoped update_fields(): flips logTraffic and appends DNS while keeping HTTP/HTTPS
            client.update_fields(
                Firewall.RULES_IPV4,
                allow_rule_name,
                data={
                    "description": "Allowed web + DNS via update_fields()",
                    "logTraffic": True,
                    "servicesOrGroups": {"services": [{"name": "DNS"}]},
                },
            )
            client.move(
                Firewall.RULES_IPV4,
                {"name": drop_rule_name, "position": "before", "referenceItem": {"name": allow_rule_name}},
            )
            demo_rules = client.read(Firewall.RULES_IPV4, nameContains="demo-rest-rule-")
            print_data(demo_rules.get("items", []), include=["name", "action", "enabled", "logTraffic"])
        except Exception as e:
            handle_example_error(e, "creating and updating demo firewall rules")

        # 5. OPTIONAL AD CONNECTION TEST (test_connection)
        ad_password = load_ini_profile("firewall", config_path=config_path).get("ad_password")
        if ad_password:
            print("\n5. Testing Active Directory connection diagnostics...")
            try:
                test_res = client.test_connection(
                    Authentication.SERVERS_ACTIVE_DIRECTORY,
                    data={
                        "name": "AD",
                        "serverAddress": {"ipv4Address": "192.0.2.50"},
                        "connectionSecurity": "none",
                        "port": 389,
                        "netBIOSDomain": "EXAMPLE",
                        "adminUsername": "ad_bind_user",
                        "password": ad_password,
                        "domainName": "example.local",
                        "searchQueries": ["dc=example,dc=local"],
                    },
                )
                print_data(test_res)
            except Exception as e:
                handle_example_error(e, "testing Active Directory connection")
        else:
            print("\n5. Skipping Active Directory connection test; set ad_password in [firewall] to enable it.")

        # 6. RESOURCE-SCOPED CLEANUP IN REVERSE DEPENDENCY ORDER (HTTP DELETE / POST .../delete)
        print("\n6. Cleaning up demo resources...")
        try:
            client.delete(Firewall.RULES_IPV4, items=[allow_rule_name, drop_rule_name])
            client.delete(Network.ADDRESS_GROUPS_IPV4, group_name)
            del_hosts = client.delete(Network.ADDRESSES_IPV4, items=host_names)
            print(f"Deleted {len(del_hosts['items'])} hosts (errors: {del_hosts['errors']['total']}).")
        except Exception as e:
            handle_example_error(e, "cleaning up demo resources")

    print("\nSFOSRestClient quickstart completed successfully!")


if __name__ == "__main__":
    main()
