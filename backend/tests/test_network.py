"""Tests for app.network: reachability, ACLs, VLANs, routes, CLI, policies,
blast radius and the sample topologies."""

import copy
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import pytest

from app.network import (
    MAX_NODES,
    apply_change,
    evaluate_policies,
    parse_cli,
    reachable,
    reachable_pairs,
    sample_topologies,
    verify_network_change,
)


def topo(nodes, links, acl_rules=None, routes=None, vlans=None, **extra):
    topology = {"nodes": nodes, "links": links,
                "acl_rules": acl_rules or [], "routes": routes or [],
                "vlans": vlans or []}
    topology.update(extra)
    return topology


def node(node_id, zone="internal", type="host", ip=None, **extra):
    entry = {"id": node_id, "zone": zone, "type": type}
    if ip:
        entry["ip"] = ip
    entry.update(extra)
    return entry


def line_topology(acl_rules=None, **extra):
    """internet - fw - app - db, zones internet/dmz/internal/database."""
    return topo(
        [node("internet", "internet", "internet", "203.0.113.1"),
         node("fw", "dmz", "firewall", "10.0.0.1"),
         node("app", "internal", "server", "10.0.2.10"),
         node("db", "database", "server", "10.0.3.10")],
        [{"a": "internet", "b": "fw"}, {"a": "fw", "b": "app"}, {"a": "app", "b": "db"}],
        acl_rules=acl_rules, **extra)


# ---------------------------------------------------------------- reachability

def test_reachable_pairs_all_ordered_pairs_no_self():
    pairs = reachable_pairs(line_topology())
    assert len(pairs) == 4 * 3
    assert all(src != dst for src, dst in pairs)
    assert ("internet", "db") in pairs and ("db", "internet") in pairs


def test_links_are_undirected_and_transitive():
    topology = topo([node("a"), node("b"), node("c")],
                    [{"a": "a", "b": "b"}, {"a": "b", "b": "c"}])
    assert reachable(topology, "c", "a")
    assert reachable(topology, "a", "c")


def test_disconnected_nodes_unreachable():
    topology = topo([node("a"), node("b"), node("island")], [{"a": "a", "b": "b"}])
    assert not reachable(topology, "a", "island")
    assert ("a", "b") in reachable_pairs(topology)


def test_unknown_node_unreachable_not_error():
    assert not reachable(line_topology(), "internet", "nope")


def test_node_cap_enforced():
    nodes = [node(f"n{i}") for i in range(MAX_NODES + 1)]
    with pytest.raises(ValueError):
        reachable_pairs(topo(nodes, []))
    result = verify_network_change(topo(nodes, []), {}, [])
    assert result["passed"] is False
    assert "cap" in result["violations"][0]["evidence"]


def test_duplicate_node_ids_rejected():
    with pytest.raises(ValueError):
        reachable_pairs(topo([node("a"), node("a")], []))


def test_shutdown_node_loses_all_links():
    topology = line_topology()
    topology["nodes"][2]["shutdown"] = True  # app down: db is cut off
    pairs = reachable_pairs(topology)
    assert ("internet", "db") not in pairs
    assert ("internet", "fw") in pairs
    assert all("app" not in pair for pair in pairs)


# ---------------------------------------------------------------- ACL semantics

def test_acl_deny_by_zone_blocks_flow_but_not_others():
    topology = line_topology([{"id": "d1", "src": "internet", "dst": "database",
                               "action": "deny"}])
    assert not reachable(topology, "internet", "db")
    assert reachable(topology, "internet", "app")
    assert reachable(topology, "app", "db")


def test_acl_deny_by_node_id():
    topology = line_topology([{"src": "fw", "dst": "db", "action": "deny"}])
    assert not reachable(topology, "fw", "db")
    assert reachable(topology, "internet", "db")


def test_acl_any_spec():
    topology = line_topology([{"src": "any", "dst": "db", "action": "deny"}])
    assert not reachable(topology, "app", "db")
    assert reachable(topology, "db", "app")


def test_acl_zone_prefix_spec():
    topology = line_topology([{"src": "zone:internet", "dst": "zone:database",
                               "action": "deny"}])
    assert not reachable(topology, "internet", "db")


def test_acl_cidr_dst_matches_node_ip():
    topology = line_topology([{"src": "any", "dst": "10.0.3.0/24", "action": "deny"}])
    assert not reachable(topology, "app", "db")
    assert reachable(topology, "app", "fw")


def test_acl_cidr_src_and_host_spec():
    topology = line_topology([{"src": "203.0.113.0/24", "dst": "host 10.0.3.10",
                               "action": "deny"}])
    assert not reachable(topology, "internet", "db")
    assert reachable(topology, "fw", "db")


def test_acl_wildcard_mask_spec():
    topology = line_topology([{"src": "any", "dst": "10.0.3.0 0.0.0.255",
                               "action": "deny"}])
    assert not reachable(topology, "app", "db")


def test_acl_first_match_allow_before_deny_wins():
    topology = line_topology([
        {"src": "internet", "dst": "db", "action": "allow"},
        {"src": "internet", "dst": "database", "action": "deny"},
    ])
    assert reachable(topology, "internet", "db")


def test_acl_first_match_deny_before_allow_wins():
    topology = line_topology([
        {"src": "internet", "dst": "database", "action": "deny"},
        {"src": "internet", "dst": "db", "action": "allow"},
    ])
    assert not reachable(topology, "internet", "db")


def test_acl_permit_is_allow():
    topology = line_topology([
        {"src": "internet", "dst": "db", "action": "permit"},
        {"src": "any", "dst": "any", "action": "deny"},
    ])
    assert reachable(topology, "internet", "db")
    assert not reachable(topology, "app", "db")


def test_default_deny_blocks_unmatched():
    topology = line_topology(
        [{"src": "app", "dst": "db", "action": "allow"}], default_deny=True)
    assert reachable(topology, "app", "db")
    assert not reachable(topology, "internet", "db")
    assert not reachable(topology, "db", "app")


def test_default_allow_when_no_rule_matches():
    assert reachable(line_topology(), "internet", "db")


def test_port_deny_blocks_only_that_port():
    topology = line_topology([{"src": "internet", "dst": "db", "action": "deny",
                               "protocol": "tcp", "port": 5432}])
    assert not reachable(topology, "internet", "db", port=5432, protocol="tcp")
    assert reachable(topology, "internet", "db", port=443, protocol="tcp")
    # Generic reachability: some other port is still open.
    assert reachable(topology, "internet", "db")
    assert ("internet", "db") in reachable_pairs(topology)


def test_protocol_deny_blocks_only_that_protocol():
    topology = line_topology([{"src": "internet", "dst": "db", "action": "deny",
                               "protocol": "udp"}])
    assert not reachable(topology, "internet", "db", port=53, protocol="udp")
    assert reachable(topology, "internet", "db", port=53, protocol="tcp")
    assert reachable(topology, "internet", "db", protocol="tcp")
    assert reachable(topology, "internet", "db")


def test_port_range_deny():
    topology = line_topology([{"src": "any", "dst": "db", "action": "deny",
                               "protocol": "tcp", "port": "8000-8010"}])
    assert not reachable(topology, "app", "db", port=8005, protocol="tcp")
    assert reachable(topology, "app", "db", port=8011, protocol="tcp")


def test_default_deny_with_single_port_allow_is_generically_reachable():
    topology = line_topology(
        [{"src": "internet", "dst": "app", "action": "allow",
          "protocol": "tcp", "port": 443}], default_deny=True)
    assert reachable(topology, "internet", "app")  # via tcp/443
    assert reachable(topology, "internet", "app", port=443, protocol="tcp")
    assert not reachable(topology, "internet", "app", port=22, protocol="tcp")


def test_device_scoped_acl_only_filters_paths_through_device():
    # Direct internet-db link bypasses the firewall rule.
    topology = line_topology([{"src": "internet", "dst": "database",
                               "action": "deny", "device": "fw"}])
    assert not reachable(topology, "internet", "db")
    topology["links"].append({"a": "internet", "b": "db"})
    assert reachable(topology, "internet", "db")


def test_device_scoped_allow_can_override_global_deny_on_that_path():
    topology = line_topology([
        {"src": "internet", "dst": "db", "action": "allow", "device": "fw"},
        {"src": "internet", "dst": "database", "action": "deny"},
    ])
    assert reachable(topology, "internet", "db")


# ---------------------------------------------------------------- VLANs

def vlan_topology(with_router=False):
    nodes = [node("pc1", ip="10.0.10.11"), node("pc2", ip="10.0.20.11"),
             node("sw", type="switch")]
    links = [{"a": "pc1", "b": "sw"}, {"a": "sw", "b": "pc2"}]
    if with_router:
        nodes.append(node("r1", type="router"))
        links = [{"a": "pc1", "b": "sw"}, {"a": "sw", "b": "r1"},
                 {"a": "r1", "b": "pc2"}]
    return topo(nodes, links, vlans=[
        {"id": 10, "name": "a", "devices": ["pc1"]},
        {"id": 20, "name": "b", "devices": ["pc2"]},
    ])


def test_vlan_isolation_through_plain_switch():
    topology = vlan_topology()
    assert not reachable(topology, "pc1", "pc2")
    assert reachable(topology, "pc1", "sw")


def test_vlan_crossing_via_router_allowed():
    assert reachable(vlan_topology(with_router=True), "pc1", "pc2")


def test_same_vlan_reachable():
    topology = vlan_topology()
    topology["vlans"][1]["devices"] = ["pc2"]
    topology["vlans"][0]["devices"] = ["pc1", "pc2"]
    topology["vlans"] = topology["vlans"][:1]
    assert reachable(topology, "pc1", "pc2")


def test_node_vlan_field():
    topology = topo([node("a", vlan=10), node("b", vlan=20), node("sw", type="switch")],
                    [{"a": "a", "b": "sw"}, {"a": "sw", "b": "b"}])
    assert not reachable(topology, "a", "b")


def test_firewall_counts_as_l3_for_vlan_crossing():
    topology = topo([node("a", vlan=10), node("fw", type="firewall"), node("b", vlan=20)],
                    [{"a": "a", "b": "fw"}, {"a": "fw", "b": "b"}])
    assert reachable(topology, "a", "b")


# ---------------------------------------------------------------- routes

def routed_topology(routes):
    return topo(
        [node("pc", ip="192.168.1.10"), node("r1", type="router", ip="192.168.1.1"),
         node("srv", "database", "server", "10.0.3.10")],
        [{"a": "pc", "b": "r1"}, {"a": "r1", "b": "srv"}], routes=routes)


def test_no_routes_means_forwarding_allowed():
    assert reachable(routed_topology([]), "pc", "srv")


def test_route_covering_dst_allows_transit():
    topology = routed_topology(
        [{"device": "r1", "dst_network": "10.0.3.0/24", "next_hop": "srv"}])
    assert reachable(topology, "pc", "srv")


def test_route_not_covering_dst_blocks_transit():
    topology = routed_topology(
        [{"device": "r1", "dst_network": "10.9.9.0/24", "next_hop": "srv"}])
    assert not reachable(topology, "pc", "srv")
    # The router itself is still reachable from pc (route gate is on leaving r1
    # toward srv; pc has no routes).
    assert reachable(topology, "pc", "r1")


def test_default_route_covers_everything():
    topology = routed_topology(
        [{"device": "r1", "dst_network": "0.0.0.0/0", "next_hop": "srv"}])
    assert reachable(topology, "pc", "srv")
    assert reachable(topology, "srv", "pc")


def test_route_by_zone_name():
    topology = routed_topology(
        [{"device": "r1", "dst_network": "database", "next_hop": "srv"}])
    assert reachable(topology, "pc", "srv")
    assert not reachable(topology, "srv", "pc")  # internal not covered


def test_global_route_applies_to_routers():
    topology = routed_topology([{"dst_network": "10.0.3.0/24", "next_hop": "srv"}])
    assert reachable(topology, "pc", "srv")
    assert not reachable(topology, "srv", "pc")


# ---------------------------------------------------------------- apply_change

def test_apply_change_does_not_mutate_input():
    topology = line_topology()
    snapshot = copy.deepcopy(topology)
    apply_change(topology, {"add_acl": [{"src": "any", "dst": "any", "action": "deny"}],
                            "remove_links": [{"a": "app", "b": "db"}]})
    assert topology == snapshot


def test_apply_add_and_remove_acl_by_id():
    topology = line_topology([{"id": "d1", "src": "internet", "dst": "db",
                               "action": "deny"}])
    assert not reachable(topology, "internet", "db")
    opened = apply_change(topology, {"remove_acl": ["d1"]})
    assert reachable(opened, "internet", "db")
    closed = apply_change(opened, {"add_acl": [{"id": "d2", "src": "internet",
                                                "dst": "db", "action": "deny"}]})
    assert not reachable(closed, "internet", "db")


def test_apply_remove_acl_by_match_dict():
    topology = line_topology([{"src": "internet", "dst": "db", "action": "deny",
                               "protocol": "tcp", "port": 5432}])
    opened = apply_change(topology, {"remove_acl": [
        {"src": "internet", "dst": "db", "action": "deny", "port": "eq 5432"}]})
    assert opened["acl_rules"] == []


def test_apply_add_acl_at_top_overrides_existing_deny():
    topology = line_topology([{"id": "d1", "src": "internet", "dst": "database",
                               "action": "deny"}])
    appended = apply_change(topology, {"add_acl": [
        {"src": "internet", "dst": "db", "action": "allow"}]})
    assert not reachable(appended, "internet", "db")  # deny still first
    inserted = apply_change(topology, {"add_acl": [
        {"src": "internet", "dst": "db", "action": "allow", "position": 0}]})
    assert reachable(inserted, "internet", "db")


def test_apply_add_remove_links_and_set_zone():
    topology = topo([node("a"), node("b"), node("c")], [{"a": "a", "b": "b"}])
    changed = apply_change(topology, {"add_links": [{"a": "b", "b": "c"}],
                                      "set_zone": [{"node": "c", "zone": "database"}]})
    assert reachable(changed, "a", "c")
    assert next(n for n in changed["nodes"] if n["id"] == "c")["zone"] == "database"
    changed = apply_change(changed, {"remove_links": [["b", "c"]]})
    assert not reachable(changed, "a", "c")


def test_apply_add_remove_routes():
    topology = routed_topology(
        [{"device": "r1", "dst_network": "10.9.9.0/24", "next_hop": "srv"}])
    assert not reachable(topology, "pc", "srv")
    changed = apply_change(topology, {
        "remove_routes": [{"device": "r1", "dst_network": "10.9.9.0/24"}],
        "add_routes": [{"device": "r1", "dst_network": "0.0.0.0/0", "next_hop": "srv"}]})
    assert reachable(changed, "pc", "srv")


def test_apply_interface_shutdown_and_no_shutdown():
    topology = line_topology()
    down = apply_change(topology, {"interface_changes": [
        {"interface": "app", "shutdown": True}]})
    assert not reachable(down, "internet", "db")
    up = apply_change(down, {"interface_changes": [
        {"interface": "app", "shutdown": False}]})
    assert reachable(up, "internet", "db")


def test_apply_interface_vlan_and_ip():
    topology = vlan_topology()
    changed = apply_change(topology, {"interface_changes": [
        {"interface": "pc2", "vlan": 10, "ip": "10.0.10.12"}]})
    assert reachable(changed, "pc1", "pc2")
    pc2 = next(n for n in changed["nodes"] if n["id"] == "pc2")
    assert pc2["ip"] == "10.0.10.12"


def test_apply_cli_string_change():
    topology = line_topology()
    changed = apply_change(topology, {"cli": "access-list X deny ip internet database"})
    assert not reachable(changed, "internet", "db")


def test_apply_unknown_link_skipped_with_warning_in_verify():
    result = verify_network_change(line_topology(),
                                   {"add_links": [{"a": "app", "b": "ghost"}]}, [])
    # Fail closed: a change referencing an unknown node is invalid
    # input (typo'd device/node must not silently pass).
    assert result["passed"] is False
    assert result["details"]["invalid_input"] is True
    assert any("ghost" in warning for warning in result["details"]["warnings"])


# ---------------------------------------------------------------- parse_cli

def test_parse_cli_access_list_permit_with_port():
    change = parse_cli("access-list EDGE permit tcp any host 10.0.3.10 eq 5432")
    assert change["unparsed"] == []
    (rule,) = change["add_acl"]
    assert rule["action"] == "allow"
    assert rule["src"] == "any"
    assert rule["dst"] == "10.0.3.10/32"
    assert rule["protocol"] == "tcp"
    assert rule["port"] == 5432
    assert rule["name"] == "EDGE"


def test_parse_cli_access_list_deny_wildcard():
    change = parse_cli("access-list 101 deny ip 203.0.113.0 0.0.0.255 10.0.3.0 0.0.0.255")
    (rule,) = change["add_acl"]
    assert rule["action"] == "deny"
    assert rule["src"] == "203.0.113.0/24"
    assert rule["dst"] == "10.0.3.0/24"
    assert "port" not in rule


def test_parse_cli_access_list_zone_names():
    change = parse_cli("access-list Z deny ip internet database")
    (rule,) = change["add_acl"]
    assert (rule["src"], rule["dst"]) == ("internet", "database")


def test_parse_cli_named_acl_block_with_sequence_numbers():
    change = parse_cli(
        "ip access-list extended EDGE\n"
        " 10 permit tcp any any eq 443\n"
        " 20 deny ip any any\n")
    assert [r["action"] for r in change["add_acl"]] == ["allow", "deny"]
    assert change["add_acl"][0]["port"] == 443
    assert all(r["name"] == "EDGE" for r in change["add_acl"])


def test_parse_cli_no_access_list():
    assert parse_cli("no access-list EDGE")["remove_acl"] == ["EDGE"]
    change = parse_cli("no access-list EDGE deny ip internet database")
    assert change["remove_acl"][0]["src"] == "internet"
    assert change["remove_acl"][0]["action"] == "deny"


def test_parse_cli_ip_route_mask_form():
    change = parse_cli("ip route 10.0.3.0 255.255.255.0 10.0.0.1")
    (route,) = change["add_routes"]
    assert route["dst_network"] == "10.0.3.0/24"
    assert route["next_hop"] == "10.0.0.1"


def test_parse_cli_ip_route_default_and_cidr_forms():
    change = parse_cli("ip route 0.0.0.0 0.0.0.0 203.0.113.1\n"
                       "ip route 10.0.2.0/24 10.0.0.1")
    assert [r["dst_network"] for r in change["add_routes"]] == ["0.0.0.0/0", "10.0.2.0/24"]


def test_parse_cli_no_ip_route_and_hostname_attribution():
    change = parse_cli("hostname fw\n"
                       "ip route 10.0.3.0 255.255.255.0 10.0.0.1\n"
                       "no ip route 10.9.9.0 255.255.255.0 10.0.0.1")
    assert change["add_routes"][0]["device"] == "fw"
    assert change["remove_routes"][0]["dst_network"] == "10.9.9.0/24"
    assert change["remove_routes"][0]["device"] == "fw"


def test_parse_cli_interface_block():
    change = parse_cli(
        "interface GigabitEthernet0/1\n"
        " switchport mode access\n"
        " switchport access vlan 30\n"
        " ip address 10.0.3.1 255.255.255.0\n"
        " no shutdown\n")
    (entry,) = change["interface_changes"]
    assert entry == {"interface": "GigabitEthernet0/1", "mode": "access",
                     "vlan": 30, "ip": "10.0.3.1", "mask": "255.255.255.0",
                     "shutdown": False}


def test_parse_cli_interface_shutdown_one_line_and_block():
    change = parse_cli("interface db shutdown\ninterface app\n shutdown\n")
    by_name = {e["interface"]: e for e in change["interface_changes"]}
    assert by_name["db"]["shutdown"] is True
    assert by_name["app"]["shutdown"] is True


def test_parse_cli_vlan_block_and_extensions():
    change = parse_cli("vlan 30\n name database\nlink app db\nno link fw app\n"
                       "zone app internal")
    assert change["add_vlans"] == [{"id": 30, "devices": [], "name": "database"}]
    assert change["add_links"] == [{"a": "app", "b": "db"}]
    assert change["remove_links"] == [{"a": "fw", "b": "app"}]
    assert change["set_zone"] == [{"node": "app", "zone": "internal"}]


def test_parse_cli_comments_prompts_and_unparsed():
    change = parse_cli(
        "! a comment\n"
        "Router(config)# access-list X deny ip any any\n"
        "frobnicate the wombat\n")
    assert len(change["add_acl"]) == 1
    assert change["unparsed"] == ["frobnicate the wombat"]


def test_parse_cli_empty_text():
    change = parse_cli("")
    assert change["add_acl"] == [] and change["unparsed"] == []


# ---------------------------------------------------------------- policies

def test_policy_forbidden_path_violation_and_pass():
    policies = [{"id": "p1", "type": "forbidden_path",
                 "src": "zone:internet", "dst": "zone:database"}]
    violations = evaluate_policies(line_topology(), policies)
    assert len(violations) == 1
    assert violations[0]["policy_id"] == "p1"
    assert "internet -> db" in violations[0]["evidence"]
    guarded = line_topology([{"src": "internet", "dst": "database", "action": "deny"}])
    assert evaluate_policies(guarded, policies) == []


def test_policy_required_path():
    policies = [{"id": "p1", "type": "required_path", "src": "app", "dst": "db"}]
    assert evaluate_policies(line_topology(), policies) == []
    broken = apply_change(line_topology(), {"remove_links": [{"a": "app", "b": "db"}]})
    violations = evaluate_policies(broken, policies)
    assert len(violations) == 1 and "unreachable" in violations[0]["evidence"]


def test_policy_zone_isolation():
    policies = [{"id": "iso", "type": "zone_isolation",
                 "src_zone": "internet", "dst_zone": "database"}]
    assert len(evaluate_policies(line_topology(), policies)) == 1


def test_policy_with_port():
    topology = line_topology([{"src": "internet", "dst": "db", "action": "deny",
                               "protocol": "tcp", "port": 5432}])
    forbidden_5432 = [{"id": "p", "type": "forbidden_path", "src": "internet",
                       "dst": "db", "port": 5432, "protocol": "tcp"}]
    forbidden_443 = [dict(forbidden_5432[0], port=443)]
    assert evaluate_policies(topology, forbidden_5432) == []
    assert len(evaluate_policies(topology, forbidden_443)) == 1


def test_policy_unknown_nodes_fail_closed():
    policies = [{"id": "p", "type": "forbidden_path", "src": "ghost", "dst": "db"}]
    violations = evaluate_policies(line_topology(), policies)
    assert len(violations) == 1 and "no node pairs" in violations[0]["evidence"]


def test_policy_unknown_type_fails_closed():
    policies = [{"id": "p", "type": "telepathy", "src": "app", "dst": "db"}]
    assert len(evaluate_policies(line_topology(), policies)) == 1


def test_policy_default_deny_marker():
    policies = [{"id": "dd", "type": "default_deny"},
                {"id": "p", "type": "required_path", "src": "app", "dst": "db"}]
    violations = evaluate_policies(line_topology(), policies)
    assert [v["policy_id"] for v in violations] == ["p"]


# ---------------------------------------------------------------- verify + blast

DB_POLICIES = [
    {"id": "no-internet-db", "type": "forbidden_path",
     "src": "zone:internet", "dst": "zone:database",
     "description": "internet must not reach the database"},
    {"id": "app-to-db", "type": "required_path", "src": "app", "dst": "db",
     "description": "app must reach the database"},
]


def test_verify_no_change_passes_with_zero_blast():
    topology = sample_topologies()["three_tier_dc"]
    result = verify_network_change(topology, {}, DB_POLICIES)
    assert result["passed"] is True
    assert result["violations"] == []
    assert result["blast_radius"]["gained"] == []
    assert result["blast_radius"]["lost"] == []
    assert result["blast_radius"]["risk_score"] == 0.0
    assert result["before_reachable"] == result["after_reachable"]


def test_verify_opening_internet_to_database_is_violation_with_blast():
    topology = sample_topologies()["three_tier_dc"]
    result = verify_network_change(topology, {"remove_acl": ["deny-internet-db"]},
                                   DB_POLICIES)
    assert result["passed"] is False
    assert [v["policy_id"] for v in result["violations"]] == ["no-internet-db"]
    assert result["blast_radius"]["gained"] == [{"src": "internet", "dst": "db"}]
    assert result["blast_radius"]["lost"] == []
    assert result["blast_radius"]["affected_nodes"] == ["db", "internet"]
    assert result["after_reachable"] == result["before_reachable"] + 1
    assert result["blast_radius"]["risk_score"] == 25.0  # 20 gained + 5 violation
    assert "internet -> db" in result["evidence"]


def test_verify_opening_via_cli_allow_at_top():
    topology = sample_topologies()["three_tier_dc"]
    change = {"add_acl": [{"src": "internet", "dst": "db", "action": "allow",
                           "position": 0}]}
    result = verify_network_change(topology, change, DB_POLICIES)
    assert result["passed"] is False
    assert {"src": "internet", "dst": "db"} in result["blast_radius"]["gained"]


def test_verify_appended_allow_does_not_open_database():
    # Ordered ACLs: an allow appended after the deny changes nothing.
    topology = sample_topologies()["three_tier_dc"]
    result = verify_network_change(
        topology,
        {"cli": "access-list EDGE permit tcp internet database eq 5432"},
        DB_POLICIES)
    assert result["passed"] is True
    assert result["blast_radius"]["gained"] == []


def test_verify_lost_required_flow_is_violation_and_risky():
    topology = sample_topologies()["three_tier_dc"]
    result = verify_network_change(topology, {"remove_links": [{"a": "fw", "b": "db"}]},
                                   DB_POLICIES)
    assert result["passed"] is False
    assert [v["policy_id"] for v in result["violations"]] == ["app-to-db"]
    lost = {(f["src"], f["dst"]) for f in result["blast_radius"]["lost"]}
    assert ("app", "db") in lost and ("db", "app") in lost
    assert result["details"]["risk_breakdown"]["lost_required_flows"] == 1
    assert result["blast_radius"]["risk_score"] > 12


def test_verify_interface_shutdown_cli_blast_radius():
    topology = sample_topologies()["three_tier_dc"]
    result = verify_network_change(topology, {"cli": "interface db\n shutdown"},
                                   DB_POLICIES)
    assert result["passed"] is False  # app -> db required path lost
    assert result["blast_radius"]["gained"] == []
    assert result["blast_radius"]["lost"]


def test_verify_result_shape():
    result = verify_network_change(line_topology(), {}, DB_POLICIES)
    assert set(result) == {"passed", "violations", "blast_radius",
                           "before_reachable", "after_reachable", "evidence", "details"}
    assert set(result["blast_radius"]) == {"gained", "lost", "affected_nodes",
                                           "risk_score", "summary"}
    assert isinstance(result["passed"], bool)
    assert isinstance(result["blast_radius"]["risk_score"], float)
    assert isinstance(result["evidence"], str) and result["evidence"]


def test_verify_pre_existing_violation_reported_in_details():
    result = verify_network_change(line_topology(), {}, DB_POLICIES)
    assert result["passed"] is False  # internet -> db already open
    assert result["details"]["pre_existing_violation_ids"] == ["no-internet-db"]
    assert result["blast_radius"]["gained"] == []
    assert result["blast_radius"]["risk_score"] == 5.0  # standing violation


def test_risk_ordering_database_worse_than_dmz_worse_than_same_zone():
    topology = sample_topologies()["three_tier_dc"]
    open_db = verify_network_change(topology, {"remove_acl": ["deny-internet-db"]}, [])
    open_internal = verify_network_change(
        topology, {"remove_acl": ["deny-internet-internal"]}, [])
    assert open_db["blast_radius"]["risk_score"] > \
        open_internal["blast_radius"]["risk_score"] > 0
    office = sample_topologies()["small_office"]
    open_office = verify_network_change(office, {"remove_acl": ["deny-inbound"]}, [])
    # internet -> 5 internal nodes at 12 points each saturates higher.
    assert open_office["blast_radius"]["risk_score"] == 60.0
    assert len(open_office["blast_radius"]["gained"]) == 5


def test_risk_score_capped_at_100():
    nodes = [node("internet", "internet", "internet")] + \
            [node(f"db{i}", "database", "server") for i in range(10)] + \
            [node("fw", "dmz", "firewall")]
    links = [{"a": "internet", "b": "fw"}] + \
            [{"a": "fw", "b": f"db{i}"} for i in range(10)]
    topology = topo(nodes, links, acl_rules=[
        {"id": "d", "src": "internet", "dst": "database", "action": "deny"}])
    result = verify_network_change(topology, {"remove_acl": ["d"]}, [])
    assert result["blast_radius"]["risk_score"] == 100.0
    assert "critical" in result["blast_radius"]["summary"]


def test_verify_malformed_topology_fails_gracefully():
    for bad in (None, {}, {"nodes": []}, {"nodes": [{"zone": "x"}]}):
        result = verify_network_change(bad, {}, [])
        assert result["passed"] is False
        assert result["violations"] and result["evidence"]


def test_verify_change_as_cli_string():
    result = verify_network_change(line_topology(),
                                   "access-list X deny ip internet database",
                                   DB_POLICIES)
    assert result["passed"] is True
    assert {"src": "internet", "dst": "db"} in result["blast_radius"]["lost"]


# ---------------------------------------------------------------- samples

def test_sample_topologies_exist_with_expected_zones():
    samples = sample_topologies()
    assert {"small_office", "three_tier_dc"} <= set(samples)
    zones = {n["zone"] for n in samples["three_tier_dc"]["nodes"]}
    assert {"internet", "dmz", "internal", "database", "management"} <= zones
    for topology in samples.values():
        assert len(topology["nodes"]) <= MAX_NODES
        assert all("x" in n and "y" in n for n in topology["nodes"])


def test_sample_small_office_baseline():
    office = sample_topologies()["small_office"]
    assert reachable(office, "pc1", "server")
    assert reachable(office, "pc1", "internet")
    assert not reachable(office, "internet", "pc1")
    assert not reachable(office, "internet", "server")


def test_sample_three_tier_baseline():
    dc = sample_topologies()["three_tier_dc"]
    assert reachable(dc, "internet", "web")
    assert not reachable(dc, "internet", "app")
    assert not reachable(dc, "internet", "db")
    assert not reachable(dc, "internet", "admin")
    assert reachable(dc, "web", "app")
    assert not reachable(dc, "web", "db")
    assert reachable(dc, "app", "db")
    assert reachable(dc, "admin", "db")
    assert not reachable(dc, "db", "internet")
    assert evaluate_policies(dc, DB_POLICIES) == []


def test_sample_topologies_are_fresh_copies():
    first = sample_topologies()
    first["three_tier_dc"]["nodes"].clear()
    assert sample_topologies()["three_tier_dc"]["nodes"]
