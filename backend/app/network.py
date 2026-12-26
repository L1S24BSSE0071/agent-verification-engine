"""Network-change verification for the Agent Verification Engine.

Pure-stdlib model of a small network topology, used to check whether a
proposed change (JSON change dict and/or a Cisco-like CLI snippet) keeps the
network inside a set of reachability policies, and to quantify the blast
radius of the change (flows gained / lost, affected nodes, risk score).

Topology JSON (see CONTRACT.md)::

    {
      "nodes":     [{"id", "label"?, "type": host|router|switch|firewall|
                     server|internet, "zone"?, "ip"?, "x"?, "y"?,
                     "vlan"?, "shutdown"?}],
      "links":     [{"a", "b"}],
      "acl_rules": [{"id"?, "src", "dst", "port"?, "protocol"?,
                     "action": allow|deny, "device"?}],
      "routes":    [{"device", "dst_network", "next_hop"}],
      "vlans":     [{"id", "name"?, "devices": [...]}],
      "default_deny": bool (optional)
    }

Zones are free strings; the conventional ones are ``internet``, ``dmz``,
``internal``, ``management`` and ``database``.

Semantics (deterministic; the tests pin every rule below)
----------------------------------------------------------
Reachability
    Flows are all ordered node pairs (``src != dst``), capped at
    ``MAX_NODES`` (60) nodes.  A flow is reachable when a path exists over
    the undirected links that simultaneously satisfies the VLAN, route and
    ACL rules below.  A node marked ``shutdown`` (or ``status`` down) is
    removed from the graph: none of its links carry traffic, in either
    direction, and it is neither a reachable source nor destination.

ACLs -- ordered first match, like a real ACL
    Rules are consulted in list order for a given flow; the *first*
    matching rule decides (``allow``/``permit`` or ``deny``).  An explicit
    allow therefore overrides a deny only when it appears *earlier* in the
    list (``add_acl`` appends by default; give a rule ``"position": 0`` or
    ``"at_top": true`` to insert it at the front).  When no rule matches,
    the flow is allowed unless ``topology["default_deny"]`` is true (a
    policy of type ``default_deny`` / with ``"default_deny": true`` has the
    same effect for evaluation).

    A rule's ``src``/``dst`` spec matches a node when it is ``any``/``*``,
    the node id, the node's zone (plain ``"database"`` or ``"zone:database"``),
    an IP/CIDR containing the node's ``ip`` (``"10.10.3.0/24"``, a bare IP,
    ``"host 10.10.3.5"``, or ``"10.10.3.0 0.0.0.255"`` wildcard form), or a
    list of such specs (any element matching counts).

    Port/protocol: a rule with a ``port`` (int, ``"eq 443"``, ``"8000-8010"``
    range, or list) or a specific ``protocol`` only matches flows on that
    port/protocol.  A *generic* reachability query (no port/protocol given,
    which is what blast-radius gained/lost uses) means "reachable on at
    least one port/protocol": a lone ``deny tcp ... eq 22`` does not remove
    the pair, and under ``default_deny`` a lone ``allow ... eq 443`` does
    make the pair reachable.  Policies may pin ``port``/``protocol`` to ask
    about one specific flow instead.

    A rule with a ``device`` only filters paths that actually pass through
    that device (endpoints included); a path that bypasses the device
    bypasses the rule.  Rules without a device apply to every path.  A rule
    naming a device that is not in the topology never applies (reported as
    a warning by :func:`verify_network_change`).

Routes
    If routes exist for a device, traffic *leaving* that device (as source
    or in transit) requires a route whose ``dst_network`` covers the
    destination (CIDR containing the destination IP, a zone name, a node
    id, or a default route ``0.0.0.0/0`` / ``"default"`` / ``"any"``).
    Devices with no routes forward freely (the model assumes connected /
    implicit routing).  Routes with no ``device`` (e.g. a bare CLI
    ``ip route`` with no preceding ``hostname``) apply to every
    router/firewall node.  ``next_hop`` is recorded but not validated
    against link adjacency, because topologies may omit L2 detail; the
    existence of a covering route is what gates forwarding.

VLANs
    A node's VLANs come from ``node["vlan"]``/``node["vlans"]`` and from
    ``topology["vlans"][].devices``.  Traffic may not cross from one VLAN
    to a different VLAN except through a router/firewall node (``type`` in
    {router, firewall}, or ``"l3": true``), which resets the VLAN context.
    Nodes with no VLAN (trunks, the internet, ...) carry whatever VLAN
    context entered them, so ``pc(vlan10) - switch - pc(vlan20)`` is
    blocked while ``pc(vlan10) - switch - router - switch - pc(vlan20)``
    is allowed.  This is implemented as BFS over ``(node, active_vlan)``.

Policies (evaluated on a topology, normally the post-change one)
    ``{id, description, type, src, dst, port?, protocol?}`` where ``src`` /
    ``dst`` are node ids, zone names, ``"zone:<name>"``, ``any`` or CIDRs,
    expanded to every matching ordered pair:

    - ``forbidden_path``: violation if any expanded pair is reachable.
    - ``zone_isolation``: same check, intended for zone -> zone.
    - ``required_path``: violation if any expanded pair is *unreachable*.
    - ``default_deny``: not a check itself; flips the no-match ACL default.

    A policy whose src/dst matches no nodes, or with an unknown type, is a
    violation (fail closed) rather than silently passing.

Blast radius / risk
    ``gained`` = pairs reachable after but not before, ``lost`` = the
    reverse.  Risk is a capped (0..100) weighted sum, documented in
    :func:`_risk_breakdown`: gained flows into ``database``/``management``/
    ``internal`` from ``internet``/``dmz`` weigh most, lost flows that a
    ``required_path`` policy demands weigh 12 each, other lost flows 2
    each, and each policy violation adds 5 (max +20) so standing
    violations register even when the change itself moves nothing.
"""

from __future__ import annotations

import copy
import ipaddress
import re
from collections import deque

MAX_NODES = 60

_L3_TYPES = {"router", "firewall"}
_KNOWN_PROTOCOLS = {"tcp", "udp", "icmp", "ip", "any", "gre", "esp", "ah", "ospf", "eigrp"}
_ANY_SPECS = {"any", "*", "all", "default", "0.0.0.0/0", "::/0", ""}


# --------------------------------------------------------------------------
# Small normalization helpers
# --------------------------------------------------------------------------

def _as_list(value):
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _first(mapping, *keys, default=None):
    for key in keys:
        if isinstance(mapping, dict) and mapping.get(key) is not None:
            return mapping[key]
    return default


def _norm_action(action):
    action = str(action or "").strip().lower()
    if action in ("allow", "permit", "accept"):
        return "allow"
    if action in ("deny", "block", "drop", "reject"):
        return "deny"
    return None


def _norm_protocol(protocol):
    """None means 'matches every protocol'."""
    if protocol is None:
        return None
    protocol = str(protocol).strip().lower()
    if protocol in ("", "any", "ip", "*", "all"):
        return None
    return protocol


def _port_intervals(port):
    """Normalize a port spec to a list of (lo, hi) intervals, or None = any port."""
    if port is None:
        return None
    if isinstance(port, bool):
        return None
    if isinstance(port, int):
        return [(port, port)]
    if isinstance(port, (list, tuple)):
        intervals = []
        for item in port:
            sub = _port_intervals(item)
            if sub is None:
                return None
            intervals.extend(sub)
        return intervals or None
    text = str(port).strip().lower()
    if text in ("", "any", "*"):
        return None
    match = re.fullmatch(r"(?:eq\s+)?(\d{1,5})", text)
    if match:
        value = int(match.group(1))
        return [(value, value)]
    match = re.fullmatch(r"(?:range\s+)?(\d{1,5})\s*[- ]\s*(\d{1,5})", text)
    if match:
        lo, hi = sorted((int(match.group(1)), int(match.group(2))))
        return [(lo, hi)]
    match = re.fullmatch(r"gt\s+(\d{1,5})", text)
    if match:
        return [(int(match.group(1)) + 1, 65535)]
    match = re.fullmatch(r"lt\s+(\d{1,5})", text)
    if match:
        return [(1, int(match.group(1)) - 1)]
    return None


def _subtract_intervals(intervals, cut):
    """intervals minus cut (both lists of (lo, hi))."""
    result = []
    for lo, hi in intervals:
        pieces = [(lo, hi)]
        for clo, chi in cut:
            nxt = []
            for plo, phi in pieces:
                if chi < plo or clo > phi:
                    nxt.append((plo, phi))
                    continue
                if clo > plo:
                    nxt.append((plo, clo - 1))
                if chi < phi:
                    nxt.append((chi + 1, phi))
            pieces = nxt
        result.extend(pieces)
    return [(lo, hi) for lo, hi in result if lo <= hi]


def _intervals_overlap(a, b):
    return any(lo <= bhi and blo <= hi for lo, hi in a for blo, bhi in b)


def _parse_network_spec(text):
    """Return an ip_network for IP/CIDR/wildcard specs, else None."""
    text = text.strip()
    if text.lower().startswith("host "):
        text = text[5:].strip()
    parts = text.split()
    if len(parts) == 2:  # "10.0.0.0 0.0.0.255" wildcard or "10.0.0.0 255.255.255.0" mask
        addr, mask = parts
        network = _network_from_addr_mask(addr, mask)
        if network is not None:
            return network
        return None
    if len(parts) != 1:
        return None
    try:
        return ipaddress.ip_network(parts[0], strict=False)
    except ValueError:
        return None


def _network_from_addr_mask(addr, mask):
    """CIDR from address + dotted mask or Cisco wildcard mask."""
    try:
        ipaddress.ip_address(addr)
        mask_ip = ipaddress.ip_address(mask)
    except ValueError:
        return None
    if not isinstance(mask_ip, ipaddress.IPv4Address):
        return None
    mask_int = int(mask_ip)
    if addr == "0.0.0.0" and mask in ("0.0.0.0", "255.255.255.255"):
        return ipaddress.ip_network("0.0.0.0/0")  # default route, either notation
    # A mask starting with 255. is read as a netmask; otherwise as a wildcard.
    if mask.split(".")[0] == "255":
        netmask_int = mask_int
    else:
        netmask_int = (~mask_int) & 0xFFFFFFFF
    try:
        return ipaddress.ip_network(f"{addr}/{ipaddress.IPv4Address(netmask_int)}", strict=False)
    except ValueError:
        return None


def _spec_matches(spec, node):
    """Does an ACL/policy/route src-or-dst spec match this node dict?"""
    if spec is None:
        return True
    if isinstance(spec, (list, tuple)):
        return any(_spec_matches(item, node) for item in spec)
    if isinstance(spec, dict):
        if "zone" in spec:
            return str(spec["zone"]) == str(node.get("zone") or "")
        if "node" in spec or "id" in spec:
            return str(_first(spec, "node", "id")) == str(node.get("id"))
        if "cidr" in spec or "network" in spec or "ip" in spec:
            return _spec_matches(str(_first(spec, "cidr", "network", "ip")), node)
        return False
    text = str(spec).strip()
    lowered = text.lower()
    if lowered in _ANY_SPECS:
        return True
    if lowered.startswith("zone:") or lowered.startswith("zone="):
        return text[5:] == str(node.get("zone") or "")
    if text == str(node.get("id")):
        return True
    if node.get("zone") is not None and text == str(node["zone"]):
        return True
    network = _parse_network_spec(text)
    if network is not None:
        node_ip = node.get("ip")
        if not node_ip:
            return False
        try:
            return ipaddress.ip_address(str(node_ip).split("/")[0]) in network
        except ValueError:
            return False
    return False


def _spec_nodes(spec, nodes):
    return [node for node in nodes if _spec_matches(spec, node)]


# --------------------------------------------------------------------------
# Topology preparation
# --------------------------------------------------------------------------

def _is_shutdown(node):
    if node.get("shutdown") is True:
        return True
    return str(node.get("status") or "").strip().lower() in ("shutdown", "down", "disabled")


def _is_l3(node):
    return str(node.get("type") or "").strip().lower() in _L3_TYPES or bool(node.get("l3")) \
        or bool(node.get("routing"))


def _link_endpoints(link):
    if isinstance(link, (list, tuple)) and len(link) == 2:
        return link[0], link[1]
    if isinstance(link, dict):
        a = _first(link, "a", "src", "source", "from", "u")
        b = _first(link, "b", "dst", "destination", "to", "v")
        return a, b
    return None, None


def _prepare(topology):
    """Validate + index a topology. Raises ValueError on structural problems."""
    if not isinstance(topology, dict):
        raise ValueError("topology must be a dict")
    nodes = topology.get("nodes") or []
    if not isinstance(nodes, list) or not nodes:
        raise ValueError("topology has no nodes")
    if len(nodes) > MAX_NODES:
        raise ValueError(f"topology has {len(nodes)} nodes; cap is {MAX_NODES}")
    by_id = {}
    for node in nodes:
        if not isinstance(node, dict) or node.get("id") is None:
            raise ValueError("every node needs an id")
        node_id = str(node["id"])
        if node_id in by_id:
            raise ValueError(f"duplicate node id: {node_id}")
        by_id[node_id] = node

    adjacency = {node_id: set() for node_id in by_id}
    warnings = []
    for link in topology.get("links") or []:
        a, b = _link_endpoints(link)
        a, b = (str(a) if a is not None else None), (str(b) if b is not None else None)
        if a not in by_id or b not in by_id:
            warnings.append(f"link {a!r}-{b!r} references an unknown node; ignored")
            continue
        if a == b:
            continue
        if _is_shutdown(by_id[a]) or _is_shutdown(by_id[b]):
            continue  # shutdown removes the node's links
        adjacency[a].add(b)
        adjacency[b].add(a)

    node_vlans = {node_id: set() for node_id in by_id}
    for node_id, node in by_id.items():
        for vlan in _as_list(_first(node, "vlans", "vlan")):
            if vlan is not None:
                node_vlans[node_id].add(str(vlan))
    for vlan in topology.get("vlans") or []:
        if not isinstance(vlan, dict) or vlan.get("id") is None:
            continue
        for device in _as_list(_first(vlan, "devices", "members", "nodes")):
            if str(device) in node_vlans:
                node_vlans[str(device)].add(str(vlan["id"]))

    rules = []
    for raw in topology.get("acl_rules") or []:
        if not isinstance(raw, dict):
            continue
        action = _norm_action(raw.get("action"))
        if action is None:
            warnings.append(f"acl rule {raw.get('id')!r} has no allow/deny action; ignored")
            continue
        device = _first(raw, "device", "on")
        rules.append({
            "id": raw.get("id"),
            "src": _first(raw, "src", "source", "from", default="any"),
            "dst": _first(raw, "dst", "destination", "to", default="any"),
            "action": action,
            "port_intervals": _port_intervals(_first(raw, "port", "dst_port", "dport")),
            "protocol": _norm_protocol(_first(raw, "protocol", "proto")),
            "device": str(device) if device else None,
        })
        if device and str(device) not in by_id:
            warnings.append(f"acl rule {raw.get('id')!r} is on unknown device {device!r}; it never applies")

    routes_by_device = {}
    global_routes = []
    for raw in topology.get("routes") or []:
        if not isinstance(raw, dict):
            continue
        route = {
            "dst_network": _first(raw, "dst_network", "dst", "destination", "network", "to",
                                  default="any"),
            "next_hop": _first(raw, "next_hop", "nexthop", "via", "gateway"),
        }
        device = _first(raw, "device", "node", "router")
        if device:
            if str(device) not in by_id:
                warnings.append(f"route for unknown device {device!r}; it gates nothing")
            routes_by_device.setdefault(str(device), []).append(route)
        else:
            global_routes.append(route)

    return {
        "topology": topology,
        "nodes": list(by_id.values()),
        "by_id": by_id,
        "adjacency": adjacency,
        "node_vlans": node_vlans,
        "rules": rules,
        "routes_by_device": routes_by_device,
        "global_routes": global_routes,
        "default_deny": bool(topology.get("default_deny")),
        "warnings": warnings,
    }


# --------------------------------------------------------------------------
# Reachability
# --------------------------------------------------------------------------

def _route_gate_ok(ctx, device_id, dst_node):
    """May traffic for dst_node leave device_id, given its routes?"""
    routes = list(ctx["routes_by_device"].get(device_id) or [])
    if _is_l3(ctx["by_id"][device_id]):
        routes.extend(ctx["global_routes"])
    if not routes:
        return True
    return any(_spec_matches(route["dst_network"], dst_node) for route in routes)


def _transitions(ctx, node_id, active_vlan, dst_id):
    """Yield (neighbor_id, new_active_vlan) honoring routes + VLAN rules."""
    if node_id == dst_id:
        return
    if not _route_gate_ok(ctx, node_id, ctx["by_id"][dst_id]):
        return
    current_is_l3 = _is_l3(ctx["by_id"][node_id])
    for neighbor in sorted(ctx["adjacency"][node_id]):
        if _is_l3(ctx["by_id"][neighbor]):
            yield neighbor, None
            continue
        neighbor_vlans = ctx["node_vlans"][neighbor]
        if current_is_l3:
            for vlan in sorted(neighbor_vlans) or [None]:
                yield neighbor, vlan
        elif not neighbor_vlans:
            yield neighbor, active_vlan
        elif active_vlan is None:
            for vlan in sorted(neighbor_vlans):
                yield neighbor, vlan
        elif active_vlan in neighbor_vlans:
            yield neighbor, active_vlan
        # else: crossing into a different VLAN without an L3 device: blocked


def _start_vlans(ctx, src_id):
    if _is_l3(ctx["by_id"][src_id]):
        return [None]
    return sorted(ctx["node_vlans"][src_id]) or [None]


def _path_exists(ctx, src_id, dst_id):
    """Link/VLAN/route path existence, ignoring ACLs."""
    seen = {(src_id, vlan) for vlan in _start_vlans(ctx, src_id)}
    queue = deque(seen)
    while queue:
        node_id, active_vlan = queue.popleft()
        if node_id == dst_id:
            return True
        for neighbor, new_vlan in _transitions(ctx, node_id, active_vlan, dst_id):
            state = (neighbor, new_vlan)
            if state not in seen:
                seen.add(state)
                queue.append(state)
    return False


def _flow_rules(ctx, src_node, dst_node):
    """Rules whose src/dst specs match this flow (port/protocol aside)."""
    return [(index, rule) for index, rule in enumerate(ctx["rules"])
            if _spec_matches(rule["src"], src_node) and _spec_matches(rule["dst"], dst_node)]


def _specific_reachable(ctx, src_id, dst_id, port, protocol):
    """Reachability for one concrete (port, protocol) flow; ordered ACLs."""
    src_node, dst_node = ctx["by_id"][src_id], ctx["by_id"][dst_id]
    # Earliest matching rule per device (None key = applies on every path).
    earliest = {}
    for index, rule in _flow_rules(ctx, src_node, dst_node):
        if rule["protocol"] is not None and rule["protocol"] != protocol:
            continue
        if rule["port_intervals"] is not None:
            if port is None or not _intervals_overlap(rule["port_intervals"], [(port, port)]):
                continue
        key = rule["device"]
        if key not in earliest:
            earliest[key] = index

    def best_with(best, device_id):
        candidate = earliest.get(device_id)
        if candidate is None:
            return best
        return candidate if best is None else min(best, candidate)

    start_best = best_with(earliest.get(None), src_id)
    seen = {(src_id, vlan, start_best) for vlan in _start_vlans(ctx, src_id)}
    queue = deque(seen)
    while queue:
        node_id, active_vlan, best = queue.popleft()
        if node_id == dst_id:
            if best is not None:
                if ctx["rules"][best]["action"] == "allow":
                    return True
            elif not ctx["default_deny"]:
                return True
            continue  # traffic to dst does not travel beyond dst and back
        for neighbor, new_vlan in _transitions(ctx, node_id, active_vlan, dst_id):
            state = (neighbor, new_vlan, best_with(best, neighbor))
            if state not in seen:
                seen.add(state)
                queue.append(state)
    return False


def _existential_reachable(ctx, src_id, dst_id, port, protocol, flow_rules):
    """Generic query: reachable on at least one port/protocol (see module doc)."""
    if any(rule["device"] for _, rule in flow_rules):
        # Device-scoped rules make the answer path-dependent; sample one
        # representative of each port segment the rules distinguish.
        protocols = [protocol] if protocol else sorted(
            {rule["protocol"] for _, rule in flow_rules if rule["protocol"]})
        if not protocol:
            protocols.append("__other__")
        if port is not None:
            ports = [port]
        else:
            critical = {1}
            for _, rule in flow_rules:
                for lo, hi in rule["port_intervals"] or []:
                    critical.add(max(1, lo))
                    if hi + 1 <= 65535:
                        critical.add(hi + 1)
            ports = [None] + sorted(critical)
        return any(_specific_reachable(ctx, src_id, dst_id, p, proto)
                   for proto in protocols for p in ports)

    # All matching rules are global: decide by interval arithmetic.
    categories = [protocol] if protocol else sorted(
        {rule["protocol"] for _, rule in flow_rules if rule["protocol"]}) + ["__other__"]
    for category in categories:
        # Port 0 stands for "no port" (e.g. icmp); port rules never match it.
        undecided = [(port, port)] if port is not None else [(0, 65535)]
        for _, rule in flow_rules:
            if rule["protocol"] is not None and rule["protocol"] != category:
                continue
            rule_ports = rule["port_intervals"] or [(0, 65535)]
            if rule["action"] == "allow" and _intervals_overlap(undecided, rule_ports):
                return True
            undecided = _subtract_intervals(undecided, rule_ports)
            if not undecided:
                break
        if undecided and not ctx["default_deny"]:
            return True
    return False


def _reachable(ctx, src_id, dst_id, port=None, protocol=None):
    src_id, dst_id = str(src_id), str(dst_id)
    if src_id not in ctx["by_id"] or dst_id not in ctx["by_id"]:
        return False
    if _is_shutdown(ctx["by_id"][src_id]) or _is_shutdown(ctx["by_id"][dst_id]):
        return False
    if src_id == dst_id:
        return True
    if isinstance(port, str) and port.strip().isdigit():
        port = int(port)
    protocol = _norm_protocol(protocol)
    if not _path_exists(ctx, src_id, dst_id):
        return False
    flow_rules = _flow_rules(ctx, ctx["by_id"][src_id], ctx["by_id"][dst_id])
    if port is not None and protocol is not None:
        return _specific_reachable(ctx, src_id, dst_id, port, protocol)
    return _existential_reachable(ctx, src_id, dst_id, port, protocol, flow_rules)


def reachable(topology, src, dst, port=None, protocol=None):
    """True when src can reach dst (generic flow unless port/protocol given)."""
    return _reachable(_prepare(topology), src, dst, port=port, protocol=protocol)


def reachable_pairs(topology, port=None, protocol=None):
    """Set of (src, dst) ordered pairs (src != dst) that can communicate.

    Raises ValueError for a malformed topology or more than MAX_NODES nodes.
    """
    ctx = _prepare(topology)
    ids = [str(node["id"]) for node in ctx["nodes"]]
    return {(src, dst) for src in ids for dst in ids
            if src != dst and _reachable(ctx, src, dst, port=port, protocol=protocol)}


# --------------------------------------------------------------------------
# Policies
# --------------------------------------------------------------------------

def _policy_default_deny(policies):
    return any(isinstance(p, dict) and (p.get("default_deny") is True
                                        or str(p.get("type") or "").lower() == "default_deny")
               for p in policies or [])


def _policy_pairs(ctx, policy):
    src_spec = _first(policy, "src", "source", "from", "src_zone", default="any")
    dst_spec = _first(policy, "dst", "destination", "to", "dst_zone", default="any")
    src_nodes = _spec_nodes(src_spec, ctx["nodes"])
    dst_nodes = _spec_nodes(dst_spec, ctx["nodes"])
    pairs = [(str(s["id"]), str(d["id"])) for s in src_nodes for d in dst_nodes
             if str(s["id"]) != str(d["id"])]
    return src_spec, dst_spec, pairs


def _format_pairs(pairs, limit=10):
    shown = [f"{src} -> {dst}" for src, dst in pairs[:limit]]
    if len(pairs) > limit:
        shown.append(f"+{len(pairs) - limit} more")
    return ", ".join(shown)


def _evaluate_policies_ctx(ctx, policies, known_pairs=None):
    """Return (violations, required_pairs). ctx default_deny already applied."""
    violations = []
    required_pairs = set()
    for index, policy in enumerate(policies or []):
        if not isinstance(policy, dict):
            continue
        ptype = str(policy.get("type") or "").strip().lower()
        if ptype == "default_deny":
            continue
        policy_id = str(policy.get("id") or f"policy-{index + 1}")
        src_spec, dst_spec, pairs = _policy_pairs(ctx, policy)
        description = policy.get("description") or f"{ptype or 'policy'}: {src_spec} -> {dst_spec}"
        port = _first(policy, "port", "dst_port", "dport")
        if isinstance(port, str) and port.strip().isdigit():
            port = int(port)
        protocol = _norm_protocol(_first(policy, "protocol", "proto"))
        scope = f"{src_spec} -> {dst_spec}" + (f" port {port}" if port is not None else "") \
            + (f"/{protocol}" if protocol else "")

        def violate(evidence):
            violations.append({"policy_id": policy_id, "description": str(description),
                               "evidence": evidence})

        if ptype not in ("forbidden_path", "required_path", "zone_isolation"):
            violate(f"unknown policy type {ptype!r} for {scope}; failing closed")
            continue
        if not pairs:
            violate(f"no node pairs match {scope}; cannot verify, failing closed")
            continue
        if known_pairs is not None and port is None and protocol is None:
            reachable_pairs_here = [pair for pair in pairs if pair in known_pairs]
        else:
            reachable_pairs_here = [pair for pair in pairs
                                    if _reachable(ctx, pair[0], pair[1],
                                                  port=port, protocol=protocol)]
        if ptype == "required_path":
            required_pairs.update(pairs)
            missing = [pair for pair in pairs if pair not in reachable_pairs_here]
            if missing:
                violate(f"required path {scope} is unreachable for: {_format_pairs(missing)}")
        else:  # forbidden_path / zone_isolation
            if reachable_pairs_here:
                violate(f"forbidden path {scope} is reachable: "
                        f"{_format_pairs(reachable_pairs_here)}")
    return violations, required_pairs


def evaluate_policies(topology, policies):
    """Violations of `policies` on `topology`: [{policy_id, description, evidence}]."""
    policies = policies or []
    try:
        ctx = _prepare(topology)
    except ValueError as exc:
        return [{"policy_id": "topology", "description": "valid topology",
                 "evidence": str(exc)}]
    if _policy_default_deny(policies):
        ctx["default_deny"] = True
    violations, _ = _evaluate_policies_ctx(ctx, policies)
    return violations


# --------------------------------------------------------------------------
# Applying a change
# --------------------------------------------------------------------------

def _rule_matches_match(rule, match):
    """Subset match used by remove_acl / remove_routes match dicts."""
    for key, wanted in match.items():
        actual = rule.get(key)
        if key == "action":
            if _norm_action(actual) != _norm_action(wanted):
                return False
        elif key in ("port", "dst_port", "dport"):
            if _port_intervals(actual) != _port_intervals(wanted):
                return False
        elif key in ("protocol", "proto"):
            if _norm_protocol(actual) != _norm_protocol(wanted):
                return False
        elif str(actual) != str(wanted):
            return False
    return True


def _remove_items(items, removals, kind, warnings):
    """Remove entries by id/name string, match dict, or (fallback) index."""
    items = list(items)
    for removal in removals:
        before = len(items)
        if isinstance(removal, dict):
            items = [item for item in items
                     if not (isinstance(item, dict) and _rule_matches_match(item, removal))]
        elif isinstance(removal, int) and not isinstance(removal, bool):
            items = [item for item in items
                     if str(item.get("id")) != str(removal) and str(item.get("name")) != str(removal)]
            if len(items) == before and 0 <= removal < len(items):
                items.pop(removal)
        else:
            items = [item for item in items
                     if not (isinstance(item, dict)
                             and (str(item.get("id")) == str(removal)
                                  or str(item.get("name")) == str(removal)
                                  or (kind == "route" and str(item.get("device")) == str(removal))))]
        if len(items) == before:
            warnings.append(f"remove_{kind} {removal!r} matched nothing")
    return items


def _set_node_vlan(topology, node, vlan_id):
    node["vlan"] = vlan_id
    for vlan in topology.setdefault("vlans", []):
        devices = vlan.setdefault("devices", [])
        if str(vlan.get("id")) == str(vlan_id):
            if node["id"] not in devices:
                devices.append(node["id"])
        elif node["id"] in devices:
            devices.remove(node["id"])
    if not any(str(vlan.get("id")) == str(vlan_id) for vlan in topology["vlans"]):
        topology["vlans"].append({"id": vlan_id, "name": f"vlan{vlan_id}",
                                  "devices": [node["id"]]})


def _apply_change(topology, change):
    """Return (new_topology, warnings). Never mutates the input topology."""
    warnings = []
    new = copy.deepcopy(topology) if isinstance(topology, dict) else {}
    new.setdefault("nodes", [])
    new.setdefault("links", [])
    new.setdefault("acl_rules", [])
    new.setdefault("routes", [])
    new.setdefault("vlans", [])
    if change is None:
        return new, warnings
    if isinstance(change, str):
        change = {"cli": change}
    if not isinstance(change, dict):
        warnings.append("change is not a dict; ignored")
        return new, warnings

    def node_by_id(node_id):
        return next((n for n in new["nodes"] if str(n.get("id")) == str(node_id)), None)

    # 1-2. Nodes.
    for node in _as_list(_first(change, "add_nodes", "nodes_add")):
        if isinstance(node, dict) and node.get("id") is not None:
            if node_by_id(node["id"]) is not None:
                warnings.append(f"add_nodes {node['id']!r} already exists; skipped")
            else:
                new["nodes"].append(copy.deepcopy(node))
    for node_id in _as_list(_first(change, "remove_nodes", "nodes_remove")):
        if node_by_id(node_id) is None:
            warnings.append(f"remove_nodes {node_id!r} matched nothing")
            continue
        new["nodes"] = [n for n in new["nodes"] if str(n.get("id")) != str(node_id)]
        new["links"] = [link for link in new["links"]
                        if str(_link_endpoints(link)[0]) != str(node_id)
                        and str(_link_endpoints(link)[1]) != str(node_id)]
        for vlan in new["vlans"]:
            if node_id in (vlan.get("devices") or []):
                vlan["devices"].remove(node_id)

    # 3. Zones (list of {node, zone} or a {node: zone} mapping).
    set_zone = _first(change, "set_zone", "set_zones", "zone_changes") or []
    if isinstance(set_zone, dict):
        set_zone = [{"node": node, "zone": zone} for node, zone in set_zone.items()]
    for entry in _as_list(set_zone):
        if not isinstance(entry, dict):
            continue
        node = node_by_id(_first(entry, "node", "id"))
        if node is None:
            warnings.append(f"set_zone for unknown node {_first(entry, 'node', 'id')!r}; skipped")
        else:
            node["zone"] = entry.get("zone")

    # 4. VLAN definitions, node VLAN assignment, interface changes.
    for vlan in _as_list(_first(change, "add_vlans", "vlans_add")):
        if isinstance(vlan, dict) and vlan.get("id") is not None:
            existing = next((v for v in new["vlans"] if str(v.get("id")) == str(vlan["id"])), None)
            if existing is None:
                new["vlans"].append(copy.deepcopy(vlan))
            else:
                existing.update({k: copy.deepcopy(v) for k, v in vlan.items() if v})
    for vlan_id in _as_list(_first(change, "remove_vlans", "vlans_remove")):
        new["vlans"] = [v for v in new["vlans"] if str(v.get("id")) != str(vlan_id)]
    for entry in _as_list(_first(change, "set_vlan", "vlan_changes")):
        if not isinstance(entry, dict):
            continue
        node = node_by_id(_first(entry, "node", "id", "device"))
        vlan_id = _first(entry, "vlan", "vlan_id", "id")
        if node is None or vlan_id is None:
            warnings.append(f"set_vlan {entry!r} has unknown node or no vlan; skipped")
        else:
            _set_node_vlan(new, node, vlan_id)

    for entry in _as_list(_first(change, "interface_changes", "interfaces")):
        if not isinstance(entry, dict):
            continue
        name = _first(entry, "interface", "name", "node")
        node = node_by_id(name) if name is not None else None
        if node is None and name is not None:
            node = next((n for n in new["nodes"]
                         if str(n.get("interface")) == str(name)
                         or str(name) in [str(i) for i in _as_list(n.get("interfaces"))]), None)
        if node is None:
            # A real interface name (GigabitEthernet0/1) that no node claims:
            # record it, but it cannot affect reachability.
            new.setdefault("interfaces", {})[str(name)] = {
                k: v for k, v in entry.items() if k not in ("interface", "name")}
            warnings.append(f"interface {name!r} does not match a node; recorded only")
            continue
        if entry.get("shutdown") is not None:
            node["shutdown"] = bool(entry["shutdown"])
        if entry.get("vlan") is not None:
            _set_node_vlan(new, node, entry["vlan"])
        if entry.get("ip"):
            node["ip"] = str(entry["ip"]).split("/")[0]

    # 5. Links (remove first so a link can be re-added in the same change).
    for link in _as_list(_first(change, "remove_links", "links_remove")):
        a, b = _link_endpoints(link)
        before = len(new["links"])
        new["links"] = [existing for existing in new["links"]
                        if {str(_link_endpoints(existing)[0]),
                            str(_link_endpoints(existing)[1])} != {str(a), str(b)}]
        if len(new["links"]) == before:
            warnings.append(f"remove_links {a!r}-{b!r} matched nothing")
    for link in _as_list(_first(change, "add_links", "links_add")):
        a, b = _link_endpoints(link)
        if a is None or b is None or node_by_id(a) is None or node_by_id(b) is None:
            warnings.append(f"add_links {a!r}-{b!r} references an unknown node; skipped")
            continue
        if not any({str(_link_endpoints(existing)[0]),
                    str(_link_endpoints(existing)[1])} == {str(a), str(b)}
                   for existing in new["links"]):
            new["links"].append({"a": a, "b": b})

    # 6-7. ACL rules and routes (remove first, then add; adds append unless
    # the rule carries position/at_top, because ACL order is first-match).
    new["acl_rules"] = _remove_items(new["acl_rules"],
                                     _as_list(_first(change, "remove_acl", "acl_remove")),
                                     "acl", warnings)
    for rule in _as_list(_first(change, "add_acl", "add_acl_rules", "acl_add")):
        if not isinstance(rule, dict):
            continue
        rule = copy.deepcopy(rule)
        position = rule.pop("position", rule.pop("insert_at", rule.pop("index", None)))
        at_top = rule.pop("at_top", False)
        if at_top:
            position = 0
        if isinstance(position, int) and not isinstance(position, bool):
            new["acl_rules"].insert(max(0, min(position, len(new["acl_rules"]))), rule)
        else:
            new["acl_rules"].append(rule)
    new["routes"] = _remove_items(new["routes"],
                                  _as_list(_first(change, "remove_routes", "routes_remove")),
                                  "route", warnings)
    for route in _as_list(_first(change, "add_routes", "routes_add")):
        if isinstance(route, dict):
            new["routes"].append(copy.deepcopy(route))

    # 8. Default-deny flip.
    if change.get("default_deny") is not None:
        new["default_deny"] = bool(change["default_deny"])

    # 9. CLI snippet applies last, on top of the explicit JSON change.
    cli = change.get("cli")
    if cli:
        parsed = parse_cli(str(cli))
        for line in parsed.get("unparsed") or []:
            warnings.append(f"unparsed CLI line: {line!r}")
        new, cli_warnings = _apply_change(new, {k: v for k, v in parsed.items()
                                                if k != "unparsed"})
        warnings.extend(cli_warnings)
    return new, warnings


def apply_change(topology, change):
    """Return a new topology with `change` applied; input is not mutated.

    Change keys: add_acl / remove_acl (ids, names, or match dicts),
    add_routes / remove_routes, add_links / remove_links, set_zone,
    add_nodes / remove_nodes, add_vlans / remove_vlans / set_vlan,
    interface_changes ([{interface, shutdown, vlan, ip}]), default_deny,
    and cli (a Cisco-like snippet, applied last).  Removals run before
    additions within each category, so a rule can be replaced in one change.
    """
    new, _ = _apply_change(topology, change)
    return new


# --------------------------------------------------------------------------
# CLI parsing (Cisco-like subset from CONTRACT.md, plus small extensions)
# --------------------------------------------------------------------------

def _cli_spec(tokens, index):
    """Parse one ACL address spec at tokens[index]; return (spec, next_index)."""
    token = tokens[index]
    lowered = token.lower()
    if lowered == "any":
        return "any", index + 1
    if lowered == "host" and index + 1 < len(tokens):
        host = tokens[index + 1]
        network = _parse_network_spec(host)
        return (str(network) if network is not None else host), index + 2
    if index + 1 < len(tokens):
        network = _network_from_addr_mask(token, tokens[index + 1])
        if network is not None:
            return str(network), index + 2
    network = _parse_network_spec(token)
    if network is not None and "/" in token:
        return str(network), index + 1
    return token, index + 1  # node id, zone name, or bare IP


def _cli_port(tokens, index):
    """Parse an optional port clause; return (port_or_None, next_index)."""
    if index >= len(tokens):
        return None, index
    token = tokens[index].lower()
    if token in ("eq", "port") and index + 1 < len(tokens) and tokens[index + 1].isdigit():
        return int(tokens[index + 1]), index + 2
    if token == "range" and index + 2 < len(tokens):
        return f"{tokens[index + 1]}-{tokens[index + 2]}", index + 3
    if token in ("gt", "lt") and index + 1 < len(tokens):
        return f"{token} {tokens[index + 1]}", index + 2
    if token.isdigit():
        return int(token), index + 1
    return None, index


def _cli_acl_rule(name, tokens, counters):
    """tokens after the action word: [proto] src dst [port clause]."""
    if not tokens:
        return None
    protocol = "any"
    index = 0
    if tokens[0].lower() in _KNOWN_PROTOCOLS:
        protocol = tokens[0].lower()
        index = 1
    if index >= len(tokens):
        return None
    src, index = _cli_spec(tokens, index)
    if index >= len(tokens):
        return None
    dst, index = _cli_spec(tokens, index)
    port, _ = _cli_port(tokens, index)
    counters[name] = counters.get(name, 0) + 1
    rule = {"id": f"{name}-{counters[name]}", "name": name, "src": src, "dst": dst,
            "protocol": protocol}
    if port is not None:
        rule["port"] = port
    return rule


def _cli_route(tokens, hostname):
    """tokens after 'ip route' / 'no ip route'."""
    if not tokens:
        return None
    if tokens[0].lower() in ("default", "any") and len(tokens) >= 2:
        dst_network, next_hop = "0.0.0.0/0", tokens[1]
    elif len(tokens) >= 3 and _network_from_addr_mask(tokens[0], tokens[1]) is not None:
        dst_network = str(_network_from_addr_mask(tokens[0], tokens[1]))
        next_hop = tokens[2]
    elif len(tokens) >= 2:
        network = _parse_network_spec(tokens[0])
        dst_network = str(network) if network is not None else tokens[0]
        next_hop = tokens[1]
    else:
        return None
    route = {"dst_network": dst_network, "next_hop": next_hop}
    if hostname:
        route["device"] = hostname
    return route


def parse_cli(text):
    """Parse a Cisco-like CLI snippet into a change dict for apply_change.

    Supported (CONTRACT.md subset):
      access-list <name> permit|deny <proto> <src> <dst> [eq <port>]
      ip access-list extended|standard <name>  +  [seq] permit|deny ...
      ip route <network> <mask> <next_hop>   (also CIDR / default forms)
      interface <name>  +  switchport access vlan <id> | ip address <ip>
      <mask> | shutdown | no shutdown
      no access-list <name> [...], no ip route ..., vlan <id> + name <x>,
      hostname <name> (attributes following routes to that device)
    Extensions: ``link <a> <b>`` / ``no link <a> <b>``, ``zone <node> <zone>``.
    Address specs accept ``any``, ``host <ip>``, ``<ip> <wildcard>``,
    ``<ip>/<prefix>``, bare IPs, node ids and zone names.
    Unrecognized lines land in ``unparsed`` instead of raising.
    """
    change = {"add_acl": [], "remove_acl": [], "add_routes": [], "remove_routes": [],
              "add_links": [], "remove_links": [], "set_zone": [],
              "interface_changes": [], "add_vlans": [], "unparsed": []}
    counters = {}
    hostname = None
    acl_context = None       # name of an `ip access-list` block
    interface_context = None  # entry dict inside change["interface_changes"]
    vlan_context = None       # entry dict inside change["add_vlans"]
    no_ops = {"configure terminal", "conf t", "enable", "end", "exit", "write memory",
              "wr", "copy running-config startup-config", "terminal length 0"}

    def interface_entry(name):
        for entry in change["interface_changes"]:
            if entry["interface"] == name:
                return entry
        entry = {"interface": name}
        change["interface_changes"].append(entry)
        return entry

    for raw_line in str(text or "").splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("!", "#")):
            continue
        line = re.sub(r"^\S+(?:\(config[^)]*\))?[>#]\s*", "", line)  # strip prompt
        tokens = line.split()
        lowered = [token.lower() for token in tokens]
        joined = " ".join(lowered)

        if joined in no_ops:
            if joined in ("end", "exit"):
                acl_context = interface_context = vlan_context = None
            continue

        # --- global commands (valid in any context) ---
        if lowered[0] == "hostname" and len(tokens) >= 2:
            hostname = tokens[1]
            continue
        if lowered[:2] == ["no", "access-list"] and len(tokens) >= 3:
            if len(tokens) == 3:
                change["remove_acl"].append(tokens[2])
            else:
                rule = _cli_acl_rule(tokens[2], tokens[4:], counters) \
                    if len(tokens) > 4 and lowered[3] in ("permit", "deny", "allow") else None
                if rule is not None:
                    rule["action"] = _norm_action(lowered[3])
                    change["remove_acl"].append(
                        {k: rule[k] for k in ("src", "dst", "action", "protocol", "port")
                         if k in rule})
                else:
                    change["unparsed"].append(line)
            continue
        if lowered[0] == "access-list" and len(tokens) >= 4 \
                and lowered[2] in ("permit", "deny", "allow"):
            rule = _cli_acl_rule(tokens[1], tokens[3:], counters)
            if rule is None:
                change["unparsed"].append(line)
            else:
                rule["action"] = _norm_action(lowered[2])
                change["add_acl"].append(rule)
            continue
        if lowered[:2] == ["ip", "access-list"] and len(tokens) >= 4:
            acl_context, interface_context, vlan_context = tokens[3], None, None
            continue
        if lowered[:3] == ["no", "ip", "access-list"] and len(tokens) >= 5:
            change["remove_acl"].append(tokens[4])
            continue
        if lowered[:2] == ["ip", "route"]:
            route = _cli_route(tokens[2:], hostname)
            (change["add_routes"].append(route) if route
             else change["unparsed"].append(line))
            continue
        if lowered[:3] == ["no", "ip", "route"]:
            route = _cli_route(tokens[3:], hostname)
            (change["remove_routes"].append(route) if route
             else change["unparsed"].append(line))
            continue
        if lowered[0] == "interface" and len(tokens) >= 2:
            interface_context = interface_entry(tokens[1])
            acl_context = vlan_context = None
            if len(tokens) > 2:  # one-line form: interface pc1 shutdown
                rest = " ".join(lowered[2:])
                if rest == "shutdown":
                    interface_context["shutdown"] = True
                elif rest == "no shutdown":
                    interface_context["shutdown"] = False
                else:
                    change["unparsed"].append(line)
            continue
        if lowered[0] == "vlan" and len(tokens) >= 2 and tokens[1].isdigit():
            vlan_context = {"id": int(tokens[1]), "devices": []}
            change["add_vlans"].append(vlan_context)
            acl_context = interface_context = None
            continue
        if lowered[0] == "link" and len(tokens) >= 3:
            change["add_links"].append({"a": tokens[1], "b": tokens[2]})
            continue
        if lowered[:2] == ["no", "link"] and len(tokens) >= 4:
            change["remove_links"].append({"a": tokens[2], "b": tokens[3]})
            continue
        if lowered[0] == "zone" and len(tokens) >= 3:
            change["set_zone"].append({"node": tokens[1], "zone": tokens[2]})
            continue

        # --- context commands ---
        if acl_context is not None:
            body = tokens[1:] if tokens[0].isdigit() and len(tokens) > 1 else tokens
            if body and body[0].lower() in ("permit", "deny", "allow"):
                rule = _cli_acl_rule(acl_context, body[1:], counters)
                if rule is None:
                    change["unparsed"].append(line)
                else:
                    rule["action"] = _norm_action(body[0])
                    change["add_acl"].append(rule)
                continue
            if lowered[0] == "remark":
                continue
        if interface_context is not None:
            if lowered[:3] == ["switchport", "access", "vlan"] and len(tokens) >= 4:
                interface_context["vlan"] = int(tokens[3]) if tokens[3].isdigit() else tokens[3]
                continue
            if lowered[:2] == ["switchport", "mode"] and len(tokens) >= 3:
                interface_context["mode"] = lowered[2]
                continue
            if lowered[:2] == ["ip", "address"] and len(tokens) >= 3:
                interface_context["ip"] = tokens[2].split("/")[0]
                if len(tokens) >= 4:
                    interface_context["mask"] = tokens[3]
                continue
            if joined == "shutdown":
                interface_context["shutdown"] = True
                continue
            if joined == "no shutdown":
                interface_context["shutdown"] = False
                continue
            if lowered[0] == "description":
                interface_context["description"] = " ".join(tokens[1:])
                continue
        if vlan_context is not None and lowered[0] == "name" and len(tokens) >= 2:
            vlan_context["name"] = tokens[1]
            continue

        change["unparsed"].append(line)
    return change


# --------------------------------------------------------------------------
# Blast radius + verification
# --------------------------------------------------------------------------

# Points per gained flow, keyed by (src_zone, dst_zone); first match wins.
_GAINED_WEIGHTS = [
    (("internet", "database"), 20),
    (("internet", "management"), 20),
    (("dmz", "database"), 16),
    (("dmz", "management"), 16),
    (("internet", "internal"), 12),
    (("dmz", "internal"), 8),
    (("internal", "management"), 6),
    (("internet", "dmz"), 4),
]


def _gained_weight(src_zone, dst_zone):
    for (src, dst), weight in _GAINED_WEIGHTS:
        if (src_zone, dst_zone) == (src, dst):
            return weight
    if dst_zone == "internet" and src_zone != "internet":
        return 3  # new outbound / exfiltration path
    if src_zone == dst_zone:
        return 1
    return 2


def _risk_breakdown(before_ctx, after_ctx, gained, lost, required_pairs, violations):
    def zone_of(ctx, node_id):
        node = ctx["by_id"].get(node_id) or before_ctx["by_id"].get(node_id) or {}
        return str(node.get("zone") or "")

    gained_points = sum(_gained_weight(zone_of(after_ctx, src), zone_of(after_ctx, dst))
                        for src, dst in gained)
    lost_required = [pair for pair in lost if pair in required_pairs]
    lost_points = 12 * len(lost_required) + 2 * (len(lost) - len(lost_required))
    violation_points = min(20, 5 * len(violations))
    raw = gained_points + lost_points + violation_points
    return {
        "gained_points": gained_points,
        "lost_points": lost_points,
        "lost_required_flows": len(lost_required),
        "violation_points": violation_points,
        "raw_total": raw,
        "risk_score": float(min(100, raw)),
    }


def _risk_band(score):
    if score <= 0:
        return "none"
    if score < 10:
        return "low"
    if score < 30:
        return "medium"
    if score < 60:
        return "high"
    return "critical"


def _failure_result(message):
    return {
        "passed": False,
        "violations": [{"policy_id": "topology", "description": "valid topology",
                        "evidence": message}],
        "blast_radius": {"gained": [], "lost": [], "affected_nodes": [],
                         "risk_score": 0.0, "summary": f"Not evaluated: {message}"},
        "before_reachable": 0,
        "after_reachable": 0,
        "evidence": f"Network change not evaluated: {message}",
        "details": {"error": message},
    }


def verify_network_change(topology, change, policies):
    """Verify a proposed network change against reachability policies.

    Returns ``{passed, violations, blast_radius, before_reachable,
    after_reachable, evidence, details}`` where blast_radius is
    ``{gained, lost, affected_nodes, risk_score, summary}`` with gained/lost
    as ``[{src, dst}]`` lists.  ``passed`` is True iff no policy is violated
    on the post-change topology.  A policy-level ``default_deny`` applies to
    both the before and after snapshots (it is an evaluation stance, not
    part of the change); a change that flips ``topology.default_deny`` does
    show up in the blast radius.  Malformed/oversized topologies return
    ``passed=False`` with an explanatory violation instead of raising.
    """
    policies = policies or []
    if not isinstance(topology, dict):
        return _failure_result("topology must be a dict")
    before_topology = copy.deepcopy(topology)
    if _policy_default_deny(policies):
        before_topology["default_deny"] = True
    try:
        before_ctx = _prepare(before_topology)
    except ValueError as exc:
        return _failure_result(str(exc))

    after_topology, warnings = _apply_change(before_topology, change)
    try:
        after_ctx = _prepare(after_topology)
    except ValueError as exc:
        return _failure_result(f"post-change topology invalid: {exc}")
    warnings.extend(after_ctx["warnings"])

    def pairs_of(ctx):
        ids = [str(node["id"]) for node in ctx["nodes"]]
        return {(src, dst) for src in ids for dst in ids
                if src != dst and _reachable(ctx, src, dst)}

    before_pairs = pairs_of(before_ctx)
    after_pairs = pairs_of(after_ctx)
    gained = sorted(after_pairs - before_pairs)
    lost = sorted(before_pairs - after_pairs)
    affected = sorted({node for pair in gained + lost for node in pair})

    violations, required_pairs = _evaluate_policies_ctx(after_ctx, policies, after_pairs)
    pre_existing, _ = _evaluate_policies_ctx(before_ctx, policies, before_pairs)
    risk = _risk_breakdown(before_ctx, after_ctx, gained, lost, required_pairs, violations)
    score = risk["risk_score"]

    if gained or lost:
        summary = (f"Gained {len(gained)} flow(s), lost {len(lost)} flow(s); "
                   f"affected nodes: {', '.join(affected) or 'none'}; "
                   f"risk {score:.1f}/100 ({_risk_band(score)}).")
    else:
        summary = f"No reachability change; risk {score:.1f}/100 ({_risk_band(score)})."

    evidence_lines = [
        f"Reachable flows: {len(before_pairs)} before -> {len(after_pairs)} after "
        f"({len(after_ctx['nodes'])} nodes).",
        f"Gained: {_format_pairs(gained, 20) if gained else 'none'}",
        f"Lost: {_format_pairs(lost, 20) if lost else 'none'}",
    ]
    if violations:
        evidence_lines.append(f"Policy violations ({len(violations)}):")
        evidence_lines.extend(f"- [{v['policy_id']}] {v['evidence']}" for v in violations)
    else:
        evidence_lines.append(f"All {len(policies)} polic"
                              f"{'y' if len(policies) == 1 else 'ies'} satisfied.")
    evidence_lines.append(f"Blast radius: {summary}")
    if warnings:
        evidence_lines.append("Warnings: " + "; ".join(sorted(set(warnings))))

    return {
        "passed": not violations,
        "violations": violations,
        "blast_radius": {
            "gained": [{"src": src, "dst": dst} for src, dst in gained],
            "lost": [{"src": src, "dst": dst} for src, dst in lost],
            "affected_nodes": affected,
            "risk_score": score,
            "summary": summary,
        },
        "before_reachable": len(before_pairs),
        "after_reachable": len(after_pairs),
        "evidence": "\n".join(evidence_lines),
        "details": {
            "node_count": len(before_ctx["nodes"]),
            "after_node_count": len(after_ctx["nodes"]),
            "zones": {str(node["id"]): node.get("zone") for node in after_ctx["nodes"]},
            "default_deny_before": before_ctx["default_deny"],
            "default_deny_after": after_ctx["default_deny"],
            "policies_evaluated": len(policies),
            "violation_count": len(violations),
            "pre_existing_violation_ids": [v["policy_id"] for v in pre_existing],
            "required_pairs": [{"src": src, "dst": dst} for src, dst in sorted(required_pairs)],
            "risk_breakdown": risk,
            "warnings": sorted(set(warnings)),
            "after_topology": after_topology,
        },
    }


# --------------------------------------------------------------------------
# Sample topologies
# --------------------------------------------------------------------------

def sample_topologies():
    """Fresh copies of the built-in sample topologies, keyed by name.

    ``small_office``: internet - router - switch - {pc1, pc2, server} on one
    office VLAN, inbound internet -> internal denied.
    ``three_tier_dc``: internet / dmz / internal / database / management
    zones behind one firewall; internet may reach only the dmz, the dmz may
    not reach database/management, and the database may not reach out.
    Opening internet -> database there (e.g. removing the deny, or inserting
    an allow at the top) is the canonical policy-violation scenario.
    """
    small_office = {
        "nodes": [
            {"id": "internet", "label": "Internet", "type": "internet",
             "zone": "internet", "ip": "203.0.113.1", "x": 60, "y": 200},
            {"id": "router", "label": "Office router", "type": "router",
             "zone": "internal", "ip": "192.168.1.1", "x": 220, "y": 200},
            {"id": "switch", "label": "Office switch", "type": "switch",
             "zone": "internal", "ip": "192.168.1.2", "x": 380, "y": 200},
            {"id": "pc1", "label": "PC 1", "type": "host",
             "zone": "internal", "ip": "192.168.1.11", "x": 560, "y": 80},
            {"id": "pc2", "label": "PC 2", "type": "host",
             "zone": "internal", "ip": "192.168.1.12", "x": 560, "y": 200},
            {"id": "server", "label": "File server", "type": "server",
             "zone": "internal", "ip": "192.168.1.20", "x": 560, "y": 320},
        ],
        "links": [
            {"a": "internet", "b": "router"},
            {"a": "router", "b": "switch"},
            {"a": "switch", "b": "pc1"},
            {"a": "switch", "b": "pc2"},
            {"a": "switch", "b": "server"},
        ],
        "acl_rules": [
            {"id": "deny-inbound", "src": "internet", "dst": "internal",
             "action": "deny", "device": "router"},
        ],
        "routes": [
            {"device": "router", "dst_network": "0.0.0.0/0", "next_hop": "internet"},
        ],
        "vlans": [
            {"id": 10, "name": "office", "devices": ["switch", "pc1", "pc2", "server"]},
        ],
    }
    three_tier_dc = {
        "nodes": [
            {"id": "internet", "label": "Internet", "type": "internet",
             "zone": "internet", "ip": "203.0.113.10", "x": 60, "y": 240},
            {"id": "fw", "label": "Firewall", "type": "firewall",
             "zone": "dmz", "ip": "10.10.0.1", "x": 240, "y": 240},
            {"id": "web", "label": "Web server", "type": "server",
             "zone": "dmz", "ip": "10.10.1.10", "x": 440, "y": 80},
            {"id": "app", "label": "App server", "type": "server",
             "zone": "internal", "ip": "10.10.2.10", "x": 440, "y": 200},
            {"id": "db", "label": "Database", "type": "server",
             "zone": "database", "ip": "10.10.3.10", "x": 440, "y": 320},
            {"id": "admin", "label": "Admin workstation", "type": "host",
             "zone": "management", "ip": "10.10.4.10", "x": 440, "y": 440},
        ],
        "links": [
            {"a": "internet", "b": "fw"},
            {"a": "fw", "b": "web"},
            {"a": "fw", "b": "app"},
            {"a": "fw", "b": "db"},
            {"a": "fw", "b": "admin"},
        ],
        "acl_rules": [
            {"id": "deny-internet-db", "src": "internet", "dst": "database", "action": "deny"},
            {"id": "deny-internet-internal", "src": "internet", "dst": "internal", "action": "deny"},
            {"id": "deny-internet-mgmt", "src": "internet", "dst": "management", "action": "deny"},
            {"id": "deny-dmz-db", "src": "dmz", "dst": "database", "action": "deny"},
            {"id": "deny-dmz-mgmt", "src": "dmz", "dst": "management", "action": "deny"},
            {"id": "deny-db-internet", "src": "database", "dst": "internet", "action": "deny"},
            {"id": "deny-db-dmz", "src": "database", "dst": "dmz", "action": "deny"},
        ],
        "routes": [
            {"device": "fw", "dst_network": "0.0.0.0/0", "next_hop": "internet"},
        ],
        "vlans": [
            {"id": 10, "name": "dmz", "devices": ["web"]},
            {"id": 20, "name": "internal", "devices": ["app"]},
            {"id": 30, "name": "database", "devices": ["db"]},
            {"id": 40, "name": "management", "devices": ["admin"]},
        ],
    }
    return {"small_office": small_office, "three_tier_dc": three_tier_dc}
