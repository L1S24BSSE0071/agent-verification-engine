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
    violation (fail closed) rather than silently passing. Likewise any
    invalid item in the topology/change (unparseable port or CIDR spec,
    unknown device/node, typo'd action, unparsed CLI line, removal that
    matches nothing, non-boolean flag) sets ``details.invalid_input``
    and fails the result; the verifier layer reports it inconclusive.
    An invalid port spec never widens to "any port"; service names
    (``eq https``) map to numbers. CLI lines apply in order.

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
import functools
import ipaddress
import re
import time
from collections import deque

MAX_NODES = 60
MAX_RULES = 500
MAX_ROUTES = 500
MAX_LINKS = 2000
MAX_POLICIES = 200
MAX_CHANGE_ITEMS = 500
MAX_CLI_CHARS = 65536
MAX_CLI_LINES = 2000
# Explosion guards: per-node VLAN membership, spec-list lengths (ACL
# src/dst, route dst_network, policy src/dst), port-list length, CLI
# line/token size, stored warnings, and a wall-clock budget per
# verification. Exceeding the budget yields an inconclusive result
# (details.invalid_input + details.budget_exceeded), never a hang.
MAX_VLANS_PER_NODE = 64
MAX_SPEC_LIST = 32
MAX_PORT_LIST = 64
MAX_CLI_LINE_CHARS = 4096
MAX_CLI_TOKENS = 64
MAX_WARNINGS_STORED = 100
MAX_NODE_ID_CHARS = 200
NETWORK_TIME_BUDGET_SECONDS = 4.0


class _BudgetExceeded(Exception):
    pass


def _check_deadline(deadline):
    if deadline is not None and time.monotonic() > deadline:
        raise _BudgetExceeded(
            "network verification exceeded its time budget "
            f"({NETWORK_TIME_BUDGET_SECONDS:g}s); result is inconclusive")


def _add_warning(warnings, message):
    if len(warnings) < MAX_WARNINGS_STORED:
        warnings.append(str(message)[:300])

_L3_TYPES = {"router", "firewall"}
_KNOWN_PROTOCOLS = {"tcp", "udp", "icmp", "ip", "any", "gre", "esp", "ah", "ospf", "eigrp"}
_PROTOCOL_NUMBERS = {1: "icmp", 6: "tcp", 17: "udp", 47: "gre", 50: "esp",
                     51: "ah", 88: "eigrp", 89: "ospf"}
_ANY_SPECS = {"any", "*", "all", "default", "0.0.0.0/0", "::/0"}
_SERVICE_PORTS = {
    "ftp": 21, "ssh": 22, "telnet": 23, "smtp": 25, "domain": 53,
    "dns": 53, "bootps": 67, "bootpc": 68, "tftp": 69, "www": 80,
    "http": 80, "pop3": 110, "ntp": 123, "imap": 143, "snmp": 161,
    "ldap": 389, "https": 443, "ldaps": 636, "imaps": 993, "pop3s": 995,
    "mysql": 3306, "rdp": 3389, "postgres": 5432, "postgresql": 5432,
    "sip": 5060,
}
_ICMP_TYPES = {"echo": 8, "echo-reply": 0, "unreachable": 3,
               "destination-unreachable": 3, "time-exceeded": 11,
               "redirect": 5, "parameter-problem": 12}
INVALID_PORT = ("__invalid_port__",)
_BLACKHOLE_HOPS = {"null0", "null", "discard", "blackhole", "reject"}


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
    """None means 'matches every protocol'. Numbers map to names
    (6=tcp, 17=udp, 1=icmp, ...); unknown names pass through and are
    flagged invalid by _prepare/_evaluate_policies."""
    if protocol is None or isinstance(protocol, bool):
        return None
    if isinstance(protocol, int):
        return _PROTOCOL_NUMBERS.get(protocol, f"proto-{protocol}")
    protocol = str(protocol).strip().lower()
    if protocol in ("", "any", "ip", "*", "all"):
        return None
    if protocol.isdigit():
        return _PROTOCOL_NUMBERS.get(int(protocol), f"proto-{protocol}")
    return protocol


def _protocol_known(protocol) -> bool:
    return protocol is None or protocol in _KNOWN_PROTOCOLS \
        or protocol in _PROTOCOL_NUMBERS.values()


def _norm_icmp_type(value):
    """Normalise an ICMP type (name or number) to int, None, or 'invalid'."""
    if value is None:
        return None
    if isinstance(value, bool):
        return "invalid"
    if isinstance(value, int):
        return value if 0 <= value <= 255 else "invalid"
    text = str(value).strip().lower()
    if text in _ICMP_TYPES:
        return _ICMP_TYPES[text]
    if text.isdigit() and int(text) <= 255:
        return int(text)
    return "invalid"


def _port_value(token):
    token = str(token).strip().lower()
    if token in _SERVICE_PORTS:
        return _SERVICE_PORTS[token]
    if token.isdigit():
        value = int(token)
        return value if 0 <= value <= 65535 else None
    return None


def _port_intervals_uncached(port):
    """Normalize a port spec to [(lo, hi)] intervals, None = any port,
    or INVALID_PORT. An unparseable spec must never become 'any port'
    (that turned a typo'd deny into a deny-everything or, worse, a
    typo'd allow into allow-everything). Service names (https, ssh)
    map to their numbers."""
    if port is None:
        return None
    if isinstance(port, bool):
        return INVALID_PORT
    if isinstance(port, int):
        return [(port, port)] if 0 <= port <= 65535 else INVALID_PORT
    if isinstance(port, (list, tuple)):
        if not port or len(port) > MAX_PORT_LIST:
            return INVALID_PORT
        intervals = []
        for item in port:
            sub = _port_intervals(item)
            if sub is None:
                return None
            if sub is INVALID_PORT:
                return INVALID_PORT
            intervals.extend(sub)
        return intervals
    text = str(port).strip().lower()
    if text in ("", "any", "*"):
        return None
    # gt/lt/neq must be tried before the range pattern: the range
    # regex also matches "gt 1024" (operator as lo, value as hi) and
    # used to return INVALID_PORT, making these operators unreachable.
    # Bounds are the full port space 0..65535: gt N = N+1..65535,
    # lt N = 0..N-1, neq N = the complement. An empty result (gt
    # 65535, lt 0) or an unparseable value fails closed.
    match = re.fullmatch(r"(gt|lt|neq)\s+(\S+)", text)
    if match:
        value = _port_value(match.group(2))
        if value is None:
            return INVALID_PORT
        if match.group(1) == "gt":
            return [(value + 1, 65535)] if value < 65535 else INVALID_PORT
        if match.group(1) == "lt":
            return [(0, value - 1)] if value > 0 else INVALID_PORT
        return [(lo, hi) for lo, hi in ((0, value - 1), (value + 1, 65535))
                if lo <= hi]
    match = re.fullmatch(r"(?:eq\s+)?(\S+)", text)
    if match and _port_value(match.group(1)) is not None:
        value = _port_value(match.group(1))
        return [(value, value)]
    match = re.fullmatch(r"(?:range\s+)?(\S+)\s*[- ]\s*(\S+)", text)
    if match:
        lo, hi = _port_value(match.group(1)), _port_value(match.group(2))
        if lo is None or hi is None or lo > hi:
            return INVALID_PORT
        return [(lo, hi)]
    return INVALID_PORT


@functools.lru_cache(maxsize=4096)
def _port_intervals_cached(port):
    return _port_intervals_uncached(port)


def _port_intervals(port):
    if isinstance(port, (str, int)) and not isinstance(port, bool):
        return _port_intervals_cached(port)
    return _port_intervals_uncached(port)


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


@functools.lru_cache(maxsize=4096)
def _parse_spec_cached(text: str):
    """Classify a spec string (cached: blast radius re-checks specs for
    every node pair). Returns one of:
      ("any",) ("empty",) ("zone", name_lower) ("network", ip_network)
      ("wildcard", addr_int, wildcard_int) ("name", text) ("invalid", why)
    "name" is a node id / zone name resolved against the topology."""
    stripped = text.strip()
    lowered = stripped.lower()
    if stripped == "":
        return ("empty",)
    if lowered in _ANY_SPECS:
        return ("any",)
    if lowered.startswith(("zone:", "zone=")):
        return ("zone", stripped[5:].strip().lower())
    body = stripped
    if lowered.startswith("host "):
        body = stripped[5:].strip()
        try:
            return ("network", ipaddress.ip_network(
                ipaddress.ip_address(body)))
        except ValueError:
            return ("invalid", f"host spec {text!r} is not an IP address")
    parts = body.split()
    if len(parts) == 2:
        addr, mask = parts
        parsed = _addr_mask(addr, mask)
        if parsed is not None:
            return parsed
        if _looks_ipish(addr) or _looks_ipish(mask):
            return ("invalid", f"address/mask spec {text!r} is not valid")
        return ("name", stripped)
    if len(parts) != 1:
        return ("name", stripped)
    try:
        return ("network", ipaddress.ip_network(parts[0], strict=False))
    except ValueError:
        if _looks_ipish(parts[0]):
            return ("invalid", f"IP/CIDR spec {text!r} is not valid")
        return ("name", stripped)


def _looks_ipish(text: str) -> bool:
    return bool(re.fullmatch(r"[0-9a-fA-F:.]+(/\d{1,3})?", text)) and \
        any(c.isdigit() for c in text) and ("." in text or ":" in text
                                            or "/" in text)


def _addr_mask(addr, mask):
    """Address + dotted mask/wildcard -> ("network", net) for contiguous
    masks, ("wildcard", addr_int, wildcard_int) for non-contiguous
    Cisco wildcards, or None if not an addr/mask pair at all.

    A mask starting with 255. is a netmask; otherwise a wildcard, so
    "10.0.0.5 0.0.0.0" is the single host 10.0.0.5 (ACL semantics).
    The route default "0.0.0.0 0.0.0.0" is handled by the route parser,
    not here."""
    try:
        addr_ip = ipaddress.ip_address(addr)
        mask_ip = ipaddress.ip_address(mask)
    except ValueError:
        return None
    if not isinstance(mask_ip, ipaddress.IPv4Address) or \
            not isinstance(addr_ip, ipaddress.IPv4Address):
        return None
    mask_int = int(mask_ip)
    if mask.split(".")[0] == "255":
        netmask_int = mask_int
        wildcard_int = (~mask_int) & 0xFFFFFFFF
    else:
        wildcard_int = mask_int
        netmask_int = (~mask_int) & 0xFFFFFFFF
    # Contiguous netmask? (ones then zeros)
    inv = (~netmask_int) & 0xFFFFFFFF
    if inv & (inv + 1) == 0:
        try:
            return ("network", ipaddress.ip_network(
                f"{addr}/{ipaddress.IPv4Address(netmask_int)}", strict=False))
        except ValueError:
            return None
    return ("wildcard", int(addr_ip), wildcard_int)


def _parse_network_spec(text):
    """ip_network for IP/CIDR/contiguous-mask specs, else None."""
    parsed = _parse_spec_cached(str(text))
    return parsed[1] if parsed[0] == "network" else None


def _network_from_addr_mask(addr, mask):
    parsed = _addr_mask(addr, mask)
    return parsed[1] if parsed and parsed[0] == "network" else None


def _spec_invalid_reason(spec, _depth=0):
    """Why a spec is invalid, or None. Empty specs are invalid (they
    used to match everything); unknown names are not invalid here --
    they simply match no node, which policy evaluation fails closed."""
    if spec is None:
        return None
    if isinstance(spec, (list, tuple)):
        if not spec:
            return "empty spec list"
        if len(spec) > MAX_SPEC_LIST:
            return f"spec list has {len(spec)} entries; cap is {MAX_SPEC_LIST}"
        if _depth > 4:
            return "spec list nested too deeply"
        for item in spec:
            reason = _spec_invalid_reason(item, _depth + 1)
            if reason:
                return reason
        return None
    if isinstance(spec, dict):
        if not any(k in spec for k in ("zone", "node", "id", "cidr",
                                        "network", "ip")):
            return f"spec object {spec!r} has no zone/node/cidr key"
        return None
    if isinstance(spec, bool) or not isinstance(spec, (str, int)):
        return f"spec {str(spec)[:120]!r} must be text"
    if isinstance(spec, str) and len(spec) > 512:
        return "spec exceeds 512 chars"
    parsed = _parse_spec_cached(str(spec))
    if parsed[0] == "empty":
        return "empty spec (use 'any' explicitly)"
    if parsed[0] == "invalid":
        return parsed[1]
    return None


@functools.lru_cache(maxsize=4096)
def _node_ip_cached(text: str):
    try:
        return ipaddress.ip_address(text.split("/")[0])
    except ValueError:
        return None


def _spec_matches(spec, node, _depth=0):
    """Does an ACL/policy/route src-or-dst spec match this node dict?"""
    if spec is None:
        return True
    if isinstance(spec, (list, tuple)):
        if len(spec) > MAX_SPEC_LIST or _depth > 4:
            return False
        return any(_spec_matches(item, node, _depth + 1) for item in spec)
    if isinstance(spec, dict):
        if "zone" in spec:
            return str(spec["zone"])[:512].lower() == \
                str(node.get("zone") or "")[:512].lower()
        if "node" in spec or "id" in spec:
            return str(_first(spec, "node", "id")) == str(node.get("id"))
        if "cidr" in spec or "network" in spec or "ip" in spec:
            return _spec_matches(str(_first(spec, "cidr", "network", "ip")), node)
        return False
    if isinstance(spec, str) and len(spec) > 512:
        return False
    parsed = _parse_spec_cached(str(spec))
    kind = parsed[0]
    if kind == "any":
        return True
    if kind in ("empty", "invalid"):
        return False
    if kind == "zone":
        return parsed[1] == str(node.get("zone") or "")[:512].lower()
    if kind == "name":
        text = parsed[1]
        if text == str(node.get("id")):
            return True
        return node.get("zone") is not None and \
            text.lower() == str(node["zone"])[:512].lower()
    node_ip = node.get("ip")
    if not node_ip:
        return False
    ip = _node_ip_cached(str(node_ip))
    if ip is None:
        return False
    if kind == "network":
        try:
            return ip in parsed[1]
        except TypeError:
            return False
    if kind == "wildcard":
        if not isinstance(ip, ipaddress.IPv4Address):
            return False
        _, addr_int, wildcard_int = parsed
        return (int(ip) & ~wildcard_int) == (addr_int & ~wildcard_int)
    return False


def _spec_specificity(spec, node) -> int:
    """Route-selection specificity of a spec that matches node:
    host/node > CIDR prefix > wildcard > zone > any."""
    if isinstance(spec, (list, tuple)):
        vals = [_spec_specificity(x, node) for x in list(spec)[:MAX_SPEC_LIST]
                if _spec_matches(x, node)]
        return max(vals) if vals else -1
    if isinstance(spec, dict):
        if "zone" in spec:
            return 8
        if "node" in spec or "id" in spec:
            return 64
        return _spec_specificity(
            str(_first(spec, "cidr", "network", "ip", default="any")), node)
    parsed = _parse_spec_cached(str(spec))
    if parsed[0] == "any":
        return 0
    if parsed[0] == "zone":
        return 8
    if parsed[0] == "network":
        return parsed[1].prefixlen
    if parsed[0] == "wildcard":
        return 32 - bin(parsed[2]).count("1")
    if parsed[0] == "name":
        return 64 if parsed[1] == str(node.get("id")) else 8
    return -1


def _spec_nodes(spec, nodes):
    return [node for node in nodes if _spec_matches(spec, node)]


# --------------------------------------------------------------------------
# Topology preparation
# --------------------------------------------------------------------------

def _is_shutdown(node):
    # Strict boolean: the string "false" must not shut a node down,
    # and "true" is flagged invalid in _prepare rather than honoured.
    if node.get("shutdown") is True:
        return True
    return str(node.get("status") or "").strip().lower() in ("shutdown", "down", "disabled")


def _is_l3(node):
    return str(node.get("type") or "").strip().lower() in _L3_TYPES \
        or node.get("l3") is True or node.get("routing") is True


def _link_endpoints(link):
    if isinstance(link, (list, tuple)) and len(link) == 2:
        return link[0], link[1]
    if isinstance(link, dict):
        a = _first(link, "a", "src", "source", "from", "u")
        b = _first(link, "b", "dst", "destination", "to", "v")
        return a, b
    return None, None


def _prepare(topology, deadline=None):
    """Validate + index a topology. Raises ValueError on structural
    problems (caps, duplicate ids). Semantic problems (invalid port
    spec, unknown device, typo'd action, non-boolean flags) are
    collected as warnings and set ctx["invalid_input"], which makes
    verification inconclusive instead of silently passing; the
    offending rule/route never matches.

    Rules/routes are preclassified against the node set here
    (src_ids/dst_ids), so per-pair reachability is set lookups rather
    than re-parsing specs for every ordered pair."""
    if not isinstance(topology, dict):
        raise ValueError("topology must be a dict")
    nodes = topology.get("nodes") or []
    if not isinstance(nodes, list) or not nodes:
        raise ValueError("topology has no nodes")
    if len(nodes) > MAX_NODES:
        raise ValueError(f"topology has {len(nodes)} nodes; cap is {MAX_NODES}")
    for key, cap in (("acl_rules", MAX_RULES), ("routes", MAX_ROUTES),
                     ("links", MAX_LINKS), ("vlans", MAX_RULES)):
        val = topology.get(key) or []
        if not isinstance(val, list):
            raise ValueError(f"topology {key} must be a list")
        if len(val) > cap:
            raise ValueError(f"topology {key} has {len(val)} entries; cap is {cap}")
    by_id = {}
    for node in nodes:
        if not isinstance(node, dict) or node.get("id") is None:
            raise ValueError("every node needs an id")
        node_id = str(node["id"])
        if len(node_id) > MAX_NODE_ID_CHARS:
            raise ValueError(
                f"node id exceeds {MAX_NODE_ID_CHARS} chars")
        if node_id in by_id:
            raise ValueError(f"duplicate node id: {node_id}")
        by_id[node_id] = node
    node_list = list(by_id.values())
    warnings = []
    invalid = False

    def flag(message):
        nonlocal invalid
        invalid = True
        _add_warning(warnings, message)

    for node_id, node in by_id.items():
        _check_deadline(deadline)
        for key in ("shutdown", "l3", "routing"):
            if key in node and node[key] is not None \
                    and not isinstance(node[key], bool):
                flag(f"node {node_id!r} {key}={node[key]!r} is not a boolean; ignored")
        if node.get("ip") and (len(str(node["ip"])) > 64
                               or _node_ip_cached(str(node["ip"])) is None):
            flag(f"node {node_id!r} ip {node['ip']!r} is not a valid IP address")

    adjacency = {node_id: set() for node_id in by_id}
    for link in topology.get("links") or []:
        a, b = _link_endpoints(link)
        a, b = (str(a) if a is not None else None), (str(b) if b is not None else None)
        if a not in by_id or b not in by_id:
            flag(f"link {a!r}-{b!r} references an unknown node; ignored")
            continue
        if a == b:
            continue
        if _is_shutdown(by_id[a]) or _is_shutdown(by_id[b]):
            continue
        adjacency[a].add(b)
        adjacency[b].add(a)

    node_vlans = {node_id: set() for node_id in by_id}
    for node_id, node in by_id.items():
        _check_deadline(deadline)
        vlans = _as_list(_first(node, "vlans", "vlan"))
        if len(vlans) > MAX_VLANS_PER_NODE:
            flag(f"node {node_id!r} lists {len(vlans)} vlans; cap is "
                 f"{MAX_VLANS_PER_NODE}, extra vlans ignored")
            vlans = vlans[:MAX_VLANS_PER_NODE]
        for vlan in vlans:
            if vlan is not None:
                node_vlans[node_id].add(str(vlan)[:64])
    for vlan in topology.get("vlans") or []:
        _check_deadline(deadline)
        if not isinstance(vlan, dict) or vlan.get("id") is None:
            flag(f"vlan entry {str(vlan)[:120]!r} has no id; ignored")
            continue
        devices = _as_list(_first(vlan, "devices", "members", "nodes"))
        if len(devices) > MAX_NODES * 4:
            flag(f"vlan {vlan['id']!r} lists {len(devices)} devices; "
                 "extra devices ignored")
            devices = devices[:MAX_NODES * 4]
        for device in devices:
            if str(device) in node_vlans:
                if len(node_vlans[str(device)]) < MAX_VLANS_PER_NODE:
                    node_vlans[str(device)].add(str(vlan["id"])[:64])
                else:
                    flag(f"node {device!r} exceeds {MAX_VLANS_PER_NODE} "
                         "vlan memberships; extra ignored")
            else:
                flag(f"vlan {vlan['id']!r} lists unknown device {device!r}")

    _spec_ids_cache: dict[str, frozenset] = {}

    def spec_ids(spec):
        # Identical specs (the common any/zone/CIDR case across 500
        # rules) are classified once, not once per rule.
        key = repr(spec)[:512]
        if key not in _spec_ids_cache:
            _check_deadline(deadline)
            _spec_ids_cache[key] = frozenset(
                str(n["id"]) for n in node_list if _spec_matches(spec, n))
        return _spec_ids_cache[key]

    rules = []
    for raw in topology.get("acl_rules") or []:
        _check_deadline(deadline)
        if not isinstance(raw, dict):
            flag(f"acl rule {raw!r} is not an object; ignored")
            continue
        action = _norm_action(raw.get("action"))
        if action is None:
            flag(f"acl rule {raw.get('id')!r} action {raw.get('action')!r} "
                 "is not allow/deny; rule ignored")
            continue
        device = _first(raw, "device", "on")
        src = _first(raw, "src", "source", "from", default="any")
        dst = _first(raw, "dst", "destination", "to", default="any")
        port_intervals = _port_intervals(_first(raw, "port", "dst_port", "dport"))
        protocol = _norm_protocol(_first(raw, "protocol", "proto"))
        icmp_type = _norm_icmp_type(raw.get("icmp_type"))
        rule_invalid = False
        if port_intervals is INVALID_PORT:
            flag(f"acl rule {raw.get('id')!r} port "
                 f"{_first(raw, 'port', 'dst_port', 'dport')!r} is not a valid "
                 "port/service/range; rule never matches")
            rule_invalid = True
        if not _protocol_known(protocol):
            flag(f"acl rule {raw.get('id')!r} protocol {protocol!r} is unknown; "
                 "rule never matches")
            rule_invalid = True
        if icmp_type == "invalid":
            flag(f"acl rule {raw.get('id')!r} icmp_type "
                 f"{raw.get('icmp_type')!r} is invalid; rule never matches")
            rule_invalid = True
        for label, spec in (("src", src), ("dst", dst)):
            reason = _spec_invalid_reason(spec)
            if reason:
                flag(f"acl rule {raw.get('id')!r} {label}: {reason}; "
                     "rule never matches")
                rule_invalid = True
        if device and str(device) not in by_id:
            flag(f"acl rule {raw.get('id')!r} is on unknown device "
                 f"{device!r}; it never applies")
            rule_invalid = True
        rules.append({
            "id": raw.get("id"), "name": raw.get("name"),
            "src": src, "dst": dst, "action": action,
            "port_intervals": None if port_intervals is INVALID_PORT
            else port_intervals,
            "protocol": protocol,
            "icmp_type": None if icmp_type == "invalid" else icmp_type,
            "device": str(device) if device else None,
            "src_ids": frozenset() if rule_invalid else spec_ids(src),
            "dst_ids": frozenset() if rule_invalid else spec_ids(dst),
            "invalid": rule_invalid,
        })

    routes_by_device = {}
    global_routes = []
    for raw in topology.get("routes") or []:
        _check_deadline(deadline)
        if not isinstance(raw, dict):
            flag(f"route {raw!r} is not an object; ignored")
            continue
        dst_network = _first(raw, "dst_network", "dst", "destination",
                             "network", "to", default="any")
        next_hop = _first(raw, "next_hop", "nexthop", "via", "gateway")
        reason = _spec_invalid_reason(dst_network)
        if reason:
            flag(f"route dst_network: {reason}; route never matches")
        blackhole = str(next_hop or "").strip().lower() in _BLACKHOLE_HOPS \
            or str(raw.get("action") or "").strip().lower() in (
                "blackhole", "discard", "drop")
        route = {
            "dst_network": dst_network, "next_hop": next_hop,
            "blackhole": blackhole,
            "dst_ids": frozenset() if reason else spec_ids(dst_network),
        }
        device = _first(raw, "device", "node", "router")
        if device:
            if str(device) not in by_id:
                flag(f"route for unknown device {device!r}; it gates nothing")
            routes_by_device.setdefault(str(device), []).append(route)
        else:
            global_routes.append(route)

    default_deny = topology.get("default_deny")
    if default_deny is not None and not isinstance(default_deny, bool):
        flag(f"default_deny={default_deny!r} is not a boolean; ignored")
        default_deny = False

    # Per-source rule index for fast flow-rule lookup.
    rules_by_src = {node_id: [] for node_id in by_id}
    fully_agnostic_by_src = {node_id: [] for node_id in by_id}
    for index, rule in enumerate(rules):
        for src_id in rule["src_ids"]:
            rules_by_src[src_id].append(index)
            if rule["protocol"] is None and rule["port_intervals"] is None \
                    and rule["icmp_type"] is None:
                fully_agnostic_by_src[src_id].append(index)

    sorted_adjacency = {node_id: sorted(peers)
                        for node_id, peers in adjacency.items()}
    l3_ids = {node_id for node_id, node in by_id.items() if _is_l3(node)}
    # Connected components for the no-VLAN/no-route fast path in
    # _path_exists (path existence is then a component lookup).
    component: dict[str, int] = {}
    for node_id in by_id:
        if node_id in component:
            continue
        label = len(component)
        stack = [node_id]
        component[node_id] = label
        while stack:
            current = stack.pop()
            for peer in adjacency[current]:
                if peer not in component:
                    component[peer] = label
                    stack.append(peer)
    return {
        "topology": topology,
        "nodes": node_list,
        "by_id": by_id,
        "adjacency": adjacency,
        "sorted_adjacency": sorted_adjacency,
        "l3_ids": l3_ids,
        "component": component,
        "deadline": deadline,
        "reachable_cache": {},
        "path_cache": {},
        "route_gate_cache": {},
        "pairs_cache": {},
        "node_vlans": node_vlans,
        "rules": rules,
        "rules_by_src": rules_by_src,
        "fully_agnostic_by_src": fully_agnostic_by_src,
        "routes_by_device": routes_by_device,
        "global_routes": global_routes,
        "default_deny": default_deny is True,
        "warnings": warnings,
        "invalid_input": invalid,
        "spec_cache": {},
        "visited_cap_hit": False,
    }


# --------------------------------------------------------------------------
# Reachability
# --------------------------------------------------------------------------

def _route_gate_ok(ctx, device_id, dst_node):
    """May traffic for dst_node leave device_id, given its routes?
    Longest-prefix wins; a winning blackhole (Null0/discard) route
    blocks even when a shorter covering route exists."""
    dst_id = str(dst_node["id"])
    cache_key = (device_id, dst_id)
    cached = ctx["route_gate_cache"].get(cache_key)
    if cached is not None:
        return cached
    routes = list(ctx["routes_by_device"].get(device_id) or [])
    if device_id in ctx["l3_ids"]:
        routes.extend(ctx["global_routes"])
    if not routes:
        result = True
    else:
        covering = [r for r in routes if dst_id in r["dst_ids"]]
        if not covering:
            result = False
        else:
            scored = [(_spec_specificity(r["dst_network"], dst_node), r)
                      for r in covering]
            best = max(score for score, _ in scored)
            result = not any(r["blackhole"] for score, r in scored
                             if score == best)
    ctx["route_gate_cache"][cache_key] = result
    return result


def _transitions(ctx, node_id, active_vlan, dst_id):
    """Yield (neighbor_id, new_active_vlan) honoring routes + VLAN rules."""
    if node_id == dst_id:
        return
    if not _route_gate_ok(ctx, node_id, ctx["by_id"][dst_id]):
        return
    current_is_l3 = node_id in ctx["l3_ids"]
    for neighbor in ctx["sorted_adjacency"][node_id]:
        if neighbor in ctx["l3_ids"]:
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
    if src_id in ctx["l3_ids"]:
        return [None]
    return sorted(ctx["node_vlans"][src_id]) or [None]


def _track_visited(ctx) -> bool:
    """Node-revisit tracking only matters when VLAN context or
    device-scoped ACLs make the path (not just endpoints) decisive;
    otherwise a walk implies a simple path in this undirected model."""
    return any(ctx["node_vlans"].values()) or \
        any(rule["device"] for rule in ctx["rules"])


_MAX_BFS_STATES = 60000


def _visited_key(ctx, node_id, visited):
    if visited is None or node_id in ctx["l3_ids"]:
        return visited
    return visited | {node_id}


def _path_exists(ctx, src_id, dst_id):
    """Link/VLAN/route path existence, ignoring ACLs. Non-L3 nodes may
    not be revisited (no hairpin detour through the same switch to
    change VLAN context)."""
    cache_key = (src_id, dst_id)
    if cache_key in ctx["path_cache"]:
        return ctx["path_cache"][cache_key]
    if not any(ctx["node_vlans"].values()) \
            and not ctx["routes_by_device"] and not ctx["global_routes"]:
        result = ctx["component"].get(src_id) == ctx["component"].get(dst_id) \
            and src_id in ctx["component"]
        ctx["path_cache"][cache_key] = result
        return result
    track = _track_visited(ctx)
    start_visited = _visited_key(ctx, src_id, frozenset()) if track else None
    seen = {(src_id, vlan, start_visited) for vlan in _start_vlans(ctx, src_id)}
    queue = deque(seen)
    expansions = 0
    while queue:
        node_id, active_vlan, visited = queue.popleft()
        if node_id == dst_id:
            ctx["path_cache"][cache_key] = True
            return True
        expansions += 1
        if expansions % 512 == 0:
            _check_deadline(ctx.get("deadline"))
        if expansions > _MAX_BFS_STATES:
            ctx["visited_cap_hit"] = True
            result = _path_exists_unbounded(ctx, src_id, dst_id)
            ctx["path_cache"][cache_key] = result
            return result
        for neighbor, new_vlan in _transitions(ctx, node_id, active_vlan, dst_id):
            if visited is not None and neighbor in visited:
                continue
            state = (neighbor, new_vlan,
                     _visited_key(ctx, neighbor, visited))
            if state not in seen:
                seen.add(state)
                queue.append(state)
    ctx["path_cache"][cache_key] = False
    return False


def _path_exists_unbounded(ctx, src_id, dst_id):
    _check_deadline(ctx.get("deadline"))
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
    """Rules whose src/dst specs match this flow (port/protocol aside),
    in ACL order. Uses the preclassified per-source index."""
    src_id, dst_id = str(src_node["id"]), str(dst_node["id"])
    return [(index, ctx["rules"][index])
            for index in ctx["rules_by_src"].get(src_id, [])
            if dst_id in ctx["rules"][index]["dst_ids"]]


def _rule_matches_flow(rule, port, protocol, icmp_type) -> bool:
    if rule["protocol"] is not None and rule["protocol"] != protocol:
        return False
    if rule["icmp_type"] is not None and rule["icmp_type"] != icmp_type:
        return False
    if rule["port_intervals"] is not None:
        if port is None or not _intervals_overlap(
                rule["port_intervals"], [(port, port)]):
            return False
    return True


def _specific_reachable(ctx, src_id, dst_id, port, protocol, icmp_type=None):
    """Reachability for one concrete (port, protocol, icmp_type) flow."""
    src_node, dst_node = ctx["by_id"][src_id], ctx["by_id"][dst_id]
    earliest = {}
    for index, rule in _flow_rules(ctx, src_node, dst_node):
        if not _rule_matches_flow(rule, port, protocol, icmp_type):
            continue
        key = rule["device"]
        if key not in earliest:
            earliest[key] = index

    def best_with(best, device_id):
        candidate = earliest.get(device_id)
        if candidate is None:
            return best
        return candidate if best is None else min(best, candidate)

    track = _track_visited(ctx)
    start_visited = _visited_key(ctx, src_id, frozenset()) if track else None
    start_best = best_with(earliest.get(None), src_id)
    seen = {(src_id, vlan, start_best, start_visited)
            for vlan in _start_vlans(ctx, src_id)}
    queue = deque(seen)
    expansions = 0
    while queue:
        node_id, active_vlan, best, visited = queue.popleft()
        if node_id == dst_id:
            if best is not None:
                if ctx["rules"][best]["action"] == "allow":
                    return True
            elif not ctx["default_deny"]:
                return True
            continue
        expansions += 1
        if expansions % 512 == 0:
            _check_deadline(ctx.get("deadline"))
        if expansions > _MAX_BFS_STATES:
            ctx["visited_cap_hit"] = True
            return False
        for neighbor, new_vlan in _transitions(ctx, node_id, active_vlan, dst_id):
            if visited is not None and neighbor in visited:
                continue
            state = (neighbor, new_vlan, best_with(best, neighbor),
                     _visited_key(ctx, neighbor, visited))
            if state not in seen:
                seen.add(state)
                queue.append(state)
    return False


def _existential_reachable(ctx, src_id, dst_id, port_intervals, protocol,
                           icmp_type, flow_rules):
    """Generic query: reachable on at least one port/protocol/icmp-type
    within the queried port intervals (see module doc)."""
    # (protocol, icmp_type) categories the rules distinguish.
    if protocol is not None:
        if icmp_type is not None:
            categories = [(protocol, icmp_type)]
        elif protocol == "icmp":
            types = sorted({r["icmp_type"] for _, r in flow_rules
                            if r["icmp_type"] is not None})
            categories = [("icmp", t) for t in types] + [("icmp", "__other__")]
        else:
            categories = [(protocol, None)]
    else:
        protos = sorted({r["protocol"] for _, r in flow_rules if r["protocol"]})
        categories = []
        for proto in protos:
            if proto == "icmp" and icmp_type is None:
                types = sorted({r["icmp_type"] for _, r in flow_rules
                                if r["icmp_type"] is not None})
                categories += [("icmp", t) for t in types] + [("icmp", "__other__")]
            else:
                categories.append((proto, icmp_type if proto == "icmp" else None))
        # "__other__" (a protocol no rule mentions) first: when the
        # default is allow and no protocol-agnostic rule covers it,
        # the generic query is decided immediately instead of after
        # subtracting hundreds of protocol-specific deny rules.
        categories.insert(0, ("__other__", None))

    if any(rule["device"] for _, rule in flow_rules):
        # Device-scoped rules make the answer path-dependent; sample one
        # representative of each port segment the rules distinguish.
        if port_intervals is not None:
            candidates = {lo for lo, _ in port_intervals}
            for _, rule in flow_rules:
                for lo, hi in rule["port_intervals"] or []:
                    for qlo, qhi in port_intervals:
                        if qlo <= hi + 1 <= qhi:
                            candidates.add(hi + 1)
                        if qlo <= lo <= qhi:
                            candidates.add(lo)
            ports = sorted(candidates)
        else:
            critical = {1}
            for _, rule in flow_rules:
                for lo, hi in rule["port_intervals"] or []:
                    critical.add(max(1, lo))
                    if hi + 1 <= 65535:
                        critical.add(hi + 1)
            ports = [None] + sorted(critical)
        if len(ports) > 256:
            ctx["visited_cap_hit"] = True
            ports = ports[:256]
        for proto, itype in categories:
            for p in ports:
                _check_deadline(ctx.get("deadline"))
                if _specific_reachable(ctx, src_id, dst_id, p, proto, itype):
                    return True
        return False

    # All matching rules are global: decide by interval arithmetic.
    for category_proto, category_icmp in categories:
        _check_deadline(ctx.get("deadline"))
        # Port 0 stands for "no port" (e.g. icmp); port rules never match it.
        undecided = list(port_intervals) if port_intervals is not None \
            else [(0, 65535)]
        for _, rule in flow_rules:
            if rule["protocol"] is not None and rule["protocol"] != category_proto:
                continue
            if rule["icmp_type"] is not None and rule["icmp_type"] != category_icmp:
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


def _reachable(ctx, src_id, dst_id, port=None, protocol=None, icmp_type=None):
    _check_deadline(ctx.get("deadline"))
    cache_key = (str(src_id), str(dst_id), repr(port), repr(protocol),
                 repr(icmp_type))
    if cache_key in ctx["reachable_cache"]:
        return ctx["reachable_cache"][cache_key]
    result = _reachable_uncached(ctx, src_id, dst_id, port=port,
                                 protocol=protocol, icmp_type=icmp_type)
    ctx["reachable_cache"][cache_key] = result
    return result


def _reachable_uncached(ctx, src_id, dst_id, port=None, protocol=None,
                        icmp_type=None):
    src_id, dst_id = str(src_id), str(dst_id)
    if src_id not in ctx["by_id"] or dst_id not in ctx["by_id"]:
        return False
    if _is_shutdown(ctx["by_id"][src_id]) or _is_shutdown(ctx["by_id"][dst_id]):
        return False
    if src_id == dst_id:
        return True
    port_intervals = _port_intervals(port)
    if port_intervals is INVALID_PORT:
        return False
    protocol = _norm_protocol(protocol)
    icmp_type = _norm_icmp_type(icmp_type)
    if icmp_type == "invalid":
        return False
    if not _path_exists(ctx, src_id, dst_id):
        return False
    if port is None and protocol is None and icmp_type is None \
            and not ctx["default_deny"]:
        # A generic flow on a protocol/port no rule mentions is only
        # matched by fully-agnostic rules (no protocol/port/icmp).
        # With none matching this pair, the default-allow decides --
        # no need to scan hundreds of specific deny rules per pair.
        if not any(dst_id in ctx["rules"][index]["dst_ids"]
                   for index in ctx["fully_agnostic_by_src"].get(src_id, [])):
            return True
    flow_rules = _flow_rules(ctx, ctx["by_id"][src_id], ctx["by_id"][dst_id])
    single_port = None
    if port_intervals is not None and len(port_intervals) == 1 \
            and port_intervals[0][0] == port_intervals[0][1]:
        single_port = port_intervals[0][0]
    if single_port is not None and protocol is not None and \
            (protocol != "icmp" or icmp_type is not None):
        return _specific_reachable(ctx, src_id, dst_id, single_port,
                                   protocol, icmp_type)
    return _existential_reachable(ctx, src_id, dst_id, port_intervals,
                                  protocol, icmp_type, flow_rules)


def _default_deadline():
    return time.monotonic() + NETWORK_TIME_BUDGET_SECONDS


def reachable(topology, src, dst, port=None, protocol=None, icmp_type=None):
    """True when src can reach dst (generic flow unless port/protocol given).
    Raises TimeoutError if the time budget is exceeded."""
    try:
        return _reachable(_prepare(topology, _default_deadline()), src, dst,
                          port=port, protocol=protocol, icmp_type=icmp_type)
    except _BudgetExceeded as exc:
        raise TimeoutError(str(exc)) from exc


def _pairs_of(ctx, port=None, protocol=None):
    key = (repr(port), repr(protocol))
    if key in ctx["pairs_cache"]:
        return ctx["pairs_cache"][key]
    ids = [str(node["id"]) for node in ctx["nodes"]]
    pairs = set()
    for src in ids:
        _check_deadline(ctx.get("deadline"))
        for dst in ids:
            if src != dst and _reachable(ctx, src, dst, port=port,
                                         protocol=protocol):
                pairs.add((src, dst))
    ctx["pairs_cache"][key] = pairs
    return pairs


def reachable_pairs(topology, port=None, protocol=None):
    """Set of (src, dst) ordered pairs (src != dst) that can communicate.
    Raises TimeoutError if the time budget is exceeded."""
    ctx = _prepare(topology, _default_deadline())
    try:
        return set(_pairs_of(ctx, port=port, protocol=protocol))
    except _BudgetExceeded as exc:
        raise TimeoutError(str(exc)) from exc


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

    def nodes_for(spec):
        if isinstance(spec, (list, tuple)) and len(spec) > MAX_SPEC_LIST:
            return []
        if isinstance(spec, dict) and len(spec) > 16:
            return []
        key = spec if isinstance(spec, str) else repr(spec)[:512]
        if key not in ctx["spec_cache"]:
            ctx["spec_cache"][key] = _spec_nodes(spec, ctx["nodes"])
        return ctx["spec_cache"][key]

    src_nodes = nodes_for(src_spec)
    dst_nodes = nodes_for(dst_spec)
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
    if policies is not None and not isinstance(policies, list):
        return [{"policy_id": "policies", "description": "valid policies",
                 "evidence": "policies must be a list"}], required_pairs
    if len(policies or []) > MAX_POLICIES:
        return [{"policy_id": "policies", "description": "valid policies",
                 "evidence": f"{len(policies)} policies; cap is {MAX_POLICIES}"}], \
            required_pairs
    for index, policy in enumerate(policies or []):
        _check_deadline(ctx.get("deadline"))
        if not isinstance(policy, dict):
            violations.append({
                "policy_id": f"policy-{index + 1}",
                "description": "valid policy",
                "evidence": "policy is not an object; failing closed"})
            continue
        ptype = str(policy.get("type") or "").strip().lower()
        if ptype == "default_deny":
            continue
        policy_id = str(policy.get("id") or f"policy-{index + 1}")
        src_spec, dst_spec, pairs = _policy_pairs(ctx, policy)
        description = str(policy.get("description")
                          or f"{ptype or 'policy'}: {src_spec} -> {dst_spec}")[:500]
        port = _first(policy, "port", "dst_port", "dport")
        protocol = _norm_protocol(_first(policy, "protocol", "proto"))
        icmp_type = _norm_icmp_type(policy.get("icmp_type"))
        scope = (f"{str(src_spec)[:120]} -> {str(dst_spec)[:120]}"
                 + (f" port {str(port)[:60]}" if port is not None else "")
                 + (f"/{protocol}" if protocol else ""))

        def violate(evidence):
            violations.append({"policy_id": policy_id[:200],
                               "description": description,
                               "evidence": str(evidence)[:1000]})

        if ptype not in ("forbidden_path", "required_path", "zone_isolation"):
            violate(f"unknown policy type {ptype!r} for {scope}; failing closed")
            continue
        if _port_intervals(port) is INVALID_PORT:
            violate(f"policy port {port!r} is not a valid port/service/range; "
                    "failing closed")
            continue
        if not _protocol_known(protocol):
            violate(f"policy protocol {protocol!r} is unknown; failing closed")
            continue
        if icmp_type == "invalid":
            violate(f"policy icmp_type {policy.get('icmp_type')!r} is invalid; "
                    "failing closed")
            continue
        for label, spec in (("src", src_spec), ("dst", dst_spec)):
            reason = _spec_invalid_reason(spec)
            if reason:
                violate(f"policy {label}: {reason}; failing closed")
                break
        else:
            reason = None
        if reason:
            continue
        if not pairs:
            violate(f"no node pairs match {scope}; cannot verify, failing closed")
            continue
        if known_pairs is not None and port is None and protocol is None \
                and icmp_type is None:
            reachable_pairs_here = [pair for pair in pairs if pair in known_pairs]
        elif known_pairs is not None:
            # Sound filter for port/protocol policies: a specific flow
            # being reachable implies the generic pair is reachable, so
            # pairs outside known_pairs cannot be reachable here and
            # need no per-pair evaluation.
            reachable_pairs_here = [
                pair for pair in pairs if pair in known_pairs
                and _reachable(ctx, pair[0], pair[1], port=port,
                               protocol=protocol, icmp_type=icmp_type)]
        else:
            reachable_pairs_here = [pair for pair in pairs
                                    if _reachable(ctx, pair[0], pair[1],
                                                  port=port, protocol=protocol,
                                                  icmp_type=icmp_type)]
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
        ctx = _prepare(topology, _default_deadline())
    except ValueError as exc:
        return [{"policy_id": "topology", "description": "valid topology",
                 "evidence": str(exc)[:1000]}]
    if _policy_default_deny(policies):
        ctx["default_deny"] = True
    try:
        violations, _ = _evaluate_policies_ctx(ctx, policies)
    except _BudgetExceeded as exc:
        return [{"policy_id": "budget", "description": "evaluation budget",
                 "evidence": str(exc)}]
    return violations


# --------------------------------------------------------------------------
# Applying a change
# --------------------------------------------------------------------------

def _rule_matches_match(rule, match):
    """Subset match used by remove_acl / remove_routes match dicts.
    Keys present in the match (including name/device) must all match,
    so a removal scoped to one device/name cannot delete another's."""
    if not match:
        return False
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
        elif key == "icmp_type":
            if _norm_icmp_type(actual) != _norm_icmp_type(wanted):
                return False
        elif actual is None or str(actual) != str(wanted):
            return False
    return True


def _remove_items(items, removals, kind, warnings, deadline=None):
    """Remove entries by id/name, match dict, or (fallback) index.
    Returns (items, matched_nothing) -- a removal that matches nothing
    is usually a typo and is treated as invalid input upstream."""
    items = list(items)
    matched_nothing = False
    for removal in removals:
        _check_deadline(deadline)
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
            # By id/name only. (A bare device name used to delete every
            # route on that device -- far broader than intended.)
            items = [item for item in items
                     if not (isinstance(item, dict)
                             and (str(item.get("id")) == str(removal)
                                  or str(item.get("name")) == str(removal)))]
        if len(items) == before:
            matched_nothing = True
            _add_warning(warnings, f"remove_{kind} {str(removal)[:120]!r} matched nothing")
    return items, matched_nothing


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


def _apply_change(topology, change, deadline=None, _owned=False):
    """Return (new_topology, warnings, invalid_input).
    Never mutates the input topology. ``_owned=True`` means the caller
    already holds a private copy that may be mutated in place -- this
    avoids a deepcopy of the whole topology per change operation."""
    warnings = []
    invalid = False
    if _owned and isinstance(topology, dict):
        new = topology
    else:
        new = copy.deepcopy(topology) if isinstance(topology, dict) else {}
    new.setdefault("nodes", [])
    new.setdefault("links", [])
    new.setdefault("acl_rules", [])
    new.setdefault("routes", [])
    new.setdefault("vlans", [])
    if change is None:
        return new, warnings, invalid
    if isinstance(change, str):
        change = {"cli": change}
    if not isinstance(change, dict):
        _add_warning(warnings, "change is not a dict; ignored")
        return new, warnings, True

    def flag(message):
        nonlocal invalid
        invalid = True
        _add_warning(warnings, message)

    # Ordered operations (from parse_cli) are authoritative and applied
    # sequentially, so add-then-remove and remove-then-add differ.
    ops = change.get("ops")
    if isinstance(ops, list):
        if len(ops) > MAX_CHANGE_ITEMS * 4:
            flag(f"change has {len(ops)} operations; cap is "
                 f"{MAX_CHANGE_ITEMS * 4}, extra operations ignored")
            ops = ops[:MAX_CHANGE_ITEMS * 4]
        for op in ops:
            _check_deadline(deadline)
            if not isinstance(op, dict) or "op" not in op:
                flag(f"change operation {str(op)[:120]!r} is malformed; skipped")
                continue
            kind = op["op"]
            payload = {k: v for k, v in op.items() if k != "op"}
            single = {kind: payload.get("value", payload)}
            new, sub_warnings, sub_invalid = _apply_change(
                new, single, deadline=deadline, _owned=True)
            for warning in sub_warnings:
                _add_warning(warnings, warning)
            invalid = invalid or sub_invalid
        unparsed = change.get("unparsed") or []
        for line in list(unparsed)[:MAX_WARNINGS_STORED]:
            flag(f"unparsed CLI line: {str(line)[:200]!r}")
        if isinstance(unparsed, list) and len(unparsed) > MAX_WARNINGS_STORED:
            flag(f"+{len(unparsed) - MAX_WARNINGS_STORED} more unparsed CLI lines")
        return new, warnings, invalid

    for key in ("add_nodes", "remove_nodes", "add_acl", "remove_acl",
                "add_routes", "remove_routes", "add_links", "remove_links",
                "add_vlans", "remove_vlans", "set_zone", "set_vlan",
                "interface_changes"):
        val = _first(change, key)
        if isinstance(val, list) and len(val) > MAX_CHANGE_ITEMS:
            flag(f"change {key} has {len(val)} entries; cap is "
                 f"{MAX_CHANGE_ITEMS}, extra entries ignored")
            change = dict(change)
            change[key] = val[:MAX_CHANGE_ITEMS]

    _node_index: dict | None = None

    def node_by_id(node_id):
        # Built lazily: ops that touch only ACLs/routes (the common
        # CLI case) should not pay index construction per operation.
        nonlocal _node_index
        if _node_index is None:
            _node_index = {str(n.get("id")): n for n in new["nodes"]
                           if isinstance(n, dict)}
        return _node_index.get(str(node_id))

    # 1-2. Nodes.
    for node in _as_list(_first(change, "add_nodes", "nodes_add")):
        _check_deadline(deadline)
        if isinstance(node, dict) and node.get("id") is not None:
            if node_by_id(node["id"]) is not None:
                _add_warning(warnings, f"add_nodes {node['id']!r} already exists; skipped")
            elif len(new["nodes"]) > MAX_NODES + MAX_CHANGE_ITEMS:
                flag("add_nodes exceeds node cap; extra nodes ignored")
                break
            else:
                copied = copy.deepcopy(node)
                new["nodes"].append(copied)
                if _node_index is not None:
                    _node_index[str(node["id"])] = copied
    for node_id in _as_list(_first(change, "remove_nodes", "nodes_remove")):
        _check_deadline(deadline)
        if node_by_id(node_id) is None:
            flag(f"remove_nodes {node_id!r} matched nothing")
            continue
        if _node_index is not None:
            _node_index.pop(str(node_id), None)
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
        _check_deadline(deadline)
        if not isinstance(entry, dict):
            continue
        node = node_by_id(_first(entry, "node", "id"))
        if node is None:
            flag(f"set_zone for unknown node {_first(entry, 'node', 'id')!r}; skipped")
        else:
            node["zone"] = entry.get("zone")

    # 4. VLAN definitions, node VLAN assignment, interface changes.
    for vlan in _as_list(_first(change, "add_vlans", "vlans_add")):
        _check_deadline(deadline)
        if isinstance(vlan, dict) and vlan.get("id") is not None:
            existing = next((v for v in new["vlans"] if str(v.get("id")) == str(vlan["id"])), None)
            if existing is None:
                new["vlans"].append(copy.deepcopy(vlan))
            else:
                existing.update({k: copy.deepcopy(v) for k, v in vlan.items() if v})
    for vlan_id in _as_list(_first(change, "remove_vlans", "vlans_remove")):
        new["vlans"] = [v for v in new["vlans"] if str(v.get("id")) != str(vlan_id)]
    for entry in _as_list(_first(change, "set_vlan", "vlan_changes")):
        _check_deadline(deadline)
        if not isinstance(entry, dict):
            continue
        node = node_by_id(_first(entry, "node", "id", "device"))
        vlan_id = _first(entry, "vlan", "vlan_id", "id")
        if node is None or vlan_id is None:
            flag(f"set_vlan {entry!r} has unknown node or no vlan; skipped")
        else:
            _set_node_vlan(new, node, vlan_id)

    for entry in _as_list(_first(change, "interface_changes", "interfaces")):
        _check_deadline(deadline)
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
            _add_warning(warnings, f"interface {name!r} does not match a node; recorded only")
            continue
        if entry.get("shutdown") is not None:
            if isinstance(entry["shutdown"], bool):
                node["shutdown"] = entry["shutdown"]
            else:
                flag(f"interface {name!r} shutdown={entry['shutdown']!r} "
                     "is not a boolean; ignored")
        if entry.get("vlan") is not None:
            _set_node_vlan(new, node, entry["vlan"])
        if entry.get("ip"):
            node["ip"] = str(entry["ip"]).split("/")[0]

    # 5. Links (remove first so a link can be re-added in the same change).
    def _link_key(link):
        a, b = _link_endpoints(link)
        return frozenset((str(a), str(b)))

    _remove_links = _as_list(_first(change, "remove_links", "links_remove"))
    _add_links = _as_list(_first(change, "add_links", "links_add"))
    _link_keys = {_link_key(link) for link in new["links"]} \
        if (_remove_links or _add_links) else set()
    _remove_keys = set()
    for link in _remove_links:
        _check_deadline(deadline)
        a, b = _link_endpoints(link)
        key = frozenset((str(a), str(b)))
        if key not in _link_keys:
            flag(f"remove_links {a!r}-{b!r} matched nothing")
        _remove_keys.add(key)
    if _remove_keys:
        new["links"] = [link for link in new["links"]
                        if _link_key(link) not in _remove_keys]
        _link_keys -= _remove_keys
    for link in _add_links:
        _check_deadline(deadline)
        a, b = _link_endpoints(link)
        if a is None or b is None or node_by_id(a) is None or node_by_id(b) is None:
            flag(f"add_links {a!r}-{b!r} references an unknown node; skipped")
            continue
        key = frozenset((str(a), str(b)))
        if key not in _link_keys:
            if len(new["links"]) > MAX_LINKS + MAX_CHANGE_ITEMS:
                flag("add_links exceeds link cap; extra links ignored")
                break
            new["links"].append({"a": a, "b": b})
            _link_keys.add(key)

    # 6-7. ACL rules and routes (remove first, then add; adds append unless
    # the rule carries position/at_top, because ACL order is first-match).
    new["acl_rules"], missed = _remove_items(
        new["acl_rules"], _as_list(_first(change, "remove_acl", "acl_remove")),
        "acl", warnings, deadline=deadline)
    invalid = invalid or missed
    for rule in _as_list(_first(change, "add_acl", "add_acl_rules", "acl_add")):
        _check_deadline(deadline)
        if len(new["acl_rules"]) > MAX_RULES + MAX_CHANGE_ITEMS:
            flag("add_acl exceeds rule cap; extra rules ignored")
            break
        if not isinstance(rule, dict):
            continue
        rule = copy.deepcopy(rule)
        position = rule.pop("position", rule.pop("insert_at", rule.pop("index", None)))
        at_top = rule.pop("at_top", False)
        if at_top is True:
            position = 0
        elif at_top not in (False, None):
            flag(f"add_acl at_top={at_top!r} is not a boolean; ignored")
        if isinstance(position, int) and not isinstance(position, bool):
            new["acl_rules"].insert(max(0, min(position, len(new["acl_rules"]))), rule)
        else:
            new["acl_rules"].append(rule)
    new["routes"], missed = _remove_items(
        new["routes"], _as_list(_first(change, "remove_routes", "routes_remove")),
        "route", warnings, deadline=deadline)
    invalid = invalid or missed
    for route in _as_list(_first(change, "add_routes", "routes_add")):
        _check_deadline(deadline)
        if len(new["routes"]) > MAX_ROUTES + MAX_CHANGE_ITEMS:
            flag("add_routes exceeds route cap; extra routes ignored")
            break
        if isinstance(route, dict):
            new["routes"].append(copy.deepcopy(route))

    # 8. Default-deny flip (strict boolean).
    if change.get("default_deny") is not None:
        if isinstance(change["default_deny"], bool):
            new["default_deny"] = change["default_deny"]
        else:
            flag(f"default_deny={change['default_deny']!r} is not a "
                 "boolean; ignored")

    # 9. CLI snippet applies last, on top of the explicit JSON change,
    # in line order (ops), so add-then-remove really removes.
    cli = change.get("cli")
    if cli:
        if not isinstance(cli, str):
            flag("cli change must be a string; ignored")
        else:
            if len(cli) > MAX_CLI_CHARS:
                flag(f"cli change exceeds {MAX_CLI_CHARS} chars; truncated")
                cli = cli[:MAX_CLI_CHARS]
            parsed = parse_cli(cli)
            new, cli_warnings, cli_invalid = _apply_change(
                new, parsed, deadline=deadline, _owned=True)
            for warning in cli_warnings:
                _add_warning(warnings, warning)
            invalid = invalid or cli_invalid
    return new, warnings, invalid


def apply_change(topology, change):
    """Return a new topology with `change` applied; input is not mutated.

    Change keys: add_acl / remove_acl (ids, names, or match dicts),
    add_routes / remove_routes, add_links / remove_links, set_zone,
    add_nodes / remove_nodes, add_vlans / remove_vlans / set_vlan,
    interface_changes ([{interface, shutdown, vlan, ip}]), default_deny,
    and cli (a Cisco-like snippet, applied last).  Removals run before
    additions within each category, so a rule can be replaced in one change.
    """
    new, _, _ = _apply_change(topology, change)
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
        parsed = _addr_mask(token, tokens[index + 1])
        if parsed is not None:
            if parsed[0] == "network":
                return str(parsed[1]), index + 2
            # Non-contiguous wildcard: keep textual form; matching
            # handles it exactly.
            return f"{token} {tokens[index + 1]}", index + 2
    network = _parse_network_spec(token)
    if network is not None and "/" in token:
        return str(network), index + 1
    return token, index + 1  # node id, zone name, or bare IP


def _cli_port(tokens, index):
    """Parse an optional port clause; return (port_or_None, next_index)."""
    if index >= len(tokens):
        return None, index
    token = tokens[index].lower()
    if token in ("eq", "port") and index + 1 < len(tokens):
        value = _port_value(tokens[index + 1])
        # Keep an unrecognised service name as-is so _prepare flags it
        # invalid instead of the clause being silently dropped.
        return (value if value is not None else tokens[index + 1]), index + 2
    if token == "range" and index + 2 < len(tokens):
        return f"{tokens[index + 1]}-{tokens[index + 2]}", index + 3
    if token in ("gt", "lt", "neq") and index + 1 < len(tokens):
        return f"{token} {tokens[index + 1]}", index + 2
    if token.isdigit():
        return int(token), index + 1
    return None, index


def _cli_acl_rule(name, tokens, counters, standard=False, device=None):
    """tokens after the action word: [proto] src [dst] [port clause].
    Standard ACLs have only a source (dst=any, protocol=ip)."""
    if not tokens:
        return None
    protocol = "any"
    index = 0
    if not standard and (tokens[0].lower() in _KNOWN_PROTOCOLS
                         or tokens[0].isdigit()):
        protocol = _norm_protocol(tokens[0]) or "any"
        index = 1
    if index >= len(tokens):
        return None
    src, index = _cli_spec(tokens, index)
    if standard:
        dst = "any"
    else:
        if index >= len(tokens):
            return None
        dst, index = _cli_spec(tokens, index)
    port, index = _cli_port(tokens, index)
    counters[name] = counters.get(name, 0) + 1
    rule = {"id": f"{name}-{counters[name]}", "name": name, "src": src,
            "dst": dst, "protocol": protocol}
    if port is not None:
        rule["port"] = port
    if protocol == "icmp" and index < len(tokens):
        icmp_type = _norm_icmp_type(tokens[index])
        if icmp_type != "invalid":
            rule["icmp_type"] = icmp_type
    if device:
        rule["device"] = device
    return rule


def _cli_route(tokens, hostname):
    """tokens after 'ip route' / 'no ip route'."""
    if not tokens:
        return None
    if tokens[0].lower() in ("default", "any") and len(tokens) >= 2:
        dst_network, next_hop = "0.0.0.0/0", tokens[1]
    elif len(tokens) >= 3 and tokens[0] == "0.0.0.0" and tokens[1] == "0.0.0.0":
        dst_network, next_hop = "0.0.0.0/0", tokens[2]  # default route
    elif len(tokens) >= 3 and _addr_mask(tokens[0], tokens[1]) is not None:
        parsed = _addr_mask(tokens[0], tokens[1])
        dst_network = str(parsed[1]) if parsed[0] == "network" \
            else f"{tokens[0]} {tokens[1]}"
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
              "interface_changes": [], "add_vlans": [], "unparsed": [],
              "ops": []}
    counters = {}
    hostname = None
    acl_context = None       # (name, standard?) of an `ip access-list` block
    interface_context = None
    vlan_context = None

    def add_op(kind, value):
        change["ops"].append({"op": kind, "value": value})
    no_ops = {"configure terminal", "conf t", "enable", "end", "exit", "write memory",
              "wr", "copy running-config startup-config", "terminal length 0"}

    def interface_entry(name):
        # A fresh entry per block, so ordered ops see each block's
        # state (shutdown in one block, no shutdown in a later one).
        entry = {"interface": name}
        change["interface_changes"].append(entry)
        add_op("interface_changes", [entry])
        return entry

    text = str(text or "")
    if len(text) > MAX_CLI_CHARS:
        change["unparsed"].append(
            f"cli exceeds {MAX_CLI_CHARS} chars; extra text ignored")
        text = text[:MAX_CLI_CHARS]
    lines = text.splitlines()
    if len(lines) > MAX_CLI_LINES:
        change["unparsed"].append(
            f"cli exceeds {MAX_CLI_LINES} lines; extra lines ignored")
        lines = lines[:MAX_CLI_LINES]
    for raw_line in lines:
        line = raw_line.strip()
        if not line or line.startswith(("!", "#")):
            continue
        if len(line) > MAX_CLI_LINE_CHARS:
            change["unparsed"].append(
                f"cli line exceeds {MAX_CLI_LINE_CHARS} chars; ignored")
            continue
        line = re.sub(r"^\S+(?:\(config[^)]*\))?[>#]\s*", "", line)  # strip prompt
        tokens = line.split()
        if len(tokens) > MAX_CLI_TOKENS:
            change["unparsed"].append(line[:200])
            continue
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
                add_op("remove_acl", [tokens[2]])
            else:
                standard = tokens[2].isdigit() and int(tokens[2]) < 100
                rule = _cli_acl_rule(tokens[2], tokens[4:], counters,
                                     standard=standard, device=hostname) \
                    if len(tokens) > 4 and lowered[3] in ("permit", "deny", "allow") else None
                if rule is not None:
                    rule["action"] = _norm_action(lowered[3])
                    match = {k: rule[k] for k in
                             ("name", "src", "dst", "action", "protocol",
                              "port", "device", "icmp_type") if k in rule}
                    change["remove_acl"].append(match)
                    add_op("remove_acl", [match])
                else:
                    change["unparsed"].append(line)
            continue
        if lowered[0] == "access-list" and len(tokens) >= 4 \
                and lowered[2] in ("permit", "deny", "allow"):
            # Numbered ACLs: 1-99 standard (source only), 100+ extended.
            standard = tokens[1].isdigit() and int(tokens[1]) < 100
            rule = _cli_acl_rule(tokens[1], tokens[3:], counters,
                                 standard=standard, device=hostname)
            if rule is None:
                change["unparsed"].append(line)
            else:
                rule["action"] = _norm_action(lowered[2])
                change["add_acl"].append(rule)
                add_op("add_acl", [rule])
            continue
        if lowered[:2] == ["ip", "access-list"] and len(tokens) >= 4:
            acl_context = (tokens[3], lowered[2] == "standard")
            interface_context = vlan_context = None
            continue
        if lowered[:3] == ["no", "ip", "access-list"] and len(tokens) >= 5:
            change["remove_acl"].append(tokens[4])
            add_op("remove_acl", [tokens[4]])
            continue
        if lowered[:2] == ["ip", "route"]:
            route = _cli_route(tokens[2:], hostname)
            if route:
                change["add_routes"].append(route)
                add_op("add_routes", [route])
            else:
                change["unparsed"].append(line)
            continue
        if lowered[:3] == ["no", "ip", "route"]:
            route = _cli_route(tokens[3:], hostname)
            if route:
                change["remove_routes"].append(route)
                add_op("remove_routes", [route])
            else:
                change["unparsed"].append(line)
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
            add_op("add_vlans", [vlan_context])
            acl_context = interface_context = None
            continue
        if lowered[0] == "link" and len(tokens) >= 3:
            link = {"a": tokens[1], "b": tokens[2]}
            change["add_links"].append(link)
            add_op("add_links", [link])
            continue
        if lowered[:2] == ["no", "link"] and len(tokens) >= 4:
            link = {"a": tokens[2], "b": tokens[3]}
            change["remove_links"].append(link)
            add_op("remove_links", [link])
            continue
        if lowered[0] == "zone" and len(tokens) >= 3:
            entry = {"node": tokens[1], "zone": tokens[2]}
            change["set_zone"].append(entry)
            add_op("set_zone", [entry])
            continue

        # --- context commands ---
        if acl_context is not None:
            body = tokens[1:] if tokens[0].isdigit() and len(tokens) > 1 else tokens
            if body and body[0].lower() in ("permit", "deny", "allow"):
                acl_name, acl_standard = acl_context
                rule = _cli_acl_rule(acl_name, body[1:], counters,
                                     standard=acl_standard, device=hostname)
                if rule is None:
                    change["unparsed"].append(line)
                else:
                    rule["action"] = _norm_action(body[0])
                    change["add_acl"].append(rule)
                    add_op("add_acl", [rule])
                continue
            if lowered[:2] == ["no", "permit"] or lowered[:2] == ["no", "deny"]:
                acl_name, acl_standard = acl_context
                rule = _cli_acl_rule(acl_name, tokens[2:], counters,
                                     standard=acl_standard, device=hostname)
                if rule is not None:
                    rule["action"] = _norm_action(lowered[1])
                    match = {k: rule[k] for k in
                             ("name", "src", "dst", "action", "protocol",
                              "port", "device", "icmp_type") if k in rule}
                    change["remove_acl"].append(match)
                    add_op("remove_acl", [match])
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
    if len(change["add_acl"]) > MAX_RULES:
        change["unparsed"].append(
            f"cli adds more than {MAX_RULES} acl rules; extra rules ignored")
        change["add_acl"] = change["add_acl"][:MAX_RULES]
        kept, seen = [], 0
        for op in change["ops"]:
            if op["op"] == "add_acl":
                seen += 1
                if seen > MAX_RULES:
                    continue
            kept.append(op)
        change["ops"] = kept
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
        return str(node.get("zone") or "").lower()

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


def _failure_result(message, *, budget_exceeded=False):
    message = str(message)[:1000]
    details = {"error": message}
    if budget_exceeded:
        # Inconclusive, not a verdict: the verifier layer maps
        # invalid_input to an inconclusive check.
        details.update({"invalid_input": True, "budget_exceeded": True,
                        "timed_out": True, "warnings": [message],
                        "warnings_count": 1})
    return {
        "passed": False,
        "violations": [{"policy_id": "budget" if budget_exceeded else "topology",
                        "description": "valid topology",
                        "evidence": message}],
        "blast_radius": {"gained": [], "lost": [], "affected_nodes": [],
                         "risk_score": 0.0, "summary": f"Not evaluated: {message}"},
        "before_reachable": 0,
        "after_reachable": 0,
        "evidence": f"Network change not evaluated: {message}",
        "details": details,
    }


def verify_network_change(topology, change, policies, time_budget=None):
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
    Evaluation runs under a wall-clock budget (``time_budget`` seconds,
    default ``NETWORK_TIME_BUDGET_SECONDS``); exceeding it returns an
    inconclusive result (``details.budget_exceeded``) instead of
    hanging. ``details.after_topology`` is a counts summary and
    ``details.warnings`` is truncated with ``warnings_count``.
    """
    policies = policies or []
    if not isinstance(topology, dict):
        return _failure_result("topology must be a dict")
    if not isinstance(policies, list):
        return _failure_result("policies must be a list")
    if len(policies) > MAX_POLICIES:
        return _failure_result(
            f"{len(policies)} policies; cap is {MAX_POLICIES}")
    budget = NETWORK_TIME_BUDGET_SECONDS if time_budget is None \
        else max(0.0, float(time_budget))
    deadline = time.monotonic() + budget
    try:
        return _verify_network_change(topology, change, policies, deadline)
    except _BudgetExceeded as exc:
        return _failure_result(str(exc), budget_exceeded=True)


def _verify_network_change(topology, change, policies, deadline):
    before_topology = copy.deepcopy(topology)
    if _policy_default_deny(policies):
        before_topology["default_deny"] = True
    try:
        before_ctx = _prepare(before_topology, deadline)
    except ValueError as exc:
        return _failure_result(str(exc))

    after_topology, warnings, change_invalid = _apply_change(
        before_topology, change, deadline=deadline)
    try:
        after_ctx = _prepare(after_topology, deadline)
    except ValueError as exc:
        return _failure_result(f"post-change topology invalid: {exc}")
    for warning in before_ctx["warnings"] + after_ctx["warnings"]:
        _add_warning(warnings, warning)
    invalid_input = bool(change_invalid or before_ctx["invalid_input"]
                         or after_ctx["invalid_input"])

    before_pairs = _pairs_of(before_ctx)
    after_pairs = _pairs_of(after_ctx)
    gained = sorted(after_pairs - before_pairs)
    lost = sorted(before_pairs - after_pairs)
    affected = sorted({node for pair in gained + lost for node in pair})

    violations, required_pairs = _evaluate_policies_ctx(after_ctx, policies, after_pairs)
    if after_ctx["visited_cap_hit"] or before_ctx["visited_cap_hit"]:
        invalid_input = True
        _add_warning(warnings, "reachability search hit its state cap; "
                               "result may be approximate")
    if invalid_input:
        violations = violations + [{
            "policy_id": "invalid-input",
            "description": "network input is valid and unambiguous",
            "evidence": "invalid/unknown items in topology or change: "
                        + "; ".join(sorted(set(warnings))[:5]),
        }]
    if after_topology == before_topology:
        # No effective change: before-snapshot violations are exactly
        # the after ones (minus the synthetic invalid-input entry);
        # re-evaluating policies on the before snapshot is waste.
        pre_existing = [v for v in violations
                        if v["policy_id"] != "invalid-input"]
    elif policies:
        pre_existing, _ = _evaluate_policies_ctx(
            before_ctx, policies, before_pairs)
    else:
        pre_existing = []
    risk = _risk_breakdown(before_ctx, after_ctx, gained, lost, required_pairs, violations)
    score = risk["risk_score"]

    if gained or lost:
        affected_shown = ", ".join(affected[:20]) or "none"
        if len(affected) > 20:
            affected_shown += f", +{len(affected) - 20} more"
        summary = (f"Gained {len(gained)} flow(s), lost {len(lost)} flow(s); "
                   f"affected nodes: {affected_shown}; "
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
        evidence_lines.extend(
            f"- [{v['policy_id']}] {v['evidence']}" for v in violations[:20])
        if len(violations) > 20:
            evidence_lines.append(f"+{len(violations) - 20} more violation(s)")
    else:
        evidence_lines.append(f"All {len(policies)} polic"
                              f"{'y' if len(policies) == 1 else 'ies'} satisfied.")
    evidence_lines.append(f"Blast radius: {summary}")
    unique_warnings = sorted(set(warnings))
    if unique_warnings:
        shown = "; ".join(unique_warnings[:10])
        if len(unique_warnings) > 10:
            shown += f"; +{len(unique_warnings) - 10} more warning(s)"
        evidence_lines.append("Warnings: " + shown)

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
            "zones": {str(node["id"]): (str(node.get("zone"))[:100]
                                        if node.get("zone") is not None else None)
                      for node in after_ctx["nodes"]},
            "default_deny_before": before_ctx["default_deny"],
            "default_deny_after": after_ctx["default_deny"],
            "policies_evaluated": len(policies),
            "invalid_input": invalid_input,
            "violation_count": len(violations),
            "pre_existing_violation_ids": [v["policy_id"] for v in pre_existing],
            "required_pairs": [{"src": src, "dst": dst}
                               for src, dst in sorted(required_pairs)[:50]],
            "required_pairs_count": len(required_pairs),
            "risk_breakdown": risk,
            "warnings": unique_warnings[:20],
            "warnings_count": len(unique_warnings),
            # Counts summary, not the full topology (amplification).
            "after_topology": {
                "summarized": True,
                "node_count": len(after_topology.get("nodes") or []),
                "link_count": len(after_topology.get("links") or []),
                "acl_rule_count": len(after_topology.get("acl_rules") or []),
                "route_count": len(after_topology.get("routes") or []),
                "vlan_count": len(after_topology.get("vlans") or []),
            },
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
