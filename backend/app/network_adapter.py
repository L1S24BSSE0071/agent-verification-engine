"""Defensive adapter for ``app.network`` (built by another agent).

Expected interface:
  verify_network_change(topology, change, policies) -> dict with keys
    {passed, violations:[{policy_id,description,evidence}],
     blast_radius:{gained,lost,affected_nodes,risk_score,summary},
     before_reachable, after_reachable, evidence, details}
  parse_cli(text) -> change dict
  sample_topologies() -> dict name -> topology

If the module is missing or raises, callers get ``None`` / an error string
and the check becomes inconclusive instead of crashing the verification.
The import is retried on every call (with import-cache invalidation) so a
network module added after server start is picked up.
"""
from __future__ import annotations

import importlib
import sys
from typing import Any


def load_network_module():
    try:
        importlib.invalidate_caches()
        if "app.network" in sys.modules:
            return sys.modules["app.network"]
        return importlib.import_module("app.network")
    except Exception:
        try:
            return importlib.import_module(".network", package=__package__)
        except Exception:
            return None


def network_available() -> bool:
    mod = load_network_module()
    return bool(mod and hasattr(mod, "verify_network_change"))


def sample_topologies() -> dict[str, Any]:
    mod = load_network_module()
    if mod and hasattr(mod, "sample_topologies"):
        try:
            result = mod.sample_topologies()
            if isinstance(result, dict):
                return result
        except Exception:
            pass
    return {}


def parse_cli(text: str) -> dict[str, Any] | None:
    mod = load_network_module()
    if mod and hasattr(mod, "parse_cli"):
        result = mod.parse_cli(text)
        if isinstance(result, dict):
            return result
    return None


def verify_network_change(
    topology: dict[str, Any],
    change: dict[str, Any],
    policies: list[dict[str, Any]],
) -> dict[str, Any]:
    """Returns the module result, or {'error': ...} / {'missing': True}."""
    mod = load_network_module()
    if mod is None or not hasattr(mod, "verify_network_change"):
        return {"missing": True, "error": "network module (app.network) is not available"}
    try:
        # A CLI change may arrive as {cli: "..."} or a bare string change.
        # Mixed changes apply BOTH parts, in this defined order:
        # structured keys / ops first, CLI last (the same order
        # app.network documents for its own cli handling). CLI is never
        # silently ignored because other keys are present.
        if isinstance(change, str):
            parsed = parse_cli(change)
            if parsed is None:
                return {"error": "could not parse CLI change (parse_cli unavailable)"}
            change = parsed
        elif isinstance(change, dict) and change.get("cli"):
            if not isinstance(change["cli"], str):
                return {"error": "cli change must be a string; "
                                 "mixed change not evaluated"}
            if len(change) == 1:
                parsed = parse_cli(change["cli"])
                if parsed is not None:
                    change = parsed
            elif isinstance(change.get("ops"), list):
                # app.network treats ops as authoritative and would
                # ignore a sibling cli key, so merge the CLI ops after
                # the structured ops explicitly.
                parsed = parse_cli(change["cli"])
                if parsed is None:
                    return {"error": "could not parse CLI part of mixed "
                                     "change (parse_cli unavailable)"}
                change = dict(change)
                change["ops"] = list(change["ops"]) + list(
                    parsed.get("ops") or [])
                change["unparsed"] = list(change.get("unparsed") or []) \
                    + list(parsed.get("unparsed") or [])
                del change["cli"]
            # else: structured keys + cli -- passed through unchanged;
            # app.network._apply_change applies structured keys first
            # and the cli snippet last, in line order.
        result = mod.verify_network_change(topology or {}, change or {}, policies or [])
        if not isinstance(result, dict):
            return {"error": f"network module returned {type(result).__name__}, expected dict"}
        return result
    except Exception as exc:  # network bugs must not crash verification
        return {"error": f"network verification error: {type(exc).__name__}: {exc}"}
