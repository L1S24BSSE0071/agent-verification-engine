"""Markdown / JSON reports for verifications and agents.

All stored JSON (checks/stages/blast_radius) is treated as untrusted
shape-wise: corrupt or legacy rows with non-dict entries render as
empty/unknown instead of raising. Untrusted text is Markdown-escaped
and stripped of bidi/format controls that could visually reorder it.
Agent reports are bounded (paginated summaries); the full-fidelity
path is /export, not the report.
"""
from __future__ import annotations

import math
import re
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .models import Agent, Claim, Verification
from .services import (claim_summaries, compute_agent_stats,
                       latest_verifications, strip_bidi,
                       verification_summary_dict)
from .utils import iso

REPORT_DEFAULT_LIMIT = 100
REPORT_MAX_LIMIT = 1000
REPORT_MD_DEFAULT_LIMIT = 1000
REPORT_MD_MAX_LIMIT = 5000


def _md(value) -> str:
    """Escape untrusted text for inline Markdown: collapse newlines
    (no forged headings/lists), strip bidi controls, and escape
    markup characters."""
    text = " ".join(strip_bidi(value).splitlines())
    for ch in ("\\", "`", "*", "_", "[", "]", "<", ">", "#", "|"):
        text = text.replace(ch, "\\" + ch)
    return text.strip()


def _fence(text: str) -> str:
    """A code fence longer than any backtick run inside the text, so
    evidence cannot break out of its block."""
    longest = max((len(m.group(0)) for m in re.finditer(r"`+", text)),
                  default=0)
    return "`" * max(3, longest + 1)


def _pct(value) -> str:
    if isinstance(value, bool) or not isinstance(value, (int, float)) \
            or not math.isfinite(value):
        return "—"
    return f"{value * 100:.1f}%"


def _dicts(value) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, dict)]


def _as_dict(value) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def verification_markdown(session: Session, v: Verification) -> str:
    claim = session.get(Claim, v.claim_id)
    agent = session.get(Agent, v.agent_id)
    lines: list[str] = []
    lines.append(f"# Verification report: {_md(claim.title if claim else v.claim_id)}")
    lines.append("")
    lines.append(f"- **Agent:** {_md(agent.name if agent else v.agent_id)}"
                 + (f" ({_md(agent.model)})" if agent and agent.model else ""))
    lines.append(f"- **Status:** {_md(v.status)}")
    lines.append(f"- **Verdict:** {_md(v.verdict or 'pending')}")
    if v.verdict_reason:
        lines.append(f"- **Reason:** {_md(v.verdict_reason)}")
    lines.append(f"- **Score:** {_pct(v.score)}")
    lines.append(f"- **Created:** {iso(v.created_at)}")
    if v.finished_at:
        lines.append(f"- **Finished:** {iso(v.finished_at)}")
    repeat_results = v.repeat_results if isinstance(
        v.repeat_results, list) else []
    if v.repeat and v.repeat > 1:
        lines.append(
            f"- **Repeats:** "
            f"{sum(1 for x in repeat_results if x is True)}/{v.repeat} "
            f"verified; pass@k={_pct(v.pass_at_k)}, "
            f"pass^k={_pct(v.pass_pow_k)}")
    if claim:
        lines.append("")
        lines.append("## Claim")
        lines.append("")
        lines.append(f"**Task:** {_md(claim.task_description or '—')}")
        lines.append("")
        lines.append(f"**Claimed outcome:** {_md(claim.claimed_outcome or '—')}")
    lines.append("")
    lines.append("## Checks")
    lines.append("")
    checks = _dicts(v.checks)
    if not checks:
        lines.append("_No checks have run yet._")
    for check in checks:
        details = _as_dict(check.get("details"))
        mark = "PASS" if check.get("passed") is True else (
            "INCONCLUSIVE" if details.get("inconclusive") else "FAIL")
        req = "required" if check.get("required", True) is not False \
            else "optional"
        lines.append(f"### [{mark}] {_md(check.get('description'))} "
                     f"(`{_md(check.get('kind'))}`, {req})")
        lines.append("")
        evidence = strip_bidi(check.get("evidence") or "")
        fence = _fence(evidence)
        lines.append(f"{fence}text")
        lines.append(evidence)
        lines.append(fence)
        lines.append("")
    blast = _as_dict(v.blast_radius)
    if blast:
        lines.append("## Blast radius")
        lines.append("")
        risk = blast.get("risk_score")
        lines.append(f"- **Risk score:** "
                     f"{risk if isinstance(risk, (int, float)) and not isinstance(risk, bool) else '—'}/100")
        lines.append(f"- **Summary:** {_md(blast.get('summary'))}")
        gained = blast.get("gained") if isinstance(
            blast.get("gained"), list) else []
        lost = blast.get("lost") if isinstance(
            blast.get("lost"), list) else []
        lines.append(f"- **Gained flows:** {len(gained)}")
        lines.append(f"- **Lost flows:** {len(lost)}")
        affected = blast.get("affected_nodes") if isinstance(
            blast.get("affected_nodes"), list) else []
        lines.append(
            f"- **Affected nodes:** "
            f"{', '.join(_md(a) for a in affected) or 'none'}")
        lines.append("")
    lines.append("## Stage timeline")
    lines.append("")
    for stage in _dicts(v.stages):
        lines.append(
            f"- {_md(stage.get('name'))}: {_md(stage.get('status'))}"
            + (f" — {_md(stage.get('detail'))}" if stage.get("detail") else ""))
    if v.error:
        lines.append("")
        lines.append(f"**Error:** {_md(v.error)}")
    lines.append("")
    return "\n".join(lines)


def _claim_rows(session: Session, agent_id: str, limit: int, offset: int):
    """Claim summary rows without loading criteria/artifacts JSON."""
    return session.execute(
        select(Claim.id, Claim.agent_id, Agent.name.label("agent_name"),
               Claim.title, Claim.task_description, Claim.claimed_outcome,
               Claim.claim_type,
               func.coalesce(func.json_array_length(Claim.criteria), 0)
               .label("criteria_count"),
               Claim.confirmed, Claim.created_at, Claim.updated_at)
        .outerjoin(Agent, Agent.id == Claim.agent_id)
        .where(Claim.agent_id == agent_id)
        .order_by(Claim.created_at.desc(), Claim.id.desc())
        .limit(limit).offset(offset)).all()


def _verification_rows(session: Session, agent_id: str,
                       limit: int, offset: int):
    return session.execute(
        select(Verification.id, Verification.claim_id,
               Verification.agent_id, Verification.status,
               Verification.verdict, Verification.verdict_reason,
               Verification.score, Verification.repeat,
               Verification.options, Verification.repeat_results,
               Verification.pass_at_k, Verification.pass_pow_k,
               Verification.error, Verification.created_at,
               Verification.finished_at,
               func.coalesce(func.json_array_length(Verification.checks), 0)
               .label("checks_count"))
        .where(Verification.agent_id == agent_id)
        .order_by(Verification.created_at.desc(), Verification.id.desc())
        .limit(limit).offset(offset)).all()


def agent_report_json(session: Session, agent: Agent,
                      limit: int = REPORT_DEFAULT_LIMIT,
                      offset: int = 0) -> dict[str, Any]:
    """Bounded agent report: one page (limit/offset, applied to both
    claims and verifications) of summaries, with totals so callers
    can tell whether more pages exist. Full criteria/artifacts/check
    evidence live in /export and the detail endpoints."""
    limit = max(1, min(int(limit), REPORT_MAX_LIMIT))
    offset = max(0, int(offset))
    stats = compute_agent_stats(session, agent.id)
    claims_total = session.scalar(
        select(func.count(Claim.id)).where(Claim.agent_id == agent.id)) or 0
    verifications_total = session.scalar(
        select(func.count(Verification.id))
        .where(Verification.agent_id == agent.id)) or 0
    claims = claim_summaries(
        session, list(_claim_rows(session, agent.id, limit, offset)))
    verifications = [verification_summary_dict(row) for row in
                     _verification_rows(session, agent.id, limit, offset)]
    return {
        "agent": {
            "id": agent.id, "name": agent.name, "model": agent.model,
            "provider": agent.provider, "description": agent.description,
            "created_at": iso(agent.created_at),
            "updated_at": iso(getattr(agent, "updated_at", None)
                              or agent.created_at),
        },
        "stats": stats,
        "claims": claims,
        "verifications": verifications,
        "pagination": {
            "limit": limit,
            "offset": offset,
            "claims_total": int(claims_total),
            "verifications_total": int(verifications_total),
            "claims_truncated": offset + len(claims) < claims_total,
            "verifications_truncated":
                offset + len(verifications) < verifications_total,
        },
    }


def agent_markdown(session: Session, agent: Agent,
                   limit: int = REPORT_MD_DEFAULT_LIMIT) -> str:
    """Markdown agent report built from bounded column queries --
    never by materialising the full JSON report."""
    limit = max(1, min(int(limit), REPORT_MD_MAX_LIMIT))
    stats = compute_agent_stats(session, agent.id)
    claim_rows = session.execute(
        select(Claim.id, Claim.title)
        .where(Claim.agent_id == agent.id)
        .order_by(Claim.created_at.desc(), Claim.id.desc())
        .limit(limit)).all()
    claims_total = session.scalar(
        select(func.count(Claim.id)).where(Claim.agent_id == agent.id)) or 0
    latest = latest_verifications(session, [row.id for row in claim_rows])
    verification_rows = session.execute(
        select(Verification.id, Verification.status, Verification.verdict,
               Verification.score, Verification.created_at)
        .where(Verification.agent_id == agent.id)
        .order_by(Verification.created_at.desc(), Verification.id.desc())
        .limit(limit)).all()
    verifications_total = session.scalar(
        select(func.count(Verification.id))
        .where(Verification.agent_id == agent.id)) or 0
    lines = [
        f"# Agent report: {_md(agent.name)}",
        "",
        f"- **Model:** {_md(agent.model or '—')}",
        f"- **Provider:** {_md(agent.provider or '—')}",
        f"- **Claims:** {stats['total_claims']}",
        f"- **Verifications completed:** {stats['completed_verifications']}",
        f"- **Verified:** {stats['verified']}  **Failed:** {stats['failed']}  "
        f"**Inconclusive:** {stats['inconclusive']}",
        f"- **Reliability:** {_pct(stats['reliability'])} "
        f"({stats['successes']}/{stats['trials']} trials)",
        f"- **pass@k (k={stats['k']}):** {_pct(stats['pass_at_k'])}",
        f"- **pass^k (k={stats['k']}):** {_pct(stats['pass_pow_k'])}",
        f"- **Average score:** {_pct(stats['average_score'])}",
        "",
        "## Claims",
        "",
    ]
    if not claim_rows:
        lines.append("_No claims yet._")
    for row in claim_rows:
        entry = latest.get(row.id, {})
        status = entry.get("latest_status")
        if status in (None, "completed"):
            status = entry.get("latest_verdict") or "pending"
        lines.append(
            f"- **{_md(row.title)}** — status: {_md(status)}, "
            f"verifications: {entry.get('count', 0)}")
    if claims_total > len(claim_rows):
        lines.append(
            f"- _…and {claims_total - len(claim_rows)} more claim(s) "
            f"not shown (report limit {limit}; use /export for all)._")
    lines.append("")
    lines.append("## Verifications")
    lines.append("")
    if not verification_rows:
        lines.append("_No verifications yet._")
    for row in verification_rows:
        lines.append(
            f"- `{str(row.id)[:8]}` {_md(row.status)}"
            + (f", verdict: {_md(row.verdict)}, score: {_pct(row.score)}"
               if row.verdict else "")
            + f" ({iso(row.created_at)})")
    if verifications_total > len(verification_rows):
        lines.append(
            f"- _…and {verifications_total - len(verification_rows)} more "
            f"verification(s) not shown (report limit {limit})._")
    lines.append("")
    return "\n".join(lines)
