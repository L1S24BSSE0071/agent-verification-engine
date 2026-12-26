"""Markdown / JSON reports for verifications and agents."""
from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import Agent, Claim, Verification
from .services import claim_to_dict, compute_agent_stats, verification_to_dict
from .utils import iso


def _pct(value: float | None) -> str:
    return "—" if value is None else f"{value * 100:.1f}%"


def verification_markdown(session: Session, v: Verification) -> str:
    claim = session.get(Claim, v.claim_id)
    agent = session.get(Agent, v.agent_id)
    lines: list[str] = []
    lines.append(f"# Verification report: {claim.title if claim else v.claim_id}")
    lines.append("")
    lines.append(f"- **Agent:** {agent.name if agent else v.agent_id}"
                 + (f" ({agent.model})" if agent and agent.model else ""))
    lines.append(f"- **Status:** {v.status}")
    lines.append(f"- **Verdict:** {v.verdict or 'pending'}")
    if v.verdict_reason:
        lines.append(f"- **Reason:** {v.verdict_reason}")
    lines.append(f"- **Score:** {_pct(v.score)}")
    lines.append(f"- **Created:** {iso(v.created_at)}")
    if v.finished_at:
        lines.append(f"- **Finished:** {iso(v.finished_at)}")
    if v.repeat and v.repeat > 1:
        lines.append(
            f"- **Repeats:** {sum(v.repeat_results or [])}/{v.repeat} verified; "
            f"pass@k={_pct(v.pass_at_k)}, pass^k={_pct(v.pass_pow_k)}")
    if claim:
        lines.append("")
        lines.append("## Claim")
        lines.append("")
        lines.append(f"**Task:** {claim.task_description or '—'}")
        lines.append("")
        lines.append(f"**Claimed outcome:** {claim.claimed_outcome or '—'}")
    lines.append("")
    lines.append("## Checks")
    lines.append("")
    if not (v.checks or []):
        lines.append("_No checks have run yet._")
    for check in v.checks or []:
        mark = "PASS" if check.get("passed") else (
            "INCONCLUSIVE" if (check.get("details") or {}).get("inconclusive") else "FAIL")
        req = "required" if check.get("required", True) else "optional"
        lines.append(f"### [{mark}] {check.get('description')} (`{check.get('kind')}`, {req})")
        lines.append("")
        lines.append("```text")
        lines.append(str(check.get("evidence") or ""))
        lines.append("```")
        lines.append("")
    if v.blast_radius:
        blast = v.blast_radius
        lines.append("## Blast radius")
        lines.append("")
        lines.append(f"- **Risk score:** {blast.get('risk_score')}/100")
        lines.append(f"- **Summary:** {blast.get('summary')}")
        lines.append(f"- **Gained flows:** {len(blast.get('gained') or [])}")
        lines.append(f"- **Lost flows:** {len(blast.get('lost') or [])}")
        affected = blast.get("affected_nodes") or []
        lines.append(f"- **Affected nodes:** {', '.join(map(str, affected)) or 'none'}")
        lines.append("")
    lines.append("## Stage timeline")
    lines.append("")
    for stage in v.stages or []:
        lines.append(
            f"- {stage.get('name')}: {stage.get('status')}"
            + (f" — {stage.get('detail')}" if stage.get("detail") else ""))
    if v.error:
        lines.append("")
        lines.append(f"**Error:** {v.error}")
    lines.append("")
    return "\n".join(lines)


def agent_report_json(session: Session, agent: Agent) -> dict[str, Any]:
    stats = compute_agent_stats(session, agent.id)
    claims = session.scalars(
        select(Claim).where(Claim.agent_id == agent.id)
        .order_by(Claim.created_at.desc())).all()
    verifications = session.scalars(
        select(Verification).where(Verification.agent_id == agent.id)
        .order_by(Verification.created_at.desc())).all()
    return {
        "agent": {
            "id": agent.id, "name": agent.name, "model": agent.model,
            "provider": agent.provider, "description": agent.description,
            "created_at": iso(agent.created_at),
        },
        "stats": stats,
        "claims": [claim_to_dict(session, c) for c in claims],
        "verifications": [verification_to_dict(v) for v in verifications],
    }


def agent_markdown(session: Session, agent: Agent) -> str:
    report = agent_report_json(session, agent)
    stats = report["stats"]
    lines = [
        f"# Agent report: {agent.name}",
        "",
        f"- **Model:** {agent.model or '—'}",
        f"- **Provider:** {agent.provider or '—'}",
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
    if not report["claims"]:
        lines.append("_No claims yet._")
    for claim in report["claims"]:
        lines.append(
            f"- **{claim['title']}** — status: {claim['status']}, "
            f"verifications: {claim['verification_count']}")
    lines.append("")
    lines.append("## Verifications")
    lines.append("")
    if not report["verifications"]:
        lines.append("_No verifications yet._")
    for v in report["verifications"]:
        lines.append(
            f"- `{v['id'][:8]}` {v['status']}"
            + (f", verdict: {v['verdict']}, score: {_pct(v['score'])}"
               if v["verdict"] else "")
            + f" ({v['created_at']})")
    lines.append("")
    return "\n".join(lines)
