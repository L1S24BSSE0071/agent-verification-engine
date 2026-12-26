"""Agent endpoints + leaderboard + agent reports."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from ..db import casefold_contains
from ..deps import get_session
from ..models import Agent
from ..reliability import leaderboard as rank_leaderboard
from ..reports import (REPORT_DEFAULT_LIMIT, REPORT_MAX_LIMIT,
                       REPORT_MD_DEFAULT_LIMIT, REPORT_MD_MAX_LIMIT,
                       agent_markdown, agent_report_json)
from ..schemas import AgentCreate, AgentPatch
from ..services import agent_to_dict, compute_agent_stats, compute_agents_stats

router = APIRouter(tags=["agents"])


def _get_agent(session: Session, agent_id: str) -> Agent:
    agent = session.get(Agent, agent_id)
    if agent is None:
        raise HTTPException(status_code=404, detail="agent not found")
    return agent


@router.post("/agents", status_code=201)
def create_agent(payload: AgentCreate, session: Session = Depends(get_session)):
    agent = Agent(name=payload.name, model=payload.model,
                  provider=payload.provider, description=payload.description)
    session.add(agent)
    session.commit()
    session.refresh(agent)
    return agent_to_dict(agent, compute_agent_stats(session, agent.id))


@router.get("/agents")
def list_agents(search: str | None = Query(default=None),
                sort: str = Query(default="created_at"),
                limit: int = Query(default=200, ge=1, le=1000),
                offset: int = Query(default=0, ge=0, le=100000),
                session: Session = Depends(get_session)):
    stmt = select(Agent)
    if search:
        stmt = stmt.where(or_(
            casefold_contains(session, Agent.name, search),
            casefold_contains(session, Agent.model, search),
            casefold_contains(session, Agent.provider, search)))
    orders = {
        "name": (Agent.name, Agent.created_at, Agent.id),
        "created_at": (Agent.created_at, Agent.id),
        "-created_at": (Agent.created_at.desc(), Agent.id.desc()),
    }
    order = orders.get(sort, orders["created_at"])
    if sort == "reliability":
        # Rank the full matching set before paginating; sorting only
        # the first page returned the wrong "most reliable" agents.
        # Stats for all of them come from a constant number of
        # batched aggregate queries, not one query set per agent.
        agents = session.scalars(stmt.order_by(*order)).all()
        stats = compute_agents_stats(session, [a.id for a in agents])
        rows = [agent_to_dict(a, stats[a.id]) for a in agents]
        rows.sort(key=lambda r: (-(r.get("reliability") or 0),
                                 -(r.get("pass_pow_k") or 0),
                                 str(r.get("name") or ""), str(r["id"])))
        return rows[offset:offset + limit]
    agents = session.scalars(
        stmt.order_by(*order).limit(limit).offset(offset)).all()
    stats = compute_agents_stats(session, [a.id for a in agents])
    return [agent_to_dict(a, stats[a.id]) for a in agents]


@router.patch("/agents/{agent_id}")
def patch_agent(agent_id: str, payload: AgentPatch,
                session: Session = Depends(get_session)):
    agent = _get_agent(session, agent_id)
    for key, value in payload.model_dump(exclude_unset=True).items():
        setattr(agent, key, value)
    session.commit()
    session.refresh(agent)
    return agent_to_dict(agent, compute_agent_stats(session, agent.id))


@router.get("/agents/{agent_id}")
def get_agent(agent_id: str, session: Session = Depends(get_session)):
    agent = _get_agent(session, agent_id)
    return agent_to_dict(agent, compute_agent_stats(session, agent.id))


@router.delete("/agents/{agent_id}")
def delete_agent(agent_id: str, session: Session = Depends(get_session)):
    agent = _get_agent(session, agent_id)
    session.delete(agent)  # cascades to claims + verifications
    session.commit()
    return {"deleted": True, "id": agent_id}


@router.get("/agents/{agent_id}/report")
def agent_report(agent_id: str,
                 limit: int = Query(default=REPORT_DEFAULT_LIMIT, ge=1,
                                    le=REPORT_MAX_LIMIT),
                 offset: int = Query(default=0, ge=0, le=100000),
                 session: Session = Depends(get_session)):
    return agent_report_json(session, _get_agent(session, agent_id),
                             limit=limit, offset=offset)


@router.get("/agents/{agent_id}/report.md")
def agent_report_md(agent_id: str,
                    limit: int = Query(default=REPORT_MD_DEFAULT_LIMIT,
                                       ge=1, le=REPORT_MD_MAX_LIMIT),
                    session: Session = Depends(get_session)):
    agent = _get_agent(session, agent_id)
    return Response(
        content=agent_markdown(session, agent, limit=limit),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition":
                 f'attachment; filename="agent-{agent_id[:8]}-report.md"'},
    )


@router.get("/leaderboard")
def leaderboard(limit: int = Query(default=100, ge=1, le=1000),
                offset: int = Query(default=0, ge=0, le=100000),
                session: Session = Depends(get_session)):
    """Ranked agents, paginated (default first 100, max 1000).
    Ranking still considers every agent -- a page is a slice of the
    full ranking, with global rank numbers preserved -- but stats
    come from batched aggregate queries."""
    agents = session.scalars(
        select(Agent).order_by(Agent.created_at, Agent.id)).all()
    stats = compute_agents_stats(session, [a.id for a in agents])
    entries = [{
        "agent_id": agent.id,
        "id": agent.id,
        "name": agent.name,
        "model": agent.model,
        "provider": agent.provider,
        **stats[agent.id],
    } for agent in agents]
    return rank_leaderboard(entries)[offset:offset + limit]
