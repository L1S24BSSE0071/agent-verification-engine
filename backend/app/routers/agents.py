"""Agent endpoints + leaderboard + agent reports."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..deps import get_session
from ..models import Agent
from ..reliability import leaderboard as rank_leaderboard
from ..reports import agent_markdown, agent_report_json
from ..schemas import AgentCreate
from ..services import agent_to_dict, compute_agent_stats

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
def list_agents(session: Session = Depends(get_session)):
    agents = session.scalars(select(Agent).order_by(Agent.created_at)).all()
    return [agent_to_dict(a, compute_agent_stats(session, a.id)) for a in agents]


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
def agent_report(agent_id: str, session: Session = Depends(get_session)):
    return agent_report_json(session, _get_agent(session, agent_id))


@router.get("/agents/{agent_id}/report.md")
def agent_report_md(agent_id: str, session: Session = Depends(get_session)):
    agent = _get_agent(session, agent_id)
    return Response(
        content=agent_markdown(session, agent),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition":
                 f'attachment; filename="agent-{agent_id[:8]}-report.md"'},
    )


@router.get("/leaderboard")
def leaderboard(session: Session = Depends(get_session)):
    agents = session.scalars(select(Agent).order_by(Agent.created_at)).all()
    entries = []
    for agent in agents:
        stats = compute_agent_stats(session, agent.id)
        entries.append({
            "agent_id": agent.id,
            "id": agent.id,
            "name": agent.name,
            "model": agent.model,
            "provider": agent.provider,
            **stats,
        })
    return rank_leaderboard(entries)
