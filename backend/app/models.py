"""SQLAlchemy models: agents, claims, verifications, benchmark runs."""
from __future__ import annotations

from sqlalchemy import (Boolean, DateTime, Float, ForeignKey, Index, Integer,
                        JSON, String, Text)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

from .utils import new_id, utcnow


class Base(DeclarativeBase):
    pass


class Agent(Base):
    __tablename__ = "agents"
    __table_args__ = (Index("ix_agents_created", "created_at", "id"),)

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=new_id)
    name: Mapped[str] = mapped_column(String(200), nullable=False, index=True)
    model: Mapped[str | None] = mapped_column(String(200), nullable=True)
    provider: Mapped[str | None] = mapped_column(String(200), nullable=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[object] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[object] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    claims: Mapped[list["Claim"]] = relationship(
        back_populates="agent", cascade="all, delete-orphan")
    verifications: Mapped[list["Verification"]] = relationship(
        back_populates="agent", cascade="all, delete-orphan")


class Claim(Base):
    __tablename__ = "claims"
    __table_args__ = (
        Index("ix_claims_agent_created", "agent_id", "created_at", "id"),)

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=new_id)
    agent_id: Mapped[str] = mapped_column(
        ForeignKey("agents.id", ondelete="CASCADE"), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(500), nullable=False)
    task_description: Mapped[str] = mapped_column(Text, default="")
    claimed_outcome: Mapped[str] = mapped_column(Text, default="")
    claim_type: Mapped[str] = mapped_column(String(32), default="mixed")
    criteria: Mapped[list] = mapped_column(JSON, default=list)
    artifacts: Mapped[dict] = mapped_column(JSON, default=dict)
    confirmed: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[object] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[object] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    agent: Mapped[Agent] = relationship(back_populates="claims")
    verifications: Mapped[list["Verification"]] = relationship(
        back_populates="claim", cascade="all, delete-orphan",
        order_by="Verification.created_at, Verification.id")


class Verification(Base):
    __tablename__ = "verifications"
    __table_args__ = (
        Index("ix_verifications_claim_created",
              "claim_id", "created_at", "id"),
        Index("ix_verifications_agent_created",
              "agent_id", "created_at", "id"),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=new_id)
    claim_id: Mapped[str] = mapped_column(
        ForeignKey("claims.id", ondelete="CASCADE"), nullable=False, index=True)
    agent_id: Mapped[str] = mapped_column(
        ForeignKey("agents.id", ondelete="CASCADE"), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(32), default="queued", index=True)
    verdict: Mapped[str | None] = mapped_column(String(32), nullable=True)
    score: Mapped[float] = mapped_column(Float, default=0.0)
    checks: Mapped[list] = mapped_column(JSON, default=list)
    stages: Mapped[list] = mapped_column(JSON, default=list)
    repeat_results: Mapped[list] = mapped_column(JSON, default=list)
    repeat: Mapped[int] = mapped_column(Integer, default=1)
    # Options the run was started with (use_docker, allow_private_targets,
    # allow_unconfirmed) so retry preserves them instead of resetting.
    options: Mapped[dict] = mapped_column(JSON, default=dict)
    pass_at_k: Mapped[float] = mapped_column(Float, default=0.0)
    pass_pow_k: Mapped[float] = mapped_column(Float, default=0.0)
    blast_radius: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    verdict_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[object] = mapped_column(DateTime(timezone=True), default=utcnow)
    finished_at: Mapped[object | None] = mapped_column(
        DateTime(timezone=True), nullable=True)

    claim: Mapped[Claim] = relationship(back_populates="verifications")
    agent: Mapped[Agent] = relationship(back_populates="verifications")


class BenchmarkRun(Base):
    __tablename__ = "benchmark_runs"
    __table_args__ = (
        Index("ix_benchmark_runs_created", "created_at", "id"),)

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=new_id)
    agreement_percent: Mapped[float] = mapped_column(Float, default=0.0)
    total: Mapped[int] = mapped_column(Integer, default=0)
    matched: Mapped[int] = mapped_column(Integer, default=0)
    results: Mapped[list] = mapped_column(JSON, default=list)
    created_at: Mapped[object] = mapped_column(DateTime(timezone=True), default=utcnow)
