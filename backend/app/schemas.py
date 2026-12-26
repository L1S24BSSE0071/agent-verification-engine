"""Request schemas with input caps and path confinement validation.

Caps (contract): each artifact file <= 512KB, all files <= 2MB total,
diff <= 512KB, topology <= 60 nodes. Artifact/diff/criterion paths must
be relative and cannot escape the sandbox workspace.
"""
from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator, model_validator

from .patch_apply import PatchError, parse_diff
from .utils import UnsafePathError, new_id, validate_relative_path
from .verifiers import KINDS

MAX_FILE_BYTES = 512 * 1024
MAX_TOTAL_FILE_BYTES = 2 * 1024 * 1024
MAX_DIFF_BYTES = 512 * 1024
MAX_CRITERIA = 50
MAX_TOPOLOGY_NODES = 60

ClaimType = Literal["code", "api", "file", "network", "mixed"]


class AgentCreate(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    model: str | None = Field(default=None, max_length=200)
    provider: str | None = Field(default=None, max_length=200)
    description: str | None = Field(default=None, max_length=5000)


class CriterionIn(BaseModel):
    id: str | None = Field(default=None, max_length=100)
    kind: str = Field(max_length=64)
    description: str = Field(default="", max_length=1000)
    config: dict[str, Any] = Field(default_factory=dict)
    required: bool = True
    contradiction: bool = False

    @field_validator("kind")
    @classmethod
    def _kind_known(cls, v: str) -> str:
        if v not in KINDS:
            raise ValueError(f"unknown criterion kind {v!r}; expected one of {KINDS}")
        return v

    @model_validator(mode="after")
    def _fill_id_and_check_path(self) -> "CriterionIn":
        if not self.id:
            self.id = new_id()[:12]
        path = self.config.get("path") if isinstance(self.config, dict) else None
        # 'path' is a file path for file/code kinds; for http/state kinds it
        # is a URL path / JSON path and must not be confined as a file.
        if path and self.kind in (
            "file_exists", "file_contains", "file_hash", "function_exists",
        ):
            try:
                validate_relative_path(str(path))
            except UnsafePathError as exc:
                raise ValueError(str(exc)) from exc
        return self


class ArtifactsIn(BaseModel):
    files: dict[str, str] = Field(default_factory=dict)
    diff: str | None = None
    test_command: str | None = Field(default=None, max_length=2000)
    command: str | None = Field(default=None, max_length=2000)
    allowed_paths: list[str] | None = None
    base_url: str | None = Field(default=None, max_length=2000)
    state_before: Any = None
    state_after: Any = None
    network: dict[str, Any] | None = None

    model_config = {"extra": "allow"}

    @model_validator(mode="after")
    def _caps_and_paths(self) -> "ArtifactsIn":
        total = 0
        normalised: dict[str, str] = {}
        for path, content in (self.files or {}).items():
            try:
                rel = validate_relative_path(path)
            except UnsafePathError as exc:
                raise ValueError(str(exc)) from exc
            size = len(str(content).encode("utf-8"))
            if size > MAX_FILE_BYTES:
                raise ValueError(f"file {path!r} exceeds 512KB cap")
            total += size
            normalised[rel] = content
        if total > MAX_TOTAL_FILE_BYTES:
            raise ValueError("artifact files exceed 2MB total cap")
        self.files = normalised
        if self.diff is not None:
            if len(self.diff.encode("utf-8")) > MAX_DIFF_BYTES:
                raise ValueError("diff exceeds 512KB cap")
            if self.diff.strip():
                try:
                    parse_diff(self.diff)  # validates diff target paths too
                except PatchError as exc:
                    raise ValueError(f"invalid diff: {exc}") from exc
        if self.network:
            topology = self.network.get("topology") or {}
            nodes = topology.get("nodes") if isinstance(topology, dict) else None
            if isinstance(nodes, list) and len(nodes) > MAX_TOPOLOGY_NODES:
                raise ValueError(
                    f"topology has {len(nodes)} nodes; cap is {MAX_TOPOLOGY_NODES}")
        return self


class ClaimCreate(BaseModel):
    agent_id: str = Field(min_length=1, max_length=64)
    title: str = Field(min_length=1, max_length=500)
    task_description: str = Field(default="", max_length=20000)
    claimed_outcome: str = Field(default="", max_length=20000)
    claim_type: ClaimType = "mixed"
    criteria: list[CriterionIn] = Field(default_factory=list, max_length=MAX_CRITERIA)
    artifacts: ArtifactsIn = Field(default_factory=ArtifactsIn)
    confirmed: bool = False


class VerifyRequest(BaseModel):
    repeat: int = Field(default=1, ge=1, le=10)
    use_docker: bool = False
    allow_private_targets: bool = False


class VerifyAllRequest(BaseModel):
    agent_id: str | None = None
    repeat: int = Field(default=1, ge=1, le=10)
    use_docker: bool = False
    allow_private_targets: bool = False


class BulkDeleteRequest(BaseModel):
    ids: list[str] = Field(min_length=1, max_length=500)
    confirm: bool = False
