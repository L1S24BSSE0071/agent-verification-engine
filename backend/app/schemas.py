"""Request schemas with input caps and path confinement validation.

Caps (contract): each artifact file <= 512KB, all files <= 2MB total,
diff <= 512KB, topology <= 60 nodes. Artifact/diff/criterion paths must
be relative and cannot escape the sandbox workspace.
"""
from __future__ import annotations

from typing import Any, Literal

from pydantic import (BaseModel, ConfigDict, Field, StrictBool,
                      StrictInt, field_validator, model_validator)

from .patch_apply import PatchError, parse_diff
from .utils import UnsafePathError, new_id, validate_relative_path
from .verifiers import KINDS

MAX_FILE_BYTES = 512 * 1024
MAX_TOTAL_FILE_BYTES = 2 * 1024 * 1024
MAX_DIFF_BYTES = 512 * 1024
MAX_CRITERIA = 50
MAX_TOPOLOGY_NODES = 60
MAX_FILES = 500
MAX_CONFIG_BYTES = 256 * 1024

# Import caps (coherent with the 64MiB import body cap in app.main and
# the byte-budgeted export chunks in routers/misc.py): a whole-database
# export chunk always fits these bounds, and larger databases export
# as multiple chunks via ?offset= (see export "chunk.next_offset").
MAX_IMPORT_BUNDLES = 5000
MAX_IMPORT_AGENTS = 50000
MAX_IMPORT_BENCHMARK_RUNS = 500
MAX_IMPORT_VERIFICATIONS_PER_BUNDLE = 500
MAX_IMPORT_TOTAL_VERIFICATIONS = 20000


def _check_finite(value, depth=0):
    import math
    if depth > 50:
        raise ValueError("nested data too deep (max 50)")
    if isinstance(value, float) and not math.isfinite(value):
        raise ValueError("non-finite numbers (NaN/Infinity) are not allowed")
    if isinstance(value, str):
        value.encode("utf-8")  # lone surrogates raise
    if isinstance(value, dict):
        for k, v in value.items():
            _check_finite(k, depth + 1)
            _check_finite(v, depth + 1)
    elif isinstance(value, (list, tuple)):
        for v in value:
            _check_finite(v, depth + 1)

ClaimType = Literal["code", "api", "file", "network", "mixed"]


class AgentCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=200)

    @field_validator("name")
    @classmethod
    def _name_nonblank(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("name must not be blank")
        return v.strip()
    model: str | None = Field(default=None, max_length=200)
    provider: str | None = Field(default=None, max_length=200)
    description: str | None = Field(default=None, max_length=5000)


class CriterionIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str | None = Field(default=None, max_length=100)
    kind: str = Field(max_length=64)
    description: str = Field(default="", max_length=1000)
    config: dict[str, Any] = Field(default_factory=dict)
    required: StrictBool = True
    contradiction: StrictBool = False

    @field_validator("kind")
    @classmethod
    def _kind_known(cls, v: str) -> str:
        if v not in KINDS:
            raise ValueError(f"unknown criterion kind {v!r}; expected one of {KINDS}")
        return v

    @model_validator(mode="after")
    def _fill_id_and_check_path(self) -> "CriterionIn":
        _check_finite(self.config)
        import json as _json
        if len(_json.dumps(self.config, default=str).encode()) > MAX_CONFIG_BYTES:
            raise ValueError("criterion config exceeds 256KB cap")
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
        _check_finite(self.state_before)
        _check_finite(self.state_after)
        _check_finite(self.network)
        if len(self.files or {}) > MAX_FILES:
            raise ValueError(f"too many artifact files (cap {MAX_FILES})")
        # Extra keys are allowed (forward compat) but must be finite,
        # shallow and bounded like everything else.
        extra = self.__pydantic_extra__ or {}
        _check_finite(extra)
        import json as _json2
        if len(_json2.dumps(extra, default=str).encode()) > MAX_TOTAL_FILE_BYTES:
            raise ValueError("extra artifact data exceeds 2MB cap")
        if self.allowed_paths is not None:
            if len(self.allowed_paths) > 200:
                raise ValueError("allowed_paths exceeds cap of 200")
            for entry in self.allowed_paths:
                if not isinstance(entry, str) or not entry.strip():
                    raise ValueError("allowed_paths entries must be non-empty strings")
                probe = entry.replace("\\", "/").rstrip("/")
                for suffix in ("/**", "/*"):
                    if probe.endswith(suffix):
                        probe = probe[:-len(suffix)]
                if probe and probe != ".":
                    try:
                        validate_relative_path(probe.replace("*", "x"))
                    except UnsafePathError as exc:
                        raise ValueError(f"allowed_paths entry {entry!r}: {exc}") from exc
        total = 0
        normalised: dict[str, str] = {}
        for path, content in (self.files or {}).items():
            try:
                rel = validate_relative_path(path)
            except UnsafePathError as exc:
                raise ValueError(str(exc)) from exc
            if len(rel) > 1024 or any(
                    len(part.encode("utf-8")) > 255 for part in rel.split("/")):
                raise ValueError(f"file path {path!r} is too long")
            if rel in normalised:
                raise ValueError(
                    f"artifact paths collide after normalisation: {rel!r}")
            # A path that is a directory prefix of another (a/b and a)
            # cannot both materialise.
            for other in normalised:
                if rel.startswith(other + "/") or other.startswith(rel + "/"):
                    raise ValueError(
                        f"artifact paths {other!r} and {rel!r} conflict "
                        "(file vs directory)")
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
            import json as _json3
            if len(_json3.dumps(self.network, default=str).encode()) > 1024 * 1024:
                raise ValueError("network artifact exceeds 1MB cap")
            topology = self.network.get("topology") or {}
            nodes = topology.get("nodes") if isinstance(topology, dict) else None
            if isinstance(nodes, list) and len(nodes) > MAX_TOPOLOGY_NODES:
                raise ValueError(
                    f"topology has {len(nodes)} nodes; cap is {MAX_TOPOLOGY_NODES}")
            for key in ("acl_rules", "links", "policies", "routes", "vlans"):
                val = topology.get(key) if isinstance(topology, dict) else None
                if isinstance(val, list) and len(val) > 500:
                    raise ValueError(f"topology {key} exceeds cap of 500")
            policies = self.network.get("policies")
            if isinstance(policies, list) and len(policies) > 200:
                raise ValueError("network policies exceed cap of 200")
            change = self.network.get("change")
            if isinstance(change, str) and len(change) > 65536:
                raise ValueError("network cli change exceeds 64KB cap")
            if isinstance(change, dict):
                if isinstance(change.get("cli"), str) \
                        and len(change["cli"]) > 65536:
                    raise ValueError("network cli change exceeds 64KB cap")
                for key, val in change.items():
                    if isinstance(val, list) and len(val) > 500:
                        raise ValueError(f"network change {key} exceeds cap of 500")
            if isinstance(self.network.get("cli"), str) \
                    and len(self.network["cli"]) > 65536:
                raise ValueError("network cli exceeds 64KB cap")
        return self


class ClaimCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    agent_id: str = Field(min_length=1, max_length=64)
    title: str = Field(min_length=1, max_length=500)

    @field_validator("title")
    @classmethod
    def _title_nonblank(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("title must not be blank")
        return v
    task_description: str = Field(default="", max_length=20000)
    claimed_outcome: str = Field(default="", max_length=20000)
    claim_type: ClaimType = "mixed"
    criteria: list[CriterionIn] = Field(default_factory=list, max_length=MAX_CRITERIA)
    artifacts: ArtifactsIn = Field(default_factory=ArtifactsIn)
    confirmed: StrictBool = False


class VerifyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    repeat: StrictInt = Field(default=1, ge=1, le=10)
    use_docker: StrictBool = False
    allow_private_targets: StrictBool = False
    # Explicit override: verify even though criteria are unconfirmed.
    allow_unconfirmed: StrictBool = False


class VerifyAllRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    agent_id: str | None = None
    repeat: StrictInt = Field(default=1, ge=1, le=10)
    use_docker: StrictBool = False
    allow_private_targets: StrictBool = False
    allow_unconfirmed: StrictBool = False


class RetryRequest(BaseModel):
    """All optional: unset fields inherit the original run's options."""
    model_config = ConfigDict(extra="forbid")
    repeat: StrictInt | None = Field(default=None, ge=1, le=10)
    use_docker: StrictBool | None = None
    allow_private_targets: StrictBool | None = None
    allow_unconfirmed: StrictBool | None = None


def _reject_nulls(data: Any, nullable: set[str]) -> Any:
    """PATCH semantics: omitted = unchanged; explicit null only where
    clearing is meaningful, otherwise 422 (null name/title used to
    reach the DB and 500)."""
    if isinstance(data, dict):
        for key, value in data.items():
            if value is None and key not in nullable:
                raise ValueError(f"{key} must not be null")
    return data


class AgentPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str | None = Field(default=None, min_length=1, max_length=200)
    model: str | None = Field(default=None, max_length=200)
    provider: str | None = Field(default=None, max_length=200)
    description: str | None = Field(default=None, max_length=5000)

    @model_validator(mode="before")
    @classmethod
    def _nulls(cls, data: Any) -> Any:
        return _reject_nulls(data, {"model", "provider", "description"})


class ClaimPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: str | None = Field(default=None, min_length=1, max_length=500)
    task_description: str | None = Field(default=None, max_length=20000)
    claimed_outcome: str | None = Field(default=None, max_length=20000)
    claim_type: ClaimType | None = None
    criteria: list[CriterionIn] | None = Field(default=None, max_length=MAX_CRITERIA)
    artifacts: ArtifactsIn | None = None
    confirmed: StrictBool | None = None

    @model_validator(mode="before")
    @classmethod
    def _nulls(cls, data: Any) -> Any:
        return _reject_nulls(data, set())


class BulkCancelRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ids: list[str] = Field(min_length=1, max_length=500)


class ClaimImport(BaseModel):
    """One exported claim bundle (agent matched or created)."""
    model_config = ConfigDict(extra="forbid")
    format: str | None = None
    agent: dict[str, Any] = Field(default_factory=dict)
    claim: dict[str, Any]
    verifications: list[dict[str, Any]] = Field(
        default_factory=list,
        max_length=MAX_IMPORT_VERIFICATIONS_PER_BUNDLE)


class BulkDeleteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ids: list[str] = Field(min_length=1, max_length=500)
    confirm: StrictBool = False
