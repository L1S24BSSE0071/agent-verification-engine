# Agent Verification Engine — backend

FastAPI service that checks AI-agent claims with deterministic verifiers
instead of trusting the agent's word.

## Run

```bash
python -m venv .venv && . .venv/bin/activate
# Windows (cmd):        .venv\Scripts\activate.bat
# Windows (PowerShell): .venv\Scripts\Activate.ps1
#   (if script execution is blocked: Set-ExecutionPolicy -Scope Process RemoteSigned)
pip install -r requirements.txt
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

SQLite `ave.db` by default; set `DATABASE_URL` to override (e.g.
`sqlite:////data/ave.db` in Docker). `AVE_WORKERS` sizes the in-process
verification thread pool (default 4). `AVE_DOCKER_IMAGE` sets the image
used for Docker sandbox runs (default `python:3.12-slim`).
`AVE_DATA_DIR` (default `/data`) is the directory the Docker entrypoint
repairs ownership of before dropping to the unprivileged `ave` user;
keep it pointing at the data volume. The frontend's static server
takes `HOST`/`PORT` (defaults `127.0.0.1`/`5173`; Docker/Compose set
`HOST=0.0.0.0`).

Tests: `pip install -r requirements-dev.txt && python -m pytest tests -q`
(from `backend/`; from the repo root use `.venv/bin/python -m pytest
backend/tests -q`, Windows: `.venv\Scripts\python -m pytest backend\tests -q`).

`GET /health` touches the database and returns 503 when it is
unreachable; it is the Docker healthcheck target. With `AVE_API_KEY`
set, `/docs`/`/openapi.json` also require the `X-API-Key` header (a
plain browser visit cannot send it) and CORS preflight `OPTIONS`
requests are rejected — prefer the frontend's same-origin `/api`
proxy. Claim/topology input is JSON only; YAML is not accepted.

## Verdict rule (exact)

Checks that cannot run (missing network module, SSRF-blocked target, no
test command, unknown kind) are *inconclusive* and excluded from the
score. Score = weighted pass fraction over runnable checks (required
weight 2, optional weight 1).

1. No check could run, or a required check is inconclusive while nothing
   required failed → `inconclusive`.
2. Every required check passes → `verified` (optional failures only lower
   the score).
3. A required check flagged `contradiction` fails → `refuted`.
4. A required check fails and score < 0.5 → `refuted` (the lying-claim
   case: success asserted, evidence says otherwise).
5. At least one check passes → `partially_verified`.
6. Everything runnable fails → `refuted`.

All-optional claims (no required checks) are **not** vacuously verified
by rule 2: `verified` only when every check passes;
`partially_verified` when at least one passes and score ≥ 0.5;
`refuted` when score < 0.5 or everything runnable fails;
`inconclusive` when any check could not run and the rest pass, or the
claim has no criteria.

Repeat runs (`repeat` 1–10): the whole suite runs that many times; a
repeat succeeds when its verdict is `verified`. `pass@k` = probability at
least one of k trials succeeds, `pass^k` = probability all k succeed,
both with the unbiased without-replacement estimators
(`1 − C(n−c,k)/C(n,k)` and `C(c,k)/C(n,k)`); for a single verification
k = repeat, across an agent's history k = 3 (clamped to trial count).

## Safety

- Artifact files/diffs are confined to a fresh temp workspace; absolute
  paths and `..` escapes are rejected at submission and at write time.
- Commands run with a scrubbed environment (no inherited secrets), a hard
  timeout (process group killed), cwd in the workspace, output capped at
  64KB and secret-scrubbed. Docker (`--network none`) fails closed:
  when Docker execution is requested but unavailable, the check is
  `inconclusive` — it is never silently downgraded to local execution.
  Note: claim commands are code execution by design — only verify claims
  from sources you trust, or use Docker mode.
- HTTP verifiers block private/loopback/link-local targets (SSRF guard)
  unless `allow_private_targets=true`.
- Caps: file ≤ 512KB, files ≤ 2MB total, diff ≤ 512KB, topology ≤ 60
  nodes, request body ≤ 4MB, criteria ≤ 50, repeat ≤ 10.

## Layout

`app/main.py` app factory · `app/routers/` HTTP endpoints ·
`app/verifiers.py` criterion checks · `app/sandbox.py` workspace/command
execution · `app/patch_apply.py` pure-Python unified diff ·
`app/verdict.py` verdict rule · `app/reliability.py` pass@k/pass^k ·
`app/benchmark.py` offline fixtures · `app/samples.py` seed data ·
`app/reports.py` markdown/JSON reports · `app/network_adapter.py`
defensive import of `app.network` (topology/policy engine).
