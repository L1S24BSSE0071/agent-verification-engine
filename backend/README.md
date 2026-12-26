# Agent Verification Engine — backend

FastAPI service that checks AI-agent claims with deterministic verifiers
instead of trusting the agent's word.

## Run

```bash
python -m venv .venv && . .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

SQLite `ave.db` by default; set `DATABASE_URL` to override (e.g.
`sqlite:////data/ave.db` in Docker). `AVE_WORKERS` sizes the in-process
verification thread pool (default 4). `AVE_DOCKER_IMAGE` sets the image
used for Docker sandbox runs (default `python:3.12-slim`).

Tests: `pip install -r requirements-dev.txt && python -m pytest tests -q`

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
  64KB and secret-scrubbed. Docker (`--network none`) is used when
  requested and available, else local execution with an explicit note.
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
