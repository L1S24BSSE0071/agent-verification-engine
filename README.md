# Agent Verification Engine

**AI agents claim they completed a task. This system checks — by execution and state inspection, never by asking another model.**

An agent submits a claim: what it was asked to do, what it says happened, and the artifacts (code diff, files, API state, a proposed network change). A human confirms the verification criteria. The engine then runs deterministic checks — test suites in a sandbox, file and diff assertions, HTTP/state assertions, and, for network changes, a digital-twin simulation that computes reachability before/after, blast radius, and policy violations. The verdict is graded and evidence-backed.

> **AI is the worker, never the judge.** No LLM opinion decides a verdict. Checks either pass, fail, or could not run — and the report shows the evidence.

## Screenshots

<!-- TODO(owner): capture from a running instance (full browser width,
     no settings/keys visible), save under docs/screenshots/, then
     uncomment the image block below and delete the placeholder:
     1. dashboard.png — leaderboard, verdict donut, recent verifications
     2. verification.png — verdict banner, stage timeline, checks with evidence
     3. network.png — blast-radius topology graph, gained/lost flows, risk score
     4. benchmark.png — fixture agreement table
     Optional 5. submit.png — submit-claim criteria builder -->
<!--
![Dashboard](docs/screenshots/dashboard.png)
![Verification detail](docs/screenshots/verification.png)
![Network blast radius](docs/screenshots/network.png)
![Benchmark](docs/screenshots/benchmark.png)
![Submit claim](docs/screenshots/submit.png)
-->
_Screenshots from a live instance are on the way — run it locally below to see the dashboard, verification reports and blast-radius view._

## Verdicts

| Verdict | Meaning |
|---|---|
| ✅ Verified | Every required check passed (optional failures only lower the score). With no required checks, every check must pass |
| 🟡 Partially verified | Some required checks failed, but the claim is not contradicted outright. All-optional claims land here when at least one check passes and the score is ≥ 0.5 |
| ❌ Refuted | Evidence contradicts the claim (a contradiction check failed, or score < 0.5 with required failures). All-optional claims are refuted when the score is < 0.5 or everything runnable fails |
| ⚪ Inconclusive | No check could run, or a required check could not run with no required failure. All-optional claims are inconclusive if any check could not run and the rest pass; a claim with no criteria is inconclusive |

Score is weighted (required checks count double; inconclusive checks are excluded).

## What gets verified

- **Code claims** — apply the diff in a sandbox workspace, run the test suite, check claimed functions/files exist, enforce diff scope (only allowed paths changed).
- **API / state claims** — HTTP status and JSON-path assertions, before/after state diffs. Private/loopback targets are blocked by an SSRF guard unless explicitly allowed per verification.
- **File claims** — existence, content, and hash assertions.
- **Network-change claims** — the differentiating module. A proposed change (structured JSON model — JSON only, YAML claim/topology input is not accepted — or a Cisco-like CLI subset: ACLs, routes, VLANs, interface shutdown) is applied to a topology digital twin. The engine computes ordered-pair reachability before and after (ACL first-match semantics, CIDR/port/protocol awareness, VLAN isolation, route coverage), the **blast radius** (flows gained/lost, affected nodes, 0–100 risk score), and policy violations such as *no internet → database path* or *management-plane isolation*. Sample topologies (small office, three-tier data centre) are included.
- **Reliability** — re-run verification k times or evaluate an agent across a task suite: pass@k (at least one success), pass^k (every run succeeds), consistency/flakiness detection, and a per-agent leaderboard.

## Validation

Small-sample checks from running the engine end to end:

| Check | Result |
|---|---|
| Backend test suite | 450 tests passing (verifiers, network twin, API, reliability, audit regressions incl. mutation pins); CI on Python 3.11/3.12 + frontend build |
| Offline benchmark | 34/34 fixtures, 100% verdict agreement (score and blast-radius assertions included) — passing, failing, lying-claim, contradiction/threshold, and network policy-violation cases |
| Live smoke | Seeded samples: honest code claim **Verified**, lying code claim **Refuted**, state migration **Verified**, "open internet access to the database" network change **Refuted** with blast radius |

## Quickstart

### Docker Compose

```bash
git clone https://github.com/L1S24BSSE0071/agent-verification-engine.git
cd agent-verification-engine
docker compose up --build
```

Frontend: http://localhost:5173 · API docs: http://localhost:8000/docs · Health: http://localhost:8000/health

Ports bind to localhost only. Click **Seed samples** on the dashboard (seeded
claims arrive pre-confirmed), then verify them from **Claims** (select rows →
**Verify all claims for selected agents**), from an agent's page (**Verify all
claims**), or one at a time from a claim page. There is no verify-all button
on the dashboard itself; verify-all queues at most the first 100 matching
claims per agent and skips unconfirmed claims, reporting both.
Data persists in the `ave-data` volume (`docker compose down -v` deletes it).
Note: Docker sandbox execution is unavailable inside the Compose backend (no
Docker socket); checks that request Docker there are inconclusive rather than
silently run locally. Prerequisites: Docker, or Python 3.11+ and Node 20+ for
local dev (Docker/CI use Node 24; `engines` in `frontend/package.json`). Copy `.env.example` to `.env` to configure Compose (it is read via
`env_file` + interpolation): `DATABASE_URL`, `AVE_WORKERS`, `AVE_API_KEY`,
`AVE_DOCKER_IMAGE`, and `AVE_ALLOWED_HOSTS` — extra Host headers accepted by
the backend's DNS-rebinding guard beyond localhost/loopback. Compose defaults
`AVE_ALLOWED_HOSTS=backend` because the frontend proxy sends
`Host: backend:8000`; keep `backend` in the list if you override it.
`AVE_DATA_DIR` (default `/data`) is the volume directory whose ownership
the backend entrypoint repairs; the frontend server binds `HOST`:`PORT`
(default `127.0.0.1:5173`, Compose sets `HOST=0.0.0.0`).
Whole-database export includes agents, claims with verification history,
and benchmark results; import accepts files up to 64 MB and imports them
in batches with progress and cancel.

### Local development

```bash
# backend
cd backend
python -m venv ../.venv && ../.venv/bin/pip install -r requirements-dev.txt
../.venv/bin/python -m uvicorn app.main:app --reload --env-file ../.env   # :8000
# (--env-file is optional; without it the defaults apply. A plain
#  `set -a; . ./.env; set +a` in the shell works too.)

# frontend (separate terminal)
cd frontend
npm install && npm run dev                              # :5173, proxies /api
```

On Windows use `..\.venv\Scripts\python` / `..\.venv\Scripts\pip`
instead of the `../.venv/bin/...` paths, and create the venv with
`py -m venv ..\.venv` from `backend\`.

SQLite is the default database; set `DATABASE_URL=postgresql+psycopg://...` for PostgreSQL (driver included). On Windows use `..\.venv\Scripts\pip` / `python` instead of `../.venv/bin/...`.

## Architecture

```
Claim (agent, task, claimed outcome, criteria, artifacts)
  → human confirms criteria
  → async verification (stage timeline: queued → preparing → running checks → scoring)
      ├─ code verifier      sandbox workspace, diff apply, test execution
      ├─ api/state verifier HTTP + JSON assertions, SSRF-guarded
      ├─ file verifier      existence / content / hash
      └─ network verifier   digital twin, reachability, blast radius, policies
  → graded verdict + evidence report (Markdown/JSON)
  → reliability aggregation (pass@k, pass^k, leaderboard)
```

- **Backend:** FastAPI, SQLAlchemy, SQLite/PostgreSQL, in-process async queue with persisted stage timeline, bulk verify/delete.
- **Frontend:** React + Vite, dark/light themes, blast-radius topology graph (SVG).
- **Benchmark:** `python benchmark/run_benchmark.py` — offline fixtures with expected verdicts, exit code reflects agreement.

## Security notes

- Code/command checks run in a fresh temp workspace with path confinement, scrubbed environment, timeouts/cancellation with process-group kill, streaming output caps, and rlimits (CPU, files, virtual memory, file size). Docker isolation (`--network none`, CPU/memory limits) is used when requested and available; when requested but unavailable the check is inconclusive, never silently downgraded — local mode is defence-in-depth, not a hard multi-tenant boundary (a child that calls `setsid()` itself escapes the process group). Do not verify untrusted code on a host you care about without Docker.
- Diffs fail closed: binary/mode/rename/symlink changes are visible to diff-scope, garbage or lying hunk counts are rejected, and there is no fallback to the system `patch` binary. Binary content itself is not applied — submit the resulting file as an artifact.
- Network input fails closed too: an unparseable port/CIDR spec, unknown device, typo'd action, or unparsed CLI line makes the check inconclusive instead of silently passing; an invalid port never widens to "any port" (service names like `eq https` map to numbers).
- Claims must be confirmed before verification (explicit `allow_unconfirmed` override aside); verify-all is all-or-nothing against the queue bound and reports truncation/skipped-unconfirmed explicitly. Import validates the whole bundle (including verdict history) before committing anything.
- HTTP verification resolves DNS and blocks private/loopback/link-local targets unless `allow_private_targets` is set for that verification.
- Payload caps on files/diffs/criteria; secret-shaped strings are scrubbed from evidence.
- Optional API key: set `AVE_API_KEY` and every call except `GET /` and
  `/health` requires `X-API-Key` (the dashboard settings card stores it in
  browser local storage). That includes `/docs` and `/openapi.json`: a plain
  browser visit cannot send the header, so with a key set the interactive
  docs are only reachable through a client/proxy that adds `X-API-Key`
  (unset the key locally if you want to browse them). CORS preflight
  (`OPTIONS`) requests are likewise rejected when a key is set, so calling
  the API cross-origin from another web app will fail preflight — use the
  same-origin `/api` proxy (the default) or a server-side client instead.
  Mutations also require an `X-Requested-With` header (CSRF guard). Still
  keep it on localhost or behind your own reverse proxy with TLS for
  anything beyond local use.

## Limitations

- Network twin models ACLs, routes, VLANs and link state; it is not a packet-level simulator (no NAT, dynamic routing protocols, or vendor-specific behaviour beyond the documented CLI subset).
- Browser/GUI agent tasks are verified through their artifacts and state, not by replaying clicks.
- Reliability metrics need repeated runs to mean much; small samples are labelled as such.
- The queue bound, seed and import de-duplication use in-process locks: run a single backend process (the default) for those guarantees. The claims list endpoint returns lightweight summaries (no artifact bodies; `criteria_count`/`artifacts_omitted` mark what was left out); fetch a claim by id for full criteria/artifacts. List endpoints cap at 1000 rows with no total-count field, so the UI labels full pages as "first 1000" rather than implying completeness.
- Docker execution mode is implemented and unit-tested, but has not been live-verified against a real Docker daemon yet (none was available during development); local sandbox mode is fully tested. When Docker is requested but unavailable, checks are inconclusive rather than silently run locally.

## Tests

From the repository root, using the venv created in Local development
(`.venv/` at the repo root):

```bash
.venv/bin/python -m pytest backend/tests -q
.venv/bin/python benchmark/run_benchmark.py
cd frontend && npm run build
```

Windows (PowerShell), same layout:

```powershell
.venv\Scripts\python -m pytest backend\tests -q
.venv\Scripts\python benchmark\run_benchmark.py
cd frontend; npm run build
```

## License

[MIT](LICENSE)
