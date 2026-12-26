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
-->
_Screenshots from a live instance are on the way — run it locally below to see the dashboard, verification reports and blast-radius view._

## Verdicts

| Verdict | Meaning |
|---|---|
| ✅ Verified | Every required check passed |
| 🟡 Partially verified | Some required checks failed, but the claim is not contradicted outright |
| ❌ Refuted | Evidence contradicts the claim (a contradiction check failed, or score < 0.5 with required failures) |
| ⚪ Inconclusive | No check could run, or a required check could not run with no required failure |

Score is weighted (required checks count double; inconclusive checks are excluded).

## What gets verified

- **Code claims** — apply the diff in a sandbox workspace, run the test suite, check claimed functions/files exist, enforce diff scope (only allowed paths changed).
- **API / state claims** — HTTP status and JSON-path assertions, before/after state diffs. Private/loopback targets are blocked by an SSRF guard unless explicitly allowed per verification.
- **File claims** — existence, content, and hash assertions.
- **Network-change claims** — the differentiating module. A proposed change (structured JSON/YAML model, or a Cisco-like CLI subset: ACLs, routes, VLANs, interface shutdown) is applied to a topology digital twin. The engine computes ordered-pair reachability before and after (ACL first-match semantics, CIDR/port/protocol awareness, VLAN isolation, route coverage), the **blast radius** (flows gained/lost, affected nodes, 0–100 risk score), and policy violations such as *no internet → database path* or *management-plane isolation*. Sample topologies (small office, three-tier data centre) are included.
- **Reliability** — re-run verification k times or evaluate an agent across a task suite: pass@k (at least one success), pass^k (every run succeeds), consistency/flakiness detection, and a per-agent leaderboard.

## Validation

Small-sample checks from running the engine end to end:

| Check | Result |
|---|---|
| Backend test suite | 240 tests passing (verifiers, network twin, API, reliability); CI on Python 3.11/3.12 + frontend build |
| Offline benchmark | 27/27 fixtures, 100% verdict agreement — passing, failing, lying-claim, and network policy-violation cases |
| Live smoke | Seeded samples: honest code claim **Verified**, lying code claim **Refuted**, state migration **Verified**, "open internet access to the database" network change **Refuted** with blast radius |

## Quickstart

### Docker Compose

```bash
git clone <repo-url>
cd agent-verification-engine
docker compose up --build
```

Frontend: http://localhost:5173 · API docs: http://localhost:8000/docs · Health: http://localhost:8000/health

Ports bind to localhost only. Click **Seed samples** on the dashboard, then **Verify all**.

### Local development

```bash
# backend
cd backend
python -m venv ../.venv && ../.venv/bin/pip install -r requirements-dev.txt
../.venv/bin/python -m uvicorn app.main:app --reload   # :8000

# frontend (separate terminal)
cd frontend
npm install && npm run dev                              # :5173, proxies /api
```

SQLite is the default database; set `DATABASE_URL` for PostgreSQL.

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

- Code/command checks run in a fresh temp workspace with path confinement, scrubbed environment, timeouts with process-group kill, and output caps. Docker isolation (`--network none`, CPU/memory limits) is used when requested and available, with an explicit note when it falls back to local execution — local mode is defence-in-depth, not a hard multi-tenant boundary. Do not verify untrusted code on a host you care about without Docker.
- HTTP verification resolves DNS and blocks private/loopback/link-local targets unless `allow_private_targets` is set for that verification.
- Payload caps on files/diffs/criteria; secret-shaped strings are scrubbed from evidence.
- No authentication is built in. Keep it on localhost, or put your own reverse proxy with TLS and auth in front.

## Limitations

- Network twin models ACLs, routes, VLANs and link state; it is not a packet-level simulator (no NAT, dynamic routing protocols, or vendor-specific behaviour beyond the documented CLI subset).
- Browser/GUI agent tasks are verified through their artifacts and state, not by replaying clicks.
- Reliability metrics need repeated runs to mean much; small samples are labelled as such.
- Docker execution mode is implemented but was not live-verified in the development environment used for v1.0.0 (no daemon); local sandbox mode is fully tested.

## Tests

```bash
cd backend && ../.venv/bin/python -m pytest tests -q
python benchmark/run_benchmark.py
cd frontend && npm run build
```

## License

[MIT](LICENSE)
