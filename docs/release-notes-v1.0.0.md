# Agent Verification Engine v1.0.0

**AI agents claim they completed a task. This system checks — by execution and state inspection, never by asking another model.**

An agent submits a claim: what it was asked to do, what it says happened, and the artifacts (code diff, files, API state, a proposed network change). A human confirms the verification criteria. The engine runs deterministic checks and returns a graded, evidence-backed verdict: **Verified**, **Partially verified**, **Refuted**, or **Inconclusive**. AI is the worker, never the judge — no LLM opinion decides a verdict.

## Highlights

- **Code claims** — apply the diff in a sandbox workspace, run the test suite, check claimed functions/files exist, enforce diff scope. Diffs fail closed: binary/mode/rename/symlink changes are visible to diff-scope, garbage or lying hunk counts are rejected.
- **API / state claims** — HTTP status and JSON-path assertions, before/after state diffs, with an SSRF guard blocking private/loopback targets unless explicitly allowed per verification.
- **File claims** — existence, content, and hash assertions.
- **Network-change claims** — the differentiating module. A proposed change (structured JSON, or a Cisco-like CLI subset: ACLs, routes, VLANs, interface shutdown) is applied to a topology digital twin. The engine computes ordered-pair reachability before and after, the **blast radius** (flows gained/lost, affected nodes, 0–100 risk score), and policy violations such as *no internet → database path*. Invalid network input fails closed instead of silently passing.
- **Reliability** — re-run verification k times or evaluate an agent across a task suite: pass@k, pass^k, consistency/flakiness detection, and a per-agent leaderboard.
- **Whole-database export/import** — agents, claims with verification history, and benchmark results; files up to 64 MB imported in batches with progress and cancel.

## Validation

- Backend test suite passing in CI on Python 3.11/3.12, plus the frontend build and a Docker Compose smoke test (SPA shell, API, and seeded data through the frontend proxy).
- Offline benchmark: **34/34 fixtures, 100% verdict agreement** (score and blast-radius assertions included) — passing, failing, lying-claim, contradiction/threshold, and network policy-violation cases.
- Seeded samples: honest code claim **Verified**, lying code claim **Refuted**, state migration **Verified**, "open internet access to the database" network change **Refuted** with blast radius.

## Run it

```bash
git clone https://github.com/L1S24BSSE0071/agent-verification-engine.git
cd agent-verification-engine
docker compose up --build
```

Frontend: http://localhost:5173 · API docs: http://localhost:8000/docs · Health: http://localhost:8000/health

Ports bind to localhost only. Click **Seed samples** on the dashboard, then verify the seeded claims. Data persists in the `ave-data` volume.

## Security notes

- Code/command checks run in a fresh temp workspace with path confinement, scrubbed environment, timeouts/cancellation, streaming output caps, and rlimits. Docker isolation (`--network none`, CPU/memory limits) is used when requested and available; when requested but unavailable the check is inconclusive, never silently downgraded. Do not verify untrusted code on a host you care about without Docker.
- Optional API key (`AVE_API_KEY`) plus an `X-Requested-With` CSRF guard on mutations; payload caps and secret scrubbing on evidence.
- Keep it on localhost or behind your own reverse proxy with TLS for anything beyond local use.

## Known limitations

- Network twin models ACLs, routes, VLANs and link state; it is not a packet-level simulator (no NAT or dynamic routing protocols).
- Browser/GUI agent tasks are verified through their artifacts and state, not by replaying clicks.
- Docker execution mode is implemented and unit-tested but has not been live-verified against a real Docker daemon yet; local sandbox mode is fully tested.
- Run a single backend process (the default) for the queue-bound, seed, and import de-duplication guarantees.

## License

MIT
