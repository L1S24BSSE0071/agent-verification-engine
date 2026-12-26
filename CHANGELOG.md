# Changelog

## v1.0.0 — 2026-12-26

Initial release.

- Claim model with human-confirmed verification criteria and graded verdicts
  (Verified / Partially verified / Refuted / Inconclusive), decided only by
  deterministic checks.
- Verifiers: code (sandbox diff apply + test execution, diff-scope, function
  existence), API/state (HTTP + JSON assertions, SSRF-guarded), file
  (existence/content/hash), command exit.
- Network-change verification: topology digital twin, ACL/route/VLAN-aware
  reachability, blast radius with risk score, policy checks, Cisco-like CLI
  subset parser, sample topologies.
- Reliability scoring: repeated runs, pass@k / pass^k, per-agent leaderboard.
- Offline benchmark harness (27 fixtures) and seeded sample claims including
  lying-claim and network policy-violation cases.
- React frontend: dashboard, agents, submit-claim criteria builder, claim and
  verification detail with stage timeline and blast-radius graph, benchmark
  page; dark/light themes.
- FastAPI backend, SQLite default / PostgreSQL optional, async verifications
  with persisted stage timeline, bulk verify/delete, Markdown/JSON reports,
  Docker Compose with localhost-bound ports.
