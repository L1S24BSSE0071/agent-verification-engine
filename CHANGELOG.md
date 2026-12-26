# Changelog

## v1.0.0 — 2026-12-26

Initial release. (v1.0.0 was developed privately and never tagged or
published before this fold-in, so the audit rounds below are part of
the same first release rather than post-release fixes.)

- Audit round 5 (mutation/differential/fuzz): zero-context pure-insertion
  diffs apply correctly; `\ No newline` after a removed line no longer
  corrupts the preceding line; Cisco gt/lt/neq port operators work
  (previously unreachable, fail-closed inconclusive); claim-edit modal
  no longer seeds from the pruned display JSON (silent artifact
  corruption); API-key entry reachable from the dashboard error state;
  bulk delete/cancel chunk at the 500-id cap; 404 deep links show
  not-found with a way back; stale `?agent=` never preselects a
  different agent; CORS preflight works with an API key set; backend
  security headers (nosniff, CSP on downloads); `/settings` redaction
  completed; Compose log rotation/init/cpu limits; 69 mutation-pin
  regression tests (450 total). Differential fuzz: network twin vs
  naive implementation 15,415 queries 0 mismatches; diff apply vs
  `git apply` 585 cases; API fuzz 8,130 requests zero 5xx.

- Audit round 4 (frontend/Docker/docs): list fetches request the 1000-row
  server maximum and label full pages as first-1000 (dashboard stats
  honest, polls while runs are active); import progress+cancel (64 MB files, batched; see below), blast-radius flow paging, debounced submit preview;
  detail routes keyed by id, transient poll errors keep page/modals,
  non-overlapping polling with backoff, selection pruning, edit-modal
  stale warnings; error boundary; defensive rendering; one-liner
  newline escaping; form parity (expected_exit_code, policy_id hint,
  maxLength, 50-criteria cap, repeat clamp, URL-param resets, search
  sync, aria-invalid); AA contrast tokens, route focus/titles, heading
  hierarchy, modal inert/focus edges, shortcut disable, reduced-motion
  and mobile topbar fixes. Docker: hardened Compose (read-only,
  cap_drop, restart), /data ownership-repair entrypoint, frontend
  healthcheck, DB-touching /health, server.mjs static serving with
  security headers + immutable asset caching, COPY --chown, cache
  mounts, dependency upper bounds, Node engines. Docs: verify-all
  reality, test paths/Windows, JSON-only input, all-optional verdict
  cases, API-key /docs + CORS preflight notes, benchmark fields.

- Audit round 4 continued (hardening/a11y/docs): static-server hardening
  (loopback default bind, malformed-URL 400s, realpath confinement,
  cache keyed on the resolved file, missing-asset 404s, proxy timeouts
  and hop-by-hop header stripping, https proxy targets), Compose
  resource limits, stronger CI Docker smoke test (SPA shell, agents,
  seeded count through the proxy) with per-job timeouts and
  logs-on-failure; export/import raised to 64 MB files imported in
  batches and whole-database export now includes agents and benchmark
  results; accessibility fixes (topbar focus and amber alert contrast
  ≥ 3:1, pagination focus retention, select-all indeterminate state,
  larger evidence/checkbox targets, live-region placement, bidi
  isolation for names/titles, grapheme-safe truncation, reduced-motion
  spinner stop, modal inerting for in-page dialogs); documentation
  corrections (Docker fail-closed, all-optional verdict rule, Windows
  activation, Linux `host.docker.internal`, `HOST`/`PORT`/
  `AVE_DATA_DIR`); dead code/dependencies removed.
- Audit round 2: verdict inconclusive hole closed (a required check
  that could not run no longer lets a claim verify), NaN/Infinity
  rejected in numeric inputs, Host-header DNS-rebinding guard, Docker
  infrastructure failures end inconclusive/failed with retry guidance
  instead of producing a verdict.
- Audit round 3 (fail-closed correctness/security): Compose host guard
  (`AVE_ALLOWED_HOSTS=backend` for the changeOrigin proxy) and real `.env`
  wiring (`env_file` + interpolation for `DATABASE_URL`, `AVE_WORKERS`,
  `AVE_API_KEY`, `AVE_DOCKER_IMAGE`, `AVE_ALLOWED_HOSTS`); diff parser sees
  binary/mode/rename/symlink changes and rejects garbage/lying hunks (no
  system-`patch` fallback, CRLF preserved); regex search runs in a killable
  subprocess; cancelling a running verification kills its command and ends
  `cancelled` with no verdict; queue bound atomic, verify-all
  all-or-nothing with truncation reporting; import validates before
  committing (atomic bulk import, verdict history restored, no orphan
  agents); network twin preclassification + caps (60 nodes/500 rules well
  under 5s), invalid port/CIDR/device/action fail closed, service names,
  protocol numbers, ICMP types, longest-prefix + Null0 blackhole, standard
  ACLs, hostname ACL attribution, ordered CLI application, no hairpin VLAN
  switch revisit; sandbox streaming output cap + `ulimit -v/-f`; HTTP total
  deadline and header-override blocking; strict types throughout
  (`expected_exit` alias, `network_policy` `policy_id` honoured); claims
  list SQL pagination with lightweight payload; Markdown report escaping;
  benchmark now 34 fixtures with score/blast assertions, and a missing
  network module can no longer report 100%.
- Fixed Docker Compose frontend proxy target (`backend:8000`); dashboard no
  longer 500s under Compose. CI now smoke-tests the Compose stack.
- User options: edit agent/claim, unconfirm, duplicate claim, cancel
  (single/bulk), retry verification, export/import JSON, clear-all with typed
  DELETE, settings/status card, search/filter/sort/pagination, copy
  report/one-liner, duplicate-claim warning, keyboard shortcuts.
- Security/reliability: optional `AVE_API_KEY` auth + CSRF header guard,
  streaming body cap, SSRF shorthand-IP/credential blocking, response size
  cap, sandbox rlimits, Docker container kill-on-timeout + cap-drop/pids/
  read-only, symlink confinement, queue bound (429), atomic run claiming,
  restart recovery (interrupted runs fail with retry guidance, never a
  verdict), partial-repeat flagging.
- PostgreSQL driver (`psycopg`) included; `.env.example` added; Compose
  hardening (frontend cap-drop + no-new-privileges, non-root containers,
  `npm ci`).

### Core features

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
- Offline benchmark harness (34 fixtures) and seeded sample claims including
  lying-claim and network policy-violation cases.
- React frontend: dashboard, agents, submit-claim criteria builder, claim and
  verification detail with stage timeline and blast-radius graph, benchmark
  page; dark/light themes, keyboard shortcuts, settings/status card,
  search/filter/sort/pagination, copyable one-line summaries and reports.
- Whole-database export/import (agents, claims with verification history,
  benchmark results; files up to 64 MB imported in batches), edit/duplicate/
  unconfirm, cancel/retry, clear-all with typed confirmation.
- FastAPI backend, SQLite default / PostgreSQL optional, async verifications
  with persisted stage timeline, bulk verify/delete, Markdown/JSON reports,
  Docker Compose with localhost-bound ports.
