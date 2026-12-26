# Agent Verification Engine — Frontend

React 18 + Vite + react-router-dom. *AI is the worker, never the judge.*

## Run

```bash
npm install
npm run dev        # http://localhost:5173, /api proxied to http://localhost:8000
npm run build      # production bundle in dist/
npm run preview    # serve dist/ on :5173 via server.mjs (proxy applies)
```

Node 20+ is required (`engines` in package.json; Docker/CI use 24).
The API base is `import.meta.env.VITE_API_BASE || '/api'`. In dev
(Vite) and preview/Docker (`server.mjs`, dependency-free Node with
security headers and immutable caching for hashed `/assets/*`),
`/api/*` is proxied to the backend with the prefix stripped (backend
routes have no prefix); override the target with
`VITE_API_PROXY_TARGET`. Set `VITE_API_BASE` at build time to call a
backend origin directly instead — note the production CSP only allows
same-origin connections, and with `AVE_API_KEY` set on the backend,
cross-origin calls also fail CORS preflight, so the same-origin proxy
is the supported path.

Docker: `docker build -t ave-frontend .` then
`docker run -p 127.0.0.1:5173:5173 -e VITE_API_PROXY_TARGET=http://host.docker.internal:8000 ave-frontend`.
On Linux, `host.docker.internal` does not resolve by default under
Docker Engine — add `--add-host=host.docker.internal:host-gateway`
(Docker Desktop on Windows/macOS provides it automatically).
`server.mjs` binds `HOST`:`PORT`, defaulting to `127.0.0.1:5173`; the
Docker image and Compose set `HOST=0.0.0.0` so the published
(loopback-bound) port can reach it. The proxy target may be `http://`
or `https://`; other schemes are rejected at startup.

## Pages

- `/` Dashboard — backend health/capabilities, stats, verdict donut,
  leaderboard, verifications (sort/paginate, bulk-cancel, retry),
  **Seed samples** (`POST /samples/seed`), and a Settings & data card:
  masked `GET /settings`, browser API key, export/import all data, and
  clear-all behind a typed-`DELETE` modal
- `/agents`, `/agents/:id` — registry + create form with
  search/provider filter/sort/pagination and edit (`PATCH /agents/{id}`);
  reliability, pass@k/pass^k, claims, copy summary/report, Markdown/JSON
  report download
- `/claims` — search/status/type/confirmed/agent filters, sort/pagination,
  row selection with bulk verify-all and bulk-delete, per-row
  duplicate/export/copy, claim-bundle import (`POST /claims/import`)
- `/submit` — claim form with criteria builder (all 12 kinds, config
  templates), artifacts JSON, code/file/network presets, confirmation;
  a `duplicate_of` create response shows a duplicate warning in place
- `/claims/:id` — criteria, artifacts, edit (`PATCH /claims/{id}` incl.
  criteria/artifacts JSON), confirm/unconfirm, duplicate, export,
  copy summary/export JSON, verify controls (repeat k, Docker,
  allow private targets), verifications with live polling
- `/verifications` — search, status/verdict/agent/claim filters,
  sort/pagination, selection with bulk-cancel, per-row cancel/retry/copy
- `/verifications/:id` — verdict banner, cancel/retry, copy
  summary/report, stage timeline, checks with expandable
  evidence/details, repeat chips, blast-radius SVG topology
  (gained = red dashed, lost = grey dotted) + risk gauge, report download
- `/benchmark` — run offline fixtures; agreement from the backend's
  `agreement_percent`/`matched`/`total` fields with the `ran_at`
  timestamp, fixture table, copy summary/results JSON

Keyboard shortcuts: `/` focuses search, `n` submits a new claim, `?`
opens shortcut help (paused while typing, while a button/link has
focus, or while a dialog is open; can be disabled in the help dialog,
persisted as `ave-shortcuts`; dialogs trap focus, inert the page
behind them, and return focus on close). An offline banner appears
when the browser loses connectivity.

List pages fetch up to the server maximum of 1000 rows and label a
full page as "first 1000" (the API has no total-count field). Import
files up to 64 MB are accepted and imported in batches with progress
and cancel. The whole-database export includes agents, every claim
bundle with its verification history, and benchmark results, all
restored on import.

Dark/light theme persists in `localStorage` under `ave-theme`
(pre-paint script in `index.html`, `prefers-color-scheme` default).
An optional API key persists under `ave-api-key` and is sent as
`X-API-Key` on every request; mutations also send
`X-Requested-With: fetch`.
Layout is full-width: `min(1720px, calc(100% - 64px))`.
