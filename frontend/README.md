# Agent Verification Engine — Frontend

React 18 + Vite + react-router-dom. *AI is the worker, never the judge.*

## Run

```bash
npm install
npm run dev        # http://localhost:5173, /api proxied to http://localhost:8000
npm run build      # production bundle in dist/
npm run preview    # serve dist/ on :5173 (proxy still applies)
```

The API base is `import.meta.env.VITE_API_BASE || '/api'`. In dev and
preview, `/api/*` is proxied to the backend with the prefix stripped
(backend routes have no prefix); override the target with
`VITE_API_PROXY_TARGET`. Set `VITE_API_BASE` at build time to call a
backend origin directly instead.

Docker: `docker build -t ave-frontend .` then
`docker run -p 5173:5173 -e VITE_API_PROXY_TARGET=http://host.docker.internal:8000 ave-frontend`.

## Pages

- `/` Dashboard — backend health/capabilities, stats, verdict donut,
  leaderboard, recent verifications, **Seed samples** (`POST /samples/seed`)
- `/agents`, `/agents/:id` — registry + create form; reliability,
  pass@k/pass^k, claims, Markdown/JSON report download
- `/claims` — search/status/agent filters, row selection with bulk
  verify-all and bulk-delete
- `/submit` — claim form with criteria builder (all 12 kinds, config
  templates), artifacts JSON, code/file/network presets, confirmation
- `/claims/:id` — criteria, artifacts, verify controls (repeat k, Docker,
  allow private targets), verifications with live polling
- `/verifications/:id` — verdict banner, stage timeline, checks with
  expandable evidence/details, repeat chips, blast-radius SVG topology
  (gained = red dashed, lost = grey dotted) + risk gauge, report download
- `/benchmark` — run offline fixtures, agreement stats, fixture table

Dark/light theme persists in `localStorage` under `ave-theme`
(pre-paint script in `index.html`, `prefers-color-scheme` default).
Layout is full-width: `min(1720px, calc(100% - 64px))`.
