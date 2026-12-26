// Production static server for the built SPA (Docker + `npm run preview`).
//
// Why not `vite preview`: hashed assets need immutable caching and the
// page needs security headers, neither of which vite preview sets.
// This server is dependency-free Node http:
// - serves dist/ with SPA fallback to index.html for extensionless
//   routes only (a missing file-like path is a real 404, never HTML
//   served where a script/style/image was expected)
// - content-hashed files under /assets/ -> Cache-Control: immutable,
//   1y; index.html -> no-cache always, however it was reached
// - security headers on every response (CSP allows the inline theme
//   script in index.html and same-origin /api calls only)
// - proxies /api/* to VITE_API_PROXY_TARGET (default
//   http://localhost:8000), stripping the /api prefix and setting the
//   Host header to the target's, matching the old changeOrigin proxy
//   (Compose relies on Host: backend:8000 + AVE_ALLOWED_HOSTS=backend).
//   http and https targets are both supported.
// - binds 127.0.0.1 by default; Docker/Compose set HOST=0.0.0.0
//   explicitly (the published port stays loopback-bound there).
import { createServer, request as httpRequest } from 'node:http';
import { request as httpsRequest } from 'node:https';
import { createReadStream, existsSync, realpathSync, statSync } from 'node:fs';
import { basename, dirname, extname, join, normalize, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), 'dist');
const port = Number(process.env.PORT || 5173);
const host = process.env.HOST || '127.0.0.1';
if (!Number.isInteger(port) || port < 1 || port > 65535) {
  console.error(`Invalid PORT: ${process.env.PORT}`);
  process.exit(1);
}
let target;
try {
  target = new URL(process.env.VITE_API_PROXY_TARGET || 'http://localhost:8000');
} catch {
  console.error(`Invalid VITE_API_PROXY_TARGET: ${process.env.VITE_API_PROXY_TARGET}`);
  process.exit(1);
}
if (target.protocol !== 'http:' && target.protocol !== 'https:') {
  console.error(
    `Unsupported VITE_API_PROXY_TARGET protocol "${target.protocol}": `
    + 'only http:// and https:// proxy targets are supported.',
  );
  process.exit(1);
}

// Resolve symlinks once: confinement is checked against the real dist/
// path, so a symlinked file inside dist/ cannot escape it.
let realRoot = root;
try { realRoot = realpathSync(root); } catch { /* dist missing: 404s below */ }

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.json': 'application/json',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.woff2': 'font/woff2',
  '.map': 'application/json',
  '.txt': 'text/plain; charset=utf-8',
};

const SECURITY_HEADERS = {
  'Content-Security-Policy': [
    "default-src 'self'",
    "script-src 'self' 'unsafe-inline'",
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data:",
    "connect-src 'self'",
    "font-src 'self'",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ].join('; '),
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
  'Cross-Origin-Opener-Policy': 'same-origin',
};

// Hop-by-hop headers describe one transport leg only; forwarding them
// (or the headers Connection names) breaks keep-alive/framing on the
// other leg, so strip them in both directions.
const HOP_BY_HOP = new Set([
  'connection', 'keep-alive', 'proxy-connection', 'te', 'trailer',
  'transfer-encoding', 'upgrade', 'proxy-authorization',
  'proxy-authenticate',
]);

function stripHopByHop(headers) {
  const named = new Set(
    String(headers.connection || '')
      .split(',').map((h) => h.trim().toLowerCase()).filter(Boolean),
  );
  const out = {};
  for (const [name, value] of Object.entries(headers)) {
    const lower = name.toLowerCase();
    if (!HOP_BY_HOP.has(lower) && !named.has(lower)) out[lower] = value;
  }
  return out;
}

const PROXY_TIMEOUT_MS = 30_000;

function proxy(req, res) {
  const path = req.url.replace(/^\/api/, '') || '/';
  const requestFn = target.protocol === 'https:' ? httpsRequest : httpRequest;
  const upstream = requestFn({
    protocol: target.protocol,
    hostname: target.hostname,
    port: target.port || (target.protocol === 'https:' ? 443 : 80),
    path,
    method: req.method,
    headers: { ...stripHopByHop(req.headers), host: target.host },
  }, (upRes) => {
    res.writeHead(upRes.statusCode || 502, {
      ...stripHopByHop(upRes.headers),
      ...SECURITY_HEADERS,
      'cache-control': 'no-store',
    });
    upRes.on('error', () => res.destroy());
    upRes.pipe(res);
  });
  // A hung backend must not hang the page forever, and a client that
  // goes away must not leave the upstream request running.
  upstream.setTimeout(PROXY_TIMEOUT_MS, () => {
    upstream.destroy(new Error(`proxy upstream timed out after ${PROXY_TIMEOUT_MS}ms`));
  });
  upstream.on('error', () => {
    if (!res.headersSent && !res.destroyed) {
      res.writeHead(502, { 'Content-Type': 'application/json', ...SECURITY_HEADERS });
      res.end(JSON.stringify({ detail: 'backend unreachable' }));
    } else {
      res.destroy();
    }
  });
  req.on('aborted', () => upstream.destroy());
  res.on('close', () => { if (!res.writableEnded) upstream.destroy(); });
  req.pipe(upstream);
}

// Vite emits content-hashed names under /assets/ (index-AbC123xY.js).
// Only those earn immutable caching; anything else under /assets/ is
// treated as an ordinary file.
const HASHED_ASSET = /-[A-Za-z0-9_-]{8,}\.[^.]+$/;

function cacheControlFor(filePath) {
  // Keyed on the resolved file, not the request path: index.html is
  // no-cache however it was reached (/, /index.html, SPA fallback).
  if (basename(filePath) === 'index.html') return 'no-cache';
  const rel = filePath.slice(realRoot.length + 1).split(sep).join('/');
  if (rel.startsWith('assets/') && HASHED_ASSET.test(basename(filePath))) {
    return 'public, max-age=31536000, immutable';
  }
  return 'public, max-age=3600';
}

function serveFile(req, res, filePath) {
  const type = MIME[extname(filePath)] || 'application/octet-stream';
  let size;
  try {
    size = statSync(filePath).size;
  } catch {
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8', ...SECURITY_HEADERS });
    res.end('Not Found');
    return;
  }
  res.writeHead(200, {
    'Content-Type': type,
    'Content-Length': size,
    'Cache-Control': cacheControlFor(filePath),
    ...SECURITY_HEADERS,
  });
  if (req.method === 'HEAD') { res.end(); return; }
  const stream = createReadStream(filePath);
  stream.on('error', () => {
    // Headers (and possibly part of the body) are already sent; the
    // only honest move left is to cut the response short.
    res.destroy();
  });
  res.on('close', () => stream.destroy());
  stream.pipe(res);
}

function notFound(res) {
  res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8', ...SECURITY_HEADERS });
  res.end('Not Found');
}

const server = createServer((req, res) => {
  let url;
  try {
    url = new URL(req.url, 'http://localhost');
  } catch {
    res.writeHead(400, { 'Content-Type': 'text/plain; charset=utf-8', ...SECURITY_HEADERS });
    res.end('Bad Request');
    return;
  }
  if (url.pathname === '/api' || url.pathname.startsWith('/api/')) {
    proxy(req, res);
    return;
  }
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    res.writeHead(405, SECURITY_HEADERS);
    res.end('Method Not Allowed');
    return;
  }
  let decoded;
  try {
    decoded = decodeURIComponent(url.pathname);
  } catch {
    // Malformed percent-encoding (e.g. /%E0%A4%A) is a client error,
    // not a server crash.
    res.writeHead(400, { 'Content-Type': 'text/plain; charset=utf-8', ...SECURITY_HEADERS });
    res.end('Bad Request');
    return;
  }
  if (decoded.includes('\0')) {
    res.writeHead(400, { 'Content-Type': 'text/plain; charset=utf-8', ...SECURITY_HEADERS });
    res.end('Bad Request');
    return;
  }
  // Confine to dist/: normalise, then verify the *real* path (after
  // symlink resolution) is the root or strictly beneath it. The
  // separator matters: "/srv/dist-evil" starts with "/srv/dist".
  const relative = normalize(decoded).replace(/^[/\\]+/, '');
  const candidate = join(root, relative);
  let realCandidate = null;
  try {
    if (existsSync(candidate) && statSync(candidate).isFile()) {
      realCandidate = realpathSync(candidate);
    }
  } catch { realCandidate = null; }
  if (realCandidate
    && (realCandidate === realRoot || realCandidate.startsWith(realRoot + sep))) {
    serveFile(req, res, realCandidate);
    return;
  }
  // SPA fallback only for extensionless routes. A file-like path that
  // does not exist (stale hashed asset after a deploy, typo'd image)
  // is a real 404, not HTML with a 200.
  if (extname(decoded)) {
    notFound(res);
    return;
  }
  const indexPath = join(realRoot, 'index.html');
  if (!existsSync(indexPath)) {
    notFound(res);
    return;
  }
  serveFile(req, res, indexPath);
});

server.listen(port, host, () => {
  console.log(`Serving dist/ on http://${host}:${port}, /api -> ${target.origin}`);
});
