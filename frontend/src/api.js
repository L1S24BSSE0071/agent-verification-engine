// API client for the Agent Verification Engine backend.
//
// FastAPI, no route prefix, JSON in/out. The frontend calls
// `${VITE_API_BASE || '/api'}/*`; in dev (vite.config.js) and in
// production (server.mjs) the /api prefix is proxied to the backend
// and stripped.

// List endpoints default to limit=200 server-side; always ask for the
// maximum page explicitly so truncation is a known, labelled bound
// (1000) instead of a silent 200. There is no total-count field, so a
// full page means "first 1000 — there may be more".
export const LIST_LIMIT = 1000;
export const isTruncatedList = (list) => Array.isArray(list) && list.length >= LIST_LIMIT;

export const API_BASE = (import.meta.env.VITE_API_BASE || '/api').replace(/\/$/, '');

// Optional API key, stored only in this browser. When set it is sent as
// X-API-Key on every request (reads, mutations and report downloads).
export const API_KEY_STORAGE_KEY = 'ave-api-key';

export function getApiKey() {
  try { return localStorage.getItem(API_KEY_STORAGE_KEY) || ''; } catch { return ''; }
}

export function setApiKey(value) {
  try {
    if (value) localStorage.setItem(API_KEY_STORAGE_KEY, value);
    else localStorage.removeItem(API_KEY_STORAGE_KEY);
  } catch { /* private mode: key simply will not persist */ }
}

function authHeaders(method, hasBody) {
  const headers = {};
  if (hasBody) headers['Content-Type'] = 'application/json';
  const key = getApiKey();
  if (key) headers['X-API-Key'] = key;
  // Mutations always carry this header so the backend can distinguish
  // first-party fetch calls from cross-site form posts (CSRF defence).
  if (method && method !== 'GET' && method !== 'HEAD') headers['X-Requested-With'] = 'fetch';
  return headers;
}

export class ApiError extends Error {
  constructor(message, status, body) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.body = body;
  }
}

function errorMessage(status, body, fallback) {
  if (body && typeof body === 'object') {
    const detail = body.detail ?? body.message ?? body.error;
    if (typeof detail === 'string' && detail.trim()) return detail;
    if (Array.isArray(detail) && detail.length) {
      // FastAPI validation errors: [{loc, msg, type}, ...]
      return detail
        .map((d) => {
          const loc = Array.isArray(d.loc) ? d.loc.filter((p) => p !== 'body').join('.') : '';
          return loc ? `${loc}: ${d.msg}` : d.msg;
        })
        .filter(Boolean)
        .join('; ');
    }
  }
  if (typeof body === 'string' && body.trim()) return body.trim().slice(0, 300);
  return fallback || `Request failed (${status})`;
}

async function request(path, { method = 'GET', body, signal } = {}) {
  let response;
  try {
    response = await fetch(`${API_BASE}${path}`, {
      method,
      signal,
      headers: authHeaders(method, body !== undefined),
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
  } catch (err) {
    if (err.name === 'AbortError') throw err;
    throw new ApiError(
      'Could not reach the verification backend. Is it running on port 8000?',
      0,
      null,
    );
  }
  const text = await response.text();
  let data = null;
  if (text) {
    try { data = JSON.parse(text); } catch { data = text; }
  }
  if (!response.ok) {
    throw new ApiError(errorMessage(response.status, data), response.status, data);
  }
  return data;
}

function qs(params) {
  const search = new URLSearchParams();
  Object.entries(params || {}).forEach(([key, value]) => {
    if (value !== undefined && value !== null && value !== '') search.set(key, value);
  });
  const s = search.toString();
  return s ? `?${s}` : '';
}

// Some list endpoints may return a bare array or an envelope
// ({items|results|data: [...]}). Normalise to an array either way.
export function asArray(data, ...keys) {
  if (Array.isArray(data)) return data;
  if (data && typeof data === 'object') {
    for (const key of [...keys, 'items', 'results', 'data', 'rows', 'entries']) {
      if (Array.isArray(data[key])) return data[key];
    }
  }
  return [];
}

export const api = {
  health: (signal) => request('/health', { signal }),
  root: (signal) => request('/', { signal }),
  // Masked backend configuration/status (secrets are never returned raw).
  settings: (signal) => request('/settings', { signal }),

  // Accepts listAgents(signal) (legacy) or listAgents(params, signal).
  listAgents: (params, signal) => {
    if (params && typeof params === 'object' && 'aborted' in params) {
      return request(`/agents${qs({ limit: LIST_LIMIT })}`, { signal: params })
        .then((d) => asArray(d, 'agents'));
    }
    return request(`/agents${qs({ limit: LIST_LIMIT, ...params })}`, { signal })
      .then((d) => asArray(d, 'agents'));
  },
  createAgent: (payload) => request('/agents', { method: 'POST', body: payload }),
  getAgent: (id, signal) => request(`/agents/${encodeURIComponent(id)}`, { signal }),
  updateAgent: (id, payload) =>
    request(`/agents/${encodeURIComponent(id)}`, { method: 'PATCH', body: payload }),
  deleteAgent: (id) => request(`/agents/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  agentReportJson: (id, signal) => request(`/agents/${encodeURIComponent(id)}/report`, { signal }),

  listClaims: (params, signal) =>
    request(`/claims${qs({ limit: LIST_LIMIT, ...params })}`, { signal }).then((d) => asArray(d, 'claims')),
  createClaim: (payload) => request('/claims', { method: 'POST', body: payload }),
  getClaim: (id, signal) => request(`/claims/${encodeURIComponent(id)}`, { signal }),
  updateClaim: (id, payload) =>
    request(`/claims/${encodeURIComponent(id)}`, { method: 'PATCH', body: payload }),
  deleteClaim: (id) => request(`/claims/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  confirmClaim: (id) => request(`/claims/${encodeURIComponent(id)}/confirm`, { method: 'POST', body: {} }),
  unconfirmClaim: (id) =>
    request(`/claims/${encodeURIComponent(id)}/unconfirm`, { method: 'POST', body: {} }),
  duplicateClaim: (id) =>
    request(`/claims/${encodeURIComponent(id)}/duplicate`, { method: 'POST', body: {} }),
  exportClaim: (id, signal) => request(`/claims/${encodeURIComponent(id)}/export`, { signal }),
  importClaims: (payload) => request('/claims/import', { method: 'POST', body: payload }),
  bulkDeleteClaims: (ids) =>
    request('/claims/bulk-delete', { method: 'POST', body: { ids, confirm: true } }),
  verifyClaim: (id, { repeat = 1, use_docker = false, allow_private_targets = false, allow_unconfirmed = false } = {}) =>
    request(`/claims/${encodeURIComponent(id)}/verify`, {
      method: 'POST',
      body: {
        repeat: Math.max(1, Math.min(10, Math.trunc(Number(repeat)) || 1)),
        use_docker, allow_private_targets, allow_unconfirmed,
      },
    }),
  verifyAll: ({ agent_id, repeat = 1, use_docker = false, allow_private_targets = false, allow_unconfirmed = false } = {}) =>
    request('/claims/verify-all', {
      method: 'POST',
      body: {
        agent_id,
        repeat: Math.max(1, Math.min(10, Math.trunc(Number(repeat)) || 1)),
        use_docker, allow_private_targets, allow_unconfirmed,
      },
    }),

  listVerifications: (params, signal) =>
    request(`/verifications${qs({ limit: LIST_LIMIT, ...params })}`, { signal }).then((d) => asArray(d, 'verifications')),
  getVerification: (id, signal) =>
    request(`/verifications/${encodeURIComponent(id)}`, { signal }),
  cancelVerification: (id) =>
    request(`/verifications/${encodeURIComponent(id)}/cancel`, { method: 'POST', body: {} }),
  bulkCancelVerifications: (ids) =>
    request('/verifications/bulk-cancel', { method: 'POST', body: { ids } }),
  retryVerification: (id, payload = {}) => {
    const body = { ...payload };
    if (body.repeat !== undefined && body.repeat !== null) {
      body.repeat = Math.max(1, Math.min(10, Math.trunc(Number(body.repeat)) || 1));
    }
    return request(`/verifications/${encodeURIComponent(id)}/retry`, { method: 'POST', body });
  },

  leaderboard: (signal) =>
    request('/leaderboard', { signal })
      .then((d) => asArray(d, 'leaderboard', 'agents', 'entries', 'rows')),

  runBenchmark: () => request('/benchmark/run', { method: 'POST', body: {} }),
  benchmarkResults: (signal) => request('/benchmark/results', { signal }),

  seedSamples: () => request('/samples/seed', { method: 'POST', body: {} }),

  // Whole-database export/import and the typed-confirmation wipe.
  // Export is chunked server-side (5000 bundles / ~60 MiB per chunk);
  // follow chunk.next_offset and merge so the downloaded file is the
  // complete database, never a silently truncated first chunk.
  exportAll: async (signal) => {
    let merged = null;
    let offset = 0;
    for (;;) {
      const page = await request(`/export?offset=${offset}`, { signal });
      if (!merged) {
        merged = { ...page, bundles: [...(page.bundles || [])] };
      } else {
        merged.bundles.push(...(page.bundles || []));
      }
      const next = page.chunk && page.chunk.next_offset;
      if (next === null || next === undefined) break;
      offset = next;
    }
    if (merged) delete merged.chunk;
    return merged;
  },
  importAll: (payload) => request('/import', { method: 'POST', body: payload }),
  clearAllData: () => request('/data?confirm=DELETE', { method: 'DELETE' }),
};

// Fetch a text report (Markdown) for copy-to-clipboard, with the same
// API-key header as every other request. Fetched through the API base
// so the proxy applies, rather than linking straight at the backend.
export async function fetchReportText(path) {
  let response;
  try {
    response = await fetch(`${API_BASE}${path}`, { headers: authHeaders('GET', false) });
  } catch {
    throw new ApiError('Could not reach the verification backend to fetch the report.', 0, null);
  }
  const text = await response.text();
  if (!response.ok) {
    let data = text;
    try { data = JSON.parse(text); } catch { /* keep text */ }
    throw new ApiError(errorMessage(response.status, data, 'Report fetch failed'), response.status, data);
  }
  return text;
}

// Download a Markdown report (verification or agent) as a file.
export async function downloadReport(path, filename) {
  let response;
  try {
    response = await fetch(`${API_BASE}${path}`, { headers: authHeaders('GET', false) });
  } catch {
    throw new ApiError('Could not reach the verification backend to download the report.', 0, null);
  }
  if (!response.ok) {
    const text = await response.text().catch(() => '');
    let data = text;
    try { data = JSON.parse(text); } catch { /* keep text */ }
    throw new ApiError(errorMessage(response.status, data, 'Report download failed'), response.status, data);
  }
  const blob = await response.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function downloadJson(data, filename) {
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
