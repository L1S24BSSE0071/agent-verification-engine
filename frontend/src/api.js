// API client for the Agent Verification Engine backend.
//
// Contract (../CONTRACT.md): FastAPI, no route prefix, JSON in/out.
// The frontend calls `${VITE_API_BASE || '/api'}/*`; in dev and in
// `vite preview` the /api prefix is proxied to http://localhost:8000 and
// stripped (see vite.config.js).

export const API_BASE = (import.meta.env.VITE_API_BASE || '/api').replace(/\/$/, '');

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
      headers: body !== undefined ? { 'Content-Type': 'application/json' } : undefined,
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
    for (const key of [...keys, 'items', 'results', 'data']) {
      if (Array.isArray(data[key])) return data[key];
    }
  }
  return [];
}

export const api = {
  health: (signal) => request('/health', { signal }),
  root: (signal) => request('/', { signal }),

  listAgents: (signal) => request('/agents', { signal }).then((d) => asArray(d, 'agents')),
  createAgent: (payload) => request('/agents', { method: 'POST', body: payload }),
  getAgent: (id, signal) => request(`/agents/${encodeURIComponent(id)}`, { signal }),
  deleteAgent: (id) => request(`/agents/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  agentReportJson: (id, signal) => request(`/agents/${encodeURIComponent(id)}/report`, { signal }),

  listClaims: (params, signal) =>
    request(`/claims${qs(params)}`, { signal }).then((d) => asArray(d, 'claims')),
  createClaim: (payload) => request('/claims', { method: 'POST', body: payload }),
  getClaim: (id, signal) => request(`/claims/${encodeURIComponent(id)}`, { signal }),
  deleteClaim: (id) => request(`/claims/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  confirmClaim: (id) => request(`/claims/${encodeURIComponent(id)}/confirm`, { method: 'POST', body: {} }),
  bulkDeleteClaims: (ids) =>
    request('/claims/bulk-delete', { method: 'POST', body: { ids, confirm: true } }),
  verifyClaim: (id, { repeat = 1, use_docker = false, allow_private_targets = false } = {}) =>
    request(`/claims/${encodeURIComponent(id)}/verify`, {
      method: 'POST',
      body: { repeat, use_docker, allow_private_targets },
    }),
  verifyAll: ({ agent_id, repeat = 1 } = {}) =>
    request('/claims/verify-all', { method: 'POST', body: { agent_id, repeat } }),

  listVerifications: (params, signal) =>
    request(`/verifications${qs(params)}`, { signal }).then((d) => asArray(d, 'verifications')),
  getVerification: (id, signal) =>
    request(`/verifications/${encodeURIComponent(id)}`, { signal }),

  leaderboard: (signal) =>
    request('/leaderboard', { signal }).then((d) => asArray(d, 'leaderboard', 'agents', 'entries')),

  runBenchmark: () => request('/benchmark/run', { method: 'POST', body: {} }),
  benchmarkResults: (signal) => request('/benchmark/results', { signal }),

  seedSamples: () => request('/samples/seed', { method: 'POST', body: {} }),
};

// Download a Markdown report (verification or agent) as a file. Fetched
// through the API base so the dev/preview proxy applies, rather than
// linking straight at the backend origin.
export async function downloadReport(path, filename) {
  let response;
  try {
    response = await fetch(`${API_BASE}${path}`);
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
