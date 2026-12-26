// Shared formatting / normalisation helpers. Payloads are read
// defensively (nested stats or flat fields, 0..1 fractions or 0..100
// percents, bare arrays or envelopes) so a backend payload reshaping
// degrades gracefully instead of blanking a page.

export const VERDICT_LABELS = {
  verified: 'Verified',
  partially_verified: 'Partially verified',
  refuted: 'Refuted',
  inconclusive: 'Inconclusive',
};

export const CLAIM_TYPES = ['code', 'api', 'file', 'network', 'mixed'];

export const CRITERION_KINDS = [
  'tests_pass',
  'file_exists',
  'file_contains',
  'file_hash',
  'diff_scope',
  'function_exists',
  'http_status',
  'http_json_path',
  'state_diff',
  'network_policy',
  'network_reachability',
  'command_exit',
];

export function verdictLabel(verdict) {
  return VERDICT_LABELS[verdict] || (verdict ? String(verdict).replace(/_/g, ' ') : 'Pending');
}

export function titleCase(value) {
  if (!value) return '—';
  // Unicode-aware word boundaries: \b\w is ASCII-only, so a status or
  // kind starting with e.g. "é" would stay lowercase. Capitalise the
  // first letter/number of each word instead.
  return String(value).replace(/[_-]+/g, ' ')
    .replace(/(^|\s)([\p{L}\p{N}])/gu, (_m, sep, c) => sep + c.toUpperCase());
}

// Accept a 0..1 fraction or a 0..100 percent; return a 0..1 fraction or null.
export function asFraction(value) {
  if (value === null || value === undefined || value === '') return null;
  const n = Number(value);
  if (!Number.isFinite(n)) return null;
  return n > 1 ? n / 100 : n;
}

export function pct(value, digits = 0) {
  const f = asFraction(value);
  return f === null ? '—' : `${(f * 100).toFixed(digits)}%`;
}

export function fmtDate(value) {
  if (!value) return '—';
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return String(value);
  return d.toLocaleString(undefined, {
    year: 'numeric', month: 'short', day: 'numeric',
    hour: '2-digit', minute: '2-digit',
  });
}

export function fmtDuration(start, end) {
  if (!start || !end) return null;
  const ms = new Date(end) - new Date(start);
  if (!Number.isFinite(ms) || ms < 0) return null;
  if (ms < 1000) return `${ms} ms`;
  if (ms < 60000) return `${(ms / 1000).toFixed(1)} s`;
  // Round the total first, then split: rounding the seconds remainder
  // alone can produce "1m 60s".
  const totalSeconds = Math.round(ms / 1000);
  return `${Math.floor(totalSeconds / 60)}m ${totalSeconds % 60}s`;
}

export function shortId(id) {
  if (id === null || id === undefined) return '—';
  const s = String(id);
  return s.length > 12 ? `${s.slice(0, 8)}…` : s;
}

// Agent stats may arrive nested ({stats: {...}} / {reliability: {...}})
// or flattened onto the agent/leaderboard row. Read both.
export function agentStats(agent) {
  const s = (agent && typeof agent.stats === 'object' && agent.stats) || {};
  const pick = (...keys) => {
    for (const k of keys) {
      if (s[k] !== undefined && s[k] !== null) return s[k];
      if (agent && agent[k] !== undefined && agent[k] !== null) return agent[k];
    }
    return null;
  };
  const num = (...keys) => {
    const v = pick(...keys);
    const n = v === null ? null : Number(v);
    return n !== null && Number.isFinite(n) ? n : null;
  };
  return {
    total: num('total', 'total_claims', 'claims', 'claim_count', 'verifications', 'total_verifications', 'verification_count', 'runs', 'total_runs'),
    verified: num('verified', 'verified_count', 'verified_claims', 'passed', 'pass_count'),
    failed: num('failed', 'failed_count', 'failed_claims', 'refuted', 'refuted_count'),
    reliability: num('reliability', 'reliability_score', 'verified_rate', 'pass_rate', 'score'),
    passAtK: num('pass_at_k', 'passAtK', 'pass_at_3'),
    passPowK: num('pass_pow_k', 'passPowK', 'pass_pow_3'),
  };
}

export function claimAgentId(claim) {
  return claim?.agent_id ?? claim?.agent?.id ?? null;
}

export function claimAgentName(claim, agentsById) {
  if (typeof claim?.agent_name === 'string' && claim.agent_name) return claim.agent_name;
  if (typeof claim?.agent?.agent_name === 'string' && claim.agent.agent_name) return claim.agent.agent_name;
  if (typeof claim?.agent?.name === 'string' && claim.agent.name) return claim.agent.name;
  const id = claimAgentId(claim);
  return (id && agentsById?.get(String(id))?.name) || (id ? `Agent ${shortId(id)}` : 'Unknown agent');
}

export function isRunning(verification) {
  return verification?.status === 'queued' || verification?.status === 'running';
}

export function parseJsonField(text, label) {
  const trimmed = (text || '').replace(/^\uFEFF/, '').trim();
  if (!trimmed) return undefined;
  try {
    return JSON.parse(trimmed);
  } catch (err) {
    throw new Error(`${label} is not valid JSON: ${err.message}`);
  }
}

// Pretty-print with the value pruned *before* stringifying: evidence
// details can be megabytes, and stringify-then-truncate still pays
// for (and briefly holds) the whole string. Long strings, wide
// arrays/objects and deep nesting are cut with an explicit marker.
function pruneForDisplay(value, depth) {
  if (typeof value === 'string') {
    return value.length > 4000 ? `${value.slice(0, 4000)}… [${value.length} chars total]` : value;
  }
  if (Array.isArray(value)) {
    if (depth >= 8) return `[${value.length} items]`;
    const head = value.slice(0, 100).map((v) => pruneForDisplay(v, depth + 1));
    if (value.length > 100) head.push(`… ${value.length - 100} more items`);
    return head;
  }
  if (value && typeof value === 'object') {
    if (depth >= 8) return '{…}';
    const entries = Object.entries(value);
    const out = {};
    for (const [k, v] of entries.slice(0, 100)) out[k] = pruneForDisplay(v, depth + 1);
    if (entries.length > 100) out['…'] = `${entries.length - 100} more keys`;
    return out;
  }
  return value;
}

// Full, unpruned JSON. Use this — never prettyJson — anywhere the text
// will be edited and saved back or copied as data: prettyJson prunes
// long strings/arrays/objects for display, so seeding an editor (or a
// clipboard copy) with it silently destroys the pruned parts.
export function fullJson(value) {
  if (value === null || value === undefined) return '';
  if (typeof value === 'string') return value;
  try { return JSON.stringify(value, null, 2); } catch { return String(value); }
}

export function prettyJson(value) {
  if (value === null || value === undefined) return '';
  if (typeof value === 'string') return value;
  try { return JSON.stringify(pruneForDisplay(value, 0), null, 2); } catch { return String(value); }
}

// Copy text to the clipboard, with a textarea fallback for non-secure
// contexts where navigator.clipboard is unavailable.
export async function copyText(text) {
  if (navigator.clipboard?.writeText) {
    await navigator.clipboard.writeText(text);
    return;
  }
  const ta = document.createElement('textarea');
  ta.value = text;
  ta.setAttribute('readonly', '');
  ta.style.position = 'absolute';
  ta.style.left = '-9999px';
  document.body.appendChild(ta);
  ta.select();
  try {
    if (!document.execCommand('copy')) throw new Error('Copy was blocked by the browser.');
  } finally {
    ta.remove();
  }
}

// Escape a value for a one-line summary: collapse CR/LF and other
// control characters (and runs of whitespace) so a crafted title or
// name cannot inject extra lines into a pasted chat/ticket/commit
// message, and neutralise surrounding quotes that would break out of
// the quoted slot.
export function oneLine(value) {
  return String(value ?? '')
    // Strip bidi controls / isolates / marks and BOM as well as other
    // control characters: a crafted title must not be able to reorder
    // the pasted summary around it (Trojan-Source style spoofing).
    .replace(/[\u0000-\u001f\u007f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069\uFEFF]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .replace(/"/g, "'");
}

let graphemeSegmenter = null;
export function truncateText(value, max = 160) {
  const text = value === null || value === undefined ? '' : String(value);
  if (text.length <= max) return text;
  // Slice on grapheme boundaries, never inside a surrogate pair or a
  // combining/ZWJ sequence (emoji, accented names, RTL text).
  try {
    graphemeSegmenter ??= new Intl.Segmenter(undefined, { granularity: 'grapheme' });
    const parts = [];
    for (const { segment } of graphemeSegmenter.segment(text)) {
      if (parts.length >= max - 1) break;
      parts.push(segment);
    }
    // Only claim truncation if something was actually left behind.
    return parts.join('').length < text.length ? `${parts.join('')}…` : text;
  } catch {
    return `${[...text].slice(0, max - 1).join('')}…`;
  }
}

// Repeat count is an integer in [1, 10] everywhere (backend StrictInt).
export function clampRepeat(value) {
  const n = Math.trunc(Number(value));
  return Number.isFinite(n) ? Math.max(1, Math.min(10, n)) : 1;
}

export function asRecord(value) {
  return value && typeof value === 'object' && !Array.isArray(value) ? value : null;
}

export function asRecordArray(value) {
  return Array.isArray(value) ? value.filter((v) => asRecord(v)) : [];
}

// One-line summaries for pasting into chats, tickets and commit messages.
export function agentOneLiner(agent) {
  const stats = agentStats(agent || {});
  const bits = [
    `Agent "${oneLine(agent?.name || `Agent ${agent?.id ?? '?'}`)}"`,
    [agent?.model, agent?.provider].filter(Boolean).map(oneLine).join(' / ') || null,
    stats.reliability !== null && stats.reliability !== undefined
      ? `reliability ${pct(stats.reliability)}` : null,
    stats.total !== null && stats.total !== undefined
      ? `${stats.verified ?? '—'}/${stats.total} claims verified` : null,
    stats.passAtK !== null && stats.passAtK !== undefined ? `pass@k ${pct(stats.passAtK)}` : null,
    stats.passPowK !== null && stats.passPowK !== undefined ? `pass^k ${pct(stats.passPowK)}` : null,
  ].filter(Boolean);
  return `${bits.join(' · ')} — Agent Verification Engine`;
}

export function claimOneLiner(claim, agentName, latest) {
  const bits = [
    `Claim "${oneLine(claim?.title || `Claim ${claim?.id ?? '?'}`)}"`,
    agentName ? `by ${oneLine(agentName)}` : null,
    claim?.claim_type ? titleCase(claim.claim_type) : null,
    claim?.confirmed ? 'confirmed' : 'unconfirmed',
    latest
      ? `latest verdict: ${latest.verdict ? verdictLabel(latest.verdict) : titleCase(latest.status || 'pending')}${
        latest.score !== null && latest.score !== undefined ? ` (score ${pct(latest.score)})` : ''}`
      : 'not verified yet',
  ].filter(Boolean);
  return `${bits.join(' · ')} — Agent Verification Engine`;
}

export function verificationOneLiner(verification, claim) {
  const v = verification || {};
  const bits = [
    `Verification ${v.id ?? '?'}`,
    claim?.title ? `of "${oneLine(claim.title)}"` : (v.claim_id !== undefined && v.claim_id !== null ? `of claim ${v.claim_id}` : null),
    v.verdict ? verdictLabel(v.verdict) : titleCase(v.status || 'pending'),
    v.score !== null && v.score !== undefined ? `score ${pct(v.score)}` : null,
    v.pass_at_k !== null && v.pass_at_k !== undefined ? `pass@k ${pct(v.pass_at_k)}` : null,
    v.pass_pow_k !== null && v.pass_pow_k !== undefined ? `pass^k ${pct(v.pass_pow_k)}` : null,
    v.created_at ? fmtDate(v.created_at) : null,
  ].filter(Boolean);
  return `${bits.join(' · ')} — AI is the worker, never the judge.`;
}

// Create/duplicate responses may wrap the record ({claim, duplicate_of})
// or return it flat with duplicate_of on the record itself.
export function unwrapCreated(response, key) {
  const record = (response && typeof response === 'object' && response[key]
    && typeof response[key] === 'object') ? response[key] : response;
  const duplicateOf = response?.duplicate_of ?? record?.duplicate_of ?? null;
  return { record, duplicateOf };
}

export function isCancellable(verification) {
  return isRunning(verification);
}

export function isRetryable(verification) {
  return Boolean(verification) && !isRunning(verification);
}

// Import payload normalisation. A claim export is one bundle
// ({format, agent, claim}); a whole-database export is
// {format, agents, bundles: [...], benchmark} (older exports may omit
// agents/benchmark, and bundles may arrive under claims/items).
// Accept any of those shapes (or a bare array of bundles) in both
// import UIs.
export function claimImportBundles(parsed) {
  if (Array.isArray(parsed)) return parsed;
  if (parsed && typeof parsed === 'object') {
    for (const key of ['bundles', 'claims', 'items']) {
      if (Array.isArray(parsed[key])) return parsed[key];
    }
    return [parsed];
  }
  throw new Error('Import file must be a claim bundle, a full export, or an array of bundles.');
}

// Whole-database import payload for one batch of bundles. The export's
// own top-level fields (format, agents, benchmark, ...) are preserved
// so nothing the export carried is dropped on the way back in; pass
// includeMetadata=false for later batches so agents/benchmark are not
// re-imported once per batch.
// Run a bulk endpoint over ids in sequential chunks of at most `size`
// (the backend caps bulk requests at 500 ids, while list pages can hold
// 1000 selected rows). A failed chunk does not stop the rest; failures
// are aggregated so the caller can report partial success honestly
// instead of claiming the whole batch worked or failed.
export async function runChunked(ids, fn, size = 500) {
  const results = [];
  const failures = [];
  for (let start = 0; start < ids.length; start += size) {
    const chunk = ids.slice(start, start + size);
    try {
      // eslint-disable-next-line no-await-in-loop
      results.push({ ids: chunk, result: await fn(chunk) });
    } catch (error) {
      failures.push({ ids: chunk, error });
    }
  }
  return { results, failures };
}

export function importAllPayload(parsed, bundles, includeMetadata = true) {
  const batch = bundles ?? claimImportBundles(parsed);
  if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
    if (!includeMetadata) return { format: parsed.format, bundles: batch };
    const { bundles: _b, claims: _c, items: _i, ...metadata } = parsed;
    return { ...metadata, bundles: batch };
  }
  return { bundles: batch };
}
