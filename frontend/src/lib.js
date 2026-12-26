// Shared formatting / normalisation helpers. The backend contract fixes
// the verification shape precisely, but agent/claim/leaderboard/benchmark
// payloads are only sketched, so these helpers read fields defensively
// (nested stats or flat fields, 0..1 fractions or 0..100 percents).

export const VERDICTS = ['verified', 'partially_verified', 'refuted', 'inconclusive'];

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
  return String(value).replace(/[_-]+/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase());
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
  return `${Math.floor(ms / 60000)}m ${Math.round((ms % 60000) / 1000)}s`;
}

export function shortId(id) {
  if (id === null || id === undefined) return '—';
  const s = String(id);
  return s.length > 12 ? `${s.slice(0, 8)}…` : s;
}

// Agent stats may arrive nested ({stats: {...}}) per the contract's
// "Agent + stats" wording, or flattened onto the agent. Read both.
export function agentStats(agent) {
  const s = (agent && typeof agent.stats === 'object' && agent.stats) || {};
  const pick = (...keys) => {
    for (const k of keys) {
      if (s[k] !== undefined && s[k] !== null) return s[k];
      if (agent && agent[k] !== undefined && agent[k] !== null) return agent[k];
    }
    return null;
  };
  return {
    total: pick('total', 'total_claims', 'claims', 'verifications', 'total_verifications'),
    verified: pick('verified', 'verified_count', 'passed'),
    failed: pick('failed', 'failed_count', 'refuted'),
    reliability: pick('reliability', 'reliability_score', 'score'),
    passAtK: pick('pass_at_k', 'passAtK'),
    passPowK: pick('pass_pow_k', 'passPowK'),
  };
}

export function claimAgentId(claim) {
  return claim?.agent_id ?? claim?.agent?.id ?? null;
}

export function claimAgentName(claim, agentsById) {
  if (claim?.agent_name) return claim.agent_name;
  if (claim?.agent?.name) return claim.agent.name;
  const id = claimAgentId(claim);
  return (id && agentsById?.get(String(id))?.name) || (id ? `Agent ${shortId(id)}` : 'Unknown agent');
}

export function isRunning(verification) {
  return verification?.status === 'queued' || verification?.status === 'running';
}

export function parseJsonField(text, label) {
  const trimmed = (text || '').trim();
  if (!trimmed) return undefined;
  try {
    return JSON.parse(trimmed);
  } catch (err) {
    throw new Error(`${label} is not valid JSON: ${err.message}`);
  }
}

export function prettyJson(value) {
  if (value === null || value === undefined) return '';
  if (typeof value === 'string') return value;
  try { return JSON.stringify(value, null, 2); } catch { return String(value); }
}
