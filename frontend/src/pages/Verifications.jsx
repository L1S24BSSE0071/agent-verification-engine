import { useEffect, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { api, isTruncatedList, LIST_LIMIT } from '../api.js';
import { useAsync, usePolling } from '../hooks.js';
import { isRunning } from '../lib.js';
import VerificationsTable from '../components/VerificationsTable.jsx';
import { ErrorBox, Loading, TruncationNote } from '../components/ui.jsx';

export default function Verifications() {
  const [params, setParams] = useSearchParams();
  const agentId = params.get('agent_id') || '';
  const claimId = params.get('claim_id') || '';
  const [refreshTick, setRefreshTick] = useState(0);

  const { data, error, loading, reload } = useAsync(async (signal) => {
    const settle = (p) => p
      .then((v) => ({ v, error: null }))
      .catch((e) => {
        if (e.name === 'AbortError') throw e;
        return { v: [], error: e };
      });
    const [verifications, claims, agents] = await Promise.all([
      api.listVerifications({
        agent_id: agentId || undefined,
        claim_id: claimId || undefined,
      }, signal),
      settle(api.listClaims({}, signal)),
      settle(api.listAgents(signal)),
    ]);
    return {
      verifications,
      claims: claims.v,
      agents: agents.v,
      partialErrors: [
        claims.error && { label: 'claims', error: claims.error },
        agents.error && { label: 'agents', error: agents.error },
      ].filter(Boolean),
    };
  }, [agentId, claimId, refreshTick]);

  const anyRunning = (data?.verifications || []).some(isRunning);
  usePolling(anyRunning, reload, 4000);

  useEffect(() => { setRefreshTick(0); }, [agentId, claimId]);

  function updateParam(key, value) {
    const next = new URLSearchParams(params);
    if (value) next.set(key, value); else next.delete(key);
    setParams(next, { replace: true });
  }

  const claimsById = new Map((data?.claims || []).map((c) => [String(c.id), c]));
  const agentsById = new Map((data?.agents || []).map((a) => [String(a.id), a]));
  // Unknown filter ids (stale links): keep them applied and say so,
  // rather than silently resetting to "all" and showing a different
  // list than the link promised. Only claim "unknown" when the option
  // list actually loaded (a failed fetch is reported separately).
  const partialLabels = new Set((data?.partialErrors || []).map((r) => r.label));
  const agentUnknown = Boolean(data && agentId && !agentsById.has(String(agentId))
    && !partialLabels.has('agents'));
  const claimUnknown = Boolean(data && claimId && !claimsById.has(String(claimId))
    && !partialLabels.has('claims'));
  const runningCount = (data?.verifications || []).filter(isRunning).length;

  return (
    <>
      <div className="page-head">
        <div className="grow">
          <p className="eyebrow">Evidence runs</p>
          <h1>Verifications</h1>
          <p>
            Every check run against an agent&apos;s claim. Queued and running runs can be
            cancelled (including in bulk); finished runs can be retried.
            {runningCount > 0 ? ` ${runningCount} currently queued/running — this page refreshes automatically.` : ''}
          </p>
        </div>
        <span className="btn-row">
          <button type="button" className="btn btn-ghost" onClick={reload}
            aria-label="Refresh verifications list">
            Refresh
          </button>
          <Link className="btn btn-primary" to="/submit">Submit a claim</Link>
        </span>
      </div>

      <div className="toolbar" role="search">
        <div className="field narrow">
          <label htmlFor="verif-agent-filter">Agent</label>
          <select id="verif-agent-filter" value={agentId} aria-label="Filter verifications by agent"
            onChange={(e) => updateParam('agent_id', e.target.value)}>
            <option value="">All agents</option>
            {agentId && !agentsById.has(String(agentId)) && (
              <option value={agentId}>{agentUnknown ? `Unknown agent ${agentId}` : `Agent ${agentId}`}</option>
            )}
            {(data?.agents || []).map((a) => (
              <option key={a.id} value={a.id}>{a.name || `Agent ${a.id}`}</option>
            ))}
          </select>
        </div>
        <div className="field narrow">
          <label htmlFor="verif-claim-filter">Claim</label>
          <select id="verif-claim-filter" value={claimId} aria-label="Filter verifications by claim"
            onChange={(e) => updateParam('claim_id', e.target.value)}>
            <option value="">All claims</option>
            {claimId && !claimsById.has(String(claimId)) && (
              <option value={claimId}>{claimUnknown ? `Unknown claim ${claimId}` : `Claim ${claimId}`}</option>
            )}
            {(data?.claims || []).map((c) => (
              <option key={c.id} value={c.id}>{c.title || `Claim ${c.id}`}</option>
            ))}
          </select>
        </div>
        {(agentId || claimId) && (
          <button type="button" className="btn btn-ghost"
            aria-label="Clear agent and claim filters"
            onClick={() => setParams(new URLSearchParams(), { replace: true })}>
            Clear filters
          </button>
        )}
      </div>

      {(agentUnknown || claimUnknown) && (
        <div className="alert alert-warn" role="alert">
          This link filters by
          {agentUnknown ? ` agent ${agentId}` : ''}
          {agentUnknown && claimUnknown ? ' and' : ''}
          {claimUnknown ? ` claim ${claimId}` : ''}, which does not exist (it may
          have been deleted), so the list below is empty. The filter has not been
          changed for you.
          <button type="button" className="btn btn-small btn-ghost"
            onClick={() => setParams(new URLSearchParams(), { replace: true })}>
            Clear filters
          </button>
        </div>
      )}
      {data?.partialErrors?.length > 0 && (
        <div className="alert alert-warn" role="alert">
          Some data could not be loaded (
          {data.partialErrors.map((r) => `${r.label}: ${r.error.message}`).join('; ')}
          ), so names and filter options may be incomplete.
          <button type="button" className="btn btn-small btn-ghost" onClick={reload}>Retry</button>
        </div>
      )}
      {loading && !data && <Loading label="Loading verifications…" />}
      {error && data ? (
        <div className="alert alert-warn" role="alert">
          Refresh failed ({error.message}). Showing the last loaded verifications.
          <button type="button" className="btn btn-small btn-ghost" onClick={reload}>Retry</button>
        </div>
      ) : (
        <ErrorBox error={error} onRetry={reload} title="Could not load verifications" />
      )}
      {data && isTruncatedList(data.verifications) && (
        <TruncationNote count={data.verifications.length} limit={LIST_LIMIT} noun="matching verifications" />
      )}
      {data && (
        <VerificationsTable
          verifications={data.verifications}
          claimsById={claimsById}
          agentsById={agentsById}
          onChanged={reload}
          idPrefix="verifications"
          emptyTitle={agentId || claimId ? 'No verifications match those filters' : 'No verifications yet'}
          emptyAction={<Link className="btn btn-primary" to="/claims">Pick a claim to verify</Link>}
        />
      )}
    </>
  );
}
