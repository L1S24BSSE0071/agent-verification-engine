import { useEffect, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { api } from '../api.js';
import { useAsync } from '../hooks.js';
import ClaimsTable from '../components/ClaimsTable.jsx';
import { ErrorBox, Loading } from '../components/ui.jsx';

export default function Claims() {
  const [params, setParams] = useSearchParams();
  const [search, setSearch] = useState(params.get('search') || '');
  const [debounced, setDebounced] = useState(search);
  const status = params.get('status') || '';
  const agentId = params.get('agent_id') || '';

  useEffect(() => {
    const id = setTimeout(() => setDebounced(search.trim()), 350);
    return () => clearTimeout(id);
  }, [search]);

  const { data, error, loading, reload } = useAsync(
    async (signal) => {
      const [claims, agents] = await Promise.all([
        api.listClaims({ agent_id: agentId || undefined, status: status || undefined, search: debounced || undefined }, signal),
        api.listAgents(signal).catch(() => []),
      ]);
      return { claims, agents };
    },
    [agentId, status, debounced],
  );

  function updateParam(key, value) {
    const next = new URLSearchParams(params);
    if (value) next.set(key, value); else next.delete(key);
    setParams(next, { replace: true });
  }

  const agentsById = new Map((data?.agents || []).map((a) => [String(a.id), a]));

  return (
    <>
      <div className="page-head">
        <div className="grow">
          <p className="eyebrow">Outcomes under review</p>
          <h1>Claims</h1>
          <p>Everything agents say they did, waiting for — or carrying — an evidence-based verdict.</p>
        </div>
        <Link className="btn btn-primary" to="/submit">Submit a claim</Link>
      </div>

      <div className="toolbar" role="search">
        <div className="field">
          <label htmlFor="claim-search">Search</label>
          <input id="claim-search" type="search" value={search} placeholder="Title or outcome…"
            onChange={(e) => setSearch(e.target.value)} />
        </div>
        <div className="field narrow">
          <label htmlFor="claim-status">Status</label>
          <select id="claim-status" value={status} onChange={(e) => updateParam('status', e.target.value)}>
            <option value="">Any status</option>
            <option value="pending">Pending</option>
            <option value="confirmed">Confirmed</option>
            <option value="verified">Verified</option>
            <option value="partially_verified">Partially verified</option>
            <option value="refuted">Refuted</option>
            <option value="inconclusive">Inconclusive</option>
          </select>
        </div>
        <div className="field narrow">
          <label htmlFor="claim-agent">Agent</label>
          <select id="claim-agent" value={agentId} onChange={(e) => updateParam('agent_id', e.target.value)}>
            <option value="">All agents</option>
            {(data?.agents || []).map((a) => (
              <option key={a.id} value={a.id}>{a.name || `Agent ${a.id}`}</option>
            ))}
          </select>
        </div>
      </div>

      {loading && !data && <Loading label="Loading claims…" />}
      <ErrorBox error={error} onRetry={reload} title="Could not load claims" />
      {data && (
        <ClaimsTable
          claims={data.claims}
          agentsById={agentsById}
          onChanged={reload}
          emptyTitle={debounced || status || agentId ? 'No claims match those filters' : 'No claims yet'}
          emptyAction={<Link className="btn btn-primary" to="/submit">Submit the first claim</Link>}
        />
      )}
    </>
  );
}
