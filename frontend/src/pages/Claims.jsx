import { useEffect, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { api, downloadJson, isTruncatedList, LIST_LIMIT } from '../api.js';
import { useAsync } from '../hooks.js';
import { CLAIM_TYPES, claimImportBundles, titleCase } from '../lib.js';
import ClaimsTable from '../components/ClaimsTable.jsx';
import { ErrorBox, ImportFileButton, Loading, TruncationNote } from '../components/ui.jsx';

export default function Claims() {
  const [params, setParams] = useSearchParams();
  const [search, setSearch] = useState(params.get('search') || '');
  const [debounced, setDebounced] = useState(search);
  const VALID_STATUSES = ['', 'pending', 'queued', 'running', 'failed', 'cancelled',
    'verified', 'partially_verified', 'refuted', 'inconclusive'];
  const rawStatus = params.get('status') || '';
  const status = VALID_STATUSES.includes(rawStatus) ? rawStatus : '';
  const agentId = params.get('agent_id') || '';
  const [typeFilter, setTypeFilter] = useState('');
  const [confirmedFilter, setConfirmedFilter] = useState('');
  const [actionError, setActionError] = useState(null);
  const [notice, setNotice] = useState(null);
  const [exporting, setExporting] = useState(false);

  useEffect(() => {
    const id = setTimeout(() => setDebounced(search.trim()), 350);
    return () => clearTimeout(id);
  }, [search]);

  // Keep ?search= in sync with the box (shareable/back-button safe),
  // and follow external param changes (e.g. a pasted link).
  useEffect(() => {
    const paramSearch = params.get('search') || '';
    if (paramSearch !== search && document.activeElement?.id !== 'claim-search') {
      setSearch(paramSearch);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [params]);
  useEffect(() => {
    if ((params.get('search') || '') === debounced) return;
    const next = new URLSearchParams(params);
    if (debounced) next.set('search', debounced); else next.delete('search');
    setParams(next, { replace: true });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [debounced]);

  // An invalid ?status= would render a blank select and filter to
  // nothing server-side; drop it from the URL, but say so instead of
  // silently rewriting the link the user followed.
  const [linkNotice, setLinkNotice] = useState('');
  useEffect(() => {
    if (rawStatus && !status) {
      setLinkNotice(`The link specified an unknown status filter (“${rawStatus}”), so it was ignored.`);
      updateParam('status', '');
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [rawStatus, status]);

  const { data, error, loading, reload } = useAsync(
    async (signal) => {
      const [claims, agentsResult] = await Promise.all([
        api.listClaims({ agent_id: agentId || undefined, status: status || undefined, search: debounced || undefined }, signal),
        api.listAgents(signal)
          .then((agents) => ({ agents, error: null }))
          .catch((e) => {
            if (e.name === 'AbortError') throw e;
            return { agents: [], error: e };
          }),
      ]);
      return { claims, agents: agentsResult.agents, agentsError: agentsResult.error };
    },
    [agentId, status, debounced],
  );

  function updateParam(key, value) {
    const next = new URLSearchParams(params);
    if (value) next.set(key, value); else next.delete(key);
    setParams(next, { replace: true });
  }

  const agentsById = new Map((data?.agents || []).map((a) => [String(a.id), a]));
  // Unknown filter id (stale link): keep it applied and say so, rather
  // than silently resetting to "all agents" and showing a different
  // list than the link promised. Only claim "unknown" when the agent
  // list actually loaded.
  const agentKnown = !agentId || agentsById.has(String(agentId));
  const agentUnknown = Boolean(data && agentId && !agentKnown && !data.agentsError);
  const visibleClaims = (data?.claims || []).filter((c) => (
    (!typeFilter || c.claim_type === typeFilter)
    && (!confirmedFilter || String(Boolean(c.confirmed)) === confirmedFilter)
  ));
  const hasFilters = Boolean(debounced || status || agentId || typeFilter || confirmedFilter);

  function clearFilters() {
    setSearch('');
    setTypeFilter('');
    setConfirmedFilter('');
    setParams(new URLSearchParams(), { replace: true });
  }

  async function exportAll() {
    setExporting(true);
    setActionError(null);
    setNotice(null);
    try {
      downloadJson(await api.exportAll(), 'agent-verification-engine-export.json');
      setNotice('Export downloaded — the whole-database export includes agents, every claim bundle with its verification history, and benchmark results.');
    } catch (err) {
      setActionError(err);
    } finally {
      setExporting(false);
    }
  }

  return (
    <>
      <div className="page-head">
        <div className="grow">
          <p className="eyebrow">Outcomes under review</p>
          <h1>Claims</h1>
          <p>Everything agents say they did, waiting for — or carrying — an evidence-based verdict.
            Import accepts JSON export files up to 64 MB and imports them in batches;
            export includes agents, claims with verification history, and benchmark results.</p>
        </div>
        <span className="btn-row">
          <ImportFileButton
            ariaLabel="Import claims from a JSON file"
            onError={setActionError}
            onImport={async (parsed, _file, control) => {
              setActionError(null);
              setNotice(null);
              const bundles = claimImportBundles(parsed);
              // Files up to 64 MB; claims import one batch (request)
              // at a time with progress/cancel between them, so large
              // exports are handled without one giant request.
              let imported = 0;
              try {
                for (const bundle of bundles) {
                  if (control?.cancelled()) {
                    reload();
                    setNotice(`Import cancelled after ${imported} of ${bundles.length} claims. Imported claims (with their verification history) were kept.`);
                    return;
                  }
                  control?.setProgress(`Importing ${imported + 1} of ${bundles.length}…`);
                  // eslint-disable-next-line no-await-in-loop
                  await api.importClaims(bundle);
                  imported += 1;
                }
              } catch (err) {
                reload();
                throw new Error(
                  `Imported ${imported} of ${bundles.length} claims, then failed: ${err.message}`,
                );
              }
              setNotice(`Imported ${imported} claim${imported === 1 ? '' : 's'} (verification history restored where present).`);
              reload();
            }}>
            Import claims (.json)
          </ImportFileButton>
          <button type="button" className="btn btn-ghost" disabled={exporting}
            aria-label="Export all data as JSON" onClick={exportAll}>
            {exporting ? 'Preparing…' : 'Export all (.json)'}
          </button>
          <Link className="btn btn-primary" to="/submit">Submit a claim</Link>
        </span>
      </div>

      <ErrorBox error={actionError} title="Import/export failed" />
      {notice && <div className="alert alert-success" role="status">{notice}</div>}
      {linkNotice && <div className="alert alert-warn" role="status">{linkNotice}</div>}
      {agentUnknown && (
        <div className="alert alert-warn" role="alert">
          This link filters by agent {agentId}, which does not exist (it may have
          been deleted), so the list below is empty. The filter has not been
          changed for you.
          <button type="button" className="btn btn-small btn-ghost"
            onClick={() => updateParam('agent_id', '')}>
            Clear agent filter
          </button>
        </div>
      )}
      {data?.agentsError && (
        <div className="alert alert-warn" role="alert">
          The agent list could not be loaded ({data.agentsError.message}), so agent
          names and the agent filter may be incomplete.
          <button type="button" className="btn btn-small btn-ghost" onClick={reload}>Retry</button>
        </div>
      )}

      <div className="toolbar" role="search">
        <div className="field">
          <label htmlFor="claim-search">Search</label>
          <input id="claim-search" type="search" dir="auto" value={search} placeholder="Title or outcome…"
            data-search-input="true" aria-label="Search claims"
            onChange={(e) => setSearch(e.target.value)} />
        </div>
        <div className="field narrow">
          <label htmlFor="claim-status">Status</label>
          <select id="claim-status" value={status} aria-label="Filter claims by status" onChange={(e) => updateParam('status', e.target.value)}>
            <option value="">Any status</option>
            <option value="pending">Pending</option>
            <option value="queued">Queued</option>
            <option value="running">Running</option>
            <option value="failed">Failed</option>
            <option value="cancelled">Cancelled</option>
            <option value="verified">Verified</option>
            <option value="partially_verified">Partially verified</option>
            <option value="refuted">Refuted</option>
            <option value="inconclusive">Inconclusive</option>
          </select>
        </div>
        <div className="field narrow">
          <label htmlFor="claim-type-filter">Type</label>
          <select id="claim-type-filter" value={typeFilter} aria-label="Filter claims by type"
            onChange={(e) => setTypeFilter(e.target.value)}>
            <option value="">Any type</option>
            {CLAIM_TYPES.map((t) => <option key={t} value={t}>{titleCase(t)}</option>)}
          </select>
        </div>
        <div className="field narrow">
          <label htmlFor="claim-confirmed-filter">Confirmed</label>
          <select id="claim-confirmed-filter" value={confirmedFilter}
            aria-label="Filter claims by confirmation"
            onChange={(e) => setConfirmedFilter(e.target.value)}>
            <option value="">Either</option>
            <option value="true">Confirmed</option>
            <option value="false">Unconfirmed</option>
          </select>
        </div>
        <div className="field narrow">
          <label htmlFor="claim-agent">Agent</label>
          <select id="claim-agent" value={agentId} aria-label="Filter claims by agent" onChange={(e) => updateParam('agent_id', e.target.value)}>
            <option value="">All agents</option>
            {agentId && !agentsById.has(String(agentId)) && (
              <option value={agentId}>{agentUnknown ? `Unknown agent ${agentId}` : `Agent ${agentId}`}</option>
            )}
            {(data?.agents || []).map((a) => (
              <option key={a.id} value={a.id}>{a.name || `Agent ${a.id}`}</option>
            ))}
          </select>
        </div>
        {hasFilters && (
          <button type="button" className="btn btn-ghost" onClick={clearFilters}
            aria-label="Clear all claim filters">
            Clear filters
          </button>
        )}
      </div>

      {loading && !data && <Loading label="Loading claims…" />}
      {error && data ? (
        <div className="alert alert-warn" role="alert">
          Refresh failed ({error.message}). Showing the last loaded claims.
          <button type="button" className="btn btn-small btn-ghost" onClick={reload}>Retry</button>
        </div>
      ) : (
        <ErrorBox error={error} onRetry={reload} title="Could not load claims" />
      )}
      {data && isTruncatedList(data.claims) && (
        <TruncationNote count={data.claims.length} limit={LIST_LIMIT} noun="matching claims" />
      )}
      {data && (
        <ClaimsTable
          claims={visibleClaims}
          agentsById={agentsById}
          onChanged={reload}
          controls="sort-page"
          idPrefix="claims"
          emptyTitle={hasFilters ? 'No claims match those filters' : 'No claims yet'}
          emptyAction={<Link className="btn btn-primary" to="/submit">Submit the first claim</Link>}
        />
      )}
    </>
  );
}
