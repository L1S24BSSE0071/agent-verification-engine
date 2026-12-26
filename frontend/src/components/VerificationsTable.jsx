import { useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { api } from '../api.js';
import { usePagedList } from '../hooks.js';
import {
  claimAgentName, clampRepeat, fmtDate, isCancellable, isRetryable, runChunked, shortId,
  verificationOneLiner,
} from '../lib.js';
import {
  ConfirmButton, CopyButton, EmptyState, ErrorBox, ListToolbar, Pagination, ScoreBar, VerdictBadge,
} from './ui.jsx';

const SORTERS = {
  newest: (a, b) => new Date(b.created_at || 0) - new Date(a.created_at || 0),
  oldest: (a, b) => new Date(a.created_at || 0) - new Date(b.created_at || 0),
  score_desc: (a, b) => (b.score ?? -1) - (a.score ?? -1),
  score_asc: (a, b) => (a.score ?? Infinity) - (b.score ?? Infinity),
  verdict: (a, b) => String(a.verdict || a.status || '').localeCompare(String(b.verdict || b.status || '')),
};

const SORT_OPTIONS = [
  { value: 'newest', label: 'Newest first' },
  { value: 'oldest', label: 'Oldest first' },
  { value: 'score_desc', label: 'Score: high to low' },
  { value: 'score_asc', label: 'Score: low to high' },
  { value: 'verdict', label: 'Verdict / status A–Z' },
];

// Verifications table with search/filter/sort/pagination, row selection,
// bulk-cancel, and per-row cancel/retry/copy. Used on /verifications and
// (compact) on claim/agent detail pages.
export default function VerificationsTable({
  verifications, claimsById, agentsById, showClaim = true, showAgent = true,
  controls = 'full', onChanged, emptyTitle = 'No verifications yet', emptyAction, idPrefix = 'verif',
}) {
  const navigate = useNavigate();
  const [selected, setSelected] = useState(() => new Set());
  const [statusFilter, setStatusFilter] = useState('');
  const [verdictFilter, setVerdictFilter] = useState('');
  const [busy, setBusy] = useState('');
  const [error, setError] = useState(null);
  const [notice, setNotice] = useState(null);

  const safeVerifications = (Array.isArray(verifications) ? verifications : [])
    .filter((v) => v && typeof v === 'object' && v.id !== undefined && v.id !== null);
  const statuses = [...new Set(safeVerifications.map((v) => v.status).filter((v) => typeof v === 'string' && v))];
  const verdicts = [...new Set(safeVerifications.map((v) => v.verdict).filter((v) => typeof v === 'string' && v))];
  const preFiltered = safeVerifications.filter((v) => (
    (!statusFilter || v.status === statusFilter)
    && (!verdictFilter || v.verdict === verdictFilter)
  ));

  const list = usePagedList(preFiltered, {
    sorters: SORTERS,
    defaultSort: 'newest',
    getSearchText: controls === 'full'
      ? (v) => [
        v.id, v.claim_id, v.agent_id, v.status, v.verdict,
        claimsById?.get(String(v.claim_id))?.title,
        claimAgentName(claimsById?.get(String(v.claim_id)) || v, agentsById),
      ].filter(Boolean).join(' ')
      : null,
  });

  const pageIds = list.paged.map((v) => String(v.id));
  const allPageSelected = pageIds.length > 0 && pageIds.every((id) => selected.has(id));
  const somePageSelected = pageIds.some((id) => selected.has(id));
  const selectedRows = safeVerifications.filter((v) => selected.has(String(v.id)));

  // Prune ghost selections after reloads/filter changes.
  useEffect(() => {
    setSelected((prev) => {
      const present = new Set(safeVerifications.map((v) => String(v.id)));
      const next = new Set([...prev].filter((id) => present.has(id)));
      return next.size === prev.size ? prev : next;
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [verifications]);
  const selectedCancellable = selectedRows.filter(isCancellable);

  function toggle(id) {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(String(id))) next.delete(String(id));
      else next.add(String(id));
      return next;
    });
  }

  function togglePage() {
    setSelected((prev) => {
      const next = new Set(prev);
      if (allPageSelected) pageIds.forEach((id) => next.delete(id));
      else pageIds.forEach((id) => next.add(id));
      return next;
    });
  }

  async function run(label, fn, successMessage) {
    setBusy(label); setError(null); setNotice(null);
    try {
      const result = await fn();
      if (successMessage) setNotice(successMessage);
      onChanged?.();
      return result;
    } catch (err) {
      setError(err);
      return null;
    } finally {
      setBusy('');
    }
  }

  async function bulkCancel() {
    const ids = selectedCancellable.map((v) => v.id);
    if (!ids.length) {
      setError(new Error('None of the selected verifications are queued or running, so there is nothing to cancel.'));
      return;
    }
    setBusy('bulk-cancel'); setError(null); setNotice(null);
    try {
      // Backend caps bulk requests at 500 ids; a page can hold 1000
      // selected rows. Sequential chunks, aggregated outcome.
      const { results, failures } = await runChunked(
        ids, (chunk) => api.bulkCancelVerifications(chunk));
      const outcomes = results.flatMap(({ result }) => (
        result?.results && typeof result.results === 'object'
          ? Object.values(result.results) : []));
      const succeededIds = ids.length - failures.reduce((sum, f) => sum + f.ids.length, 0);
      const acted = outcomes.length
        ? outcomes.filter((o) => o === 'cancelled' || o === 'cancelling').length
        : succeededIds;
      if (results.length) onChanged?.();
      if (failures.length) {
        const failedCount = failures.reduce((sum, f) => sum + f.ids.length, 0);
        setError(new Error(
          `Cancellation requested for ${acted} of ${ids.length} verifications; `
          + `${failedCount} could not be cancelled (${failures.length} `
          + `batch${failures.length === 1 ? '' : 'es'} failed: `
          + `${failures.map((f) => f.error.message).join('; ')}). `
          + 'The selection is kept so you can retry.'));
      } else {
        setNotice(`Cancellation requested for ${acted} `
          + `verification${ids.length === 1 ? '' : 's'}`
          + `${outcomes.length && acted < ids.length ? ` (${ids.length - acted} already finished or missing)` : ''}.`);
        setSelected(new Set());
      }
    } catch (err) {
      setError(err);
    } finally {
      setBusy('');
    }
  }

  async function retry(v) {
    const result = await run(`retry-${v.id}`, () => api.retryVerification(v.id, v.repeat ? { repeat: clampRepeat(v.repeat) } : {}),
      `Verification ${v.id} queued for retry.`);
    const newId = result?.id ?? result?.verification?.id;
    if (newId !== undefined && newId !== null && String(newId) !== String(v.id)) {
      navigate(`/verifications/${newId}`);
    }
  }

  if (!safeVerifications.length) {
    return (
      <EmptyState title={emptyTitle} action={emptyAction}>
        Verification runs will appear here with their evidence-based verdicts.
      </EmptyState>
    );
  }

  return (
    <>
      <ErrorBox error={error} title="Verification action failed" />
      {notice && <div className="alert alert-success" role="status">{notice}</div>}
      {controls !== 'none' && (
        <ListToolbar
          idPrefix={idPrefix}
          search={controls === 'full' ? list.query : undefined}
          onSearch={controls === 'full' ? list.setQuery : undefined}
          searchLabel="Search verifications"
          searchPlaceholder="Claim, agent, verdict, id…"
          sort={list.sort} onSort={list.setSort} sortOptions={SORT_OPTIONS}
          pageSize={list.pageSize} onPageSize={list.setPageSize}
          total={list.total}
        >
          <div className="field narrow">
            <label htmlFor={`${idPrefix}-status`}>Status</label>
            <select id={`${idPrefix}-status`} value={statusFilter} aria-label="Filter by status"
              onChange={(e) => { setStatusFilter(e.target.value); list.setPage(1); }}>
              <option value="">Any status</option>
              {statuses.map((s) => <option key={s} value={s}>{s}</option>)}
            </select>
          </div>
          <div className="field narrow">
            <label htmlFor={`${idPrefix}-verdict`}>Verdict</label>
            <select id={`${idPrefix}-verdict`} value={verdictFilter} aria-label="Filter by verdict"
              onChange={(e) => { setVerdictFilter(e.target.value); list.setPage(1); }}>
              <option value="">Any verdict</option>
              {verdicts.map((s) => <option key={s} value={s}>{s.replace(/_/g, ' ')}</option>)}
            </select>
          </div>
        </ListToolbar>
      )}
      {selected.size > 0 && (
        <div className="alert alert-info" role="status">
          <strong>{selected.size} selected</strong>
          <span>({selectedCancellable.length} queued/running and cancellable).</span>
          <span className="btn-row">
            <ConfirmButton className="btn btn-small btn-danger" disabled={busy === 'bulk-cancel' || !selectedCancellable.length}
              confirmLabel={`Cancel ${selectedCancellable.length} verification${selectedCancellable.length === 1 ? '' : 's'}?`}
              ariaLabel="Bulk cancel selected verifications"
              onConfirm={bulkCancel}>
              {busy === 'bulk-cancel' ? 'Cancelling…' : 'Bulk cancel'}
            </ConfirmButton>
            <button type="button" className="btn btn-small btn-ghost"
              aria-label="Clear verification selection"
              onClick={() => setSelected(new Set())}>
              Clear selection
            </button>
          </span>
        </div>
      )}
      {list.paged.length === 0 ? (
        <EmptyState title="No verifications match those filters">
          Try a different search, status or verdict filter.
        </EmptyState>
      ) : (
        <div className="table-wrap" tabIndex={0} role="region"
          aria-label="Verifications table (scrollable)">
          <table>
            <thead>
              <tr>
                <th scope="col">
                  <label className="checkbox-cell">
                    <input type="checkbox" checked={allPageSelected} onChange={togglePage}
                      ref={(el) => { if (el) el.indeterminate = somePageSelected && !allPageSelected; }}
                      aria-label="Select all verifications on this page" />
                    <span className="visually-hidden">Select all verifications on this page</span>
                  </label>
                </th>
                {showClaim && <th scope="col">Claim</th>}
                {showAgent && <th scope="col">Agent</th>}
                <th scope="col">Verdict</th>
                <th scope="col">Score</th>
                <th scope="col">Started</th>
                <th scope="col"><span className="muted">Actions</span></th>
              </tr>
            </thead>
            <tbody>
              {list.paged.map((v) => {
                const claim = claimsById?.get(String(v.claim_id ?? v.claim?.id))
                  || (v.claim && typeof v.claim === 'object' ? v.claim : null)
                  || (v.claim_title ? { id: v.claim_id, title: v.claim_title } : null);
                return (
                  <tr key={v.id}>
                    <td>
                      <label className="checkbox-cell">
                        <input type="checkbox" checked={selected.has(String(v.id))}
                          onChange={() => toggle(v.id)}
                          aria-label={`Select verification ${v.id}`} />
                        <span className="visually-hidden">Select verification {v.id}</span>
                      </label>
                    </td>
                    {showClaim && (
                      <td>
                        {claim
                          ? <Link to={`/claims/${claim.id}`}><bdi>{claim.title || `Claim ${shortId(claim.id)}`}</bdi></Link>
                          : <span className="mono">{shortId(v.claim_id)}</span>}
                        <div className="muted small">verification {shortId(v.id)}</div>
                      </td>
                    )}
                    {showAgent && <td><bdi>{claimAgentName(claim || v, agentsById)}</bdi></td>}
                    <td>
                      <Link to={`/verifications/${v.id}`} aria-label={`Open verification ${v.id}`}>
                        <VerdictBadge verdict={v.verdict} status={v.status} />
                      </Link>
                    </td>
                    <td><ScoreBar value={v.score} /></td>
                    <td className="nowrap muted">{fmtDate(v.created_at)}</td>
                    <td>
                      <span className="btn-row">
                        <Link className="btn btn-small btn-ghost" to={`/verifications/${v.id}`}
                          aria-label={`Open verification ${v.id} details`}>
                          Details
                        </Link>
                        {isCancellable(v) && (
                          <ConfirmButton className="btn btn-small btn-danger"
                            disabled={busy === `cancel-${v.id}`}
                            confirmLabel="Cancel this run?"
                            ariaLabel={`Cancel verification ${v.id}`}
                            onConfirm={() => run(`cancel-${v.id}`, () => api.cancelVerification(v.id),
                              `Cancellation requested for verification ${v.id}.`)}>
                            {busy === `cancel-${v.id}` ? 'Cancelling…' : 'Cancel'}
                          </ConfirmButton>
                        )}
                        {isRetryable(v) && (
                          <button type="button" className="btn btn-small btn-ghost"
                            disabled={busy === `retry-${v.id}`}
                            aria-label={`Retry verification ${v.id}`}
                            onClick={() => retry(v)}>
                            {busy === `retry-${v.id}` ? 'Queueing…' : 'Retry'}
                          </button>
                        )}
                        <CopyButton text={verificationOneLiner(v, claim)}
                          ariaLabel={`Copy one-line summary of verification ${v.id}`}>
                          Copy summary
                        </CopyButton>
                      </span>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      {controls !== 'none' && (
        <Pagination page={list.page} pageCount={list.pageCount} total={list.total}
          pageSize={list.pageSize} onPage={list.setPage} label="Verifications pages" />
      )}
    </>
  );
}
