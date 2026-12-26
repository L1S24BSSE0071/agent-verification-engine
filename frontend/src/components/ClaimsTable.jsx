import { useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { api, downloadJson } from '../api.js';
import { usePagedList } from '../hooks.js';
import {
  claimAgentName, claimOneLiner, fmtDate, runChunked, titleCase, truncateText, unwrapCreated,
} from '../lib.js';
import {
  ConfirmButton, CopyButton, DuplicateWarning, EmptyState, ErrorBox, ListToolbar,
  Pagination, StatusBadge,
} from './ui.jsx';

const SORTERS = {
  newest: (a, b) => new Date(b.created_at || 0) - new Date(a.created_at || 0),
  oldest: (a, b) => new Date(a.created_at || 0) - new Date(b.created_at || 0),
  title: (a, b) => String(a.title || '').localeCompare(String(b.title || '')),
  status: (a, b) => String(a.status || '').localeCompare(String(b.status || '')),
  type: (a, b) => String(a.claim_type || '').localeCompare(String(b.claim_type || '')),
};

const SORT_OPTIONS = [
  { value: 'newest', label: 'Newest first' },
  { value: 'oldest', label: 'Oldest first' },
  { value: 'title', label: 'Title A–Z' },
  { value: 'status', label: 'Status A–Z' },
  { value: 'type', label: 'Type A–Z' },
];

// Claims table with row selection and bulk actions (verify-all for the
// selected agent scope, bulk-delete), per-row duplicate/export/copy, and
// optional search/sort/pagination controls. Used on /claims (sort+page;
// search/filters live on the page) and agent detail (full controls).
export default function ClaimsTable({
  claims, agentsById, showAgent = true, onChanged,
  emptyTitle = 'No claims yet', emptyAction, controls = 'sort-page', idPrefix = 'claims',
}) {
  const navigate = useNavigate();
  const [selected, setSelected] = useState(() => new Set());
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const [notice, setNotice] = useState(null);
  const [duplicateWarning, setDuplicateWarning] = useState(null);

  const list = usePagedList(claims, {
    sorters: SORTERS,
    defaultSort: 'newest',
    getSearchText: controls === 'full'
      ? (c) => [c.id, c.title, c.claimed_outcome, c.task_description, c.claim_type, c.status,
        claimAgentName(c, agentsById)].filter(Boolean).join(' ')
      : null,
  });
  const safeClaims = (Array.isArray(claims) ? claims : [])
    .filter((c) => c && typeof c === 'object' && c.id !== undefined && c.id !== null);
  const pageClaims = controls === 'none' ? safeClaims : list.paged;

  // Prune the selection to claims that still exist after a reload /
  // filter change, so counts and bulk actions never include ghosts.
  useEffect(() => {
    setSelected((prev) => {
      const present = new Set(safeClaims.map((c) => String(c.id)));
      const next = new Set([...prev].filter((id) => present.has(id)));
      return next.size === prev.size ? prev : next;
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [claims]);
  const allSelected = pageClaims.length > 0 && pageClaims.every((c) => selected.has(String(c.id)));
  const someSelected = pageClaims.some((c) => selected.has(String(c.id)));

  function toggle(id) {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(String(id))) next.delete(String(id));
      else next.add(String(id));
      return next;
    });
  }

  function toggleAll() {
    setSelected((prev) => {
      const next = new Set(prev);
      if (allSelected) pageClaims.forEach((c) => next.delete(String(c.id)));
      else pageClaims.forEach((c) => next.add(String(c.id)));
      return next;
    });
  }

  async function duplicate(claim) {
    setBusy(true); setError(null); setNotice(null); setDuplicateWarning(null);
    try {
      const response = await api.duplicateClaim(claim.id);
      const { record, duplicateOf } = unwrapCreated(response, 'claim');
      if (duplicateOf !== null && duplicateOf !== undefined) {
        setDuplicateWarning({ duplicateOf, createdId: record?.id });
      }
      onChanged?.();
      if (record?.id !== undefined && record?.id !== null && duplicateOf == null) {
        navigate(`/claims/${record.id}`);
      } else if (record?.id !== undefined && record?.id !== null) {
        setNotice(`Claim duplicated as claim ${record.id}.`);
      } else {
        setNotice('Claim duplicated.');
      }
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  }

  async function exportClaim(claim) {
    setBusy(true); setError(null); setNotice(null);
    try {
      downloadJson(await api.exportClaim(claim.id), `claim-${claim.id}-export.json`);
      setNotice(`Claim ${claim.id} exported (bundle includes its verification history).`);
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  }

  async function bulkDelete() {
    setBusy(true); setError(null); setNotice(null);
    try {
      // Preserve the id type the backend issued (number vs string).
      const ids = safeClaims.filter((c) => selected.has(String(c.id))).map((c) => c.id);
      // The backend caps bulk requests at 500 ids but a page can hold
      // 1000 selected rows: send sequential chunks and aggregate, so a
      // large selection neither fails wholesale nor half-succeeds
      // silently.
      const { results, failures } = await runChunked(ids, (chunk) => api.bulkDeleteClaims(chunk));
      let deleted = 0;
      let missing = 0;
      results.forEach(({ ids: chunkIds, result }) => {
        deleted += result?.deleted_count ?? chunkIds.length;
        missing += Array.isArray(result?.missing) ? result.missing.length : 0;
      });
      if (deleted > 0 || missing > 0) onChanged?.();
      if (failures.length) {
        const failedCount = failures.reduce((sum, f) => sum + f.ids.length, 0);
        // Keep the selection: the reload prunes claims that were
        // actually deleted, leaving the failed ones selected to retry.
        setError(new Error(
          `Deleted ${deleted} of ${ids.length} claims; ${failedCount} could not be deleted `
          + `(${failures.length} batch${failures.length === 1 ? '' : 'es'} failed: `
          + `${failures.map((f) => f.error.message).join('; ')}). `
          + 'The remaining claims stay selected so you can retry.'));
      } else {
        setSelected(new Set());
        setNotice(`Deleted ${deleted} claim${deleted === 1 ? '' : 's'}${missing ? ` (${missing} already gone)` : ''}.`);
      }
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  }

  async function verifySelectedAgents() {
    // The contract's bulk endpoint verifies by agent (or everything), not by
    // claim id list, so run it once per distinct agent in the selection.
    setBusy(true); setError(null); setNotice(null);
    try {
      const agentIds = [...new Set(
        safeClaims.filter((c) => selected.has(String(c.id))).map((c) => c.agent_id).filter((v) => v !== undefined && v !== null),
      )];
      if (!agentIds.length) throw new Error('Selected claims have no agent to verify against.');
let queued = 0;
      let skipped = 0;
      let truncated = false;
      for (const agent_id of agentIds) {
        // eslint-disable-next-line no-await-in-loop
        const result = await api.verifyAll({ agent_id, repeat: 1 });
        queued += result?.count ?? 0;
        skipped += Array.isArray(result?.skipped_unconfirmed) ? result.skipped_unconfirmed.length : 0;
        truncated = truncated || Boolean(result?.truncated);
      }
      setNotice(
        `Verification queued for ${queued} claim${queued === 1 ? '' : 's'} `
        + `of ${agentIds.length} agent${agentIds.length === 1 ? '' : 's'}`
        + `${skipped ? `; ${skipped} unconfirmed claim${skipped === 1 ? '' : 's'} skipped (confirm them first)` : ''}`
        + `${truncated ? '; capped at the first 100 matching claims per agent' : ''}.`);
      onChanged?.();
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  }

  if (!safeClaims.length) {
    return <EmptyState title={emptyTitle} action={emptyAction}>Claims submitted for verification will appear here.</EmptyState>;
  }

  return (
    <>
      <ErrorBox error={error} title="Claim action failed" />
      {notice && <div className="alert alert-success" role="status">{notice}</div>}
      {duplicateWarning && (
        <DuplicateWarning duplicateOf={duplicateWarning.duplicateOf}
          createdId={duplicateWarning.createdId} kind="claim" />
      )}
      {controls !== 'none' && (
        <ListToolbar
          idPrefix={idPrefix}
          search={controls === 'full' ? list.query : undefined}
          onSearch={controls === 'full' ? list.setQuery : undefined}
          searchLabel="Search claims"
          searchPlaceholder="Title, outcome, type, status…"
          sort={list.sort} onSort={list.setSort} sortOptions={SORT_OPTIONS}
          pageSize={list.pageSize} onPageSize={list.setPageSize}
          total={list.total}
        />
      )}
      {selected.size > 0 && (
        <div className="alert alert-info" role="status">
          <strong>{selected.size} selected.</strong>
          <span className="btn-row">
            <button type="button" className="btn btn-small btn-primary" disabled={busy} onClick={verifySelectedAgents}>
              Verify all claims for selected agents
            </button>
            <ConfirmButton className="btn btn-small btn-danger" disabled={busy}
              confirmLabel={`Delete ${selected.size} claims?`} onConfirm={bulkDelete}>
              Bulk delete
            </ConfirmButton>
            <button type="button" className="btn btn-small btn-ghost"
              aria-label="Clear claim selection" onClick={() => setSelected(new Set())}>
              Clear selection
            </button>
          </span>
        </div>
      )}
      {pageClaims.length === 0 ? (
        <EmptyState title="No claims match that search">
          Try a different search term.
        </EmptyState>
      ) : (
      <div className="table-wrap" tabIndex={0} role="region"
        aria-label="Claims table (scrollable)">
        <table>
          <thead>
            <tr>
              <th scope="col">
                <label className="checkbox-cell">
                  <input type="checkbox" checked={allSelected} onChange={toggleAll}
                    ref={(el) => { if (el) el.indeterminate = someSelected && !allSelected; }}
                    aria-label="Select all claims on this page" />
                  <span className="visually-hidden">Select all claims on this page</span>
                </label>
              </th>
              <th scope="col">Claim</th>
              {showAgent && <th scope="col">Agent</th>}
              <th scope="col">Type</th>
              <th scope="col">Status</th>
              <th scope="col">Submitted</th>
              <th scope="col"><span className="muted">Actions</span></th>
            </tr>
          </thead>
          <tbody>
            {pageClaims.map((claim) => (
              <tr key={claim.id}>
                <td>
                  <label className="checkbox-cell">
                    <input type="checkbox" checked={selected.has(String(claim.id))}
                      onChange={() => toggle(claim.id)}
                      aria-label={`Select claim ${claim.title || claim.id}`} />
                    <span className="visually-hidden">Select claim {claim.title || claim.id}</span>
                  </label>
                </td>
                <td>
                  <Link to={`/claims/${claim.id}`}><strong><bdi>{truncateText(claim.title || `Claim ${claim.id}`, 160)}</bdi></strong></Link>
                  {claim.claimed_outcome && (
                    <div className="muted small" title={String(claim.claimed_outcome)}>
                      <bdi>{truncateText(claim.claimed_outcome, 160)}</bdi>
                    </div>
                  )}
                  {claim.criteria_count !== undefined && claim.criteria_count !== null && (
                    <div className="muted small">
                      {claim.criteria_count} criteria
                      {claim.verification_count ? ` · ${claim.verification_count} verification${claim.verification_count === 1 ? '' : 's'}` : ''}
                      {claim.confirmed ? ' · confirmed' : ' · unconfirmed'}
                    </div>
                  )}
                </td>
                {showAgent && <td><bdi>{claimAgentName(claim, agentsById)}</bdi></td>}
                <td><span className="badge badge-kind">{claim.claim_type || 'mixed'}</span></td>
                <td>
                  {claim.status
                    ? <StatusBadge status={claim.status} />
                    : <span className="muted">{claim.confirmed ? 'Confirmed' : 'Unconfirmed'}</span>}
                </td>
                <td className="nowrap muted">{fmtDate(claim.created_at)}</td>
                <td>
                  <span className="btn-row">
                    <button type="button" className="btn btn-small btn-ghost" disabled={busy}
                      aria-label={`Duplicate claim ${claim.title || claim.id}`}
                      onClick={() => duplicate(claim)}>
                      Duplicate
                    </button>
                    <button type="button" className="btn btn-small btn-ghost" disabled={busy}
                      aria-label={`Export claim ${claim.title || claim.id} as JSON`}
                      onClick={() => exportClaim(claim)}>
                      Export
                    </button>
                    <CopyButton
                      text={claimOneLiner(claim, showAgent ? claimAgentName(claim, agentsById) : null)}
                      ariaLabel={`Copy one-line summary of claim ${claim.title || claim.id}`}>
                      Copy summary
                    </CopyButton>
                  </span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      )}
      {controls !== 'none' && (
        <Pagination page={list.page} pageCount={list.pageCount} total={list.total}
          pageSize={list.pageSize} onPage={list.setPage} label="Claims pages" />
      )}
      <p className="muted small" style={{ marginTop: '0.6rem' }}>
        {titleCase('tip')}: open a claim to set repeat count, Docker sandboxing, and private-target access before verifying.
      </p>
    </>
  );
}
