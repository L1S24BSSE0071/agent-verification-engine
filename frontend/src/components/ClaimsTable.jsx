import { useState } from 'react';
import { Link } from 'react-router-dom';
import { api } from '../api.js';
import { claimAgentName, fmtDate, titleCase } from '../lib.js';
import { ConfirmButton, EmptyState, ErrorBox, StatusBadge } from './ui.jsx';

// Claims table with row selection and bulk actions (verify-all for the
// selected agent scope, bulk-delete). Used on /claims and agent detail.
export default function ClaimsTable({ claims, agentsById, showAgent = true, onChanged, emptyTitle = 'No claims yet', emptyAction }) {
  const [selected, setSelected] = useState(() => new Set());
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const [notice, setNotice] = useState(null);

  const allSelected = claims.length > 0 && claims.every((c) => selected.has(String(c.id)));

  function toggle(id) {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(String(id))) next.delete(String(id));
      else next.add(String(id));
      return next;
    });
  }

  function toggleAll() {
    setSelected(allSelected ? new Set() : new Set(claims.map((c) => String(c.id))));
  }

  async function bulkDelete() {
    setBusy(true); setError(null); setNotice(null);
    try {
      // Preserve the id type the backend issued (number vs string).
      const ids = claims.filter((c) => selected.has(String(c.id))).map((c) => c.id);
      await api.bulkDeleteClaims(ids);
      setSelected(new Set());
      setNotice(`Deleted ${ids.length} claim${ids.length === 1 ? '' : 's'}.`);
      onChanged?.();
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
        claims.filter((c) => selected.has(String(c.id))).map((c) => c.agent_id).filter((v) => v !== undefined && v !== null),
      )];
      if (!agentIds.length) throw new Error('Selected claims have no agent to verify against.');
      for (const agent_id of agentIds) {
        // eslint-disable-next-line no-await-in-loop
        await api.verifyAll({ agent_id, repeat: 1 });
      }
      setNotice(`Verification queued for all claims of ${agentIds.length} agent${agentIds.length === 1 ? '' : 's'}.`);
      onChanged?.();
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  }

  if (!claims.length) {
    return <EmptyState title={emptyTitle} action={emptyAction}>Claims submitted for verification will appear here.</EmptyState>;
  }

  return (
    <>
      <ErrorBox error={error} title="Bulk action failed" />
      {notice && <div className="alert alert-success" role="status">{notice}</div>}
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
            <button type="button" className="btn btn-small btn-ghost" onClick={() => setSelected(new Set())}>
              Clear selection
            </button>
          </span>
        </div>
      )}
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th scope="col">
                <input type="checkbox" checked={allSelected} onChange={toggleAll}
                  aria-label="Select all claims" />
              </th>
              <th scope="col">Claim</th>
              {showAgent && <th scope="col">Agent</th>}
              <th scope="col">Type</th>
              <th scope="col">Status</th>
              <th scope="col">Submitted</th>
            </tr>
          </thead>
          <tbody>
            {claims.map((claim) => (
              <tr key={claim.id}>
                <td>
                  <input type="checkbox" checked={selected.has(String(claim.id))}
                    onChange={() => toggle(claim.id)}
                    aria-label={`Select claim ${claim.title || claim.id}`} />
                </td>
                <td>
                  <Link to={`/claims/${claim.id}`}><strong>{claim.title || `Claim ${claim.id}`}</strong></Link>
                  {claim.claimed_outcome && <div className="muted small">{claim.claimed_outcome}</div>}
                </td>
                {showAgent && <td>{claimAgentName(claim, agentsById)}</td>}
                <td><span className="badge badge-kind">{claim.claim_type || 'mixed'}</span></td>
                <td>
                  {claim.status
                    ? <StatusBadge status={claim.status} />
                    : <span className="muted">{claim.confirmed ? 'Confirmed' : 'Unconfirmed'}</span>}
                </td>
                <td className="nowrap muted">{fmtDate(claim.created_at)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p className="muted small" style={{ marginTop: '0.6rem' }}>
        {titleCase('tip')}: open a claim to set repeat count, Docker sandboxing, and private-target access before verifying.
      </p>
    </>
  );
}
