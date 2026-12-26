import { useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { api, downloadJson, isTruncatedList, LIST_LIMIT } from '../api.js';
import { useAsync, usePolling } from '../hooks.js';
import {
  asRecordArray, CLAIM_TYPES, claimAgentName, claimOneLiner, clampRepeat, fmtDate, fullJson,
  isRunning, parseJsonField, prettyJson, titleCase, truncateText, unwrapCreated,
} from '../lib.js';
import VerificationsTable from '../components/VerificationsTable.jsx';
import {
  ConfirmButton, CopyButton, DuplicateWarning, EmptyState, ErrorBox, Loading, Modal,
  StatusBadge, TruncationNote, VerdictBadge,
} from '../components/ui.jsx';

function EditClaimModal({ claim, onClose, onSaved }) {
  const [form, setForm] = useState({
    title: claim.title || '',
    task_description: claim.task_description || '',
    claimed_outcome: claim.claimed_outcome || '',
    claim_type: claim.claim_type || 'mixed',
    // Seed with the FULL JSON, never prettyJson: that prunes long
    // strings/arrays/objects for display, and saving the pruned text
    // back would silently destroy the pruned parts of the claim.
    criteriaText: fullJson(claim.criteria || []),
    artifactsText: fullJson(claim.artifacts || {}),
  });
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState(null);
  const [staleWarned, setStaleWarned] = useState(false);
  const set = (key) => (e) => setForm((f) => ({ ...f, [key]: e.target.value }));

  async function save(e) {
    e.preventDefault();
    if (!form.title.trim()) { setError(new Error('Give the claim a title.')); return; }
    setSaving(true);
    setError(null);
    try {
      const criteria = parseJsonField(form.criteriaText, 'Criteria') ?? [];
      if (!Array.isArray(criteria)) throw new Error('Criteria must be a JSON array.');
      if (criteria.length > 50) throw new Error(`Criteria are capped at 50 (you have ${criteria.length}).`);
      // Stale-edit guard on updated_at: warn once if the claim changed
      // since this dialog opened, instead of silently overwriting.
      if (!staleWarned && claim.updated_at) {
        const fresh = await api.getClaim(claim.id).catch(() => null);
        if (fresh?.updated_at && fresh.updated_at !== claim.updated_at) {
          setStaleWarned(true);
          throw new Error('This claim was changed elsewhere since you opened the editor. Review, then Save again to overwrite with your version.');
        }
      }
      const artifacts = parseJsonField(form.artifactsText, 'Artifacts') ?? {};
      if (typeof artifacts !== 'object' || Array.isArray(artifacts)) {
        throw new Error('Artifacts must be a JSON object.');
      }
      await api.updateClaim(claim.id, {
        title: form.title.trim(),
        task_description: form.task_description.trim(),
        claimed_outcome: form.claimed_outcome.trim(),
        claim_type: form.claim_type,
        criteria,
        artifacts,
      });
      onSaved();
      onClose();
    } catch (err) {
      setError(err);
    } finally {
      setSaving(false);
    }
  }

  return (
    <Modal title={`Edit claim: ${claim.title || claim.id}`} onClose={onClose} wide>
      <form onSubmit={save} noValidate>
        <div className="field">
          <label htmlFor="edit-claim-title">Title *</label>
          <input id="edit-claim-title" type="text" dir="auto" value={form.title} onChange={set('title')}
            data-autofocus="true" autoComplete="off" required maxLength={500}
            aria-label="Claim title" aria-invalid={Boolean(error) && !form.title.trim()}
            aria-describedby={error ? 'edit-claim-error' : undefined} />
        </div>
        <div className="field">
          <label htmlFor="edit-claim-type">Claim type</label>
          <select id="edit-claim-type" value={form.claim_type} onChange={set('claim_type')}
            aria-label="Claim type">
            {CLAIM_TYPES.map((t) => <option key={t} value={t}>{titleCase(t)}</option>)}
          </select>
        </div>
        <div className="field">
          <label htmlFor="edit-claim-task">Task description</label>
          <textarea id="edit-claim-task" dir="auto" value={form.task_description} maxLength={20000}
            onChange={set('task_description')} aria-label="Task description" />
        </div>
        <div className="field">
          <label htmlFor="edit-claim-outcome">Claimed outcome</label>
          <textarea id="edit-claim-outcome" dir="auto" value={form.claimed_outcome} maxLength={20000}
            onChange={set('claimed_outcome')} aria-label="Claimed outcome" />
        </div>
        <div className="field">
          <label htmlFor="edit-claim-criteria">Criteria (JSON array)</label>
          <textarea id="edit-claim-criteria" className="code" dir="ltr" rows={8} spellCheck={false}
            value={form.criteriaText} onChange={set('criteriaText')}
            aria-label="Claim criteria as JSON" />
        </div>
        <div className="field">
          <label htmlFor="edit-claim-artifacts">Artifacts (JSON object)</label>
          <textarea id="edit-claim-artifacts" className="code" dir="ltr" rows={8} spellCheck={false}
            value={form.artifactsText} onChange={set('artifactsText')}
            aria-label="Claim artifacts as JSON" />
          <p className="hint">
            Editing criteria or artifacts changes what future verifications check.
            Past verdicts stay as recorded — they were tied to the evidence at the time.
          </p>
        </div>
        <div id="edit-claim-error"><ErrorBox error={error} title="Could not save claim" /></div>
        <div className="btn-row" style={{ justifyContent: 'flex-end' }}>
          <button type="button" className="btn btn-ghost" onClick={onClose}
            aria-label="Cancel editing claim">
            Cancel
          </button>
          <button type="submit" className="btn btn-primary" disabled={saving}
            aria-label="Save claim changes">
            {saving ? 'Saving…' : 'Save changes'}
          </button>
        </div>
      </form>
    </Modal>
  );
}

export default function ClaimDetail() {
  const { id } = useParams();
  const navigate = useNavigate();
  const [repeat, setRepeat] = useState(1);
  const [useDocker, setUseDocker] = useState(false);
  const [allowPrivate, setAllowPrivate] = useState(false);
  const [busy, setBusy] = useState('');
  const [actionError, setActionError] = useState(null);
  const [notice, setNotice] = useState(null);
  const [editing, setEditing] = useState(false);
  const [duplicateWarning, setDuplicateWarning] = useState(null);

  const { data, error, loading, reload } = useAsync(async (signal) => {
    const claim = await api.getClaim(id, signal);
    // Secondary fetches: record failures instead of swallowing them to
    // [], which would masquerade as "no verifications / no agents".
    const settle = (label, p) => p
      .then((v) => ({ label, v, error: null }))
      .catch((e) => {
        if (e.name === 'AbortError') throw e;
        return { label, v: [], error: e };
      });
    const [verifications, agents] = await Promise.all([
      settle('verifications', api.listVerifications({ claim_id: id }, signal)),
      settle('agents', api.listAgents(signal)),
    ]);
    return {
      claim,
      verifications: verifications.v,
      agents: agents.v,
      partialErrors: [verifications, agents].filter((r) => r.error),
    };
  }, [id]);

  const anyRunning = (data?.verifications || []).some(isRunning);
  usePolling(anyRunning, reload, 3000);

  async function run(label, fn) {
    setBusy(label);
    setActionError(null);
    setNotice(null);
    try { await fn(); } catch (err) { setActionError(err); } finally { setBusy(''); }
  }

  async function verify() {
    await run('verify', async () => {
      const verification = await api.verifyClaim(id, {
        repeat: clampRepeat(repeat),
        use_docker: useDocker,
        allow_private_targets: allowPrivate,
      });
      if (verification?.id !== undefined && verification?.id !== null) {
        navigate(`/verifications/${verification.id}`);
      } else {
        setNotice('Verification queued. Refresh to follow its progress.');
        reload();
      }
    });
  }

  async function duplicate() {
    await run('duplicate', async () => {
      const response = await api.duplicateClaim(id);
      const { record, duplicateOf } = unwrapCreated(response, 'claim');
      if (duplicateOf !== null && duplicateOf !== undefined) {
        setDuplicateWarning({ duplicateOf, createdId: record?.id });
        setNotice(record?.id !== undefined && record?.id !== null
          ? `Claim duplicated as claim ${record.id}.`
          : 'Claim duplicated.');
        reload();
      } else if (record?.id !== undefined && record?.id !== null) {
        navigate(`/claims/${record.id}`);
      } else {
        setNotice('Claim duplicated.');
        reload();
      }
    });
  }

  if (loading && !data) return <Loading label="Loading claim…" />;
  if (error && !data && error.status === 404) {
    return (
      <EmptyState title="Claim not found"
        action={<Link className="btn btn-primary" to="/claims">All claims</Link>}>
        No claim with id {id} exists — it may have been deleted. Check the link,
        or pick a claim from the list.
      </EmptyState>
    );
  }
  if (error && !data) return <ErrorBox error={error} onRetry={reload} title="Could not load claim" />;
  if (!data?.claim) return <EmptyState title="Claim not found" action={<Link className="btn btn-primary" to="/claims">All claims</Link>} />;

  const { claim, verifications, agents } = data;
  const agentsById = new Map(agents.map((a) => [String(a.id), a]));
  const criteria = asRecordArray(claim.criteria);
  const sorted = [...verifications].sort(
    (a, b) => new Date(b.created_at || 0) - new Date(a.created_at || 0),
  );
  const latest = sorted[0];

  return (
    <>
      <p className="small"><Link to="/claims">← All claims</Link></p>
      <div className="page-head">
        <div className="grow">
          <p className="eyebrow">Claim · {titleCase(claim.claim_type || 'mixed')}</p>
          <h1 dir="auto"><bdi>{claim.title || `Claim ${claim.id}`}</bdi></h1>
          <p>
            By{' '}
            {claim.agent_id !== undefined && claim.agent_id !== null
              ? <Link to={`/agents/${claim.agent_id}`}><bdi>{claimAgentName(claim, agentsById)}</bdi></Link>
              : <bdi>{claimAgentName(claim, agentsById)}</bdi>}
            {claim.created_at ? ` · submitted ${fmtDate(claim.created_at)}` : ''}
            {' · '}{claim.confirmed ? 'confirmed as the agent’s assertion' : 'not yet confirmed'}
          </p>
          {claim.status && <p><StatusBadge status={claim.status} /></p>}
        </div>
        <div className="btn-row">
          {claim.confirmed ? (
            <button type="button" className="btn btn-ghost" disabled={busy === 'unconfirm'}
              aria-label="Unconfirm this claim"
              onClick={() => run('unconfirm', async () => {
                await api.unconfirmClaim(id);
                setNotice('Claim unconfirmed — it is no longer marked as the agent’s assertion.');
                reload();
              })}>
              {busy === 'unconfirm' ? 'Unconfirming…' : 'Unconfirm claim'}
            </button>
          ) : (
            <button type="button" className="btn btn-ghost" disabled={busy === 'confirm'}
              aria-label="Confirm this claim"
              onClick={() => run('confirm', async () => { await api.confirmClaim(id); reload(); })}>
              {busy === 'confirm' ? 'Confirming…' : 'Confirm claim'}
            </button>
          )}
          <button type="button" className="btn btn-ghost" aria-haspopup="dialog"
            aria-label={`Edit claim ${claim.title || claim.id}`}
            onClick={() => setEditing(true)}>
            Edit claim
          </button>
          <button type="button" className="btn btn-ghost" disabled={busy === 'duplicate'}
            aria-label={`Duplicate claim ${claim.title || claim.id}`}
            onClick={duplicate}>
            {busy === 'duplicate' ? 'Duplicating…' : 'Duplicate'}
          </button>
          <button type="button" className="btn btn-ghost" disabled={busy === 'export'}
            aria-label={`Export claim ${claim.title || claim.id} as JSON`}
            onClick={() => run('export', async () => {
              downloadJson(await api.exportClaim(id), `claim-${id}-export.json`);
              setNotice('Claim export downloaded (bundle includes its verification history).');
            })}>
            {busy === 'export' ? 'Preparing…' : 'Export (.json)'}
          </button>
          <CopyButton className="btn btn-ghost"
            text={claimOneLiner(claim, claimAgentName(claim, agentsById), latest)}
            ariaLabel={`Copy one-line summary of claim ${claim.title || claim.id}`}
            onError={setActionError}>
            Copy summary
          </CopyButton>
          <CopyButton className="btn btn-ghost"
            getText={async () => JSON.stringify(await api.exportClaim(id), null, 2)}
            ariaLabel={`Copy claim ${claim.title || claim.id} export JSON to clipboard`}
            onError={setActionError}>
            Copy export JSON
          </CopyButton>
          <button type="button" className="btn btn-ghost" disabled={busy === 'verify-all'}
            aria-label="Verify all claims by this agent"
            onClick={() => run('verify-all', async () => {
              const result = await api.verifyAll({ agent_id: claim.agent_id, repeat: clampRepeat(repeat) });
              const skipped = Array.isArray(result?.skipped_unconfirmed) ? result.skipped_unconfirmed.length : 0;
              setNotice(`Verification queued for ${result?.count ?? 0} of this agent’s claims`
                + `${skipped ? `; ${skipped} unconfirmed skipped (confirm them first)` : ''}`
                + `${result?.truncated ? `; capped at the first 100 of ${result.total_matching} matching claims` : ''}.`);
              reload();
            })}>
            {busy === 'verify-all' ? 'Queueing…' : 'Verify all agent claims'}
          </button>
          <ConfirmButton confirmLabel="Delete this claim?"
            ariaLabel={`Delete claim ${claim.title || claim.id}`}
            onConfirm={() => run('delete', async () => { await api.deleteClaim(id); navigate('/claims'); })}>
            Delete
          </ConfirmButton>
        </div>
      </div>

      <ErrorBox error={actionError} title="Action failed" />
      {error && data && (
        <div className="alert alert-warn" role="alert">
          Refresh failed ({error.message}). Showing the last loaded claim.
          <button type="button" className="btn btn-small btn-ghost" onClick={reload}>Retry</button>
        </div>
      )}
      {data.partialErrors?.length > 0 && (
        <div className="alert alert-warn" role="alert">
          Some data could not be loaded (
          {data.partialErrors.map((r) => `${r.label}: ${r.error.message}`).join('; ')}
          ). Sections below may look empty because of that failure, not because
          nothing exists.
          <button type="button" className="btn btn-small btn-ghost" onClick={reload}>Retry</button>
        </div>
      )}
      {isTruncatedList(verifications) && (
        <TruncationNote count={verifications.length} limit={LIST_LIMIT} noun="verifications for this claim" />
      )}
      {notice && <div className="alert alert-success" role="status">{notice}</div>}
      {duplicateWarning && (
        <DuplicateWarning duplicateOf={duplicateWarning.duplicateOf}
          createdId={duplicateWarning.createdId} kind="claim" />
      )}
      {!duplicateWarning && claim.duplicate_of !== null && claim.duplicate_of !== undefined && (
        <DuplicateWarning duplicateOf={claim.duplicate_of} createdId={claim.id} kind="claim" />
      )}
      {anyRunning && (
        <div className="alert alert-info" role="status">
          A verification is queued or running — this page refreshes automatically.
        </div>
      )}

      <div className="grid grid-main-side">
        <div>
          <section className="card" aria-labelledby="claim-body-h">
            <h2 id="claim-body-h">What was asked, what was claimed</h2>
            <dl className="kv" style={{ gridTemplateColumns: '1fr' }}>
              <div>
                <dt>Task description</dt>
                <dd className="pre-wrap" dir="auto" style={{ fontWeight: 400 }}>{claim.task_description || <span className="muted">Not recorded.</span>}</dd>
              </div>
              <div>
                <dt>Claimed outcome (the assertion under test)</dt>
                <dd className="pre-wrap" dir="auto" style={{ fontWeight: 400 }}>{claim.claimed_outcome || <span className="muted">Not recorded.</span>}</dd>
              </div>
              {latest && (
                <div>
                  <dt>Latest verdict</dt>
                  <dd><VerdictBadge verdict={latest.verdict} status={latest.status} />{' '}
                    <Link to={`/verifications/${latest.id}`}>open verification</Link></dd>
                </div>
              )}
            </dl>
          </section>

          <section className="card" aria-labelledby="criteria-h">
            <h2 id="criteria-h">Criteria ({criteria.length})</h2>
            {criteria.length === 0 ? (
              <EmptyState title="No criteria recorded">
                Without criteria there is nothing to check — verification would be inconclusive.
              </EmptyState>
            ) : (
              <div className="table-wrap" tabIndex={0} role="region"
                aria-label="Claim criteria table (scrollable)">
                <table>
                  <thead>
                    <tr><th scope="col">#</th><th scope="col">Check</th><th scope="col">Kind</th>
                      <th scope="col">Required</th><th scope="col">Config</th></tr>
                  </thead>
                  <tbody>
                    {criteria.map((c, i) => (
                      <tr key={c.id ?? i}>
                        <td>{i + 1}</td>
                        <td>{c.description || titleCase(c.kind)}</td>
                        <td><span className="badge badge-kind">{c.kind}</span></td>
                        <td>{c.required
                          ? <span className="badge badge-required">required</span>
                          : <span className="muted">optional</span>}</td>
                        <td>
                          <details className="evidence">
                            <summary>View config</summary>
                            <pre className="code-block" tabIndex={0} role="region"
                              aria-label={`Config JSON for criterion ${i + 1} (scrollable)`}>{prettyJson(c.config ?? {})}</pre>
                          </details>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          <section className="card" aria-labelledby="artifacts-h">
            <h2 id="artifacts-h">Artifacts</h2>
            {claim.artifacts && Object.keys(claim.artifacts).length ? (
              <details className="evidence" open>
                <summary>Evidence submitted with the claim</summary>
                <pre className="code-block" tabIndex={0} role="region"
                  aria-label="Claim artifacts JSON (scrollable)">{truncateText(prettyJson(claim.artifacts), 100000)}</pre>
              </details>
            ) : (
              <p className="muted">No artifacts were submitted with this claim.</p>
            )}
          </section>
        </div>

        <aside>
          <section className="card" aria-labelledby="verify-h">
            <h2 id="verify-h">Run verification</h2>
            <p className="muted small">
              Checks rerun against the artifacts in a confined sandbox. Repeat runs
              measure consistency: pass@k (at least one success) vs pass^k (every run succeeds).
            </p>
            <div className="field">
              <label htmlFor="verify-repeat">Repeat runs (k)</label>
              <input id="verify-repeat" type="number" min="1" max="10" step="1"
                value={repeat} aria-describedby="verify-repeat-hint"
                onChange={(e) => setRepeat(e.target.value)}
                onBlur={(e) => setRepeat(clampRepeat(e.target.value))} />
              <p className="hint" id="verify-repeat-hint">Integer 1–10. 1 is a single verdict; higher k exposes flaky or lucky passes.</p>
            </div>
            <div className="checkbox-field">
              <input id="verify-docker" type="checkbox" checked={useDocker}
                onChange={(e) => setUseDocker(e.target.checked)} />
              <label htmlFor="verify-docker">
                Use Docker sandbox
                <span className="hint">Isolate command/test execution in a container when available.</span>
              </label>
            </div>
            <div className="checkbox-field">
              <input id="verify-private" type="checkbox" checked={allowPrivate}
                onChange={(e) => setAllowPrivate(e.target.checked)} />
              <label htmlFor="verify-private">
                Allow private targets
                <span className="hint">
                  Permit HTTP checks against private/loopback addresses. Off by default
                  (SSRF protection) — enable only for services you own.
                </span>
              </label>
            </div>
            <button type="button" className="btn btn-primary" disabled={busy === 'verify'}
              aria-label="Verify this claim now"
              onClick={verify} style={{ width: '100%' }}>
              {busy === 'verify' ? 'Starting verification…' : 'Verify this claim'}
            </button>
          </section>

        </aside>
      </div>

      <section className="card" aria-labelledby="claim-verifs-h">
        <div className="btn-row" style={{ justifyContent: 'space-between' }}>
          <h2 id="claim-verifs-h" style={{ margin: 0 }}>Verifications ({sorted.length})</h2>
          <span className="btn-row">
            <Link className="btn btn-small btn-ghost"
              to={`/verifications?claim_id=${encodeURIComponent(claim.id)}`}
              aria-label="Open this claim’s verifications in the full list">
              View in verifications list
            </Link>
            <button type="button" className="btn btn-small btn-ghost" onClick={reload}
              aria-label="Refresh claim verifications">
              Refresh
            </button>
          </span>
        </div>
        <VerificationsTable
          verifications={verifications}
          claimsById={new Map([[String(claim.id), claim]])}
          agentsById={agentsById}
          showClaim={false}
          controls="full"
          idPrefix="claim-verif"
          onChanged={reload}
          emptyTitle="Not verified yet"
          emptyAction={null}
        />
      </section>

      {editing && (
        <EditClaimModal claim={claim} onClose={() => setEditing(false)} onSaved={reload} />
      )}
    </>
  );
}
