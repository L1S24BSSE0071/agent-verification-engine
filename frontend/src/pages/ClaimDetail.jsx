import { useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { api } from '../api.js';
import { useAsync, usePolling } from '../hooks.js';
import { claimAgentName, fmtDate, isRunning, pct, prettyJson, titleCase } from '../lib.js';
import {
  ConfirmButton, EmptyState, ErrorBox, Loading, ScoreBar, StatusBadge, VerdictBadge,
} from '../components/ui.jsx';

export default function ClaimDetail() {
  const { id } = useParams();
  const navigate = useNavigate();
  const [repeat, setRepeat] = useState(1);
  const [useDocker, setUseDocker] = useState(false);
  const [allowPrivate, setAllowPrivate] = useState(false);
  const [busy, setBusy] = useState('');
  const [actionError, setActionError] = useState(null);
  const [notice, setNotice] = useState(null);

  const { data, error, loading, reload } = useAsync(async (signal) => {
    const claim = await api.getClaim(id, signal);
    const [verifications, agents] = await Promise.all([
      api.listVerifications({ claim_id: id }, signal).catch(() => []),
      api.listAgents(signal).catch(() => []),
    ]);
    return { claim, verifications, agents };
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
        repeat: Math.max(1, Math.min(50, Number(repeat) || 1)),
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

  if (loading && !data) return <Loading label="Loading claim…" />;
  if (error) return <ErrorBox error={error} onRetry={reload} title="Could not load claim" />;
  if (!data?.claim) return <EmptyState title="Claim not found" action={<Link className="btn btn-primary" to="/claims">All claims</Link>} />;

  const { claim, verifications, agents } = data;
  const agentsById = new Map(agents.map((a) => [String(a.id), a]));
  const criteria = Array.isArray(claim.criteria) ? claim.criteria : [];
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
          <h1>{claim.title || `Claim ${claim.id}`}</h1>
          <p>
            By{' '}
            {claim.agent_id !== undefined && claim.agent_id !== null
              ? <Link to={`/agents/${claim.agent_id}`}>{claimAgentName(claim, agentsById)}</Link>
              : claimAgentName(claim, agentsById)}
            {claim.created_at ? ` · submitted ${fmtDate(claim.created_at)}` : ''}
            {' · '}{claim.confirmed ? 'confirmed as the agent’s assertion' : 'not yet confirmed'}
          </p>
          {claim.status && <p><StatusBadge status={claim.status} /></p>}
        </div>
        <div className="btn-row">
          {!claim.confirmed && (
            <button type="button" className="btn btn-ghost" disabled={busy === 'confirm'}
              onClick={() => run('confirm', async () => { await api.confirmClaim(id); reload(); })}>
              {busy === 'confirm' ? 'Confirming…' : 'Confirm claim'}
            </button>
          )}
          <button type="button" className="btn btn-ghost" disabled={busy === 'verify-all'}
            onClick={() => run('verify-all', async () => {
              await api.verifyAll({ agent_id: claim.agent_id, repeat: Math.max(1, Number(repeat) || 1) });
              setNotice('Verification queued for all of this agent’s claims.');
              reload();
            })}>
            {busy === 'verify-all' ? 'Queueing…' : 'Verify all agent claims'}
          </button>
          <ConfirmButton confirmLabel="Delete this claim?"
            onConfirm={() => run('delete', async () => { await api.deleteClaim(id); navigate('/claims'); })}>
            Delete
          </ConfirmButton>
        </div>
      </div>

      <ErrorBox error={actionError} title="Action failed" />
      {notice && <div className="alert alert-success" role="status">{notice}</div>}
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
                <dd style={{ fontWeight: 400 }}>{claim.task_description || <span className="muted">Not recorded.</span>}</dd>
              </div>
              <div>
                <dt>Claimed outcome (the assertion under test)</dt>
                <dd style={{ fontWeight: 400 }}>{claim.claimed_outcome || <span className="muted">Not recorded.</span>}</dd>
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
              <div className="table-wrap">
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
                            <pre className="code-block">{prettyJson(c.config ?? {})}</pre>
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
                <pre className="code-block">{prettyJson(claim.artifacts)}</pre>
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
              <input id="verify-repeat" type="number" min="1" max="50" step="1"
                value={repeat} onChange={(e) => setRepeat(e.target.value)} />
              <p className="hint">1 is a single verdict; higher k exposes flaky or lucky passes.</p>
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
              onClick={verify} style={{ width: '100%' }}>
              {busy === 'verify' ? 'Starting verification…' : 'Verify this claim'}
            </button>
          </section>

          <section className="card" aria-labelledby="claim-verifs-h">
            <h2 id="claim-verifs-h">Verifications ({sorted.length})</h2>
            {sorted.length === 0 ? (
              <p className="muted">Not verified yet. Run verification to get an evidence-based verdict.</p>
            ) : (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr><th scope="col">Verdict</th><th scope="col">Score</th><th scope="col">When</th></tr>
                  </thead>
                  <tbody>
                    {sorted.map((v) => (
                      <tr key={v.id}>
                        <td>
                          <Link to={`/verifications/${v.id}`} aria-label={`Open verification ${v.id}`}>
                            <VerdictBadge verdict={v.verdict} status={v.status} />
                          </Link>
                          {(v.pass_at_k !== undefined && v.pass_at_k !== null) && (
                            <div className="muted small">pass@k {pct(v.pass_at_k)} · pass^k {pct(v.pass_pow_k)}</div>
                          )}
                        </td>
                        <td><ScoreBar value={v.score} /></td>
                        <td className="nowrap muted">{fmtDate(v.created_at)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            <button type="button" className="btn btn-small btn-ghost" onClick={reload} style={{ marginTop: '0.8rem' }}>
              Refresh
            </button>
          </section>
        </aside>
      </div>
    </>
  );
}
