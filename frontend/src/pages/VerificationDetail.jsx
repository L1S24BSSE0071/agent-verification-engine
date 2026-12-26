import { useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { api, downloadReport } from '../api.js';
import { useAsync, usePolling } from '../hooks.js';
import {
  fmtDate, fmtDuration, isRunning, pct, prettyJson, titleCase, verdictLabel,
} from '../lib.js';
import BlastRadius from '../components/BlastRadius.jsx';
import { EmptyState, ErrorBox, Loading, ScoreBar } from '../components/ui.jsx';

const VERDICT_BLURB = {
  verified: 'Every required check passed. The evidence supports the claim.',
  partially_verified: 'Some checks passed and some required checks failed. The claim is only partly supported.',
  refuted: 'The evidence contradicts the claim. What the agent said happened, did not.',
  inconclusive: 'No checks could run, so there is no evidence either way.',
};

function stageIcon(status) {
  if (['completed', 'passed', 'success', 'ok'].includes(status)) return '✓';
  if (['failed', 'error'].includes(status)) return '✕';
  if (status === 'running') return '…';
  return '·';
}

// The topology for the blast-radius graph may live on the blast radius
// itself, inside a network check's details, or only on the claim artifacts.
function findTopology(verification, claim) {
  if (verification?.blast_radius?.topology?.nodes) return verification.blast_radius.topology;
  if (verification?.topology?.nodes) return verification.topology;
  for (const check of verification?.checks || []) {
    if (check.details?.topology?.nodes) return check.details.topology;
    if (check.details?.blast_radius?.topology?.nodes) return check.details.blast_radius.topology;
  }
  if (claim?.artifacts?.network?.topology?.nodes) return claim.artifacts.network.topology;
  return null;
}

function findBlastRadius(verification) {
  if (verification?.blast_radius) return verification.blast_radius;
  for (const check of verification?.checks || []) {
    if (check.details?.blast_radius) return check.details.blast_radius;
  }
  return null;
}

export default function VerificationDetail() {
  const { id } = useParams();
  const [actionError, setActionError] = useState(null);
  const [downloading, setDownloading] = useState(false);

  const { data, error, loading, reload } = useAsync(async (signal) => {
    const verification = await api.getVerification(id, signal);
    let claim = null;
    if (verification?.claim_id !== undefined && verification?.claim_id !== null) {
      claim = await api.getClaim(verification.claim_id, signal).catch(() => null);
    }
    return { verification, claim };
  }, [id]);

  usePolling(Boolean(data?.verification && isRunning(data.verification)), reload, 2500);

  async function download() {
    setDownloading(true);
    setActionError(null);
    try {
      await downloadReport(`/verifications/${encodeURIComponent(id)}/report.md`, `verification-${id}-report.md`);
    } catch (err) {
      setActionError(err);
    } finally {
      setDownloading(false);
    }
  }

  if (loading && !data) return <Loading label="Loading verification…" />;
  if (error) return <ErrorBox error={error} onRetry={reload} title="Could not load verification" />;
  if (!data?.verification) return <EmptyState title="Verification not found" action={<Link className="btn btn-primary" to="/">Dashboard</Link>} />;

  const { verification: v, claim } = data;
  const checks = Array.isArray(v.checks) ? v.checks : [];
  const stages = Array.isArray(v.stages) ? v.stages : [];
  const repeats = Array.isArray(v.repeat_results) ? v.repeat_results : [];
  const blastRadius = findBlastRadius(v);
  const topology = findTopology(v, claim);
  const duration = fmtDuration(v.created_at, v.finished_at);
  const bannerClass = v.verdict || 'pending';

  return (
    <>
      <p className="small">
        {claim
          ? <Link to={`/claims/${claim.id}`}>← {claim.title || `Claim ${claim.id}`}</Link>
          : <Link to="/claims">← All claims</Link>}
      </p>

      <div className={`verdict-banner ${bannerClass}`} role="status">
        <div>
          <p className="eyebrow" style={{ color: '#f5b942', margin: 0 }}>Verdict</p>
          <h2>{v.verdict ? verdictLabel(v.verdict) : titleCase(v.status || 'pending')}</h2>
          <p>
            {v.verdict
              ? VERDICT_BLURB[v.verdict] || ''
              : v.status === 'failed'
                ? 'The verification itself failed to complete — this is an infrastructure outcome, not a verdict on the claim.'
                : 'Verification is queued or running; this page updates automatically.'}
          </p>
        </div>
        {v.score !== null && v.score !== undefined && (
          <div className="banner-score">
            <strong>{pct(v.score)}</strong>
            <span>check score</span>
          </div>
        )}
      </div>

      <ErrorBox error={actionError} title="Action failed" />
      {v.error && (
        <div className="alert alert-error" role="alert">
          <strong>Verification error.</strong> {typeof v.error === 'string' ? v.error : prettyJson(v.error)}
        </div>
      )}

      <div className="page-head" style={{ marginBottom: '1rem' }}>
        <div className="grow">
          <dl className="kv">
            <div><dt>Status</dt><dd>{titleCase(v.status || '—')}</dd></div>
            <div><dt>Started</dt><dd>{fmtDate(v.created_at)}</dd></div>
            <div><dt>Finished</dt><dd>{fmtDate(v.finished_at)}{duration ? ` (${duration})` : ''}</dd></div>
            <div><dt>Agent</dt><dd>{v.agent_id !== undefined && v.agent_id !== null
              ? <Link to={`/agents/${v.agent_id}`}>Agent {v.agent_id}</Link> : '—'}</dd></div>
            {(v.pass_at_k !== undefined && v.pass_at_k !== null) && (
              <div><dt>pass@k / pass^k</dt><dd>{pct(v.pass_at_k)} / {pct(v.pass_pow_k)}</dd></div>
            )}
          </dl>
        </div>
        <div className="btn-row">
          <button type="button" className="btn btn-ghost" onClick={reload}>Refresh</button>
          <button type="button" className="btn btn-primary" disabled={downloading} onClick={download}>
            {downloading ? 'Preparing…' : 'Download report (.md)'}
          </button>
        </div>
      </div>

      {repeats.length > 0 && (
        <section className="card" aria-labelledby="repeats-h">
          <h2 id="repeats-h">Repeat runs ({repeats.length})</h2>
          <p className="muted small">
            Each chip is one full rerun. pass@k {pct(v.pass_at_k)} counts at least one success;
            pass^k {pct(v.pass_pow_k)} requires every run to succeed — the stricter, more honest number.
          </p>
          <div className="repeat-chips" role="list" aria-label="Repeat run outcomes">
            {repeats.map((passed, i) => (
              <span key={i} role="listitem" className={`repeat-chip ${passed ? 'pass' : 'fail'}`}
                aria-label={`Run ${i + 1}: ${passed ? 'passed' : 'failed'}`} title={`Run ${i + 1}: ${passed ? 'passed' : 'failed'}`}>
                {passed ? '✓' : '✕'}
              </span>
            ))}
          </div>
        </section>
      )}

      <div className="grid grid-main-side">
        <section className="card" aria-labelledby="checks-h">
          <h2 id="checks-h">Checks ({checks.length})</h2>
          {checks.length === 0 ? (
            <EmptyState title={isRunning(v) ? 'Checks have not run yet' : 'No checks recorded'}>
              {isRunning(v)
                ? 'Results will appear here as the verification progresses.'
                : 'This verification produced no check results, which is why the verdict is inconclusive.'}
            </EmptyState>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr><th scope="col">Result</th><th scope="col">Check</th><th scope="col">Kind</th><th scope="col">Evidence</th></tr>
                </thead>
                <tbody>
                  {checks.map((check, i) => (
                    <tr key={check.criterion_id ?? i}>
                      <td>
                        {check.passed === null || check.passed === undefined
                          ? <span className="badge">not run</span>
                          : check.passed
                            ? <span className="badge badge-pass">✓ passed</span>
                            : <span className="badge badge-fail">✕ failed</span>}
                        {check.required && <div style={{ marginTop: '0.3rem' }}><span className="badge badge-required">required</span></div>}
                      </td>
                      <td>{check.description || titleCase(check.kind)}</td>
                      <td><span className="badge badge-kind">{check.kind}</span></td>
                      <td style={{ minWidth: '260px' }}>
                        {check.evidence
                          ? (String(check.evidence).length > 220
                            ? <details className="evidence"><summary>Evidence</summary><pre className="code-block">{String(check.evidence)}</pre></details>
                            : <span className="small">{String(check.evidence)}</span>)
                          : <span className="muted small">No evidence recorded.</span>}
                        {check.details && Object.keys(check.details).length > 0 && (
                          <details className="evidence">
                            <summary>Details</summary>
                            <pre className="code-block">{prettyJson(check.details)}</pre>
                          </details>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {v.score !== null && v.score !== undefined && (
            <p className="small" style={{ marginTop: '0.9rem' }}>
              Overall score <ScoreBar value={v.score} /> — required failures weigh heaviest in the verdict.
            </p>
          )}
        </section>

        <section className="card" aria-labelledby="stages-h">
          <h2 id="stages-h">Stages</h2>
          {stages.length === 0 ? (
            <p className="muted">No stage timeline was recorded for this run.</p>
          ) : (
            <ol className="timeline">
              {stages.map((stage, i) => (
                <li key={i} className={`stage-${stage.status || 'pending'}`}>
                  <span className="stage-dot" aria-hidden="true">{stageIcon(stage.status)}</span>
                  <div>
                    <strong>{titleCase(stage.name)}</strong>{' '}
                    <span className="muted small">{titleCase(stage.status || 'pending')}</span>
                    {stage.detail && <div className="small">{stage.detail}</div>}
                    <div className="muted small">
                      {stage.started_at && <>started {fmtDate(stage.started_at)}</>}
                      {stage.finished_at && <> · finished {fmtDate(stage.finished_at)}</>}
                      {fmtDuration(stage.started_at, stage.finished_at) && <> · {fmtDuration(stage.started_at, stage.finished_at)}</>}
                    </div>
                  </div>
                </li>
              ))}
            </ol>
          )}
        </section>
      </div>

      <BlastRadius blastRadius={blastRadius} topology={topology} />
    </>
  );
}
