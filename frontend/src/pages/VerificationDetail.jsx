import { useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { api, downloadReport, fetchReportText } from '../api.js';
import { useAsync, usePolling } from '../hooks.js';
import {
  asRecord, asRecordArray, clampRepeat, fmtDate, fmtDuration, isCancellable, isRetryable,
  isRunning, pct, prettyJson, titleCase, truncateText, verificationOneLiner, verdictLabel,
} from '../lib.js';
import BlastRadius from '../components/BlastRadius.jsx';
import {
  ConfirmButton, CopyButton, EmptyState, ErrorBox, Loading, ScoreBar,
} from '../components/ui.jsx';

const VERDICT_BLURB = {
  verified: 'Every required check passed (optional failures only lower the score; with no required checks, every check must pass). The evidence supports the claim.',
  partially_verified: 'Some required checks failed, but the claim is not contradicted outright. The claim is only partly supported.',
  refuted: 'The evidence contradicts the claim — a contradiction check failed, or the score is under 50% with required failures. What the agent said happened, did not.',
  inconclusive: 'No check could run, or a required check could not run with no required failure, so there is no evidence either way.',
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
  const candidates = [
    verification?.blast_radius?.topology,
    verification?.topology,
    ...asRecordArray(verification?.checks).flatMap((check) => [
      asRecord(check.details)?.topology,
      asRecord(asRecord(check.details)?.blast_radius)?.topology,
    ]),
    asRecord(asRecord(claim?.artifacts)?.network)?.topology,
  ];
  return candidates.find((t) => asRecord(t) && Array.isArray(t.nodes)) || null;
}

function findBlastRadius(verification) {
  if (asRecord(verification?.blast_radius)) return verification.blast_radius;
  for (const check of asRecordArray(verification?.checks)) {
    const blast = asRecord(check.details)?.blast_radius;
    if (asRecord(blast)) return blast;
  }
  return null;
}

export default function VerificationDetail() {
  const { id } = useParams();
  const navigate = useNavigate();
  const [actionError, setActionError] = useState(null);
  const [notice, setNotice] = useState(null);
  const [downloading, setDownloading] = useState(false);
  const [busy, setBusy] = useState('');

  const { data, error, loading, reload } = useAsync(async (signal) => {
    const verification = await api.getVerification(id, signal);
    let claim = null;
    let claimError = null;
    if (verification?.claim_id !== undefined && verification?.claim_id !== null) {
      try {
        claim = await api.getClaim(verification.claim_id, signal);
      } catch (e) {
        if (e.name === 'AbortError') throw e;
        // Recorded, not swallowed: a missing claim title/topology must
        // read as a load failure (or a deleted claim), not as absence.
        claimError = e;
      }
    }
    return { verification, claim, claimError };
  }, [id]);

  usePolling(Boolean(data?.verification && isRunning(data.verification)), reload, 2500);

  async function run(label, fn, successMessage) {
    setBusy(label);
    setActionError(null);
    setNotice(null);
    try {
      const result = await fn();
      if (successMessage) setNotice(successMessage);
      reload();
      return result;
    } catch (err) {
      setActionError(err);
      return null;
    } finally {
      setBusy('');
    }
  }

  async function retry() {
    const repeat = data?.verification?.repeat;
    const result = await run('retry', () => api.retryVerification(id, repeat ? { repeat: clampRepeat(repeat) } : {}),
      'Verification queued for retry.');
    const newId = result?.id ?? result?.verification?.id;
    if (newId !== undefined && newId !== null && String(newId) !== String(id)) {
      navigate(`/verifications/${newId}`);
    }
  }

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
  if (error && !data && error.status === 404) {
    return (
      <EmptyState title="Verification not found"
        action={<Link className="btn btn-primary" to="/verifications">All verifications</Link>}>
        No verification with id {id} exists — it may have been deleted with its
        claim. Check the link, or pick a run from the list.
      </EmptyState>
    );
  }
  if (error && !data) return <ErrorBox error={error} onRetry={reload} title="Could not load verification" />;
  if (!data?.verification) return <EmptyState title="Verification not found" action={<Link className="btn btn-primary" to="/verifications">All verifications</Link>} />;

  const { verification: v, claim } = data;
  const checks = asRecordArray(v.checks);
  const stages = asRecordArray(v.stages);
  const repeats = (Array.isArray(v.repeat_results) ? v.repeat_results : [])
    .filter((r) => typeof r === 'boolean');
  const blastRadius = findBlastRadius(v);
  const topology = findTopology(v, claim);
  const duration = fmtDuration(v.created_at, v.finished_at);
  const bannerClass = v.verdict || 'pending';

  return (
    <>
      <p className="small">
        {claim
          ? <Link to={`/claims/${claim.id}`}>← <bdi>{claim.title || `Claim ${claim.id}`}</bdi></Link>
          : <Link to="/claims">← All claims</Link>}
      </p>

      <div className={`verdict-banner ${bannerClass}`} role="status">
        <div>
          <p className="eyebrow" style={{ color: '#f5b942', margin: 0 }}>Verdict</p>
          <h1>{v.verdict ? verdictLabel(v.verdict) : titleCase(v.status || 'pending')}</h1>
          <p>
            {v.verdict
              ? VERDICT_BLURB[v.verdict] || ''
              : v.status === 'failed'
                ? 'The verification itself failed to complete — this is an infrastructure outcome, not a verdict on the claim. Retry it to run the checks again.'
                : v.status === 'cancelled' || v.status === 'canceled'
                  ? 'This run was cancelled before a verdict was reached. Retry it to run the checks again.'
                  : 'Verification is queued or running; this page updates automatically. You can cancel it below.'}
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
      {error && data && (
        <div className="alert alert-warn" role="alert">
          Refresh failed ({error.message}). Showing the last loaded verification.
          <button type="button" className="btn btn-small btn-ghost" onClick={reload}>Retry</button>
        </div>
      )}
      {notice && <div className="alert alert-success" role="status">{notice}</div>}
      {data.claimError && (
        <div className="alert alert-warn" role="alert">
          {data.claimError.status === 404
            ? 'The claim this verification belongs to no longer exists, so its title and artifacts (including any network topology) cannot be shown.'
            : `The linked claim could not be loaded (${data.claimError.message}), so its title and artifacts (including any network topology) may be missing below.`}
          <button type="button" className="btn btn-small btn-ghost" onClick={reload}>Retry</button>
        </div>
      )}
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
          {isCancellable(v) && (
            <ConfirmButton confirmLabel="Cancel this run?"
              disabled={busy === 'cancel'}
              ariaLabel={`Cancel verification ${v.id}`}
              onConfirm={() => run('cancel', () => api.cancelVerification(id),
                'Cancellation requested for this verification.')}>
              {busy === 'cancel' ? 'Cancelling…' : 'Cancel verification'}
            </ConfirmButton>
          )}
          {isRetryable(v) && (
            <button type="button" className="btn btn-amber" disabled={busy === 'retry'}
              aria-label={`Retry verification ${v.id}`}
              onClick={retry}>
              {busy === 'retry' ? 'Queueing…' : 'Retry verification'}
            </button>
          )}
          <CopyButton className="btn btn-ghost" text={verificationOneLiner(v, claim)}
            ariaLabel={`Copy one-line summary of verification ${v.id}`}
            onError={setActionError}>
            Copy summary
          </CopyButton>
          <CopyButton className="btn btn-ghost"
            getText={() => fetchReportText(`/verifications/${encodeURIComponent(id)}/report.md`)}
            ariaLabel={`Copy Markdown report for verification ${v.id}`}
            onError={setActionError}>
            Copy report (.md)
          </CopyButton>
          <button type="button" className="btn btn-ghost" onClick={reload}
            aria-label="Refresh verification">
            Refresh
          </button>
          <button type="button" className="btn btn-primary" disabled={downloading} onClick={download}
            aria-label={`Download Markdown report for verification ${v.id}`}>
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
            <div className="table-wrap" tabIndex={0} role="region"
              aria-label="Verification checks table (scrollable)">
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
                      <td>{typeof check.description === 'string' && check.description ? truncateText(check.description, 300) : titleCase(check.kind)}</td>
                      <td><span className="badge badge-kind">{String(check.kind || 'check')}</span></td>
                      <td style={{ minWidth: '260px' }}>
                        {check.evidence
                          ? (String(check.evidence).length > 220
                            ? <details className="evidence"><summary>Evidence</summary><pre className="code-block" tabIndex={0} role="region" aria-label={`Evidence for check ${i + 1} (scrollable)`}>{truncateText(String(check.evidence), 20000)}</pre></details>
                            : <span className="small pre-wrap" dir="auto">{String(check.evidence)}</span>)
                          : <span className="muted small">No evidence recorded.</span>}
                        {asRecord(check.details) && Object.keys(check.details).length > 0 && (
                          <details className="evidence">
                            <summary>Details</summary>
                            <pre className="code-block" tabIndex={0} role="region"
                              aria-label={`Details JSON for check ${i + 1} (scrollable)`}>{truncateText(prettyJson(check.details), 20000)}</pre>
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
