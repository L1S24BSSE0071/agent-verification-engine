import { useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { api, downloadJson, downloadReport, fetchReportText, isTruncatedList, LIST_LIMIT } from '../api.js';
import { useAsync } from '../hooks.js';
import { agentOneLiner, agentStats, fmtDate, pct } from '../lib.js';
import ClaimsTable from '../components/ClaimsTable.jsx';
import VerificationsTable from '../components/VerificationsTable.jsx';
import { EditAgentModal } from './Agents.jsx';
import {
  ConfirmButton, CopyButton, EmptyState, ErrorBox, Loading, StatCard, TruncationNote,
} from '../components/ui.jsx';

export default function AgentDetail() {
  const { id } = useParams();
  const navigate = useNavigate();
  const [actionError, setActionError] = useState(null);
  const [busy, setBusy] = useState('');
  const [editing, setEditing] = useState(false);
  const [notice, setNotice] = useState(null);

  const { data, error, loading, reload } = useAsync(async (signal) => {
    const agent = await api.getAgent(id, signal);
    // Secondary fetches: record failures instead of swallowing them to
    // [], which would masquerade as "no claims / no verifications"
    // (and skew the derived stats below).
    const settle = (label, p) => p
      .then((v) => ({ label, v, error: null }))
      .catch((e) => {
        if (e.name === 'AbortError') throw e;
        return { label, v: [], error: e };
      });
    const [claims, verifications] = await Promise.all([
      settle('claims', api.listClaims({ agent_id: id }, signal)),
      settle('verifications', api.listVerifications({ agent_id: id }, signal)),
    ]);
    return {
      agent,
      claims: claims.v,
      verifications: verifications.v,
      partialErrors: [claims, verifications].filter((r) => r.error),
    };
  }, [id]);

  async function run(label, fn) {
    setBusy(label);
    setActionError(null);
    try { await fn(); } catch (err) { setActionError(err); } finally { setBusy(''); }
  }

  if (loading && !data) return <Loading label="Loading agent…" />;
  if (error && !data && error.status === 404) {
    return (
      <EmptyState title="Agent not found"
        action={<Link className="btn btn-primary" to="/agents">All agents</Link>}>
        No agent with id {id} exists — it may have been deleted. Check the link,
        or pick an agent from the registry.
      </EmptyState>
    );
  }
  if (error && !data) return <ErrorBox error={error} onRetry={reload} title="Could not load agent" />;
  if (!data?.agent) return <EmptyState title="Agent not found" action={<Link className="btn btn-primary" to="/agents">All agents</Link>} />;

  const { agent, claims, verifications } = data;
  // The detail endpoint may or may not embed stats; derive fallbacks from
  // the agent's verifications so the page is honest either way.
  let stats = agentStats(agent);
  if (stats.total === null && verifications.length) {
    const decided = verifications.filter((v) => v.verdict);
    const verified = decided.filter((v) => v.verdict === 'verified').length;
    const failed = decided.filter((v) => v.verdict === 'refuted').length;
    stats = {
      ...stats,
      total: claims.length || verifications.length,
      verified,
      failed,
      reliability: stats.reliability ?? (decided.length ? verified / decided.length : null),
    };
  }
  const claimsById = new Map(claims.map((c) => [String(c.id), c]));
  const agentsById = new Map([[String(agent.id), agent]]);

  return (
    <>
      <p className="small"><Link to="/agents">← All agents</Link></p>
      <div className="page-head">
        <div className="grow">
          <p className="eyebrow">Agent</p>
          <h1 dir="auto"><bdi>{agent.name || `Agent ${agent.id}`}</bdi></h1>
          <p>
            {[agent.model, agent.provider].filter(Boolean).join(' · ') || 'Model not recorded'}
            {agent.created_at ? ` · registered ${fmtDate(agent.created_at)}` : ''}
          </p>
          {agent.description && <p className="pre-wrap" dir="auto"><bdi>{agent.description}</bdi></p>}
        </div>
        <div className="btn-row">
          <Link className="btn btn-primary" to={`/submit?agent=${agent.id}`}>Submit claim</Link>
          <button type="button" className="btn btn-ghost" aria-haspopup="dialog"
            aria-label={`Edit agent ${agent.name || agent.id}`}
            onClick={() => setEditing(true)}>
            Edit agent
          </button>
          <CopyButton className="btn btn-ghost" text={agentOneLiner(agent)}
            ariaLabel={`Copy one-line summary of agent ${agent.name || agent.id}`}
            onError={setActionError}>
            Copy summary
          </CopyButton>
          <CopyButton className="btn btn-ghost"
            getText={() => fetchReportText(`/agents/${encodeURIComponent(id)}/report.md`)}
            ariaLabel={`Copy Markdown report for agent ${agent.name || agent.id}`}
            onError={setActionError}>
            Copy report (.md)
          </CopyButton>
          <button type="button" className="btn btn-ghost" disabled={busy === 'verify-all'}
            aria-label="Verify all claims by this agent"
            onClick={() => run('verify-all', async () => {
              const result = await api.verifyAll({ agent_id: agent.id, repeat: 1 });
              const skipped = Array.isArray(result?.skipped_unconfirmed) ? result.skipped_unconfirmed.length : 0;
              setNotice(`Verification queued for ${result?.count ?? 0} claim(s)`
                + `${skipped ? `; ${skipped} unconfirmed skipped (confirm them first)` : ''}`
                + `${result?.truncated ? `; capped at the first 100 of ${result.total_matching} matching claims` : ''}.`);
              reload();
            })}>
            {busy === 'verify-all' ? 'Queueing…' : 'Verify all claims'}
          </button>
          <button type="button" className="btn btn-ghost" disabled={busy === 'report-md'}
            aria-label="Download agent report as Markdown"
            onClick={() => run('report-md', () => downloadReport(`/agents/${encodeURIComponent(id)}/report.md`, `agent-${id}-report.md`))}>
            {busy === 'report-md' ? 'Preparing…' : 'Download report (.md)'}
          </button>
          <button type="button" className="btn btn-ghost" disabled={busy === 'report-json'}
            aria-label="Download agent report as JSON"
            onClick={() => run('report-json', async () => downloadJson(await api.agentReportJson(id), `agent-${id}-report.json`))}>
            {busy === 'report-json' ? 'Preparing…' : 'Report (.json)'}
          </button>
          <ConfirmButton confirmLabel="Delete this agent?"
            ariaLabel={`Delete agent ${agent.name || agent.id}`}
            onConfirm={() => run('delete', async () => { await api.deleteAgent(id); navigate('/agents'); })}>
            Delete
          </ConfirmButton>
        </div>
      </div>

      <ErrorBox error={actionError} title="Action failed" />
      {notice && <div className="alert alert-success" role="status">{notice}</div>}
      {error && data && (
        <div className="alert alert-warn" role="alert">
          Refresh failed ({error.message}). Showing the last loaded data.
          <button type="button" className="btn btn-small btn-ghost" onClick={reload}>Retry</button>
        </div>
      )}
      {data.partialErrors?.length > 0 && (
        <div className="alert alert-warn" role="alert">
          Some data could not be loaded (
          {data.partialErrors.map((r) => `${r.label}: ${r.error.message}`).join('; ')}
          ). Sections and stats below may look empty or low because of that
          failure, not because nothing exists.
          <button type="button" className="btn btn-small btn-ghost" onClick={reload}>Retry</button>
        </div>
      )}
      {(isTruncatedList(claims) || isTruncatedList(verifications)) && (
        <TruncationNote count={LIST_LIMIT} limit={LIST_LIMIT} noun="claims/verifications for this agent" />
      )}

      <div className="stat-grid">
        <StatCard label="Reliability" value={pct(stats.reliability)} hint="verified share of decided verdicts" />
        <StatCard label="pass@k" value={pct(stats.passAtK)} hint="succeeds at least once in k repeats" />
        <StatCard label="pass^k" value={pct(stats.passPowK)} hint="succeeds on every one of k repeats" />
        <StatCard label="Claims" value={stats.total ?? claims.length} hint={`${stats.verified ?? '—'} verified · ${stats.failed ?? '—'} failed`} />
      </div>

      <section className="card" aria-labelledby="agent-claims-h">
        <h2 id="agent-claims-h">Claims by this agent</h2>
        <ClaimsTable
          claims={claims}
          showAgent={false}
          controls="full"
          idPrefix="agent-claims"
          onChanged={reload}
          emptyTitle="No claims from this agent yet"
          emptyAction={<Link className="btn btn-primary" to={`/submit?agent=${agent.id}`}>Submit a claim</Link>}
        />
      </section>

      <section className="card" aria-labelledby="agent-verifs-h">
        <div className="btn-row" style={{ justifyContent: 'space-between' }}>
          <h2 id="agent-verifs-h" style={{ margin: 0 }}>Verifications</h2>
          <Link className="btn btn-small btn-ghost"
            to={`/verifications?agent_id=${encodeURIComponent(agent.id)}`}
            aria-label={`Open all verifications for agent ${agent.name || agent.id}`}>
            View in verifications list
          </Link>
        </div>
        <VerificationsTable
          verifications={verifications}
          claimsById={claimsById}
          agentsById={agentsById}
          showAgent={false}
          controls="full"
          idPrefix="agent-verif"
          onChanged={reload}
          emptyTitle="No verifications yet"
          emptyAction={<Link className="btn btn-primary" to={`/submit?agent=${agent.id}`}>Submit a claim</Link>}
        />
      </section>

      {editing && (
        <EditAgentModal agent={agent} onClose={() => setEditing(false)} onSaved={reload} />
      )}
    </>
  );
}
