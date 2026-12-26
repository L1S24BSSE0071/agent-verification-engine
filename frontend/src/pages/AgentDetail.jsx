import { useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { api, downloadJson, downloadReport } from '../api.js';
import { useAsync } from '../hooks.js';
import { agentStats, fmtDate, pct } from '../lib.js';
import ClaimsTable from '../components/ClaimsTable.jsx';
import {
  ConfirmButton, EmptyState, ErrorBox, Loading, ScoreBar, StatCard, VerdictBadge,
} from '../components/ui.jsx';

export default function AgentDetail() {
  const { id } = useParams();
  const navigate = useNavigate();
  const [actionError, setActionError] = useState(null);
  const [busy, setBusy] = useState('');

  const { data, error, loading, reload } = useAsync(async (signal) => {
    const agent = await api.getAgent(id, signal);
    const [claims, verifications] = await Promise.all([
      api.listClaims({ agent_id: id }, signal).catch(() => []),
      api.listVerifications({ agent_id: id }, signal).catch(() => []),
    ]);
    return { agent, claims, verifications };
  }, [id]);

  async function run(label, fn) {
    setBusy(label);
    setActionError(null);
    try { await fn(); } catch (err) { setActionError(err); } finally { setBusy(''); }
  }

  if (loading && !data) return <Loading label="Loading agent…" />;
  if (error) return <ErrorBox error={error} onRetry={reload} title="Could not load agent" />;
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
  const recent = [...verifications]
    .sort((a, b) => new Date(b.created_at || 0) - new Date(a.created_at || 0))
    .slice(0, 10);

  return (
    <>
      <p className="small"><Link to="/agents">← All agents</Link></p>
      <div className="page-head">
        <div className="grow">
          <p className="eyebrow">Agent</p>
          <h1>{agent.name || `Agent ${agent.id}`}</h1>
          <p>
            {[agent.model, agent.provider].filter(Boolean).join(' · ') || 'Model not recorded'}
            {agent.created_at ? ` · registered ${fmtDate(agent.created_at)}` : ''}
          </p>
          {agent.description && <p>{agent.description}</p>}
        </div>
        <div className="btn-row">
          <Link className="btn btn-primary" to={`/submit?agent=${agent.id}`}>Submit claim</Link>
          <button type="button" className="btn btn-ghost" disabled={busy === 'verify-all'}
            onClick={() => run('verify-all', async () => { await api.verifyAll({ agent_id: agent.id, repeat: 1 }); reload(); })}>
            {busy === 'verify-all' ? 'Queueing…' : 'Verify all claims'}
          </button>
          <button type="button" className="btn btn-ghost" disabled={busy === 'report-md'}
            onClick={() => run('report-md', () => downloadReport(`/agents/${encodeURIComponent(id)}/report.md`, `agent-${id}-report.md`))}>
            {busy === 'report-md' ? 'Preparing…' : 'Download report (.md)'}
          </button>
          <button type="button" className="btn btn-ghost" disabled={busy === 'report-json'}
            onClick={() => run('report-json', async () => downloadJson(await api.agentReportJson(id), `agent-${id}-report.json`))}>
            {busy === 'report-json' ? 'Preparing…' : 'Report (.json)'}
          </button>
          <ConfirmButton confirmLabel="Delete this agent?"
            onConfirm={() => run('delete', async () => { await api.deleteAgent(id); navigate('/agents'); })}>
            Delete
          </ConfirmButton>
        </div>
      </div>

      <ErrorBox error={actionError} title="Action failed" />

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
          onChanged={reload}
          emptyTitle="No claims from this agent yet"
          emptyAction={<Link className="btn btn-primary" to={`/submit?agent=${agent.id}`}>Submit a claim</Link>}
        />
      </section>

      <section className="card" aria-labelledby="agent-verifs-h">
        <h2 id="agent-verifs-h">Recent verifications</h2>
        {recent.length === 0 ? (
          <EmptyState title="No verifications yet">Verify one of this agent&apos;s claims to start its track record.</EmptyState>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr><th scope="col">Claim</th><th scope="col">Verdict</th><th scope="col">Score</th>
                  <th scope="col">pass@k</th><th scope="col">pass^k</th><th scope="col">Started</th></tr>
              </thead>
              <tbody>
                {recent.map((v) => (
                  <tr key={v.id}>
                    <td>
                      <Link to={`/verifications/${v.id}`}>
                        {claimsById.get(String(v.claim_id))?.title || `Verification ${v.id}`}
                      </Link>
                    </td>
                    <td><VerdictBadge verdict={v.verdict} status={v.status} /></td>
                    <td><ScoreBar value={v.score} /></td>
                    <td>{pct(v.pass_at_k)}</td>
                    <td>{pct(v.pass_pow_k)}</td>
                    <td className="nowrap muted">{fmtDate(v.created_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </>
  );
}
