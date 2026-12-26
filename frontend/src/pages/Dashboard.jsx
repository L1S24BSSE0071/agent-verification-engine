import { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { api } from '../api.js';
import { useAsync } from '../hooks.js';
import { agentStats, claimAgentName, fmtDate, pct, shortId } from '../lib.js';
import {
  EmptyState, ErrorBox, Loading, ScoreBar, StatCard, VerdictBadge, VerdictDonut,
} from '../components/ui.jsx';

// There is no aggregate stats endpoint in the contract, so the dashboard
// derives everything from /agents, /claims, /verifications, /leaderboard
// and /health. Individual failures degrade to empty sections with a note
// rather than blanking the page.
async function loadDashboard(signal) {
  const settle = (p) => p.then((v) => ({ ok: true, v })).catch((e) => ({ ok: false, e }));
  const [health, agents, claims, verifications, leaderboard] = await Promise.all([
    settle(api.health(signal)),
    settle(api.listAgents(signal)),
    settle(api.listClaims({}, signal)),
    settle(api.listVerifications({}, signal)),
    settle(api.leaderboard(signal)),
  ]);
  if (!agents.ok && !claims.ok && !verifications.ok) throw agents.e;
  return {
    health: health.ok ? health.v : null,
    healthError: health.ok ? null : health.e,
    agents: agents.ok ? agents.v : [],
    claims: claims.ok ? claims.v : [],
    verifications: verifications.ok ? verifications.v : [],
    leaderboard: leaderboard.ok ? leaderboard.v : [],
    partialErrors: [agents, claims, verifications, leaderboard].filter((r) => !r.ok).map((r) => r.e),
  };
}

export default function Dashboard() {
  const { data, error, loading, reload } = useAsync(loadDashboard, []);
  const [seeding, setSeeding] = useState(false);
  const [seedError, setSeedError] = useState(null);
  const [seeded, setSeeded] = useState(false);
  const navigate = useNavigate();

  async function seed() {
    setSeeding(true);
    setSeedError(null);
    try {
      await api.seedSamples();
      setSeeded(true);
      reload();
    } catch (err) {
      setSeedError(err);
    } finally {
      setSeeding(false);
    }
  }

  if (loading && !data) return <Loading label="Loading dashboard…" />;
  if (error) return <ErrorBox error={error} onRetry={reload} title="Dashboard unavailable" />;

  const { health, agents, claims, verifications, leaderboard } = data;
  const agentsById = new Map(agents.map((a) => [String(a.id), a]));
  const claimsById = new Map(claims.map((c) => [String(c.id), c]));

  const verdictCounts = { verified: 0, partially_verified: 0, refuted: 0, inconclusive: 0 };
  let running = 0;
  for (const v of verifications) {
    if (v.verdict && verdictCounts[v.verdict] !== undefined) verdictCounts[v.verdict] += 1;
    if (v.status === 'queued' || v.status === 'running') running += 1;
  }
  const decided = verdictCounts.verified + verdictCounts.partially_verified + verdictCounts.refuted;
  const verifiedRate = decided ? verdictCounts.verified / decided : null;

  const recent = [...verifications]
    .sort((a, b) => new Date(b.created_at || 0) - new Date(a.created_at || 0))
    .slice(0, 10);

  // Leaderboard rows may embed the agent or just reference it; fall back to
  // the agents list (which already carries stats) when the endpoint is empty.
  const board = (leaderboard.length ? leaderboard : agents)
    .map((row) => {
      const agent = row.agent && typeof row.agent === 'object' ? row.agent : row;
      const stats = agentStats({ ...agent, ...row, stats: row.stats || agent.stats });
      return { id: agent.id ?? row.agent_id, name: agent.name || row.name || `Agent ${shortId(agent.id ?? row.agent_id)}`, model: agent.model || row.model, stats };
    })
    .filter((r) => r.id !== undefined && r.id !== null)
    .sort((a, b) => (b.stats.reliability ?? -1) - (a.stats.reliability ?? -1))
    .slice(0, 10);

  const isEmpty = agents.length === 0 && claims.length === 0 && verifications.length === 0;

  return (
    <>
      <div className="page-head">
        <div className="grow">
          <p className="eyebrow">Independent verification</p>
          <h1>Did the agent actually do it?</h1>
          <p>
            Agents claim outcomes; this engine checks them by rerunning tests, inspecting
            files and diffs, probing endpoints, and recomputing network reachability.
            The verdict comes from evidence — <em>AI is the worker, never the judge.</em>
          </p>
          <p className="health-pill" aria-live="polite">
            <span className={`health-dot ${health ? 'ok' : 'bad'}`} aria-hidden="true" />
            {health
              ? <>Backend {health.status || 'ok'}{health.version ? ` · v${health.version}` : ''}
                  {health.capabilities && (
                    <> · Docker {health.capabilities.docker ? 'available' : 'unavailable'}
                       {' '}· Queue {health.capabilities.queue ? 'available' : 'unavailable'}</>
                  )}</>
              : 'Backend unreachable — start it on port 8000, then retry.'}
          </p>
        </div>
        <div className="btn-row">
          <button type="button" className="btn btn-amber" onClick={seed} disabled={seeding}>
            {seeding ? 'Seeding…' : 'Seed samples'}
          </button>
          <Link className="btn btn-primary" to="/submit">Submit a claim</Link>
        </div>
      </div>

      <ErrorBox error={seedError} title="Seeding failed" />
      {seeded && !seedError && (
        <div className="alert alert-success" role="status">
          Sample agents and claims created (a passing claim, a lying claim, and a network
          policy violation). Open a claim and run verification to see verdicts.
        </div>
      )}
      {data.partialErrors.length > 0 && (
        <div className="alert alert-warn" role="alert">
          Some data could not be loaded ({data.partialErrors[0].message}). Showing what is available.
          <button type="button" className="btn btn-small btn-ghost" onClick={reload}>Retry</button>
        </div>
      )}

      {isEmpty ? (
        <EmptyState
          title="Nothing to verify yet"
          action={(
            <span className="btn-row" style={{ justifyContent: 'center' }}>
              <button type="button" className="btn btn-amber" onClick={seed} disabled={seeding}>
                {seeding ? 'Seeding…' : 'Seed sample agents & claims'}
              </button>
              <Link className="btn btn-ghost" to="/agents">Register an agent</Link>
            </span>
          )}
        >
          Register an agent, submit a claim about work it says it did, and let the engine
          check the evidence. Or seed the built-in samples to see a verified claim, a
          refuted (lying) claim, and a network violation.
        </EmptyState>
      ) : (
        <>
          <div className="stat-grid">
            <StatCard label="Agents" value={agents.length} hint="registered for verification" to="/agents" />
            <StatCard label="Claims" value={claims.length} hint="submitted outcomes" to="/claims" />
            <StatCard label="Verifications" value={verifications.length}
              hint={running ? `${running} queued / running` : 'completed runs on record'} />
            <StatCard label="Verified rate" value={pct(verifiedRate)}
              hint={decided ? `of ${decided} decided verdicts` : 'no decided verdicts yet'} />
            <StatCard label="Refuted" value={verdictCounts.refuted}
              hint="claims the evidence contradicted" />
          </div>

          <div className="grid grid-main-side">
            <section className="card" aria-labelledby="leaderboard-h">
              <h2 id="leaderboard-h">Agent leaderboard</h2>
              <p className="muted small">
                Ranked by reliability — the share of an agent&apos;s verified claims that held up.
                pass@k is succeeding at least once in k repeats; pass^k is succeeding every time.
              </p>
              {board.length === 0 ? (
                <EmptyState title="No agents yet">
                  <Link to="/agents">Register the first agent</Link> to start building a track record.
                </EmptyState>
              ) : (
                <div className="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th scope="col">#</th><th scope="col">Agent</th>
                        <th scope="col">Reliability</th>
                        <th scope="col" className="num">Claims</th>
                        <th scope="col" className="num">Verified</th>
                        <th scope="col" className="num">Failed</th>
                        <th scope="col" className="num">pass@k</th>
                        <th scope="col" className="num">pass^k</th>
                      </tr>
                    </thead>
                    <tbody>
                      {board.map((row, i) => (
                        <tr key={row.id}>
                          <td className="rank">{i + 1}</td>
                          <td>
                            <Link to={`/agents/${row.id}`}>{row.name}</Link>
                            {row.model && <div className="muted small">{row.model}</div>}
                          </td>
                          <td><ScoreBar value={row.stats.reliability} label={`Reliability ${pct(row.stats.reliability)}`} /></td>
                          <td className="num">{row.stats.total ?? '—'}</td>
                          <td className="num">{row.stats.verified ?? '—'}</td>
                          <td className="num">{row.stats.failed ?? '—'}</td>
                          <td className="num">{pct(row.stats.passAtK)}</td>
                          <td className="num">{pct(row.stats.passPowK)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>

            <section className="card" aria-labelledby="verdicts-h">
              <h2 id="verdicts-h">Verdicts</h2>
              <VerdictDonut counts={verdictCounts} />
              <p className="muted small" style={{ marginTop: '0.9rem' }}>
                All required checks pass → verified. Some pass → partially verified.
                Evidence contradicting the claim → refuted. Nothing could run → inconclusive.
              </p>
            </section>
          </div>

          <section className="card" aria-labelledby="recent-h">
            <div className="btn-row" style={{ justifyContent: 'space-between' }}>
              <h2 id="recent-h" style={{ margin: 0 }}>Recent verifications</h2>
              <button type="button" className="btn btn-small btn-ghost" onClick={reload}>Refresh</button>
            </div>
            {recent.length === 0 ? (
              <EmptyState title="No verifications yet"
                action={<Link className="btn btn-primary" to="/claims">Pick a claim to verify</Link>}>
                Submit a claim, then run verification from its page.
              </EmptyState>
            ) : (
              <div className="table-wrap" style={{ marginTop: '0.9rem' }}>
                <table>
                  <thead>
                    <tr>
                      <th scope="col">Claim</th><th scope="col">Agent</th>
                      <th scope="col">Verdict</th><th scope="col">Score</th>
                      <th scope="col">Started</th><th scope="col"><span className="muted">Open</span></th>
                    </tr>
                  </thead>
                  <tbody>
                    {recent.map((v) => {
                      const claim = claimsById.get(String(v.claim_id));
                      return (
                        <tr key={v.id}>
                          <td>
                            {claim
                              ? <Link to={`/claims/${claim.id}`}>{claim.title || `Claim ${shortId(claim.id)}`}</Link>
                              : <span className="mono">{shortId(v.claim_id)}</span>}
                          </td>
                          <td>{claimAgentName(claim || v, agentsById)}</td>
                          <td><VerdictBadge verdict={v.verdict} status={v.status} /></td>
                          <td><ScoreBar value={v.score} /></td>
                          <td className="nowrap muted">{fmtDate(v.created_at)}</td>
                          <td><button type="button" className="btn btn-small btn-ghost"
                            onClick={() => navigate(`/verifications/${v.id}`)}>Details</button></td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </>
      )}
    </>
  );
}
