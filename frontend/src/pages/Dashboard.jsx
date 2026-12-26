import { useState } from 'react';
import { Link } from 'react-router-dom';
import { api, isTruncatedList, LIST_LIMIT } from '../api.js';
import { useAsync, usePolling } from '../hooks.js';
import { agentOneLiner, agentStats, asRecordArray, isRunning, pct, shortId } from '../lib.js';
import SettingsCard from '../components/SettingsCard.jsx';
import VerificationsTable from '../components/VerificationsTable.jsx';
import {
  CopyButton, EmptyState, ErrorBox, Loading, ScoreBar, StatCard, TruncationNote, VerdictDonut,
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
    agents: agents.ok ? asRecordArray(agents.v) : [],
    claims: claims.ok ? asRecordArray(claims.v) : [],
    verifications: verifications.ok ? asRecordArray(verifications.v) : [],
    leaderboard: leaderboard.ok ? asRecordArray(leaderboard.v) : [],
    partialErrors: [agents, claims, verifications, leaderboard].filter((r) => !r.ok).map((r) => r.e),
  };
}

export default function Dashboard() {
  const { data, error, loading, reload } = useAsync(loadDashboard, []);
  const [seeding, setSeeding] = useState(false);
  const [seedError, setSeedError] = useState(null);
  const [seeded, setSeeded] = useState(false);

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

  const anyRunning = (data?.verifications || []).some(isRunning);
  usePolling(anyRunning, reload, 4000);

  if (loading && !data) return <Loading label="Loading dashboard…" />;
  if (error && !data) {
    // Always render SettingsCard here, not just ErrorBox + Retry: when
    // the backend requires an API key, every fetch 401s and the key
    // entry in Settings is the only way out — hiding it behind a
    // successful dashboard load deadlocks the user.
    return (
      <>
        <div className="page-head">
          <div className="grow">
            <p className="eyebrow">Independent verification</p>
            <h1>Dashboard unavailable</h1>
            <p>
              {error.status === 401
                ? 'The backend rejected the request as unauthorised (401). If it requires an API key, save the key in Settings & data below — the dashboard reloads as soon as it is saved.'
                : 'The dashboard data could not be loaded. Retry, or check the backend settings below.'}
            </p>
          </div>
        </div>
        <ErrorBox error={error} onRetry={reload} title="Could not load dashboard" />
        <SettingsCard onDataChanged={reload} />
      </>
    );
  }
  if (!data) return <Loading label="Loading dashboard…" />;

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

  // Leaderboard rows may embed the agent or just reference it; fall back to
  // the agents list (which already carries stats) when the endpoint is empty.
  const board = (leaderboard.length ? leaderboard : agents)
    .map((row) => {
      const agent = row.agent && typeof row.agent === 'object' ? row.agent : row;
      const stats = agentStats({ ...agent, ...row, stats: row.stats || agent.stats });
      return {
        id: agent.id ?? row.agent_id,
        name: agent.name || row.name || row.agent_name || `Agent ${shortId(agent.id ?? row.agent_id)}`,
        model: agent.model || row.model || row.agent_model,
        stats,
      };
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
          <button type="button" className="btn btn-amber" onClick={seed} disabled={seeding}
            aria-label="Seed sample agents and claims">
            {seeding ? 'Seeding…' : 'Seed samples'}
          </button>
          <Link className="btn btn-primary" to="/submit">Submit a claim</Link>
        </div>
      </div>

      {error && data && (
        <div className="alert alert-warn" role="alert">
          Refresh failed ({error.message}). Showing the last loaded data.
          <button type="button" className="btn btn-small btn-ghost" onClick={reload}>Retry</button>
        </div>
      )}
      <TruncationNote
        count={Math.max(agents.length, claims.length, verifications.length)}
        limit={LIST_LIMIT} noun="agents/claims/verifications" />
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
            <StatCard label="Agents" value={isTruncatedList(agents) ? `${agents.length}+` : agents.length}
              hint={isTruncatedList(agents) ? `first ${LIST_LIMIT} loaded` : 'registered for verification'} to="/agents" />
            <StatCard label="Claims" value={isTruncatedList(claims) ? `${claims.length}+` : claims.length}
              hint={isTruncatedList(claims) ? `first ${LIST_LIMIT} loaded` : 'submitted outcomes'} to="/claims" />
            <StatCard label="Verifications" value={isTruncatedList(verifications) ? `${verifications.length}+` : verifications.length}
              hint={running ? `${running} queued / running (auto-refreshing)` : 'completed runs on record'} />
            <StatCard label="Verified rate" value={pct(verifiedRate)}
              hint={decided
                ? `of ${decided} decided verdicts${isTruncatedList(verifications) ? ` (first ${LIST_LIMIT} runs)` : ''}`
                : 'no decided verdicts yet'} />
            <StatCard label="Refuted" value={verdictCounts.refuted}
              hint="claims the evidence contradicted" />
          </div>

          <div className="grid grid-main-side">
            <section className="card" aria-labelledby="leaderboard-h">
              <h2 id="leaderboard-h">Agent leaderboard (top 10)</h2>
              <p className="muted small">
                The ten highest-ranked agents, by reliability — the share of an agent&apos;s verified claims that held up.
                pass@k is succeeding at least once in k repeats; pass^k is succeeding every time.
              </p>
              {board.length === 0 ? (
                <EmptyState title="No agents yet">
                  <Link to="/agents">Register the first agent</Link> to start building a track record.
                </EmptyState>
              ) : (
                <div className="table-wrap" tabIndex={0} role="region"
                  aria-label="Agent leaderboard table (scrollable)">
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
                        <th scope="col"><span className="muted">Copy</span></th>
                      </tr>
                    </thead>
                    <tbody>
                      {board.map((row, i) => (
                        <tr key={row.id}>
                          <td className="rank">{i + 1}</td>
                          <td>
                            <Link to={`/agents/${row.id}`}><bdi>{row.name}</bdi></Link>
                            {row.model && <div className="muted small"><bdi>{row.model}</bdi></div>}
                          </td>
                          <td><ScoreBar value={row.stats.reliability} label={`Reliability ${pct(row.stats.reliability)}`} /></td>
                          <td className="num">{row.stats.total ?? '—'}</td>
                          <td className="num">{row.stats.verified ?? '—'}</td>
                          <td className="num">{row.stats.failed ?? '—'}</td>
                          <td className="num">{pct(row.stats.passAtK)}</td>
                          <td className="num">{pct(row.stats.passPowK)}</td>
                          <td>
                            <CopyButton
                              text={agentOneLiner({ id: row.id, name: row.name, model: row.model, stats: {
                                reliability: row.stats.reliability, total: row.stats.total,
                                verified: row.stats.verified,
                                pass_at_k: row.stats.passAtK, pass_pow_k: row.stats.passPowK,
                              } })}
                              ariaLabel={`Copy one-line summary of agent ${row.name}`}>
                              Copy summary
                            </CopyButton>
                          </td>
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
                Every required check passes → verified (optional failures only lower the
                score; with no required checks, every check must pass). Some required checks
                fail without outright contradiction → partially verified. A contradiction
                check fails, or the score is under 50% with required failures → refuted.
                No check could run, or a required check could not run → inconclusive.
              </p>
            </section>
          </div>

          <section className="card" aria-labelledby="recent-h">
            <div className="btn-row" style={{ justifyContent: 'space-between' }}>
              <h2 id="recent-h" style={{ margin: 0 }}>Verifications</h2>
              <span className="btn-row">
                <Link className="btn btn-small btn-ghost" to="/verifications"
                  aria-label="Open the full verifications list">
                  View all
                </Link>
                <button type="button" className="btn btn-small btn-ghost" onClick={reload}
                  aria-label="Refresh dashboard data">
                  Refresh
                </button>
              </span>
            </div>
            <p className="muted small">
              Newest first. Select queued/running runs to bulk-cancel them, or retry a
              finished run. Search, status/verdict filters and bulk actions for every
              run live on the <Link to="/verifications">verifications page</Link>.
            </p>
            <VerificationsTable
              verifications={verifications}
              claimsById={claimsById}
              agentsById={agentsById}
              controls="sort-page"
              idPrefix="dashboard-verif"
              onChanged={reload}
              emptyTitle="No verifications yet"
              emptyAction={<Link className="btn btn-primary" to="/claims">Pick a claim to verify</Link>}
            />
          </section>
        </>
      )}

      <SettingsCard onDataChanged={reload} />
    </>
  );
}
