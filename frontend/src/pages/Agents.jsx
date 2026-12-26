import { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { api } from '../api.js';
import { useAsync } from '../hooks.js';
import { agentStats, pct } from '../lib.js';
import {
  ConfirmButton, EmptyState, ErrorBox, Loading, ScoreBar,
} from '../components/ui.jsx';

export default function Agents() {
  const { data: agents, error, loading, reload } = useAsync((s) => api.listAgents(s), []);
  const [form, setForm] = useState({ name: '', model: '', provider: '', description: '' });
  const [creating, setCreating] = useState(false);
  const [formError, setFormError] = useState(null);
  const [actionError, setActionError] = useState(null);
  const navigate = useNavigate();

  const set = (key) => (e) => setForm((f) => ({ ...f, [key]: e.target.value }));

  async function create(e) {
    e.preventDefault();
    if (!form.name.trim()) { setFormError(new Error('Give the agent a name.')); return; }
    setCreating(true);
    setFormError(null);
    try {
      const payload = { name: form.name.trim() };
      for (const key of ['model', 'provider', 'description']) {
        if (form[key].trim()) payload[key] = form[key].trim();
      }
      const agent = await api.createAgent(payload);
      setForm({ name: '', model: '', provider: '', description: '' });
      if (agent?.id !== undefined) navigate(`/agents/${agent.id}`);
      else reload();
    } catch (err) {
      setFormError(err);
    } finally {
      setCreating(false);
    }
  }

  async function remove(agent) {
    setActionError(null);
    try {
      await api.deleteAgent(agent.id);
      reload();
    } catch (err) {
      setActionError(err);
    }
  }

  return (
    <>
      <div className="page-head">
        <div className="grow">
          <p className="eyebrow">Registry</p>
          <h1>Agents</h1>
          <p>
            Every agent whose work gets verified. Reliability, pass@k and pass^k build up
            from verification runs — an agent earns trust from evidence, not from its own report.
          </p>
        </div>
        <Link className="btn btn-primary" to="/submit">Submit a claim</Link>
      </div>

      <ErrorBox error={actionError} title="Action failed" />

      <div className="grid grid-main-side">
        <section aria-labelledby="agents-h">
          <h2 id="agents-h" className="muted small" style={{ textTransform: 'uppercase', letterSpacing: '0.08em' }}>
            Registered agents{agents ? ` (${agents.length})` : ''}
          </h2>
          {loading && !agents && <Loading label="Loading agents…" />}
          <ErrorBox error={error} onRetry={reload} title="Could not load agents" />
          {agents && agents.length === 0 && (
            <EmptyState title="No agents registered">
              Register the first agent with the form, or seed the samples from the dashboard.
            </EmptyState>
          )}
          {agents && agents.length > 0 && (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th scope="col">Agent</th><th scope="col">Reliability</th>
                    <th scope="col" className="num">Claims</th>
                    <th scope="col" className="num">Verified</th>
                    <th scope="col" className="num">Failed</th>
                    <th scope="col" className="num">pass@k</th>
                    <th scope="col" className="num">pass^k</th>
                    <th scope="col"><span className="muted">Actions</span></th>
                  </tr>
                </thead>
                <tbody>
                  {agents.map((agent) => {
                    const stats = agentStats(agent);
                    return (
                      <tr key={agent.id}>
                        <td>
                          <Link to={`/agents/${agent.id}`}><strong>{agent.name || `Agent ${agent.id}`}</strong></Link>
                          <div className="muted small">
                            {[agent.model, agent.provider].filter(Boolean).join(' · ') || 'model not recorded'}
                          </div>
                          {agent.description && <div className="small">{agent.description}</div>}
                        </td>
                        <td><ScoreBar value={stats.reliability} /></td>
                        <td className="num">{stats.total ?? '—'}</td>
                        <td className="num">{stats.verified ?? '—'}</td>
                        <td className="num">{stats.failed ?? '—'}</td>
                        <td className="num">{pct(stats.passAtK)}</td>
                        <td className="num">{pct(stats.passPowK)}</td>
                        <td>
                          <span className="btn-row">
                            <Link className="btn btn-small btn-ghost" to={`/submit?agent=${agent.id}`}>New claim</Link>
                            <ConfirmButton className="btn btn-small btn-danger"
                              confirmLabel="Delete agent?" onConfirm={() => remove(agent)}>
                              Delete
                            </ConfirmButton>
                          </span>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <section className="card" aria-labelledby="create-agent-h">
          <h2 id="create-agent-h">Register an agent</h2>
          <form onSubmit={create} noValidate>
            <div className="field">
              <label htmlFor="agent-name">Name *</label>
              <input id="agent-name" type="text" value={form.name} onChange={set('name')}
                placeholder="e.g. Codex worker #2" autoComplete="off" required />
            </div>
            <div className="field">
              <label htmlFor="agent-model">Model</label>
              <input id="agent-model" type="text" value={form.model} onChange={set('model')}
                placeholder="e.g. gpt-5, claude-sonnet, llama-3.3-70b" autoComplete="off" />
            </div>
            <div className="field">
              <label htmlFor="agent-provider">Provider</label>
              <input id="agent-provider" type="text" value={form.provider} onChange={set('provider')}
                placeholder="e.g. OpenAI, Anthropic, local" autoComplete="off" />
            </div>
            <div className="field">
              <label htmlFor="agent-description">Description</label>
              <textarea id="agent-description" value={form.description} onChange={set('description')}
                placeholder="What this agent is used for…" />
            </div>
            <ErrorBox error={formError} title="Could not create agent" />
            <button type="submit" className="btn btn-primary" disabled={creating}>
              {creating ? 'Registering…' : 'Register agent'}
            </button>
          </form>
        </section>
      </div>
    </>
  );
}
