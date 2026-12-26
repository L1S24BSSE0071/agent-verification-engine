import { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { api, isTruncatedList, LIST_LIMIT } from '../api.js';
import { useAsync, usePagedList } from '../hooks.js';
import { agentOneLiner, agentStats, pct, truncateText, unwrapCreated } from '../lib.js';
import {
  ConfirmButton, CopyButton, DuplicateWarning, EmptyState, ErrorBox, ListToolbar,
  Loading, Modal, Pagination, ScoreBar, TruncationNote,
} from '../components/ui.jsx';

const SORTERS = {
  name: (a, b) => String(a.name || '').localeCompare(String(b.name || '')),
  reliability_desc: (a, b) => (agentStats(b).reliability ?? -1) - (agentStats(a).reliability ?? -1),
  reliability_asc: (a, b) => (agentStats(a).reliability ?? Infinity) - (agentStats(b).reliability ?? Infinity),
  claims_desc: (a, b) => (agentStats(b).total ?? -1) - (agentStats(a).total ?? -1),
  newest: (a, b) => new Date(b.created_at || 0) - new Date(a.created_at || 0),
  oldest: (a, b) => new Date(a.created_at || 0) - new Date(b.created_at || 0),
};

const SORT_OPTIONS = [
  { value: 'name', label: 'Name A–Z' },
  { value: 'reliability_desc', label: 'Reliability: high to low' },
  { value: 'reliability_asc', label: 'Reliability: low to high' },
  { value: 'claims_desc', label: 'Most claims' },
  { value: 'newest', label: 'Newest first' },
  { value: 'oldest', label: 'Oldest first' },
];

export function EditAgentModal({ agent, onClose, onSaved }) {
  const [form, setForm] = useState({
    name: agent.name || '',
    model: agent.model || '',
    provider: agent.provider || '',
    description: agent.description || '',
  });
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState(null);
  const [staleWarned, setStaleWarned] = useState(false);
  const set = (key) => (e) => setForm((f) => ({ ...f, [key]: e.target.value }));

  async function save(e) {
    e.preventDefault();
    if (!form.name.trim()) { setError(new Error('Give the agent a name.')); return; }
    setSaving(true);
    setError(null);
    try {
      // Stale-edit guard: if the agent changed since this dialog
      // opened, warn once instead of silently overwriting.
      if (!staleWarned) {
        const fresh = await api.getAgent(agent.id).catch(() => null);
        const changed = fresh && ['name', 'model', 'provider', 'description']
          .some((k) => (fresh[k] || '') !== (agent[k] || ''));
        if (changed) {
          setStaleWarned(true);
          setError(new Error('This agent was changed elsewhere since you opened the editor. Review, then Save again to overwrite with your version.'));
          return;
        }
      }
      await api.updateAgent(agent.id, {
        name: form.name.trim(),
        model: form.model.trim(),
        provider: form.provider.trim(),
        description: form.description.trim(),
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
    <Modal title={`Edit agent: ${agent.name || agent.id}`} onClose={onClose}>
      <form onSubmit={save} noValidate>
        <div className="field">
          <label htmlFor="edit-agent-name">Name *</label>
          <input id="edit-agent-name" type="text" dir="auto" value={form.name} onChange={set('name')}
            data-autofocus="true" autoComplete="off" required maxLength={200}
            aria-label="Agent name" aria-invalid={Boolean(error) && !form.name.trim()}
            aria-describedby={error ? 'edit-agent-error' : undefined} />
        </div>
        <div className="field-row">
          <div className="field">
            <label htmlFor="edit-agent-model">Model</label>
            <input id="edit-agent-model" type="text" dir="auto" value={form.model} onChange={set('model')}
              autoComplete="off" maxLength={200} aria-label="Agent model" />
          </div>
          <div className="field">
            <label htmlFor="edit-agent-provider">Provider</label>
            <input id="edit-agent-provider" type="text" dir="auto" value={form.provider} onChange={set('provider')}
              autoComplete="off" maxLength={200} aria-label="Agent provider" />
          </div>
        </div>
        <div className="field">
          <label htmlFor="edit-agent-description">Description</label>
          <textarea id="edit-agent-description" dir="auto" value={form.description} maxLength={5000}
            onChange={set('description')} aria-label="Agent description" />
        </div>
        <div id="edit-agent-error"><ErrorBox error={error} title="Could not save agent" /></div>
        <div className="btn-row" style={{ justifyContent: 'flex-end' }}>
          <button type="button" className="btn btn-ghost" onClick={onClose}
            aria-label="Cancel editing agent">
            Cancel
          </button>
          <button type="submit" className="btn btn-primary" disabled={saving}
            aria-label="Save agent changes">
            {saving ? 'Saving…' : 'Save changes'}
          </button>
        </div>
      </form>
    </Modal>
  );
}

export default function Agents() {
  const { data: agents, error, loading, reload } = useAsync((s) => api.listAgents(s), []);
  const [form, setForm] = useState({ name: '', model: '', provider: '', description: '' });
  const [creating, setCreating] = useState(false);
  const [formError, setFormError] = useState(null);
  const [actionError, setActionError] = useState(null);
  const [duplicateWarning, setDuplicateWarning] = useState(null);
  const [providerFilter, setProviderFilter] = useState('');
  const [editing, setEditing] = useState(null);
  const navigate = useNavigate();

  const set = (key) => (e) => setForm((f) => ({ ...f, [key]: e.target.value }));

  const providers = [...new Set((agents || []).map((a) => a.provider).filter(Boolean))].sort();
  const preFiltered = (agents || []).filter(
    (a) => !providerFilter || a.provider === providerFilter,
  );
  const list = usePagedList(preFiltered, {
    sorters: SORTERS,
    defaultSort: 'name',
    getSearchText: (a) => [a.id, a.name, a.model, a.provider, a.description]
      .filter(Boolean).join(' '),
  });

  async function create(e) {
    e.preventDefault();
    if (!form.name.trim()) { setFormError(new Error('Give the agent a name.')); return; }
    setCreating(true);
    setFormError(null);
    setDuplicateWarning(null);
    try {
      const payload = { name: form.name.trim() };
      for (const key of ['model', 'provider', 'description']) {
        if (form[key].trim()) payload[key] = form[key].trim();
      }
      const response = await api.createAgent(payload);
      const { record: agent, duplicateOf } = unwrapCreated(response, 'agent');
      setForm({ name: '', model: '', provider: '', description: '' });
      if (duplicateOf !== null && duplicateOf !== undefined) {
        setDuplicateWarning({ duplicateOf, createdId: agent?.id });
        reload();
      } else if (agent?.id !== undefined) {
        navigate(`/agents/${agent.id}`);
      } else {
        reload();
      }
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
      {duplicateWarning && (
        <DuplicateWarning duplicateOf={duplicateWarning.duplicateOf}
          createdId={duplicateWarning.createdId} kind="agent" />
      )}

      <div className="grid grid-main-side">
        <section aria-labelledby="agents-h">
          <h2 id="agents-h" className="muted small" style={{ textTransform: 'uppercase', letterSpacing: '0.08em' }}>
            Registered agents{agents ? ` (${agents.length})` : ''}
          </h2>
          {loading && !agents && <Loading label="Loading agents…" />}
          {error && agents ? (
            <div className="alert alert-warn" role="alert">
              Refresh failed ({error.message}). Showing the last loaded agents.
              <button type="button" className="btn btn-small btn-ghost" onClick={reload}>Retry</button>
            </div>
          ) : (
            <ErrorBox error={error} onRetry={reload} title="Could not load agents" />
          )}
          {agents && isTruncatedList(agents) && (
            <TruncationNote count={agents.length} limit={LIST_LIMIT} noun="agents" />
          )}
          {agents && agents.length === 0 && (
            <EmptyState title="No agents registered">
              Register the first agent with the form, or seed the samples from the dashboard.
            </EmptyState>
          )}
          {agents && agents.length > 0 && (
            <>
              <ListToolbar
                idPrefix="agents"
                search={list.query} onSearch={list.setQuery}
                searchLabel="Search agents"
                searchPlaceholder="Name, model, provider…"
                sort={list.sort} onSort={list.setSort} sortOptions={SORT_OPTIONS}
                pageSize={list.pageSize} onPageSize={list.setPageSize}
                total={list.total}
              >
                <div className="field narrow">
                  <label htmlFor="agents-provider">Provider</label>
                  <select id="agents-provider" value={providerFilter}
                    aria-label="Filter agents by provider"
                    onChange={(e) => { setProviderFilter(e.target.value); list.setPage(1); }}>
                    <option value="">All providers</option>
                    {providers.map((p) => <option key={p} value={p}>{p}</option>)}
                  </select>
                </div>
              </ListToolbar>
              {list.paged.length === 0 ? (
                <EmptyState title="No agents match those filters">
                  Try a different search term or provider.
                </EmptyState>
              ) : (
                <div className="table-wrap" tabIndex={0} role="region"
                  aria-label="Registered agents table (scrollable)">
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
                      {list.paged.map((agent) => {
                        const stats = agentStats(agent);
                        return (
                          <tr key={agent.id}>
                            <td>
                              <Link to={`/agents/${agent.id}`}><strong><bdi>{agent.name || `Agent ${agent.id}`}</bdi></strong></Link>
                              <div className="muted small">
                                <bdi>{[agent.model, agent.provider].filter(Boolean).join(' · ') || 'model not recorded'}</bdi>
                              </div>
                              {agent.description && <div className="small" title={String(agent.description)}><bdi>{truncateText(agent.description, 200)}</bdi></div>}
                            </td>
                            <td><ScoreBar value={stats.reliability} /></td>
                            <td className="num">{stats.total ?? '—'}</td>
                            <td className="num">{stats.verified ?? '—'}</td>
                            <td className="num">{stats.failed ?? '—'}</td>
                            <td className="num">{pct(stats.passAtK)}</td>
                            <td className="num">{pct(stats.passPowK)}</td>
                            <td>
                              <span className="btn-row">
                                <Link className="btn btn-small btn-ghost" to={`/submit?agent=${agent.id}`}
                                  aria-label={`Submit a new claim for agent ${agent.name || agent.id}`}>
                                  New claim
                                </Link>
                                <button type="button" className="btn btn-small btn-ghost"
                                  aria-label={`Edit agent ${agent.name || agent.id}`}
                                  aria-haspopup="dialog"
                                  onClick={() => setEditing(agent)}>
                                  Edit
                                </button>
                                <CopyButton text={agentOneLiner(agent)}
                                  ariaLabel={`Copy one-line summary of agent ${agent.name || agent.id}`}>
                                  Copy summary
                                </CopyButton>
                                <ConfirmButton className="btn btn-small btn-danger"
                                  confirmLabel="Delete agent?"
                                  ariaLabel={`Delete agent ${agent.name || agent.id}`}
                                  onConfirm={() => remove(agent)}>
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
              <Pagination page={list.page} pageCount={list.pageCount} total={list.total}
                pageSize={list.pageSize} onPage={list.setPage} label="Agents pages" />
            </>
          )}
        </section>

        <section className="card" aria-labelledby="create-agent-h">
          <h2 id="create-agent-h">Register an agent</h2>
          <form onSubmit={create} noValidate>
            <div className="field">
              <label htmlFor="agent-name">Name *</label>
              <input id="agent-name" type="text" dir="auto" value={form.name} onChange={set('name')}
                placeholder="e.g. Codex worker #2" autoComplete="off" required maxLength={200}
                aria-invalid={Boolean(formError) && !form.name.trim()}
                aria-describedby={formError ? 'create-agent-error' : undefined} />
            </div>
            <div className="field">
              <label htmlFor="agent-model">Model</label>
              <input id="agent-model" type="text" dir="auto" value={form.model} onChange={set('model')}
                placeholder="e.g. gpt-5, claude-sonnet, llama-3.3-70b" autoComplete="off" maxLength={200} />
            </div>
            <div className="field">
              <label htmlFor="agent-provider">Provider</label>
              <input id="agent-provider" type="text" dir="auto" value={form.provider} onChange={set('provider')}
                placeholder="e.g. OpenAI, Anthropic, local" autoComplete="off" maxLength={200} />
            </div>
            <div className="field">
              <label htmlFor="agent-description">Description</label>
              <textarea id="agent-description" dir="auto" value={form.description} onChange={set('description')}
                placeholder="What this agent is used for…" maxLength={5000} />
            </div>
            <div id="create-agent-error"><ErrorBox error={formError} title="Could not create agent" /></div>
            <button type="submit" className="btn btn-primary" disabled={creating}
              aria-label="Register agent">
              {creating ? 'Registering…' : 'Register agent'}
            </button>
          </form>
        </section>
      </div>

      {editing && (
        <EditAgentModal agent={editing} onClose={() => setEditing(null)} onSaved={reload} />
      )}
    </>
  );
}
