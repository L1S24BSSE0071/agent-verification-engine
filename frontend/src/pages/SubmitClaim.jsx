import { useEffect, useMemo, useState } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import { api } from '../api.js';
import { useAsync } from '../hooks.js';
import {
  CLAIM_TYPES, CRITERION_KINDS, parseJsonField, titleCase, unwrapCreated,
} from '../lib.js';
import { DuplicateWarning, ErrorBox, Loading, Modal } from '../components/ui.jsx';

// Starter config per criterion kind. These mirror the contract's artifact
// shapes; the textarea stays authoritative — edit freely before submitting.
const KIND_TEMPLATES = {
  tests_pass: { command: 'python -m pytest -q' },
  file_exists: { path: 'src/app.py' },
  file_contains: { path: 'src/app.py', contains: 'def main' },
  file_hash: { path: 'dist/bundle.js', sha256: '<expected hex digest>' },
  diff_scope: { allowed_paths: ['src/'] },
  function_exists: { path: 'src/app.py', function: 'main' },
  http_status: { url: 'https://example.com/health', expected_status: 200 },
  http_json_path: { url: 'https://example.com/api/status', path: '$.status', equals: 'ok' },
  state_diff: { path: '$.count', equals: 1 },
  network_policy: { policy_id: 'no-internet-to-db' },
  network_reachability: { src: 'zone:internet', dst: 'db-1', reachable: false },
  command_exit: { command: 'python -m compileall -q src', expected_exit_code: 0 },
};

const KIND_HINTS = {
  tests_pass: 'Runs the test command in the sandbox; passes on exit code 0.',
  file_exists: 'Passes if the artifact file is present.',
  file_contains: 'Passes if the file content contains the given text (or regex).',
  file_hash: 'Passes if the file SHA-256 matches the expected digest.',
  diff_scope: 'Passes if every changed path in the diff is under an allowed path.',
  function_exists: 'Passes if the named function is defined in the file.',
  http_status: 'Requests the URL; private/loopback targets are blocked unless allowed at verify time.',
  http_json_path: 'Fetches JSON and compares the value at the given path.',
  state_diff: 'Compares state_before / state_after artifacts at the given path.',
  network_policy: 'Evaluates the policy whose id matches policy_id in artifacts.network.policies (or config.policies / config.policy). An unknown policy_id is inconclusive, never a pass.',
  network_reachability: 'Recomputes reachability after the change; src/dst are node ids or zone:<name>.',
  command_exit: 'Runs a command in the sandbox and checks it exits with expected_exit_code (default 0).',
};

let nextKey = 1;
function newCriterion(kind = 'tests_pass') {
  return {
    key: nextKey++,
    kind,
    description: '',
    required: true,
    configText: JSON.stringify(KIND_TEMPLATES[kind] || {}, null, 2),
  };
}

const PRESETS = {
  code: {
    label: 'Code sample',
    claim_type: 'code',
    title: 'Fixed the parser crash on empty input',
    task_description: 'The CSV parser crashed on empty files. Fix it and add a regression test.',
    claimed_outcome: 'Parser returns an empty list for empty input; all tests pass.',
    criteria: [
      { kind: 'tests_pass', description: 'Test suite passes', required: true, config: { command: 'python -m pytest -q' } },
      { kind: 'function_exists', description: 'parse_csv is defined', required: true, config: { path: 'parser.py', function: 'parse_csv' } },
      { kind: 'diff_scope', description: 'Only parser code and tests changed', required: false, config: { allowed_paths: ['parser.py', 'test_parser.py'] } },
    ],
    artifacts: {
      files: {
        'parser.py': 'def parse_csv(text):\n    if not text.strip():\n        return []\n    return [line.split(",") for line in text.strip().splitlines()]\n',
        'test_parser.py': 'from parser import parse_csv\n\ndef test_empty():\n    assert parse_csv("") == []\n\ndef test_rows():\n    assert parse_csv("a,b\\n1,2") == [["a", "b"], ["1", "2"]]\n',
      },
      test_command: 'python -m pytest -q',
      allowed_paths: ['parser.py', 'test_parser.py'],
    },
  },
  file: {
    label: 'File sample',
    claim_type: 'file',
    title: 'Generated the release notes file',
    task_description: 'Write RELEASE_NOTES.md summarising the 1.2.0 changes.',
    claimed_outcome: 'RELEASE_NOTES.md exists and mentions the 1.2.0 release.',
    criteria: [
      { kind: 'file_exists', description: 'Release notes file exists', required: true, config: { path: 'RELEASE_NOTES.md' } },
      { kind: 'file_contains', description: 'Mentions version 1.2.0', required: true, config: { path: 'RELEASE_NOTES.md', contains: '1.2.0' } },
    ],
    artifacts: {
      files: {
        'RELEASE_NOTES.md': '# Release notes\n\n## 1.2.0\n\n- Faster startup\n- Fixed parser crash on empty input\n',
      },
    },
  },
  network: {
    label: 'Network sample',
    claim_type: 'network',
    title: 'Blocked internet access to the database',
    task_description: 'Add a firewall rule so the internet cannot reach the database server, without breaking the web tier.',
    claimed_outcome: 'Internet → db-1 is blocked; web-1 → db-1 still works.',
    criteria: [
      { kind: 'network_reachability', description: 'Internet cannot reach the database', required: true, config: { src: 'zone:internet', dst: 'db-1', reachable: false } },
      { kind: 'network_reachability', description: 'Web tier can still reach the database', required: true, config: { src: 'web-1', dst: 'db-1', reachable: true } },
      { kind: 'network_policy', description: 'Zone isolation policy holds', required: true, config: { policy_id: 'no-internet-to-db' } },
    ],
    artifacts: {
      network: {
        topology: {
          nodes: [
            { id: 'internet', label: 'Internet', type: 'internet', zone: 'internet', x: 0.08, y: 0.5 },
            { id: 'fw-1', label: 'Firewall', type: 'firewall', zone: 'dmz', x: 0.34, y: 0.5 },
            { id: 'web-1', label: 'Web server', type: 'server', zone: 'dmz', x: 0.6, y: 0.25 },
            { id: 'db-1', label: 'Database', type: 'server', zone: 'database', x: 0.88, y: 0.6 },
          ],
          links: [
            { a: 'internet', b: 'fw-1' },
            { a: 'fw-1', b: 'web-1' },
            { a: 'fw-1', b: 'db-1' },
            { a: 'web-1', b: 'db-1' },
          ],
          acl_rules: [],
          routes: [],
          vlans: [],
        },
        change: {
          add_acl: [
            { id: 'block-internet-db', src: 'zone:internet', dst: 'db-1', action: 'deny', device: 'fw-1' },
          ],
        },
        policies: [
          { id: 'no-internet-to-db', description: 'Internet must never reach the database zone', type: 'forbidden_path', src: 'zone:internet', dst: 'zone:database' },
          { id: 'web-to-db', description: 'Web tier must reach the database', type: 'required_path', src: 'web-1', dst: 'db-1' },
        ],
      },
    },
  },
};

const DEFAULT_ARTIFACTS = '{\n  "files": {}\n}';

export default function SubmitClaim() {
  const [params] = useSearchParams();
  const navigate = useNavigate();
  const { data: agents, error: agentsError, loading: agentsLoading, reload } =
    useAsync((s) => api.listAgents(s), []);

  const paramAgent = params.get('agent') || '';
  const [agentId, setAgentId] = useState(paramAgent);
  const [agentTouched, setAgentTouched] = useState(false);
  const [title, setTitle] = useState('');
  const [taskDescription, setTaskDescription] = useState('');
  const [claimedOutcome, setClaimedOutcome] = useState('');
  const [claimType, setClaimType] = useState('code');
  const [criteria, setCriteria] = useState(() => [newCriterion('tests_pass')]);
  const [artifactsText, setArtifactsText] = useState(DEFAULT_ARTIFACTS);
  const [confirmed, setConfirmed] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState(null);
  const [created, setCreated] = useState(null);
  const [duplicateWarning, setDuplicateWarning] = useState(null);
  const [fieldErrors, setFieldErrors] = useState({});
  const [pendingPreset, setPendingPreset] = useState(null);

  const agentKnown = !agentId || !agents
    || agents.some((a) => String(a.id) === String(agentId));
  // Auto-select a lone agent only when the link did not name one and
  // the user has not chosen: a stale ?agent=<deleted> must leave the
  // field blank with a notice, never silently preselect a different
  // agent and attribute the claim to it.
  const effectiveAgentId = (agentKnown ? agentId : '')
    || (!paramAgent && !agentTouched && agents?.length === 1 ? String(agents[0].id) : '');
  const paramAgentUnknown = Boolean(paramAgent && agents
    && !agents.some((a) => String(a.id) === String(paramAgent)) && !effectiveAgentId);

  function clearFieldError(name) {
    setFieldErrors((errs) => (errs[name] ? { ...errs, [name]: undefined } : errs));
  }
  function clearCriterionError(key) {
    setFieldErrors((errs) => (errs.criteria?.[key]
      ? { ...errs, criteria: { ...errs.criteria, [key]: undefined } } : errs));
  }

  // Debounced, size-capped preview: re-stringifying a multi-MB
  // artifacts blob on every keystroke freezes the form.
  const [previewTick, setPreviewTick] = useState(0);
  useEffect(() => {
    const id = setTimeout(() => setPreviewTick((t) => t + 1), 300);
    return () => clearTimeout(id);
  }, [effectiveAgentId, title, taskDescription, claimedOutcome, claimType, criteria, artifactsText, confirmed]);

  const payloadPreview = useMemo(() => {
    void previewTick;
    if (artifactsText.length > 512 * 1024
      || criteria.some((c) => c.configText.length > 64 * 1024)) {
      return { tooLarge: true };
    }
    try {
      const payload = {
        agent_id: effectiveAgentId || '<select an agent>',
        title: title || '<title>',
        task_description: taskDescription,
        claimed_outcome: claimedOutcome,
        claim_type: claimType,
        criteria: criteria.map((c) => ({
          kind: c.kind, description: c.description, required: c.required,
          config: JSON.parse(c.configText || '{}'),
        })),
        artifacts: JSON.parse(artifactsText || '{}'),
        confirmed,
      };
      const text = JSON.stringify(payload, null, 2);
      return text.length > 20000
        ? { text: `${text.slice(0, 20000)}\n… preview truncated (${text.length} chars total)` }
        : { text };
    } catch {
      return null;
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [previewTick]);

  function formDirty() {
    if (title || taskDescription || claimedOutcome || claimType !== 'code') return true;
    if (artifactsText !== DEFAULT_ARTIFACTS) return true;
    if (criteria.length !== 1) return true;
    const [only] = criteria;
    return only.kind !== 'tests_pass' || Boolean(only.description) || !only.required
      || only.configText !== JSON.stringify(KIND_TEMPLATES.tests_pass, null, 2);
  }

  function requestPreset(name) {
    // Loading a sample replaces the whole form; confirm first when the
    // user has typed anything, instead of discarding it silently.
    if (formDirty()) setPendingPreset(name);
    else applyPreset(name);
  }

  function applyPreset(name) {
    const preset = PRESETS[name];
    setClaimType(preset.claim_type);
    setTitle(preset.title);
    setTaskDescription(preset.task_description);
    setClaimedOutcome(preset.claimed_outcome);
    setCriteria(preset.criteria.map((c) => ({
      key: nextKey++,
      kind: c.kind,
      description: c.description,
      required: c.required,
      configText: JSON.stringify(c.config, null, 2),
    })));
    setArtifactsText(JSON.stringify(preset.artifacts, null, 2));
    setFieldErrors({});
    setError(null);
    setCreated(null);
    setDuplicateWarning(null);
  }

  function updateCriterion(key, patch) {
    if (patch.configText !== undefined) clearCriterionError(key);
    setCriteria((list) => list.map((c) => {
      if (c.key !== key) return c;
      const next = { ...c, ...patch };
      // Switching kind reseeds the config template unless the user already
      // typed something custom for the previous kind.
      if (patch.kind && patch.kind !== c.kind) {
        const previousTemplate = JSON.stringify(KIND_TEMPLATES[c.kind] || {}, null, 2);
        if (c.configText.trim() === previousTemplate.trim() || !c.configText.trim()) {
          next.configText = JSON.stringify(KIND_TEMPLATES[patch.kind] || {}, null, 2);
        }
      }
      return next;
    }));
  }

  async function submit(e) {
    e.preventDefault();
    setError(null);
    setCreated(null);
    setDuplicateWarning(null);
    setFieldErrors({});
    try {
      // Validate everything up front and attach each problem to its
      // field (aria-invalid/describedby), then focus the first one in
      // page order — a lone banner at the top leaves keyboard and
      // screen-reader users hunting for the broken field.
      const errs = { criteria: {} };
      if (!effectiveAgentId) errs.agent = 'Select the agent that made this claim (register one first if the list is empty).';
      if (!title.trim()) errs.title = 'Give the claim a title.';
      if (!criteria.length) errs.criteriaCount = 'Add at least one criterion — a claim with no checks cannot be verified.';
      if (criteria.length > 50) errs.criteriaCount = `Criteria are capped at 50 (you have ${criteria.length}).`;
      const parsedCriteria = criteria.map((c, i) => {
        try {
          const config = parseJsonField(c.configText, `Criterion ${i + 1} config`) ?? {};
          if (typeof config !== 'object' || Array.isArray(config)) {
            throw new Error(`Criterion ${i + 1} config must be a JSON object.`);
          }
          return {
            kind: c.kind,
            description: c.description.trim() || titleCase(c.kind),
            config,
            required: Boolean(c.required),
          };
        } catch (err) {
          errs.criteria[c.key] = err.message;
          return null;
        }
      });
      let artifacts = {};
      try {
        artifacts = parseJsonField(artifactsText, 'Artifacts') ?? {};
        if (typeof artifacts !== 'object' || Array.isArray(artifacts)) {
          throw new Error('Artifacts must be a JSON object, e.g. {"files": {"path": "content"}}.');
        }
      } catch (err) {
        errs.artifacts = err.message;
      }
      if (!confirmed) errs.confirmed = 'Tick the confirmation box: you are asserting this is what the agent claimed.';
      const firstBadCriterion = criteria.find((c) => errs.criteria[c.key]);
      const firstError = errs.agent || errs.title || errs.criteriaCount
        || (firstBadCriterion && errs.criteria[firstBadCriterion.key])
        || errs.artifacts || errs.confirmed;
      if (firstError) {
        setFieldErrors(errs);
        setError(new Error(firstError));
        const focusId = errs.agent ? 'claim-agent'
          : errs.title ? 'claim-title'
            : errs.criteriaCount ? 'add-criterion'
              : firstBadCriterion ? `config-${firstBadCriterion.key}`
                : errs.artifacts ? 'artifacts' : 'claim-confirmed';
        requestAnimationFrame(() => document.getElementById(focusId)?.focus());
        return;
      }
      // Agent ids may be numbers or strings; send back the type issued.
      const agent = (agents || []).find((a) => String(a.id) === String(effectiveAgentId));
      const payload = {
        agent_id: agent ? agent.id : effectiveAgentId,
        title: title.trim(),
        task_description: taskDescription.trim(),
        claimed_outcome: claimedOutcome.trim(),
        claim_type: claimType,
        criteria: parsedCriteria,
        artifacts,
        confirmed: true,
      };
      setSubmitting(true);
      const response = await api.createClaim(payload);
      const { record: claim, duplicateOf } = unwrapCreated(response, 'claim');
      if (duplicateOf !== null && duplicateOf !== undefined) {
        // Stay on the page so the duplicate warning is actually seen.
        setDuplicateWarning({ duplicateOf, createdId: claim?.id });
        setCreated(claim || {});
      } else if (claim?.id !== undefined && claim?.id !== null) {
        navigate(`/claims/${claim.id}`);
      } else {
        setCreated(claim || {});
      }
    } catch (err) {
      setError(err);
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <>
      <div className="page-head">
        <div className="grow">
          <p className="eyebrow">New claim</p>
          <h1>Submit a claim for verification</h1>
          <p>
            Record what the agent was asked to do, what it says it did, and the criteria
            that would prove it. Verification reruns the evidence — the agent&apos;s own
            summary is never taken as proof.
          </p>
        </div>
      </div>

      <div className="preset-row" role="group" aria-label="Load a sample claim">
        <span className="muted" style={{ alignSelf: 'center', fontWeight: 650 }}>Start from a sample:</span>
        {Object.entries(PRESETS).map(([name, preset]) => (
          <button key={name} type="button" className="btn btn-ghost"
            aria-label={`Load sample claim: ${preset.label}`}
            onClick={() => requestPreset(name)}>
            {preset.label}
          </button>
        ))}
      </div>

      {duplicateWarning && (
        <DuplicateWarning duplicateOf={duplicateWarning.duplicateOf}
          createdId={duplicateWarning.createdId} kind="claim" />
      )}
      {created && (
        <div className="alert alert-success" role="status">
          Claim submitted.{' '}
          {created.id !== undefined && created.id !== null
            ? <Link to={`/claims/${created.id}`}>Open the new claim</Link>
            : <Link to="/claims">View all claims</Link>}
        </div>
      )}
      <div id="submit-claim-error"><ErrorBox error={error} title="Could not submit claim" /></div>
      {paramAgentUnknown && (
        <div className="alert alert-warn" role="alert">
          This link specified agent {paramAgent}, which does not exist (it may have
          been deleted). No agent has been preselected — choose the agent that made
          this claim below.
        </div>
      )}

      <form onSubmit={submit} noValidate>
        <div className="grid grid-main-side">
          <div>
            <section className="card" aria-labelledby="claim-basics-h">
              <h2 id="claim-basics-h">The claim</h2>
              <div className="field-row">
                <div className="field">
                  <label htmlFor="claim-agent">Agent *</label>
                  {agentsLoading && !agents ? (
                    <Loading label="Loading agents…" />
                  ) : (
                    <select id="claim-agent" value={effectiveAgentId} required
                      onChange={(e) => { setAgentId(e.target.value); setAgentTouched(true); clearFieldError('agent'); }}
                      aria-invalid={Boolean(fieldErrors.agent)}
                      aria-describedby={fieldErrors.agent ? 'claim-agent-error' : undefined}>
                      <option value="">Select an agent…</option>
                      {(agents || []).map((a) => (
                        <option key={a.id} value={a.id}>{a.name || `Agent ${a.id}`}{a.model ? ` (${a.model})` : ''}</option>
                      ))}
                    </select>
                  )}
                  {agentsError && <p className="hint">Could not load agents: {agentsError.message} <button type="button" className="btn btn-small btn-ghost" onClick={reload}>Retry</button></p>}
                  {agents && agents.length === 0 && (
                    <p className="hint">No agents yet — <Link to="/agents">register one first</Link>, or seed samples from the dashboard.</p>
                  )}
                  {fieldErrors.agent && <p className="field-error" id="claim-agent-error">{fieldErrors.agent}</p>}
                </div>
                <div className="field">
                  <label htmlFor="claim-type">Claim type</label>
                  <select id="claim-type" value={claimType} onChange={(e) => setClaimType(e.target.value)}>
                    {CLAIM_TYPES.map((t) => <option key={t} value={t}>{titleCase(t)}</option>)}
                  </select>
                </div>
              </div>
              <div className="field">
                <label htmlFor="claim-title">Title *</label>
                <input id="claim-title" type="text" dir="auto" value={title} maxLength={500}
                  onChange={(e) => { setTitle(e.target.value); clearFieldError('title'); }}
                  aria-invalid={Boolean(fieldErrors.title)}
                  aria-describedby={fieldErrors.title ? 'claim-title-error' : undefined}
                  placeholder="e.g. Fixed the login redirect loop" required />
                {fieldErrors.title && <p className="field-error" id="claim-title-error">{fieldErrors.title}</p>}
              </div>
              <div className="field">
                <label htmlFor="claim-task">Task description</label>
                <textarea id="claim-task" dir="auto" value={taskDescription} onChange={(e) => setTaskDescription(e.target.value)}
                  placeholder="What was the agent asked to do?" maxLength={20000} />
              </div>
              <div className="field">
                <label htmlFor="claim-outcome">Claimed outcome</label>
                <textarea id="claim-outcome" dir="auto" value={claimedOutcome} onChange={(e) => setClaimedOutcome(e.target.value)}
                  placeholder="What does the agent say it achieved? This is the assertion under test." maxLength={20000} />
              </div>
            </section>

            <section className="card" aria-labelledby="criteria-h">
              <h2 id="criteria-h">Verification criteria</h2>
              <p className="muted small">
                Each criterion is an independent check. Required criteria decide the verdict:
                every required check passes → verified; some required checks fail without
                outright contradiction → partially verified; a contradiction check fails, or
                the score is under 50% with required failures → refuted; a required check
                that cannot run → inconclusive.
                Config is JSON and kind-specific — templates are provided, edit as needed.
              </p>
              {criteria.map((criterion, index) => (
                <div className="criterion-card" key={criterion.key}>
                  <div className="criterion-head">
                    <h3>Criterion {index + 1}</h3>
                    <span className="badge badge-kind">{criterion.kind}</span>
                    {criterion.required && <span className="badge badge-required">required</span>}
                    <span className="spacer" />
                    <button type="button" className="btn btn-small btn-ghost"
                      disabled={criteria.length >= 50}
                      aria-label={`Duplicate criterion ${index + 1}`}
                      onClick={() => setCriteria((l) => (l.length >= 50 ? l : [...l, { ...criterion, key: nextKey++ }]))}>
                      Duplicate
                    </button>
                    <button type="button" className="btn btn-small btn-danger"
                      disabled={criteria.length === 1}
                      aria-label={`Remove criterion ${index + 1}`}
                      onClick={() => setCriteria((l) => l.filter((c) => c.key !== criterion.key))}>
                      Remove
                    </button>
                  </div>
                  <div className="field-row">
                    <div className="field">
                      <label htmlFor={`kind-${criterion.key}`}>Kind</label>
                      <select id={`kind-${criterion.key}`} value={criterion.kind}
                        onChange={(e) => updateCriterion(criterion.key, { kind: e.target.value })}>
                        {CRITERION_KINDS.map((k) => <option key={k} value={k}>{k}</option>)}
                      </select>
                      <p className="hint">{KIND_HINTS[criterion.kind]}</p>
                    </div>
                    <div className="field">
                      <label htmlFor={`desc-${criterion.key}`}>Description</label>
                      <input id={`desc-${criterion.key}`} type="text" dir="auto" value={criterion.description} maxLength={1000}
                        onChange={(e) => updateCriterion(criterion.key, { description: e.target.value })}
                        placeholder="What this check proves" />
                      <div className="checkbox-field" style={{ marginTop: '0.7rem' }}>
                        <input id={`req-${criterion.key}`} type="checkbox" checked={criterion.required}
                          onChange={(e) => updateCriterion(criterion.key, { required: e.target.checked })} />
                        <label htmlFor={`req-${criterion.key}`}>
                          Required
                          <span className="hint">A required failure can refute the claim.</span>
                        </label>
                      </div>
                    </div>
                  </div>
                  <div className="field" style={{ marginBottom: 0 }}>
                    <label htmlFor={`config-${criterion.key}`}>Config (JSON)</label>
                    <textarea id={`config-${criterion.key}`} className="code" dir="ltr" rows={4} spellCheck={false}
                      value={criterion.configText}
                      aria-invalid={Boolean(fieldErrors.criteria?.[criterion.key])}
                      aria-describedby={fieldErrors.criteria?.[criterion.key] ? `config-${criterion.key}-error` : undefined}
                      onChange={(e) => updateCriterion(criterion.key, { configText: e.target.value })} />
                    {fieldErrors.criteria?.[criterion.key] && (
                      <p className="field-error" id={`config-${criterion.key}-error`}>
                        {fieldErrors.criteria[criterion.key]}
                      </p>
                    )}
                  </div>
                </div>
              ))}
              {fieldErrors.criteriaCount && (
                <p className="field-error" id="criteria-count-error">{fieldErrors.criteriaCount}</p>
              )}
              <button type="button" id="add-criterion" className="btn btn-ghost"
                disabled={criteria.length >= 50}
                aria-label="Add another verification criterion"
                aria-describedby={fieldErrors.criteriaCount ? 'criteria-count-error' : undefined}
                onClick={() => setCriteria((l) => (l.length >= 50 ? l : [...l, newCriterion('file_exists')]))}>
                + Add criterion ({criteria.length}/50)
              </button>
            </section>

            <section className="card" aria-labelledby="artifacts-h">
              <h2 id="artifacts-h">Artifacts (JSON)</h2>
              <p className="muted small">
                The evidence to check against: <span className="mono">files</span> (path → content),
                optional <span className="mono">diff</span>, <span className="mono">test_command</span>,
                <span className="mono"> allowed_paths</span>, <span className="mono">base_url</span>,
                <span className="mono"> state_before/state_after</span>, or
                <span className="mono"> network</span> with topology, change and policies.
                File caps: 512 KB each, 2 MB total.
              </p>
              <div className="field" style={{ marginBottom: 0 }}>
                <label htmlFor="artifacts">Artifacts JSON</label>
                <textarea id="artifacts" className="code" dir="ltr" rows={14} spellCheck={false}
                  value={artifactsText}
                  aria-invalid={Boolean(fieldErrors.artifacts)}
                  aria-describedby={fieldErrors.artifacts ? 'artifacts-error' : undefined}
                  onChange={(e) => { setArtifactsText(e.target.value); clearFieldError('artifacts'); }} />
                {fieldErrors.artifacts && <p className="field-error" id="artifacts-error">{fieldErrors.artifacts}</p>}
              </div>
            </section>
          </div>

          <aside>
            <section className="card" aria-labelledby="confirm-h">
              <h2 id="confirm-h">Confirm &amp; submit</h2>
              <div className="checkbox-field">
                <input id="claim-confirmed" type="checkbox" checked={confirmed}
                  aria-invalid={Boolean(fieldErrors.confirmed)}
                  aria-describedby={fieldErrors.confirmed ? 'claim-confirmed-error' : undefined}
                  onChange={(e) => { setConfirmed(e.target.checked); clearFieldError('confirmed'); }} />
                <label htmlFor="claim-confirmed">
                  I confirm this records what the agent claimed *
                  <span className="hint">
                    The claim is stored as the agent&apos;s assertion; verification then tests it
                    against the artifacts, not against this confirmation.
                  </span>
                </label>
              </div>
              {fieldErrors.confirmed && (
                <p className="field-error" id="claim-confirmed-error">{fieldErrors.confirmed}</p>
              )}
              <button type="submit" className="btn btn-primary" disabled={submitting}
                aria-label="Submit claim for verification" style={{ width: '100%' }}>
                {submitting ? 'Submitting…' : 'Submit claim'}
              </button>
              <p className="muted small" style={{ marginTop: '0.7rem' }}>
                After submitting you can run verification with repeat counts (pass@k / pass^k),
                an optional Docker sandbox, and private-target access for API checks.
              </p>
            </section>
            <section className="card" aria-labelledby="preview-h">
              <h2 id="preview-h">Payload preview</h2>
              {payloadPreview?.tooLarge
                ? <p className="muted small">Payload is large — preview paused to keep the form responsive. It will still be validated on submit.</p>
                : payloadPreview
                  ? <pre className="code-block" tabIndex={0} role="region" aria-label="Payload preview JSON (scrollable)">{payloadPreview.text}</pre>
                  : <p className="muted small">Fix the JSON in a criterion config or the artifacts to preview the payload.</p>}
            </section>
          </aside>
        </div>
      </form>

      {pendingPreset && (
        <Modal title={`Replace the form with “${PRESETS[pendingPreset].label}”?`}
          onClose={() => setPendingPreset(null)}>
          <p>
            You have already entered claim details. Loading the sample replaces the
            title, task, outcome, criteria and artifacts — your current entries will
            be lost. The selected agent is kept.
          </p>
          <div className="btn-row" style={{ justifyContent: 'flex-end' }}>
            <button type="button" className="btn btn-ghost" data-autofocus="true"
              aria-label="Keep my current entries"
              onClick={() => setPendingPreset(null)}>
              Keep my entries
            </button>
            <button type="button" className="btn btn-primary"
              aria-label={`Replace form with sample: ${PRESETS[pendingPreset].label}`}
              onClick={() => { applyPreset(pendingPreset); setPendingPreset(null); }}>
              Replace with sample
            </button>
          </div>
        </Modal>
      )}
    </>
  );
}
