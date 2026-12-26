import { useState } from 'react';
import { api, downloadJson, getApiKey, setApiKey } from '../api.js';
import { useAsync } from '../hooks.js';
import { claimImportBundles, importAllPayload, titleCase, truncateText } from '../lib.js';
import { ErrorBox, ImportFileButton, Modal } from './ui.jsx';

// Flatten the masked /settings payload one level for display. Values are
// shown exactly as the backend returns them (secrets arrive masked).
function flattenSettings(settings) {
  if (!settings || typeof settings !== 'object') return [];
  const rows = [];
  for (const [key, value] of Object.entries(settings)) {
    if (value && typeof value === 'object' && !Array.isArray(value)) {
      for (const [subKey, subValue] of Object.entries(value)) {
        rows.push([`${key}.${subKey}`, subValue]);
      }
    } else {
      rows.push([key, value]);
    }
  }
  return rows;
}

function renderValue(value) {
  if (value === null || value === undefined || value === '') return <span className="muted">not set</span>;
  if (typeof value === 'boolean') {
    return <span className={`badge ${value ? 'badge-pass' : 'badge-fail'}`}>{value ? 'on' : 'off'}</span>;
  }
  if (Array.isArray(value)) {
    return value.length
      ? truncateText(value.map((v) => (v && typeof v === 'object' ? JSON.stringify(v) : String(v))).join(', '), 300)
      : <span className="muted">none</span>;
  }
  if (typeof value === 'object') return <span className="mono">{truncateText(JSON.stringify(value), 300)}</span>;
  return <span className="mono">{truncateText(String(value), 300)}</span>;
}

// Dashboard settings/status card: masked backend settings, the browser-side
// API key, whole-database export/import, and the typed-DELETE clear-all.
export default function SettingsCard({ onDataChanged }) {
  const { data: settings, error: settingsError, loading, reload } =
    useAsync((s) => api.settings(s), []);
  const [keyInput, setKeyInput] = useState('');
  const [keySaved, setKeySaved] = useState(() => Boolean(getApiKey()));
  const [busy, setBusy] = useState('');
  const [actionError, setActionError] = useState(null);
  const [notice, setNotice] = useState(null);
  const [clearOpen, setClearOpen] = useState(false);
  const [clearText, setClearText] = useState('');

  async function run(label, fn, successMessage) {
    setBusy(label); setActionError(null); setNotice(null);
    try {
      await fn();
      if (successMessage) setNotice(successMessage);
    } catch (err) {
      setActionError(err);
    } finally {
      setBusy('');
    }
  }

  function saveKey(e) {
    e.preventDefault();
    if (!keyInput.trim()) {
      setActionError(new Error('Enter an API key to save, or use Clear key to remove the saved one.'));
      return;
    }
    setActionError(null);
    setApiKey(keyInput.trim());
    setKeySaved(true);
    setKeyInput('');
    setNotice('API key saved in this browser and sent as X-API-Key on every request.');
    reload();
    onDataChanged?.();
  }

  function clearKey() {
    setApiKey('');
    setKeyInput('');
    setKeySaved(false);
    setNotice('API key cleared from this browser.');
    reload();
    onDataChanged?.();
  }

  async function clearAll() {
    await run('clear-all', async () => {
      await api.clearAllData();
      setClearOpen(false);
      setClearText('');
      reload();
      onDataChanged?.();
    }, 'All data cleared. Agents, claims and verifications were deleted.');
  }

  const rows = flattenSettings(settings);

  return (
    <section className="card" aria-labelledby="settings-h">
      <h2 id="settings-h">Settings &amp; data</h2>
      {!clearOpen && <ErrorBox error={actionError} title="Action failed" />}
      {notice && <div className="alert alert-success" role="status">{notice}</div>}

      <h3>Backend settings (masked)</h3>
      {loading && !settings && <p className="muted" role="status">Loading settings…</p>}
      {settingsError && (
        <p className="muted small" role="status">
          Settings are unavailable right now ({settingsError.message}). The rest of the
          dashboard still works; check the backend and
          {' '}<button type="button" className="btn btn-small btn-ghost" onClick={reload}
            aria-label="Retry loading backend settings">retry</button>.
        </p>
      )}
      {settings && rows.length === 0 && <p className="muted small">The backend reported no settings.</p>}
      {rows.length > 0 && (
        <dl className="kv settings-kv">
          {rows.map(([key, value]) => (
            <div key={key}>
              <dt>{titleCase(key.replace(/\./g, ' · '))}</dt>
              <dd>{renderValue(value)}</dd>
            </div>
          ))}
        </dl>
      )}

      <h3 style={{ marginTop: '1.2rem' }}>API key (this browser)</h3>
      <p className="muted small">
        If the backend requires an API key, save it here. It is stored only in this
        browser&apos;s local storage and sent as the <span className="mono">X-API-Key</span> header.
        {keySaved ? ' A key is currently saved.' : ' No key is currently saved.'}
      </p>
      <form onSubmit={saveKey} className="btn-row api-key-form" aria-label="API key settings">
        <div className="field" style={{ flex: '1 1 260px', marginBottom: 0 }}>
          <label htmlFor="ave-api-key-input">API key</label>
          <input id="ave-api-key-input" type="password" value={keyInput}
            autoComplete="off" spellCheck={false}
            placeholder={keySaved ? 'Saved — enter a new key to replace it' : 'Enter API key'}
            aria-label="API key"
            aria-invalid={Boolean(actionError) && !keyInput.trim()}
            onChange={(e) => setKeyInput(e.target.value)} />
        </div>
        <button type="submit" className="btn btn-primary" aria-label="Save API key">
          Save key
        </button>
        <button type="button" className="btn btn-ghost" disabled={!keySaved}
          aria-label="Clear saved API key" onClick={clearKey}>
          Clear key
        </button>
      </form>

      <h3 style={{ marginTop: '1.2rem' }}>Export, import &amp; clear</h3>
      <p className="muted small">
        Export downloads the whole database as JSON: agents, every claim bundle
        including its verification history, and benchmark results (queued/running
        runs restore as failed). Import restores such a file — files up to 64 MB
        are accepted and imported in batches with progress and cancel, each batch
        validated before it is written. Clearing deletes everything and cannot be
        undone — export first.
      </p>
      <div className="btn-row">
        <button type="button" className="btn btn-ghost" disabled={busy === 'export-all'}
          aria-label="Export all data as JSON"
          onClick={() => run('export-all', async () => {
            downloadJson(await api.exportAll(), 'agent-verification-engine-export.json');
          }, 'Export downloaded.')}>
          {busy === 'export-all' ? 'Preparing…' : 'Export all data (.json)'}
        </button>
        <ImportFileButton
          ariaLabel="Import all data from a JSON export file"
          onError={setActionError}
          onImport={async (parsed, _file, control) => {
            const bundles = claimImportBundles(parsed);
            // Import in batches of 100 bundles: a 64 MB export becomes
            // many bounded requests with progress/cancel between them.
            // Agents/benchmark metadata rides only on the first batch.
            const BATCH = 100;
            let imported = 0;
            let restored = 0;
            let sawResults = false;
            try {
              await run('import-all', async () => {
                for (let start = 0; start < Math.max(bundles.length, 1); start += BATCH) {
                  if (control?.cancelled()) {
                    setNotice(`Import cancelled after ${imported} of ${bundles.length} claim(s). `
                      + 'Batches already imported were kept.');
                    return;
                  }
                  const batch = bundles.slice(start, start + BATCH);
                  control?.setProgress(
                    `Importing claims ${start + 1}–${start + batch.length} of ${bundles.length}…`);
                  // eslint-disable-next-line no-await-in-loop
                  const result = await api.importAll(
                    importAllPayload(parsed, batch, start === 0));
                  imported += result?.imported ?? batch.length;
                  if (Array.isArray(result?.results)) {
                    sawResults = true;
                    restored += result.results
                      .reduce((sum, r) => sum + (r.imported_verifications || 0), 0);
                  }
                }
                setNotice(`Imported ${imported} claim(s)`
                  + `${sawResults ? ` with ${restored} verification(s) restored` : ''}. `
                  + 'The dashboard has been refreshed.');
              });
            } finally {
              // Even a failed/partial import refreshes what is shown.
              reload();
              onDataChanged?.();
            }
          }}>
          Import data (.json)
        </ImportFileButton>
        <button type="button" className="btn btn-danger"
          aria-label="Clear all data"
          onClick={() => { setClearText(''); setClearOpen(true); }}>
          Clear all data…
        </button>
      </div>

      {clearOpen && (
        <Modal title="Clear all data?" onClose={() => setClearOpen(false)}>
          <p>
            This permanently deletes <strong>all</strong> agents, claims and
            verifications from the backend. There is no undo. Export your data
            first if you might need it again.
          </p>
          <div className="field">
            <label htmlFor="clear-all-confirm">
              Type <span className="mono">DELETE</span> to confirm
            </label>
            <input id="clear-all-confirm" type="text" value={clearText}
              data-autofocus="true" autoComplete="off" spellCheck={false}
              aria-label="Type DELETE to confirm clearing all data"
              aria-describedby="clear-all-hint"
              placeholder="DELETE"
              onChange={(e) => setClearText(e.target.value)} />
            <p className="hint" id="clear-all-hint">
              The delete button stays disabled until you type DELETE exactly.
            </p>
          </div>
          <ErrorBox error={actionError} title="Clear failed" />
          <div className="btn-row" style={{ justifyContent: 'flex-end' }}>
            <button type="button" className="btn btn-ghost"
              aria-label="Cancel clearing all data"
              onClick={() => setClearOpen(false)}>
              Cancel
            </button>
            <button type="button" className="btn btn-danger"
              disabled={clearText !== 'DELETE' || busy === 'clear-all'}
              aria-label="Permanently delete all data"
              onClick={clearAll}>
              {busy === 'clear-all' ? 'Deleting…' : 'Delete everything'}
            </button>
          </div>
        </Modal>
      )}
    </section>
  );
}
