import { useState } from 'react';
import { api, asArray } from '../api.js';
import { useAsync } from '../hooks.js';
import { fmtDate, pct, prettyJson, titleCase } from '../lib.js';
import {
  EmptyState, ErrorBox, Loading, ScoreBar, StatCard, VerdictBadge,
} from '../components/ui.jsx';

// The contract fixes the endpoints (POST /benchmark/run,
// GET /benchmark/results) but not the payload shape, so normalise
// defensively: bare array or envelope, expected/actual under several
// plausible key names, agreement as fraction or percent.
function normaliseResults(data) {
  if (!data) return null;
  const fixtures = asArray(data, 'fixtures', 'cases', 'results', 'entries');
  const summary = (data && typeof data === 'object' && !Array.isArray(data)) ? data : {};
  const rows = fixtures.map((f, i) => {
    const expected = f.expected_verdict ?? f.expected ?? f.expect ?? null;
    const actual = f.actual_verdict ?? f.actual ?? f.got ?? f.verdict ?? null;
    let passed = f.passed ?? f.agree ?? f.agreed ?? f.correct ?? f.match ?? null;
    if (passed === null && expected !== null && actual !== null) passed = expected === actual;
    return {
      key: f.id ?? f.name ?? i,
      name: f.name ?? f.title ?? f.id ?? `Fixture ${i + 1}`,
      description: f.description ?? f.detail ?? f.notes ?? null,
      claimType: f.claim_type ?? f.type ?? null,
      expected,
      actual,
      passed,
      score: f.score ?? null,
      raw: f,
    };
  });
  const decided = rows.filter((r) => r.passed !== null && r.passed !== undefined);
  const passedCount = summary.passed ?? summary.agreed ?? summary.correct
    ?? (decided.length ? decided.filter((r) => r.passed).length : null);
  const total = summary.total ?? summary.count ?? (rows.length || null);
  let agreement = summary.agreement ?? summary.agreement_rate ?? summary.accuracy ?? null;
  if (agreement === null && total && passedCount !== null) agreement = passedCount / total;
  return {
    rows,
    total,
    passedCount,
    agreement,
    ranAt: summary.ran_at ?? summary.finished_at ?? summary.created_at ?? summary.timestamp ?? null,
    raw: data,
  };
}

export default function Benchmark() {
  const [running, setRunning] = useState(false);
  const [runError, setRunError] = useState(null);
  const [justRan, setJustRan] = useState(false);

  const { data, error, loading, reload, setData } = useAsync(
    (signal) => api.benchmarkResults(signal).catch((err) => {
      // A 404 before the first run simply means "no results yet".
      if (err.status === 404) return null;
      throw err;
    }),
    [],
  );

  async function run() {
    setRunning(true);
    setRunError(null);
    setJustRan(false);
    try {
      const result = await api.runBenchmark();
      // The run endpoint may return the results directly; otherwise refetch.
      if (result && (Array.isArray(result) || asArray(result, 'fixtures', 'cases', 'results').length
        || result.agreement !== undefined || result.accuracy !== undefined)) {
        setData(result);
      } else {
        await reload();
      }
      setJustRan(true);
    } catch (err) {
      setRunError(err);
    } finally {
      setRunning(false);
    }
  }

  const results = normaliseResults(data);
  const hasResults = results && (results.rows.length > 0 || results.total);

  return (
    <>
      <div className="page-head">
        <div className="grow">
          <p className="eyebrow">Self-check</p>
          <h1>Benchmark</h1>
          <p>
            Offline fixtures with known ground truth — honest claims that must verify,
            lying claims that must be refuted, network changes that must be caught.
            Agreement is how often the engine&apos;s verdict matches the expected one.
            A verifier that cannot pass its own benchmark should not judge anyone.
          </p>
        </div>
        <button type="button" className="btn btn-primary" disabled={running} onClick={run}>
          {running ? 'Running fixtures…' : hasResults ? 'Run benchmark again' : 'Run benchmark'}
        </button>
      </div>

      <ErrorBox error={runError} title="Benchmark run failed" />
      {justRan && !runError && (
        <div className="alert alert-success" role="status">Benchmark finished — results below.</div>
      )}
      {loading && !data && <Loading label="Loading benchmark results…" />}
      <ErrorBox error={error} onRetry={reload} title="Could not load benchmark results" />

      {!loading && !error && !hasResults && (
        <EmptyState
          title="No benchmark results yet"
          action={(
            <button type="button" className="btn btn-primary" disabled={running} onClick={run}>
              {running ? 'Running fixtures…' : 'Run the benchmark'}
            </button>
          )}
        >
          The fixtures run offline against the verifier itself — no agents or network needed.
        </EmptyState>
      )}

      {hasResults && (
        <>
          <div className="stat-grid">
            <StatCard label="Agreement" value={pct(results.agreement, 1)}
              hint="verdicts matching ground truth" />
            <StatCard label="Fixtures passed"
              value={results.passedCount !== null && results.total
                ? `${results.passedCount} / ${results.total}` : '—'}
              hint="expected verdict reproduced" />
            <StatCard label="Fixtures" value={results.total ?? results.rows.length}
              hint={results.ranAt ? `last run ${fmtDate(results.ranAt)}` : 'in the offline suite'} />
          </div>

          {results.rows.length > 0 ? (
            <section className="card" aria-labelledby="fixtures-h">
              <h2 id="fixtures-h">Fixtures</h2>
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th scope="col">Result</th><th scope="col">Fixture</th>
                      <th scope="col">Expected</th><th scope="col">Engine verdict</th>
                      <th scope="col">Score</th><th scope="col">Detail</th>
                    </tr>
                  </thead>
                  <tbody>
                    {results.rows.map((row) => (
                      <tr key={row.key}>
                        <td>
                          {row.passed === null || row.passed === undefined
                            ? <span className="badge">unknown</span>
                            : row.passed
                              ? <span className="badge badge-pass">✓ agree</span>
                              : <span className="badge badge-fail">✕ disagree</span>}
                        </td>
                        <td>
                          <strong>{row.name}</strong>
                          {row.claimType && <div><span className="badge badge-kind">{titleCase(row.claimType)}</span></div>}
                          {row.description && <div className="muted small">{row.description}</div>}
                        </td>
                        <td>{row.expected ? <VerdictBadge verdict={row.expected} /> : <span className="muted">—</span>}</td>
                        <td>{row.actual ? <VerdictBadge verdict={row.actual} /> : <span className="muted">—</span>}</td>
                        <td>{row.score !== null && row.score !== undefined
                          ? <ScoreBar value={row.score} /> : <span className="muted">—</span>}</td>
                        <td>
                          <details className="evidence">
                            <summary>Raw</summary>
                            <pre className="code-block">{prettyJson(row.raw)}</pre>
                          </details>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          ) : (
            <section className="card" aria-labelledby="benchmark-raw-h">
              <h2 id="benchmark-raw-h">Results</h2>
              <p className="muted small">The backend returned a summary without per-fixture rows:</p>
              <pre className="code-block">{prettyJson(results.raw)}</pre>
            </section>
          )}
        </>
      )}
    </>
  );
}
