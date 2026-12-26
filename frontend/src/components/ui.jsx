import { useEffect, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { pct, titleCase, verdictLabel } from '../lib.js';

export function Loading({ label = 'Loading…' }) {
  return (
    <div className="state-box" role="status" aria-live="polite">
      <span className="spinner" aria-hidden="true" />
      <p>{label}</p>
    </div>
  );
}

export function ErrorBox({ error, onRetry, title = 'Something went wrong' }) {
  if (!error) return null;
  return (
    <div className="alert alert-error" role="alert">
      <strong>{title}.</strong> {error.message || String(error)}
      {onRetry && (
        <button type="button" className="btn btn-small btn-ghost" onClick={onRetry}>
          Retry
        </button>
      )}
    </div>
  );
}

export function EmptyState({ title, children, action }) {
  return (
    <div className="state-box state-empty">
      <h3>{title}</h3>
      {children && <p>{children}</p>}
      {action}
    </div>
  );
}

export function VerdictBadge({ verdict, status }) {
  if (!verdict) {
    return <span className={`badge badge-status-${status || 'pending'}`}>{titleCase(status || 'pending')}</span>;
  }
  return <span className={`badge badge-verdict-${verdict}`}>{verdictLabel(verdict)}</span>;
}

export function StatusBadge({ status }) {
  if (!status) return <span className="muted">—</span>;
  return <span className={`badge badge-status-${status}`}>{titleCase(status)}</span>;
}

export function ScoreBar({ value, label }) {
  const f = value === null || value === undefined ? null : Number(value) > 1 ? Number(value) / 100 : Number(value);
  if (f === null || !Number.isFinite(f)) return <span className="muted">—</span>;
  const clamped = Math.max(0, Math.min(1, f));
  return (
    <span className="score-bar" role="img" aria-label={label || `Score ${pct(clamped)}`}>
      <span className="score-track"><span className="score-fill" style={{ width: `${clamped * 100}%` }} /></span>
      <span className="score-value">{pct(clamped)}</span>
    </span>
  );
}

export function StatCard({ label, value, hint, to }) {
  const body = (
    <>
      <span className="stat-label">{label}</span>
      <span className="stat-value">{value}</span>
      {hint && <span className="stat-hint">{hint}</span>}
    </>
  );
  return to
    ? <Link className="stat-card stat-card-link" to={to}>{body}</Link>
    : <div className="stat-card">{body}</div>;
}

// Donut of verdict counts. Pure SVG, no chart library.
export function VerdictDonut({ counts }) {
  const segments = [
    { key: 'verified', label: 'Verified', color: 'var(--verdict-verified)' },
    { key: 'partially_verified', label: 'Partially verified', color: 'var(--verdict-partial)' },
    { key: 'refuted', label: 'Refuted', color: 'var(--verdict-refuted)' },
    { key: 'inconclusive', label: 'Inconclusive', color: 'var(--verdict-inconclusive)' },
  ];
  const total = segments.reduce((sum, s) => sum + (counts[s.key] || 0), 0);
  const r = 52;
  const circumference = 2 * Math.PI * r;
  let offset = 0;
  return (
    <div className="donut-wrap">
      <svg viewBox="0 0 140 140" className="donut" role="img"
        aria-label={total ? `Verdicts: ${segments.map((s) => `${s.label} ${counts[s.key] || 0}`).join(', ')}` : 'No verdicts yet'}>
        <circle cx="70" cy="70" r={r} className="donut-track" />
        {total > 0 && segments.map((s) => {
          const value = counts[s.key] || 0;
          if (!value) return null;
          const length = (value / total) * circumference;
          const el = (
            <circle key={s.key} cx="70" cy="70" r={r} className="donut-segment"
              stroke={s.color}
              strokeDasharray={`${Math.max(length - 2, 0)} ${circumference - length + 2}`}
              strokeDashoffset={-offset} />
          );
          offset += length;
          return el;
        })}
        <text x="70" y="66" textAnchor="middle" className="donut-total">{total}</text>
        <text x="70" y="84" textAnchor="middle" className="donut-caption">verdicts</text>
      </svg>
      <ul className="donut-legend">
        {segments.map((s) => (
          <li key={s.key}>
            <span className="legend-dot" style={{ background: s.color }} aria-hidden="true" />
            <span>{s.label}</span>
            <strong>{counts[s.key] || 0}</strong>
          </li>
        ))}
      </ul>
    </div>
  );
}

export function ConfirmButton({ children, confirmLabel, onConfirm, className = 'btn btn-danger', disabled }) {
  // Two-step inline confirm: first click arms, second executes. Avoids
  // window.confirm and keeps the destructive action explicit.
  return <ConfirmButtonInner {...{ children, confirmLabel, onConfirm, className, disabled }} />;
}

function ConfirmButtonInner({ children, confirmLabel, onConfirm, className, disabled }) {
  const [armed, setArmed] = useState(false);
  const timer = useRef(null);
  useEffect(() => () => clearTimeout(timer.current), []);
  if (!armed) {
    return (
      <button type="button" className={className} disabled={disabled}
        onClick={() => { setArmed(true); timer.current = setTimeout(() => setArmed(false), 4000); }}>
        {children}
      </button>
    );
  }
  return (
    <span className="confirm-inline">
      <button type="button" className={className} disabled={disabled}
        onClick={() => { setArmed(false); onConfirm(); }}>
        {confirmLabel || 'Confirm?'}
      </button>
      <button type="button" className="btn btn-ghost" onClick={() => setArmed(false)}>Cancel</button>
    </span>
  );
}
