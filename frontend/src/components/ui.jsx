import { Component, useEffect, useId, useRef, useState } from 'react';
import { Link, useLocation } from 'react-router-dom';
import { copyText, pct, titleCase, verdictLabel } from '../lib.js';

export function Loading({ label = 'Loading…' }) {
  return (
    <div className="state-box" role="status" aria-live="polite">
      <span className="spinner" aria-hidden="true" />
      <p>{label}</p>
    </div>
  );
}

// Last-resort boundary: a render crash in one page shows a recovery
// panel (retry in place, go to dashboard, reload) instead of a blank
// white page. Keyed by route in App so navigating away also resets it.
export class ErrorBoundary extends Component {
  constructor(props) {
    super(props);
    this.state = { error: null };
  }

  static getDerivedStateFromError(error) {
    return { error };
  }

  componentDidCatch(error) {
    // Keep the failure visible in devtools; the UI below is the recovery.
    console.error('Page render failed:', error);
  }

  render() {
    if (!this.state.error) return this.props.children;
    return (
      <div className="alert alert-error" role="alert" style={{ flexDirection: 'column', alignItems: 'flex-start' }}>
        <strong>This page failed to render.</strong>
        <span>{this.state.error.message || String(this.state.error)}</span>
        <span className="btn-row">
          <button type="button" className="btn btn-small btn-primary"
            onClick={() => this.setState({ error: null })}>
            Try again
          </button>
          <Link className="btn btn-small btn-ghost" to="/">Back to dashboard</Link>
          <button type="button" className="btn btn-small btn-ghost"
            onClick={() => window.location.reload()}>
            Reload page
          </button>
        </span>
      </div>
    );
  }
}

// Honest bound label: list fetches ask for the server maximum (1000)
// and there is no total-count field, so a full page may be truncated.
export function TruncationNote({ count, limit = 1000, noun = 'records' }) {
  if (!count || count < limit) return null;
  return (
    <p className="alert alert-warn" role="status">
      Showing the first {limit} {noun} — there may be more. Narrow the
      search/filters to see the rest; totals on this page cover only
      what was loaded.
    </p>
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

export function EmptyState({ title, children, action, headingLevel = 2 }) {
  const Heading = headingLevel === 1 ? 'h1' : headingLevel === 3 ? 'h3' : 'h2';
  return (
    <div className="state-box">
      <Heading>{title}</Heading>
      {children && <p>{children}</p>}
      {action}
    </div>
  );
}

const badgeSuffix = (value) => String(value || '').replace(/[^a-z0-9_-]/gi, '');

export function VerdictBadge({ verdict, status }) {
  if (!verdict) {
    return <span className={`badge badge-status-${badgeSuffix(status) || 'pending'}`}>{titleCase(status || 'pending')}</span>;
  }
  return <span className={`badge badge-verdict-${badgeSuffix(verdict)}`}>{verdictLabel(verdict)}</span>;
}

export function StatusBadge({ status }) {
  if (!status) return <span className="muted">—</span>;
  return <span className={`badge badge-status-${badgeSuffix(status)}`}>{titleCase(status)}</span>;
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
  const safeCount = (key) => {
    const n = Number(counts?.[key]);
    return Number.isFinite(n) && n > 0 ? Math.trunc(n) : 0;
  };
  const total = segments.reduce((sum, s) => sum + safeCount(s.key), 0);
  const r = 52;
  const circumference = 2 * Math.PI * r;
  let offset = 0;
  return (
    <div className="donut-wrap">
      <svg viewBox="0 0 140 140" className="donut" role="img"
        aria-label={total ? `Verdicts: ${segments.map((s) => `${s.label} ${safeCount(s.key)}`).join(', ')}` : 'No verdicts yet'}>
        <circle cx="70" cy="70" r={r} className="donut-track" />
        {total > 0 && segments.map((s) => {
          const value = safeCount(s.key);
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
            <strong>{safeCount(s.key)}</strong>
          </li>
        ))}
      </ul>
    </div>
  );
}

export function ConfirmButton({ children, confirmLabel, onConfirm, className = 'btn btn-danger', disabled, ariaLabel }) {
  // Two-step inline confirm: first click arms, second executes. Avoids
  // window.confirm and keeps the destructive action explicit.
  return <ConfirmButtonInner {...{ children, confirmLabel, onConfirm, className, disabled, ariaLabel }} />;
}

function ConfirmButtonInner({ children, confirmLabel, onConfirm, className, disabled, ariaLabel }) {
  const [armed, setArmed] = useState(false);
  const buttonRef = useRef(null);
  const confirmRef = useRef(null);
  const location = useLocation();

  // Disarm on navigation: an armed destructive button must never
  // survive a route change and fire in a new context.
  useEffect(() => { setArmed(false); }, [location.pathname]);

  // No auto-disarm timer (a 4s window traps keyboard/screen-reader
  // users mid-decision). Focus moves to the confirm action when armed
  // and returns to the original button when cancelled with Escape or
  // the Cancel button.
  useEffect(() => {
    if (armed) confirmRef.current?.focus();
  }, [armed]);

  function disarm(returnFocus) {
    setArmed(false);
    if (returnFocus) {
      // The original button remounts on disarm; focus it next frame.
      requestAnimationFrame(() => buttonRef.current?.focus());
    }
  }

  if (!armed) {
    return (
      <button type="button" ref={buttonRef} className={className} disabled={disabled}
        aria-label={ariaLabel} aria-expanded="false"
        onClick={() => setArmed(true)}>
        {children}
      </button>
    );
  }
  return (
    <span className="confirm-inline" role="group"
      aria-label={ariaLabel ? `Confirm: ${ariaLabel}` : 'Confirm action'}
      onKeyDown={(e) => { if (e.key === 'Escape') { e.stopPropagation(); disarm(true); } }}>
      <button type="button" ref={confirmRef} className={className} disabled={disabled}
        aria-label={ariaLabel ? `Confirm: ${ariaLabel}` : undefined}
        onClick={() => { setArmed(false); onConfirm(); }}>
        {confirmLabel || 'Confirm?'}
      </button>
      <button type="button" className="btn btn-ghost" onClick={() => disarm(true)}>Cancel</button>
    </span>
  );
}

// Accessible modal: focus is trapped inside while open, Escape and overlay
// click close it, and focus returns to the element that opened it.
export function Modal({ title, onClose, children, wide = false }) {
  const dialogRef = useRef(null);
  const titleId = useId();
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;

  useEffect(() => {
    const previouslyFocused = document.activeElement;
    const dialog = dialogRef.current;
    const focusables = () => [...dialog.querySelectorAll(
      'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), '
      + 'textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
    )].filter((el) => el.getClientRects().length > 0);
    const initial = dialog.querySelector('[data-autofocus]') || focusables()[0] || dialog;
    initial.focus();

    function onKeyDown(e) {
      if (e.key === 'Escape') {
        e.preventDefault();
        onCloseRef.current();
        return;
      }
      if (e.key !== 'Tab') return;
      const items = focusables();
      if (!items.length) { e.preventDefault(); dialog.focus(); return; }
      const first = items[0];
      const last = items[items.length - 1];
      const active = document.activeElement;
      const inside = dialog.contains(active);
      // Wrap at both edges, including when focus sits on the dialog
      // container itself or has escaped the dialog entirely.
      if (e.shiftKey && (!inside || active === first || active === dialog)) {
        e.preventDefault(); last.focus();
      } else if (!e.shiftKey && (!inside || active === last)) {
        e.preventDefault(); first.focus();
      }
    }
    document.addEventListener('keydown', onKeyDown, true);
    // Inert everything behind the dialog: walk from the overlay up to
    // <body> and inert each ancestor's siblings. This covers modals
    // rendered inside <main> (edit/clear dialogs) as well as ones at
    // the app root — previously main-rendered modals left the whole
    // page live behind them. Prior inert state is restored, so a
    // modal opened over another modal unwinds correctly.
    const inerted = [];
    let node = dialog.parentElement; // the overlay
    while (node && node !== document.body) {
      for (const sibling of node.parentElement?.children || []) {
        if (sibling !== node && !sibling.contains(dialog)) {
          inerted.push([sibling, sibling.inert]);
          sibling.inert = true;
        }
      }
      node = node.parentElement;
    }
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    return () => {
      document.removeEventListener('keydown', onKeyDown, true);
      inerted.forEach(([el, wasInert]) => { el.inert = wasInert; });
      document.body.style.overflow = prevOverflow;
      if (previouslyFocused && typeof previouslyFocused.focus === 'function') {
        previouslyFocused.focus();
      }
    };
  }, []);

  return (
    <div className="modal-overlay" role="presentation"
      onMouseDown={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <div ref={dialogRef} className={`modal-dialog${wide ? ' modal-wide' : ''}`}
        role="dialog" aria-modal="true" aria-labelledby={titleId} tabIndex={-1}>
        <div className="modal-head">
          <h2 id={titleId} dir="auto"><bdi>{title}</bdi></h2>
          <button type="button" className="btn btn-small btn-ghost" onClick={onClose}
            aria-label={`Close dialog: ${title}`}>
            ✕
          </button>
        </div>
        {children}
      </div>
    </div>
  );
}

// Button that copies `text` (or the result of async `getText`) and shows
// transient "Copied" feedback; failures surface via onError or inline.
export function CopyButton({ text, getText, children = 'Copy', className = 'btn btn-small btn-ghost', ariaLabel, onError }) {
  const [state, setState] = useState('');
  const timer = useRef(null);
  useEffect(() => () => clearTimeout(timer.current), []);
  async function copy() {
    try {
      const value = getText ? await getText() : text;
      await copyText(String(value ?? ''));
      setState('Copied ✓');
    } catch (err) {
      setState('Copy failed');
      onError?.(err);
    }
    clearTimeout(timer.current);
    timer.current = setTimeout(() => setState(''), 2500);
  }
  return (
    <>
      <button type="button" className={className} onClick={copy}
        aria-label={ariaLabel || (typeof children === 'string' ? children : 'Copy to clipboard')}>
        {state || children}
      </button>
      <span className="visually-hidden" role="status" aria-live="polite">{state}</span>
    </>
  );
}

// Search + sort + page-size toolbar shared by the list pages.
// `children` renders extra filter fields between search and sort.
export function ListToolbar({
  idPrefix, search, onSearch, searchLabel = 'Search', searchPlaceholder,
  sort, onSort, sortOptions = [], pageSize, onPageSize, total, totalLabel, children,
}) {
  return (
    <div className="toolbar" role="search">
      {onSearch && (
        <div className="field">
          <label htmlFor={`${idPrefix}-search`}>{searchLabel}</label>
          <input id={`${idPrefix}-search`} type="search" dir="auto" value={search}
            data-search-input="true" placeholder={searchPlaceholder}
            aria-label={searchLabel}
            onChange={(e) => onSearch(e.target.value)} />
        </div>
      )}
      {children}
      {sortOptions.length > 0 && (
        <div className="field narrow">
          <label htmlFor={`${idPrefix}-sort`}>Sort by</label>
          <select id={`${idPrefix}-sort`} value={sort} aria-label="Sort by"
            onChange={(e) => onSort(e.target.value)}>
            {sortOptions.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
          </select>
        </div>
      )}
      {onPageSize && (
        <div className="field narrow">
          <label htmlFor={`${idPrefix}-page-size`}>Per page</label>
          <select id={`${idPrefix}-page-size`} value={String(pageSize)} aria-label="Items per page"
            onChange={(e) => onPageSize(e.target.value === 'all' ? 'all' : Number(e.target.value))}>
            <option value="10">10</option>
            <option value="25">25</option>
            <option value="50">50</option>
            <option value="all">All</option>
          </select>
        </div>
      )}
      {total !== undefined && (
        <p className="muted small toolbar-count" aria-live="polite">
          {totalLabel || `${total} result${total === 1 ? '' : 's'}`}
        </p>
      )}
    </div>
  );
}

export function Pagination({ page, pageCount, total, pageSize, onPage, label = 'List pages' }) {
  if (pageCount <= 1) return null;
  const from = total === 0 ? 0 : (page - 1) * (pageSize === 'all' ? total : pageSize) + 1;
  const to = pageSize === 'all' ? total : Math.min(total, page * pageSize);
  return (
    <nav className="pagination" aria-label={label}>
      {/* aria-disabled, not disabled: a button that disables itself
          under the user's focus (arriving at page 1 / the last page)
          drops focus to <body>. These stay focusable and simply do
          nothing at the ends. */}
      <button type="button" className="btn btn-small btn-ghost"
        aria-disabled={page <= 1}
        aria-label="Go to previous page"
        onClick={() => { if (page > 1) onPage(page - 1); }}>
        ← Prev
      </button>
      <span className="muted small" aria-live="polite">
        Page {page} of {pageCount} · showing {from}–{to} of {total}
      </span>
      <button type="button" className="btn btn-small btn-ghost"
        aria-disabled={page >= pageCount}
        aria-label="Go to next page"
        onClick={() => { if (page < pageCount) onPage(page + 1); }}>
        Next →
      </button>
    </nav>
  );
}

// Warning shown when a create response reports duplicate_of: the record was
// still created, but an apparently identical one already exists.
export function DuplicateWarning({ duplicateOf, createdId, kind = 'claim' }) {
  if (duplicateOf === null || duplicateOf === undefined) return null;
  const base = kind === 'agent' ? '/agents' : '/claims';
  return (
    <div className="alert alert-warn" role="alert">
      <strong>Possible duplicate.</strong>
      <span>
        This {kind} looks like a duplicate of{' '}
        <Link to={`${base}/${duplicateOf}`}>{kind} {String(duplicateOf)}</Link>,
        which already exists. The new {kind} was still created
        {createdId !== null && createdId !== undefined
          ? <> — <Link to={`${base}/${createdId}`}>open the new {kind}</Link></>
          : null}
        ; delete one of them if it was submitted twice.
      </span>
    </div>
  );
}

// File picker that reads a JSON export and hands the parsed value to
// onImport(parsed, file, control). Files up to 64 MB are accepted;
// handlers import in batches (progress + cancel between batches), so
// a large export is many bounded requests, not one giant one. While
// an import runs, a Cancel button flips control.cancelled().
// Parse/read failures go to onError.
export const MAX_IMPORT_BYTES = 64 * 1024 * 1024;

export function ImportFileButton({ children, onImport, onError, className = 'btn btn-ghost', ariaLabel, disabled }) {
  const inputRef = useRef(null);
  const cancelledRef = useRef(false);
  const [busy, setBusy] = useState(false);
  const [progress, setProgress] = useState('');
  async function handleFile(e) {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    if (file.size > MAX_IMPORT_BYTES) {
      onError?.(new Error(
        `"${file.name}" is ${(file.size / 1024 / 1024).toFixed(1)} MB; imports are capped at 64 MB. `
        + 'Split the export into smaller files and import them one at a time.'));
      return;
    }
    cancelledRef.current = false;
    setBusy(true);
    setProgress('');
    try {
      const text = await file.text();
      let parsed;
      try {
        // Strip a UTF-8 BOM: files saved by Windows editors carry one
        // and JSON.parse rejects it.
        parsed = JSON.parse(text.replace(/^\uFEFF/, ''));
      } catch (err) {
        throw new Error(`"${file.name}" is not valid JSON: ${err.message}`);
      }
      await onImport(parsed, file, {
        cancelled: () => cancelledRef.current,
        setProgress,
      });
    } catch (err) {
      onError?.(err);
    } finally {
      setBusy(false);
      setProgress('');
    }
  }
  return (
    <>
      <input ref={inputRef} type="file" accept="application/json,.json" hidden
        aria-hidden="true" tabIndex={-1} onChange={handleFile} />
      <button type="button" className={className} disabled={disabled || busy}
        aria-label={ariaLabel || (typeof children === 'string' ? children : 'Import JSON file')}
        onClick={() => inputRef.current?.click()}>
        {busy ? (progress || 'Importing…') : children}
      </button>
      {busy && (
        <button type="button" className="btn btn-ghost"
          aria-label="Cancel import after the current claim"
          onClick={() => { cancelledRef.current = true; setProgress('Cancelling…'); }}>
          Cancel import
        </button>
      )}
    </>
  );
}
