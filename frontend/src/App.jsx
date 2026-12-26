import { useEffect, useRef, useState } from 'react';
import { Link, NavLink, Route, Routes, useLocation, useNavigate, useParams } from 'react-router-dom';
import Dashboard from './pages/Dashboard.jsx';
import Agents from './pages/Agents.jsx';
import AgentDetail from './pages/AgentDetail.jsx';
import Claims from './pages/Claims.jsx';
import SubmitClaim from './pages/SubmitClaim.jsx';
import ClaimDetail from './pages/ClaimDetail.jsx';
import Verifications from './pages/Verifications.jsx';
import VerificationDetail from './pages/VerificationDetail.jsx';
import Benchmark from './pages/Benchmark.jsx';
import { useOnline } from './hooks.js';
import { EmptyState, ErrorBoundary, Modal } from './components/ui.jsx';

function useTheme() {
  // index.html sets data-theme pre-paint from localStorage 'ave-theme'
  // or prefers-color-scheme; React just mirrors and toggles it.
  const [theme, setTheme] = useState(
    () => document.documentElement.dataset.theme || 'light',
  );
  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    try { localStorage.setItem('ave-theme', theme); } catch { /* private mode */ }
  }, [theme]);
  return [theme, () => setTheme((t) => (t === 'dark' ? 'light' : 'dark'))];
}

function BrandMark() {
  return (
    <svg className="brand-mark" width="40" height="40" viewBox="0 0 64 64" aria-hidden="true">
      <rect width="64" height="64" rx="14" fill="rgba(255,255,255,0.08)" />
      <path d="M32 10 50 17v13c0 12-7.5 20.5-18 24C21.5 50.5 14 42 14 30V17Z"
        fill="none" stroke="#f5b942" strokeWidth="4" strokeLinejoin="round" />
      <path d="m23 32 6.5 6.5L42 26" fill="none" stroke="#c4b5fd"
        strokeWidth="5" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

function isTypingTarget(el) {
  if (!el) return false;
  const tag = el.tagName;
  // Also ignore shortcuts while a button/link/summary has focus, so
  // e.g. pressing "n" after tabbing to a button never navigates away
  // mid-interaction.
  return tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT'
    || tag === 'BUTTON' || tag === 'A' || tag === 'SUMMARY' || el.isContentEditable;
}

// Detail pages keyed by id: navigating claim A -> claim B remounts the
// page, so no state (armed confirms, edit modals, selections) or data
// from A can leak into B.
function KeyedById({ children }) {
  const { id } = useParams();
  return <div key={id}>{children}</div>;
}

const PAGE_TITLES = [
  [/^\/$/, 'Dashboard'],
  [/^\/agents$/, 'Agents'],
  [/^\/agents\//, 'Agent detail'],
  [/^\/claims$/, 'Claims'],
  [/^\/claims\//, 'Claim detail'],
  [/^\/submit$/, 'Submit claim'],
  [/^\/verifications$/, 'Verifications'],
  [/^\/verifications\//, 'Verification detail'],
  [/^\/benchmark$/, 'Benchmark'],
];

export default function App() {
  const [theme, toggleTheme] = useTheme();
  const online = useOnline();
  const navigate = useNavigate();
  const [helpOpen, setHelpOpen] = useState(false);
  const helpOpenRef = useRef(false);
  helpOpenRef.current = helpOpen;
  const [shortcutsEnabled, setShortcutsEnabled] = useState(() => {
    try { return localStorage.getItem('ave-shortcuts') !== 'off'; } catch { return true; }
  });
  const shortcutsRef = useRef(shortcutsEnabled);
  shortcutsRef.current = shortcutsEnabled;
  const location = useLocation();
  const firstRoute = useRef(true);

  // Per-page document title + focus management on route change: move
  // focus to the page heading (or main) so keyboard/screen-reader
  // users start at the top of the new page, not on a stale nav link.
  useEffect(() => {
    const match = PAGE_TITLES.find(([re]) => re.test(location.pathname));
    document.title = match
      ? `${match[1]} · Agent Verification Engine`
      : 'Agent Verification Engine';
    if (firstRoute.current) { firstRoute.current = false; return; }
    const heading = document.querySelector('#main h1');
    const target = heading || document.getElementById('main');
    if (target) {
      if (!target.hasAttribute('tabindex')) target.setAttribute('tabindex', '-1');
      target.focus({ preventScroll: true });
    }
    window.scrollTo(0, 0);
  }, [location.pathname]);

  function toggleShortcuts(enabled) {
    setShortcutsEnabled(enabled);
    try { localStorage.setItem('ave-shortcuts', enabled ? 'on' : 'off'); } catch { /* private mode */ }
  }

  // Keyboard shortcuts: / focuses search, n starts a new claim, ? opens help.
  // Ignored while typing in a field (Escape in dialogs is handled by Modal).
  useEffect(() => {
    function focusSearch() {
      const input = document.querySelector('[data-search-input="true"], input[type="search"]');
      if (input) { input.focus(); input.select?.(); return true; }
      return false;
    }
    function onKeyDown(e) {
      if (e.metaKey || e.ctrlKey || e.altKey) return;
      if (!shortcutsRef.current || helpOpenRef.current || isTypingTarget(document.activeElement)) return;
      if (document.querySelector('[role="dialog"][aria-modal="true"]')) return;
      if (e.key === '/') {
        e.preventDefault();
        if (!focusSearch()) {
          navigate('/claims');
          // Wait for the claims page (and its search box) to mount.
          let tries = 0;
          const timer = setInterval(() => {
            tries += 1;
            if (focusSearch() || tries > 20) clearInterval(timer);
          }, 50);
        }
      } else if (e.key === 'n' || e.key === 'N') {
        e.preventDefault();
        navigate('/submit');
      } else if (e.key === '?') {
        e.preventDefault();
        setHelpOpen(true);
      }
    }
    document.addEventListener('keydown', onKeyDown);
    return () => document.removeEventListener('keydown', onKeyDown);
  }, [navigate]);

  return (
    <>
      <a className="skip-link" href="#main">Skip to content</a>
      {!online && (
        <div className="offline-banner" role="alert">
          You are offline. Changes cannot reach the verification backend until
          your connection returns — anything you submit now will fail.
        </div>
      )}
      <header className="topbar">
        <div className="topbar-inner">
          <Link className="brand" to="/" aria-label="Agent Verification Engine — home">
            <BrandMark />
            <span>
              <span className="brand-name">Agent Verification Engine</span>
              <span className="brand-tagline">AI is the worker, never the judge</span>
            </span>
          </Link>
          <nav className="main-nav" aria-label="Main">
            <NavLink to="/" end>Dashboard</NavLink>
            <NavLink to="/agents">Agents</NavLink>
            <NavLink to="/claims">Claims</NavLink>
            <NavLink to="/verifications">Verifications</NavLink>
            <NavLink to="/submit">Submit claim</NavLink>
            <NavLink to="/benchmark">Benchmark</NavLink>
            <button
              type="button"
              className="theme-toggle"
              onClick={() => setHelpOpen(true)}
              aria-label="Keyboard shortcuts help (press ?)"
              aria-haspopup="dialog"
            >
              <span aria-hidden="true">?</span>
              Shortcuts
            </button>
            <button
              type="button"
              className="theme-toggle"
              onClick={toggleTheme}
              aria-pressed={theme === 'dark'}
              aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
            >
              <span aria-hidden="true">{theme === 'dark' ? '☀' : '☾'}</span>
              {theme === 'dark' ? 'Light' : 'Dark'}
            </button>
          </nav>
        </div>
      </header>

      <main className="page" id="main" tabIndex={-1}>
        <ErrorBoundary key={location.pathname}>
        <Routes>
          <Route path="/" element={<Dashboard />} />
          <Route path="/agents" element={<Agents />} />
          <Route path="/agents/:id" element={<KeyedById><AgentDetail /></KeyedById>} />
          <Route path="/claims" element={<Claims />} />
          <Route path="/submit" element={<SubmitClaim />} />
          <Route path="/claims/:id" element={<KeyedById><ClaimDetail /></KeyedById>} />
          <Route path="/verifications" element={<Verifications />} />
          <Route path="/verifications/:id" element={<KeyedById><VerificationDetail /></KeyedById>} />
          <Route path="/benchmark" element={<Benchmark />} />
          <Route path="*" element={(
            <EmptyState title="Page not found" headingLevel={1} action={<Link className="btn btn-primary" to="/">Back to dashboard</Link>}>
              That route does not exist in the Agent Verification Engine.
            </EmptyState>
          )} />
        </Routes>
        </ErrorBoundary>
      </main>

      {helpOpen && (
        <Modal title="Keyboard shortcuts" onClose={() => setHelpOpen(false)}>
          <table className="shortcut-table">
            <tbody>
              <tr>
                <td><kbd>/</kbd></td>
                <td>Focus the search box on this page (opens Claims search elsewhere)</td>
              </tr>
              <tr>
                <td><kbd>n</kbd></td>
                <td>Submit a new claim</td>
              </tr>
              <tr>
                <td><kbd>?</kbd></td>
                <td>Open this shortcuts help</td>
              </tr>
              <tr>
                <td><kbd>Esc</kbd></td>
                <td>Close the open dialog</td>
              </tr>
              <tr>
                <td><kbd>Tab</kbd> / <kbd>Shift</kbd>+<kbd>Tab</kbd></td>
                <td>Move within a dialog (focus is trapped until it closes)</td>
              </tr>
            </tbody>
          </table>
          <p className="muted small">
            Shortcuts pause while you are typing in a form field, while a
            button or link has focus, or while a dialog is open.
          </p>
          <div className="checkbox-field">
            <input id="shortcuts-enabled" type="checkbox" checked={shortcutsEnabled}
              onChange={(e) => toggleShortcuts(e.target.checked)} />
            <label htmlFor="shortcuts-enabled">
              Enable keyboard shortcuts
              <span className="hint">Saved in this browser. Turn off if they clash with your tools.</span>
            </label>
          </div>
          <div className="btn-row" style={{ justifyContent: 'flex-end' }}>
            <button type="button" className="btn btn-primary" data-autofocus="true"
              aria-label="Close keyboard shortcuts help"
              onClick={() => setHelpOpen(false)}>
              Done
            </button>
          </div>
        </Modal>
      )}

      <footer className="footer">
        <div className="footer-inner">
          <span>Agent Verification Engine — claims are checked by rerunning evidence, not by asking another model.</span>
          <em>AI is the worker, never the judge.</em>
        </div>
      </footer>
    </>
  );
}
