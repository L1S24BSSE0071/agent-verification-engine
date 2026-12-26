import { useEffect, useState } from 'react';
import { Link, NavLink, Route, Routes } from 'react-router-dom';
import Dashboard from './pages/Dashboard.jsx';
import Agents from './pages/Agents.jsx';
import AgentDetail from './pages/AgentDetail.jsx';
import Claims from './pages/Claims.jsx';
import SubmitClaim from './pages/SubmitClaim.jsx';
import ClaimDetail from './pages/ClaimDetail.jsx';
import VerificationDetail from './pages/VerificationDetail.jsx';
import Benchmark from './pages/Benchmark.jsx';
import { EmptyState } from './components/ui.jsx';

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

export default function App() {
  const [theme, toggleTheme] = useTheme();
  return (
    <>
      <a className="skip-link" href="#main">Skip to content</a>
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
            <NavLink to="/submit">Submit claim</NavLink>
            <NavLink to="/benchmark">Benchmark</NavLink>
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

      <main className="page" id="main">
        <Routes>
          <Route path="/" element={<Dashboard />} />
          <Route path="/agents" element={<Agents />} />
          <Route path="/agents/:id" element={<AgentDetail />} />
          <Route path="/claims" element={<Claims />} />
          <Route path="/submit" element={<SubmitClaim />} />
          <Route path="/claims/:id" element={<ClaimDetail />} />
          <Route path="/verifications/:id" element={<VerificationDetail />} />
          <Route path="/benchmark" element={<Benchmark />} />
          <Route path="*" element={(
            <EmptyState title="Page not found" action={<Link className="btn btn-primary" to="/">Back to dashboard</Link>}>
              That route does not exist in the Agent Verification Engine.
            </EmptyState>
          )} />
        </Routes>
      </main>

      <footer className="footer">
        <div className="footer-inner">
          <span>Agent Verification Engine — claims are checked by rerunning evidence, not by asking another model.</span>
          <em>AI is the worker, never the judge.</em>
        </div>
      </footer>
    </>
  );
}
