import { useState } from 'react';
import { asRecord, asRecordArray, titleCase, truncateText } from '../lib.js';

// Blast-radius visualisation for network claims.
//
// Contract: blast_radius = {gained:[{src,dst}], lost:[...],
// affected_nodes:[], risk_score 0..100, summary}. A topology may be
// attached to the blast radius, to a check's details, or only exist on the
// claim artifacts — the caller passes whichever it found. With a topology
// we draw an SVG graph (x/y positions when present, circular layout
// otherwise; gained flows red dashed, lost flows grey dotted). Without
// one we still show gained/lost lists and the risk gauge.

const ZONE_COLORS = {
  internet: '#dc2626',
  dmz: '#d97706',
  internal: '#6d28d9',
  management: '#b45309',
  database: '#15803d',
};

function nodeColor(node, affected) {
  if (affected.has(String(node.id))) return '#dc2626';
  return ZONE_COLORS[String(node.zone || '').toLowerCase()] || '#7c7390';
}

function layoutNodes(nodes) {
  const W = 920;
  const H = 520;
  const pad = 80;
  const hasXY = nodes.some((n) => Number.isFinite(Number(n.x)) && Number.isFinite(Number(n.y))
    && n.x !== null && n.x !== undefined && n.y !== null && n.y !== undefined);
  if (hasXY) {
    const xs = nodes.map((n) => Number(n.x) || 0);
    const ys = nodes.map((n) => Number(n.y) || 0);
    const minX = Math.min(...xs); const maxX = Math.max(...xs);
    const minY = Math.min(...ys); const maxY = Math.max(...ys);
    const scaleX = maxX > minX ? (W - pad * 2) / (maxX - minX) : 0;
    const scaleY = maxY > minY ? (H - pad * 2) / (maxY - minY) : 0;
    return nodes.map((n) => ({
      ...n,
      px: maxX > minX ? pad + (Number(n.x) - minX) * scaleX : W / 2,
      py: maxY > minY ? pad + (Number(n.y) - minY) * scaleY : H / 2,
    }));
  }
  const cx = W / 2; const cy = H / 2;
  const r = Math.min(W, H) / 2 - 90;
  return nodes.map((n, i) => {
    const angle = (i / Math.max(nodes.length, 1)) * Math.PI * 2 - Math.PI / 2;
    return { ...n, px: cx + r * Math.cos(angle), py: cy + r * Math.sin(angle) };
  });
}

function flowKey(flow) {
  return `${flow?.src}→${flow?.dst}`;
}

const FLOW_PAGE = 50;

function FlowList({ title, flows, emptyText }) {
  const [shown, setShown] = useState(FLOW_PAGE);
  const visible = flows.slice(0, shown);
  return (
    <div>
      <h3>{title} ({flows.length})</h3>
      {flows.length === 0 ? (
        <p className="muted small">{emptyText}</p>
      ) : (
        <>
          <ul className="flow-list" tabIndex={0} role="region"
            aria-label={`${title} list (scrollable)`}>
            {visible.map((f, i) => (
              <li key={`${flowKey(f)}-${i}`}>
                <bdi>{String(f.src ?? '?')}</bdi> <span className="flow-arrow" aria-hidden="true">→</span> <bdi>{String(f.dst ?? '?')}</bdi>
                {f.port ? <span className="muted"> :{String(f.port)}</span> : null}
              </li>
            ))}
          </ul>
          {flows.length > shown && (
            <button type="button" className="btn btn-small btn-ghost"
              aria-label={`Show more ${title.toLowerCase()} (${shown} of ${flows.length} shown)`}
              onClick={() => setShown((n) => n + FLOW_PAGE)}>
              Show more ({shown} of {flows.length})
            </button>
          )}
        </>
      )}
    </div>
  );
}

export function RiskGauge({ score }) {
  // A missing/unparseable score is unknown, not zero: rendering it as
  // "0 — No added risk" would invent a reassuring verdict.
  if (score === null || score === undefined || score === ''
    || !Number.isFinite(Number(score))) {
    return (
      <div className="risk-gauge">
        <div>
          <h3 style={{ marginBottom: '0.25rem' }}>Risk score not reported</h3>
          <p className="muted small" style={{ maxWidth: '42ch' }}>
            The backend did not report a blast-radius risk score for this run.
            That is missing data, not evidence of no added risk — judge from the
            gained/lost flows below.
          </p>
        </div>
      </div>
    );
  }
  const value = Math.max(0, Math.min(100, Number(score)));
  const r = 70;
  const arc = Math.PI * r; // semicircle
  const color = value >= 70 ? 'var(--verdict-refuted)'
    : value >= 40 ? 'var(--verdict-partial)'
      : value > 0 ? 'var(--amber-solid)' : 'var(--verdict-verified)';
  const label = value >= 70 ? 'High risk' : value >= 40 ? 'Elevated risk' : value > 0 ? 'Low risk' : 'No added risk';
  return (
    <div className="risk-gauge">
      <svg viewBox="0 0 180 110" role="img" aria-label={`Blast radius risk score ${Math.round(value)} of 100 — ${label}`}>
        <path className="gauge-track" d={`M 20 95 A ${r} ${r} 0 0 1 160 95`} />
        <path className="gauge-value" stroke={color}
          strokeDasharray={`${(value / 100) * arc} ${arc}`}
          d={`M 20 95 A ${r} ${r} 0 0 1 160 95`} />
        <text x="90" y="82" textAnchor="middle" className="gauge-number">{Math.round(value)}</text>
        <text x="90" y="102" textAnchor="middle" className="gauge-caption">risk / 100</text>
      </svg>
      <div>
        <h3 style={{ marginBottom: '0.25rem' }}>{label}</h3>
        <p className="muted small" style={{ maxWidth: '42ch' }}>
          Weighted by newly gained flows into database, management and internal zones
          from the internet or DMZ, and by required flows that were lost.
        </p>
      </div>
    </div>
  );
}

export default function BlastRadius({ blastRadius, topology }) {
  const blast = asRecord(blastRadius);
  if (!blast) return null;
  const gained = asRecordArray(blast.gained);
  const lost = asRecordArray(blast.lost);
  const affected = new Set(
    (Array.isArray(blast.affected_nodes) ? blast.affected_nodes : [])
      .filter((n) => n !== null && n !== undefined && typeof n !== 'object')
      .map(String));
  const topo = asRecord(topology);
  const nodes = asRecordArray(topo?.nodes)
    .filter((n) => n.id !== undefined && n.id !== null).slice(0, 200);
  const links = asRecordArray(topo?.links).slice(0, 1000);
  const placed = nodes.length ? layoutNodes(nodes) : [];
  const byId = new Map(placed.map((n) => [String(n.id), n]));
  const gainedPairs = new Set(gained.map((f) => `${f.src}|${f.dst}`));
  const lostPairs = new Set(lost.map((f) => `${f.src}|${f.dst}`));

  return (
    <section className="card" aria-labelledby="blast-h">
      <h2 id="blast-h">Blast radius</h2>
      {typeof blast.summary === 'string' && blast.summary && <p>{truncateText(blast.summary, 2000)}</p>}
      <RiskGauge score={blast.risk_score} />

      {placed.length > 0 ? (
        <>
          <div className="topology-wrap" style={{ marginTop: '1rem' }} tabIndex={0}
            role="region" aria-label="Network topology diagram (scrollable)">
            <svg className="topology-svg" viewBox="0 0 920 520" role="img"
              aria-label={`Network topology with ${placed.length} nodes (${placed.map((n) => `${n.label || n.id}${n.zone ? `, ${n.zone} zone` : ''}${affected.has(String(n.id)) ? ', affected' : ''}`).join('; ')}). ${gained.length} flows gained, ${lost.length} flows lost.`}>
              {links.map((link, i) => {
                const a = byId.get(String(link.a));
                const b = byId.get(String(link.b));
                if (!a || !b) return null;
                return <line key={`link-${i}`} className="topo-link" x1={a.px} y1={a.py} x2={b.px} y2={b.py} />;
              })}
              {lost.slice(0, 500).map((f, i) => {
                const a = byId.get(String(f.src));
                const b = byId.get(String(f.dst));
                if (!a || !b) return null;
                return <line key={`lost-${i}`} className="topo-lost" x1={a.px} y1={a.py} x2={b.px} y2={b.py} />;
              })}
              {gained.slice(0, 500).map((f, i) => {
                const a = byId.get(String(f.src));
                const b = byId.get(String(f.dst));
                if (!a || !b) return null;
                return <line key={`gained-${i}`} className="topo-gained" x1={a.px} y1={a.py} x2={b.px} y2={b.py} />;
              })}
              {placed.map((node) => (
                <g key={node.id} className="topo-node">
                  <circle cx={node.px} cy={node.py} r="17" fill={nodeColor(node, affected)} />
                  <text x={node.px} y={node.py + 34} textAnchor="middle">{String(node.label || node.id)}</text>
                  <text x={node.px} y={node.py + 49} textAnchor="middle" className="topo-sub">
                    {[node.type, node.zone].filter(Boolean).map(titleCase).join(' · ')}
                  </text>
                </g>
              ))}
            </svg>
          </div>
          <div className="topo-legend">
            <span><span className="swatch" aria-hidden="true" /> existing link</span>
            <span><span className="swatch swatch-gained" aria-hidden="true" /> gained flow ({gained.length})</span>
            <span><span className="swatch swatch-lost" aria-hidden="true" /> lost flow ({lost.length})</span>
            <span>red node = affected</span>
          </div>
          {/* Text alternative for the SVG: the node inventory a sighted
              user reads off the diagram (name, type, zone, affected). */}
          <div className="visually-hidden">
            <p>Topology nodes:</p>
            <ul>
              {placed.map((node) => (
                <li key={node.id}>
                  {String(node.label || node.id)}
                  {node.type ? `, ${titleCase(node.type)}` : ''}
                  {node.zone ? `, ${node.zone} zone` : ''}
                  {affected.has(String(node.id)) ? ', affected' : ''}
                </li>
              ))}
            </ul>
          </div>
          {(gained.some((f) => !byId.has(String(f.src)) || !byId.has(String(f.dst)))
            || lost.some((f) => !byId.has(String(f.src)) || !byId.has(String(f.dst)))) && (
            <p className="muted small">
              Some flows reference zones or nodes outside this topology; they are listed below.
            </p>
          )}
          {gainedPairs.size + lostPairs.size > 0 && (
            <div className="grid grid-2" style={{ marginTop: '1.1rem' }}>
              <FlowList title="Gained flows" flows={gained} emptyText="No new reachability was created." />
              <FlowList title="Lost flows" flows={lost} emptyText="No existing reachability was removed." />
            </div>
          )}
        </>
      ) : (
        <div className="grid grid-2" style={{ marginTop: '1.1rem' }}>
          <FlowList title="Gained flows" flows={gained} emptyText="No new reachability was created." />
          <FlowList title="Lost flows" flows={lost} emptyText="No existing reachability was removed." />
        </div>
      )}

      {affected.size > 0 && (
        <p className="small" style={{ marginTop: '1rem' }}>
          <strong>Affected nodes ({affected.size}):</strong>{' '}
          {truncateText([...affected].slice(0, 100).join(', '), 2000)}
          {affected.size > 100 ? ` …and ${affected.size - 100} more` : ''}
        </p>
      )}
    </section>
  );
}
