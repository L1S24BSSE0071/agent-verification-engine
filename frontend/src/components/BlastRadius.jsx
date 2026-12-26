import { titleCase } from '../lib.js';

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

function FlowList({ title, flows, emptyText }) {
  return (
    <div>
      <h4>{title} ({flows.length})</h4>
      {flows.length === 0 ? (
        <p className="muted small">{emptyText}</p>
      ) : (
        <ul className="flow-list">
          {flows.map((f, i) => (
            <li key={`${flowKey(f)}-${i}`}>
              {String(f.src)} <span className="flow-arrow" aria-hidden="true">→</span> {String(f.dst)}
              {f.port ? <span className="muted"> :{f.port}</span> : null}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

export function RiskGauge({ score }) {
  const value = Math.max(0, Math.min(100, Number(score) || 0));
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
        <h4 style={{ marginBottom: '0.25rem' }}>{label}</h4>
        <p className="muted small" style={{ maxWidth: '42ch' }}>
          Weighted by newly gained flows into database, management and internal zones
          from the internet or DMZ, and by required flows that were lost.
        </p>
      </div>
    </div>
  );
}

export default function BlastRadius({ blastRadius, topology }) {
  if (!blastRadius) return null;
  const gained = Array.isArray(blastRadius.gained) ? blastRadius.gained : [];
  const lost = Array.isArray(blastRadius.lost) ? blastRadius.lost : [];
  const affected = new Set((blastRadius.affected_nodes || []).map(String));
  const nodes = Array.isArray(topology?.nodes) ? topology.nodes : [];
  const links = Array.isArray(topology?.links) ? topology.links : [];
  const placed = nodes.length ? layoutNodes(nodes) : [];
  const byId = new Map(placed.map((n) => [String(n.id), n]));
  const gainedPairs = new Set(gained.map((f) => `${f.src}|${f.dst}`));
  const lostPairs = new Set(lost.map((f) => `${f.src}|${f.dst}`));

  return (
    <section className="card" aria-labelledby="blast-h">
      <h2 id="blast-h">Blast radius</h2>
      {blastRadius.summary && <p>{blastRadius.summary}</p>}
      <RiskGauge score={blastRadius.risk_score} />

      {placed.length > 0 ? (
        <>
          <div className="topology-wrap" style={{ marginTop: '1rem' }}>
            <svg className="topology-svg" viewBox="0 0 920 520" role="img"
              aria-label={`Network topology with ${placed.length} nodes. ${gained.length} flows gained, ${lost.length} flows lost.`}>
              {links.map((link, i) => {
                const a = byId.get(String(link.a));
                const b = byId.get(String(link.b));
                if (!a || !b) return null;
                return <line key={`link-${i}`} className="topo-link" x1={a.px} y1={a.py} x2={b.px} y2={b.py} />;
              })}
              {lost.map((f, i) => {
                const a = byId.get(String(f.src));
                const b = byId.get(String(f.dst));
                if (!a || !b) return null;
                return <line key={`lost-${i}`} className="topo-lost" x1={a.px} y1={a.py} x2={b.px} y2={b.py} />;
              })}
              {gained.map((f, i) => {
                const a = byId.get(String(f.src));
                const b = byId.get(String(f.dst));
                if (!a || !b) return null;
                return <line key={`gained-${i}`} className="topo-gained" x1={a.px} y1={a.py} x2={b.px} y2={b.py} />;
              })}
              {placed.map((node) => (
                <g key={node.id} className="topo-node">
                  <circle cx={node.px} cy={node.py} r="17" fill={nodeColor(node, affected)} />
                  <text x={node.px} y={node.py + 34} textAnchor="middle">{node.label || node.id}</text>
                  <text x={node.px} y={node.py + 49} textAnchor="middle" className="topo-sub">
                    {[node.type, node.zone].filter(Boolean).map(titleCase).join(' · ')}
                  </text>
                </g>
              ))}
            </svg>
          </div>
          <div className="topo-legend" aria-hidden="true">
            <span><span className="swatch" /> existing link</span>
            <span><span className="swatch swatch-gained" /> gained flow ({gained.length})</span>
            <span><span className="swatch swatch-lost" /> lost flow ({lost.length})</span>
            <span>red node = affected</span>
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
          <strong>Affected nodes:</strong> {[...affected].join(', ')}
        </p>
      )}
    </section>
  );
}
