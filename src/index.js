const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'"
};

function fnv1a32(str) {
  let h = 0x811c9dc5;
  for (let i = 0; i < str.length; i++) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  return h >>> 0;
}

function buildRing(nodes, vnodes) {
  const ring = [];
  for (const node of nodes) {
    for (let v = 0; v < vnodes; v++) {
      const hash = fnv1a32(`${node}#v${v}`);
      ring.push({ hash, angle: (hash / 0xffffffff) * 360, node, vnode: v });
    }
  }
  ring.sort((a, b) => a.hash - b.hash);
  return ring;
}

function findOwner(ring, keyHash) {
  if (!ring.length) return null;
  let lo = 0;
  let hi = ring.length - 1;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (ring[mid].hash < keyHash) lo = mid + 1;
    else hi = mid;
  }
  const idx = ring[lo].hash >= keyHash ? lo : 0;
  const nextIdx = (idx + 1) % ring.length;
  return { primary: ring[idx], replica: ring[nextIdx] };
}

function simulate({ nodes, vnodes, sampleKeys, testKey, compareNodes }) {
  const cleanNodes = [...new Set((nodes || []).map(n => String(n).trim()).filter(Boolean))].slice(0, 24);
  const v = Math.max(1, Math.min(200, Number(vnodes) || 32));
  const kCount = Math.max(100, Math.min(20000, Number(sampleKeys) || 5000));
  const ring = buildRing(cleanNodes, v);

  const counts = Object.create(null);
  for (const n of cleanNodes) counts[n] = 0;

  const compareClean = Array.isArray(compareNodes)
    ? [...new Set(compareNodes.map(n => String(n).trim()).filter(Boolean))].slice(0, 24)
    : null;
  const compareRing = compareClean && compareClean.length ? buildRing(compareClean, v) : null;

  let movedKeys = 0;
  for (let i = 0; i < kCount; i++) {
    const kh = fnv1a32(`key:${i}`);
    const res = findOwner(ring, kh);
    if (res) {
      counts[res.primary.node]++;
      if (compareRing) {
        const cmp = findOwner(compareRing, kh);
        if (cmp && cmp.primary.node !== res.primary.node) movedKeys++;
      }
    }
  }

  const idealPct = cleanNodes.length ? 100 / cleanNodes.length : 0;
  let sumSq = 0;
  let minPct = 100;
  let maxPct = 0;
  let maxSkewPct = 0;

  const distribution = cleanNodes.map(node => {   
    const count = counts[node] || 0;
    const pct = kCount ? (count / kCount) * 100 : 0;
    const skew = idealPct ? ((pct - idealPct) / idealPct) * 100 : 0;
    sumSq += (pct - idealPct) ** 2;
    if (pct < minPct) minPct = pct;
    if (pct > maxPct) maxPct = pct;
    if (Math.abs(skew) > maxSkewPct) maxSkewPct = Math.abs(skew);
    return {
      node,
      keys: count,
      pct: Number(pct.toFixed(2)),
      skewPct: Number(skew.toFixed(2))
    };
  });

  const stdDevPct = cleanNodes.length ? Math.sqrt(sumSq / cleanNodes.length) : 0;

  let lookup = null;
  if (testKey && String(testKey).trim() && ring.length) {
    const tk = String(testKey).trim();
    const kh = fnv1a32(tk);
    const res = findOwner(ring, kh);
    lookup = {
      key: tk,
      hash: kh,
      hex: '0x' + kh.toString(16).padStart(8, '0'),
      angle: Number(((kh / 0xffffffff) * 360).toFixed(2)),
      owner: res.primary.node,
      vnode: res.primary.vnode,
      nextOwner: res.replica.node
    };
  }

  let rebalance = null;
  if (compareRing && cleanNodes.length) {
    rebalance = {
      movedKeys,
      stayedKeys: kCount - movedKeys,
      movedPct: Number(((movedKeys / kCount) * 100).toFixed(2)),
      idealMovedPct: Number((100 / Math.max(cleanNodes.length, compareClean.length)).toFixed(2))
    };
  }

  const maxVisualPoints = 480;
  const step = ring.length > maxVisualPoints ? Math.ceil(ring.length / maxVisualPoints) : 1;
  const ringPoints = ring.filter((_, idx) => idx % step === 0).map(p => ({
    angle: Number(p.angle.toFixed(2)),
    node: p.node,
    vnode: p.vnode
  }));

  return {
    nodes: cleanNodes,
    vnodes: v,
    stats: {
      totalKeys: kCount,
      totalVnodes: ring.length,
      idealPct: Number(idealPct.toFixed(2)),
      stdDevPct: Number(stdDevPct.toFixed(2)),
      maxSkewPct: Number(maxSkewPct.toFixed(2)),
      minPct: cleanNodes.length ? Number(minPct.toFixed(2)) : 0,
      maxPct: cleanNodes.length ? Number(maxPct.toFixed(2)) : 0
    },
    distribution,
    lookup,
    rebalance,
    ringPoints
  };
}

const HTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>HashRing — Consistent Hash Ring & Rebalance Simulator</title>
<style>
  :root {
    --bg: #0b0f17;
    --surface: #121826;
    --surface2: #1a2234;
    --border: #263147;
    --text: #e6edf7;
    --muted: #8b9bb4;
    --accent: #38bdf8;
    --good: #34d399;
    --warn: #fbbf24;
    --bad: #f87171;
  }
  [data-theme="light"] {
    --bg: #f4f6fb;
    --surface: #ffffff;
    --surface2: #eef2f9;
    --border: #d5deec;
    --text: #0f172a;
    --muted: #52627a;
    --accent: #0284c7;
    --good: #059669;
    --warn: #d97706;
    --bad: #dc2626;
  }
  * { box-sizing: border-box; }
  html, body { margin: 0; padding: 0; max-width: 100%; overflow-x: hidden; background: var(--bg); color: var(--text); font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; line-height: 1.45; }
  .wrap { max-width: 1120px; margin: 0 auto; padding: 16px; }
  header { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px; margin-bottom: 16px; padding-bottom: 12px; border-bottom: 1px solid var(--border); }
  h1 { margin: 0; font-size: 1.25rem; letter-spacing: -0.02em; }
  .sub { color: var(--muted); font-size: 0.85rem; margin-top: 2px; }
  .grid { display: grid; grid-template-columns: 1fr; gap: 16px; }
  @media (min-width: 860px) { .grid { grid-template-columns: 360px 1fr; } }
  .card { background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 14px; min-width: 0; }
  .card h2 { margin: 0 0 10px 0; font-size: 0.95rem; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); }
  label { display: block; font-size: 0.82rem; color: var(--muted); margin-bottom: 4px; }
  input, button { font: inherit; }
  input[type="text"], input[type="number"] { width: 100%; padding: 8px 10px; border-radius: 8px; border: 1px solid var(--border); background: var(--surface2); color: var(--text); margin-bottom: 10px; }
  .row { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
  .row > * { flex: 1; min-width: 0; }
  button { padding: 8px 12px; border-radius: 8px; border: 1px solid var(--border); background: var(--surface2); color: var(--text); cursor: pointer; font-weight: 600; font-size: 0.85rem; }
  button.primary { background: var(--accent); color: #04101c; border-color: transparent; }
  button:hover { opacity: 0.92; }
  .chips { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 10px; }
  .chip { display: inline-flex; align-items: center; gap: 6px; padding: 4px 8px; border-radius: 999px; background: var(--surface2); border: 1px solid var(--border); font-size: 0.8rem; }
  .dot { width: 9px; height: 9px; border-radius: 50%; display: inline-block; flex-shrink: 0; }
  .chip button { padding: 0 4px; border: none; background: transparent; color: var(--muted); font-size: 0.9rem; }
  .stats { display: grid; grid-template-columns: repeat(2, 1fr); gap: 8px; margin-bottom: 14px; }
  @media (min-width: 560px) { .stats { grid-template-columns: repeat(4, 1fr); } }
  .stat { background: var(--surface2); border: 1px solid var(--border); border-radius: 10px; padding: 10px; }
  .stat .k { font-size: 0.72rem; color: var(--muted); text-transform: uppercase; }
  .stat .v { font-size: 1.15rem; font-weight: 700; margin-top: 2px; }
  .ring-box { display: flex; flex-direction: column; align-items: center; justify-content: center; margin-bottom: 14px; }
  svg { width: 100%; max-width: 300px; height: auto; display: block; }
  .bar-row { display: grid; grid-template-columns: 90px 1fr 78px; gap: 8px; align-items: center; margin-bottom: 8px; font-size: 0.82rem; }
  .bar-track { height: 10px; background: var(--surface2); border-radius: 999px; overflow: hidden; }
  .bar-fill { height: 100%; border-radius: 999px; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
  .callout { background: var(--surface2); border-left: 3px solid var(--accent); padding: 10px; border-radius: 8px; font-size: 0.84rem; margin-top: 10px; word-break: break-word; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>HashRing</h1>
      <div class="sub">Consistent Hash Ring &amp; Rebalance Simulator (FNV-1a 32-bit)</div>
    </div>
    <button id="themeBtn" type="button">Toggle Theme</button>
  </header>

  <div class="grid">
    <section class="card">
      <h2>Cluster Topology</h2>
      <div class="chips" id="nodeChips"></div>
      <div class="row">
        <input id="newNode" type="text" placeholder="e.g. cache-05" aria-label="New node name">
        <button id="addNodeBtn" type="button" style="flex:0 0 auto;margin-bottom:10px;">+ Add</button>
      </div>
      <div class="row">
        <div>
          <label for="vnodes">Virtual Nodes / Node</label>
          <input id="vnodes" type="number" min="1" max="200" value="32">
        </div>
        <div>
          <label for="sampleKeys">Sample Keys</label>
          <input id="sampleKeys" type="number" min="100" max="20000" step="500" value="5000">
        </div>
      </div>
      <label for="testKey">Inspect Key Placement</label>
      <input id="testKey" type="text" value="user:42:session">
      <div class="row">
        <button id="runBtn" class="primary" type="button">Simulate Ring</button>
        <button id="failBtn" type="button">Simulate Node Failure</button>
      </div>
      <div id="lookupBox" class="callout" style="display:none;"></div>
      <div id="rebalanceBox" class="callout" style="display:none;border-left-color:var(--warn);"></div>
    </section>

    <section class="card">
      <h2>Ring &amp; Load Distribution</h2>
      <div class="stats" id="statsGrid"></div>
      <div class="ring-box">
        <svg id="ringSvg" viewBox="0 0 260 260" role="img" aria-label="Consistent hash ring visualization"></svg>
      </div>
      <div id="distBars"></div>
    </section>
  </div>
</div>
<script>
  const PALETTE = ['#38bdf8','#34d399','#fbbf24','#f472b6','#a78bfa','#fb7185','#2dd4bf','#f97316','#60a5fa','#c084fc'];
  let nodes = ['cache-01', 'cache-02', 'cache-03', 'cache-04'];
  let baselineNodes = null;

  const $ = id => document.getElementById(id);
  function colorFor(node) {
    const idx = nodes.indexOf(node);
    return PALETTE[(idx >= 0 ? idx : 0) % PALETTE.length];
  }

  function renderChips() {
    const el = $('nodeChips');
    el.innerHTML = '';
    nodes.forEach((n, i) => {
      const span = document.createElement('span');
      span.className = 'chip';
      span.innerHTML = '<span class="dot" style="background:' + PALETTE[i % PALETTE.length] + '"></span>' +
        '<span class="mono">' + n.replace(/</g, '&lt;') + '</span>' +
        '<button type="button" aria-label="Remove ' + n + '">&times;</button>';
      span.querySelector('button').onclick = () => {
        if (nodes.length <= 1) return;
        baselineNodes = [...nodes];
        nodes = nodes.filter(x => x !== n);
        renderChips();
        runSim();
      };
      el.appendChild(span);
    });
  }

  async function runSim() {
    const payload = {
      nodes,
      vnodes: Number($('vnodes').value) || 32,
      sampleKeys: Number($('sampleKeys').value) || 5000,
      testKey: $('testKey').value,
      compareNodes: baselineNodes
    };
    const res = await fetch('/api/simulate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });
    const data = await res.json();
    renderResults(data);
  }

  function renderResults(data) {
    const s = data.stats;
    $('statsGrid').innerHTML =
      '<div class="stat"><div class="k">Virtual Nodes</div><div class="v">' + s.totalVnodes + '</div></div>' +
      '<div class="stat"><div class="k">Ideal Share</div><div class="v">' + s.idealPct + '%</div></div>' +
      '<div class="stat"><div class="k">Std Dev</div><div class="v">' + s.stdDevPct + '%</div></div>' +
      '<div class="stat"><div class="k">Max Skew</div><div class="v">' + s.maxSkewPct + '%</div></div>';

    const svg = $('ringSvg');
    const cx = 130, cy = 130, r = 98;
    let markup = '<circle cx="130" cy="130" r="98" fill="none" stroke="var(--border)" stroke-width="10"/>';
    for (const pt of data.ringPoints) {
      const rad = (pt.angle - 90) * Math.PI / 180;
      const x = (cx + r * Math.cos(rad)).toFixed(1);
      const y = (cy + r * Math.sin(rad)).toFixed(1);
      markup += '<circle cx="' + x + '" cy="' + y + '" r="3.2" fill="' + colorFor(pt.node) + '"/>';
    }
    if (data.lookup) {
      const rad = (data.lookup.angle - 90) * Math.PI / 180;
      const x = (cx + (r + 14) * Math.cos(rad)).toFixed(1);
      const y = (cy + (r + 14) * Math.sin(rad)).toFixed(1);
      const x2 = (cx + r * Math.cos(rad)).toFixed(1);
      const y2 = (cy + r * Math.sin(rad)).toFixed(1);
      markup += '<line x1="' + x + '" y1="' + y + '" x2="' + x2 + '" y2="' + y2 + '" stroke="var(--text)" stroke-width="2"/>';
      markup += '<circle cx="' + x + '" cy="' + y + '" r="5" fill="var(--text)"/>';
    }
    markup += '<text x="130" y="126" text-anchor="middle" fill="var(--text)" font-size="14" font-weight="700">' + data.nodes.length + ' Nodes</text>';
    markup += '<text x="130" y="144" text-anchor="middle" fill="var(--muted)" font-size="11">' + s.totalKeys + ' keys</text>';
    svg.innerHTML = markup;

    const bars = $('distBars');
    bars.innerHTML = '';
    const maxP = Math.max(1, ...data.distribution.map(d => d.pct));
    for (const d of data.distribution) {
      const row = document.createElement('div');
      row.className = 'bar-row';
      row.innerHTML =
        '<span class="mono" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">' + d.node + '</span>' +
        '<div class="bar-track"><div class="bar-fill" style="width:' + ((d.pct / maxP) * 100).toFixed(1) + '%;background:' + colorFor(d.node) + '"></div></div>' +
        '<span class="mono" style="text-align:right;">' + d.pct + '%</span>';
      bars.appendChild(row);
    }

    const lb = $('lookupBox');
    if (data.lookup) {
      lb.style.display = 'block';
      lb.innerHTML = '<strong>Key Lookup:</strong> <span class="mono">' + data.lookup.key + '</span> &rarr; ' +
        '<span class="mono">' + data.lookup.hex + '</span> (' + data.lookup.angle + '&deg;)<br>' +
        'Primary: <strong>' + data.lookup.owner + '</strong> (vnode #' + data.lookup.vnode + ') &middot; Next Replica: <strong>' + data.lookup.nextOwner + '</strong>';
    } else {
      lb.style.display = 'none';
    }

    const rb = $('rebalanceBox');
    if (data.rebalance) {
      rb.style.display = 'block';
      rb.innerHTML = '<strong>Rebalance Delta:</strong> ' + data.rebalance.movedKeys + ' / ' + s.totalKeys +
        ' keys moved (<strong>' + data.rebalance.movedPct + '%</strong> vs theoretical ' + data.rebalance.idealMovedPct + '%). ' +
        data.rebalance.stayedKeys + ' keys stayed cached.';
    } else {
      rb.style.display = 'none';
    }
  }

  $('addNodeBtn').onclick = () => {
    const val = $('newNode').value.trim();
    if (!val || nodes.includes(val)) return;
    baselineNodes = [...nodes];
    nodes.push(val);
    $('newNode').value = '';
    renderChips();
    runSim();
  };
  $('failBtn').onclick = () => {
    if (nodes.length <= 1) return;
    baselineNodes = [...nodes];
    nodes = nodes.slice(0, -1);
    renderChips();
    runSim();
  };
  $('runBtn').onclick = () => { baselineNodes = null; runSim(); };
  $('themeBtn').onclick = () => {
    const cur = document.documentElement.getAttribute('data-theme');
    document.documentElement.setAttribute('data-theme', cur === 'light' ? 'dark' : 'light');
  };

  renderChips();
  runSim();
</script>
</body>
</html>`;

export default {
  async fetch(request) {
    const url = new URL(request.url);

    if (request.method === 'GET' && url.pathname === '/health') {
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { 'Content-Type': 'application/json', ...SECURITY_HEADERS }
      });
    }

    if (request.method === 'POST' && url.pathname === '/api/simulate') {
      try {
        const body = await request.json();
        const result = simulate(body || {});
        return new Response(JSON.stringify(result), {
          status: 200,
          headers: { 'Content-Type': 'application/json', ...SECURITY_HEADERS }
        });
      } catch {
        return new Response(JSON.stringify({ error: 'Invalid JSON payload' }), {
          status: 400,
          headers: { 'Content-Type': 'application/json', ...SECURITY_HEADERS }
        });
      }
    }

    if (request.method === 'GET' && url.pathname === '/') {
      return new Response(HTML, {
        status: 200,
        headers: { 'Content-Type': 'text/html; charset=utf-8', ...SECURITY_HEADERS }
      });
    }

    return new Response('Not Found', { status: 404, headers: SECURITY_HEADERS });
  }
};