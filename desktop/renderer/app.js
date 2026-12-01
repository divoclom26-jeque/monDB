const SCRIPTS = {
  '01_quickstart.sql': `-- Multi-statement transactional SQL & Document Index Demo
CREATE INDEX users(plan);
BEGIN;
INSERT INTO users (id, doc) VALUES ('u1', '{"name":"Alice","plan":"enterprise","score":990}');
INSERT INTO users (id, doc) VALUES ('u2', '{"name":"Bob","plan":"starter","score":120}');
INSERT INTO users (id, doc) VALUES ('u3', '{"name":"Cara","plan":"enterprise","score":1250}');
COMMIT;
SELECT * FROM users WHERE plan = 'enterprise' LIMIT 20;`,

  '02_kv_ttl.kv': `-- Redis-style Key-Value & Deterministic TTL
PUT 'acme:session:1' 'active-user' TTL 60000;
PUT 'acme:config:tier' 'enterprise';
SCAN 'acme:' LIMIT 50;`,

  '03_range_scan.sql': `-- Sign-preserving i64 Secondary Index Range Query
CREATE INDEX users(score);
SELECT * FROM users WHERE score >= 500 AND score < 2000 LIMIT 20;`,
};

let openTabs = ['01_quickstart.sql', '02_kv_ttl.kv', '03_range_scan.sql'];
let activeTab = '01_quickstart.sql';
const buffers = { ...SCRIPTS };

const editor = document.getElementById('code-editor');
const gutter = document.getElementById('gutter');

function syncGutter() {
  const lines = editor.value.split('\n').length;
  gutter.innerHTML = Array.from({ length: lines }, (_, i) => `<div>${i + 1}</div>`).join('');
  gutter.scrollTop = editor.scrollTop;
  const pos = editor.selectionStart || 0;
  const before = editor.value.slice(0, pos).split('\n');
  document.getElementById('sb-cursor').textContent = `Ln ${before.length}, Col ${before[before.length - 1].length + 1}`;
}

function renderTabs() {
  const bar = document.getElementById('tab-bar');
  bar.innerHTML = '';
  for (const name of openTabs) {
    const btn = document.createElement('button');
    btn.className = 'ed-tab' + (name === activeTab ? ' active' : '');
    btn.textContent = name;
    btn.onclick = () => openScript(name);
    bar.appendChild(btn);
  }
}

function openScript(name) {
  if (!openTabs.includes(name)) openTabs.push(name);
  activeTab = name;
  editor.value = buffers[name] ?? '';
  document.getElementById('breadcrumb-text').textContent = `litecore_data › scripts › ${name}`;
  renderTabs();
  syncGutter();
}

function renderScriptTree() {
  const box = document.getElementById('script-tree');
  box.innerHTML = '';
  for (const name of Object.keys(SCRIPTS)) {
    const btn = document.createElement('button');
    btn.className = 'tree-item';
    const tag = name.endsWith('.kv') ? '<span class="tag-kv">KV</span>' : '<span class="tag-sql">SQL</span>';
    btn.innerHTML = `<span>${tag}${name}</span>`;
    btn.onclick = () => openScript(name);
    box.appendChild(btn);
  }
}

async function refreshLiveKeys() {
  try {
    const res = await window.litecoreApi.request('POST', '/sql', "SCAN '' LIMIT 80");
    const data = JSON.parse(res.body);
    const box = document.getElementById('live-keys-tree');
    box.innerHTML = '';
    const rows = data.rows || [];
    if (rows.length === 0) {
      box.innerHTML = '<div style="padding:4px 10px;color:var(--fg-muted);font-size:11px">(empty — run 01_quickstart.sql)</div>';
      return;
    }
    for (const [k] of rows) {
      const btn = document.createElement('button');
      btn.className = 'tree-item';
      const isDoc = k.startsWith('d/');
      const isIdx = k.startsWith('i/') || k.startsWith('m/');
      const label = k.replaceAll('\0', '.');
      const tag = isDoc ? '<span class="tag-doc">DOC</span>' : isIdx ? '<span class="tag-sql">IDX</span>' : '<span class="tag-kv">KV</span>';
      btn.innerHTML = `<span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${tag}${escapeHtml(label)}</span>`;
      btn.onclick = () => {
        if (isDoc) {
          const parts = k.slice(2).split('\0');
          editor.value = `SELECT * FROM ${parts[0]} WHERE id = '${parts[1]}';`;
          buffers[activeTab] = editor.value;
          syncGutter();
          runQuery();
        } else if (!isIdx) {
          editor.value = `GET '${k}';`;
          buffers[activeTab] = editor.value;
          syncGutter();
          runQuery();
        }
      };
      box.appendChild(btn);
    }
  } catch (e) {
    console.error(e);
  }
}

async function runQuery() {
  const sql = editor.value.trim();
  if (!sql) return;
  buffers[activeTab] = editor.value;
  try {
    const res = await window.litecoreApi.request('POST', '/sql', sql);
    const parsed = JSON.parse(res.body);
    document.getElementById('exec-meta').textContent = `HTTP ${res.status} · ${res.elapsedUs} us`;
    renderResults(parsed, res.status >= 400);
    switchBottom('results');
    await refreshStatus();
    await refreshLiveKeys();
  } catch (err) {
    renderResults({ error: err.message }, true);
    switchBottom('results');
  }
}

function renderResults(data, isErr) {
  const out = document.getElementById('panel-results');
  if (isErr || data.error) {
    out.innerHTML = `<div style="color:var(--error)">ERROR: ${escapeHtml(data.error || JSON.stringify(data))}</div>`;
    return;
  }
  if (data.rows && data.columns) {
    const thead = `<tr><th>#</th>${data.columns.map(c => `<th>${escapeHtml(c)}</th>`).join('')}</tr>`;
    const tbody = data.rows.map((r, i) => `<tr><td style="color:var(--fg-muted)">${i + 1}</td>${r.map(c => `<td>${escapeHtml(c)}</td>`).join('')}</tr>`).join('');
    out.innerHTML = `<table><thead>${thead}</thead><tbody>${tbody || '<tr><td colspan="3" style="color:var(--fg-muted)">0 rows</td></tr>'}</tbody></table>`;
    return;
  }
  out.innerHTML = `<div style="color:var(--success)">${escapeHtml(JSON.stringify(data))}</div>`;
}

async function refreshStatus() {
  const st = await window.litecoreApi.status();
  document.getElementById('title-workspace').textContent = `LiteCore Studio — ${st.dataDir || ''}`;
  document.getElementById('sb-conn').textContent = st.running ? `● HTTP :${st.httpPort}` : '○ Stopped';
  document.getElementById('sb-pg').textContent = `PGWire :${st.pgPort || '--'}`;
  document.getElementById('sb-enc').textContent = st.encrypted ? 'AEAD: ChaCha20-Poly1305' : 'Auth: Bearer + Audit';

  const term = document.getElementById('panel-terminal');
  term.innerHTML = (st.logs || []).map(l => `<div>${escapeHtml(l)}</div>`).join('');

  try {
    const h = await window.litecoreApi.request('GET', '/health');
    const hj = JSON.parse(h.body);
    document.getElementById('sb-pages').textContent = `B+ Height: ${hj.btree_height} · Pages: ${hj.total_pages}`;
  } catch {
    // ignore
  }
}

async function loadMetrics() {
  const res = await window.litecoreApi.request('GET', '/metrics');
  const lines = res.body.split('\n').filter(l => l && !l.startsWith('#'));
  const cards = lines.map(l => {
    const [k, v] = l.split(' ');
    return `<div class="metric-card"><div style="color:var(--fg-muted);font-size:11px">${escapeHtml(k)}</div><div class="metric-val">${escapeHtml(v)}</div></div>`;
  }).join('');
  document.getElementById('panel-metrics').innerHTML = `<div class="metric-grid">${cards}</div>`;
}

async function loadAudit() {
  const [listRes, verRes] = await Promise.all([
    window.litecoreApi.request('GET', '/audit'),
    window.litecoreApi.request('GET', '/audit/verify'),
  ]);
  const v = JSON.parse(verRes.body);
  const rows = JSON.parse(listRes.body);
  const badge = v.valid
    ? `<span style="color:var(--success)">SHA-256 Chain VALID (${v.entries} entries verified)</span>`
    : `<span style="color:var(--error)">CHAIN TAMPER DETECTED!</span>`;
  const trs = rows.slice(-20).reverse().map(r => `
    <tr><td>${r.seq}</td><td>${escapeHtml(r.actor)}</td><td>${escapeHtml(r.action)}</td><td>${escapeHtml(r.resource)}</td><td>${escapeHtml(r.outcome)}</td><td>${escapeHtml(r.hash.slice(0, 12))}...</td></tr>
  `).join('');
  document.getElementById('panel-audit').innerHTML = `
    <div style="margin-bottom:8px;display:flex;justify-content:space-between;align-items:center">${badge}<button class="btn-sec" id="btn-reverify">Re-verify</button></div>
    <table><thead><tr><th>seq</th><th>actor</th><th>action</th><th>resource</th><th>outcome</th><th>hash</th></tr></thead><tbody>${trs}</tbody></table>`;
  document.getElementById('btn-reverify').onclick = loadAudit;
}

async function renderPitr() {
  const st = await window.litecoreApi.status();
  const now = Date.now();
  document.getElementById('panel-pitr').innerHTML = `
    <div style="display:flex;flex-direction:column;gap:8px;max-width:680px">
      <div style="color:var(--fg-muted)">Backup Dir: ${escapeHtml(st.backupDir || '(none)')}</div>
      <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
        <label>Target Epoch (ms): <input class="inp" id="pitr-ms" value="${now}" /></label>
        <label>Output Dir: <input class="inp" id="pitr-out" value="${escapeHtml((st.dataDir || '') + '_restored')}" style="width:240px" /></label>
        <button class="run-btn" id="btn-pitr-run">Restore PITR</button>
      </div>
      <div id="pitr-out-msg" style="color:var(--success)"></div>
    </div>`;
  document.getElementById('btn-pitr-run').onclick = async () => {
    const targetTimeMs = Number(document.getElementById('pitr-ms').value);
    const outDir = document.getElementById('pitr-out').value;
    try {
      const msg = await window.litecoreApi.restore({ backupDir: st.backupDir, targetTimeMs, outDir });
      document.getElementById('pitr-out-msg').textContent = msg;
    } catch (e) {
      document.getElementById('pitr-out-msg').style.color = 'var(--error)';
      document.getElementById('pitr-out-msg').textContent = e.message;
    }
  };
}

function switchBottom(name) {
  document.querySelectorAll('.btm-tab').forEach(b => b.classList.toggle('active', b.dataset.btm === name));
  for (const p of ['results', 'terminal', 'metrics', 'pitr', 'audit']) {
    document.getElementById(`panel-${p}`).classList.toggle('hidden', p !== name);
  }
  if (name === 'metrics') loadMetrics();
  if (name === 'audit') loadAudit();
  if (name === 'pitr') renderPitr();
  if (name === 'terminal') refreshStatus();
}

function escapeHtml(s) {
  return String(s).replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;');
}

// Command Palette
const COMMANDS = [
  { label: 'Run Active Query (Ctrl+Enter)', fn: runQuery },
  { label: 'Run Checkpoint (Flush Dirty 4KB Pages)', fn: async () => { editor.value = 'CHECKPOINT;'; await runQuery(); } },
  { label: 'Open 01_quickstart.sql', fn: () => openScript('01_quickstart.sql') },
  { label: 'Open 02_kv_ttl.kv', fn: () => openScript('02_kv_ttl.kv') },
  { label: 'Open 03_range_scan.sql', fn: () => openScript('03_range_scan.sql') },
  { label: 'View: Prometheus Metrics', fn: () => switchBottom('metrics') },
  { label: 'View: PITR Time-Travel Restore', fn: () => switchBottom('pitr') },
  { label: 'View: SHA-256 Audit Chain', fn: () => switchBottom('audit') },
  { label: 'View: Sidecar Process Logs', fn: () => switchBottom('terminal') },
];

function togglePalette() {
  const m = document.getElementById('palette-modal');
  m.classList.toggle('hidden');
  if (!m.classList.contains('hidden')) {
    const inp = document.getElementById('palette-inp');
    inp.value = '';
    filterPalette('');
    inp.focus();
  }
}

function filterPalette(q) {
  const list = document.getElementById('palette-list');
  list.innerHTML = '';
  for (const cmd of COMMANDS.filter(c => c.label.toLowerCase().includes(q.toLowerCase()))) {
    const b = document.createElement('button');
    b.className = 'palette-item';
    b.textContent = cmd.label;
    b.onclick = () => { togglePalette(); cmd.fn(); };
    list.appendChild(b);
  }
}

// Event bindings
editor.addEventListener('input', () => { buffers[activeTab] = editor.value; syncGutter(); });
editor.addEventListener('scroll', () => { gutter.scrollTop = editor.scrollTop; });
editor.addEventListener('click', syncGutter);
editor.addEventListener('keydown', (e) => {
  if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') { e.preventDefault(); runQuery(); }
  setTimeout(syncGutter, 0);
});
window.addEventListener('keydown', (e) => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); togglePalette(); }
});

document.getElementById('btn-run').onclick = runQuery;
document.getElementById('btn-refresh-tree').onclick = refreshLiveKeys;
document.getElementById('open-palette').onclick = togglePalette;
document.getElementById('act-search').onclick = togglePalette;
document.getElementById('palette-modal').onclick = (e) => { if (e.target.id === 'palette-modal') togglePalette(); };
document.getElementById('palette-inp').oninput = (e) => filterPalette(e.target.value);

document.getElementById('menu-checkpoint').onclick = async () => {
  const res = await window.litecoreApi.request('POST', '/sql', 'CHECKPOINT');
  renderResults(JSON.parse(res.body), res.status >= 400);
  switchBottom('results');
  refreshStatus();
};
document.getElementById('menu-metrics').onclick = () => switchBottom('metrics');
document.getElementById('menu-audit').onclick = () => switchBottom('audit');
document.getElementById('menu-open-dir').onclick = async () => {
  const dir = await window.litecoreApi.pickFolder();
  if (dir) {
    await window.litecoreApi.restart({ dataDir: dir, backupDir: dir + '_backup' });
    await refreshStatus();
    await refreshLiveKeys();
  }
};

document.querySelectorAll('.btm-tab').forEach(b => { b.onclick = () => switchBottom(b.dataset.btm); });
document.querySelectorAll('.act-btn[data-view]').forEach(b => {
  b.onclick = () => {
    document.querySelectorAll('.act-btn').forEach(x => x.classList.remove('active'));
    b.classList.add('active');
    switchBottom(b.dataset.view);
  };
});

(async function init() {
  renderScriptTree();
  openScript('01_quickstart.sql');
  await refreshStatus();
  await refreshLiveKeys();
})();
