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

  '04_update_and_show.sql': `-- Update document (diff-only index skip) & inspect schema
UPDATE users SET doc = '{"name":"Alice","plan":"enterprise","score":1050}' WHERE id = 'u1';
SHOW COLLECTIONS;
SHOW INDEXES;`,
};

let openTabs = ['01_quickstart.sql', '02_kv_ttl.kv', '03_range_scan.sql'];
let activeTab = '01_quickstart.sql';
let untitledCounter = 1;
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
    const tab = document.createElement('div');
    tab.className = 'ed-tab' + (name === activeTab ? ' active' : '');
    const title = document.createElement('span');
    title.textContent = name;
    title.onclick = () => openScript(name);
    tab.appendChild(title);

    if (openTabs.length > 1) {
      const close = document.createElement('span');
      close.textContent = '×';
      close.style.opacity = '0.6';
      close.onclick = (e) => {
        e.stopPropagation();
        closeTab(name);
      };
      tab.appendChild(close);
    }
    bar.appendChild(tab);
  }

  const addBtn = document.createElement('button');
  addBtn.className = 'ed-tab';
  addBtn.textContent = '+';
  addBtn.title = 'New Query Tab (Ctrl+N)';
  addBtn.onclick = newQueryTab;
  bar.appendChild(addBtn);
}

function newQueryTab() {
  const name = `query_${untitledCounter++}.sql`;
  buffers[name] = '-- Write SQL or KV commands here\nSHOW COLLECTIONS;\n';
  openScript(name);
}

function closeTab(name) {
  openTabs = openTabs.filter((t) => t !== name);
  if (activeTab === name) {
    activeTab = openTabs[openTabs.length - 1];
    editor.value = buffers[activeTab] ?? '';
  }
  renderTabs();
  syncGutter();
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

async function refreshCollections() {
  const box = document.getElementById('collections-tree');
  try {
    const res = await window.litecoreApi.request('GET', '/collections');
    const cols = JSON.parse(res.body);
    box.innerHTML = '';
    if (!cols.length) {
      box.innerHTML = '<div style="padding:4px 10px;color:var(--fg-muted);font-size:11px">(none yet)</div>';
      return;
    }
    for (const col of cols) {
      const btn = document.createElement('button');
      btn.className = 'tree-item';
      btn.innerHTML = `<span><span class="tag-doc">COL</span>${escapeHtml(col.name)}</span><span style="color:var(--fg-muted)">idx:${col.indexes.length}</span>`;
      btn.onclick = () => {
        editor.value = `SELECT * FROM ${col.name} LIMIT 50;`;
        buffers[activeTab] = editor.value;
        syncGutter();
        runQuery();
      };
      box.appendChild(btn);

      for (const idx of col.indexes) {
        const ibtn = document.createElement('button');
        ibtn.className = 'tree-item';
        ibtn.style.paddingLeft = '22px';
        ibtn.innerHTML = `<span><span class="tag-sql">IDX</span>${escapeHtml(idx)}</span>`;
        ibtn.onclick = () => {
          editor.value = `SELECT * FROM ${col.name} WHERE ${idx} = 'enterprise' LIMIT 20;`;
          buffers[activeTab] = editor.value;
          syncGutter();
        };
        box.appendChild(ibtn);
      }
    }
  } catch (e) {
    console.error(e);
  }
}

async function refreshLiveKeys() {
  await refreshCollections();
  try {
    const res = await window.litecoreApi.request('POST', '/sql', "SCAN '' LIMIT 80");
    const data = JSON.parse(res.body);
    const box = document.getElementById('live-keys-tree');
    box.innerHTML = '';
    const rows = (data.rows || []).filter(([k]) => !k.startsWith('i/') && !k.startsWith('m/'));
    if (rows.length === 0) {
      box.innerHTML = '<div style="padding:4px 10px;color:var(--fg-muted);font-size:11px">(empty — run 01_quickstart.sql)</div>';
      return;
    }
    for (const [k] of rows) {
      const btn = document.createElement('button');
      btn.className = 'tree-item';
      const isDoc = k.startsWith('d/');
      const label = isDoc ? k.slice(2).replaceAll('\0', '/') : k;
      const tag = isDoc ? '<span class="tag-doc">DOC</span>' : '<span class="tag-kv">KV</span>';
      btn.innerHTML = `<span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${tag}${escapeHtml(label)}</span>`;
      btn.onclick = () => {
        if (isDoc) {
          const parts = k.slice(2).split('\0');
          editor.value = `SELECT * FROM ${parts[0]} WHERE id = '${parts[1]}';`;
        } else {
          editor.value = `GET '${k}';`;
        }
        buffers[activeTab] = editor.value;
        syncGutter();
        runQuery();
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
    out.innerHTML = `<table><thead>${thead}</thead><tbody>${tbody || '<tr><td colspan="4" style="color:var(--fg-muted)">0 rows</td></tr>'}</tbody></table>`;
    return;
  }
  out.innerHTML = `<div style="color:var(--success)">${escapeHtml(JSON.stringify(data))}</div>`;
}

async function refreshStatus() {
  const st = await window.litecoreApi.status();
  document.getElementById('title-workspace').textContent = `LiteCore Studio — ${st.dataDir || ''}`;
  document.getElementById('sb-conn').textContent = st.running ? `● HTTP :${st.httpPort}` : '○ Stopped';
  document.getElementById('sb-pg').textContent = `PGWire :${st.pgPort || '--'}`;

  const term = document.getElementById('panel-terminal');
  term.innerHTML = (st.logs || []).map(l => `<div>${escapeHtml(l)}</div>`).join('');

  try {
    const h = await window.litecoreApi.request('GET', '/health');
    const hj = JSON.parse(h.body);
    document.getElementById('sb-enc').textContent = hj.encrypted ? 'AEAD: ChaCha20-Poly1305' : 'Auth: Bearer + Audit';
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

async function loadRaft() {
  const res = await window.litecoreApi.request('GET', '/raft/status');
  const r = JSON.parse(res.body);
  if (!r.enabled) {
    document.getElementById('panel-raft').innerHTML = `
      <div class="metric-card" style="max-width:520px">
        <div style="color:var(--fg-bright);font-weight:600">Standalone Mode (Single Node + PITR)</div>
        <div style="color:var(--fg-muted);margin-top:6px">To run a 3-node Raft HA cluster, launch instances with <code style="color:var(--fg)">--raft-id 1 --raft-addr 127.0.0.1:7001 --raft-peers 2=127.0.0.1:7002,3=127.0.0.1:7003</code>.</div>
      </div>`;
    return;
  }
  document.getElementById('panel-raft').innerHTML = `
    <div class="metric-grid">
      <div class="metric-card"><div style="color:var(--fg-muted)">Node ID</div><div class="metric-val">${r.id}</div></div>
      <div class="metric-card"><div style="color:var(--fg-muted)">Role</div><div class="metric-val" style="color:var(--success)">${escapeHtml(r.role)}</div></div>
      <div class="metric-card"><div style="color:var(--fg-muted)">Term / Commit</div><div class="metric-val">T${r.term} / #${r.commit_index}</div></div>
      <div class="metric-card"><div style="color:var(--fg-muted)">Peers</div><div class="metric-val">${escapeHtml((r.peers || []).join(', '))}</div></div>
    </div>`;
}

async function renderPitr() {
  const [st, listRes] = await Promise.all([
    window.litecoreApi.status(),
    window.litecoreApi.request('GET', '/pitr/list'),
  ]);
  const pitr = JSON.parse(listRes.body);
  const now = Date.now();
  const snapItems = (pitr.snapshots || []).map(s => `<div style="color:var(--success)">&bull; ${escapeHtml(s)}</div>`).join('') || '<div style="color:var(--fg-muted)">No snapshots yet</div>';
  const walItems = (pitr.wal_segments || []).map(w => `<div style="color:var(--warning)">&bull; ${escapeHtml(w)}</div>`).join('') || '<div style="color:var(--fg-muted)">No archived WAL segments yet</div>';

  document.getElementById('panel-pitr').innerHTML = `
    <div style="display:flex;flex-direction:column;gap:10px;">
      <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
        <span style="color:var(--fg-muted)">Backup Dir: ${escapeHtml(st.backupDir || '(disabled)')}</span>
        <button class="btn-sec" id="btn-pitr-snap">Take Base Snapshot Now</button>
      </div>
      <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;">
        <div class="metric-card"><div style="color:var(--fg-muted);margin-bottom:4px">Snapshots</div>${snapItems}</div>
        <div class="metric-card"><div style="color:var(--fg-muted);margin-bottom:4px">Archived WAL Segments</div>${walItems}</div>
      </div>
      <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
        <label>Target Epoch (ms): <input class="inp" id="pitr-ms" value="${now}" /></label>
        <label>Output Dir: <input class="inp" id="pitr-out" value="${escapeHtml((st.dataDir || '') + '_restored')}" style="width:240px" /></label>
        <button class="run-btn" id="btn-pitr-run">Restore PITR</button>
      </div>
      <div id="pitr-out-msg" style="color:var(--success)"></div>
    </div>`;

  document.getElementById('btn-pitr-snap').onclick = async () => {
    const r = await window.litecoreApi.request('POST', '/pitr/snapshot');
    document.getElementById('pitr-out-msg').textContent = `Uploaded: ${r.body}`;
    await renderPitr();
  };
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
  for (const p of ['results', 'terminal', 'metrics', 'pitr', 'raft', 'audit']) {
    document.getElementById(`panel-${p}`).classList.toggle('hidden', p !== name);
  }
  if (name === 'metrics') loadMetrics();
  if (name === 'audit') loadAudit();
  if (name === 'pitr') renderPitr();
  if (name === 'raft') loadRaft();
  if (name === 'terminal') refreshStatus();
}

function escapeHtml(s) {
  return String(s).replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;');
}

// Settings Modal
async function openSettingsModal() {
  const st = await window.litecoreApi.status();
  document.getElementById('set-data-dir').value = st.dataDir || '';
  document.getElementById('set-backup-dir').value = st.backupDir || '';
  document.getElementById('settings-modal').classList.remove('hidden');
}

function closeSettingsModal() {
  document.getElementById('settings-modal').classList.add('hidden');
}

document.getElementById('menu-settings').onclick = openSettingsModal;
document.getElementById('settings-close').onclick = closeSettingsModal;
document.getElementById('settings-cancel').onclick = closeSettingsModal;
document.getElementById('pick-data-dir').onclick = async () => {
  const p = await window.litecoreApi.pickFolder();
  if (p) document.getElementById('set-data-dir').value = p;
};
document.getElementById('pick-backup-dir').onclick = async () => {
  const p = await window.litecoreApi.pickFolder();
  if (p) document.getElementById('set-backup-dir').value = p;
};
document.getElementById('gen-key-hex').onclick = () => {
  const arr = new Uint8Array(32);
  crypto.getRandomValues(arr);
  document.getElementById('set-key-hex').value = Array.from(arr, b => b.toString(16).padStart(2, '0')).join('');
};
document.getElementById('settings-apply').onclick = async () => {
  const dataDir = document.getElementById('set-data-dir').value.trim();
  const backupDir = document.getElementById('set-backup-dir').value.trim() || null;
  const encryptKeyHex = document.getElementById('set-key-hex').value.trim() || null;
  await window.litecoreApi.restart({ dataDir, backupDir, encryptKeyHex });
  closeSettingsModal();
  await refreshStatus();
  await refreshLiveKeys();
};

// Command Palette
const COMMANDS = [
  { label: 'Run Active Query (Ctrl+Enter)', fn: runQuery },
  { label: 'New Query Tab (Ctrl+N)', fn: newQueryTab },
  { label: 'Open Workspace / Encryption Settings', fn: openSettingsModal },
  { label: 'Run Checkpoint (Flush Dirty 4KB Pages)', fn: async () => { editor.value = 'CHECKPOINT;'; await runQuery(); } },
  { label: 'Open 01_quickstart.sql', fn: () => openScript('01_quickstart.sql') },
  { label: 'Open 02_kv_ttl.kv', fn: () => openScript('02_kv_ttl.kv') },
  { label: 'Open 03_range_scan.sql', fn: () => openScript('03_range_scan.sql') },
  { label: 'Open 04_update_and_show.sql', fn: () => openScript('04_update_and_show.sql') },
  { label: 'View: Prometheus Metrics', fn: () => switchBottom('metrics') },
  { label: 'View: PITR Snapshots & Restore', fn: () => switchBottom('pitr') },
  { label: 'View: Raft HA Status', fn: () => switchBottom('raft') },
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
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'n') { e.preventDefault(); newQueryTab(); }
});

document.getElementById('btn-run').onclick = runQuery;
document.getElementById('menu-new-tab').onclick = newQueryTab;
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
