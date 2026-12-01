const fs = require('fs');
const os = require('os');
const path = require('path');
const assert = require('assert');
const { LiteCoreSidecar } = require('../electron/sidecar');

async function main() {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'litecore-studio-smoke-'));
  const dataDir = path.join(tmpRoot, 'data');
  const backupDir = path.join(tmpRoot, 'backup');
  const keyHex = '00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff';

  const sidecar = new LiteCoreSidecar();
  try {
    const st = await sidecar.start({ dataDir, backupDir, encryptKeyHex: keyHex });
    assert.strictEqual(st.running, true);
    assert.strictEqual(st.encrypted, true);

    // Multi-statement SQL execution with Bearer auth
    const sqlRes = await sidecar.request(
      'POST',
      '/sql',
      `CREATE INDEX users(plan);
       BEGIN;
       INSERT INTO users (id, doc) VALUES ('u1', '{"name":"Alice","plan":"enterprise","score":990}');
       COMMIT;
       SELECT * FROM users WHERE plan = 'enterprise' LIMIT 5;`
    );
    assert.strictEqual(sqlRes.status, 200, sqlRes.body);
    const parsed = JSON.parse(sqlRes.body);
    assert.strictEqual(parsed.rows.length, 1);
    assert.strictEqual(parsed.rows[0][0], 'u1');

    // Verify Prometheus metrics & SHA-256 Audit chain
    const metricsRes = await sidecar.request('GET', '/metrics');
    assert.strictEqual(metricsRes.status, 200);
    assert(metricsRes.body.includes('litecore_ops_total'));

    const auditRes = await sidecar.request('GET', '/audit/verify');
    assert.strictEqual(auditRes.status, 200);
    const auditJson = JSON.parse(auditRes.body);
    assert.strictEqual(auditJson.valid, true);

    // Verify new Phase 6.1 endpoints: /collections, /pitr/snapshot, /pitr/list, /raft/status, /health
    const colsRes = await sidecar.request('GET', '/collections');
    assert.strictEqual(colsRes.status, 200);
    const cols = JSON.parse(colsRes.body);
    assert.strictEqual(cols[0].name, 'users');

    const snapRes = await sidecar.request('POST', '/pitr/snapshot');
    assert.strictEqual(snapRes.status, 200);
    const listRes = await sidecar.request('GET', '/pitr/list');
    assert.strictEqual(listRes.status, 200);
    assert(JSON.parse(listRes.body).snapshots.length >= 1);

    const raftRes = await sidecar.request('GET', '/raft/status');
    assert.strictEqual(raftRes.status, 200);
    const healthRes = await sidecar.request('GET', '/health');
    assert.strictEqual(JSON.parse(healthRes.body).encrypted, true);

    console.log('LiteCore Studio Electron-Sidecar Smoke Test PASSED:', {
      httpPort: st.httpPort,
      pgPort: st.pgPort,
      collections: cols.length,
      auditEntries: auditJson.entries,
    });
  } finally {
    await sidecar.stop();
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
