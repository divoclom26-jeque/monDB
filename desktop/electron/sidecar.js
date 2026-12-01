const { spawn } = require('child_process');
const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const net = require('net');
const path = require('path');

function findFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
  });
}

function resolveBinaryPath() {
  const candidates = [
    process.resourcesPath && path.join(process.resourcesPath, 'bin', 'litecore'),
    path.resolve(__dirname, '..', '..', 'target', 'release', 'litecore'),
    path.resolve(__dirname, '..', '..', 'target', 'debug', 'litecore'),
  ].filter(Boolean);

  for (const p of candidates) {
    if (fs.existsSync(p)) return p;
  }
  throw new Error(
    `LiteCore binary not found. Checked:\n${candidates.join('\n')}\nRun "cargo build --release" first.`
  );
}

function httpJsonRequest({ host, port, method, reqPath, body, token }) {
  return new Promise((resolve, reject) => {
    const payload = body !== undefined && body !== null
      ? (typeof body === 'string' ? Buffer.from(body, 'utf8') : Buffer.from(JSON.stringify(body), 'utf8'))
      : null;

    const headers = {};
    if (token) headers['Authorization'] = `Bearer ${token}`;
    if (payload) headers['Content-Length'] = payload.length;

    const req = http.request(
      { host, port, method, path: reqPath, headers, timeout: 5000 },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          resolve({ status: res.statusCode || 500, body: text });
        });
      }
    );
    req.on('error', reject);
    req.on('timeout', () => {
      req.destroy(new Error('Request timed out'));
    });
    if (payload) req.write(payload);
    req.end();
  });
}

class LiteCoreSidecar {
  constructor() {
    this.proc = null;
    this.httpPort = null;
    this.pgPort = null;
    this.adminToken = null;
    this.dataDir = null;
    this.backupDir = null;
    this.encrypted = false;
    this.logs = [];
  }

  appendLog(line) {
    const entry = `[${new Date().toLocaleTimeString()}] ${line}`;
    this.logs.push(entry);
    if (this.logs.length > 200) this.logs.shift();
  }

  async start({ dataDir, backupDir = null, encryptKeyHex = null }) {
    await this.stop();

    const binPath = resolveBinaryPath();
    this.httpPort = await findFreePort();
    this.pgPort = await findFreePort();
    this.adminToken = crypto.randomBytes(24).toString('hex');
    this.dataDir = dataDir;
    this.backupDir = backupDir;
    this.encrypted = Boolean(encryptKeyHex);

    fs.mkdirSync(dataDir, { recursive: true });
    if (backupDir) fs.mkdirSync(backupDir, { recursive: true });

    const args = [
      '--data-dir', dataDir,
      '--http', `127.0.0.1:${this.httpPort}`,
      '--pg', `127.0.0.1:${this.pgPort}`,
      '--admin-token', this.adminToken,
      '--max-mem-mb', '16',
    ];
    if (backupDir) args.push('--backup-dir', backupDir);
    if (encryptKeyHex) args.push('--encrypt-key-hex', encryptKeyHex);

    this.appendLog(`Spawning ${path.basename(binPath)} on :${this.httpPort} (PG :${this.pgPort})`);
    this.proc = spawn(binPath, args, { stdio: ['ignore', 'pipe', 'pipe'] });

    this.proc.stdout.on('data', (d) => {
      for (const l of d.toString('utf8').split(/\r?\n/)) {
        if (l.trim()) this.appendLog(l.trim());
      }
    });
    this.proc.stderr.on('data', (d) => {
      for (const l of d.toString('utf8').split(/\r?\n/)) {
        if (l.trim()) this.appendLog(`[ERR] ${l.trim()}`);
      }
    });
    this.proc.on('exit', (code) => {
      this.appendLog(`Sidecar exited with code ${code}`);
      this.proc = null;
    });

    // Wait for /health readiness
    for (let i = 0; i < 40; i++) {
      try {
        const res = await httpJsonRequest({
          host: '127.0.0.1',
          port: this.httpPort,
          method: 'GET',
          reqPath: '/health',
        });
        if (res.status === 200) return this.status();
      } catch {
        // retry shortly
      }
      await new Promise((r) => setTimeout(r, 100));
    }
    throw new Error('LiteCore sidecar failed to pass /health readiness check');
  }

  async request(method, reqPath, body) {
    if (!this.httpPort) throw new Error('Sidecar is not running');
    const t0 = process.hrtime.bigint();
    const res = await httpJsonRequest({
      host: '127.0.0.1',
      port: this.httpPort,
      method,
      reqPath,
      body,
      token: this.adminToken,
    });
    const elapsedUs = Number(process.hrtime.bigint() - t0) / 1000;
    return { ...res, elapsedUs: Math.round(elapsedUs) };
  }

  async restore({ backupDir, targetTimeMs, outDir }) {
    const binPath = resolveBinaryPath();
    return new Promise((resolve, reject) => {
      const child = spawn(binPath, [
        'restore',
        '--backup-dir', backupDir,
        '--target-time-ms', String(targetTimeMs),
        '--data-dir', outDir,
      ]);
      let out = '';
      child.stdout.on('data', (d) => { out += d.toString('utf8'); });
      child.stderr.on('data', (d) => { out += d.toString('utf8'); });
      child.on('exit', (code) => {
        if (code === 0) resolve(out.trim());
        else reject(new Error(out.trim() || `restore exited ${code}`));
      });
    });
  }

  status() {
    return {
      running: Boolean(this.proc),
      httpPort: this.httpPort,
      pgPort: this.pgPort,
      dataDir: this.dataDir,
      backupDir: this.backupDir,
      encrypted: this.encrypted,
      logs: this.logs.slice(-50),
    };
  }

  async stop() {
    if (!this.proc) return;
    try {
      await this.request('POST', '/sql', 'CHECKPOINT');
    } catch {
      // ignore if already closing
    }
    const p = this.proc;
    this.proc = null;
    p.kill('SIGTERM');
  }
}

module.exports = { LiteCoreSidecar, resolveBinaryPath };
