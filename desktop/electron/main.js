const { app, BrowserWindow, dialog, ipcMain } = require('electron');
const path = require('path');
const { LiteCoreSidecar } = require('./sidecar');

const sidecar = new LiteCoreSidecar();
let mainWindow = null;

function defaultDataDir() {
  return path.join(app.getPath('userData'), 'litecore_data');
}

function defaultBackupDir() {
  return path.join(app.getPath('userData'), 'litecore_backup');
}

async function createWindow() {
  mainWindow = new BrowserWindow({
    width: 1360,
    height: 860,
    minWidth: 960,
    minHeight: 620,
    title: 'LiteCore Studio',
    backgroundColor: '#1e1e1e',
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
    },
  });

  mainWindow.setMenuBarVisibility(false);
  await mainWindow.loadFile(path.join(__dirname, '..', 'renderer', 'index.html'));
}

ipcMain.handle('litecore:status', () => sidecar.status());

ipcMain.handle('litecore:request', async (_evt, { method, path: reqPath, body }) => {
  return sidecar.request(method, reqPath, body);
});

ipcMain.handle('litecore:restart', async (_evt, opts) => {
  return sidecar.start({
    dataDir: opts?.dataDir || defaultDataDir(),
    backupDir: opts?.backupDir ?? defaultBackupDir(),
    encryptKeyHex: opts?.encryptKeyHex || null,
  });
});

ipcMain.handle('litecore:pick-folder', async () => {
  const res = await dialog.showOpenDialog(mainWindow, {
    properties: ['openDirectory', 'createDirectory'],
  });
  return res.canceled ? null : res.filePaths[0];
});

ipcMain.handle('litecore:restore', async (_evt, opts) => {
  return sidecar.restore(opts);
});

app.whenReady().then(async () => {
  await sidecar.start({
    dataDir: defaultDataDir(),
    backupDir: defaultBackupDir(),
    encryptKeyHex: null,
  });
  await createWindow();
});

app.on('before-quit', async () => {
  await sidecar.stop();
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit();
});
