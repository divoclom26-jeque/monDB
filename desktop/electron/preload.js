const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('litecoreApi', {
  status: () => ipcRenderer.invoke('litecore:status'),
  request: (method, path, body) => ipcRenderer.invoke('litecore:request', { method, path, body }),
  restart: (opts) => ipcRenderer.invoke('litecore:restart', opts),
  pickFolder: () => ipcRenderer.invoke('litecore:pick-folder'),
  restore: (opts) => ipcRenderer.invoke('litecore:restore', opts),
});
