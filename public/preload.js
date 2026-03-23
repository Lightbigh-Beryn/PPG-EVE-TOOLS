// ============================================================
// PPG EVE TOOLS - PRELOAD SCRIPT
// ============================================================
// This runs in a sandboxed context between Electron and the
// web page. It safely exposes only what we need to the app.
// ============================================================

const { contextBridge, ipcRenderer } = require('electron');

// Expose a safe API to the renderer (the web page)
contextBridge.exposeInMainWorld('electronAPI', {
  // Send ISK/hr updates to the tray tooltip
  updateTrayTooltip: (iskPerHour) => {
    ipcRenderer.send('update-tray-tooltip', iskPerHour);
  },

  // Check if running inside Electron
  isElectron: true
});
