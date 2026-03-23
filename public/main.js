// ============================================================
// PPG EVE TOOLS - ELECTRON MAIN PROCESS
// ============================================================
// This is the heart of the desktop app. It:
//   1. Starts the Express/WebSocket server (from server.js)
//   2. Creates the app window
//   3. Handles the system tray (minimize to tray)
//   4. Manages app lifecycle (open, close, quit)
// ============================================================

const { app, BrowserWindow, Tray, Menu, nativeImage, shell, ipcMain } = require('electron');
const path = require('path');
const http = require('http');

// ============================================================
// GLOBALS
// ============================================================
let mainWindow = null;   // The main app window
let tray = null;         // The system tray icon
let serverStarted = false;
const SERVER_PORT = 3847; // Using a unique port to avoid conflicts

// ============================================================
// START EMBEDDED SERVER
// We run the Express server inside the Electron process.
// This means no separate terminal needed - everything is bundled.
// ============================================================
function startServer() {
  if (serverStarted) return;
  serverStarted = true;

  // Override the port in the environment
  process.env.PORT = SERVER_PORT;

  // Start the server (server.js runs automatically when required)
  try {
    require('./server.js');
    console.log(`[PPG] Embedded server started on port ${SERVER_PORT}`);
  } catch (err) {
    console.error('[PPG] Failed to start server:', err.message);
  }
}

// ============================================================
// WAIT FOR SERVER TO BE READY
// Poll until the server responds before loading the window
// ============================================================
function waitForServer(callback, attempts = 0) {
  if (attempts > 30) {
    console.error('[PPG] Server did not start in time');
    callback(false);
    return;
  }

  const req = http.get(`http://localhost:${SERVER_PORT}/api/character`, (res) => {
    callback(true);
  });

  req.on('error', () => {
    // Not ready yet, try again in 300ms
    setTimeout(() => waitForServer(callback, attempts + 1), 300);
  });

  req.end();
}

// ============================================================
// CREATE MAIN WINDOW
// ============================================================
function createWindow() {
  mainWindow = new BrowserWindow({
    width: 960,
    height: 700,
    minWidth: 720,
    minHeight: 560,
    title: 'PPG EVE Tools',
    // ⬇ ICON: Points to the PPG app icon in the assets folder
    icon: path.join(__dirname, 'assets', 'icon.png'),
    backgroundColor: '#050a12', // Match app background so no white flash on load
    webPreferences: {
      nodeIntegration: false,
      contextIsolation: true,
      preload: path.join(__dirname, 'preload.js')
    },
    frame: true,
    autoHideMenuBar: true, // Hides the default Electron menu bar
    show: false // Don't show until ready to avoid white flash
  });

  // Load the app from the embedded server
  mainWindow.loadURL(`http://localhost:${SERVER_PORT}`);

  // Show window once content is loaded (prevents white flash)
  mainWindow.once('ready-to-show', () => {
    mainWindow.show();
  });

  // Open external links in the system browser, not in the app
  mainWindow.webContents.setWindowOpenHandler(({ url }) => {
    shell.openExternal(url);
    return { action: 'deny' };
  });

  // ============================================================
  // CLOSE BEHAVIOR: Minimize to tray instead of quitting
  // ============================================================
  mainWindow.on('close', (event) => {
    if (!app.isQuitting) {
      event.preventDefault(); // Stop the window from actually closing
      mainWindow.hide();       // Just hide it - stays running in tray
      
      // Show a tray notification the first time
      if (tray) {
        tray.displayBalloon({
          iconType: 'info',
          title: 'PPG EVE Tools',
          content: 'Still running in the system tray. Right-click the tray icon to quit.'
        });
      }
    }
  });
}

// ============================================================
// CREATE SYSTEM TRAY ICON
// ============================================================
function createTray() {
  // Load the tray icon from assets
  // Tray icons should be 16x16 or 32x32 on Windows
  const iconPath = path.join(__dirname, 'assets', 'tray-icon.png');
  const trayIcon = nativeImage.createFromPath(iconPath);

  tray = new Tray(trayIcon.isEmpty() 
    ? nativeImage.createEmpty()  // Fallback if icon missing
    : trayIcon
  );

  // Tray tooltip text
  tray.setToolTip('PPG EVE Tools - ISK Tracker');

  // Tray right-click context menu
  const contextMenu = Menu.buildFromTemplate([
    {
      label: 'PPG EVE Tools',
      enabled: false, // Just a label, not clickable
    },
    { type: 'separator' },
    {
      label: 'Show App',
      click: () => {
        mainWindow.show();
        mainWindow.focus();
      }
    },
    {
      label: 'Open OBS Overlay URL',
      click: () => {
        // Opens the overlay page in the default browser
        shell.openExternal(`http://localhost:${SERVER_PORT}/overlay.html`);
      }
    },
    { type: 'separator' },
    {
      label: 'Quit PPG EVE Tools',
      click: () => {
        app.isQuitting = true;
        app.quit();
      }
    }
  ]);

  tray.setContextMenu(contextMenu);

  // Single click on tray icon shows the window
  tray.on('click', () => {
    if (mainWindow.isVisible()) {
      mainWindow.focus();
    } else {
      mainWindow.show();
    }
  });

  // Update tray tooltip with ISK/hr when session is active
  // This gets called from the renderer via IPC
  ipcMain.on('update-tray-tooltip', (event, iskPerHour) => {
    if (iskPerHour && iskPerHour !== '—') {
      tray.setToolTip(`PPG EVE Tools\n⚡ ISK/hr: ${iskPerHour}`);
    } else {
      tray.setToolTip('PPG EVE Tools - ISK Tracker');
    }
  });
}

// ============================================================
// APP READY: Start everything when Electron is initialized
// ============================================================
app.whenReady().then(() => {
  console.log('[PPG] App starting...');

  // Start the embedded server first
  startServer();

  // Create the tray icon
  createTray();

  // Wait for server then open the window
  waitForServer((ready) => {
    if (ready) {
      console.log('[PPG] Server ready, opening window');
      createWindow();
    } else {
      // Server failed to start - show error window
      const errorWin = new BrowserWindow({ width: 500, height: 300 });
      errorWin.loadURL('data:text/html,<h1 style="font-family:sans-serif;color:red;padding:40px">PPG EVE Tools failed to start the server. Please reinstall.</h1>');
    }
  });
});

// ============================================================
// QUIT BEHAVIOR
// ============================================================

// On Mac, keep app running even when all windows closed
app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') {
    // On Windows/Linux - DON'T quit, we're in the tray
    // app.quit() is only called from the tray menu
  }
});

// Prevent multiple instances of the app
const gotTheLock = app.requestSingleInstanceLock();
if (!gotTheLock) {
  // Another instance is already running - quit this one
  app.quit();
} else {
  // If someone tries to open a second instance, show the existing window
  app.on('second-instance', () => {
    if (mainWindow) {
      if (!mainWindow.isVisible()) mainWindow.show();
      mainWindow.focus();
    }
  });
}

// Clean quit handler
app.on('before-quit', () => {
  app.isQuitting = true;
});
