const { app, BrowserWindow, dialog, shell } = require('electron');
const { spawn, execFileSync } = require('child_process');
const path = require('path');
const fs = require('fs');
const http = require('http');

let mainWindow = null;
let backendProc = null;
let backendLogs = [];

function resolveNodeExecutable(appRoot) {
  const candidates = [
    path.join(appRoot, 'bin', 'node.exe'),
    process.env.NVM_SYMLINK ? path.join(process.env.NVM_SYMLINK, 'node.exe') : '',
    'C:\\Program Files\\nodejs\\node.exe',
    'C:\\Program Files (x86)\\nodejs\\node.exe',
  ].filter(Boolean);

  // Check nvm install directories (e.g. %LOCALAPPDATA%\Author Software\nvm\installs or %APPDATA%\nvm)
  const nvmRoots = [
    path.join(process.env.LOCALAPPDATA || '', 'Author Software', 'nvm', 'installs'),
    path.join(process.env.APPDATA || '', 'nvm'),
    path.join(process.env.LOCALAPPDATA || '', 'nvm'),
  ];
  for (const root of nvmRoots) {
    try {
      if (fs.existsSync(root)) {
        const dirs = fs.readdirSync(root).sort().reverse();
        for (const d of dirs) {
          candidates.push(path.join(root, d, 'node.exe'));
        }
      }
    } catch {
      // ignore
    }
  }

  for (const c of candidates) {
    if (c && fs.existsSync(c)) {
      return c;
    }
  }

  try {
    const out = execFileSync('where.exe', ['node'], { encoding: 'utf8', windowsHide: true });
    const first = out.split(/\r?\n/).map((s) => s.trim()).find((s) => s && fs.existsSync(s));
    if (first) return first;
  } catch {
    // ignore
  }

  return 'node';
}

function checkHealth(url) {
  return new Promise((resolve) => {
    http
      .get(url, (res) => {
        resolve(Boolean(res.statusCode && res.statusCode < 500));
      })
      .on('error', () => resolve(false));
  });
}

async function waitForBackend(url, retries = 40) {
  for (let i = 0; i < retries; i++) {
    if (await checkHealth(url)) return;
    await new Promise((r) => setTimeout(r, 250));
  }
  const details = backendLogs.slice(-15).join('\n');
  throw new Error(`Backend server did not respond on ${url}\n\n${details}`);
}

function startBackendServer(port) {
  const userDataDir = app.getPath('userData');
  const dbPath = path.join(userDataDir, 'kunalshield.db');
  const quarantineDir = path.join(userDataDir, 'quarantine');
  const appRoot = path.resolve(__dirname, '..');
  const frontendDist = path.join(appRoot, 'frontend', 'dist');
  const modelPath = path.join(appRoot, 'backend', 'data', 'models', 'kunalshield_pe_v1.onnx');
  const backendServer = path.join(appRoot, 'backend', 'dist', 'server.js');
  const backendModules = path.join(appRoot, 'backend', 'node_modules');

  if (!fs.existsSync(backendServer)) {
    throw new Error(
      `Compiled backend not found at ${backendServer}. Run "cd backend; npm run build" first.`
    );
  }

  const nodeBin = resolveNodeExecutable(appRoot);
  backendLogs = [`Using node binary: ${nodeBin}`];

  const childEnv = {
    ...process.env,
    PORT: String(port),
    NODE_ENV: process.env.NODE_ENV || 'production',
    SERVE_FRONTEND: 'true',
    FRONTEND_DIST_PATH: frontendDist,
    SQLITE_DB_PATH: process.env.SQLITE_DB_PATH || dbPath,
    QUARANTINE_DIR: process.env.QUARANTINE_DIR || quarantineDir,
    MODEL_PATH: process.env.MODEL_PATH || modelPath,
    CLIENT_URL: `http://127.0.0.1:${port}`,
    JWT_SECRET: process.env.JWT_SECRET || 'kunalshield-desktop-local-jwt-secret-key-change-me',
    AGENT_SECRET: process.env.AGENT_SECRET || 'kunalshield-desktop-local-agent-secret',
    NODE_PATH: backendModules,
  };

  backendProc = spawn(nodeBin, [backendServer], {
    env: childEnv,
    cwd: path.join(appRoot, 'backend'),
    windowsHide: true,
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  if (backendProc.stdout) {
    backendProc.stdout.on('data', (chunk) => {
      backendLogs.push(chunk.toString().trim());
    });
  }
  if (backendProc.stderr) {
    backendProc.stderr.on('data', (chunk) => {
      backendLogs.push(chunk.toString().trim());
    });
  }

  backendProc.on('error', (err) => {
    backendLogs.push(`Spawn error: ${err.message}`);
  });
}

function createWindow(port) {
  mainWindow = new BrowserWindow({
    width: 1280,
    height: 820,
    minWidth: 960,
    minHeight: 640,
    title: 'KunalShield — AI-Powered Windows Security Platform',
    autoHideMenuBar: true,
    webPreferences: {
      preload: path.join(__dirname, 'preload.cjs'),
      contextIsolation: true,
      nodeIntegration: false,
    },
  });

  mainWindow.loadURL(`http://127.0.0.1:${port}`);

  mainWindow.webContents.setWindowOpenHandler(({ url }) => {
    shell.openExternal(url);
    return { action: 'deny' };
  });

  mainWindow.on('closed', () => {
    mainWindow = null;
  });
}

app.whenReady().then(async () => {
  try {
    const port5000Busy = await checkHealth('http://127.0.0.1:5000/api/health');
    const port = port5000Busy ? 5179 : 5000;
    startBackendServer(port);
    await waitForBackend(`http://127.0.0.1:${port}/api/health`);
    createWindow(port);
  } catch (err) {
    dialog.showErrorBox(
      'KunalShield Startup Error',
      err instanceof Error ? err.stack || err.message : String(err)
    );
    app.quit();
  }
});

app.on('will-quit', () => {
  if (backendProc && !backendProc.killed) {
    backendProc.kill();
  }
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') {
    app.quit();
  }
});

app.on('activate', () => {
  if (mainWindow === null) {
    createWindow(5000);
  }
});
