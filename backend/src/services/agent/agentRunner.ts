import os from 'os';
import path from 'path';
import { execFile } from 'child_process';
import { promisify } from 'util';
import { io, Socket } from 'socket.io-client';
import { env } from '../../config/env';
import { logger } from '../../utils/logger';
import { fileScanner } from '../scanner/fileScanner';
import { folderMonitor, getDefaultMonitoredFolders } from '../monitoring/folderMonitor';
import { getDefenderStatus } from '../defender/defenderService';
import { collectSystemActivity } from '../behavior/activityMonitor';

const execFileAsync = promisify(execFile);

const STARTUP_REG_KEY = 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run';
const STARTUP_VALUE_NAME = 'KunalShieldSecurityAgent';

async function handleStartupRegistration(action: 'install' | 'remove'): Promise<void> {
  if (process.platform !== 'win32') {
    logger.warn('Agent', 'Windows startup registration is only supported on Windows.');
    return;
  }

  if (action === 'install') {
    const backendRoot = path.resolve(__dirname, '..', '..', '..');
    const scriptPath = path.join(backendRoot, 'dist', 'services', 'agent', 'agentRunner.js');
    const cmd = `"${process.execPath}" "${scriptPath}"`;
    await execFileAsync('reg', [
      'add',
      STARTUP_REG_KEY,
      '/v',
      STARTUP_VALUE_NAME,
      '/t',
      'REG_SZ',
      '/d',
      cmd,
      '/f',
    ]);
    logger.info('Agent', 'Registered KunalShield Security Agent in HKCU Run startup key.');
  } else {
    await execFileAsync('reg', ['delete', STARTUP_REG_KEY, '/v', STARTUP_VALUE_NAME, '/f']);
    logger.info('Agent', 'Removed KunalShield Security Agent from HKCU Run startup key.');
  }
}

async function startAgent(): Promise<void> {
  if (process.argv.includes('--install-startup')) {
    await handleStartupRegistration('install');
    return;
  }
  if (process.argv.includes('--remove-startup')) {
    await handleStartupRegistration('remove');
    return;
  }

  const backendUrl = env.backendUrl.replace(/\/$/, '');
  logger.info('Agent', `Starting KunalShield Windows Security Agent (${env.agentId})`);
  logger.info('Agent', `Connecting outbound to ${backendUrl}/agent`);

  const socket: Socket = io(`${backendUrl}/agent`, {
    auth: {
      agentSecret: env.agentSecret,
      agentId: env.agentId,
      hostname: os.hostname(),
      platform: process.platform,
      nodeVersion: process.version,
    },
    reconnection: true,
    reconnectionDelay: 3000,
    reconnectionAttempts: Infinity,
  });

  socket.on('connect', () => {
    logger.info('Agent', `Authenticated and connected to backend (socket=${socket.id})`);
  });

  socket.on('connect_error', (err) => {
    logger.warn('Agent', `Connection error: ${err.message}`);
  });

  socket.on('disconnect', (reason) => {
    logger.warn('Agent', `Disconnected from backend: ${reason}`);
  });

  // Strictly typed command handlers (no arbitrary shell or unrestricted FS access)
  socket.on(
    'agent:command:scan',
    async (payload: { scanId: string; targetPaths: string[]; maxFileSizeMb?: number }) => {
      if (!payload?.scanId || !Array.isArray(payload.targetPaths)) return;
      logger.info('Agent', `Executing scan ${payload.scanId}`, {
        targets: payload.targetPaths.length,
      });

      const summary = await fileScanner.executeScan(
        payload.scanId,
        payload.targetPaths,
        { maxFileSizeMb: payload.maxFileSizeMb ?? 100 },
        {
          onProgress: (progress) => {
            socket.emit('agent:scan:progress', progress);
          },
          onFileScanned: async () => {},
          onThreatDetected: async (report) => {
            socket.emit('agent:scan:threat', {
              scanId: payload.scanId,
              filePath: report.metadata.filePath,
              sha256: report.sha256,
              severity: report.severity,
              riskScore: report.riskScore,
              explanations: report.explanations,
            });
          },
        }
      );

      socket.emit('agent:scan:completed', { scanId: payload.scanId, ...summary });
    }
  );

  socket.on('agent:command:cancel-scan', (payload: { scanId: string }) => {
    if (payload?.scanId) {
      fileScanner.cancelScan(payload.scanId);
    }
  });

  socket.on('agent:command:defender-status', async (_payload, ack) => {
    const status = await getDefenderStatus();
    if (typeof ack === 'function') ack(status);
  });

  socket.on('agent:command:activity-snapshot', async (_payload, ack) => {
    const snap = await collectSystemActivity();
    if (typeof ack === 'function') ack(snap);
  });

  socket.on('agent:command:monitor-start', async (payload: { folders?: string[] }) => {
    const folders =
      Array.isArray(payload?.folders) && payload.folders.length > 0
        ? payload.folders
        : getDefaultMonitoredFolders().map((f) => f.path);

    await folderMonitor.start(folders, {
      onFileEvent: async (ev) => {
        socket.emit('agent:monitoring:event', {
          eventType: ev.eventType,
          filePath: ev.filePath,
          severity: ev.analysis?.severity || 'clean',
          sha256: ev.analysis?.sha256,
          timestamp: new Date().toISOString(),
        });
      },
      onRansomwareAlert: async (alert, triggerPath) => {
        socket.emit('agent:ransomware:alert', { alert, triggerPath });
      },
      onStatusChange: (running, activeFolders) => {
        socket.emit('agent:monitoring:status', { running, folders: activeFolders });
      },
    });
  });

  socket.on('agent:command:monitor-stop', async () => {
    await folderMonitor.stop();
  });

  const heartbeatInterval = setInterval(() => {
    if (socket.connected) {
      socket.emit('agent:heartbeat', {
        agentId: env.agentId,
        monitoringActive: folderMonitor.isRunning(),
        monitoredFolders: folderMonitor.getActiveFolders(),
      });
    }
  }, 15000);

  const shutdown = async () => {
    clearInterval(heartbeatInterval);
    await folderMonitor.stop();
    socket.disconnect();
    process.exit(0);
  };

  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

if (require.main === module) {
  startAgent().catch((err) => {
    logger.error('Agent', 'Fatal agent error', {
      error: err instanceof Error ? err.message : String(err),
    });
    process.exit(1);
  });
}
