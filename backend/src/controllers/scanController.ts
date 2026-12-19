import { execFile } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { promisify } from 'util';
import { NextFunction, Response } from 'express';

const execFileAsync = promisify(execFile);
import { generateId, getDb, isValidId } from '../config/database';
import { AuthenticatedRequest } from '../middleware/auth';
import { ScanType } from '../models/types';
import { createNotification } from '../services/notifications/notificationService';
import { fileScanner, getDefaultQuickScanPaths } from '../services/scanner/fileScanner';
import { emitToUser } from '../sockets/socketServer';
import { BadRequestError, ConflictError, NotFoundError, UnauthorizedError } from '../utils/errors';
import { sanitizeLocalPath } from '../utils/pathSafety';

async function initiateScan(
  req: AuthenticatedRequest,
  scanType: ScanType,
  rawPaths: string[]
): Promise<{ scanId: string; targetPaths: string[] }> {
  if (!req.user) throw new UnauthorizedError();
  const userId = req.user.id;
  const db = getDb();

  const targetPaths = rawPaths.map((p) => sanitizeLocalPath(p));
  if (targetPaths.length === 0) {
    throw new BadRequestError('No valid scan paths were provided');
  }

  const activeScan = db
    .prepare(`SELECT id FROM scans WHERE userId = ? AND status = 'running' LIMIT 1`)
    .get(userId) as { id: string } | undefined;
  if (activeScan && fileScanner.isScanActive(activeScan.id)) {
    throw new ConflictError('Another scan is already running. Cancel or wait for it to finish.');
  }

  const settingsRow = db
    .prepare(`SELECT scanPreferences FROM settings WHERE userId = ?`)
    .get(userId) as { scanPreferences: string } | undefined;
  const scanPrefs = settingsRow?.scanPreferences
    ? (JSON.parse(settingsRow.scanPreferences) as {
        maxFileSizeMb?: number;
        skipHiddenFiles?: boolean;
        enableYara?: boolean;
        enablePeAnalysis?: boolean;
        enableAiInference?: boolean;
      })
    : {};

  const now = new Date().toISOString();
  const scanId = generateId();

  db.prepare(
    `INSERT INTO scans (id, userId, scanType, targetPaths, status, totalFiles, scannedFiles, suspiciousFiles, threatsDetected, unreadableFiles, startedAt)
     VALUES (?, ?, ?, ?, 'running', 0, 0, 0, 0, 0, ?)`
  ).run(scanId, userId, scanType, JSON.stringify(targetPaths), now);

  emitToUser(userId, 'scan:started', {
    scanId,
    scanType,
    targetPaths,
    startedAt: now,
  });

  void (async () => {
    try {
      const summary = await fileScanner.executeScan(
        scanId,
        targetPaths,
        {
          maxFileSizeMb: scanPrefs?.maxFileSizeMb ?? 100,
          skipHiddenFiles: scanPrefs?.skipHiddenFiles ?? true,
          analyzeOptions: {
            enableYara: scanPrefs?.enableYara ?? true,
            enablePeAnalysis: scanPrefs?.enablePeAnalysis ?? true,
            enableAiInference: scanPrefs?.enableAiInference ?? true,
          },
        },
        {
          onProgress: (progress) => {
            emitToUser(userId, 'scan:progress', progress);
          },
          onFileScanned: async (report) => {
            const resId = generateId();
            db.prepare(
              `INSERT INTO scanResults (id, scanId, userId, fileName, filePath, fileSize, extension, sha256, fileType, severity, riskScore, detectionMethods, findings, peAnalysis, aiAnalysis, scannedAt)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
            ).run(
              resId,
              scanId,
              userId,
              report.metadata.fileName,
              report.metadata.filePath,
              report.metadata.fileSize,
              report.metadata.extension,
              report.sha256,
              report.metadata.detectedFileType,
              report.severity,
              report.riskScore,
              JSON.stringify(report.detectionMethods),
              JSON.stringify(report.findings),
              report.peAnalysis ? JSON.stringify(report.peAnalysis) : null,
              report.aiAnalysis ? JSON.stringify(report.aiAnalysis) : null,
              new Date().toISOString()
            );

            emitToUser(userId, 'scan:file-scanned', {
              scanId,
              fileName: report.metadata.fileName,
              filePath: report.metadata.filePath,
              severity: report.severity,
              riskScore: report.riskScore,
              sha256: report.sha256,
            });
          },
          onThreatDetected: async (report) => {
            const threatId = generateId();
            db.prepare(
              `INSERT INTO threats (id, userId, scanId, fileName, filePath, sha256, detectionType, severity, riskScore, explanations, recommendedAction, status, detectedAt)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'detected', ?)`
            ).run(
              threatId,
              userId,
              scanId,
              report.metadata.fileName,
              report.metadata.filePath,
              report.sha256,
              report.primaryDetectionType,
              report.severity,
              report.riskScore,
              JSON.stringify(report.explanations),
              report.recommendedAction,
              new Date().toISOString()
            );

            const threatPayload = {
              id: threatId,
              scanId,
              fileName: report.metadata.fileName,
              filePath: report.metadata.filePath,
              sha256: report.sha256,
              severity: report.severity,
              riskScore: report.riskScore,
              explanations: report.explanations,
            };

            emitToUser(userId, 'scan:threat-detected', threatPayload);
            emitToUser(userId, 'threat:detected', threatPayload);

            if (report.severity === 'high' || report.severity === 'critical') {
              await createNotification({
                userId,
                type: 'threat_detected',
                title: `Threat Detected: ${report.metadata.fileName}`,
                message: `${report.severity.toUpperCase()} severity indicator found at ${report.metadata.filePath}`,
                severity: report.severity,
              });
            }
          },
        }
      );

      const completedAt = new Date().toISOString();
      db.prepare(
        `UPDATE scans
         SET status = ?, totalFiles = ?, scannedFiles = ?, suspiciousFiles = ?, threatsDetected = ?, unreadableFiles = ?, completedAt = ?, duration = ?
         WHERE id = ?`
      ).run(
        summary.status,
        summary.totalFiles,
        summary.scannedFiles,
        summary.suspiciousFiles,
        summary.threatsDetected,
        summary.unreadableFiles,
        completedAt,
        summary.durationMs,
        scanId
      );

      if (summary.status === 'cancelled') {
        emitToUser(userId, 'scan:cancelled', { scanId, ...summary });
        await createNotification({
          userId,
          type: 'scan_cancelled',
          title: 'Scan Cancelled',
          message: `${scanType.toUpperCase()} scan was cancelled after ${summary.scannedFiles} files.`,
          severity: 'low',
        });
      } else {
        emitToUser(userId, 'scan:completed', { scanId, ...summary });
        await createNotification({
          userId,
          type: 'scan_completed',
          title: 'Scan Completed',
          message: `${scanType.toUpperCase()} scan finished: ${summary.scannedFiles} files scanned, ${summary.threatsDetected} threat(s) detected.`,
          severity: summary.threatsDetected > 0 ? 'high' : 'clean',
        });
      }
    } catch (err) {
      db.prepare(
        `UPDATE scans SET status = 'failed', completedAt = ?, errorMessage = ? WHERE id = ?`
      ).run(
        new Date().toISOString(),
        err instanceof Error ? err.message : 'Scan failed',
        scanId
      );
    }
  })();

  return { scanId, targetPaths };
}

export async function startQuickScan(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    const extraPaths = (req.body?.extraPaths as string[] | undefined) || [];
    const defaultPaths = getDefaultQuickScanPaths();
    const combined = Array.from(new Set([...defaultPaths, ...extraPaths]));
    const result = await initiateScan(req, 'quick', combined);
    res.status(202).json({ success: true, data: result });
  } catch (err) {
    next(err);
  }
}

export async function startFullScan(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    const { targetPaths } = req.body as { targetPaths: string[] };
    const result = await initiateScan(req, 'full', targetPaths);
    res.status(202).json({ success: true, data: result });
  } catch (err) {
    next(err);
  }
}

export async function startCustomScan(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    const { targetPaths } = req.body as { targetPaths: string[] };
    const result = await initiateScan(req, 'custom', targetPaths);
    res.status(202).json({ success: true, data: result });
  } catch (err) {
    next(err);
  }
}

export async function listScans(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    if (!req.user) throw new UnauthorizedError();
    const rows = getDb()
      .prepare(`SELECT *, id as _id FROM scans WHERE userId = ? ORDER BY startedAt DESC LIMIT 50`)
      .all(req.user.id);

    const scans = rows.map((r) => ({
      ...r,
      targetPaths: JSON.parse(String(r.targetPaths || '[]')),
    }));
    res.json({ success: true, data: scans });
  } catch (err) {
    next(err);
  }
}

export async function getScanDetails(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    if (!req.user) throw new UnauthorizedError();
    const id = String(req.params.id);
    if (!isValidId(id)) throw new BadRequestError('Invalid scan ID');

    const db = getDb();
    const scanRow = db
      .prepare(`SELECT *, id as _id FROM scans WHERE id = ? AND userId = ?`)
      .get(id, req.user.id);
    if (!scanRow) throw new NotFoundError('Scan not found');

    const resultsRows = db
      .prepare(
        `SELECT *, id as _id FROM scanResults WHERE scanId = ? AND userId = ? ORDER BY riskScore DESC, scannedAt DESC LIMIT 200`
      )
      .all(id, req.user.id);

    res.json({
      success: true,
      data: {
        scan: {
          ...scanRow,
          targetPaths: JSON.parse(String(scanRow.targetPaths || '[]')),
        },
        results: resultsRows.map((r) => ({
          ...r,
          detectionMethods: JSON.parse(String(r.detectionMethods || '[]')),
          findings: JSON.parse(String(r.findings || '[]')),
          peAnalysis: r.peAnalysis ? JSON.parse(String(r.peAnalysis)) : undefined,
          aiAnalysis: r.aiAnalysis ? JSON.parse(String(r.aiAnalysis)) : undefined,
        })),
      },
    });
  } catch (err) {
    next(err);
  }
}

export async function cancelScan(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    if (!req.user) throw new UnauthorizedError();
    const id = String(req.params.id);
    if (!isValidId(id)) throw new BadRequestError('Invalid scan ID');

    const db = getDb();
    const scan = db
      .prepare(`SELECT id, status FROM scans WHERE id = ? AND userId = ?`)
      .get(id, req.user.id) as { id: string; status: string } | undefined;
    if (!scan) throw new NotFoundError('Scan not found');

    const cancelled = fileScanner.cancelScan(id);
    if (!cancelled && scan.status === 'running') {
      db.prepare(`UPDATE scans SET status = 'cancelled', completedAt = ? WHERE id = ?`).run(
        new Date().toISOString(),
        id
      );
    }

    res.json({
      success: true,
      message: 'Scan cancellation requested',
    });
  } catch (err) {
    next(err);
  }
}

export async function browseDirectories(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    if (!req.user) throw new UnauthorizedError();
    const rawPath = typeof req.query.path === 'string' ? req.query.path.trim() : '';

    const home = os.homedir();
    const quickLocations = [
      { name: 'Desktop', path: path.join(home, 'Desktop') },
      { name: 'Downloads', path: path.join(home, 'Downloads') },
      { name: 'Documents', path: path.join(home, 'Documents') },
      { name: 'Temp', path: os.tmpdir() },
    ].filter((loc) => fs.existsSync(loc.path));

    if (!rawPath) {
      const drives: Array<{ name: string; path: string }> = [];
      if (process.platform === 'win32') {
        for (const letter of 'CDEFGHIJKLMNOPQRSTUVWXYZ') {
          const drivePath = `${letter}:\\`;
          try {
            if (fs.existsSync(drivePath)) {
              drives.push({ name: `Local Disk (${letter}:)`, path: drivePath });
            }
          } catch {
            // ignore inaccessible drive
          }
        }
      } else {
        drives.push({ name: 'Root (/)', path: '/' });
      }

      res.json({
        success: true,
        data: {
          currentPath: '',
          parentPath: null,
          quickLocations,
          folders: drives,
        },
      });
      return;
    }

    const cleanPath = sanitizeLocalPath(rawPath);
    if (!fs.existsSync(cleanPath) || !fs.statSync(cleanPath).isDirectory()) {
      throw new BadRequestError('Selected path is not an accessible directory');
    }

    const entries = await fs.promises.readdir(cleanPath, { withFileTypes: true });
    const folders = entries
      .filter((e) => e.isDirectory() && !e.isSymbolicLink() && !e.name.startsWith('$'))
      .map((e) => ({
        name: e.name,
        path: path.join(cleanPath, e.name),
      }))
      .sort((a, b) => a.name.localeCompare(b.name))
      .slice(0, 200);

    const parsedParent = path.dirname(cleanPath);
    const parentPath = parsedParent !== cleanPath ? parsedParent : '';

    res.json({
      success: true,
      data: {
        currentPath: cleanPath,
        parentPath,
        quickLocations,
        folders,
      },
    });
  } catch (err) {
    next(err);
  }
}

export async function pickLocalFolder(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    if (!req.user) throw new UnauthorizedError();
    if (process.platform !== 'win32') {
      throw new BadRequestError('Native folder picker is only supported on Windows');
    }

    const ps =
      'Add-Type -AssemblyName System.Windows.Forms; ' +
      '$owner = New-Object System.Windows.Forms.Form -Property @{ TopMost = $true }; ' +
      '$dlg = New-Object System.Windows.Forms.OpenFileDialog; ' +
      '$dlg.Title = "Select Files or Folder to Scan with KunalShield"; ' +
      '$dlg.Filter = "All Files (*.*)|*.*"; ' +
      '$dlg.ValidateNames = $false; ' +
      '$dlg.CheckFileExists = $false; ' +
      '$dlg.CheckPathExists = $true; ' +
      '$dlg.Multiselect = $true; ' +
      '$dlg.FileName = "Select Folder"; ' +
      'if ($dlg.ShowDialog($owner) -eq [System.Windows.Forms.DialogResult]::OK) { ' +
      '  $results = @(); ' +
      '  foreach ($f in $dlg.FileNames) { ' +
      '    if ([System.IO.Path]::GetFileName($f) -eq "Select Folder") { ' +
      '      $results += [System.IO.Path]::GetDirectoryName($f) ' +
      '    } else { ' +
      '      $results += $f ' +
      '    } ' +
      '  }; ' +
      '  $results | ConvertTo-Json -Compress ' +
      '}; ' +
      '$owner.Dispose()';

    const { stdout } = await execFileAsync(
      'powershell.exe',
      ['-NoProfile', '-NonInteractive', '-STA', '-Command', ps],
      { timeout: 120000 }
    );

    const rawOut = stdout.trim();
    if (!rawOut) {
      res.json({ success: true, data: { cancelled: true, paths: [], path: null } });
      return;
    }

    const parsed = JSON.parse(rawOut) as string | string[];
    const list = (Array.isArray(parsed) ? parsed : [parsed]).filter(Boolean);
    const safePaths = list.map((p) => sanitizeLocalPath(p));

    res.json({
      success: true,
      data: {
        cancelled: false,
        paths: safePaths,
        path: safePaths[0] || null,
      },
    });
  } catch (err) {
    next(err);
  }
}
