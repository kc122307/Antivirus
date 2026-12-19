import crypto from 'crypto';
import fs from 'fs';
import { NextFunction, Response } from 'express';
import { generateId, getDb } from '../config/database';
import { AuthenticatedRequest } from '../middleware/auth';
import { collectSystemActivity } from '../services/behavior/activityMonitor';
import { folderMonitor } from '../services/monitoring/folderMonitor';
import { createNotification } from '../services/notifications/notificationService';
import {
  ransomwareDetector,
  runSafeRansomwareSimulation,
} from '../services/ransomware/ransomwareDetector';
import { emitToUser } from '../sockets/socketServer';
import { BadRequestError, UnauthorizedError } from '../utils/errors';
import { sanitizeLocalPath } from '../utils/pathSafety';

export async function getMonitoringStatus(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    if (!req.user) throw new UnauthorizedError();
    const row = getDb()
      .prepare(`SELECT monitoredFolders FROM settings WHERE userId = ?`)
      .get(req.user.id) as { monitoredFolders: string } | undefined;

    res.json({
      success: true,
      data: {
        running: folderMonitor.isRunning(),
        activeFolders: folderMonitor.getActiveFolders(),
        configuredFolders: row?.monitoredFolders ? JSON.parse(row.monitoredFolders) : [],
        ransomwareThresholds: ransomwareDetector.getThresholds(),
        limitationNote:
          'User-space filesystem monitoring (Chokidar) detects file creation/modification/deletion in selected folders and does not claim kernel-level pre-execution interception.',
      },
    });
  } catch (err) {
    next(err);
  }
}

export async function getMonitoringEvents(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    if (!req.user) throw new UnauthorizedError();
    const events = getDb()
      .prepare(
        `SELECT *, id as _id FROM monitoringEvents WHERE userId = ? ORDER BY timestamp DESC LIMIT 100`
      )
      .all(req.user.id);

    res.json({ success: true, data: events });
  } catch (err) {
    next(err);
  }
}

export async function addMonitoredFolder(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    if (!req.user) throw new UnauthorizedError();
    const { path: rawPath } = req.body as { path: string };
    const cleanPath = sanitizeLocalPath(rawPath);

    if (!fs.existsSync(cleanPath) || !fs.statSync(cleanPath).isDirectory()) {
      throw new BadRequestError('Provided path does not exist or is not a directory');
    }

    const folderEntry = {
      id: crypto.randomUUID(),
      path: cleanPath,
      enabled: true,
      addedAt: new Date().toISOString(),
    };

    const db = getDb();
    const row = db
      .prepare(`SELECT monitoredFolders FROM settings WHERE userId = ?`)
      .get(req.user.id) as { monitoredFolders: string } | undefined;
    const folders = row?.monitoredFolders ? (JSON.parse(row.monitoredFolders) as unknown[]) : [];
    folders.push(folderEntry);

    db.prepare(`UPDATE settings SET monitoredFolders = ?, updatedAt = ? WHERE userId = ?`).run(
      JSON.stringify(folders),
      new Date().toISOString(),
      req.user.id
    );

    res.status(201).json({ success: true, data: folderEntry });
  } catch (err) {
    next(err);
  }
}

export async function removeMonitoredFolder(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    if (!req.user) throw new UnauthorizedError();
    const folderId = String(req.params.id);
    const db = getDb();
    const row = db
      .prepare(`SELECT monitoredFolders FROM settings WHERE userId = ?`)
      .get(req.user.id) as { monitoredFolders: string } | undefined;

    const folders = row?.monitoredFolders
      ? (JSON.parse(row.monitoredFolders) as Array<{ id: string }>)
      : [];
    const filtered = folders.filter((f) => f.id !== folderId);

    db.prepare(`UPDATE settings SET monitoredFolders = ?, updatedAt = ? WHERE userId = ?`).run(
      JSON.stringify(filtered),
      new Date().toISOString(),
      req.user.id
    );

    res.json({ success: true, message: 'Monitored folder removed' });
  } catch (err) {
    next(err);
  }
}

export async function startMonitoring(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    if (!req.user) throw new UnauthorizedError();
    const userId = req.user.id;
    const db = getDb();

    const row = db
      .prepare(`SELECT monitoredFolders, ransomwareThresholds FROM settings WHERE userId = ?`)
      .get(userId) as { monitoredFolders: string; ransomwareThresholds: string } | undefined;

    const configuredFolders = row?.monitoredFolders
      ? (JSON.parse(row.monitoredFolders) as Array<{ path: string; enabled: boolean }>)
      : [];
    const enabledFolders = configuredFolders.filter((f) => f.enabled).map((f) => f.path);

    if (enabledFolders.length === 0) {
      throw new BadRequestError('No enabled monitored folders configured');
    }

    if (row?.ransomwareThresholds) {
      ransomwareDetector.updateThresholds(JSON.parse(row.ransomwareThresholds));
    }

    await folderMonitor.start(enabledFolders, {
      onFileEvent: async ({ eventType, filePath, analysis }) => {
        const evId = generateId();
        const ts = new Date().toISOString();
        const severity = analysis?.severity || 'clean';
        const description = analysis
          ? `Real-time check (${analysis.severity}): ${analysis.explanations[0]}`
          : `Filesystem event: ${eventType}`;

        db.prepare(
          `INSERT INTO monitoringEvents (id, userId, eventType, filePath, severity, description, sha256, timestamp)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
        ).run(evId, userId, eventType, filePath, severity, description, analysis?.sha256 || null, ts);

        emitToUser(userId, 'monitoring:event', {
          _id: evId,
          userId,
          eventType,
          filePath,
          severity,
          description,
          sha256: analysis?.sha256,
          timestamp: ts,
        });

        if (analysis && (analysis.severity === 'high' || analysis.severity === 'critical')) {
          const threatId = generateId();
          db.prepare(
            `INSERT INTO threats (id, userId, fileName, filePath, sha256, detectionType, severity, riskScore, explanations, recommendedAction, status, detectedAt)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'detected', ?)`
          ).run(
            threatId,
            userId,
            analysis.metadata.fileName,
            analysis.metadata.filePath,
            analysis.sha256,
            analysis.primaryDetectionType,
            analysis.severity,
            analysis.riskScore,
            JSON.stringify(analysis.explanations),
            analysis.recommendedAction,
            ts
          );

          emitToUser(userId, 'threat:detected', {
            id: threatId,
            fileName: analysis.metadata.fileName,
            filePath: analysis.metadata.filePath,
            sha256: analysis.sha256,
            severity: analysis.severity,
            riskScore: analysis.riskScore,
          });

          await createNotification({
            userId,
            type: 'threat_detected',
            title: `Real-Time Alert: ${analysis.metadata.fileName}`,
            message: `${analysis.severity.toUpperCase()} file detected in monitored folder.`,
            severity: analysis.severity,
          });
        }
      },
      onRansomwareAlert: async (alert, triggerPath) => {
        const evId = generateId();
        const ts = new Date().toISOString();
        const description = alert.reasons.join(' ');
        db.prepare(
          `INSERT INTO monitoringEvents (id, userId, eventType, filePath, severity, description, timestamp)
           VALUES (?, ?, 'ransomware_alert', ?, ?, ?, ?)`
        ).run(evId, userId, triggerPath, alert.severity, description, ts);

        emitToUser(userId, 'monitoring:event', {
          _id: evId,
          userId,
          eventType: 'ransomware_alert',
          filePath: triggerPath,
          severity: alert.severity,
          description,
          timestamp: ts,
        });

        await createNotification({
          userId,
          type: 'ransomware_alert',
          title: 'Ransomware-Like Activity Warning',
          message: description,
          severity: alert.severity,
        });
      },
      onStatusChange: (running, folders) => {
        emitToUser(userId, 'monitoring:status', { running, folders });
      },
    });

    db.prepare(`UPDATE settings SET realTimeProtectionEnabled = 1, updatedAt = ? WHERE userId = ?`).run(
      new Date().toISOString(),
      userId
    );

    res.json({
      success: true,
      data: {
        running: folderMonitor.isRunning(),
        activeFolders: folderMonitor.getActiveFolders(),
      },
    });
  } catch (err) {
    next(err);
  }
}

export async function stopMonitoring(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    if (!req.user) throw new UnauthorizedError();
    await folderMonitor.stop();
    getDb()
      .prepare(`UPDATE settings SET realTimeProtectionEnabled = 0, updatedAt = ? WHERE userId = ?`)
      .run(new Date().toISOString(), req.user.id);

    await createNotification({
      userId: req.user.id,
      type: 'protection_stopped',
      title: 'Real-Time Protection Stopped',
      message: 'Selected-folder monitoring has been paused by the user.',
      severity: 'low',
    });

    res.json({
      success: true,
      data: { running: false, activeFolders: [] },
    });
  } catch (err) {
    next(err);
  }
}

export async function getSystemActivity(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    if (!req.user) throw new UnauthorizedError();
    const snapshot = await collectSystemActivity();
    res.json({ success: true, data: snapshot });
  } catch (err) {
    next(err);
  }
}

export async function triggerSafeRansomwareTest(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    if (!req.user) throw new UnauthorizedError();
    const simResult = await runSafeRansomwareSimulation();

    getDb()
      .prepare(
        `INSERT INTO monitoringEvents (id, userId, eventType, filePath, severity, description, timestamp)
         VALUES (?, ?, 'ransomware_alert', ?, ?, ?, ?)`
      )
      .run(
        generateId(),
        req.user.id,
        simResult.testDirectory,
        simResult.alert.severity,
        `[SAFE SIMULATION] ${simResult.alert.reasons.join(' ')}`,
        new Date().toISOString()
      );

    res.json({ success: true, data: simResult });
  } catch (err) {
    next(err);
  }
}
