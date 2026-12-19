import { NextFunction, Response } from 'express';
import { getDb } from '../config/database';
import { AuthenticatedRequest } from '../middleware/auth';
import { agentRegistry } from '../services/agent/agentRegistry';
import { getDefenderStatus } from '../services/defender/defenderService';
import { folderMonitor } from '../services/monitoring/folderMonitor';
import { UnauthorizedError } from '../utils/errors';

export async function getOverview(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    if (!req.user) throw new UnauthorizedError();
    const userId = req.user.id;
    const db = getDb();

    const lastScan = db
      .prepare(
        `SELECT id, scanType, status, startedAt, completedAt, scannedFiles, threatsDetected
         FROM scans WHERE userId = ? ORDER BY startedAt DESC LIMIT 1`
      )
      .get(userId) as Record<string, unknown> | undefined;

    const totals = db
      .prepare(
        `SELECT COALESCE(SUM(scannedFiles), 0) as totalFilesScanned,
                COALESCE(SUM(threatsDetected), 0) as totalThreatsDetected
         FROM scans WHERE userId = ?`
      )
      .get(userId) as { totalFilesScanned: number; totalThreatsDetected: number };

    const activeThreatsRow = db
      .prepare(`SELECT COUNT(*) as cnt FROM threats WHERE userId = ? AND status = 'detected'`)
      .get(userId) as { cnt: number };

    const quarantinedRow = db
      .prepare(
        `SELECT COUNT(*) as cnt FROM quarantine WHERE userId = ? AND status = 'quarantined'`
      )
      .get(userId) as { cnt: number };

    const suspiciousRow = db
      .prepare(
        `SELECT COUNT(*) as cnt FROM monitoringEvents
         WHERE userId = ? AND severity IN ('low', 'medium', 'high', 'critical')`
      )
      .get(userId) as { cnt: number };

    const settingsRow = db
      .prepare(`SELECT realTimeProtectionEnabled FROM settings WHERE userId = ?`)
      .get(userId) as { realTimeProtectionEnabled: number } | undefined;

    const defenderStatus = await getDefenderStatus();

    let securityStatus: 'protected' | 'attention' | 'at_risk' = 'protected';
    if (activeThreatsRow.cnt > 0) {
      const highOrCrit = db
        .prepare(
          `SELECT COUNT(*) as cnt FROM threats
           WHERE userId = ? AND status = 'detected' AND severity IN ('high', 'critical')`
        )
        .get(userId) as { cnt: number };
      securityStatus = highOrCrit.cnt > 0 ? 'at_risk' : 'attention';
    }

    res.json({
      success: true,
      data: {
        securityStatus,
        realTimeProtectionActive: folderMonitor.isRunning(),
        realTimeProtectionEnabledInSettings: Boolean(settingsRow?.realTimeProtectionEnabled),
        lastScan: lastScan || null,
        totalFilesScanned: totals.totalFilesScanned,
        totalThreatsDetected: totals.totalThreatsDetected,
        activeThreatsCount: activeThreatsRow.cnt,
        quarantinedFilesCount: quarantinedRow.cnt,
        suspiciousActivityCount: suspiciousRow.cnt,
        agentConnected: agentRegistry.isAnyConnected(),
        connectedAgents: agentRegistry.list().length,
        defenderStatus,
      },
    });
  } catch (err) {
    next(err);
  }
}

export async function getStatistics(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    if (!req.user) throw new UnauthorizedError();
    const userId = req.user.id;
    const db = getDb();

    const scanHistory = db
      .prepare(
        `SELECT startedAt, scannedFiles, threatsDetected, suspiciousFiles, scanType
         FROM scans WHERE userId = ? ORDER BY startedAt DESC LIMIT 14`
      )
      .all(userId) as Array<{
      startedAt: string;
      scannedFiles: number;
      threatsDetected: number;
      suspiciousFiles: number;
      scanType: string;
    }>;

    const severityDist = db
      .prepare(`SELECT severity, COUNT(*) as count FROM threats WHERE userId = ? GROUP BY severity`)
      .all(userId) as Array<{ severity: string; count: number }>;

    const detectionTypeDist = db
      .prepare(
        `SELECT detectionType as method, COUNT(*) as count FROM threats WHERE userId = ? GROUP BY detectionType`
      )
      .all(userId) as Array<{ method: string; count: number }>;

    res.json({
      success: true,
      data: {
        scanTimeline: scanHistory
          .slice()
          .reverse()
          .map((s) => ({
            date: s.startedAt,
            scannedFiles: s.scannedFiles,
            threatsDetected: s.threatsDetected,
            suspiciousFiles: s.suspiciousFiles,
            scanType: s.scanType,
          })),
        severityDistribution: severityDist,
        detectionDistribution: detectionTypeDist,
      },
    });
  } catch (err) {
    next(err);
  }
}

export async function getRecentActivity(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    if (!req.user) throw new UnauthorizedError();
    const userId = req.user.id;
    const db = getDb();

    const recentScans = db
      .prepare(`SELECT id as _id, scanType, status, startedAt, scannedFiles, threatsDetected FROM scans WHERE userId = ? ORDER BY startedAt DESC LIMIT 5`)
      .all(userId);

    const recentEvents = db
      .prepare(`SELECT id as _id, eventType, filePath, severity, description, timestamp FROM monitoringEvents WHERE userId = ? ORDER BY timestamp DESC LIMIT 10`)
      .all(userId);

    const recentThreats = db
      .prepare(`SELECT id as _id, fileName, severity, status, detectedAt FROM threats WHERE userId = ? ORDER BY detectedAt DESC LIMIT 5`)
      .all(userId);

    res.json({
      success: true,
      data: {
        recentScans,
        recentEvents,
        recentThreats,
      },
    });
  } catch (err) {
    next(err);
  }
}
