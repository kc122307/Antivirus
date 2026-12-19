import { NextFunction, Response } from 'express';
import { generateId, getDb, isValidId } from '../config/database';
import { AuthenticatedRequest } from '../middleware/auth';
import { Severity, ThreatStatus } from '../models/types';
import { createNotification } from '../services/notifications/notificationService';
import { quarantineLocalFile } from '../services/quarantine/quarantineService';
import { emitToUser } from '../sockets/socketServer';
import { BadRequestError, NotFoundError, UnauthorizedError } from '../utils/errors';

export async function listThreats(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    if (!req.user) throw new UnauthorizedError();
    const { severity, status, detectionType, search, fromDate, toDate } = req.query;

    const conditions = ['userId = ?'];
    const params: unknown[] = [req.user.id];

    if (typeof severity === 'string' && severity !== 'all') {
      conditions.push('severity = ?');
      params.push(severity);
    }
    if (typeof status === 'string' && status !== 'all') {
      conditions.push('status = ?');
      params.push(status);
    }
    if (typeof detectionType === 'string' && detectionType !== 'all') {
      conditions.push('detectionType = ?');
      params.push(detectionType);
    }
    if (typeof search === 'string' && search.trim()) {
      conditions.push('(fileName LIKE ? OR filePath LIKE ? OR sha256 LIKE ?)');
      const pat = `%${search.trim()}%`;
      params.push(pat, pat, pat);
    }
    if (typeof fromDate === 'string' && fromDate.trim()) {
      conditions.push('detectedAt >= ?');
      params.push(fromDate.trim());
    }
    if (typeof toDate === 'string' && toDate.trim()) {
      conditions.push('detectedAt <= ?');
      params.push(`${toDate.trim()}T23:59:59.999Z`);
    }

    const rows = getDb()
      .prepare(
        `SELECT *, id as _id FROM threats WHERE ${conditions.join(' AND ')} ORDER BY detectedAt DESC LIMIT 100`
      )
      .all(...params);

    const threats = rows.map((r) => ({
      ...r,
      explanations: JSON.parse(String(r.explanations || '[]')),
    }));

    res.json({ success: true, data: threats });
  } catch (err) {
    next(err);
  }
}

export async function getThreat(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    if (!req.user) throw new UnauthorizedError();
    const id = String(req.params.id);
    if (!isValidId(id)) throw new BadRequestError('Invalid threat ID');

    const row = getDb()
      .prepare(`SELECT *, id as _id FROM threats WHERE id = ? AND userId = ?`)
      .get(id, req.user.id);
    if (!row) throw new NotFoundError('Threat record not found');

    res.json({
      success: true,
      data: {
        ...row,
        explanations: JSON.parse(String(row.explanations || '[]')),
      },
    });
  } catch (err) {
    next(err);
  }
}

export async function getThreatInvestigation(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    if (!req.user) throw new UnauthorizedError();
    const id = String(req.params.id);
    if (!isValidId(id)) throw new BadRequestError('Invalid threat ID');

    const db = getDb();
    const threat = db
      .prepare(`SELECT *, id as _id FROM threats WHERE id = ? AND userId = ?`)
      .get(id, req.user.id) as Record<string, unknown> | undefined;
    if (!threat) throw new NotFoundError('Threat record not found');

    const scanResult = db
      .prepare(
        `SELECT * FROM scanResults WHERE userId = ? AND sha256 = ? ORDER BY scannedAt DESC LIMIT 1`
      )
      .get(req.user.id, String(threat.sha256)) as Record<string, unknown> | undefined;

    const quarantineRecord = db
      .prepare(`SELECT *, id as _id FROM quarantine WHERE userId = ? AND threatId = ? LIMIT 1`)
      .get(req.user.id, id);

    res.json({
      success: true,
      data: {
        threat: {
          ...threat,
          explanations: JSON.parse(String(threat.explanations || '[]')),
        },
        scanResult: scanResult
          ? {
              fileSize: scanResult.fileSize,
              extension: scanResult.extension,
              fileType: scanResult.fileType,
              detectionMethods: JSON.parse(String(scanResult.detectionMethods || '[]')),
              findings: JSON.parse(String(scanResult.findings || '[]')),
              peAnalysis: scanResult.peAnalysis ? JSON.parse(String(scanResult.peAnalysis)) : null,
              aiAnalysis: scanResult.aiAnalysis ? JSON.parse(String(scanResult.aiAnalysis)) : null,
              scannedAt: scanResult.scannedAt,
            }
          : null,
        quarantine: quarantineRecord || null,
      },
    });
  } catch (err) {
    next(err);
  }
}

export async function updateThreatStatus(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    if (!req.user) throw new UnauthorizedError();
    const id = String(req.params.id);
    if (!isValidId(id)) throw new BadRequestError('Invalid threat ID');

    const { status } = req.body as { status: ThreatStatus };
    const db = getDb();
    const info = db
      .prepare(`UPDATE threats SET status = ?, updatedAt = ? WHERE id = ? AND userId = ?`)
      .run(status, new Date().toISOString(), id, req.user.id);

    if (info.changes === 0) throw new NotFoundError('Threat record not found');

    const updated = db
      .prepare(`SELECT *, id as _id FROM threats WHERE id = ?`)
      .get(id);
    res.json({
      success: true,
      data: {
        ...updated,
        explanations: JSON.parse(String(updated?.explanations || '[]')),
      },
    });
  } catch (err) {
    next(err);
  }
}

export async function quarantineThreat(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    if (!req.user) throw new UnauthorizedError();
    const id = String(req.params.id);
    if (!isValidId(id)) throw new BadRequestError('Invalid threat ID');

    const db = getDb();
    const threat = db
      .prepare(`SELECT * FROM threats WHERE id = ? AND userId = ?`)
      .get(id, req.user.id) as
      | {
          id: string;
          fileName: string;
          filePath: string;
          severity: Severity;
          status: string;
        }
      | undefined;

    if (!threat) throw new NotFoundError('Threat record not found');
    if (threat.status === 'quarantined') {
      throw new BadRequestError('File is already quarantined');
    }

    const qResult = await quarantineLocalFile(threat.filePath);
    const now = new Date().toISOString();
    const quarantineId = generateId();

    db.prepare(
      `INSERT INTO quarantine (id, userId, threatId, fileName, originalPath, quarantinePath, sha256, fileSize, severity, status, integrityVerified, quarantinedAt)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'quarantined', ?, ?)`
    ).run(
      quarantineId,
      req.user.id,
      threat.id,
      threat.fileName,
      qResult.originalPath,
      qResult.quarantinePath,
      qResult.sha256,
      qResult.fileSize,
      threat.severity,
      qResult.integrityVerified ? 1 : 0,
      now
    );

    db.prepare(`UPDATE threats SET status = 'quarantined', updatedAt = ? WHERE id = ?`).run(
      now,
      threat.id
    );

    emitToUser(req.user.userId, 'quarantine:updated', {
      action: 'quarantined',
      quarantineId,
    });

    await createNotification({
      userId: req.user.id,
      type: 'file_quarantined',
      title: 'File Quarantined',
      message: `${threat.fileName} has been isolated in secure quarantine.`,
      severity: threat.severity,
    });

    res.status(201).json({
      success: true,
      data: {
        quarantineId,
        sha256: qResult.sha256,
        integrityVerified: qResult.integrityVerified,
      },
    });
  } catch (err) {
    next(err);
  }
}
