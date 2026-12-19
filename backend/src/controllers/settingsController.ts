import { NextFunction, Response } from 'express';
import { getDb } from '../config/database';
import { AuthenticatedRequest } from '../middleware/auth';
import { agentRegistry } from '../services/agent/agentRegistry';
import { UnauthorizedError } from '../utils/errors';

function parseSettingsRow(row: Record<string, unknown> | undefined) {
  if (!row) return null;
  return {
    _id: row.id,
    userId: row.userId,
    monitoredFolders: JSON.parse(String(row.monitoredFolders || '[]')),
    realTimeProtectionEnabled: Boolean(row.realTimeProtectionEnabled),
    notificationPreferences: JSON.parse(String(row.notificationPreferences || '{}')),
    scanPreferences: JSON.parse(String(row.scanPreferences || '{}')),
    ransomwareThresholds: JSON.parse(String(row.ransomwareThresholds || '{}')),
    updatedAt: row.updatedAt,
  };
}

export async function getSettings(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    if (!req.user) throw new UnauthorizedError();
    const row = getDb()
      .prepare(`SELECT * FROM settings WHERE userId = ?`)
      .get(req.user.id);

    res.json({
      success: true,
      data: {
        settings: parseSettingsRow(row),
        connectedAgents: agentRegistry.list(),
      },
    });
  } catch (err) {
    next(err);
  }
}

export async function updateSettings(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    if (!req.user) throw new UnauthorizedError();
    const db = getDb();
    const row = db
      .prepare(`SELECT * FROM settings WHERE userId = ?`)
      .get(req.user.id);
    const existing = parseSettingsRow(row);
    const body = req.body as Record<string, unknown>;

    const nextRt =
      typeof body.realTimeProtectionEnabled === 'boolean'
        ? body.realTimeProtectionEnabled
        : existing?.realTimeProtectionEnabled ?? false;

    const nextNotif =
      body.notificationPreferences && typeof body.notificationPreferences === 'object'
        ? { ...(existing?.notificationPreferences || {}), ...body.notificationPreferences }
        : existing?.notificationPreferences || {};

    const nextScan =
      body.scanPreferences && typeof body.scanPreferences === 'object'
        ? { ...(existing?.scanPreferences || {}), ...body.scanPreferences }
        : existing?.scanPreferences || {};

    const nextRansom =
      body.ransomwareThresholds && typeof body.ransomwareThresholds === 'object'
        ? { ...(existing?.ransomwareThresholds || {}), ...body.ransomwareThresholds }
        : existing?.ransomwareThresholds || {};

    const now = new Date().toISOString();
    db.prepare(
      `UPDATE settings
       SET realTimeProtectionEnabled = ?, notificationPreferences = ?, scanPreferences = ?, ransomwareThresholds = ?, updatedAt = ?
       WHERE userId = ?`
    ).run(
      nextRt ? 1 : 0,
      JSON.stringify(nextNotif),
      JSON.stringify(nextScan),
      JSON.stringify(nextRansom),
      now,
      req.user.id
    );

    const updatedRow = db.prepare(`SELECT * FROM settings WHERE userId = ?`).get(req.user.id);
    res.json({ success: true, data: parseSettingsRow(updatedRow) });
  } catch (err) {
    next(err);
  }
}
