import { NextFunction, Response } from 'express';
import { getDb, isValidId } from '../config/database';
import { AuthenticatedRequest } from '../middleware/auth';
import { BadRequestError, UnauthorizedError } from '../utils/errors';

export async function listNotifications(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    if (!req.user) throw new UnauthorizedError();
    const rows = getDb()
      .prepare(
        `SELECT *, id as _id FROM notifications WHERE userId = ? ORDER BY createdAt DESC LIMIT 50`
      )
      .all(req.user.id);
    res.json({
      success: true,
      data: rows.map((r) => ({ ...r, read: Boolean(r.read) })),
    });
  } catch (err) {
    next(err);
  }
}

export async function markNotificationRead(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    if (!req.user) throw new UnauthorizedError();
    const id = String(req.params.id);
    if (!isValidId(id)) throw new BadRequestError('Invalid notification ID');

    getDb()
      .prepare(`UPDATE notifications SET read = 1 WHERE id = ? AND userId = ?`)
      .run(id, req.user.id);
    res.json({ success: true });
  } catch (err) {
    next(err);
  }
}

export async function markAllNotificationsRead(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    if (!req.user) throw new UnauthorizedError();
    getDb()
      .prepare(`UPDATE notifications SET read = 1 WHERE userId = ? AND read = 0`)
      .run(req.user.id);
    res.json({ success: true });
  } catch (err) {
    next(err);
  }
}
