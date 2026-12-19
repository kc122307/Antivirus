import { NextFunction, Response } from 'express';
import { getDb, isValidId } from '../config/database';
import { AuthenticatedRequest } from '../middleware/auth';
import { createNotification } from '../services/notifications/notificationService';
import {
  permanentlyDeleteQuarantinedFile,
  restoreQuarantinedFile,
  verifyQuarantineIntegrity,
} from '../services/quarantine/quarantineService';
import { emitToUser } from '../sockets/socketServer';
import { BadRequestError, NotFoundError, UnauthorizedError } from '../utils/errors';

export async function listQuarantine(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    if (!req.user) throw new UnauthorizedError();
    const rows = getDb()
      .prepare(
        `SELECT *, id as _id FROM quarantine WHERE userId = ? ORDER BY quarantinedAt DESC LIMIT 100`
      )
      .all(req.user.id);

    res.json({
      success: true,
      data: rows.map((r) => ({ ...r, integrityVerified: Boolean(r.integrityVerified) })),
    });
  } catch (err) {
    next(err);
  }
}

export async function getQuarantineItem(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    if (!req.user) throw new UnauthorizedError();
    const id = String(req.params.id);
    if (!isValidId(id)) throw new BadRequestError('Invalid quarantine ID');

    const item = getDb()
      .prepare(`SELECT *, id as _id FROM quarantine WHERE id = ? AND userId = ?`)
      .get(id, req.user.id) as
      | { status: string; quarantinePath: string; sha256: string; integrityVerified: number }
      | undefined;

    if (!item) throw new NotFoundError('Quarantine record not found');

    const integrityOk =
      item.status === 'quarantined'
        ? await verifyQuarantineIntegrity(item.quarantinePath, item.sha256)
        : false;

    res.json({
      success: true,
      data: {
        ...item,
        integrityVerified: Boolean(item.integrityVerified),
        liveIntegrityVerified: integrityOk,
      },
    });
  } catch (err) {
    next(err);
  }
}

export async function restoreQuarantineItem(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    if (!req.user) throw new UnauthorizedError();
    const id = String(req.params.id);
    if (!isValidId(id)) throw new BadRequestError('Invalid quarantine ID');

    const { rescanBeforeRestore } = req.body as { confirmed: true; rescanBeforeRestore?: boolean };

    const db = getDb();
    const item = db
      .prepare(`SELECT * FROM quarantine WHERE id = ? AND userId = ?`)
      .get(id, req.user.id) as
      | {
          id: string;
          threatId: string;
          fileName: string;
          originalPath: string;
          quarantinePath: string;
          sha256: string;
          status: string;
        }
      | undefined;

    if (!item) throw new NotFoundError('Quarantine record not found');
    if (item.status !== 'quarantined') {
      throw new BadRequestError(`Cannot restore item with status "${item.status}"`);
    }

    const result = await restoreQuarantinedFile(
      item.quarantinePath,
      item.originalPath,
      item.sha256,
      rescanBeforeRestore ?? true
    );

    const now = new Date().toISOString();
    db.prepare(`UPDATE quarantine SET status = 'restored', restoredAt = ? WHERE id = ?`).run(
      now,
      item.id
    );
    db.prepare(`UPDATE threats SET status = 'restored', updatedAt = ? WHERE id = ?`).run(
      now,
      item.threatId
    );

    emitToUser(req.user.userId, 'quarantine:updated', {
      action: 'restored',
      quarantineId: id,
    });

    await createNotification({
      userId: req.user.id,
      type: 'file_restored',
      title: 'File Restored',
      message: `${item.fileName} was restored to ${result.restoredPath}.`,
      severity: 'low',
    });

    res.json({ success: true, data: result });
  } catch (err) {
    next(err);
  }
}

export async function deleteQuarantineItem(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    if (!req.user) throw new UnauthorizedError();
    const id = String(req.params.id);
    if (!isValidId(id)) throw new BadRequestError('Invalid quarantine ID');

    const db = getDb();
    const item = db
      .prepare(`SELECT id, threatId, quarantinePath FROM quarantine WHERE id = ? AND userId = ?`)
      .get(id, req.user.id) as
      | { id: string; threatId: string; quarantinePath: string }
      | undefined;

    if (!item) throw new NotFoundError('Quarantine record not found');

    await permanentlyDeleteQuarantinedFile(item.quarantinePath);

    const now = new Date().toISOString();
    db.prepare(`UPDATE quarantine SET status = 'deleted', deletedAt = ? WHERE id = ?`).run(
      now,
      item.id
    );
    db.prepare(`UPDATE threats SET status = 'deleted', updatedAt = ? WHERE id = ?`).run(
      now,
      item.threatId
    );

    emitToUser(req.user.userId, 'quarantine:updated', {
      action: 'deleted',
      quarantineId: id,
    });

    res.json({
      success: true,
      message: 'Quarantined file permanently deleted',
    });
  } catch (err) {
    next(err);
  }
}
