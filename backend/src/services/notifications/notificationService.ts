import { generateId, getDb } from '../../config/database';
import { NotificationDoc, Severity } from '../../models/types';
import { emitToUser } from '../../sockets/socketServer';
import { logger } from '../../utils/logger';

export async function createNotification(params: {
  userId: string;
  type: NotificationDoc['type'];
  title: string;
  message: string;
  severity: Severity;
}): Promise<NotificationDoc | null> {
  try {
    const id = generateId();
    const now = new Date();
    getDb()
      .prepare(
        `INSERT INTO notifications (id, userId, type, title, message, severity, read, createdAt)
         VALUES (?, ?, ?, ?, ?, ?, 0, ?)`
      )
      .run(
        id,
        params.userId,
        params.type,
        params.title,
        params.message,
        params.severity,
        now.toISOString()
      );

    const saved: NotificationDoc = {
      _id: id,
      userId: params.userId,
      type: params.type,
      title: params.title,
      message: params.message,
      severity: params.severity,
      read: false,
      createdAt: now,
    };
    emitToUser(params.userId, 'notification:new', saved);
    return saved;
  } catch (err) {
    logger.warn('NotificationService', 'Failed to persist notification', {
      error: err instanceof Error ? err.message : String(err),
    });
    return null;
  }
}
