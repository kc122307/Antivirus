import bcrypt from 'bcrypt';
import { NextFunction, Request, Response } from 'express';
import { generateId, getDb } from '../config/database';
import { env } from '../config/env';
import { AuthenticatedRequest, signAuthToken } from '../middleware/auth';
import { getDefaultMonitoredFolders } from '../services/monitoring/folderMonitor';
import {
  BadRequestError,
  ConflictError,
  ForbiddenError,
  UnauthorizedError,
} from '../utils/errors';

export async function register(req: Request, res: Response, next: NextFunction): Promise<void> {
  try {
    if (!env.allowRegistration) {
      throw new ForbiddenError('Registration is disabled on this personal instance');
    }

    const { name, email, password } = req.body as {
      name: string;
      email: string;
      password: string;
    };

    const db = getDb();
    const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(email);
    if (existing) {
      throw new ConflictError('An account with this email already exists');
    }

    const countRow = db.prepare('SELECT COUNT(*) as cnt FROM users').get() as { cnt: number };
    const role: 'admin' | 'user' = countRow.cnt === 0 ? 'admin' : 'user';

    const passwordHash = await bcrypt.hash(password, 12);
    const now = new Date().toISOString();
    const userId = generateId();

    db.prepare(
      `INSERT INTO users (id, name, email, passwordHash, role, createdAt, updatedAt)
       VALUES (?, ?, ?, ?, ?, ?, ?)`
    ).run(userId, name, email, passwordHash, role, now, now);

    const defaultFolders = getDefaultMonitoredFolders().map((f) => ({
      id: f.id,
      path: f.path,
      enabled: f.enabled,
      addedAt: now,
    }));

    db.prepare(
      `INSERT INTO settings (id, userId, monitoredFolders, realTimeProtectionEnabled, notificationPreferences, scanPreferences, ransomwareThresholds, updatedAt)
       VALUES (?, ?, ?, 0, ?, ?, ?, ?)`
    ).run(
      generateId(),
      userId,
      JSON.stringify(defaultFolders),
      JSON.stringify({
        threatDetected: true,
        scanCompleted: true,
        ransomwareAlerts: true,
        defenderWarnings: true,
      }),
      JSON.stringify({
        maxFileSizeMb: env.maxScanFileSizeMb,
        skipHiddenFiles: true,
        enablePeAnalysis: true,
        enableAiInference: true,
        enableYara: true,
      }),
      JSON.stringify({
        maxModificationsPerWindow: 25,
        windowSeconds: 15,
        maxRenamesPerWindow: 15,
      }),
      now
    );

    const token = signAuthToken({ userId, email, role });

    res.status(201).json({
      success: true,
      data: {
        token,
        user: { id: userId, name, email, role },
      },
    });
  } catch (err) {
    next(err);
  }
}

export async function login(req: Request, res: Response, next: NextFunction): Promise<void> {
  try {
    const { email, password } = req.body as { email: string; password: string };
    if (!email || !password) {
      throw new BadRequestError('Email and password are required');
    }

    const user = getDb()
      .prepare('SELECT id, name, email, passwordHash, role FROM users WHERE email = ?')
      .get(email) as
      | { id: string; name: string; email: string; passwordHash: string; role: 'admin' | 'user' }
      | undefined;

    if (!user) {
      throw new UnauthorizedError('Invalid email or password');
    }

    const valid = await bcrypt.compare(password, user.passwordHash);
    if (!valid) {
      throw new UnauthorizedError('Invalid email or password');
    }

    const token = signAuthToken({
      userId: user.id,
      email: user.email,
      role: user.role,
    });

    res.json({
      success: true,
      data: {
        token,
        user: {
          id: user.id,
          name: user.name,
          email: user.email,
          role: user.role,
        },
      },
    });
  } catch (err) {
    next(err);
  }
}

export async function me(req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void> {
  try {
    if (!req.user) throw new UnauthorizedError();
    const user = getDb()
      .prepare('SELECT id, name, email, role, createdAt FROM users WHERE id = ?')
      .get(req.user.id) as
      | { id: string; name: string; email: string; role: string; createdAt: string }
      | undefined;
    if (!user) throw new UnauthorizedError('User account not found');

    res.json({
      success: true,
      data: user,
    });
  } catch (err) {
    next(err);
  }
}

export async function logout(_req: AuthenticatedRequest, res: Response): Promise<void> {
  res.json({
    success: true,
    message: 'Logged out successfully',
  });
}
