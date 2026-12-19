import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
// eslint-disable-next-line @typescript-eslint/no-require-imports
const { DatabaseSync } = require('node:sqlite') as {
  DatabaseSync: new (path: string) => SqliteDatabaseSync;
};
import { env } from './env';
import { logger } from '../utils/logger';

interface SqliteStatement {
  run(...params: unknown[]): { changes: number; lastInsertRowid: number | bigint };
  get(...params: unknown[]): Record<string, unknown> | undefined;
  all(...params: unknown[]): Array<Record<string, unknown>>;
}

export interface SqliteDatabaseSync {
  exec(sql: string): void;
  prepare(sql: string): SqliteStatement;
  close(): void;
}

let db: SqliteDatabaseSync | null = null;

export function generateId(): string {
  return crypto.randomBytes(12).toString('hex');
}

export function isValidId(id: string): boolean {
  return /^[a-f0-9]{24}$/i.test(id) || /^[0-9a-f-]{36}$/i.test(id);
}

export async function connectToDatabase(dbPath?: string): Promise<SqliteDatabaseSync> {
  if (db) return db;

  const targetPath = dbPath || env.sqliteDbPath;
  if (targetPath !== ':memory:') {
    const dir = path.dirname(targetPath);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true });
    }
  }

  db = new DatabaseSync(targetPath);
  db.exec('PRAGMA busy_timeout = 5000;');
  try {
    db.exec('PRAGMA journal_mode = WAL;');
  } catch (err) {
    logger.warn('Database', 'WAL mode unavailable, using default journal mode', {
      error: err instanceof Error ? err.message : String(err),
    });
  }
  db.exec('PRAGMA foreign_keys = ON;');

  initializeSchema(db);
  logger.info('Database', `Connected to local SQLite database at "${targetPath}"`);
  return db;
}

export function getDb(): SqliteDatabaseSync {
  if (!db) {
    throw new Error('Database not initialized. Call connectToDatabase() first.');
  }
  return db;
}

export function isDbConnected(): boolean {
  return db !== null;
}

export async function closeDatabase(): Promise<void> {
  if (db) {
    db.close();
    db = null;
    logger.info('Database', 'SQLite connection closed');
  }
}

function initializeSchema(database: SqliteDatabaseSync): void {
  database.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      email TEXT NOT NULL UNIQUE,
      passwordHash TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'user',
      createdAt TEXT NOT NULL,
      updatedAt TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS scans (
      id TEXT PRIMARY KEY,
      userId TEXT NOT NULL,
      scanType TEXT NOT NULL,
      targetPaths TEXT NOT NULL,
      status TEXT NOT NULL,
      totalFiles INTEGER NOT NULL DEFAULT 0,
      scannedFiles INTEGER NOT NULL DEFAULT 0,
      suspiciousFiles INTEGER NOT NULL DEFAULT 0,
      threatsDetected INTEGER NOT NULL DEFAULT 0,
      unreadableFiles INTEGER NOT NULL DEFAULT 0,
      startedAt TEXT NOT NULL,
      completedAt TEXT,
      duration INTEGER,
      errorMessage TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_scans_user_started ON scans(userId, startedAt DESC);
    CREATE INDEX IF NOT EXISTS idx_scans_status ON scans(status);

    CREATE TABLE IF NOT EXISTS scanResults (
      id TEXT PRIMARY KEY,
      scanId TEXT NOT NULL,
      userId TEXT NOT NULL,
      fileName TEXT NOT NULL,
      filePath TEXT NOT NULL,
      fileSize INTEGER NOT NULL,
      extension TEXT NOT NULL,
      sha256 TEXT NOT NULL,
      fileType TEXT NOT NULL,
      severity TEXT NOT NULL,
      riskScore INTEGER NOT NULL,
      detectionMethods TEXT NOT NULL,
      findings TEXT NOT NULL,
      peAnalysis TEXT,
      aiAnalysis TEXT,
      scannedAt TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_scan_results_scan ON scanResults(scanId, scannedAt DESC);
    CREATE INDEX IF NOT EXISTS idx_scan_results_user_hash ON scanResults(userId, sha256);

    CREATE TABLE IF NOT EXISTS threats (
      id TEXT PRIMARY KEY,
      userId TEXT NOT NULL,
      scanId TEXT,
      fileName TEXT NOT NULL,
      filePath TEXT NOT NULL,
      sha256 TEXT NOT NULL,
      detectionType TEXT NOT NULL,
      severity TEXT NOT NULL,
      riskScore INTEGER NOT NULL,
      explanations TEXT NOT NULL,
      recommendedAction TEXT NOT NULL,
      status TEXT NOT NULL,
      detectedAt TEXT NOT NULL,
      updatedAt TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_threats_user_detected ON threats(userId, detectedAt DESC);
    CREATE INDEX IF NOT EXISTS idx_threats_status_sev ON threats(status, severity);

    CREATE TABLE IF NOT EXISTS quarantine (
      id TEXT PRIMARY KEY,
      userId TEXT NOT NULL,
      threatId TEXT NOT NULL,
      fileName TEXT NOT NULL,
      originalPath TEXT NOT NULL,
      quarantinePath TEXT NOT NULL,
      sha256 TEXT NOT NULL,
      fileSize INTEGER NOT NULL,
      severity TEXT NOT NULL,
      status TEXT NOT NULL,
      integrityVerified INTEGER NOT NULL DEFAULT 1,
      quarantinedAt TEXT NOT NULL,
      restoredAt TEXT,
      deletedAt TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_quarantine_user ON quarantine(userId, quarantinedAt DESC);
    CREATE INDEX IF NOT EXISTS idx_quarantine_status ON quarantine(status);

    CREATE TABLE IF NOT EXISTS monitoringEvents (
      id TEXT PRIMARY KEY,
      userId TEXT NOT NULL,
      eventType TEXT NOT NULL,
      filePath TEXT NOT NULL,
      processInformation TEXT,
      severity TEXT NOT NULL,
      description TEXT NOT NULL,
      sha256 TEXT,
      timestamp TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_monitoring_user_ts ON monitoringEvents(userId, timestamp DESC);

    CREATE TABLE IF NOT EXISTS settings (
      id TEXT PRIMARY KEY,
      userId TEXT NOT NULL UNIQUE,
      monitoredFolders TEXT NOT NULL,
      realTimeProtectionEnabled INTEGER NOT NULL DEFAULT 0,
      notificationPreferences TEXT NOT NULL,
      scanPreferences TEXT NOT NULL,
      ransomwareThresholds TEXT NOT NULL,
      updatedAt TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS signatureVersions (
      id TEXT PRIMARY KEY,
      source TEXT NOT NULL,
      type TEXT NOT NULL,
      version TEXT NOT NULL,
      ruleCount INTEGER NOT NULL,
      updatedAt TEXT NOT NULL,
      UNIQUE(source, type)
    );

    CREATE TABLE IF NOT EXISTS modelVersions (
      id TEXT PRIMARY KEY,
      modelName TEXT NOT NULL,
      version TEXT NOT NULL,
      modelPath TEXT NOT NULL,
      accuracyMetrics TEXT NOT NULL,
      deployedAt TEXT NOT NULL,
      status TEXT NOT NULL,
      UNIQUE(modelName, version)
    );

    CREATE TABLE IF NOT EXISTS notifications (
      id TEXT PRIMARY KEY,
      userId TEXT NOT NULL,
      type TEXT NOT NULL,
      title TEXT NOT NULL,
      message TEXT NOT NULL,
      severity TEXT NOT NULL,
      read INTEGER NOT NULL DEFAULT 0,
      createdAt TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_notifications_user ON notifications(userId, createdAt DESC);
  `);
}
