import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { execFile } from 'child_process';
import { promisify } from 'util';
import { calculateBufferSha256, calculateFileSha256 } from '../hashing/hashService';
import { sanitizeLocalPath } from '../../utils/pathSafety';
import { analyzeFile } from '../malware/threatEngine';
import { logger } from '../../utils/logger';

const execFileAsync = promisify(execFile);

const QUARANTINE_ROOT =
  process.env.QUARANTINE_DIR || path.resolve(process.cwd(), 'data', 'quarantine');
const KEY_FILE = path.join(QUARANTINE_ROOT, '.ks_master.key');

let cachedMasterKey: Buffer | null = null;

async function ensureQuarantineDirectory(): Promise<void> {
  if (!fs.existsSync(QUARANTINE_ROOT)) {
    await fs.promises.mkdir(QUARANTINE_ROOT, { recursive: true });
    if (process.platform === 'win32') {
      try {
        const currentUser = process.env.USERNAME || 'Users';
        await execFileAsync('icacls', [
          QUARANTINE_ROOT,
          '/inheritance:r',
          '/grant:r',
          `${currentUser}:(OI)(CI)F`,
          'SYSTEM:(OI)(CI)F',
        ]);
      } catch (err) {
        logger.warn('Quarantine', 'Could not apply restrictive ACLs via icacls', {
          error: err instanceof Error ? err.message : String(err),
        });
      }
    }
  }
}

async function dpapiProtect(rawKey: Buffer): Promise<string> {
  if (process.platform !== 'win32') {
    return `RAW:${rawKey.toString('base64')}`;
  }
  try {
    const b64 = rawKey.toString('base64');
    const ps = `Add-Type -AssemblyName System.Security; $b=[Convert]::FromBase64String('${b64}'); $p=[System.Security.Cryptography.ProtectedData]::Protect($b,$null,[System.Security.Cryptography.DataProtectionScope]::CurrentUser); [Convert]::ToBase64String($p)`;
    const { stdout } = await execFileAsync('powershell.exe', [
      '-NoProfile',
      '-NonInteractive',
      '-Command',
      ps,
    ]);
    return `DPAPI:${stdout.trim()}`;
  } catch {
    return `RAW:${rawKey.toString('base64')}`;
  }
}

async function dpapiUnprotect(stored: string): Promise<Buffer> {
  if (stored.startsWith('RAW:')) {
    return Buffer.from(stored.slice(4), 'base64');
  }
  if (stored.startsWith('DPAPI:') && process.platform === 'win32') {
    const b64 = stored.slice(6).trim();
    const ps = `Add-Type -AssemblyName System.Security; $b=[Convert]::FromBase64String('${b64}'); $u=[System.Security.Cryptography.ProtectedData]::Unprotect($b,$null,[System.Security.Cryptography.DataProtectionScope]::CurrentUser); [Convert]::ToBase64String($u)`;
    const { stdout } = await execFileAsync('powershell.exe', [
      '-NoProfile',
      '-NonInteractive',
      '-Command',
      ps,
    ]);
    return Buffer.from(stdout.trim(), 'base64');
  }
  throw new Error('Unsupported quarantine key format');
}

async function getMasterKey(): Promise<Buffer> {
  if (cachedMasterKey) return cachedMasterKey;
  await ensureQuarantineDirectory();

  if (fs.existsSync(KEY_FILE)) {
    const content = await fs.promises.readFile(KEY_FILE, 'utf8');
    cachedMasterKey = await dpapiUnprotect(content.trim());
    return cachedMasterKey;
  }

  const newKey = crypto.randomBytes(32);
  const protectedKey = await dpapiProtect(newKey);
  await fs.promises.writeFile(KEY_FILE, protectedKey, { encoding: 'utf8', mode: 0o600 });
  cachedMasterKey = newKey;
  return newKey;
}

export async function quarantineLocalFile(
  originalFilePath: string
): Promise<{
  originalPath: string;
  quarantinePath: string;
  sha256: string;
  fileSize: number;
  integrityVerified: boolean;
}> {
  const safeOriginal = sanitizeLocalPath(originalFilePath);
  if (!fs.existsSync(safeOriginal)) {
    throw new Error(`File not found: ${safeOriginal}`);
  }
  const stat = await fs.promises.stat(safeOriginal);
  if (!stat.isFile()) {
    throw new Error('Only regular files can be quarantined');
  }

  const originalHash = await calculateFileSha256(safeOriginal);
  const plainBuffer = await fs.promises.readFile(safeOriginal);
  const key = await getMasterKey();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(plainBuffer), cipher.final()]);
  const authTag = cipher.getAuthTag();

  // Format: MAGIC(4="KSQ1") + IV(12) + TAG(16) + CIPHERTEXT
  const payload = Buffer.concat([Buffer.from('KSQ1', 'ascii'), iv, authTag, encrypted]);
  const qName = `${Date.now()}_${crypto.randomBytes(8).toString('hex')}.ksq`;
  const quarantinePath = path.join(QUARANTINE_ROOT, qName);

  await ensureQuarantineDirectory();
  await fs.promises.writeFile(quarantinePath, payload, { mode: 0o600 });

  // Verify integrity by decrypting and checking SHA-256 before removing original
  const decryptedCheck = await decryptQuarantinedPayload(quarantinePath);
  const verifiedHash = calculateBufferSha256(decryptedCheck);
  if (verifiedHash !== originalHash) {
    await fs.promises.rm(quarantinePath, { force: true });
    throw new Error('Quarantine integrity verification failed; original file untouched');
  }

  await fs.promises.unlink(safeOriginal);

  return {
    originalPath: safeOriginal,
    quarantinePath,
    sha256: originalHash,
    fileSize: stat.size,
    integrityVerified: true,
  };
}

async function decryptQuarantinedPayload(quarantinePath: string): Promise<Buffer> {
  const payload = await fs.promises.readFile(quarantinePath);
  if (payload.length < 32 || payload.subarray(0, 4).toString('ascii') !== 'KSQ1') {
    throw new Error('Invalid quarantine file format');
  }
  const iv = payload.subarray(4, 16);
  const authTag = payload.subarray(16, 32);
  const ciphertext = payload.subarray(32);

  const key = await getMasterKey();
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(authTag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

export async function verifyQuarantineIntegrity(
  quarantinePath: string,
  expectedSha256: string
): Promise<boolean> {
  if (!fs.existsSync(quarantinePath)) return false;
  try {
    const plain = await decryptQuarantinedPayload(quarantinePath);
    return calculateBufferSha256(plain) === expectedSha256.toLowerCase();
  } catch {
    return false;
  }
}

export async function restoreQuarantinedFile(
  quarantinePath: string,
  originalPath: string,
  expectedSha256: string,
  rescanBeforeRestore = true
): Promise<{ restoredPath: string; rescanSeverity?: string }> {
  const safeDest = sanitizeLocalPath(originalPath);
  if (!fs.existsSync(quarantinePath)) {
    throw new Error('Quarantined payload is missing from disk');
  }

  const plain = await decryptQuarantinedPayload(quarantinePath);
  const actualHash = calculateBufferSha256(plain);
  if (actualHash !== expectedSha256.toLowerCase()) {
    throw new Error('Quarantined file integrity hash mismatch');
  }

  const destDir = path.dirname(safeDest);
  if (!fs.existsSync(destDir)) {
    await fs.promises.mkdir(destDir, { recursive: true });
  }

  // Write to destination and optionally re-scan
  await fs.promises.writeFile(safeDest, plain);
  let rescanSeverity: string | undefined;
  if (rescanBeforeRestore) {
    const report = await analyzeFile(safeDest);
    rescanSeverity = report.severity;
  }

  await fs.promises.unlink(quarantinePath);

  return {
    restoredPath: safeDest,
    rescanSeverity,
  };
}

export async function permanentlyDeleteQuarantinedFile(quarantinePath: string): Promise<void> {
  if (fs.existsSync(quarantinePath)) {
    await fs.promises.unlink(quarantinePath);
  }
}
