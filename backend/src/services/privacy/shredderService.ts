import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { isSymlinkOrJunction, sanitizeLocalPath } from '../../utils/pathSafety';

const PROTECTED_SYSTEM_PREFIXES = [
  'c:\\windows',
  'c:\\program files',
  'c:\\program files (x86)',
  'c:\\programdata',
];

export interface ShredFileResult {
  filePath: string;
  bytesShredded: number;
  passes: number;
  shreddedAt: string;
}

/**
 * Securely overwrites a user-selected regular file with random & zero passes
 * before unlinking it. Rejects directories, symlinks, and Windows system paths.
 */
export async function shredLocalFile(rawFilePath: string, passes = 3): Promise<ShredFileResult> {
  const safePath = sanitizeLocalPath(rawFilePath);
  const lower = safePath.toLowerCase();

  if (PROTECTED_SYSTEM_PREFIXES.some((prefix) => lower.startsWith(prefix))) {
    throw new Error('Shredding files inside Windows system or Program Files directories is blocked.');
  }

  if (await isSymlinkOrJunction(safePath)) {
    throw new Error('Cannot shred symbolic links or junctions.');
  }

  if (!fs.existsSync(safePath)) {
    throw new Error(`File not found: ${safePath}`);
  }

  const stat = await fs.promises.stat(safePath);
  if (!stat.isFile()) {
    throw new Error('Only regular files can be shredded.');
  }

  const fileSize = stat.size;
  const clampedPasses = Math.max(1, Math.min(passes, 5));

  if (fileSize > 0) {
    const handle = await fs.promises.open(safePath, 'r+');
    try {
      const chunkSize = 64 * 1024;
      for (let p = 0; p < clampedPasses; p++) {
        let offset = 0;
        while (offset < fileSize) {
          const toWrite = Math.min(chunkSize, fileSize - offset);
          const buf =
            p === clampedPasses - 1 ? Buffer.alloc(toWrite, 0) : crypto.randomBytes(toWrite);
          await handle.write(buf, 0, toWrite, offset);
          offset += toWrite;
        }
        await handle.sync();
      }
    } finally {
      await handle.close();
    }
  }

  await fs.promises.unlink(safePath);

  return {
    filePath: path.normalize(safePath),
    bytesShredded: fileSize,
    passes: clampedPasses,
    shreddedAt: new Date().toISOString(),
  };
}
