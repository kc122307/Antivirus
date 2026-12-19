import path from 'path';
import fs from 'fs';

/**
 * Validates and normalizes a filesystem path, rejecting null bytes,
 * relative traversal attempts, and network UNC paths.
 */
export function sanitizeLocalPath(inputPath: string): string {
  if (!inputPath || typeof inputPath !== 'string') {
    throw new Error('Path must be a non-empty string');
  }
  if (inputPath.includes('\0')) {
    throw new Error('Path contains invalid null byte');
  }
  const trimmed = inputPath.trim();
  if (trimmed.startsWith('\\\\') || trimmed.startsWith('//')) {
    throw new Error('Network UNC paths are not permitted');
  }
  if (!path.isAbsolute(trimmed)) {
    throw new Error('Path must be absolute');
  }
  const normalized = path.normalize(trimmed);
  // Reject explicit traversal segments even after normalization check
  if (trimmed.split(/[\\/]/).includes('..')) {
    throw new Error('Path traversal segments (..) are not permitted');
  }
  return normalized;
}

/**
 * Ensures a target path resides strictly inside an allowed base directory.
 */
export function isPathInside(baseDir: string, targetPath: string): boolean {
  const resolvedBase = path.resolve(baseDir);
  const resolvedTarget = path.resolve(targetPath);
  const rel = path.relative(resolvedBase, resolvedTarget);
  return rel !== '' && !rel.startsWith('..') && !path.isAbsolute(rel);
}

/**
 * Safely checks whether a path is a symbolic link or junction without following it.
 */
export async function isSymlinkOrJunction(targetPath: string): Promise<boolean> {
  try {
    const stat = await fs.promises.lstat(targetPath);
    return stat.isSymbolicLink();
  } catch {
    return false;
  }
}
