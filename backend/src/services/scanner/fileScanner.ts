import fs from 'fs';
import os from 'os';
import path from 'path';
import { isSymlinkOrJunction, sanitizeLocalPath } from '../../utils/pathSafety';
import { analyzeFile, AnalyzeOptions, FileAnalysisReport } from '../malware/threatEngine';
import { logger } from '../../utils/logger';

export interface ScanProgressEvent {
  scanId: string;
  totalFiles: number;
  scannedFiles: number;
  suspiciousFiles: number;
  threatsDetected: number;
  unreadableFiles: number;
  currentFile: string;
  percentage: number;
  elapsedMs: number;
}

export interface ScanCallbacks {
  onProgress: (progress: ScanProgressEvent) => void;
  onFileScanned: (report: FileAnalysisReport) => Promise<void>;
  onThreatDetected: (report: FileAnalysisReport) => Promise<void>;
}

const SKIP_DIRS = new Set([
  'node_modules',
  '$Recycle.Bin',
  'System Volume Information',
  'Windows\\WinSxS',
]);

export function getDefaultQuickScanPaths(): string[] {
  const home = os.homedir();
  const candidates = [
    path.join(home, 'Downloads'),
    path.join(home, 'Desktop'),
    os.tmpdir(),
    path.join(home, 'AppData', 'Roaming', 'Microsoft', 'Windows', 'Start Menu', 'Programs', 'Startup'),
  ];
  return candidates.filter((p) => {
    try {
      return fs.existsSync(p);
    } catch {
      return false;
    }
  });
}

export class FileScanner {
  private activeScans = new Map<string, { cancelled: boolean }>();

  public cancelScan(scanId: string): boolean {
    const state = this.activeScans.get(scanId);
    if (!state) return false;
    state.cancelled = true;
    return true;
  }

  public isScanActive(scanId: string): boolean {
    return this.activeScans.has(scanId);
  }

  private async collectFiles(
    targetPaths: string[],
    maxFileSizeBytes: number,
    skipHidden: boolean,
    cancelState: { cancelled: boolean },
    onDiscovered?: (count: number, currentDir: string) => void
  ): Promise<{ files: string[]; unreadable: number }> {
    const files: string[] = [];
    let unreadable = 0;
    const visitedDirs = new Set<string>();

    const walk = async (currentPath: string, depth = 0): Promise<void> => {
      if (cancelState.cancelled || depth > 25) return;

      try {
        if (await isSymlinkOrJunction(currentPath)) {
          return; // Do not follow symlinks/junctions
        }

        const stat = await fs.promises.stat(currentPath);
        if (stat.isFile()) {
          if (stat.size <= maxFileSizeBytes) {
            files.push(currentPath);
          }
          return;
        }

        if (!stat.isDirectory()) return;

        const baseName = path.basename(currentPath);
        if (SKIP_DIRS.has(baseName)) return;
        if (skipHidden && baseName.startsWith('.')) return;

        const canonical = path.resolve(currentPath).toLowerCase();
        if (visitedDirs.has(canonical)) return;
        visitedDirs.add(canonical);

        const entries = await fs.promises.readdir(currentPath, { withFileTypes: true });
        for (const entry of entries) {
          if (cancelState.cancelled) break;
          if (skipHidden && entry.name.startsWith('.')) continue;
          const full = path.join(currentPath, entry.name);
          if (entry.isSymbolicLink()) continue;
          if (entry.isDirectory()) {
            await walk(full, depth + 1);
          } else if (entry.isFile()) {
            try {
              const fStat = await fs.promises.stat(full);
              if (fStat.size <= maxFileSizeBytes) {
                files.push(full);
                if (onDiscovered && files.length % 100 === 0) {
                  onDiscovered(files.length, currentPath);
                }
              }
            } catch {
              unreadable++;
            }
          }
        }
      } catch {
        unreadable++;
      }
    };

    for (const rawTarget of targetPaths) {
      if (cancelState.cancelled) break;
      try {
        const safePath = sanitizeLocalPath(rawTarget);
        await walk(safePath, 0);
      } catch (err) {
        logger.warn('FileScanner', `Skipping invalid/unreadable path: ${rawTarget}`, {
          error: err instanceof Error ? err.message : String(err),
        });
        unreadable++;
      }
    }

    return { files, unreadable };
  }

  public async executeScan(
    scanId: string,
    targetPaths: string[],
    options: {
      maxFileSizeMb?: number;
      skipHiddenFiles?: boolean;
      analyzeOptions?: AnalyzeOptions;
    },
    callbacks: ScanCallbacks
  ): Promise<{
    status: 'completed' | 'cancelled';
    totalFiles: number;
    scannedFiles: number;
    suspiciousFiles: number;
    threatsDetected: number;
    unreadableFiles: number;
    durationMs: number;
  }> {
    const cancelState = { cancelled: false };
    this.activeScans.set(scanId, cancelState);
    const startTime = Date.now();

    const maxBytes = (options.maxFileSizeMb ?? 100) * 1024 * 1024;
    const skipHidden = options.skipHiddenFiles ?? true;

    try {
      callbacks.onProgress({
        scanId,
        totalFiles: 0,
        scannedFiles: 0,
        suspiciousFiles: 0,
        threatsDetected: 0,
        unreadableFiles: 0,
        currentFile: 'Discovering files in selected locations...',
        percentage: 0,
        elapsedMs: 0,
      });

      const { files, unreadable: enumUnreadable } = await this.collectFiles(
        targetPaths,
        maxBytes,
        skipHidden,
        cancelState,
        (count, dir) => {
          callbacks.onProgress({
            scanId,
            totalFiles: count,
            scannedFiles: 0,
            suspiciousFiles: 0,
            threatsDetected: 0,
            unreadableFiles: 0,
            currentFile: `Discovering (${count} files): ${dir}`,
            percentage: 0,
            elapsedMs: Date.now() - startTime,
          });
        }
      );

      let scannedFiles = 0;
      let suspiciousFiles = 0;
      let threatsDetected = 0;
      let unreadableFiles = enumUnreadable;
      const totalFiles = files.length;

      // Safe duplicate hash cache for identical clean files within the same scan
      const hashCache = new Map<string, FileAnalysisReport>();

      for (const filePath of files) {
        if (cancelState.cancelled) {
          return {
            status: 'cancelled',
            totalFiles,
            scannedFiles,
            suspiciousFiles,
            threatsDetected,
            unreadableFiles,
            durationMs: Date.now() - startTime,
          };
        }

        try {
          // Yield to event loop so Socket.IO & Express API stay responsive
          await new Promise<void>((resolve) => setImmediate(resolve));

          const report = await analyzeFile(filePath, options.analyzeOptions);
          scannedFiles++;

          if (report.severity === 'low' || report.severity === 'medium') {
            suspiciousFiles++;
          } else if (report.severity === 'high' || report.severity === 'critical') {
            suspiciousFiles++;
            threatsDetected++;
          }

          await callbacks.onFileScanned(report);

          if (report.severity !== 'clean') {
            await callbacks.onThreatDetected(report);
          }

          if (report.severity === 'clean' && !hashCache.has(report.sha256)) {
            hashCache.set(report.sha256, report);
          }

          const percentage = totalFiles > 0 ? Math.round((scannedFiles / totalFiles) * 100) : 100;
          callbacks.onProgress({
            scanId,
            totalFiles,
            scannedFiles,
            suspiciousFiles,
            threatsDetected,
            unreadableFiles,
            currentFile: filePath,
            percentage,
            elapsedMs: Date.now() - startTime,
          });
        } catch {
          unreadableFiles++;
        }
      }

      return {
        status: cancelState.cancelled ? 'cancelled' : 'completed',
        totalFiles,
        scannedFiles,
        suspiciousFiles,
        threatsDetected,
        unreadableFiles,
        durationMs: Date.now() - startTime,
      };
    } finally {
      this.activeScans.delete(scanId);
    }
  }
}

export const fileScanner = new FileScanner();
