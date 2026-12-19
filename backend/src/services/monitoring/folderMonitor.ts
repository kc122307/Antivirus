import chokidar, { FSWatcher } from 'chokidar';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { analyzeFile, FileAnalysisReport } from '../malware/threatEngine';
import { ransomwareDetector, RansomwareAlert } from '../ransomware/ransomwareDetector';
import { sanitizeLocalPath } from '../../utils/pathSafety';
import { logger } from '../../utils/logger';

export interface MonitoredFolderConfig {
  id: string;
  path: string;
  enabled: boolean;
}

export interface MonitoringCallbacks {
  onFileEvent: (event: {
    eventType: 'file_created' | 'file_modified' | 'file_renamed' | 'file_deleted';
    filePath: string;
    analysis?: FileAnalysisReport;
  }) => Promise<void>;
  onRansomwareAlert: (alert: RansomwareAlert, triggerPath: string) => Promise<void>;
  onStatusChange: (running: boolean, folders: string[]) => void;
}

const IGNORED_TEMP_EXTENSIONS = new Set(['.crdownload', '.part', '.tmp', '.download']);

export function getDefaultMonitoredFolders(): MonitoredFolderConfig[] {
  const home = os.homedir();
  const candidates = [
    { id: 'downloads', path: path.join(home, 'Downloads'), enabled: true },
    { id: 'desktop', path: path.join(home, 'Desktop'), enabled: true },
    { id: 'documents', path: path.join(home, 'Documents'), enabled: true },
  ];
  return candidates.filter((c) => fs.existsSync(c.path));
}

export class FolderMonitor {
  private watcher: FSWatcher | null = null;
  private running = false;
  private activeFolders: string[] = [];
  private debounceMap = new Map<string, NodeJS.Timeout>();
  private callbacks: MonitoringCallbacks | null = null;

  public isRunning(): boolean {
    return this.running;
  }

  public getActiveFolders(): string[] {
    return [...this.activeFolders];
  }

  public async start(folders: string[], callbacks: MonitoringCallbacks): Promise<void> {
    await this.stop();

    const validFolders: string[] = [];
    for (const f of folders) {
      try {
        const clean = sanitizeLocalPath(f);
        if (fs.existsSync(clean) && fs.statSync(clean).isDirectory()) {
          validFolders.push(clean);
        }
      } catch (err) {
        logger.warn('FolderMonitor', `Skipping invalid monitored folder: ${f}`, {
          error: err instanceof Error ? err.message : String(err),
        });
      }
    }

    this.callbacks = callbacks;
    this.activeFolders = validFolders;

    if (validFolders.length === 0) {
      this.running = false;
      callbacks.onStatusChange(false, []);
      return;
    }

    this.watcher = chokidar.watch(validFolders, {
      ignoreInitial: true,
      persistent: true,
      depth: 3,
      awaitWriteFinish: {
        stabilityThreshold: 800,
        pollInterval: 150,
      },
      ignored: (p) => {
        const base = path.basename(p);
        if (base.startsWith('.')) return true;
        const ext = path.extname(p).toLowerCase();
        return IGNORED_TEMP_EXTENSIONS.has(ext);
      },
    });

    this.watcher.on('add', (p) => this.handleFsEvent('file_created', p));
    this.watcher.on('change', (p) => this.handleFsEvent('file_modified', p));
    this.watcher.on('unlink', (p) => this.handleFsEvent('file_deleted', p));
    this.watcher.on('error', (err) => {
      logger.error('FolderMonitor', 'Watcher error', {
        error: err instanceof Error ? err.message : String(err),
      });
    });

    this.running = true;
    callbacks.onStatusChange(true, validFolders);
    logger.info('FolderMonitor', `Real-time protection started on ${validFolders.length} folder(s)`);
  }

  private handleFsEvent(
    eventType: 'file_created' | 'file_modified' | 'file_deleted',
    filePath: string
  ): void {
    const key = `${eventType}:${filePath}`;
    const existing = this.debounceMap.get(key);
    if (existing) clearTimeout(existing);

    const timer = setTimeout(async () => {
      this.debounceMap.delete(key);

      const rType =
        eventType === 'file_created'
          ? 'create'
          : eventType === 'file_modified'
          ? 'modify'
          : 'delete';

      const ransomAlert = ransomwareDetector.recordEvent({
        type: rType,
        filePath,
        timestamp: Date.now(),
      });

      if (ransomAlert.triggered && this.callbacks) {
        await this.callbacks.onRansomwareAlert(ransomAlert, filePath);
      }

      if (eventType === 'file_deleted') {
        await this.callbacks?.onFileEvent({ eventType, filePath });
        return;
      }

      try {
        if (!fs.existsSync(filePath)) return;
        const stat = await fs.promises.stat(filePath);
        if (!stat.isFile() || stat.size > 50 * 1024 * 1024) {
          await this.callbacks?.onFileEvent({ eventType, filePath });
          return;
        }
        const analysis = await analyzeFile(filePath);
        await this.callbacks?.onFileEvent({ eventType, filePath, analysis });
      } catch {
        // File may be locked or transient
      }
    }, 350);

    this.debounceMap.set(key, timer);
  }

  public async stop(): Promise<void> {
    for (const t of this.debounceMap.values()) {
      clearTimeout(t);
    }
    this.debounceMap.clear();

    if (this.watcher) {
      await this.watcher.close();
      this.watcher = null;
    }

    const wasRunning = this.running;
    this.running = false;
    this.activeFolders = [];
    if (wasRunning && this.callbacks) {
      this.callbacks.onStatusChange(false, []);
    }
  }
}

export const folderMonitor = new FolderMonitor();
