import fs from 'fs';
import os from 'os';
import path from 'path';
import { Severity } from '../../models/types';

export interface RansomwareThresholds {
  maxModificationsPerWindow: number;
  windowSeconds: number;
  maxRenamesPerWindow: number;
}

export interface FilesystemActivitySample {
  type: 'create' | 'modify' | 'rename' | 'delete';
  filePath: string;
  previousPath?: string;
  timestamp: number;
}

export interface RansomwareAlert {
  triggered: boolean;
  severity: Severity;
  reasons: string[];
  recommendedActions: string[];
  metrics: {
    modificationsInWindow: number;
    renamesInWindow: number;
    suspiciousExtensionsCount: number;
    distinctDirectoriesAffected: number;
    windowSeconds: number;
  };
}

const SUSPICIOUS_RANSOM_EXTENSIONS = new Set([
  '.locked',
  '.enc',
  '.encrypted',
  '.crypt',
  '.crypted',
  '.crypto',
  '.ransom',
  '.wcry',
  '.wncry',
  '.locky',
  '.cerber',
  '.zepto',
  '.odin',
  '.thor',
  '.aesir',
  '.ryk',
  '.conti',
]);

const IMPORTANT_DOC_EXTENSIONS = new Set([
  '.docx',
  '.xlsx',
  '.pptx',
  '.pdf',
  '.txt',
  '.csv',
  '.jpg',
  '.png',
  '.sql',
  '.db',
]);

export class RansomwareDetector {
  private events: FilesystemActivitySample[] = [];
  private thresholds: RansomwareThresholds = {
    maxModificationsPerWindow: 25,
    windowSeconds: 15,
    maxRenamesPerWindow: 15,
  };

  public updateThresholds(next: Partial<RansomwareThresholds>): void {
    this.thresholds = { ...this.thresholds, ...next };
  }

  public getThresholds(): RansomwareThresholds {
    return { ...this.thresholds };
  }

  public recordEvent(sample: FilesystemActivitySample): RansomwareAlert {
    const now = sample.timestamp || Date.now();
    this.events.push({ ...sample, timestamp: now });

    const cutoff = now - this.thresholds.windowSeconds * 1000;
    this.events = this.events.filter((e) => e.timestamp >= cutoff);

    return this.evaluateWindow();
  }

  public evaluateWindow(): RansomwareAlert {
    const modifications = this.events.filter((e) => e.type === 'modify' || e.type === 'create');
    const renames = this.events.filter((e) => e.type === 'rename');

    let suspiciousExtCount = 0;
    let docModCount = 0;
    const dirs = new Set<string>();

    for (const ev of this.events) {
      dirs.add(path.dirname(ev.filePath));
      const ext = path.extname(ev.filePath).toLowerCase();
      if (SUSPICIOUS_RANSOM_EXTENSIONS.has(ext)) {
        suspiciousExtCount++;
      }
      if (IMPORTANT_DOC_EXTENSIONS.has(ext)) {
        docModCount++;
      }
    }

    const reasons: string[] = [];
    let score = 0;

    if (modifications.length >= this.thresholds.maxModificationsPerWindow) {
      reasons.push(
        `High file modification burst: ${modifications.length} modifications in ${this.thresholds.windowSeconds}s (threshold: ${this.thresholds.maxModificationsPerWindow}).`
      );
      score += 40;
    }

    if (renames.length >= this.thresholds.maxRenamesPerWindow) {
      reasons.push(
        `Rapid mass renaming detected: ${renames.length} renames in ${this.thresholds.windowSeconds}s (threshold: ${this.thresholds.maxRenamesPerWindow}).`
      );
      score += 40;
    }

    if (suspiciousExtCount >= 3) {
      reasons.push(
        `Multiple files received suspicious encryption-style extensions (${suspiciousExtCount} files).`
      );
      score += 45;
    }

    if (dirs.size >= 3 && modifications.length + renames.length >= 15) {
      reasons.push(`Burst activity spanning ${dirs.size} distinct directories simultaneously.`);
      score += 20;
    }

    if (docModCount >= 10 && suspiciousExtCount >= 1) {
      reasons.push(`Repeated modifications targeting user document files (${docModCount} events).`);
      score += 15;
    }

    const triggered = reasons.length >= 2 || score >= 60;
    let severity: Severity = 'clean';
    if (score >= 85) severity = 'critical';
    else if (score >= 60) severity = 'high';
    else if (reasons.length === 1) severity = 'medium';

    return {
      triggered,
      severity,
      reasons,
      recommendedActions: triggered
        ? [
            'Disconnect from network shares immediately if activity is unexpected.',
            'Inspect Activity Monitor for unknown processes writing to user folders.',
            'Back up critical untouched documents to offline/external storage.',
            'Note: Heuristic alerts are early-warning indicators and do not automatically terminate processes.',
          ]
        : [],
      metrics: {
        modificationsInWindow: modifications.length,
        renamesInWindow: renames.length,
        suspiciousExtensionsCount: suspiciousExtCount,
        distinctDirectoriesAffected: dirs.size,
        windowSeconds: this.thresholds.windowSeconds,
      },
    };
  }

  public reset(): void {
    this.events = [];
  }
}

export const ransomwareDetector = new RansomwareDetector();

/**
 * Harmless, isolated ransomware-behavior simulation for safe verification.
 * Creates temporary dummy files in OS temp and simulates rapid renames/writes,
 * then cleans up the temporary directory completely.
 */
export async function runSafeRansomwareSimulation(): Promise<{
  testDirectory: string;
  filesCreated: number;
  alert: RansomwareAlert;
  cleanedUp: boolean;
}> {
  const simDir = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'kunalshield-ransom-sim-'));
  const simDetector = new RansomwareDetector();
  let lastAlert: RansomwareAlert = simDetector.evaluateWindow();
  const fileCount = 20;

  try {
    for (let i = 0; i < fileCount; i++) {
      const origPath = path.join(simDir, `dummy_doc_${i}.txt`);
      const renamedPath = path.join(simDir, `dummy_doc_${i}.txt.locked`);
      await fs.promises.writeFile(origPath, `Harmless KunalShield simulation file #${i}`, 'utf8');
      simDetector.recordEvent({ type: 'modify', filePath: origPath, timestamp: Date.now() });
      await fs.promises.rename(origPath, renamedPath);
      lastAlert = simDetector.recordEvent({
        type: 'rename',
        filePath: renamedPath,
        previousPath: origPath,
        timestamp: Date.now(),
      });
    }
  } finally {
    await fs.promises.rm(simDir, { recursive: true, force: true });
  }

  return {
    testDirectory: simDir,
    filesCreated: fileCount,
    alert: lastAlert,
    cleanedUp: !fs.existsSync(simDir),
  };
}
