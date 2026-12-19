import { getDb } from '../../config/database';
import { Severity } from '../../models/types';
import { agentRegistry } from '../agent/agentRegistry';
import { getDefenderStatus } from '../defender/defenderService';
import { folderMonitor } from '../monitoring/folderMonitor';

export interface SecurityRecommendation {
  id: string;
  finding: string;
  severity: Severity;
  whyItMatters: string;
  recommendedAction: string;
  detectionSource: string;
  autoFixSupported: boolean;
  actionRoute?: string;
}

export interface SecurityPostureReport {
  score: number;
  status: 'strong' | 'moderate' | 'needs_attention';
  recommendations: SecurityRecommendation[];
  checkedAt: string;
}

export async function evaluateSecurityPosture(userId: string): Promise<SecurityPostureReport> {
  const db = getDb();
  const recommendations: SecurityRecommendation[] = [];
  let score = 100;

  const activeThreats = db
    .prepare(`SELECT COUNT(*) as cnt FROM threats WHERE userId = ? AND status = 'detected'`)
    .get(userId) as { cnt: number };

  if (activeThreats.cnt > 0) {
    score -= Math.min(35, activeThreats.cnt * 15);
    recommendations.push({
      id: 'unresolved-threats',
      finding: `${activeThreats.cnt} unresolved threat(s) detected`,
      severity: 'high',
      whyItMatters: 'Flagged files remain on disk until reviewed or quarantined.',
      recommendedAction: 'Open Threat Center to inspect evidence and quarantine confirmed threats.',
      detectionSource: 'KunalShield Threat Center',
      autoFixSupported: false,
      actionRoute: '/threats',
    });
  }

  if (!folderMonitor.isRunning()) {
    score -= 15;
    recommendations.push({
      id: 'realtime-paused',
      finding: 'Real-Time Folder Protection is paused',
      severity: 'medium',
      whyItMatters: 'New downloads and file modifications in watched folders are not analyzed automatically.',
      recommendedAction: 'Start Real-Time Protection for Downloads, Desktop, and Documents.',
      detectionSource: 'Chokidar Folder Monitor',
      autoFixSupported: true,
      actionRoute: '/protection',
    });
  }

  const lastScan = db
    .prepare(`SELECT startedAt FROM scans WHERE userId = ? AND status = 'completed' ORDER BY startedAt DESC LIMIT 1`)
    .get(userId) as { startedAt: string } | undefined;

  if (!lastScan) {
    score -= 10;
    recommendations.push({
      id: 'no-scan-history',
      finding: 'No completed antivirus scan on record',
      severity: 'low',
      whyItMatters: 'Baseline file hashing and YARA/PE inspection have not been run yet.',
      recommendedAction: 'Run a Quick Scan to establish a security baseline.',
      detectionSource: 'KunalShield Scan History',
      autoFixSupported: true,
      actionRoute: '/scan/quick',
    });
  } else {
    const daysSince = (Date.now() - new Date(lastScan.startedAt).getTime()) / (1000 * 60 * 60 * 24);
    if (daysSince > 7) {
      score -= 8;
      recommendations.push({
        id: 'stale-scan',
        finding: `Last completed scan was ${Math.floor(daysSince)} days ago`,
        severity: 'low',
        whyItMatters: 'Regular scans help detect dormant files missed when monitoring was off.',
        recommendedAction: 'Run a Quick Scan or Full Scan.',
        detectionSource: 'KunalShield Scan History',
        autoFixSupported: true,
        actionRoute: '/scan/quick',
      });
    }
  }

  const settingsRow = db
    .prepare(`SELECT scanPreferences FROM settings WHERE userId = ?`)
    .get(userId) as { scanPreferences: string } | undefined;
  if (settingsRow?.scanPreferences) {
    const prefs = JSON.parse(settingsRow.scanPreferences) as {
      enableYara?: boolean;
      enablePeAnalysis?: boolean;
      enableAiInference?: boolean;
    };
    if (prefs.enableYara === false || prefs.enablePeAnalysis === false || prefs.enableAiInference === false) {
      score -= 10;
      recommendations.push({
        id: 'disabled-detection-layers',
        finding: 'One or more detection layers (YARA, PE, or AI) are disabled',
        severity: 'medium',
        whyItMatters: 'Layered detection reduces blind spots compared to relying on hashes alone.',
        recommendedAction: 'Re-enable YARA, PE static analysis, and ONNX AI inference in Settings.',
        detectionSource: 'KunalShield Settings',
        autoFixSupported: false,
        actionRoute: '/settings',
      });
    }
  }

  const defender = await getDefenderStatus();
  if (defender.platformSupported && defender.available && defender.realTimeProtectionEnabled === false) {
    score -= 20;
    recommendations.push({
      id: 'defender-disabled',
      finding: 'Microsoft Defender Real-Time Protection is disabled',
      severity: 'high',
      whyItMatters: 'KunalShield works alongside Microsoft Defender; disabling Defender removes OS-level protection.',
      recommendedAction: 'Enable Virus & threat protection in Windows Security.',
      detectionSource: 'Microsoft Defender Status',
      autoFixSupported: false,
      actionRoute: '/defender',
    });
  }

  if (!agentRegistry.isAnyConnected()) {
    score -= 5;
    recommendations.push({
      id: 'agent-disconnected',
      finding: 'Local Windows Security Agent is not connected',
      severity: 'low',
      whyItMatters: 'The standalone agent enables decoupled background telemetry and startup monitoring.',
      recommendedAction: 'Start the agent with "cd backend; npm run agent:dev".',
      detectionSource: 'Agent Registry',
      autoFixSupported: false,
      actionRoute: '/settings',
    });
  }

  const finalScore = Math.max(0, Math.min(100, score));
  const status: SecurityPostureReport['status'] =
    finalScore >= 85 ? 'strong' : finalScore >= 60 ? 'moderate' : 'needs_attention';

  return {
    score: finalScore,
    status,
    recommendations,
    checkedAt: new Date().toISOString(),
  };
}
