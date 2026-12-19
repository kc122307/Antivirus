import { execFile, spawn } from 'child_process';
import { promisify } from 'util';

const execFileAsync = promisify(execFile);

export interface DefenderStatusInfo {
  available: boolean;
  platformSupported: boolean;
  antivirusEnabled: boolean | null;
  realTimeProtectionEnabled: boolean | null;
  behaviorMonitorEnabled: boolean | null;
  ioavProtectionEnabled: boolean | null;
  controlledFolderAccess: string | null;
  antivirusSignatureVersion: string | null;
  antivirusSignatureLastUpdated: string | null;
  quickScanEndTime: string | null;
  fullScanEndTime: string | null;
  limitations: string[];
  disclaimer: string;
}

export interface DefenderThreatRecord {
  threatId: string;
  threatName: string;
  severityId: number;
  initialDetectionTime: string;
  resources: string[];
}

const DISCLAIMER =
  'KunalShield works alongside Microsoft Defender and never disables Defender or silently modifies Windows security policies.';

export async function getDefenderStatus(): Promise<DefenderStatusInfo> {
  if (process.platform !== 'win32') {
    return {
      available: false,
      platformSupported: false,
      antivirusEnabled: null,
      realTimeProtectionEnabled: null,
      behaviorMonitorEnabled: null,
      ioavProtectionEnabled: null,
      controlledFolderAccess: null,
      antivirusSignatureVersion: null,
      antivirusSignatureLastUpdated: null,
      quickScanEndTime: null,
      fullScanEndTime: null,
      limitations: ['Microsoft Defender integration is only available on Windows hosts.'],
      disclaimer: DISCLAIMER,
    };
  }

  const limitations: string[] = [];
  try {
    const ps =
      '$s = Get-MpComputerStatus; $p = Get-MpPreference; [pscustomobject]@{' +
      'AntivirusEnabled=$s.AntivirusEnabled;' +
      'RealTimeProtectionEnabled=$s.RealTimeProtectionEnabled;' +
      'BehaviorMonitorEnabled=$s.BehaviorMonitorEnabled;' +
      'IoavProtectionEnabled=$s.IoavProtectionEnabled;' +
      'SignatureVersion=$s.AntivirusSignatureVersion;' +
      'SignatureLastUpdated=$s.AntivirusSignatureLastUpdated;' +
      'QuickScanEndTime=$s.QuickScanEndTime;' +
      'FullScanEndTime=$s.FullScanEndTime;' +
      'ControlledFolderAccess=$p.EnableControlledFolderAccess' +
      '} | ConvertTo-Json -Compress';

    const { stdout } = await execFileAsync(
      'powershell.exe',
      ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', ps],
      { timeout: 10000 }
    );

    const data = JSON.parse(stdout || '{}');
    const cfaMap: Record<number, string> = {
      0: 'Disabled',
      1: 'Enabled',
      2: 'Audit Mode',
      3: 'Block Disk Modification Only',
    };

    return {
      available: true,
      platformSupported: true,
      antivirusEnabled: Boolean(data.AntivirusEnabled),
      realTimeProtectionEnabled: Boolean(data.RealTimeProtectionEnabled),
      behaviorMonitorEnabled: Boolean(data.BehaviorMonitorEnabled),
      ioavProtectionEnabled: Boolean(data.IoavProtectionEnabled),
      controlledFolderAccess:
        typeof data.ControlledFolderAccess === 'number'
          ? cfaMap[data.ControlledFolderAccess] || `State ${data.ControlledFolderAccess}`
          : 'Unavailable (requires permissions or Windows 10/11 Pro/Home)',
      antivirusSignatureVersion: data.SignatureVersion || null,
      antivirusSignatureLastUpdated: data.SignatureLastUpdated || null,
      quickScanEndTime: data.QuickScanEndTime || null,
      fullScanEndTime: data.FullScanEndTime || null,
      limitations,
      disclaimer: DISCLAIMER,
    };
  } catch (err) {
    limitations.push(
      `Unable to query Microsoft Defender: ${err instanceof Error ? err.message : 'Insufficient permissions or Defender disabled by policy'}`
    );
    return {
      available: false,
      platformSupported: true,
      antivirusEnabled: null,
      realTimeProtectionEnabled: null,
      behaviorMonitorEnabled: null,
      ioavProtectionEnabled: null,
      controlledFolderAccess: null,
      antivirusSignatureVersion: null,
      antivirusSignatureLastUpdated: null,
      quickScanEndTime: null,
      fullScanEndTime: null,
      limitations,
      disclaimer: DISCLAIMER,
    };
  }
}

export async function getDefenderThreatHistory(): Promise<{
  available: boolean;
  threats: DefenderThreatRecord[];
  note?: string;
}> {
  if (process.platform !== 'win32') {
    return { available: false, threats: [], note: 'Windows only' };
  }
  try {
    const ps =
      'Get-MpThreatDetection | Select-Object -First 25 ThreatID,ThreatName,InitialDetectionTime,Resources | ConvertTo-Json -Compress';
    const { stdout } = await execFileAsync(
      'powershell.exe',
      ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', ps],
      { timeout: 10000 }
    );
    if (!stdout || !stdout.trim()) {
      return { available: true, threats: [] };
    }
    const parsed = JSON.parse(stdout);
    const rows = Array.isArray(parsed) ? parsed : [parsed];
    return {
      available: true,
      threats: rows.map((r: Record<string, unknown>) => ({
        threatId: String(r.ThreatID ?? ''),
        threatName: String(r.ThreatName ?? 'Unknown'),
        severityId: Number(r.SeverityID ?? 0),
        initialDetectionTime: String(r.InitialDetectionTime ?? ''),
        resources: Array.isArray(r.Resources) ? r.Resources.map(String) : [],
      })),
    };
  } catch (err) {
    return {
      available: false,
      threats: [],
      note: err instanceof Error ? err.message : 'Unable to read Defender threat history',
    };
  }
}

export async function triggerDefenderScan(
  scanType: 'QuickScan' | 'FullScan'
): Promise<{ started: boolean; message: string }> {
  if (process.platform !== 'win32') {
    return { started: false, message: 'Microsoft Defender scan is only supported on Windows.' };
  }
  const safeType = scanType === 'FullScan' ? 'FullScan' : 'QuickScan';
  try {
    // Launch Start-MpScan detached so long-running Defender scans do not time out the HTTP request
    const child = spawn(
      'powershell.exe',
      [
        '-NoProfile',
        '-NonInteractive',
        '-ExecutionPolicy',
        'Bypass',
        '-Command',
        `Start-MpScan -ScanType ${safeType}`,
      ],
      {
        detached: true,
        stdio: 'ignore',
        windowsHide: true,
      }
    );
    child.unref();

    return {
      started: true,
      message: `Microsoft Defender ${safeType} started in the background. Status will update when Defender finishes.`,
    };
  } catch (err) {
    return {
      started: false,
      message: `Could not trigger Defender scan: ${err instanceof Error ? err.message : 'Permission denied'}`,
    };
  }
}
