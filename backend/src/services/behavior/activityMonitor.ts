import { execFile } from 'child_process';
import { promisify } from 'util';
import { Severity } from '../../models/types';

const execFileAsync = promisify(execFile);

export interface ProcessInfo {
  pid: number;
  parentPid: number;
  name: string;
  executablePath: string | null;
  suspiciousIndicators: string[];
  severity: Severity;
}

export interface StartupEntry {
  location: string;
  name: string;
  command: string;
  suspicious: boolean;
  reason?: string;
}

export interface ActivityMonitorSnapshot {
  supported: boolean;
  platform: string;
  processes: ProcessInfo[];
  suspiciousProcesses: ProcessInfo[];
  startupEntries: StartupEntry[];
  notes: string[];
  collectedAt: string;
}

const SUSPICIOUS_PATH_FRAGMENTS = ['\\temp\\', '\\appdata\\local\\temp\\', '\\users\\public\\'];
const SCRIPT_ENGINES = new Set(['powershell.exe', 'cmd.exe', 'wscript.exe', 'cscript.exe', 'mshta.exe']);
const OFFICE_PARENTS = new Set(['winword.exe', 'excel.exe', 'powerpnt.exe', 'outlook.exe']);

export async function collectSystemActivity(): Promise<ActivityMonitorSnapshot> {
  if (process.platform !== 'win32') {
    return {
      supported: false,
      platform: process.platform,
      processes: [],
      suspiciousProcesses: [],
      startupEntries: [],
      notes: ['Windows process and startup inspection is only supported on Windows hosts.'],
      collectedAt: new Date().toISOString(),
    };
  }

  const notes: string[] = [
    'Process paths of elevated/system services may be unavailable without Administrator privileges.',
    'KunalShield never terminates processes automatically.',
  ];

  let processes: ProcessInfo[] = [];
  let startupEntries: StartupEntry[] = [];

  try {
    // Strictly fixed, read-only PowerShell command (no user input interpolation)
    const psScript =
      'Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,ExecutablePath | ConvertTo-Json -Compress';
    const { stdout } = await execFileAsync(
      'powershell.exe',
      ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', psScript],
      { timeout: 10000, maxBuffer: 4 * 1024 * 1024 }
    );

    const parsed = JSON.parse(stdout || '[]');
    const rows: Array<{
      ProcessId: number;
      ParentProcessId: number;
      Name: string;
      ExecutablePath: string | null;
    }> = Array.isArray(parsed) ? parsed : [parsed];

    const pidNameMap = new Map<number, string>();
    for (const r of rows) {
      if (r.ProcessId && r.Name) {
        pidNameMap.set(r.ProcessId, r.Name.toLowerCase());
      }
    }

    processes = rows.slice(0, 300).map((r) => {
      const indicators: string[] = [];
      const exeLower = (r.ExecutablePath || '').toLowerCase();
      const procLower = (r.Name || '').toLowerCase();
      const parentName = pidNameMap.get(r.ParentProcessId) || '';

      if (exeLower && SUSPICIOUS_PATH_FRAGMENTS.some((frag) => exeLower.includes(frag))) {
        indicators.push('Executable running from temporary or public directory');
      }
      if (OFFICE_PARENTS.has(parentName) && SCRIPT_ENGINES.has(procLower)) {
        indicators.push(`Unusual parent-child relationship: ${parentName} spawned ${procLower}`);
      }

      let severity: Severity = 'clean';
      if (indicators.length >= 2) severity = 'high';
      else if (indicators.length === 1) severity = 'low';

      return {
        pid: r.ProcessId,
        parentPid: r.ParentProcessId,
        name: r.Name,
        executablePath: r.ExecutablePath || null,
        suspiciousIndicators: indicators,
        severity,
      };
    });
  } catch (err) {
    notes.push(
      `Process enumeration limited: ${err instanceof Error ? err.message : 'Permission or timeout error'}`
    );
  }

  try {
    const startupPs =
      "$paths=@('HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run','HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run'); " +
      '$out=@(); foreach($p in $paths){ if(Test-Path $p){ $props=Get-ItemProperty $p; $props.PSObject.Properties | Where-Object {$_.Name -notlike "PS*"} | ForEach-Object { $out += [pscustomobject]@{location=$p;name=$_.Name;command=[string]$_.Value} } } }; $out | ConvertTo-Json -Compress';

    const { stdout } = await execFileAsync(
      'powershell.exe',
      ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', startupPs],
      { timeout: 8000 }
    );

    if (stdout && stdout.trim()) {
      const parsed = JSON.parse(stdout);
      const rows: Array<{ location: string; name: string; command: string }> = Array.isArray(parsed)
        ? parsed
        : [parsed];
      startupEntries = rows.map((r) => {
        const cmdLower = (r.command || '').toLowerCase();
        const isTemp = SUSPICIOUS_PATH_FRAGMENTS.some((f) => cmdLower.includes(f));
        const isEncodedPs = cmdLower.includes('powershell') && cmdLower.includes('-enc');
        const suspicious = isTemp || isEncodedPs;
        return {
          location: r.location,
          name: r.name,
          command: r.command,
          suspicious,
          reason: isEncodedPs
            ? 'Startup entry invokes encoded PowerShell'
            : isTemp
            ? 'Startup entry points to temporary/public directory'
            : undefined,
        };
      });
    }
  } catch {
    notes.push('Startup registry inspection partially restricted.');
  }

  const suspiciousProcesses = processes.filter((p) => p.suspiciousIndicators.length > 0);

  return {
    supported: true,
    platform: process.platform,
    processes,
    suspiciousProcesses,
    startupEntries,
    notes,
    collectedAt: new Date().toISOString(),
  };
}
