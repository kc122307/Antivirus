import { execFile } from 'child_process';
import { promisify } from 'util';

const execFileAsync = promisify(execFile);

export interface FirewallProfileInfo {
  name: string;
  enabled: boolean;
  defaultInboundAction: string;
  defaultOutboundAction: string;
}

export interface ActiveTcpConnectionInfo {
  localAddress: string;
  localPort: number;
  remoteAddress: string;
  remotePort: number;
  state: string;
  owningProcessPid: number;
  processName: string;
}

export interface NetworkSecuritySnapshot {
  supported: boolean;
  firewallProfiles: FirewallProfileInfo[];
  listeningPorts: ActiveTcpConnectionInfo[];
  establishedConnections: ActiveTcpConnectionInfo[];
  notes: string[];
  collectedAt: string;
}

export async function getNetworkSecuritySnapshot(): Promise<NetworkSecuritySnapshot> {
  if (process.platform !== 'win32') {
    return {
      supported: false,
      firewallProfiles: [],
      listeningPorts: [],
      establishedConnections: [],
      notes: ['Windows Firewall & TCP connection inspection is only supported on Windows hosts.'],
      collectedAt: new Date().toISOString(),
    };
  }

  const notes: string[] = [
    'Read-only network snapshot via Get-NetFirewallProfile and Get-NetTCPConnection.',
  ];
  let firewallProfiles: FirewallProfileInfo[] = [];
  let listeningPorts: ActiveTcpConnectionInfo[] = [];
  let establishedConnections: ActiveTcpConnectionInfo[] = [];

  try {
    const ps =
      '$fw = @(Get-NetFirewallProfile | Select-Object Name,Enabled,DefaultInboundAction,DefaultOutboundAction); ' +
      '$procs = @{}; Get-Process | ForEach-Object { $procs[$_.Id] = $_.ProcessName }; ' +
      '$conns = @(Get-NetTCPConnection | Where-Object { $_.State -in @("Listen","Established") } | Select-Object -First 120 LocalAddress,LocalPort,RemoteAddress,RemotePort,State,OwningProcess | ForEach-Object { ' +
      '  [pscustomobject]@{ LocalAddress=$_.LocalAddress; LocalPort=$_.LocalPort; RemoteAddress=$_.RemoteAddress; RemotePort=$_.RemotePort; State=[string]$_.State; OwningProcess=$_.OwningProcess; ProcessName=if($procs.ContainsKey($_.OwningProcess)){$procs[$_.OwningProcess]}else{"System/Restricted"} } ' +
      '}); ' +
      '[pscustomobject]@{ Firewall=$fw; Connections=$conns } | ConvertTo-Json -Compress';

    const { stdout } = await execFileAsync(
      'powershell.exe',
      ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', ps],
      { timeout: 12000, maxBuffer: 4 * 1024 * 1024 }
    );

    const data = JSON.parse(stdout || '{}') as {
      Firewall?: Array<{
        Name: string;
        Enabled: number | boolean;
        DefaultInboundAction: number | string;
        DefaultOutboundAction: number | string;
      }>;
      Connections?: Array<{
        LocalAddress: string;
        LocalPort: number;
        RemoteAddress: string;
        RemotePort: number;
        State: string;
        OwningProcess: number;
        ProcessName: string;
      }>;
    };

    const actionMap: Record<string, string> = {
      '0': 'NotConfigured',
      '2': 'Allow',
      '4': 'Block',
    };

    firewallProfiles = (data.Firewall || []).map((f) => ({
      name: f.Name,
      enabled: Boolean(f.Enabled),
      defaultInboundAction: actionMap[String(f.DefaultInboundAction)] || String(f.DefaultInboundAction),
      defaultOutboundAction:
        actionMap[String(f.DefaultOutboundAction)] || String(f.DefaultOutboundAction),
    }));

    const mapped = (data.Connections || []).map((c) => ({
      localAddress: c.LocalAddress,
      localPort: c.LocalPort,
      remoteAddress: c.RemoteAddress,
      remotePort: c.RemotePort,
      state: c.State,
      owningProcessPid: c.OwningProcess,
      processName: c.ProcessName,
    }));

    listeningPorts = mapped.filter((c) => c.state === 'Listen');
    establishedConnections = mapped.filter((c) => c.state === 'Established');
  } catch (err) {
    notes.push(
      `Network inspection partially restricted: ${err instanceof Error ? err.message : 'Timeout or permission error'}`
    );
  }

  return {
    supported: true,
    firewallProfiles,
    listeningPorts,
    establishedConnections,
    notes,
    collectedAt: new Date().toISOString(),
  };
}
