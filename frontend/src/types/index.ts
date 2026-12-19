export type Severity = 'clean' | 'low' | 'medium' | 'high' | 'critical';
export type ScanType = 'quick' | 'full' | 'custom';
export type ScanStatus = 'pending' | 'running' | 'completed' | 'cancelled' | 'failed';
export type ThreatStatus = 'detected' | 'quarantined' | 'restored' | 'deleted' | 'ignored';

export interface User {
  id: string;
  name: string;
  email: string;
  role: 'admin' | 'user';
}

export interface DefenderStatus {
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

export interface DashboardOverview {
  securityStatus: 'protected' | 'attention' | 'at_risk';
  realTimeProtectionActive: boolean;
  realTimeProtectionEnabledInSettings: boolean;
  lastScan: {
    id: string;
    scanType: ScanType;
    status: ScanStatus;
    startedAt: string;
    completedAt?: string;
    scannedFiles: number;
    threatsDetected: number;
  } | null;
  totalFilesScanned: number;
  totalThreatsDetected: number;
  activeThreatsCount: number;
  quarantinedFilesCount: number;
  suspiciousActivityCount: number;
  agentConnected: boolean;
  connectedAgents: number;
  defenderStatus: DefenderStatus;
}

export interface ScanRecord {
  _id: string;
  scanType: ScanType;
  targetPaths: string[];
  status: ScanStatus;
  totalFiles: number;
  scannedFiles: number;
  suspiciousFiles: number;
  threatsDetected: number;
  unreadableFiles: number;
  startedAt: string;
  completedAt?: string;
  duration?: number;
}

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

export interface ThreatRecord {
  _id: string;
  scanId?: string;
  fileName: string;
  filePath: string;
  sha256: string;
  detectionType: string;
  severity: Severity;
  riskScore: number;
  explanations: string[];
  recommendedAction: string;
  status: ThreatStatus;
  detectedAt: string;
}

export interface QuarantineRecord {
  _id: string;
  threatId: string;
  fileName: string;
  originalPath: string;
  quarantinePath: string;
  sha256: string;
  fileSize: number;
  severity: Severity;
  status: 'quarantined' | 'restored' | 'deleted';
  integrityVerified: boolean;
  quarantinedAt: string;
  restoredAt?: string;
  deletedAt?: string;
}

export interface MonitoringEventRecord {
  _id?: string;
  eventType: string;
  filePath: string;
  severity: Severity;
  description: string;
  sha256?: string;
  timestamp: string;
}

export interface NotificationRecord {
  _id: string;
  type: string;
  title: string;
  message: string;
  severity: Severity;
  read: boolean;
  createdAt: string;
}
