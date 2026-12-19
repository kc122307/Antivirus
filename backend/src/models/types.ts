export type Severity = 'clean' | 'low' | 'medium' | 'high' | 'critical';
export type ScanType = 'quick' | 'full' | 'custom';
export type ScanStatus = 'pending' | 'running' | 'completed' | 'cancelled' | 'failed';
export type ThreatStatus = 'detected' | 'quarantined' | 'restored' | 'deleted' | 'ignored';
export type QuarantineStatus = 'quarantined' | 'restored' | 'deleted';

export interface UserDoc {
  _id?: string;
  name: string;
  email: string;
  passwordHash: string;
  role: 'admin' | 'user';
  createdAt: Date;
  updatedAt: Date;
}

export interface ScanDoc {
  _id?: string;
  userId: string;
  scanType: ScanType;
  targetPaths: string[];
  status: ScanStatus;
  totalFiles: number;
  scannedFiles: number;
  suspiciousFiles: number;
  threatsDetected: number;
  unreadableFiles: number;
  startedAt: Date;
  completedAt?: Date;
  duration?: number;
  errorMessage?: string;
}

export interface DetectionFinding {
  source: 'hash' | 'yara' | 'pe' | 'ai' | 'reputation' | 'behavior';
  indicator: string;
  severity: Severity;
  scoreContribution: number;
  details: string;
}

export interface PEAnalysisSummary {
  isPE: boolean;
  machine?: string;
  architecture?: string;
  entryPoint?: string;
  subsystem?: string;
  timestamp?: string;
  isSigned?: boolean;
  sections?: Array<{
    name: string;
    virtualSize: number;
    rawSize: number;
    entropy: number;
    permissions: string;
    suspicious: boolean;
  }>;
  suspiciousImports?: string[];
  importedDlls?: string[];
  exportsCount?: number;
  indicators: string[];
}

export interface AIAnalysisResult {
  applicable: boolean;
  modelName?: string;
  modelVersion?: string;
  label?: 'benign' | 'suspicious' | 'malicious_indicators';
  confidenceScore?: number;
  disclaimer: string;
  topFeatures?: Array<{ name: string; value: number; impact: string }>;
}

export interface ScanResultDoc {
  _id?: string;
  scanId: string;
  userId: string;
  fileName: string;
  filePath: string;
  fileSize: number;
  extension: string;
  sha256: string;
  fileType: string;
  severity: Severity;
  riskScore: number;
  detectionMethods: string[];
  findings: DetectionFinding[];
  peAnalysis?: PEAnalysisSummary;
  aiAnalysis?: AIAnalysisResult;
  scannedAt: Date;
}

export interface ThreatDoc {
  _id?: string;
  userId: string;
  scanId?: string;
  fileName: string;
  filePath: string;
  sha256: string;
  detectionType: 'hash' | 'yara' | 'pe' | 'ai' | 'behavior' | 'ransomware' | 'reputation';
  severity: Severity;
  riskScore: number;
  explanations: string[];
  recommendedAction: string;
  status: ThreatStatus;
  detectedAt: Date;
  updatedAt?: Date;
}

export interface QuarantineDoc {
  _id?: string;
  userId: string;
  threatId: string;
  fileName: string;
  originalPath: string;
  quarantinePath: string;
  sha256: string;
  fileSize: number;
  severity: Severity;
  status: QuarantineStatus;
  integrityVerified: boolean;
  quarantinedAt: Date;
  restoredAt?: Date;
  deletedAt?: Date;
}

export interface MonitoringEventDoc {
  _id?: string;
  userId: string;
  eventType:
    | 'file_created'
    | 'file_modified'
    | 'file_renamed'
    | 'file_deleted'
    | 'process_suspicious'
    | 'ransomware_alert';
  filePath: string;
  processInformation?: {
    pid?: number;
    parentPid?: number;
    name?: string;
    executablePath?: string;
  };
  severity: Severity;
  description: string;
  sha256?: string;
  timestamp: Date;
}

export interface SettingsDoc {
  _id?: string;
  userId: string;
  monitoredFolders: Array<{
    id: string;
    path: string;
    enabled: boolean;
    addedAt: Date;
  }>;
  realTimeProtectionEnabled: boolean;
  notificationPreferences: {
    threatDetected: boolean;
    scanCompleted: boolean;
    ransomwareAlerts: boolean;
    defenderWarnings: boolean;
  };
  scanPreferences: {
    maxFileSizeMb: number;
    skipHiddenFiles: boolean;
    enablePeAnalysis: boolean;
    enableAiInference: boolean;
    enableYara: boolean;
  };
  ransomwareThresholds: {
    maxModificationsPerWindow: number;
    windowSeconds: number;
    maxRenamesPerWindow: number;
  };
  updatedAt: Date;
}

export interface SignatureVersionDoc {
  _id?: string;
  source: string;
  type: 'hash' | 'yara';
  version: string;
  ruleCount: number;
  updatedAt: Date;
}

export interface ModelVersionDoc {
  _id?: string;
  modelName: string;
  version: string;
  modelPath: string;
  accuracyMetrics: {
    dataset: string;
    accuracy: number;
    f1Score: number;
    featureCount: number;
  };
  deployedAt: Date;
  status: 'active' | 'archived';
}

export interface NotificationDoc {
  _id?: string;
  userId: string;
  type:
    | 'threat_detected'
    | 'suspicious_file'
    | 'scan_completed'
    | 'scan_cancelled'
    | 'file_quarantined'
    | 'file_restored'
    | 'protection_stopped'
    | 'agent_disconnected'
    | 'ransomware_alert'
    | 'defender_unavailable';
  title: string;
  message: string;
  severity: Severity;
  read: boolean;
  createdAt: Date;
}
