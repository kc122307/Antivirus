import { create } from 'zustand';
import { MonitoringEventRecord, NotificationRecord, ScanProgressEvent } from '@/types';

interface SecurityState {
  activeScanProgress: ScanProgressEvent | null;
  liveScannedFiles: Array<{
    fileName: string;
    filePath: string;
    severity: string;
    riskScore: number;
    sha256: string;
  }>;
  realTimeActive: boolean;
  agentConnected: boolean;
  liveEvents: MonitoringEventRecord[];
  notifications: NotificationRecord[];
  setScanProgress: (progress: ScanProgressEvent | null) => void;
  addScannedFile: (item: {
    fileName: string;
    filePath: string;
    severity: string;
    riskScore: number;
    sha256: string;
  }) => void;
  clearScannedFiles: () => void;
  setRealTimeActive: (active: boolean) => void;
  setAgentConnected: (connected: boolean) => void;
  addLiveEvent: (event: MonitoringEventRecord) => void;
  setNotifications: (items: NotificationRecord[]) => void;
  addNotification: (item: NotificationRecord) => void;
}

export const useSecurityStore = create<SecurityState>((set) => ({
  activeScanProgress: null,
  liveScannedFiles: [],
  realTimeActive: false,
  agentConnected: false,
  liveEvents: [],
  notifications: [],
  setScanProgress: (progress) => set({ activeScanProgress: progress }),
  addScannedFile: (item) =>
    set((state) => ({
      liveScannedFiles: [item, ...state.liveScannedFiles].slice(0, 60),
    })),
  clearScannedFiles: () => set({ liveScannedFiles: [], activeScanProgress: null }),
  setRealTimeActive: (active) => set({ realTimeActive: active }),
  setAgentConnected: (connected) => set({ agentConnected: connected }),
  addLiveEvent: (event) =>
    set((state) => ({
      liveEvents: [event, ...state.liveEvents].slice(0, 80),
    })),
  setNotifications: (items) => set({ notifications: items }),
  addNotification: (item) =>
    set((state) => ({
      notifications: [item, ...state.notifications].slice(0, 50),
    })),
}));
