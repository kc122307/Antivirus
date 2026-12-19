import { io, Socket } from 'socket.io-client';
import { useSecurityStore } from '@/stores/securityStore';
import { MonitoringEventRecord, NotificationRecord, ScanProgressEvent } from '@/types';

function resolveSocketUrl(): string {
  if (typeof window !== 'undefined' && window.location.port !== '5173') {
    return window.location.origin;
  }
  return import.meta.env.VITE_SOCKET_URL || 'http://localhost:5000';
}

const SOCKET_URL = resolveSocketUrl();

let socket: Socket | null = null;

export function connectSocket(token: string): Socket {
  if (socket && socket.connected) {
    return socket;
  }

  if (socket) {
    socket.disconnect();
  }

  socket = io(SOCKET_URL, {
    auth: { token },
    transports: ['websocket', 'polling'],
  });

  const store = useSecurityStore.getState();

  socket.on('scan:progress', (progress: ScanProgressEvent) => {
    store.setScanProgress(progress);
  });

  socket.on(
    'scan:file-scanned',
    (item: {
      fileName: string;
      filePath: string;
      severity: string;
      riskScore: number;
      sha256: string;
    }) => {
      store.addScannedFile(item);
    }
  );

  socket.on('scan:completed', () => {
    // Keep last progress visible or let page handle refresh
  });

  socket.on('monitoring:status', (payload: { running: boolean }) => {
    store.setRealTimeActive(payload.running);
  });

  socket.on('monitoring:event', (ev: MonitoringEventRecord) => {
    store.addLiveEvent(ev);
  });

  socket.on('agent:connected', () => {
    store.setAgentConnected(true);
  });

  socket.on('agent:disconnected', () => {
    store.setAgentConnected(false);
  });

  socket.on('notification:new', (notif: NotificationRecord) => {
    store.addNotification(notif);
  });

  return socket;
}

export function disconnectSocket(): void {
  if (socket) {
    socket.disconnect();
    socket = null;
  }
}

export function getSocket(): Socket | null {
  return socket;
}
