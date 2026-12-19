import http from 'http';
import { Server as SocketIOServer, Socket } from 'socket.io';
import { env } from '../config/env';
import { verifyAuthToken } from '../middleware/auth';
import { agentRegistry } from '../services/agent/agentRegistry';
import { logger } from '../utils/logger';

let ioInstance: SocketIOServer | null = null;

export function initializeSocketServer(httpServer: http.Server): SocketIOServer {
  const io = new SocketIOServer(httpServer, {
    cors: {
      origin: env.clientUrl,
      methods: ['GET', 'POST'],
      credentials: true,
    },
  });

  // Authenticated user namespace
  io.use((socket, next) => {
    const token = socket.handshake.auth?.token as string | undefined;
    if (!token) {
      next(new Error('Authentication token required'));
      return;
    }
    try {
      const payload = verifyAuthToken(token);
      socket.data.userId = payload.userId;
      socket.data.email = payload.email;
      next();
    } catch {
      next(new Error('Invalid or expired authentication token'));
    }
  });

  io.on('connection', (socket: Socket) => {
    const userId = socket.data.userId as string;
    socket.join(`user:${userId}`);
    logger.debug('SocketIO', `User connected: ${userId}`);

    socket.on('disconnect', () => {
      logger.debug('SocketIO', `User disconnected: ${userId}`);
    });
  });

  // Authenticated Local Windows Security Agent namespace
  const agentNs = io.of('/agent');
  agentNs.use((socket, next) => {
    const secret = socket.handshake.auth?.agentSecret as string | undefined;
    if (!secret || secret !== env.agentSecret) {
      next(new Error('Invalid agent secret'));
      return;
    }
    next();
  });

  agentNs.on('connection', (socket: Socket) => {
    const { agentId, hostname, platform, nodeVersion } = socket.handshake.auth as {
      agentId?: string;
      hostname?: string;
      platform?: string;
      nodeVersion?: string;
    };

    const resolvedId = agentId || `agent-${socket.id}`;
    const info = {
      agentId: resolvedId,
      socketId: socket.id,
      hostname: hostname || 'unknown-host',
      platform: platform || 'win32',
      nodeVersion: nodeVersion || process.version,
      connectedAt: new Date(),
      lastHeartbeat: new Date(),
      monitoringActive: false,
      monitoredFolders: [] as string[],
    };

    agentRegistry.register(info);
    io.emit('agent:connected', info);
    logger.info('SocketIO', `Windows Security Agent connected: ${resolvedId} (${info.hostname})`);

    socket.on(
      'agent:heartbeat',
      (data: { monitoringActive?: boolean; monitoredFolders?: string[] }) => {
        agentRegistry.heartbeat(resolvedId, {
          monitoringActive: data?.monitoringActive,
          monitoredFolders: data?.monitoredFolders,
        });
      }
    );

    socket.on('disconnect', () => {
      const removed = agentRegistry.unregisterBySocket(socket.id);
      if (removed) {
        io.emit('agent:disconnected', { agentId: removed.agentId, disconnectedAt: new Date() });
        logger.info('SocketIO', `Windows Security Agent disconnected: ${removed.agentId}`);
      }
    });
  });

  ioInstance = io;
  return io;
}

export function getSocketIO(): SocketIOServer | null {
  return ioInstance;
}

export function emitToUser(userId: string, event: string, data: unknown): void {
  if (!ioInstance) return;
  ioInstance.to(`user:${userId}`).emit(event, data);
}
