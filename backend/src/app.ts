import cors from 'cors';
import express from 'express';
import fs from 'fs';
import path from 'path';
import rateLimit from 'express-rate-limit';
import helmet from 'helmet';
import { isDbConnected } from './config/database';
import { env } from './config/env';
import aiRoutes from './routes/aiRoutes';
import authRoutes from './routes/authRoutes';
import dashboardRoutes from './routes/dashboardRoutes';
import defenderRoutes from './routes/defenderRoutes';
import monitoringRoutes from './routes/monitoringRoutes';
import notificationRoutes from './routes/notificationRoutes';
import quarantineRoutes from './routes/quarantineRoutes';
import scanRoutes from './routes/scanRoutes';
import securitySuiteRoutes from './routes/securitySuiteRoutes';
import settingsRoutes from './routes/settingsRoutes';
import threatRoutes from './routes/threatRoutes';
import { errorHandler, NotFoundError } from './utils/errors';

export function createApp(): express.Application {
  const app = express();

  app.use(helmet({ contentSecurityPolicy: false }));
  app.use(
    cors({
      origin: process.env.SERVE_FRONTEND === 'true' ? true : env.clientUrl,
      credentials: true,
      methods: ['GET', 'POST', 'PATCH', 'DELETE', 'OPTIONS'],
    })
  );

  app.use(express.json({ limit: '1mb' }));

  const apiLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 500,
    standardHeaders: true,
    legacyHeaders: false,
  });
  app.use('/api', apiLimiter);

  app.get('/api/health', (_req, res) => {
    res.json({
      success: true,
      service: 'KunalShield API',
      databaseConnected: isDbConnected(),
      timestamp: new Date().toISOString(),
    });
  });

  app.use('/api/auth', authRoutes);
  app.use('/api/dashboard', dashboardRoutes);
  app.use('/api/scans', scanRoutes);
  app.use('/api/threats', threatRoutes);
  app.use('/api/quarantine', quarantineRoutes);
  app.use('/api/monitoring', monitoringRoutes);
  app.use('/api/ai', aiRoutes);
  app.use('/api/defender', defenderRoutes);
  app.use('/api/settings', settingsRoutes);
  app.use('/api/notifications', notificationRoutes);
  app.use('/api', securitySuiteRoutes);

  // Serve built frontend whenever frontend/dist exists (for Desktop & LAN access)
  const frontendDist =
    process.env.FRONTEND_DIST_PATH ||
    path.resolve(process.cwd(), '..', 'frontend', 'dist');
  if (fs.existsSync(path.join(frontendDist, 'index.html'))) {
    app.use(express.static(frontendDist));
    app.get('*', (req, res, next) => {
      if (req.path.startsWith('/api') || req.path.startsWith('/socket.io')) {
        next();
        return;
      }
      res.sendFile(path.join(frontendDist, 'index.html'));
    });
  }

  app.use((_req, _res, next) => {
    next(new NotFoundError('API endpoint not found'));
  });

  app.use(errorHandler);

  return app;
}
