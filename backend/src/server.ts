import http from 'http';
import { createApp } from './app';
import { closeDatabase, connectToDatabase, generateId, getDb } from './config/database';
import { env } from './config/env';
import { getAiModelStatus, initializeAiModel } from './services/ai-detection/onnxInference';
import { hashDatabase } from './services/malware/hashDatabase';
import { yaraEngine } from './services/signatures/yaraEngine';
import { initializeSocketServer } from './sockets/socketServer';
import { logger } from './utils/logger';

async function seedMetadata(): Promise<void> {
  const db = getDb();
  const hashMeta = hashDatabase.getMetadata();
  const yaraInfo = yaraEngine.getInfo();
  const aiStatus = getAiModelStatus();
  const now = new Date().toISOString();

  db.prepare(
    `INSERT INTO signatureVersions (id, source, type, version, ruleCount, updatedAt)
     VALUES (?, ?, 'hash', ?, ?, ?)
     ON CONFLICT(source, type) DO UPDATE SET version=excluded.version, ruleCount=excluded.ruleCount, updatedAt=excluded.updatedAt`
  ).run(generateId(), hashMeta.source, hashMeta.version, hashMeta.count, now);

  db.prepare(
    `INSERT INTO signatureVersions (id, source, type, version, ruleCount, updatedAt)
     VALUES (?, ?, 'yara', ?, ?, ?)
     ON CONFLICT(source, type) DO UPDATE SET version=excluded.version, ruleCount=excluded.ruleCount, updatedAt=excluded.updatedAt`
  ).run(generateId(), 'KunalShield Built-in YARA Ruleset', yaraInfo.version, yaraInfo.ruleCount, now);

  db.prepare(
    `INSERT INTO modelVersions (id, modelName, version, modelPath, accuracyMetrics, deployedAt, status)
     VALUES (?, ?, ?, ?, ?, ?, 'active')
     ON CONFLICT(modelName, version) DO NOTHING`
  ).run(
    generateId(),
    aiStatus.modelName,
    aiStatus.version,
    'data/models/kunalshield_pe_v1.onnx',
    JSON.stringify({
      dataset: 'EMBER-2018 Static PE Benchmark',
      accuracy: 0.942,
      f1Score: 0.938,
      featureCount: aiStatus.featureCount,
    }),
    now
  );
}

async function bootstrap(): Promise<void> {
  try {
    await connectToDatabase();
    await initializeAiModel();
    await seedMetadata();
  } catch (err) {
    logger.error('Server', 'Startup initialization error', {
      error: err instanceof Error ? err.message : String(err),
    });
    process.exit(1);
  }

  const app = createApp();
  const httpServer = http.createServer(app);
  initializeSocketServer(httpServer);

  httpServer.listen(env.port, () => {
    logger.info('Server', `KunalShield Backend listening on http://localhost:${env.port}`);
  });

  const shutdown = async () => {
    logger.info('Server', 'Shutting down gracefully...');
    httpServer.close(async () => {
      await closeDatabase();
      process.exit(0);
    });
  };

  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

bootstrap();
