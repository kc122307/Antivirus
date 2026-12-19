import dotenv from 'dotenv';
import path from 'path';

dotenv.config({ path: path.resolve(process.cwd(), '.env') });

export interface EnvConfig {
  port: number;
  nodeEnv: string;
  sqliteDbPath: string;
  jwtSecret: string;
  jwtExpiresIn: string;
  clientUrl: string;
  agentSecret: string;
  agentId: string;
  backendUrl: string;
  allowRegistration: boolean;
  maxScanFileSizeMb: number;
}

export const env: EnvConfig = {
  port: parseInt(process.env.PORT || '5000', 10),
  nodeEnv: process.env.NODE_ENV || 'development',
  sqliteDbPath: process.env.SQLITE_DB_PATH || path.resolve(process.cwd(), 'data', 'kunalshield.db'),
  jwtSecret: process.env.JWT_SECRET || 'dev-only-insecure-secret-change-in-env',
  jwtExpiresIn: process.env.JWT_EXPIRES_IN || '7d',
  clientUrl: process.env.CLIENT_URL || 'http://localhost:5173',
  agentSecret: process.env.AGENT_SECRET || 'dev-agent-secret-change-in-env',
  agentId: process.env.AGENT_ID || 'local-windows-agent-1',
  backendUrl: process.env.BACKEND_URL || 'http://localhost:5000',
  allowRegistration: process.env.ALLOW_REGISTRATION !== 'false',
  maxScanFileSizeMb: parseInt(process.env.MAX_SCAN_FILE_SIZE_MB || '100', 10),
};
