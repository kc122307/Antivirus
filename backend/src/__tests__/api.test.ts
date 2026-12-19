import fs from 'fs';
import os from 'os';
import path from 'path';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createApp } from '../app';
import { closeDatabase, connectToDatabase } from '../config/database';
import { signAuthToken } from '../middleware/auth';

const app = createApp();

beforeAll(async () => {
  await connectToDatabase(':memory:');
});

afterAll(async () => {
  await closeDatabase();
});

describe('Backend API, Auth & SQLite Integration', () => {
  it('returns health check status with SQLite connected', async () => {
    const res = await request(app).get('/api/health');
    expect(res.status).toBe(200);
    expect(res.body.success).toBe(true);
    expect(res.body.service).toBe('KunalShield API');
    expect(res.body.databaseConnected).toBe(true);
  });

  it('rejects unauthenticated requests to protected routes', async () => {
    const res = await request(app).get('/api/dashboard/overview');
    expect(res.status).toBe(401);
    expect(res.body.success).toBe(false);
  });

  it('validates registration payload with Zod before hitting DB', async () => {
    const res = await request(app).post('/api/auth/register').send({
      name: 'K',
      email: 'not-an-email',
      password: '123',
    });
    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('VALIDATION_ERROR');
  });

  it('registers, logs in, and accesses dashboard overview in local SQLite', async () => {
    const reg = await request(app).post('/api/auth/register').send({
      name: 'Kunal',
      email: 'kunal@kunalshield.local',
      password: 'StrongPassword123!',
    });
    expect(reg.status).toBe(201);
    expect(reg.body.data.token).toBeTruthy();
    expect(reg.body.data.user.role).toBe('admin');

    const login = await request(app).post('/api/auth/login').send({
      email: 'kunal@kunalshield.local',
      password: 'StrongPassword123!',
    });
    expect(login.status).toBe(200);
    const token = login.body.data.token as string;

    const overview = await request(app)
      .get('/api/dashboard/overview')
      .set('Authorization', `Bearer ${token}`);
    expect(overview.status).toBe(200);
    expect(overview.body.data.securityStatus).toBe('protected');
    expect(overview.body.data.totalFilesScanned).toBe(0);
  });

  it('validates quarantine restore requires explicit confirmation', async () => {
    const token = signAuthToken({
      userId: '507f1f77bcf86cd799439011',
      email: 'test@kunalshield.local',
      role: 'admin',
    });

    const res = await request(app)
      .post('/api/quarantine/507f1f77bcf86cd799439011/restore')
      .set('Authorization', `Bearer ${token}`)
      .send({ confirmed: false });

    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('VALIDATION_ERROR');
  });

  it('executes live custom scan, detects threat, quarantines, verifies integrity, and restores', async () => {
    const login = await request(app).post('/api/auth/login').send({
      email: 'kunal@kunalshield.local',
      password: 'StrongPassword123!',
    });
    const token = login.body.data.token as string;

    const scanDir = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'kunalshield-e2e-'));
    const cleanPath = path.join(scanDir, 'readme.txt');
    const suspPath = path.join(scanDir, 'suspicious_script.ps1');

    try {
      await fs.promises.writeFile(cleanPath, 'Normal harmless text document.', 'utf8');
      await fs.promises.writeFile(
        suspPath,
        'powershell.exe -NoProfile -EncodedCommand SQBFAFgA -WindowStyle Hidden',
        'utf8'
      );

      const startRes = await request(app)
        .post('/api/scans/custom')
        .set('Authorization', `Bearer ${token}`)
        .send({ targetPaths: [scanDir] });
      expect(startRes.status).toBe(202);
      const scanId = startRes.body.data.scanId as string;

      // Wait for background scan to finish
      let status = 'running';
      for (let i = 0; i < 30; i++) {
        await new Promise((r) => setTimeout(r, 150));
        const detail = await request(app)
          .get(`/api/scans/${scanId}`)
          .set('Authorization', `Bearer ${token}`);
        status = detail.body.data.scan.status;
        if (status === 'completed') break;
      }
      expect(status).toBe('completed');

      const threatsRes = await request(app)
        .get('/api/threats')
        .set('Authorization', `Bearer ${token}`);
      expect(threatsRes.status).toBe(200);
      expect(threatsRes.body.data.length).toBeGreaterThanOrEqual(1);

      const threat = threatsRes.body.data.find(
        (t: { fileName: string }) => t.fileName === 'suspicious_script.ps1'
      );
      expect(threat).toBeDefined();

      // Quarantine the detected threat
      const qRes = await request(app)
        .post(`/api/threats/${threat._id}/quarantine`)
        .set('Authorization', `Bearer ${token}`);
      expect(qRes.status).toBe(201);
      expect(qRes.body.data.integrityVerified).toBe(true);
      expect(fs.existsSync(suspPath)).toBe(false);

      const quarantineId = qRes.body.data.quarantineId as string;

      // Verify Threat Investigation endpoint
      const invRes = await request(app)
        .get(`/api/threats/${threat._id}/investigation`)
        .set('Authorization', `Bearer ${token}`);
      expect(invRes.status).toBe(200);
      expect(invRes.body.data.threat._id).toBe(threat._id);
      expect(invRes.body.data.scanResult).not.toBeNull();

      // Verify live integrity
      const qDetail = await request(app)
        .get(`/api/quarantine/${quarantineId}`)
        .set('Authorization', `Bearer ${token}`);
      expect(qDetail.status).toBe(200);
      expect(qDetail.body.data.liveIntegrityVerified).toBe(true);

      // Restore with explicit confirmation
      const restoreRes = await request(app)
        .post(`/api/quarantine/${quarantineId}/restore`)
        .set('Authorization', `Bearer ${token}`)
        .send({ confirmed: true, rescanBeforeRestore: true });
      expect(restoreRes.status).toBe(200);
      expect(fs.existsSync(suspPath)).toBe(true);
    } finally {
      await fs.promises.rm(scanDir, { recursive: true, force: true });
    }
  });

  it('evaluates security recommendations, analyzes URLs, and shreds files safely', async () => {
    const login = await request(app).post('/api/auth/login').send({
      email: 'kunal@kunalshield.local',
      password: 'StrongPassword123!',
    });
    const token = login.body.data.token as string;

    const recRes = await request(app)
      .get('/api/recommendations')
      .set('Authorization', `Bearer ${token}`);
    expect(recRes.status).toBe(200);
    expect(typeof recRes.body.data.score).toBe('number');

    const urlRes = await request(app)
      .post('/api/web/analyze')
      .set('Authorization', `Bearer ${token}`)
      .send({ url: 'http://192.168.1.50/login-verify' });
    expect(urlRes.status).toBe(200);
    expect(['medium', 'high']).toContain(urlRes.body.data.severity);

    // Reject shredding Windows system path
    const blockedShred = await request(app)
      .post('/api/privacy/shred')
      .set('Authorization', `Bearer ${token}`)
      .send({ filePath: 'C:\\Windows\\System32\\notepad.exe', confirmed: true });
    expect(blockedShred.status).toBe(500);

    // Shred a harmless temp file
    const tempFile = path.join(os.tmpdir(), `kunalshield-shred-${Date.now()}.txt`);
    await fs.promises.writeFile(tempFile, 'Sensitive test data to shred', 'utf8');
    const shredRes = await request(app)
      .post('/api/privacy/shred')
      .set('Authorization', `Bearer ${token}`)
      .send({ filePath: tempFile, passes: 2, confirmed: true });
    expect(shredRes.status).toBe(200);
    expect(fs.existsSync(tempFile)).toBe(false);
  });
});
