import fs from 'fs';
import os from 'os';
import path from 'path';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createApp } from '../app';
import { closeDatabase, connectToDatabase } from '../config/database';

const app = createApp();
let token = '';

beforeAll(async () => {
  await connectToDatabase(':memory:');
  const reg = await request(app).post('/api/auth/register').send({
    name: 'LiveTester',
    email: 'livetest@kunalshield.local',
    password: 'StrongPassword123!',
  });
  token = reg.body.data.token as string;
});

afterAll(async () => {
  await closeDatabase();
});

describe('Feature-by-Feature Live Verification', () => {
  it('1. Auth (/me) & Settings (GET/PATCH)', async () => {
    const me = await request(app).get('/api/auth/me').set('Authorization', `Bearer ${token}`);
    expect(me.status).toBe(200);
    expect(me.body.data.email).toBe('livetest@kunalshield.local');

    const getSet = await request(app).get('/api/settings').set('Authorization', `Bearer ${token}`);
    expect(getSet.status).toBe(200);
    expect(getSet.body.data.settings.scanPreferences.enableYara).toBe(true);

    const patchSet = await request(app)
      .patch('/api/settings')
      .set('Authorization', `Bearer ${token}`)
      .send({ scanPreferences: { maxFileSizeMb: 50 } });
    expect(patchSet.status).toBe(200);
    expect(patchSet.body.data.scanPreferences.maxFileSizeMb).toBe(50);
  });

  it('2. Dashboard Overview, Statistics & Recent Activity', async () => {
    const ov = await request(app)
      .get('/api/dashboard/overview')
      .set('Authorization', `Bearer ${token}`);
    expect(ov.status).toBe(200);

    const st = await request(app)
      .get('/api/dashboard/statistics')
      .set('Authorization', `Bearer ${token}`);
    expect(st.status).toBe(200);

    const rc = await request(app)
      .get('/api/dashboard/recent-activity')
      .set('Authorization', `Bearer ${token}`);
    expect(rc.status).toBe(200);
  });

  it('3. AI Intelligence, Model Info & YARA Signatures', async () => {
    const status = await request(app).get('/api/ai/status').set('Authorization', `Bearer ${token}`);
    expect(status.status).toBe(200);
    expect(status.body.data.featureCount).toBe(12);

    const info = await request(app).get('/api/ai/model-info').set('Authorization', `Bearer ${token}`);
    expect(info.status).toBe(200);

    const sigs = await request(app).get('/api/ai/signatures').set('Authorization', `Bearer ${token}`);
    expect(sigs.status).toBe(200);
    expect(sigs.body.data.yara.rules.length).toBeGreaterThanOrEqual(4);
  });

  it('4. Security Recommendations & Vulnerability Assessment', async () => {
    const rec = await request(app)
      .get('/api/recommendations')
      .set('Authorization', `Bearer ${token}`);
    expect(rec.status).toBe(200);
    expect(rec.body.data.score).toBeGreaterThanOrEqual(0);

    const vuln = await request(app)
      .get('/api/vulnerability/scan')
      .set('Authorization', `Bearer ${token}`);
    expect(vuln.status).toBe(200);
    expect(vuln.body.data.supported).toBe(true);
    expect(vuln.body.data.checks.length).toBeGreaterThanOrEqual(3);
  }, 20000);

  it('5. Network & Firewall Security Overview', async () => {
    const net = await request(app)
      .get('/api/network/overview')
      .set('Authorization', `Bearer ${token}`);
    expect(net.status).toBe(200);
    expect(net.body.data.supported).toBe(true);
    expect(net.body.data.firewallProfiles.length).toBeGreaterThanOrEqual(1);
  }, 20000);

  it('6. Windows Defender Status & History', async () => {
    const def = await request(app)
      .get('/api/defender/status')
      .set('Authorization', `Bearer ${token}`);
    expect(def.status).toBe(200);
    expect(def.body.data.platformSupported).toBe(true);

    const hist = await request(app)
      .get('/api/defender/history')
      .set('Authorization', `Bearer ${token}`);
    expect(hist.status).toBe(200);
  }, 20000);

  it('7. Monitoring Status, Activity Snapshot & Safe Ransomware Simulation', async () => {
    const mon = await request(app)
      .get('/api/monitoring/status')
      .set('Authorization', `Bearer ${token}`);
    expect(mon.status).toBe(200);

    const act = await request(app)
      .get('/api/monitoring/activity')
      .set('Authorization', `Bearer ${token}`);
    expect(act.status).toBe(200);
    expect(act.body.data.processes.length).toBeGreaterThan(0);

    const sim = await request(app)
      .post('/api/monitoring/ransomware-test')
      .set('Authorization', `Bearer ${token}`);
    expect(sim.status).toBe(200);
    expect(sim.body.data.alert.triggered).toBe(true);
    expect(sim.body.data.cleanedUp).toBe(true);
  });

  it('8. Web URL Analyzer & Notifications', async () => {
    const web = await request(app)
      .post('/api/web/analyze')
      .set('Authorization', `Bearer ${token}`)
      .send({ url: 'https://example.com' });
    expect(web.status).toBe(200);
    expect(web.body.data.severity).toBe('clean');

    const notif = await request(app)
      .get('/api/notifications')
      .set('Authorization', `Bearer ${token}`);
    expect(notif.status).toBe(200);

    const readAll = await request(app)
      .post('/api/notifications/read-all')
      .set('Authorization', `Bearer ${token}`);
    expect(readAll.status).toBe(200);
  });

  it('9. Scan Browse, Custom Scan, Threat Investigation, Quarantine & Permanent Delete', async () => {
    const browse = await request(app)
      .get('/api/scans/browse')
      .set('Authorization', `Bearer ${token}`);
    expect(browse.status).toBe(200);
    expect(browse.body.data.folders.length).toBeGreaterThan(0);

    const dir = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'kunalshield-live-'));
    const target = path.join(dir, 'bad_script.ps1');
    try {
      await fs.promises.writeFile(
        target,
        'powershell.exe -EncodedCommand SQBFAFgA -ExecutionPolicy Bypass -WindowStyle Hidden',
        'utf8'
      );

      const scan = await request(app)
        .post('/api/scans/custom')
        .set('Authorization', `Bearer ${token}`)
        .send({ targetPaths: [dir] });
      expect(scan.status).toBe(202);
      const scanId = scan.body.data.scanId as string;

      let status = 'running';
      for (let i = 0; i < 30; i++) {
        await new Promise((r) => setTimeout(r, 150));
        const d = await request(app)
          .get(`/api/scans/${scanId}`)
          .set('Authorization', `Bearer ${token}`);
        status = d.body.data.scan.status;
        if (status === 'completed') break;
      }
      expect(status).toBe('completed');

      const threats = await request(app)
        .get('/api/threats')
        .set('Authorization', `Bearer ${token}`);
      const t = threats.body.data.find((x: { fileName: string }) => x.fileName === 'bad_script.ps1');
      expect(t).toBeDefined();

      const q = await request(app)
        .post(`/api/threats/${t._id}/quarantine`)
        .set('Authorization', `Bearer ${token}`);
      expect(q.status).toBe(201);
      const qId = q.body.data.quarantineId as string;

      const del = await request(app)
        .delete(`/api/quarantine/${qId}`)
        .set('Authorization', `Bearer ${token}`)
        .send({ confirmed: true });
      expect(del.status).toBe(200);
    } finally {
      await fs.promises.rm(dir, { recursive: true, force: true });
    }
  });
});
