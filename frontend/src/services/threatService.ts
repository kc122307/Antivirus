import { api } from './api';
import { QuarantineRecord, ThreatRecord } from '@/types';

export const threatService = {
  async listThreats(params?: {
    severity?: string;
    status?: string;
    detectionType?: string;
  }): Promise<ThreatRecord[]> {
    const res = await api.get('/threats', { params });
    return res.data.data;
  },

  async updateThreatStatus(id: string, status: string): Promise<ThreatRecord> {
    const res = await api.patch(`/threats/${id}/status`, { status });
    return res.data.data;
  },

  async quarantineThreat(id: string): Promise<{ quarantineId: string; sha256: string }> {
    const res = await api.post(`/threats/${id}/quarantine`);
    return res.data.data;
  },

  async listQuarantine(): Promise<QuarantineRecord[]> {
    const res = await api.get('/quarantine');
    return res.data.data;
  },

  async restoreQuarantine(id: string, rescanBeforeRestore = true): Promise<unknown> {
    const res = await api.post(`/quarantine/${id}/restore`, {
      confirmed: true,
      rescanBeforeRestore,
    });
    return res.data.data;
  },

  async deleteQuarantine(id: string): Promise<void> {
    await api.delete(`/quarantine/${id}`, {
      data: { confirmed: true },
    });
  },
};
