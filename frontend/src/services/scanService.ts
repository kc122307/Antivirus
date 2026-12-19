import { api } from './api';
import { ScanRecord } from '@/types';

export const scanService = {
  async startQuickScan(extraPaths?: string[]): Promise<{ scanId: string; targetPaths: string[] }> {
    const res = await api.post('/scans/quick', { extraPaths });
    return res.data.data;
  },

  async startFullScan(targetPaths: string[]): Promise<{ scanId: string; targetPaths: string[] }> {
    const res = await api.post('/scans/full', { targetPaths });
    return res.data.data;
  },

  async startCustomScan(targetPaths: string[]): Promise<{ scanId: string; targetPaths: string[] }> {
    const res = await api.post('/scans/custom', { targetPaths });
    return res.data.data;
  },

  async listScans(): Promise<ScanRecord[]> {
    const res = await api.get('/scans');
    return res.data.data;
  },

  async getScanDetails(id: string): Promise<{ scan: ScanRecord; results: unknown[] }> {
    const res = await api.get(`/scans/${id}`);
    return res.data.data;
  },

  async cancelScan(id: string): Promise<void> {
    await api.post(`/scans/${id}/cancel`);
  },

  async browseFolders(dirPath?: string): Promise<{
    currentPath: string;
    parentPath: string | null;
    quickLocations: Array<{ name: string; path: string }>;
    folders: Array<{ name: string; path: string }>;
  }> {
    const res = await api.get('/scans/browse', {
      params: dirPath ? { path: dirPath } : undefined,
    });
    return res.data.data;
  },

  async pickLocalFolder(): Promise<{ cancelled: boolean; paths?: string[]; path: string | null }> {
    const res = await api.post('/scans/pick-folder', {}, { timeout: 125000 });
    return res.data.data;
  },
};
