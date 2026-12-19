import React, { useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Play, Plus, Radio, ShieldAlert, Square, Trash2 } from 'lucide-react';
import { api } from '@/services/api';
import { useSecurityStore } from '@/stores/securityStore';
import { MonitoringEventRecord } from '@/types';
import { Button } from '@/components/common/Button';
import { Card, CardHeader } from '@/components/common/Card';
import { SeverityBadge } from '@/components/common/SeverityBadge';
import { formatDateTime } from '@/utils/format';

export const RealTimeProtection: React.FC = () => {
  const queryClient = useQueryClient();
  const [newFolder, setNewFolder] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [simResult, setSimResult] = useState<string | null>(null);
  const { liveEvents, setRealTimeActive } = useSecurityStore();

  const statusQuery = useQuery({
    queryKey: ['monitoring-status'],
    queryFn: async () => (await api.get('/monitoring/status')).data.data,
  });

  const eventsQuery = useQuery<MonitoringEventRecord[]>({
    queryKey: ['monitoring-events'],
    queryFn: async () => (await api.get('/monitoring/events')).data.data,
  });

  const isRunning = Boolean(statusQuery.data?.running);
  const folders: Array<{ id: string; path: string; enabled: boolean }> =
    statusQuery.data?.configuredFolders || [];

  const handleToggle = async () => {
    setError(null);
    try {
      if (isRunning) {
        await api.post('/monitoring/stop');
        setRealTimeActive(false);
      } else {
        await api.post('/monitoring/start');
        setRealTimeActive(true);
      }
      await queryClient.invalidateQueries({ queryKey: ['monitoring-status'] });
    } catch (err: unknown) {
      setError(
        (err as { response?: { data?: { error?: { message?: string } } } })?.response?.data?.error
          ?.message || 'Failed to update monitoring state.'
      );
    }
  };

  const handleAddFolder = async () => {
    setError(null);
    if (!newFolder.trim()) return;
    try {
      await api.post('/monitoring/folders', { path: newFolder.trim() });
      setNewFolder('');
      await queryClient.invalidateQueries({ queryKey: ['monitoring-status'] });
    } catch (err: unknown) {
      setError(
        (err as { response?: { data?: { error?: { message?: string } } } })?.response?.data?.error
          ?.message || 'Could not add folder.'
      );
    }
  };

  const handleRemoveFolder = async (id: string) => {
    await api.delete(`/monitoring/folders/${id}`);
    await queryClient.invalidateQueries({ queryKey: ['monitoring-status'] });
  };

  const handleRansomwareSim = async () => {
    setSimResult(null);
    try {
      const res = await api.post('/monitoring/ransomware-test');
      const d = res.data.data;
      setSimResult(
        `Safe simulation completed in ${d.testDirectory} (cleanedUp=${d.cleanedUp}): Alert triggered=${d.alert.triggered}, Severity=${d.alert.severity}.`
      );
      await queryClient.invalidateQueries({ queryKey: ['monitoring-events'] });
    } catch {
      setSimResult('Simulation failed.');
    }
  };

  const combinedEvents = [...liveEvents, ...(eventsQuery.data || [])].slice(0, 50);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-[#0F172A]">Real-Time Folder Protection</h1>
          <p className="text-sm text-[#475569]">
            User-space filesystem monitoring (Chokidar) with ransomware early-warning heuristics.
          </p>
        </div>

        <Button variant={isRunning ? 'danger' : 'primary'} onClick={handleToggle}>
          {isRunning ? (
            <>
              <Square className="h-4 w-4" />
              Stop Protection
            </>
          ) : (
            <>
              <Play className="h-4 w-4" />
              Start Protection
            </>
          )}
        </Button>
      </div>

      {error && (
        <div className="rounded-xl border border-[#FCA5A5] bg-[#FEE2E2] p-3 text-xs text-[#B91C1C]">
          {error}
        </div>
      )}

      <div className="rounded-xl border border-[#E2E8F0] bg-white p-4 text-xs text-[#475569]">
        <strong className="text-[#0F172A]">Technical Transparency:</strong>{' '}
        {statusQuery.data?.limitationNote ||
          'User-space monitoring observes file creation, modification, and deletion in selected folders. It does not claim kernel-level pre-execution blocking.'}
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader
            title="Monitored Folders"
            subtitle="Add or remove directories watched by KunalShield"
          />
          <div className="flex flex-col gap-2 sm:flex-row">
            <input
              type="text"
              value={newFolder}
              onChange={(e) => setNewFolder(e.target.value)}
              placeholder="C:\Users\kunal\Downloads"
              className="flex-1 rounded-xl border border-[#CBD5E1] bg-[#F8FAFC] px-3 py-2 font-mono text-xs text-[#0F172A] focus:border-[#10B981] focus:outline-none"
            />
            <Button variant="secondary" size="sm" onClick={handleAddFolder}>
              <Plus className="h-4 w-4" />
              Add
            </Button>
          </div>

          <div className="mt-4 space-y-2">
            {folders.map((f) => (
              <div
                key={f.id}
                className="flex items-center justify-between rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] px-3 py-2 text-xs"
              >
                <div className="flex items-center gap-2 truncate">
                  <Radio
                    className={`h-3.5 w-3.5 shrink-0 ${
                      isRunning && f.enabled ? 'text-[#10B981]' : 'text-[#94A3B8]'
                    }`}
                  />
                  <span className="truncate font-mono text-[#0F172A]">{f.path}</span>
                </div>
                <button
                  type="button"
                  onClick={() => handleRemoveFolder(f.id)}
                  className="text-[#64748B] hover:text-[#DC2626]"
                >
                  <Trash2 className="h-4 w-4" />
                </button>
              </div>
            ))}
          </div>
        </Card>

        <Card>
          <CardHeader
            title="Ransomware Early-Warning Simulator"
            subtitle="Safely verify burst modification & mass-rename heuristics using harmless dummy files"
          />
          <p className="text-xs text-[#475569]">
            Creates 20 temporary dummy text files in an isolated OS temp folder, simulates rapid{' '}
            <code>.locked</code> renames, verifies alert generation, and deletes the temp folder.
          </p>
          <div className="mt-4">
            <Button variant="secondary" size="sm" onClick={handleRansomwareSim}>
              <ShieldAlert className="h-4 w-4 text-[#D97706]" />
              Run Safe Simulation Test
            </Button>
          </div>
          {simResult && (
            <div className="mt-3 rounded-xl border border-[#C7D2FE] bg-[#EEF2FF] p-3 text-xs text-[#4338CA]">
              {simResult}
            </div>
          )}
        </Card>
      </div>

      <Card>
        <CardHeader title="Recent Filesystem & Protection Events" />
        <div className="max-h-96 space-y-2 overflow-y-auto">
          {combinedEvents.length === 0 ? (
            <p className="py-6 text-center text-xs text-[#64748B]">
              No filesystem events recorded yet.
            </p>
          ) : (
            combinedEvents.map((ev, i) => (
              <div
                key={ev._id || i}
                className="flex items-start justify-between gap-3 rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] p-3 text-xs"
              >
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <span className="rounded bg-[#EEF2FF] px-1.5 py-0.5 font-mono text-[10px] text-[#4F46E5]">
                      {ev.eventType}
                    </span>
                    <span className="truncate font-mono text-[#0F172A]">{ev.filePath}</span>
                  </div>
                  <p className="mt-1 text-[#475569]">{ev.description}</p>
                </div>
                <div className="shrink-0 text-right">
                  <SeverityBadge severity={ev.severity} />
                  <div className="mt-1 text-[10px] text-[#64748B]">
                    {formatDateTime(ev.timestamp)}
                  </div>
                </div>
              </div>
            ))
          )}
        </div>
      </Card>
    </div>
  );
};
