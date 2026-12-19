import React from 'react';
import { useQuery } from '@tanstack/react-query';
import { Activity, RefreshCw } from 'lucide-react';
import { api } from '@/services/api';
import { Button } from '@/components/common/Button';
import { Card, CardHeader } from '@/components/common/Card';
import { SeverityBadge } from '@/components/common/SeverityBadge';

export const ActivityMonitor: React.FC = () => {
  const query = useQuery({
    queryKey: ['system-activity'],
    queryFn: async () => (await api.get('/monitoring/activity')).data.data,
  });

  const data = query.data;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-[#0F172A]">Activity Monitor</h1>
          <p className="text-sm text-[#475569]">
            Inspect running Windows processes, parent-child relationships, and startup entries.
          </p>
        </div>

        <Button variant="secondary" onClick={() => query.refetch()} disabled={query.isFetching}>
          <RefreshCw className={`h-4 w-4 ${query.isFetching ? 'animate-spin' : ''}`} />
          Refresh Snapshot
        </Button>
      </div>

      {data?.notes && (
        <div className="rounded-xl border border-[#E2E8F0] bg-white p-4 text-xs text-[#475569]">
          {data.notes.map((n: string, i: number) => (
            <p key={i}>• {n}</p>
          ))}
        </div>
      )}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader
            title={`Suspicious Process Indicators (${data?.suspiciousProcesses?.length ?? 0})`}
            subtitle="Processes running from Temp/Public paths or unusual Office-to-script chains"
          />
          {!data?.suspiciousProcesses?.length ? (
            <div className="flex items-center gap-2 py-6 text-xs font-medium text-[#059669]">
              <Activity className="h-4 w-4" />
              No suspicious process indicators detected in current snapshot.
            </div>
          ) : (
            <div className="space-y-2">
              {data.suspiciousProcesses.map((p: {
                pid: number;
                name: string;
                executablePath: string | null;
                severity: string;
                suspiciousIndicators: string[];
              }) => (
                <div
                  key={p.pid}
                  className="rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] p-3 text-xs"
                >
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-[#0F172A]">
                      {p.name} (PID {p.pid})
                    </span>
                    <SeverityBadge severity={p.severity} />
                  </div>
                  <div className="mt-1 truncate font-mono text-[11px] text-[#64748B]">
                    {p.executablePath || 'Path restricted'}
                  </div>
                  <ul className="mt-1.5 list-inside list-disc text-[#B45309]">
                    {p.suspiciousIndicators.map((ind, idx) => (
                      <li key={idx}>{ind}</li>
                    ))}
                  </ul>
                </div>
              ))}
            </div>
          )}
        </Card>

        <Card>
          <CardHeader
            title={`Windows Startup Entries (${data?.startupEntries?.length ?? 0})`}
            subtitle="HKCU / HKLM Run registry entries"
          />
          <div className="max-h-80 space-y-2 overflow-y-auto">
            {!data?.startupEntries?.length ? (
              <p className="py-6 text-xs text-[#64748B]">No startup entries returned.</p>
            ) : (
              data.startupEntries.map((s: {
                location: string;
                name: string;
                command: string;
                suspicious: boolean;
                reason?: string;
              }, idx: number) => (
                <div
                  key={`${s.name}-${idx}`}
                  className="rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] p-3 text-xs"
                >
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-[#0F172A]">{s.name}</span>
                    <SeverityBadge severity={s.suspicious ? 'medium' : 'clean'} />
                  </div>
                  <div className="mt-1 truncate font-mono text-[11px] text-[#64748B]">
                    {s.command}
                  </div>
                  {s.reason && <div className="mt-1 text-[#B45309]">{s.reason}</div>}
                </div>
              ))
            )}
          </div>
        </Card>
      </div>
    </div>
  );
};
