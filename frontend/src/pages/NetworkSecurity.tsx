import React from 'react';
import { useQuery } from '@tanstack/react-query';
import { Network, RefreshCw, ShieldCheck } from 'lucide-react';
import { api } from '@/services/api';
import { Button } from '@/components/common/Button';
import { Card, CardHeader } from '@/components/common/Card';

export const NetworkSecurity: React.FC = () => {
  const query = useQuery({
    queryKey: ['network-overview'],
    queryFn: async () => (await api.get('/network/overview')).data.data,
  });

  const data = query.data as
    | {
        firewallProfiles: Array<{
          name: string;
          enabled: boolean;
          defaultInboundAction: string;
          defaultOutboundAction: string;
        }>;
        listeningPorts: Array<{
          localAddress: string;
          localPort: number;
          processName: string;
          owningProcessPid: number;
        }>;
        establishedConnections: Array<{
          localPort: number;
          remoteAddress: string;
          remotePort: number;
          processName: string;
        }>;
        notes: string[];
      }
    | undefined;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-[#0F172A] dark:text-[#F8FAFC]">
            Network &amp; Firewall Security
          </h1>
          <p className="text-sm text-[#475569] dark:text-[#94A3B8]">
            Read-only Windows Firewall profile status, listening ports, and active TCP connections.
          </p>
        </div>

        <Button variant="secondary" onClick={() => query.refetch()} disabled={query.isFetching}>
          <RefreshCw className={`h-4 w-4 ${query.isFetching ? 'animate-spin' : ''}`} />
          Refresh Snapshot
        </Button>
      </div>

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
        {(data?.firewallProfiles || []).map((fw) => (
          <Card key={fw.name}>
            <div className="flex items-center justify-between">
              <span className="text-sm font-semibold text-[#0F172A] dark:text-[#F8FAFC]">
                {fw.name} Profile
              </span>
              <ShieldCheck
                className={`h-5 w-5 ${
                  fw.enabled ? 'text-[#10B981] dark:text-[#22C55E]' : 'text-[#EF4444]'
                }`}
              />
            </div>
            <div className="mt-2 text-xs text-[#475569] dark:text-[#94A3B8]">
              Status: <strong>{fw.enabled ? 'Enabled' : 'Disabled'}</strong>
            </div>
            <div className="mt-1 text-[11px] text-[#64748B] dark:text-[#94A3B8]">
              Inbound: {fw.defaultInboundAction} • Outbound: {fw.defaultOutboundAction}
            </div>
          </Card>
        ))}
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader
            title={`Listening Ports (${data?.listeningPorts?.length ?? 0})`}
            subtitle="Local services accepting connections"
          />
          <div className="max-h-72 overflow-x-auto overflow-y-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-[#E2E8F0] text-[#64748B] dark:border-[#263449] dark:text-[#94A3B8]">
                <tr>
                  <th className="py-2 pr-3">Process</th>
                  <th className="py-2 pr-3">Address</th>
                  <th className="py-2">Port</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#E2E8F0] dark:divide-[#263449]/60">
                {(data?.listeningPorts || []).slice(0, 40).map((p, idx) => (
                  <tr key={idx}>
                    <td className="py-2 pr-3 font-medium text-[#0F172A] dark:text-[#F8FAFC]">
                      {p.processName}
                    </td>
                    <td className="py-2 pr-3 font-mono text-[#64748B] dark:text-[#94A3B8]">
                      {p.localAddress}
                    </td>
                    <td className="py-2 font-mono text-[#059669] dark:text-[#38BDF8]">
                      {p.localPort}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>

        <Card>
          <CardHeader
            title={`Established Connections (${data?.establishedConnections?.length ?? 0})`}
            subtitle="Active outbound/inbound TCP sessions"
          />
          <div className="max-h-72 overflow-x-auto overflow-y-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-[#E2E8F0] text-[#64748B] dark:border-[#263449] dark:text-[#94A3B8]">
                <tr>
                  <th className="py-2 pr-3">Process</th>
                  <th className="py-2 pr-3">Remote</th>
                  <th className="py-2">Port</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#E2E8F0] dark:divide-[#263449]/60">
                {(data?.establishedConnections || []).slice(0, 40).map((c, idx) => (
                  <tr key={idx}>
                    <td className="py-2 pr-3 font-medium text-[#0F172A] dark:text-[#F8FAFC]">
                      <span className="inline-flex items-center gap-1.5">
                        <Network className="h-3.5 w-3.5 text-[#6366F1] dark:text-[#38BDF8]" />
                        {c.processName}
                      </span>
                    </td>
                    <td className="py-2 pr-3 font-mono text-[#64748B] dark:text-[#94A3B8]">
                      {c.remoteAddress}
                    </td>
                    <td className="py-2 font-mono text-[#0F172A] dark:text-[#F8FAFC]">
                      {c.remotePort}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      </div>
    </div>
  );
};
