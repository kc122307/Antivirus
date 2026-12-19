import React, { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Clock, Eye } from 'lucide-react';
import { scanService } from '@/services/scanService';
import { ScanRecord } from '@/types';
import { Button } from '@/components/common/Button';
import { Card, CardHeader } from '@/components/common/Card';
import { EmptyState } from '@/components/common/EmptyState';
import { SeverityBadge } from '@/components/common/SeverityBadge';
import { formatDateTime, formatDuration } from '@/utils/format';

export const ScanHistory: React.FC = () => {
  const [selectedScanId, setSelectedScanId] = useState<string | null>(null);

  const scansQuery = useQuery<ScanRecord[]>({
    queryKey: ['scans'],
    queryFn: () => scanService.listScans(),
  });

  const detailQuery = useQuery({
    queryKey: ['scan-detail', selectedScanId],
    queryFn: () => scanService.getScanDetails(selectedScanId!),
    enabled: Boolean(selectedScanId),
  });

  const scans = scansQuery.data || [];

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-[#0F172A]">Scan History</h1>
        <p className="text-sm text-[#475569]">
          Audit trail of previous scans and per-file static analysis results.
        </p>
      </div>

      {scans.length === 0 ? (
        <EmptyState
          icon={Clock}
          title="No scan history available"
          description="Completed, cancelled, and running scans will be recorded here."
        />
      ) : (
        <Card>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-[#E2E8F0] text-[#64748B]">
                <tr>
                  <th className="py-2.5 pr-4">Type</th>
                  <th className="py-2.5 pr-4">Started</th>
                  <th className="py-2.5 pr-4">Status</th>
                  <th className="py-2.5 pr-4">Files</th>
                  <th className="py-2.5 pr-4">Threats</th>
                  <th className="py-2.5 pr-4">Duration</th>
                  <th className="py-2.5 text-right">Report</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#E2E8F0]">
                {scans.map((s) => (
                  <tr key={s._id}>
                    <td className="py-3 pr-4 font-medium capitalize text-[#0F172A]">
                      {s.scanType} Scan
                    </td>
                    <td className="py-3 pr-4 text-[#64748B]">{formatDateTime(s.startedAt)}</td>
                    <td className="py-3 pr-4 font-medium capitalize text-[#4F46E5]">{s.status}</td>
                    <td className="py-3 pr-4 text-[#0F172A]">{s.scannedFiles}</td>
                    <td
                      className={`py-3 pr-4 font-semibold ${
                        s.threatsDetected > 0 ? 'text-[#DC2626]' : 'text-[#059669]'
                      }`}
                    >
                      {s.threatsDetected}
                    </td>
                    <td className="py-3 pr-4 text-[#64748B]">{formatDuration(s.duration)}</td>
                    <td className="py-3 text-right">
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={() => setSelectedScanId(s._id)}
                      >
                        <Eye className="h-3.5 w-3.5" />
                        Inspect
                      </Button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      )}

      {selectedScanId && detailQuery.data && (
        <Card>
          <CardHeader
            title="Scan Detailed Results"
            subtitle={`Showing up to 200 analyzed files for scan ${selectedScanId}`}
            action={
              <Button size="sm" variant="secondary" onClick={() => setSelectedScanId(null)}>
                Close
              </Button>
            }
          />
          <div className="max-h-80 overflow-x-auto overflow-y-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-[#E2E8F0] text-[#64748B]">
                <tr>
                  <th className="py-2 pr-3">File</th>
                  <th className="py-2 pr-3">Type</th>
                  <th className="py-2 pr-3">Risk</th>
                  <th className="py-2">Severity</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#E2E8F0]">
                {(detailQuery.data.results as Array<{
                  _id: string;
                  fileName: string;
                  fileType: string;
                  riskScore: number;
                  severity: string;
                }>).map((r) => (
                  <tr key={r._id}>
                    <td className="py-2 pr-3 text-[#0F172A]">{r.fileName}</td>
                    <td className="py-2 pr-3 text-[#64748B]">{r.fileType}</td>
                    <td className="py-2 pr-3 text-[#0F172A]">{r.riskScore}/100</td>
                    <td className="py-2">
                      <SeverityBadge severity={r.severity} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      )}
    </div>
  );
};
