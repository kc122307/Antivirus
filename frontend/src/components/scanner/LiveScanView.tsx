import React from 'react';
import { FileCheck, Loader2, ShieldAlert, XCircle } from 'lucide-react';
import { Button } from '@/components/common/Button';
import { Card, CardHeader } from '@/components/common/Card';
import { SeverityBadge } from '@/components/common/SeverityBadge';
import { useSecurityStore } from '@/stores/securityStore';
import { formatDuration } from '@/utils/format';

export const LiveScanView: React.FC<{
  scanId: string | null;
  scanMode: string;
  selectedPaths: string[];
  isRunning: boolean;
  onCancel: () => void;
}> = ({ scanId, scanMode, selectedPaths, isRunning, onCancel }) => {
  const { activeScanProgress, liveScannedFiles } = useSecurityStore();

  if (!scanId && !activeScanProgress) return null;

  const pct = activeScanProgress?.percentage ?? 0;

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader
          title={`Live ${scanMode} Progress`}
          subtitle={selectedPaths.join(' | ')}
          action={
            isRunning ? (
              <Button variant="danger" size="sm" onClick={onCancel}>
                <XCircle className="h-4 w-4" />
                Cancel Scan
              </Button>
            ) : null
          }
        />

        <div className="space-y-4">
          <div>
            <div className="mb-1.5 flex items-center justify-between text-xs">
              <span className="inline-flex items-center gap-1.5 text-[#64748B]">
                {isRunning && <Loader2 className="h-3.5 w-3.5 animate-spin text-[#10B981]" />}
                {isRunning
                  ? activeScanProgress?.totalFiles === 0
                    ? 'Discovering files...'
                    : 'Scanning files...'
                  : 'Scan finished'}
              </span>
              <span className="font-semibold text-[#059669]">{pct}%</span>
            </div>
            <div className="h-2.5 w-full overflow-hidden rounded-full bg-[#E2E8F0]">
              <div
                className="h-full rounded-full bg-[#10B981] transition-all duration-300"
                style={{ width: `${pct}%` }}
              />
            </div>
          </div>

          <div className="grid grid-cols-2 gap-3 sm:grid-cols-5">
            <div className="rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] p-3">
              <div className="text-[11px] text-[#64748B]">Files Processed</div>
              <div className="mt-1 text-lg font-bold text-[#0F172A]">
                {activeScanProgress?.scannedFiles ?? 0} / {activeScanProgress?.totalFiles ?? 0}
              </div>
            </div>
            <div className="rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] p-3">
              <div className="text-[11px] text-[#64748B]">Suspicious</div>
              <div className="mt-1 text-lg font-bold text-[#D97706]">
                {activeScanProgress?.suspiciousFiles ?? 0}
              </div>
            </div>
            <div className="rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] p-3">
              <div className="text-[11px] text-[#64748B]">Threats</div>
              <div className="mt-1 text-lg font-bold text-[#DC2626]">
                {activeScanProgress?.threatsDetected ?? 0}
              </div>
            </div>
            <div className="rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] p-3">
              <div className="text-[11px] text-[#64748B]">Unreadable</div>
              <div className="mt-1 text-lg font-bold text-[#64748B]">
                {activeScanProgress?.unreadableFiles ?? 0}
              </div>
            </div>
            <div className="rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] p-3">
              <div className="text-[11px] text-[#64748B]">Elapsed</div>
              <div className="mt-1 text-lg font-bold text-[#0F172A]">
                {formatDuration(activeScanProgress?.elapsedMs)}
              </div>
            </div>
          </div>

          {activeScanProgress?.currentFile && (
            <div className="truncate rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] px-3 py-2 font-mono text-xs text-[#475569]">
              Current: {activeScanProgress.currentFile}
            </div>
          )}
        </div>
      </Card>

      {liveScannedFiles.length > 0 && (
        <Card>
          <CardHeader title="Recent Analyzed Files" subtitle="Real-time SHA-256 & static pipeline output" />
          <div className="max-h-72 overflow-x-auto overflow-y-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-[#E2E8F0] text-[#64748B]">
                <tr>
                  <th className="py-2 pr-3">File</th>
                  <th className="py-2 pr-3">SHA-256</th>
                  <th className="py-2 pr-3">Risk Score</th>
                  <th className="py-2">Severity</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#E2E8F0]">
                {liveScannedFiles.map((f, i) => (
                  <tr key={`${f.sha256}-${i}`}>
                    <td className="max-w-xs truncate py-2 pr-3 font-medium text-[#0F172A]" title={f.filePath}>
                      <span className="inline-flex items-center gap-1.5">
                        {f.severity === 'clean' ? (
                          <FileCheck className="h-3.5 w-3.5 text-[#10B981]" />
                        ) : (
                          <ShieldAlert className="h-3.5 w-3.5 text-[#D97706]" />
                        )}
                        {f.fileName}
                      </span>
                    </td>
                    <td className="py-2 pr-3 font-mono text-[11px] text-[#64748B]">
                      {f.sha256.slice(0, 16)}...
                    </td>
                    <td className="py-2 pr-3 text-[#0F172A]">{f.riskScore}/100</td>
                    <td className="py-2">
                      <SeverityBadge severity={f.severity} />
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
