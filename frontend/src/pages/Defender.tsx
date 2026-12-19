import React, { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Loader2, ShieldCheck, Zap } from 'lucide-react';
import { api } from '@/services/api';
import { DefenderStatus } from '@/types';
import { Button } from '@/components/common/Button';
import { Card, CardHeader } from '@/components/common/Card';
import { formatDateTime } from '@/utils/format';

export const Defender: React.FC = () => {
  const [scanMsg, setScanMsg] = useState<string | null>(null);
  const [triggering, setTriggering] = useState(false);
  const [defenderScanning, setDefenderScanning] = useState(false);

  const statusQuery = useQuery<DefenderStatus>({
    queryKey: ['defender-status'],
    queryFn: async () => (await api.get('/defender/status')).data.data,
    refetchInterval: defenderScanning ? 5000 : false,
  });

  const historyQuery = useQuery({
    queryKey: ['defender-history'],
    queryFn: async () => (await api.get('/defender/history')).data.data,
    refetchInterval: defenderScanning ? 10000 : false,
  });

  const handleTrigger = async (scanType: 'QuickScan' | 'FullScan') => {
    setTriggering(true);
    setScanMsg(null);
    try {
      const res = await api.post('/defender/scan', { scanType });
      setScanMsg(res.data.data?.message || 'Defender scan requested.');
      if (res.data.data?.started) {
        setDefenderScanning(true);
      }
    } catch {
      setScanMsg('Failed to trigger Defender scan.');
    } finally {
      setTriggering(false);
    }
  };

  const d = statusQuery.data;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-[#0F172A]">Microsoft Defender Integration</h1>
          <p className="text-sm text-[#475569]">
            KunalShield operates alongside Microsoft Defender and never disables or alters its policies.
          </p>
        </div>

        <div className="flex gap-2">
          <Button
            size="sm"
            onClick={() => handleTrigger('QuickScan')}
            disabled={triggering || !d?.available}
          >
            <Zap className="h-4 w-4" />
            Defender Quick Scan
          </Button>
          <Button
            size="sm"
            variant="secondary"
            onClick={() => handleTrigger('FullScan')}
            disabled={triggering || !d?.available}
          >
            <ShieldCheck className="h-4 w-4" />
            Defender Full Scan
          </Button>
        </div>
      </div>

      {scanMsg && (
        <div className="flex items-center justify-between gap-3 rounded-xl border border-[#86EFAC] bg-[#DCFCE7] p-3 text-xs text-[#15803D]">
          <div className="flex items-center gap-2">
            {defenderScanning && <Loader2 className="h-4 w-4 animate-spin" />}
            <span>{scanMsg}</span>
          </div>
          {defenderScanning && (
            <button
              type="button"
              onClick={() => setDefenderScanning(false)}
              className="text-[11px] font-medium underline"
            >
              Dismiss
            </button>
          )}
        </div>
      )}

      {d?.limitations && d.limitations.length > 0 && (
        <div className="rounded-xl border border-[#FCD34D] bg-[#FEF3C7] p-4 text-xs text-[#92400E]">
          {d.limitations.map((l, idx) => (
            <p key={idx}>• {l}</p>
          ))}
        </div>
      )}

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3">
        <Card>
          <div className="text-xs text-[#64748B]">Antivirus Engine</div>
          <div className="mt-2 text-lg font-semibold text-[#0F172A]">
            {d?.antivirusEnabled ? 'Enabled' : d?.available ? 'Disabled' : 'Unavailable'}
          </div>
        </Card>
        <Card>
          <div className="text-xs text-[#64748B]">Real-Time Protection</div>
          <div className="mt-2 text-lg font-semibold text-[#0F172A]">
            {d?.realTimeProtectionEnabled ? 'Active' : d?.available ? 'Inactive' : 'Unavailable'}
          </div>
        </Card>
        <Card>
          <div className="text-xs text-[#64748B]">Controlled Folder Access</div>
          <div className="mt-2 text-lg font-semibold text-[#0F172A]">
            {d?.controlledFolderAccess || 'Unavailable'}
          </div>
        </Card>
      </div>

      <Card>
        <CardHeader title="Signature &amp; Scan Metadata" />
        <div className="grid grid-cols-1 gap-3 text-xs sm:grid-cols-2">
          <div>
            <span className="text-[#64748B]">Signature Version: </span>
            <span className="font-mono text-[#0F172A]">
              {d?.antivirusSignatureVersion || 'Unavailable'}
            </span>
          </div>
          <div>
            <span className="text-[#64748B]">Signatures Updated: </span>
            <span className="text-[#0F172A]">
              {d?.antivirusSignatureLastUpdated
                ? formatDateTime(d.antivirusSignatureLastUpdated)
                : 'Unavailable'}
            </span>
          </div>
          <div>
            <span className="text-[#64748B]">Last Quick Scan: </span>
            <span className="text-[#0F172A]">
              {d?.quickScanEndTime ? formatDateTime(d.quickScanEndTime) : 'Unavailable'}
            </span>
          </div>
          <div>
            <span className="text-[#64748B]">Last Full Scan: </span>
            <span className="text-[#0F172A]">
              {d?.fullScanEndTime ? formatDateTime(d.fullScanEndTime) : 'Unavailable'}
            </span>
          </div>
        </div>
      </Card>

      <Card>
        <CardHeader title="Defender Threat Detections" />
        {!historyQuery.data?.threats?.length ? (
          <p className="text-xs text-[#64748B]">
            {historyQuery.data?.note || 'No recent Microsoft Defender threat detections found.'}
          </p>
        ) : (
          <div className="space-y-2 text-xs">
            {historyQuery.data.threats.map((t: { threatId: string; threatName: string; initialDetectionTime: string }, i: number) => (
              <div
                key={`${t.threatId}-${i}`}
                className="flex items-center justify-between rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] p-3"
              >
                <span className="font-medium text-[#0F172A]">{t.threatName}</span>
                <span className="text-[#64748B]">{t.initialDetectionTime}</span>
              </div>
            ))}
          </div>
        )}
      </Card>
    </div>
  );
};
