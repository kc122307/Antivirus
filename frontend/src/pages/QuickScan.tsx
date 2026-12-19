import React, { useEffect, useState } from 'react';
import { Zap } from 'lucide-react';
import { scanService } from '@/services/scanService';
import { getSocket } from '@/services/socketService';
import { useSecurityStore } from '@/stores/securityStore';
import { Button } from '@/components/common/Button';
import { Card, CardHeader } from '@/components/common/Card';
import { LiveScanView } from '@/components/scanner/LiveScanView';

export const QuickScan: React.FC = () => {
  const [scanId, setScanId] = useState<string | null>(null);
  const [paths, setPaths] = useState<string[]>([]);
  const [isRunning, setIsRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const clearScannedFiles = useSecurityStore((s) => s.clearScannedFiles);

  useEffect(() => {
    const sock = getSocket();
    if (!sock) return;
    const onDone = (data: { scanId: string }) => {
      if (data.scanId === scanId) setIsRunning(false);
    };
    sock.on('scan:completed', onDone);
    sock.on('scan:cancelled', onDone);
    return () => {
      sock.off('scan:completed', onDone);
      sock.off('scan:cancelled', onDone);
    };
  }, [scanId]);

  const handleStart = async () => {
    setError(null);
    clearScannedFiles();
    try {
      const res = await scanService.startQuickScan();
      setScanId(res.scanId);
      setPaths(res.targetPaths);
      setIsRunning(true);
    } catch (err: unknown) {
      setError(
        (err as { response?: { data?: { error?: { message?: string } } } })?.response?.data?.error
          ?.message || 'Failed to start quick scan.'
      );
    }
  };

  const handleCancel = async () => {
    if (!scanId) return;
    await scanService.cancelScan(scanId);
    setIsRunning(false);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-[#0F172A]">Quick Scan</h1>
          <p className="text-sm text-[#475569]">
            Scans high-risk user locations: Downloads, Desktop, Temp, and Startup folders.
          </p>
        </div>
        <Button onClick={handleStart} disabled={isRunning}>
          <Zap className="h-4 w-4" />
          {isRunning ? 'Quick Scan Running...' : 'Start Quick Scan'}
        </Button>
      </div>

      {error && (
        <div className="rounded-xl border border-[#FCA5A5] bg-[#FEE2E2] p-3 text-xs text-[#B91C1C]">
          {error}
        </div>
      )}

      <Card>
        <CardHeader
          title="Multi-Layer Analysis Pipeline"
          subtitle="Every accessible file is inspected without ever executing it"
        />
        <div className="grid grid-cols-1 gap-3 text-xs text-[#475569] sm:grid-cols-4">
          <div className="rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] p-3">
            <div className="font-semibold text-[#0F172A]">1. SHA-256 &amp; Magic Bytes</div>
            <p className="mt-1">Streaming hash calculation and extension-spoofing verification.</p>
          </div>
          <div className="rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] p-3">
            <div className="font-semibold text-[#0F172A]">2. YARA Signatures</div>
            <p className="mt-1">Pattern matching against categorized malware &amp; script rules.</p>
          </div>
          <div className="rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] p-3">
            <div className="font-semibold text-[#0F172A]">3. Windows PE Inspection</div>
            <p className="mt-1">Section entropy, RWX permissions, imports, and Authenticode check.</p>
          </div>
          <div className="rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] p-3">
            <div className="font-semibold text-[#0F172A]">4. Local AI (ONNX)</div>
            <p className="mt-1">EMBER-inspired static feature scoring locally on-device.</p>
          </div>
        </div>
      </Card>

      <LiveScanView
        scanId={scanId}
        scanMode="Quick Scan"
        selectedPaths={paths}
        isRunning={isRunning}
        onCancel={handleCancel}
      />
    </div>
  );
};
