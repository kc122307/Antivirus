import React, { useEffect, useState } from 'react';
import { HardDrive } from 'lucide-react';
import { scanService } from '@/services/scanService';
import { getSocket } from '@/services/socketService';
import { useSecurityStore } from '@/stores/securityStore';
import { Button } from '@/components/common/Button';
import { Card, CardHeader } from '@/components/common/Card';
import { LiveScanView } from '@/components/scanner/LiveScanView';

export const FullScan: React.FC = () => {
  const [pathsText, setPathsText] = useState('C:\\Users');
  const [scanId, setScanId] = useState<string | null>(null);
  const [activePaths, setActivePaths] = useState<string[]>([]);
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
    const targetPaths = pathsText
      .split('\n')
      .map((s) => s.trim())
      .filter(Boolean);

    if (targetPaths.length === 0) {
      setError('Enter at least one drive or root directory path.');
      return;
    }

    try {
      const res = await scanService.startFullScan(targetPaths);
      setScanId(res.scanId);
      setActivePaths(res.targetPaths);
      setIsRunning(true);
    } catch (err: unknown) {
      setError(
        (err as { response?: { data?: { error?: { message?: string } } } })?.response?.data?.error
          ?.message || 'Failed to start full scan.'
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
      <div>
        <h1 className="text-2xl font-bold text-[#0F172A]">Full System Scan</h1>
        <p className="text-sm text-[#475569]">
          Recursively scan accessible local storage locations with symlink protection and permission-error reporting.
        </p>
      </div>

      {error && (
        <div className="rounded-xl border border-[#FCA5A5] bg-[#FEE2E2] p-3 text-xs text-[#B91C1C]">
          {error}
        </div>
      )}

      <Card>
        <CardHeader
          title="Target Storage Locations"
          subtitle="Specify one absolute Windows path per line (e.g. C:\Users or D:\Projects)"
        />
        <textarea
          rows={3}
          value={pathsText}
          onChange={(e) => setPathsText(e.target.value)}
          disabled={isRunning}
          className="w-full rounded-xl border border-[#CBD5E1] bg-[#F8FAFC] p-3 font-mono text-xs text-[#0F172A] focus:border-[#10B981] focus:outline-none"
        />
        <div className="mt-4 flex justify-end">
          <Button onClick={handleStart} disabled={isRunning}>
            <HardDrive className="h-4 w-4" />
            {isRunning ? 'Full Scan Running...' : 'Start Full Scan'}
          </Button>
        </div>
      </Card>

      <LiveScanView
        scanId={scanId}
        scanMode="Full Scan"
        selectedPaths={activePaths}
        isRunning={isRunning}
        onCancel={handleCancel}
      />
    </div>
  );
};
