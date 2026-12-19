import React, { useEffect, useState } from 'react';
import { FolderOpen, FolderSearch, Plus, Trash2 } from 'lucide-react';
import { scanService } from '@/services/scanService';
import { getSocket } from '@/services/socketService';
import { useSecurityStore } from '@/stores/securityStore';
import { Button } from '@/components/common/Button';
import { Card, CardHeader } from '@/components/common/Card';
import { LiveScanView } from '@/components/scanner/LiveScanView';

export const CustomScan: React.FC = () => {
  const [inputPath, setInputPath] = useState('');
  const [targetPaths, setTargetPaths] = useState<string[]>([]);
  const [scanId, setScanId] = useState<string | null>(null);
  const [isRunning, setIsRunning] = useState(false);
  const [pickingFolder, setPickingFolder] = useState(false);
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

  const addPath = (p?: string) => {
    const trimmed = (p ?? inputPath).trim();
    if (!trimmed) return;
    if (!targetPaths.includes(trimmed)) {
      setTargetPaths([...targetPaths, trimmed]);
    }
    if (!p) setInputPath('');
  };

  const handleBrowseNative = async () => {
    setError(null);
    setPickingFolder(true);
    try {
      const res = await scanService.pickLocalFolder();
      if (!res.cancelled) {
        const picked = res.paths && res.paths.length > 0 ? res.paths : res.path ? [res.path] : [];
        if (picked.length > 0) {
          setTargetPaths((prev) => Array.from(new Set([...prev, ...picked])));
        }
      }
    } catch (err: unknown) {
      setError(
        (err as { response?: { data?: { error?: { message?: string } } } })?.response?.data?.error
          ?.message || 'Unable to open Windows folder picker.'
      );
    } finally {
      setPickingFolder(false);
    }
  };

  const removePath = (p: string) => {
    setTargetPaths(targetPaths.filter((item) => item !== p));
  };

  const handleStart = async () => {
    setError(null);
    if (targetPaths.length === 0) {
      setError('Select at least one folder or file path to scan.');
      return;
    }
    clearScannedFiles();
    try {
      const res = await scanService.startCustomScan(targetPaths);
      setScanId(res.scanId);
      setIsRunning(true);
    } catch (err: unknown) {
      setError(
        (err as { response?: { data?: { error?: { message?: string } } } })?.response?.data?.error
          ?.message || 'Failed to start custom scan.'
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
          <h1 className="text-2xl font-bold text-[#0F172A]">Custom Folder &amp; File Scan</h1>
          <p className="text-sm text-[#475569]">
            Choose any local folder using the Windows folder dialog or enter a path directly.
          </p>
        </div>

        <Button
          variant="secondary"
          onClick={handleBrowseNative}
          disabled={isRunning || pickingFolder}
        >
          <FolderOpen className="h-4 w-4 text-[#059669]" />
          {pickingFolder ? 'Waiting for Folder Selection...' : 'Browse Folders'}
        </Button>
      </div>

      {error && (
        <div className="rounded-xl border border-[#FCA5A5] bg-[#FEE2E2] p-3 text-xs text-[#B91C1C]">
          {error}
        </div>
      )}

      <Card>
        <CardHeader
          title="Selected Folders &amp; Files to Scan"
          subtitle="All files inside selected folders will be scanned recursively"
        />
        <div className="flex flex-col gap-2 sm:flex-row">
          <input
            type="text"
            value={inputPath}
            onChange={(e) => setInputPath(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && addPath()}
            placeholder="Paste an absolute folder/file path or click Browse Folders above..."
            className="flex-1 rounded-xl border border-[#CBD5E1] bg-[#F8FAFC] px-3.5 py-2 font-mono text-xs text-[#0F172A] focus:border-[#10B981] focus:outline-none"
          />
          <Button variant="secondary" onClick={() => addPath()} disabled={isRunning}>
            <Plus className="h-4 w-4" />
            Add Path
          </Button>
        </div>

        {targetPaths.length > 0 && (
          <div className="mt-4 space-y-2">
            {targetPaths.map((p) => (
              <div
                key={p}
                className="flex items-center justify-between rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] px-3.5 py-2 font-mono text-xs text-[#0F172A]"
              >
                <span className="truncate">{p}</span>
                <button
                  type="button"
                  onClick={() => removePath(p)}
                  disabled={isRunning}
                  className="text-[#64748B] hover:text-[#DC2626]"
                >
                  <Trash2 className="h-4 w-4" />
                </button>
              </div>
            ))}
          </div>
        )}

        <div className="mt-4 flex justify-end">
          <Button onClick={handleStart} disabled={isRunning || targetPaths.length === 0}>
            <FolderSearch className="h-4 w-4" />
            {isRunning ? 'Scanning...' : `Scan Selected (${targetPaths.length})`}
          </Button>
        </div>
      </Card>

      <LiveScanView
        scanId={scanId}
        scanMode="Custom Scan"
        selectedPaths={targetPaths}
        isRunning={isRunning}
        onCancel={handleCancel}
      />
    </div>
  );
};
