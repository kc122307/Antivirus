import React, { useState } from 'react';
import { Eraser, ShieldAlert } from 'lucide-react';
import { api } from '@/services/api';
import { Button } from '@/components/common/Button';
import { Card, CardHeader } from '@/components/common/Card';
import { ConfirmDialog } from '@/components/common/ConfirmDialog';

export const PrivacyHealth: React.FC = () => {
  const [filePath, setFilePath] = useState('');
  const [passes, setPasses] = useState(3);
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [loading, setLoading] = useState(false);
  const [feedback, setFeedback] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const handleShred = async () => {
    setLoading(true);
    setError(null);
    setFeedback(null);
    try {
      const res = await api.post('/privacy/shred', {
        filePath: filePath.trim(),
        passes,
        confirmed: true,
      });
      const d = res.data.data;
      setFeedback(
        `Securely shredded "${d.filePath}" (${d.bytesShredded} bytes overwritten across ${d.passes} passes).`
      );
      setFilePath('');
    } catch (err: unknown) {
      setError(
        (err as { response?: { data?: { error?: { message?: string } } } })?.response?.data?.error
          ?.message || 'Failed to shred file.'
      );
    } finally {
      setLoading(false);
      setConfirmOpen(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-[#0F172A] dark:text-[#F8FAFC]">
          Privacy &amp; File Shredder
        </h1>
        <p className="text-sm text-[#475569] dark:text-[#94A3B8]">
          Permanently overwrite sensitive documents before deletion so they cannot be recovered.
        </p>
      </div>

      <Card>
        <CardHeader
          title="Secure Multi-Pass File Shredder"
          subtitle="Overwrites file contents with cryptographic random bytes and zeros before unlinking (blocks Windows system paths)"
        />

        <div className="space-y-4">
          <div className="flex flex-col gap-3 sm:flex-row">
            <input
              type="text"
              value={filePath}
              onChange={(e) => setFilePath(e.target.value)}
              placeholder="Absolute file path (e.g. C:\Users\kunal\Documents\sensitive.pdf)"
              className="flex-1 rounded-xl border border-[#CBD5E1] bg-[#F8FAFC] px-3.5 py-2 font-mono text-xs text-[#0F172A] focus:border-[#EF4444] focus:outline-none dark:border-[#263449] dark:bg-[#0B1220] dark:text-[#F8FAFC]"
            />
            <select
              value={passes}
              onChange={(e) => setPasses(Number(e.target.value))}
              className="rounded-xl border border-[#CBD5E1] bg-white px-3 py-2 text-xs text-[#0F172A] dark:border-[#263449] dark:bg-[#0B1220] dark:text-[#F8FAFC]"
            >
              <option value={1}>1 Pass (Fast)</option>
              <option value={3}>3 Passes (Standard)</option>
              <option value={5}>5 Passes (Thorough)</option>
            </select>
            <Button
              variant="danger"
              disabled={!filePath.trim()}
              onClick={() => setConfirmOpen(true)}
            >
              <Eraser className="h-4 w-4" />
              Shred File
            </Button>
          </div>

          <div className="flex items-start gap-2 rounded-xl border border-[#FCD34D] bg-[#FEF3C7] p-3 text-xs text-[#92400E] dark:border-[#F59E0B]/30 dark:bg-[#F59E0B]/10 dark:text-[#FDE68A]">
            <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" />
            <span>
              Warning: Shredded files bypass the Recycle Bin and cannot be recovered. Note that on
              SSDs with wear-leveling, physical flash blocks may be remapped by hardware controllers.
            </span>
          </div>

          {feedback && (
            <div className="rounded-xl border border-[#86EFAC] bg-[#DCFCE7] p-3 text-xs text-[#15803D]">
              {feedback}
            </div>
          )}

          {error && (
            <div className="rounded-xl border border-[#FCA5A5] bg-[#FEE2E2] p-3 text-xs text-[#B91C1C]">
              {error}
            </div>
          )}
        </div>
      </Card>

      <ConfirmDialog
        open={confirmOpen}
        title="Permanently shred this file?"
        description={`"${filePath}" will be overwritten ${passes} time(s) and permanently deleted. This cannot be undone.`}
        confirmLabel="Yes, Shred Permanently"
        danger
        loading={loading}
        onConfirm={handleShred}
        onCancel={() => setConfirmOpen(false)}
      />
    </div>
  );
};
