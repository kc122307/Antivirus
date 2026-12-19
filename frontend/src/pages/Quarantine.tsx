import React, { useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Archive, CheckCircle2, RotateCcw, ShieldCheck, Trash2 } from 'lucide-react';
import { api } from '@/services/api';
import { threatService } from '@/services/threatService';
import { QuarantineRecord } from '@/types';
import { Button } from '@/components/common/Button';
import { Card } from '@/components/common/Card';
import { ConfirmDialog } from '@/components/common/ConfirmDialog';
import { EmptyState } from '@/components/common/EmptyState';
import { SeverityBadge } from '@/components/common/SeverityBadge';
import { formatBytes, formatDateTime } from '@/utils/format';

export const Quarantine: React.FC = () => {
  const queryClient = useQueryClient();
  const [search, setSearch] = useState('');
  const [confirmAction, setConfirmAction] = useState<{
    type: 'restore' | 'delete';
    item: QuarantineRecord;
  } | null>(null);
  const [loadingAction, setLoadingAction] = useState(false);
  const [feedback, setFeedback] = useState<string | null>(null);

  const query = useQuery<QuarantineRecord[]>({
    queryKey: ['quarantine'],
    queryFn: () => threatService.listQuarantine(),
  });

  const items = (query.data || []).filter(
    (item) =>
      item.fileName.toLowerCase().includes(search.toLowerCase()) ||
      item.originalPath.toLowerCase().includes(search.toLowerCase()) ||
      item.sha256.toLowerCase().includes(search.toLowerCase())
  );

  const handleConfirm = async () => {
    if (!confirmAction) return;
    setLoadingAction(true);
    setFeedback(null);
    try {
      if (confirmAction.type === 'restore') {
        await threatService.restoreQuarantine(confirmAction.item._id, true);
        setFeedback(`Restored ${confirmAction.item.fileName} after re-scan verification.`);
      } else {
        await threatService.deleteQuarantine(confirmAction.item._id);
        setFeedback(`Permanently deleted ${confirmAction.item.fileName}.`);
      }
      await queryClient.invalidateQueries({ queryKey: ['quarantine'] });
      await queryClient.invalidateQueries({ queryKey: ['threats'] });
    } catch (err: unknown) {
      setFeedback(
        (err as { response?: { data?: { error?: { message?: string } } } })?.response?.data?.error
          ?.message || 'Quarantine operation failed.'
      );
    } finally {
      setLoadingAction(false);
      setConfirmAction(null);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-[#0F172A]">Quarantine Vault</h1>
          <p className="text-sm text-[#475569]">
            AES-256-GCM encrypted isolation with DPAPI-protected keys and restrictive Windows ACLs.
          </p>
        </div>

        <input
          type="text"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder="Search filename, path, or SHA-256..."
          className="w-full rounded-xl border border-[#CBD5E1] bg-white px-3.5 py-2 text-xs text-[#0F172A] focus:border-[#10B981] focus:outline-none sm:w-72"
        />
      </div>

      {feedback && (
        <div className="rounded-xl border border-[#86EFAC] bg-[#DCFCE7] p-3 text-xs text-[#15803D]">
          {feedback}
        </div>
      )}

      {items.length === 0 ? (
        <EmptyState
          icon={Archive}
          title="Quarantine vault is empty"
          description="Isolated threats are encrypted and stored here with SHA-256 integrity verification."
        />
      ) : (
        <div className="space-y-3">
          {items.map((item) => (
            <Card key={item._id}>
              <div className="flex flex-wrap items-start justify-between gap-4">
                <div className="min-w-0 flex-1 space-y-1.5">
                  <div className="flex flex-wrap items-center gap-2.5">
                    <span className="text-sm font-semibold text-[#0F172A]">{item.fileName}</span>
                    <SeverityBadge severity={item.severity} />
                    <span className="rounded-full bg-[#EEF2FF] px-2.5 py-0.5 text-[11px] font-medium capitalize text-[#4F46E5]">
                      {item.status}
                    </span>
                    {item.integrityVerified && (
                      <span className="inline-flex items-center gap-1 text-[11px] font-medium text-[#059669]">
                        <CheckCircle2 className="h-3.5 w-3.5" />
                        SHA-256 Verified
                      </span>
                    )}
                  </div>
                  <div className="truncate font-mono text-xs text-[#475569]">
                    Original: {item.originalPath}
                  </div>
                  <div className="font-mono text-[11px] text-[#64748B]">
                    SHA-256: {item.sha256} • Size: {formatBytes(item.fileSize)}
                  </div>
                  <div className="text-[11px] text-[#64748B]">
                    Quarantined: {formatDateTime(item.quarantinedAt)}
                  </div>
                </div>

                {item.status === 'quarantined' && (
                  <div className="flex shrink-0 flex-wrap gap-2">
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={async () => {
                        setFeedback(null);
                        try {
                          const res = await api.get(`/quarantine/${item._id}`);
                          const ok = Boolean(res.data.data?.liveIntegrityVerified);
                          setFeedback(
                            ok
                              ? `Integrity verified for ${item.fileName} (SHA-256 matches original).`
                              : `Integrity check FAILED for ${item.fileName}!`
                          );
                        } catch {
                          setFeedback(`Failed to verify integrity for ${item.fileName}.`);
                        }
                      }}
                    >
                      <ShieldCheck className="h-3.5 w-3.5" />
                      Verify
                    </Button>
                    <Button
                      size="sm"
                      variant="secondary"
                      onClick={() => setConfirmAction({ type: 'restore', item })}
                    >
                      <RotateCcw className="h-3.5 w-3.5" />
                      Restore
                    </Button>
                    <Button
                      size="sm"
                      variant="danger"
                      onClick={() => setConfirmAction({ type: 'delete', item })}
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                      Delete
                    </Button>
                  </div>
                )}
              </div>
            </Card>
          ))}
        </div>
      )}

      <ConfirmDialog
        open={Boolean(confirmAction)}
        title={
          confirmAction?.type === 'restore'
            ? `Restore "${confirmAction.item.fileName}"?`
            : `Permanently delete "${confirmAction?.item.fileName}"?`
        }
        description={
          confirmAction?.type === 'restore'
            ? `This will re-scan the file and restore it to ${confirmAction.item.originalPath}. Only restore files you trust.`
            : 'This action permanently erases the quarantined payload from disk and cannot be undone.'
        }
        confirmLabel={confirmAction?.type === 'restore' ? 'Re-scan & Restore' : 'Delete Permanently'}
        danger={confirmAction?.type === 'delete'}
        loading={loadingAction}
        onConfirm={handleConfirm}
        onCancel={() => setConfirmAction(null)}
      />
    </div>
  );
};
