import React, { useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Archive, FileSearch, ShieldAlert, X } from 'lucide-react';
import { api } from '@/services/api';
import { threatService } from '@/services/threatService';
import { ThreatRecord } from '@/types';
import { Button } from '@/components/common/Button';
import { Card } from '@/components/common/Card';
import { SeverityBadge } from '@/components/common/SeverityBadge';
import { EmptyState } from '@/components/common/EmptyState';
import { formatBytes, formatDateTime } from '@/utils/format';

interface InvestigationData {
  threat: ThreatRecord;
  scanResult: {
    fileSize: number;
    extension: string;
    fileType: string;
    detectionMethods: string[];
    findings: Array<{
      source: string;
      indicator: string;
      severity: string;
      scoreContribution: number;
      details: string;
    }>;
    peAnalysis?: {
      isPE: boolean;
      machine?: string;
      architecture?: string;
      entryPoint?: string;
      isSigned?: boolean;
      sections?: Array<{
        name: string;
        entropy: number;
        permissions: string;
        suspicious: boolean;
      }>;
      suspiciousImports?: string[];
    } | null;
    aiAnalysis?: {
      applicable: boolean;
      modelName?: string;
      modelVersion?: string;
      label?: string;
      confidenceScore?: number;
      disclaimer: string;
      topFeatures?: Array<{ name: string; value: number; impact: string }>;
    } | null;
    scannedAt: string;
  } | null;
  quarantine: { status: string; quarantinedAt: string } | null;
}

export const ThreatCenter: React.FC = () => {
  const queryClient = useQueryClient();
  const [severityFilter, setSeverityFilter] = useState('all');
  const [statusFilter, setStatusFilter] = useState('all');
  const [typeFilter, setTypeFilter] = useState('all');
  const [search, setSearch] = useState('');
  const [actionError, setActionError] = useState<string | null>(null);
  const [inspectId, setInspectId] = useState<string | null>(null);

  const threatsQuery = useQuery<ThreatRecord[]>({
    queryKey: ['threats', severityFilter, statusFilter, typeFilter, search],
    queryFn: async () => {
      const res = await api.get('/threats', {
        params: {
          severity: severityFilter,
          status: statusFilter,
          detectionType: typeFilter,
          search: search.trim() || undefined,
        },
      });
      return res.data.data;
    },
  });

  const investigationQuery = useQuery<InvestigationData>({
    queryKey: ['threat-investigation', inspectId],
    queryFn: async () => (await api.get(`/threats/${inspectId}/investigation`)).data.data,
    enabled: Boolean(inspectId),
  });

  const handleQuarantine = async (id: string) => {
    setActionError(null);
    try {
      await threatService.quarantineThreat(id);
      await queryClient.invalidateQueries({ queryKey: ['threats'] });
      if (inspectId === id) {
        await queryClient.invalidateQueries({ queryKey: ['threat-investigation', id] });
      }
    } catch (err: unknown) {
      setActionError(
        (err as { response?: { data?: { error?: { message?: string } } } })?.response?.data?.error
          ?.message || 'Failed to quarantine file.'
      );
    }
  };

  const handleIgnore = async (id: string) => {
    await threatService.updateThreatStatus(id, 'ignored');
    await queryClient.invalidateQueries({ queryKey: ['threats'] });
  };

  const threats = threatsQuery.data || [];
  const inv = investigationQuery.data;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-[#0F172A] dark:text-[#F8FAFC]">Threat Center</h1>
          <p className="text-sm text-[#475569] dark:text-[#94A3B8]">
            Explainable detections with SHA-256 hashes, layered evidence, and investigation drawer.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search name, path, SHA-256..."
            className="w-full rounded-xl border border-[#CBD5E1] bg-white px-3 py-2 text-xs text-[#0F172A] dark:border-[#263449] dark:bg-[#172438] dark:text-[#F8FAFC] sm:w-52"
          />

          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            className="rounded-xl border border-[#CBD5E1] bg-white px-3 py-2 text-xs text-[#0F172A] dark:border-[#263449] dark:bg-[#172438] dark:text-[#F8FAFC]"
          >
            <option value="all">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>

          <select
            value={typeFilter}
            onChange={(e) => setTypeFilter(e.target.value)}
            className="rounded-xl border border-[#CBD5E1] bg-white px-3 py-2 text-xs text-[#0F172A] dark:border-[#263449] dark:bg-[#172438] dark:text-[#F8FAFC]"
          >
            <option value="all">All Sources</option>
            <option value="hash">Hash DB</option>
            <option value="yara">YARA</option>
            <option value="pe">PE Analysis</option>
            <option value="ai">AI / ONNX</option>
            <option value="reputation">Reputation</option>
          </select>

          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="rounded-xl border border-[#CBD5E1] bg-white px-3 py-2 text-xs text-[#0F172A] dark:border-[#263449] dark:bg-[#172438] dark:text-[#F8FAFC]"
          >
            <option value="all">All Statuses</option>
            <option value="detected">Detected</option>
            <option value="quarantined">Quarantined</option>
            <option value="restored">Restored</option>
            <option value="ignored">Ignored</option>
          </select>
        </div>
      </div>

      {actionError && (
        <div className="rounded-xl border border-[#FCA5A5] bg-[#FEE2E2] p-3 text-xs text-[#B91C1C]">
          {actionError}
        </div>
      )}

      {threats.length === 0 ? (
        <EmptyState
          icon={ShieldAlert}
          title="No threats match your current filter"
          description="Detected suspicious files and malware indicators will appear here with full evidence."
        />
      ) : (
        <div className="space-y-3">
          {threats.map((t) => (
            <Card key={t._id}>
              <div className="flex flex-wrap items-start justify-between gap-4">
                <div className="min-w-0 flex-1 space-y-2">
                  <div className="flex flex-wrap items-center gap-2.5">
                    <span className="text-sm font-semibold text-[#0F172A] dark:text-[#F8FAFC]">
                      {t.fileName}
                    </span>
                    <SeverityBadge severity={t.severity} />
                    <span className="rounded-full bg-[#F1F5F9] px-2.5 py-0.5 text-[11px] font-medium text-[#475569] dark:bg-[#0B1220] dark:text-[#94A3B8]">
                      Risk Score: {t.riskScore}/100
                    </span>
                    <span className="rounded-full bg-[#EEF2FF] px-2.5 py-0.5 text-[11px] font-medium capitalize text-[#4F46E5] dark:bg-[#38BDF8]/15 dark:text-[#38BDF8]">
                      {t.status}
                    </span>
                  </div>

                  <div className="truncate font-mono text-xs text-[#475569] dark:text-[#94A3B8]">
                    {t.filePath}
                  </div>
                  <div className="font-mono text-[11px] text-[#64748B] dark:text-[#94A3B8]">
                    SHA-256: {t.sha256}
                  </div>

                  <ul className="list-inside list-disc space-y-1 text-xs text-[#334155] dark:text-[#F8FAFC]/90">
                    {t.explanations.map((exp, idx) => (
                      <li key={idx}>{exp}</li>
                    ))}
                  </ul>

                  <div className="text-xs font-medium text-[#059669] dark:text-[#38BDF8]">
                    Recommended: {t.recommendedAction}
                  </div>
                  <div className="text-[11px] text-[#64748B] dark:text-[#94A3B8]">
                    Detected: {formatDateTime(t.detectedAt)}
                  </div>
                </div>

                <div className="flex shrink-0 flex-col gap-2">
                  <Button size="sm" variant="outline" onClick={() => setInspectId(t._id)}>
                    <FileSearch className="h-3.5 w-3.5" />
                    Investigate
                  </Button>
                  {t.status === 'detected' && (
                    <>
                      <Button size="sm" onClick={() => handleQuarantine(t._id)}>
                        <Archive className="h-3.5 w-3.5" />
                        Quarantine
                      </Button>
                      <Button size="sm" variant="secondary" onClick={() => handleIgnore(t._id)}>
                        Ignore
                      </Button>
                    </>
                  )}
                </div>
              </div>
            </Card>
          ))}
        </div>
      )}

      {/* Threat Investigation Slide-Over Drawer */}
      {inspectId && (
        <div className="fixed inset-0 z-50 flex justify-end bg-slate-900/50 backdrop-blur-sm">
          <div className="h-full w-full max-w-xl overflow-y-auto border-l border-[#E2E8F0] bg-white p-6 shadow-2xl dark:border-[#263449] dark:bg-[#101B2B]">
            <div className="mb-4 flex items-center justify-between border-b border-[#E2E8F0] pb-3 dark:border-[#263449]">
              <h2 className="text-lg font-bold text-[#0F172A] dark:text-[#F8FAFC]">
                Threat Investigation
              </h2>
              <button
                type="button"
                onClick={() => setInspectId(null)}
                className="rounded-lg p-1.5 text-[#64748B] hover:bg-[#F1F5F9] dark:text-[#94A3B8] dark:hover:bg-[#172438]"
              >
                <X className="h-5 w-5" />
              </button>
            </div>

            {investigationQuery.isLoading || !inv ? (
              <p className="text-xs text-[#64748B] dark:text-[#94A3B8]">
                Loading investigation evidence...
              </p>
            ) : (
              <div className="space-y-5 text-xs">
                <div>
                  <div className="flex items-center gap-2">
                    <span className="text-base font-semibold text-[#0F172A] dark:text-[#F8FAFC]">
                      {inv.threat.fileName}
                    </span>
                    <SeverityBadge severity={inv.threat.severity} />
                  </div>
                  <p className="mt-1 break-all font-mono text-[#64748B] dark:text-[#94A3B8]">
                    {inv.threat.filePath}
                  </p>
                  <p className="mt-1 break-all font-mono text-[11px] text-[#64748B] dark:text-[#94A3B8]">
                    SHA-256: {inv.threat.sha256}
                  </p>
                  {inv.scanResult && (
                    <p className="mt-1 text-[#475569] dark:text-[#94A3B8]">
                      Size: {formatBytes(inv.scanResult.fileSize)} • Type: {inv.scanResult.fileType}
                    </p>
                  )}
                </div>

                {inv.scanResult?.findings && inv.scanResult.findings.length > 0 && (
                  <div>
                    <h3 className="mb-2 font-semibold text-[#0F172A] dark:text-[#F8FAFC]">
                      Detection Findings
                    </h3>
                    <div className="space-y-2">
                      {inv.scanResult.findings.map((f, i) => (
                        <div
                          key={i}
                          className="rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] p-3 dark:border-[#263449] dark:bg-[#172438]"
                        >
                          <div className="flex items-center justify-between">
                            <span className="font-semibold text-[#0F172A] dark:text-[#F8FAFC]">
                              [{f.source.toUpperCase()}] {f.indicator}
                            </span>
                            <span className="text-[#64748B] dark:text-[#94A3B8]">
                              +{f.scoreContribution} pts
                            </span>
                          </div>
                          <p className="mt-1 text-[#475569] dark:text-[#94A3B8]">{f.details}</p>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {inv.scanResult?.peAnalysis?.isPE && (
                  <div>
                    <h3 className="mb-2 font-semibold text-[#0F172A] dark:text-[#F8FAFC]">
                      Windows PE Static Analysis
                    </h3>
                    <div className="rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] p-3 dark:border-[#263449] dark:bg-[#172438]">
                      <div>
                        Architecture: {inv.scanResult.peAnalysis.architecture} • Signed:{' '}
                        {inv.scanResult.peAnalysis.isSigned ? 'Yes' : 'No'}
                      </div>
                      {inv.scanResult.peAnalysis.sections && (
                        <div className="mt-2 space-y-1 font-mono text-[11px]">
                          {inv.scanResult.peAnalysis.sections.map((s, i) => (
                            <div key={i} className="flex justify-between">
                              <span>{s.name}</span>
                              <span>
                                {s.permissions} • Entropy {s.entropy}
                              </span>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  </div>
                )}

                {inv.scanResult?.aiAnalysis?.applicable && (
                  <div>
                    <h3 className="mb-2 font-semibold text-[#0F172A] dark:text-[#F8FAFC]">
                      Local AI / ONNX Evidence
                    </h3>
                    <div className="rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] p-3 dark:border-[#263449] dark:bg-[#172438]">
                      <div>
                        Model: {inv.scanResult.aiAnalysis.modelName} (
                        {inv.scanResult.aiAnalysis.modelVersion})
                      </div>
                      <div className="mt-1">
                        Label: <strong>{inv.scanResult.aiAnalysis.label}</strong> • Score:{' '}
                        {inv.scanResult.aiAnalysis.confidenceScore}
                      </div>
                      <p className="mt-1.5 text-[11px] text-[#64748B] dark:text-[#94A3B8]">
                        {inv.scanResult.aiAnalysis.disclaimer}
                      </p>
                    </div>
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
