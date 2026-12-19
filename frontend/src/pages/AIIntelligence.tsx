import React from 'react';
import { useQuery } from '@tanstack/react-query';
import { Brain, Cpu, Database, FileCode2 } from 'lucide-react';
import { api } from '@/services/api';
import { Card, CardHeader } from '@/components/common/Card';

export const AIIntelligence: React.FC = () => {
  const statusQuery = useQuery({
    queryKey: ['ai-status'],
    queryFn: async () => (await api.get('/ai/status')).data.data,
  });

  const infoQuery = useQuery({
    queryKey: ['ai-model-info'],
    queryFn: async () => (await api.get('/ai/model-info')).data.data,
  });

  const sigQuery = useQuery({
    queryKey: ['ai-signatures'],
    queryFn: async () => (await api.get('/ai/signatures')).data.data,
  });

  const status = statusQuery.data;
  const info = infoQuery.data;
  const yaraRules: Array<{
    name: string;
    category: string;
    description: string;
    severity: string;
  }> = sigQuery.data?.yara?.rules || [];

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-[#0F172A]">AI Malware Intelligence</h1>
        <p className="text-sm text-[#475569]">
          Local ONNX Runtime inference on EMBER-inspired Windows PE static features.
        </p>
      </div>

      <div className="rounded-xl border border-[#FCD34D] bg-[#FEF3C7] p-4 text-xs text-[#92400E]">
        <strong>Important Scientific Note:</strong>{' '}
        {status?.disclaimer ||
          'A model confidence score is not a calibrated probability that a file is malicious. KunalShield combines ML scores with SHA-256 hashes, YARA rules, and PE static analysis.'}
      </div>

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
        <Card>
          <div className="flex items-center justify-between text-xs text-[#64748B]">
            <span>Active Model</span>
            <Brain className="h-4 w-4 text-[#6366F1]" />
          </div>
          <div className="mt-2 text-sm font-semibold text-[#0F172A]">
            {status?.modelName || 'KunalShield-EMBER-PE-Classifier'}
          </div>
          <div className="mt-1 text-xs font-medium text-[#4F46E5]">
            Version: {status?.version || '1.0.0'}
          </div>
        </Card>

        <Card>
          <div className="flex items-center justify-between text-xs text-[#64748B]">
            <span>Execution Engine</span>
            <Cpu className="h-4 w-4 text-[#10B981]" />
          </div>
          <div className="mt-2 text-sm font-semibold text-[#0F172A]">
            {status?.onnxRuntimeActive ? 'ONNX Runtime (Native)' : 'Static Feature Scorer'}
          </div>
          <div className="mt-1 text-xs text-[#64748B]">
            {status?.featureCount ?? 12} extracted PE features
          </div>
        </Card>

        <Card>
          <div className="flex items-center justify-between text-xs text-[#64748B]">
            <span>PE Files Analyzed</span>
            <FileCode2 className="h-4 w-4 text-[#6366F1]" />
          </div>
          <div className="mt-2 text-2xl font-bold text-[#0F172A]">
            {status?.statistics?.totalPeAnalyzed ?? 0}
          </div>
          <div className="mt-1 text-xs text-[#64748B]">
            {status?.statistics?.maliciousIndicatorsCount ?? 0} flagged high-anomaly
          </div>
        </Card>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader title="Model &amp; Privacy Architecture" />
          <div className="space-y-3 text-xs text-[#475569]">
            <p>
              <strong className="text-[#0F172A]">Dataset Reference:</strong>{' '}
              {info?.datasetReference || 'EMBER Static PE Benchmark'}
            </p>
            <p>
              <strong className="text-[#0F172A]">Privacy Guarantee:</strong>{' '}
              {info?.privacyGuarantee ||
                'All inference runs 100% locally in Node.js; no user files leave your laptop.'}
            </p>
          </div>
        </Card>

        <Card>
          <CardHeader title="Signature Engines" subtitle="Local threat intelligence versions" />
          <div className="space-y-3 text-xs">
            <div className="flex items-center justify-between rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] p-3">
              <div className="flex items-center gap-2">
                <Database className="h-4 w-4 text-[#6366F1]" />
                <span className="font-medium text-[#0F172A]">SHA-256 Hash Database</span>
              </div>
              <span className="text-[#64748B]">
                v{status?.signatures?.hashDatabase?.version} ({status?.signatures?.hashDatabase?.count} hashes)
              </span>
            </div>

            <div className="flex items-center justify-between rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] p-3">
              <div className="flex items-center gap-2">
                <FileCode2 className="h-4 w-4 text-[#6366F1]" />
                <span className="font-medium text-[#0F172A]">YARA Ruleset Engine</span>
              </div>
              <span className="text-[#64748B]">
                v{status?.signatures?.yara?.version} ({status?.signatures?.yara?.ruleCount} rules)
              </span>
            </div>
          </div>
        </Card>
      </div>

      {yaraRules.length > 0 && (
        <Card>
          <CardHeader
            title="Active YARA Detection Rules"
            subtitle="Categorized static signatures used by the scanning engine"
          />
          <div className="space-y-2 text-xs">
            {yaraRules.map((r) => (
              <div
                key={r.name}
                className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] p-3"
              >
                <div>
                  <div className="font-mono font-semibold text-[#0F172A]">{r.name}</div>
                  <div className="mt-0.5 text-[#475569]">{r.description}</div>
                </div>
                <span className="rounded-full bg-[#EEF2FF] px-2.5 py-0.5 text-[11px] font-medium text-[#4F46E5]">
                  {r.category} ({r.severity})
                </span>
              </div>
            ))}
          </div>
        </Card>
      )}
    </div>
  );
};
