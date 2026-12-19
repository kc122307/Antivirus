import React, { useState } from 'react';
import { Globe, Search } from 'lucide-react';
import { api } from '@/services/api';
import { Button } from '@/components/common/Button';
import { Card, CardHeader } from '@/components/common/Card';
import { SeverityBadge } from '@/components/common/SeverityBadge';

interface UrlAnalysis {
  url: string;
  normalizedHost: string;
  protocol: string;
  riskScore: number;
  severity: string;
  indicators: string[];
  recommendation: string;
  limitationNote: string;
}

export const WebProtection: React.FC = () => {
  const [urlInput, setUrlInput] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<UrlAnalysis | null>(null);

  const handleAnalyze = async () => {
    setError(null);
    if (!urlInput.trim()) return;
    setLoading(true);
    try {
      const res = await api.post('/web/analyze', { url: urlInput.trim() });
      setResult(res.data.data);
    } catch (err: unknown) {
      setError(
        (err as { response?: { data?: { error?: { message?: string } } } })?.response?.data?.error
          ?.message || 'Unable to analyze URL.'
      );
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-[#0F172A] dark:text-[#F8FAFC]">
          Web Protection &amp; Phishing Analyzer
        </h1>
        <p className="text-sm text-[#475569] dark:text-[#94A3B8]">
          Inspect suspicious links locally for homograph spoofing, raw IP hosts, and phishing patterns.
        </p>
      </div>

      <Card>
        <CardHeader
          title="Analyze URL Safety"
          subtitle="Runs 100% locally without sending your browsing URLs to external third-party APIs"
        />
        <div className="flex flex-col gap-2 sm:flex-row">
          <input
            type="text"
            value={urlInput}
            onChange={(e) => setUrlInput(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && handleAnalyze()}
            placeholder="e.g. http://192.168.1.50/login-verify or https://example.com"
            className="flex-1 rounded-xl border border-[#CBD5E1] bg-[#F8FAFC] px-3.5 py-2 text-xs text-[#0F172A] focus:border-[#38BDF8] focus:outline-none dark:border-[#263449] dark:bg-[#0B1220] dark:text-[#F8FAFC]"
          />
          <Button onClick={handleAnalyze} disabled={loading}>
            <Search className="h-4 w-4" />
            {loading ? 'Analyzing...' : 'Check URL'}
          </Button>
        </div>

        {error && (
          <div className="mt-3 rounded-xl border border-[#FCA5A5] bg-[#FEE2E2] p-3 text-xs text-[#B91C1C]">
            {error}
          </div>
        )}
      </Card>

      {result && (
        <Card>
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2">
              <Globe className="h-5 w-5 text-[#6366F1] dark:text-[#38BDF8]" />
              <span className="font-mono text-sm font-semibold text-[#0F172A] dark:text-[#F8FAFC]">
                {result.normalizedHost}
              </span>
            </div>
            <div className="flex items-center gap-2">
              <span className="text-xs text-[#64748B] dark:text-[#94A3B8]">
                Risk: {result.riskScore}/100
              </span>
              <SeverityBadge severity={result.severity} />
            </div>
          </div>

          <ul className="mt-4 list-inside list-disc space-y-1 text-xs text-[#334155] dark:text-[#F8FAFC]/90">
            {result.indicators.map((ind, i) => (
              <li key={i}>{ind}</li>
            ))}
          </ul>

          <p className="mt-3 text-xs font-medium text-[#059669] dark:text-[#38BDF8]">
            {result.recommendation}
          </p>
          <p className="mt-2 text-[11px] text-[#64748B] dark:text-[#94A3B8]">
            {result.limitationNote}
          </p>
        </Card>
      )}
    </div>
  );
};
