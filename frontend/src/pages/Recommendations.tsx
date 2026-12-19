import React from 'react';
import { useNavigate } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { ArrowRight, CheckCircle2, Lightbulb, RefreshCw } from 'lucide-react';
import { api } from '@/services/api';
import { Button } from '@/components/common/Button';
import { Card } from '@/components/common/Card';
import { SeverityBadge } from '@/components/common/SeverityBadge';

interface RecommendationItem {
  id: string;
  finding: string;
  severity: string;
  whyItMatters: string;
  recommendedAction: string;
  detectionSource: string;
  autoFixSupported: boolean;
  actionRoute?: string;
}

export const Recommendations: React.FC = () => {
  const navigate = useNavigate();
  const query = useQuery({
    queryKey: ['security-recommendations'],
    queryFn: async () => (await api.get('/recommendations')).data.data,
  });

  const data = query.data as
    | {
        score: number;
        status: string;
        recommendations: RecommendationItem[];
        checkedAt: string;
      }
    | undefined;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-[#0F172A] dark:text-[#F8FAFC]">
            Security Recommendations
          </h1>
          <p className="text-sm text-[#475569] dark:text-[#94A3B8]">
            Evidence-backed posture checks across protection modules, Defender, and scan history.
          </p>
        </div>

        <Button variant="secondary" onClick={() => query.refetch()} disabled={query.isFetching}>
          <RefreshCw className={`h-4 w-4 ${query.isFetching ? 'animate-spin' : ''}`} />
          Re-evaluate Posture
        </Button>
      </div>

      <Card>
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <div className="text-xs font-medium text-[#64748B] dark:text-[#94A3B8]">
              Device Security Posture Score
            </div>
            <div className="mt-1 flex items-baseline gap-2">
              <span className="text-4xl font-bold text-[#0F172A] dark:text-[#F8FAFC]">
                {data?.score ?? '--'}
              </span>
              <span className="text-sm text-[#64748B] dark:text-[#94A3B8]">/ 100</span>
            </div>
          </div>

          <div
            className={`rounded-full px-4 py-1.5 text-xs font-semibold capitalize ${
              data?.status === 'strong'
                ? 'bg-[#DCFCE7] text-[#15803D] dark:bg-[#22C55E]/15 dark:text-[#22C55E]'
                : data?.status === 'moderate'
                ? 'bg-[#FEF3C7] text-[#B45309] dark:bg-[#F59E0B]/15 dark:text-[#F59E0B]'
                : 'bg-[#FEE2E2] text-[#B91C1C] dark:bg-[#EF4444]/15 dark:text-[#EF4444]'
            }`}
          >
            Status: {data?.status?.replace('_', ' ') || 'Checking...'}
          </div>
        </div>
      </Card>

      {!data?.recommendations?.length ? (
        <Card>
          <div className="flex items-center gap-3 text-sm font-medium text-[#059669] dark:text-[#22C55E]">
            <CheckCircle2 className="h-5 w-5" />
            All checked security posture controls look good! No pending recommendations.
          </div>
        </Card>
      ) : (
        <div className="space-y-3">
          {data.recommendations.map((rec) => (
            <Card key={rec.id}>
              <div className="flex flex-wrap items-start justify-between gap-4">
                <div className="min-w-0 flex-1 space-y-1.5">
                  <div className="flex flex-wrap items-center gap-2.5">
                    <Lightbulb className="h-4 w-4 text-[#F59E0B]" />
                    <span className="text-sm font-semibold text-[#0F172A] dark:text-[#F8FAFC]">
                      {rec.finding}
                    </span>
                    <SeverityBadge severity={rec.severity} />
                  </div>
                  <p className="text-xs text-[#475569] dark:text-[#94A3B8]">
                    <strong>Why it matters:</strong> {rec.whyItMatters}
                  </p>
                  <p className="text-xs text-[#059669] dark:text-[#38BDF8]">
                    <strong>Recommended action:</strong> {rec.recommendedAction}
                  </p>
                  <p className="text-[11px] text-[#64748B] dark:text-[#94A3B8]">
                    Source: {rec.detectionSource}
                  </p>
                </div>

                {rec.actionRoute && (
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={() => navigate(rec.actionRoute!)}
                  >
                    Open
                    <ArrowRight className="h-3.5 w-3.5" />
                  </Button>
                )}
              </div>
            </Card>
          ))}
        </div>
      )}
    </div>
  );
};
