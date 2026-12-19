import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Activity,
  Archive,
  Clock,
  FileSearch,
  Info,
  ListChecks,
  MonitorCheck,
  Radio,
  Search,
  Settings,
  Shield,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { api } from '@/services/api';
import { useSecurityStore } from '@/stores/securityStore';
import { DashboardOverview, MonitoringEventRecord, ScanRecord } from '@/types';
import { Card, CardHeader } from '@/components/common/Card';
import { Button } from '@/components/common/Button';
import { SeverityBadge } from '@/components/common/SeverityBadge';
import { EmptyState } from '@/components/common/EmptyState';
import { Skeleton } from '@/components/common/Skeleton';
import { ScanTimelineChart } from '@/components/charts/ScanTimelineChart';
import { ThreatDistributionChart } from '@/components/charts/ThreatDistributionChart';
import { formatDateTime } from '@/utils/format';

export const Dashboard: React.FC = () => {
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const setRealTimeActive = useSecurityStore((s) => s.setRealTimeActive);
  const [togglingRt, setTogglingRt] = useState(false);

  const overviewQuery = useQuery<DashboardOverview>({
    queryKey: ['dashboard-overview'],
    queryFn: async () => (await api.get('/dashboard/overview')).data.data,
    refetchInterval: 15000,
  });

  const statsQuery = useQuery({
    queryKey: ['dashboard-statistics'],
    queryFn: async () => (await api.get('/dashboard/statistics')).data.data,
  });

  const recentQuery = useQuery<{
    recentScans: ScanRecord[];
    recentEvents: MonitoringEventRecord[];
  }>({
    queryKey: ['dashboard-recent'],
    queryFn: async () => (await api.get('/dashboard/recent-activity')).data.data,
  });

  const postureQuery = useQuery<{
    score: number;
    status: string;
    recommendations: Array<{ id: string; finding: string; severity: string; actionRoute?: string }>;
  }>({
    queryKey: ['security-recommendations'],
    queryFn: async () => (await api.get('/recommendations')).data.data,
  });

  const overview = overviewQuery.data;

  const handleToggleRealTime = async () => {
    setTogglingRt(true);
    try {
      if (overview?.realTimeProtectionActive) {
        await api.post('/monitoring/stop');
        setRealTimeActive(false);
      } else {
        await api.post('/monitoring/start');
        setRealTimeActive(true);
      }
      await queryClient.invalidateQueries({ queryKey: ['dashboard-overview'] });
    } catch {
      // handled gracefully
    } finally {
      setTogglingRt(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-[#0F172A] dark:text-[#F8FAFC]">
            KunalShield Security Center
          </h1>
          <p className="mt-1 max-w-xl text-sm text-[#475569] dark:text-[#94A3B8]">
            Experience total peace of mind with KunalShield Antivirus, designed to provide fast,
            smart, and user-friendly protection for your Windows laptop.
          </p>
        </div>

        <div className="flex items-center gap-2.5">
          {postureQuery.data && (
            <button
              type="button"
              onClick={() => navigate('/recommendations')}
              className="inline-flex items-center gap-2 rounded-full border border-[#CBD5E1] bg-white px-4 py-2 text-xs font-semibold text-[#0F172A] shadow-sm dark:border-[#263449] dark:bg-[#172438] dark:text-[#F8FAFC]"
            >
              <span>Posture Score:</span>
              <span
                className={
                  postureQuery.data.score >= 85
                    ? 'text-[#10B981] dark:text-[#22C55E]'
                    : 'text-[#F59E0B]'
                }
              >
                {postureQuery.data.score}/100
              </span>
            </button>
          )}
          <button
            type="button"
            onClick={() => navigate('/settings')}
            className="inline-flex items-center gap-2 rounded-full border border-[#CBD5E1] bg-white px-4 py-2 text-xs font-medium text-[#334155] shadow-sm transition-colors hover:border-[#6366F1]/40 hover:text-[#0F172A] dark:border-[#263449] dark:bg-[#172438] dark:text-[#94A3B8] dark:hover:text-[#F8FAFC]"
          >
            <Settings className="h-3.5 w-3.5 text-[#64748B] dark:text-[#94A3B8]" />
            Security Settings
          </button>
        </div>
      </div>

      {/* 2x2 Hero Action Grid */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <Card className="flex flex-col justify-between">
          <div className="flex items-start justify-between gap-4">
            <div>
              <h2 className="text-lg font-semibold text-[#0F172A] dark:text-[#F8FAFC]">
                Real-Time Protection
              </h2>
              <p className="mt-1 text-xs text-[#64748B] dark:text-[#94A3B8]">
                KunalShield protection modules monitor selected folders around the clock
              </p>
            </div>
            <div className="rounded-2xl bg-[#EEF2FF] p-3 text-[#6366F1] dark:bg-[#38BDF8]/15 dark:text-[#38BDF8]">
              <Shield className="h-9 w-9 stroke-[1.5]" />
            </div>
          </div>

          <div className="mt-5 divide-y divide-[#E2E8F0] dark:divide-[#263449]">
            <div className="flex items-center justify-between py-3">
              <div className="flex items-center gap-2 text-sm text-[#334155] dark:text-[#F8FAFC]">
                <span>Folder &amp; Ransomware Protection</span>
                <Info className="h-3.5 w-3.5 text-[#94A3B8]" />
              </div>
              <button
                type="button"
                role="switch"
                aria-checked={Boolean(overview?.realTimeProtectionActive)}
                disabled={togglingRt}
                onClick={handleToggleRealTime}
                className={`relative inline-flex h-6 w-11 shrink-0 cursor-pointer items-center rounded-full transition-colors ${
                  overview?.realTimeProtectionActive
                    ? 'bg-[#10B981] dark:bg-[#22C55E]'
                    : 'bg-[#CBD5E1] dark:bg-[#263449]'
                }`}
              >
                <span
                  className={`inline-block h-4 w-4 transform rounded-full bg-white shadow transition-transform ${
                    overview?.realTimeProtectionActive ? 'translate-x-6' : 'translate-x-1'
                  }`}
                />
              </button>
            </div>

            <div className="flex items-center justify-between pt-3">
              <div className="flex items-center gap-2 text-sm text-[#334155] dark:text-[#F8FAFC]">
                <span>Microsoft Defender Status</span>
                <Info className="h-3.5 w-3.5 text-[#94A3B8]" />
              </div>
              <button
                type="button"
                onClick={() => navigate('/defender')}
                className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors ${
                  overview?.defenderStatus?.realTimeProtectionEnabled
                    ? 'bg-[#10B981] dark:bg-[#22C55E]'
                    : 'bg-[#CBD5E1] dark:bg-[#263449]'
                }`}
                title="Inspect Microsoft Defender status"
              >
                <span
                  className={`inline-block h-4 w-4 transform rounded-full bg-white shadow transition-transform ${
                    overview?.defenderStatus?.realTimeProtectionEnabled
                      ? 'translate-x-6'
                      : 'translate-x-1'
                  }`}
                />
              </button>
            </div>
          </div>
        </Card>

        <Card className="flex flex-col justify-between">
          <div className="flex items-start justify-between gap-4">
            <div>
              <h2 className="text-lg font-semibold text-[#0F172A] dark:text-[#F8FAFC]">
                Quick Scan
              </h2>
              <p className="mt-1 text-xs text-[#64748B] dark:text-[#94A3B8]">
                Fast and intelligent: a quick threats scan of Downloads, Desktop &amp; Temp
              </p>
            </div>
            <div className="rounded-2xl bg-[#EEF2FF] p-3 text-[#6366F1] dark:bg-[#38BDF8]/15 dark:text-[#38BDF8]">
              <Search className="h-9 w-9 stroke-[1.5]" />
            </div>
          </div>

          <div className="mt-8 flex items-center justify-between">
            <span className="text-xs text-[#64748B] dark:text-[#94A3B8]">
              Last scan:{' '}
              {overview?.lastScan
                ? formatDateTime(overview.lastScan.startedAt)
                : 'No scans yet'}
            </span>
            <Button onClick={() => navigate('/scan/quick')}>Scan Now</Button>
          </div>
        </Card>

        <Card className="flex flex-col justify-between">
          <div className="flex items-start justify-between gap-4">
            <div>
              <h2 className="text-lg font-semibold text-[#0F172A] dark:text-[#F8FAFC]">
                Full System Scan
              </h2>
              <p className="mt-1 text-xs text-[#64748B] dark:text-[#94A3B8]">
                Total peace of mind: a full system safeguard with SHA-256, YARA, PE &amp; ONNX AI
              </p>
            </div>
            <div className="rounded-2xl bg-[#EEF2FF] p-3 text-[#6366F1] dark:bg-[#38BDF8]/15 dark:text-[#38BDF8]">
              <MonitorCheck className="h-9 w-9 stroke-[1.5]" />
            </div>
          </div>

          <div className="mt-8 flex items-center justify-between">
            <span className="text-xs text-[#64748B] dark:text-[#94A3B8]">
              {overview?.totalFilesScanned ?? 0} files analyzed total
            </span>
            <Button onClick={() => navigate('/scan/full')}>Scan Now</Button>
          </div>
        </Card>

        <Card className="flex flex-col justify-between">
          <div className="flex items-start justify-between gap-4">
            <div>
              <h2 className="text-lg font-semibold text-[#0F172A] dark:text-[#F8FAFC]">
                Custom Scan
              </h2>
              <p className="mt-1 text-xs text-[#64748B] dark:text-[#94A3B8]">
                Select specific folders or files to scan
              </p>
            </div>
            <div className="rounded-2xl bg-[#EEF2FF] p-3 text-[#6366F1] dark:bg-[#38BDF8]/15 dark:text-[#38BDF8]">
              <ListChecks className="h-9 w-9 stroke-[1.5]" />
            </div>
          </div>

          <div className="mt-4 space-y-3">
            <div
              onClick={() => navigate('/scan/custom')}
              className="cursor-pointer rounded-xl border border-dashed border-[#10B981]/60 bg-[#ECFDF5] px-4 py-3 text-center text-xs font-medium text-[#059669] transition-colors hover:border-[#10B981] hover:bg-[#D1FAE5]/60 dark:border-[#38BDF8]/50 dark:bg-[#0B1220]/50 dark:text-[#38BDF8]"
            >
              Select local files or folders to start custom scan
            </div>
            <Button className="w-full" onClick={() => navigate('/scan/custom')}>
              Choose Folders to Scan
            </Button>
          </div>
        </Card>
      </div>

      {/* Bottom Action Bar */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-2 text-xs text-[#64748B]">
          {overviewQuery.isLoading ? (
            <Skeleton className="h-5 w-48" />
          ) : overview?.securityStatus === 'at_risk' ? (
            <span className="inline-flex items-center gap-1.5 font-semibold text-[#DC2626]">
              <ShieldAlert className="h-4 w-4" />
              Action Required — {overview.activeThreatsCount} active threat(s) detected
            </span>
          ) : (
            <span className="inline-flex items-center gap-1.5 font-semibold text-[#059669]">
              <ShieldCheck className="h-4 w-4" />
              Your PC is protected — No active threats
            </span>
          )}
        </div>

        <Button variant="outline" size="sm" onClick={() => navigate('/quarantine')}>
          <Archive className="h-3.5 w-3.5" />
          Quarantine List ({overview?.quarantinedFilesCount ?? 0})
        </Button>
      </div>

      {/* Compact Telemetry Row */}
      <div className="grid grid-cols-2 gap-4 sm:grid-cols-4">
        <Card className="p-4">
          <div className="flex items-center justify-between text-xs text-[#64748B]">
            <span>Files Scanned</span>
            <FileSearch className="h-4 w-4 text-[#6366F1]" />
          </div>
          <div className="mt-1.5 text-xl font-bold text-[#0F172A]">
            {overview?.totalFilesScanned ?? 0}
          </div>
        </Card>

        <Card className="p-4">
          <div className="flex items-center justify-between text-xs text-[#64748B]">
            <span>Threats Detected</span>
            <ShieldAlert className="h-4 w-4 text-[#EF4444]" />
          </div>
          <div className="mt-1.5 text-xl font-bold text-[#DC2626]">
            {overview?.totalThreatsDetected ?? 0}
          </div>
        </Card>

        <Card className="p-4">
          <div className="flex items-center justify-between text-xs text-[#64748B]">
            <span>Quarantined</span>
            <Archive className="h-4 w-4 text-[#F59E0B]" />
          </div>
          <div className="mt-1.5 text-xl font-bold text-[#D97706]">
            {overview?.quarantinedFilesCount ?? 0}
          </div>
        </Card>

        <Card className="p-4">
          <div className="flex items-center justify-between text-xs text-[#64748B]">
            <span>Suspicious Events</span>
            <Activity className="h-4 w-4 text-[#10B981]" />
          </div>
          <div className="mt-1.5 text-xl font-bold text-[#0F172A]">
            {overview?.suspiciousActivityCount ?? 0}
          </div>
        </Card>
      </div>

      {/* Analytics Charts */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader
            title="Scan Activity Over Time"
            subtitle="Files scanned vs. threats detected across recent scans"
          />
          <ScanTimelineChart data={statsQuery.data?.scanTimeline || []} />
        </Card>

        <Card>
          <CardHeader
            title="Threat Severity Distribution"
            subtitle="Breakdown of detections by documented risk classification"
          />
          <ThreatDistributionChart data={statsQuery.data?.severityDistribution || []} />
        </Card>
      </div>

      {/* Recent Scans & Security Events */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader
            title="Recent Scans"
            subtitle="Latest scan executions recorded in local SQLite"
            action={
              <Button variant="ghost" size="sm" onClick={() => navigate('/history')}>
                View all
              </Button>
            }
          />
          {!recentQuery.data?.recentScans?.length ? (
            <EmptyState
              icon={Clock}
              title="No scans performed yet"
              description="Run a Quick Scan or Custom Scan to inspect files on your computer."
              action={
                <Button size="sm" onClick={() => navigate('/scan/quick')}>
                  Start Quick Scan
                </Button>
              }
            />
          ) : (
            <div className="space-y-2.5">
              {recentQuery.data.recentScans.map((s) => (
                <div
                  key={s._id}
                  className="flex items-center justify-between rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] px-3.5 py-2.5 text-xs"
                >
                  <div>
                    <div className="font-medium capitalize text-[#0F172A]">
                      {s.scanType} Scan
                    </div>
                    <div className="text-[11px] text-[#64748B]">
                      {formatDateTime(s.startedAt)}
                    </div>
                  </div>
                  <div className="text-right">
                    <div className="text-[#0F172A]">{s.scannedFiles} files</div>
                    <div
                      className={
                        s.threatsDetected > 0 ? 'text-[#DC2626]' : 'text-[#059669]'
                      }
                    >
                      {s.threatsDetected} threats
                    </div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </Card>

        <Card>
          <CardHeader
            title="Latest Security Events"
            subtitle="Real-time folder monitoring & heuristic alerts"
            action={
              <Button variant="ghost" size="sm" onClick={() => navigate('/protection')}>
                Monitor
              </Button>
            }
          />
          {!recentQuery.data?.recentEvents?.length ? (
            <EmptyState
              icon={Radio}
              title="No monitoring events recorded"
              description="Enable Real-Time Protection to monitor Downloads, Desktop, and Documents."
              action={
                <Button size="sm" variant="secondary" onClick={() => navigate('/protection')}>
                  Configure Protection
                </Button>
              }
            />
          ) : (
            <div className="space-y-2.5">
              {recentQuery.data.recentEvents.slice(0, 6).map((ev, idx) => (
                <div
                  key={ev._id || idx}
                  className="flex items-start justify-between gap-3 rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] px-3.5 py-2.5 text-xs"
                >
                  <div className="min-w-0">
                    <div className="truncate font-medium text-[#0F172A]">{ev.filePath}</div>
                    <div className="mt-0.5 truncate text-[11px] text-[#64748B]">
                      {ev.description}
                    </div>
                  </div>
                  <SeverityBadge severity={ev.severity} />
                </div>
              ))}
            </div>
          )}
        </Card>
      </div>
    </div>
  );
};
