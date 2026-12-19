import React, { useEffect, useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Save, Terminal } from 'lucide-react';
import { api } from '@/services/api';
import { Button } from '@/components/common/Button';
import { Card, CardHeader } from '@/components/common/Card';

export const Settings: React.FC = () => {
  const queryClient = useQueryClient();
  const [maxFileSizeMb, setMaxFileSizeMb] = useState(100);
  const [skipHidden, setSkipHidden] = useState(true);
  const [enablePe, setEnablePe] = useState(true);
  const [enableAi, setEnableAi] = useState(true);
  const [enableYara, setEnableYara] = useState(true);
  const [notifThreat, setNotifThreat] = useState(true);
  const [notifScan, setNotifScan] = useState(true);
  const [notifRansomware, setNotifRansomware] = useState(true);
  const [notifDefender, setNotifDefender] = useState(true);
  const [maxMods, setMaxMods] = useState(25);
  const [windowSec, setWindowSec] = useState(15);
  const [maxRenames, setMaxRenames] = useState(15);
  const [savedMsg, setSavedMsg] = useState<string | null>(null);

  const query = useQuery({
    queryKey: ['settings'],
    queryFn: async () => (await api.get('/settings')).data.data,
  });

  useEffect(() => {
    const s = query.data?.settings;
    if (s?.scanPreferences) {
      setMaxFileSizeMb(s.scanPreferences.maxFileSizeMb ?? 100);
      setSkipHidden(s.scanPreferences.skipHiddenFiles ?? true);
      setEnablePe(s.scanPreferences.enablePeAnalysis ?? true);
      setEnableAi(s.scanPreferences.enableAiInference ?? true);
      setEnableYara(s.scanPreferences.enableYara ?? true);
    }
    if (s?.notificationPreferences) {
      setNotifThreat(s.notificationPreferences.threatDetected ?? true);
      setNotifScan(s.notificationPreferences.scanCompleted ?? true);
      setNotifRansomware(s.notificationPreferences.ransomwareAlerts ?? true);
      setNotifDefender(s.notificationPreferences.defenderWarnings ?? true);
    }
    if (s?.ransomwareThresholds) {
      setMaxMods(s.ransomwareThresholds.maxModificationsPerWindow ?? 25);
      setWindowSec(s.ransomwareThresholds.windowSeconds ?? 15);
      setMaxRenames(s.ransomwareThresholds.maxRenamesPerWindow ?? 15);
    }
  }, [query.data]);

  const handleSave = async () => {
    setSavedMsg(null);
    await api.patch('/settings', {
      scanPreferences: {
        maxFileSizeMb,
        skipHiddenFiles: skipHidden,
        enablePeAnalysis: enablePe,
        enableAiInference: enableAi,
        enableYara,
      },
      notificationPreferences: {
        threatDetected: notifThreat,
        scanCompleted: notifScan,
        ransomwareAlerts: notifRansomware,
        defenderWarnings: notifDefender,
      },
      ransomwareThresholds: {
        maxModificationsPerWindow: maxMods,
        windowSeconds: windowSec,
        maxRenamesPerWindow: maxRenames,
      },
    });
    await queryClient.invalidateQueries({ queryKey: ['settings'] });
    setSavedMsg('Settings saved to local SQLite database.');
  };

  const agents = query.data?.connectedAgents || [];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-[#0F172A]">Settings</h1>
          <p className="text-sm text-[#475569]">
            Configure scanning limits, detection engines, and local Windows Security Agent.
          </p>
        </div>
        <Button onClick={handleSave}>
          <Save className="h-4 w-4" />
          Save Settings
        </Button>
      </div>

      {savedMsg && (
        <div className="rounded-xl border border-[#86EFAC] bg-[#DCFCE7] p-3 text-xs text-[#15803D]">
          {savedMsg}
        </div>
      )}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader title="Scan &amp; Detection Preferences" />
          <div className="space-y-4 text-xs">
            <div>
              <label className="mb-1 block text-[#64748B]">Max File Size to Scan (MB)</label>
              <input
                type="number"
                min={1}
                max={1024}
                value={maxFileSizeMb}
                onChange={(e) => setMaxFileSizeMb(Number(e.target.value))}
                className="w-32 rounded-xl border border-[#CBD5E1] bg-[#F8FAFC] px-3 py-2 text-[#0F172A]"
              />
            </div>

            <label className="flex items-center gap-2.5 text-[#0F172A]">
              <input
                type="checkbox"
                checked={skipHidden}
                onChange={(e) => setSkipHidden(e.target.checked)}
              />
              Skip hidden dot-files and dot-directories
            </label>

            <label className="flex items-center gap-2.5 text-[#0F172A]">
              <input
                type="checkbox"
                checked={enableYara}
                onChange={(e) => setEnableYara(e.target.checked)}
              />
              Enable YARA signature scanning
            </label>

            <label className="flex items-center gap-2.5 text-[#0F172A]">
              <input
                type="checkbox"
                checked={enablePe}
                onChange={(e) => setEnablePe(e.target.checked)}
              />
              Enable Windows PE static analysis
            </label>

            <label className="flex items-center gap-2.5 text-[#0F172A]">
              <input
                type="checkbox"
                checked={enableAi}
                onChange={(e) => setEnableAi(e.target.checked)}
              />
              Enable local AI / ONNX feature inference
            </label>
          </div>
        </Card>

        <Card>
          <CardHeader
            title="Local Windows Security Agent"
            subtitle="Authenticated outbound connection for local file & process access"
          />
          <div className="space-y-3 text-xs text-[#475569]">
            <p>
              Connected Agents: <strong className="text-[#0F172A]">{agents.length}</strong>
            </p>
            {agents.map((a: { agentId: string; hostname: string; platform: string }) => (
              <div
                key={a.agentId}
                className="rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] p-3 font-mono text-[#0F172A]"
              >
                {a.agentId} — {a.hostname} ({a.platform})
              </div>
            ))}
            <div className="rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] p-3">
              <div className="mb-1 flex items-center gap-1.5 font-semibold text-[#0F172A]">
                <Terminal className="h-3.5 w-3.5 text-[#6366F1]" />
                Start Agent (PowerShell)
              </div>
              <code className="text-[11px] text-[#4F46E5]">cd backend; npm run agent:dev</code>
            </div>
          </div>
        </Card>

        <Card>
          <CardHeader title="Notification Preferences" />
          <div className="space-y-3 text-xs">
            <label className="flex items-center gap-2.5 text-[#0F172A]">
              <input
                type="checkbox"
                checked={notifThreat}
                onChange={(e) => setNotifThreat(e.target.checked)}
              />
              Alert when threats or suspicious files are detected
            </label>
            <label className="flex items-center gap-2.5 text-[#0F172A]">
              <input
                type="checkbox"
                checked={notifScan}
                onChange={(e) => setNotifScan(e.target.checked)}
              />
              Notify when scans complete or are cancelled
            </label>
            <label className="flex items-center gap-2.5 text-[#0F172A]">
              <input
                type="checkbox"
                checked={notifRansomware}
                onChange={(e) => setNotifRansomware(e.target.checked)}
              />
              High-priority ransomware early-warning alerts
            </label>
            <label className="flex items-center gap-2.5 text-[#0F172A]">
              <input
                type="checkbox"
                checked={notifDefender}
                onChange={(e) => setNotifDefender(e.target.checked)}
              />
              Warn if Microsoft Defender protection is unavailable
            </label>
          </div>
        </Card>

        <Card>
          <CardHeader
            title="Ransomware Early-Warning Thresholds"
            subtitle="Sliding-window heuristic limits for burst filesystem activity"
          />
          <div className="grid grid-cols-1 gap-4 text-xs sm:grid-cols-3">
            <div>
              <label className="mb-1 block text-[#64748B]">Max Modifications</label>
              <input
                type="number"
                min={5}
                max={500}
                value={maxMods}
                onChange={(e) => setMaxMods(Number(e.target.value))}
                className="w-full rounded-xl border border-[#CBD5E1] bg-[#F8FAFC] px-3 py-2 text-[#0F172A]"
              />
            </div>
            <div>
              <label className="mb-1 block text-[#64748B]">Max Renames</label>
              <input
                type="number"
                min={3}
                max={200}
                value={maxRenames}
                onChange={(e) => setMaxRenames(Number(e.target.value))}
                className="w-full rounded-xl border border-[#CBD5E1] bg-[#F8FAFC] px-3 py-2 text-[#0F172A]"
              />
            </div>
            <div>
              <label className="mb-1 block text-[#64748B]">Window (Seconds)</label>
              <input
                type="number"
                min={2}
                max={120}
                value={windowSec}
                onChange={(e) => setWindowSec(Number(e.target.value))}
                className="w-full rounded-xl border border-[#CBD5E1] bg-[#F8FAFC] px-3 py-2 text-[#0F172A]"
              />
            </div>
          </div>
        </Card>
      </div>
    </div>
  );
};
