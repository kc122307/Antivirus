import React from 'react';
import { useNavigate } from 'react-router-dom';
import { Activity, Radio } from 'lucide-react';
import { RealTimeProtection } from '@/pages/RealTimeProtection';
import { ActivityMonitor } from '@/pages/ActivityMonitor';

type ProtectionTab = 'realtime' | 'activity';

const TABS: Array<{ id: ProtectionTab; label: string; path: string; icon: React.FC<{ className?: string }> }> = [
  { id: 'realtime', label: 'Folder & Ransomware Shield', path: '/protection', icon: Radio },
  { id: 'activity', label: 'Process & Startup Monitor', path: '/activity', icon: Activity },
];

export const ProtectionHub: React.FC<{ activeTab: ProtectionTab }> = ({ activeTab }) => {
  const navigate = useNavigate();

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap gap-2 border-b border-[#E2E8F0] pb-3 dark:border-[#263449]">
        {TABS.map((t) => {
          const Icon = t.icon;
          const active = t.id === activeTab;
          return (
            <button
              key={t.id}
              type="button"
              onClick={() => navigate(t.path)}
              className={`inline-flex items-center gap-2 rounded-full px-4 py-1.5 text-xs font-semibold transition-colors ${
                active
                  ? 'bg-[#10B981] text-white dark:bg-[#38BDF8] dark:text-[#0B1220]'
                  : 'bg-white text-[#475569] border border-[#E2E8F0] hover:text-[#0F172A] dark:bg-[#172438] dark:text-[#94A3B8] dark:border-[#263449] dark:hover:text-[#F8FAFC]'
              }`}
            >
              <Icon className="h-3.5 w-3.5" />
              {t.label}
            </button>
          );
        })}
      </div>

      {activeTab === 'realtime' && <RealTimeProtection />}
      {activeTab === 'activity' && <ActivityMonitor />}
    </div>
  );
};
