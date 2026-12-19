import React from 'react';
import { useNavigate } from 'react-router-dom';
import { Globe, Lightbulb, Network, ShieldPlus } from 'lucide-react';
import { Recommendations } from '@/pages/Recommendations';
import { VulnerabilityAssessment } from '@/pages/VulnerabilityAssessment';
import { WebProtection } from '@/pages/WebProtection';
import { NetworkSecurity } from '@/pages/NetworkSecurity';

type DefenseTab = 'recommendations' | 'vulnerability' | 'web' | 'network';

const TABS: Array<{ id: DefenseTab; label: string; path: string; icon: React.FC<{ className?: string }> }> = [
  { id: 'recommendations', label: 'Recommendations', path: '/recommendations', icon: Lightbulb },
  { id: 'vulnerability', label: 'Vulnerability Scan', path: '/vulnerability', icon: ShieldPlus },
  { id: 'web', label: 'Web Protection', path: '/web-protection', icon: Globe },
  { id: 'network', label: 'Network & Firewall', path: '/network', icon: Network },
];

export const DefenseHub: React.FC<{ activeTab: DefenseTab }> = ({ activeTab }) => {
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

      {activeTab === 'recommendations' && <Recommendations />}
      {activeTab === 'vulnerability' && <VulnerabilityAssessment />}
      {activeTab === 'web' && <WebProtection />}
      {activeTab === 'network' && <NetworkSecurity />}
    </div>
  );
};
