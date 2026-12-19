import React from 'react';
import { NavLink, useLocation } from 'react-router-dom';
import {
  Brain,
  LayoutDashboard,
  Radio,
  ScanSearch,
  Settings,
  Shield,
  ShieldAlert,
  ShieldCheck,
  ShieldPlus,
  X,
} from 'lucide-react';
import { cn } from '@/utils/cn';
import { useSecurityStore } from '@/stores/securityStore';

const NAV_ITEMS = [
  { to: '/', label: 'Security Center', icon: LayoutDashboard, matchPrefixes: ['/'] },
  {
    to: '/scan/quick',
    label: 'Scanner & History',
    icon: ScanSearch,
    matchPrefixes: ['/scan/', '/history'],
  },
  {
    to: '/protection',
    label: 'Protection & Activity',
    icon: Radio,
    matchPrefixes: ['/protection', '/activity'],
  },
  {
    to: '/threats',
    label: 'Threats & Quarantine',
    icon: ShieldAlert,
    matchPrefixes: ['/threats', '/quarantine'],
  },
  {
    to: '/ai-intelligence',
    label: 'AI & Signatures',
    icon: Brain,
    matchPrefixes: ['/ai-intelligence'],
  },
  {
    to: '/recommendations',
    label: 'System & Web Defense',
    icon: ShieldPlus,
    matchPrefixes: ['/recommendations', '/vulnerability', '/web-protection', '/network'],
  },
  {
    to: '/defender',
    label: 'Defender & Privacy',
    icon: ShieldCheck,
    matchPrefixes: ['/defender', '/privacy'],
  },
  { to: '/settings', label: 'Settings', icon: Settings, matchPrefixes: ['/settings'] },
];

export const Sidebar: React.FC<{ open: boolean; onClose: () => void }> = ({
  open,
  onClose,
}) => {
  const realTimeActive = useSecurityStore((s) => s.realTimeActive);
  const { pathname } = useLocation();

  return (
    <>
      {open && (
        <div
          className="fixed inset-0 z-30 bg-slate-900/40 backdrop-blur-sm lg:hidden"
          onClick={onClose}
        />
      )}

      <aside
        className={cn(
          'fixed inset-y-0 left-0 z-40 flex w-64 flex-col border-r border-[#E2E8F0] bg-white transition-transform duration-200 dark:border-[#263449] dark:bg-[#101B2B] lg:translate-x-0',
          open ? 'translate-x-0' : '-translate-x-full'
        )}
      >
        <div className="flex h-16 items-center justify-between px-5">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-gradient-to-br from-[#EEF2FF] to-[#D1FAE5] text-[#6366F1] ring-1 ring-[#6366F1]/25 dark:from-[#38BDF8]/20 dark:to-[#22C55E]/20 dark:text-[#38BDF8] dark:ring-[#38BDF8]/30">
              <Shield className="h-5 w-5" />
            </div>
            <div className="text-base font-bold tracking-tight text-[#0F172A] dark:text-[#F8FAFC]">
              KunalShield
            </div>
          </div>

          <button
            type="button"
            onClick={onClose}
            className="rounded-lg p-1.5 text-[#64748B] hover:bg-[#F1F5F9] dark:text-[#94A3B8] dark:hover:bg-[#172438] lg:hidden"
            aria-label="Close navigation"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <nav className="flex-1 space-y-1.5 overflow-y-auto px-3 py-3">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const isActive =
              item.to === '/'
                ? pathname === '/'
                : item.matchPrefixes.some((p) => pathname.startsWith(p));

            return (
              <NavLink
                key={item.to}
                to={item.to}
                onClick={onClose}
                className={cn(
                  'flex items-center gap-3 rounded-xl px-3.5 py-2.5 text-sm font-medium transition-all',
                  isActive
                    ? 'bg-[#EEF2FF] text-[#0F172A] ring-1 ring-[#6366F1]/20 dark:bg-[#172438] dark:text-[#F8FAFC] dark:ring-[#38BDF8]/30'
                    : 'text-[#475569] hover:bg-[#F8FAFC] hover:text-[#0F172A] dark:text-[#94A3B8] dark:hover:bg-[#172438]/60 dark:hover:text-[#F8FAFC]'
                )}
              >
                <Icon
                  className={cn(
                    'h-4 w-4 shrink-0',
                    isActive
                      ? 'text-[#6366F1] dark:text-[#38BDF8]'
                      : 'text-[#64748B] dark:text-[#94A3B8]'
                  )}
                />
                <span>{item.label}</span>
              </NavLink>
            );
          })}
        </nav>

        <div className="p-3">
          <div className="flex items-center gap-3 rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] p-3 dark:border-[#263449] dark:bg-[#172438]">
            <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full bg-[#D1FAE5] text-[#059669] dark:bg-[#22C55E]/15 dark:text-[#22C55E]">
              <ShieldCheck className="h-4 w-4" />
            </div>
            <div className="min-w-0">
              <div className="truncate text-xs font-semibold text-[#0F172A] dark:text-[#F8FAFC]">
                KunalShield Active
              </div>
              <div className="truncate text-[11px] text-[#64748B] dark:text-[#94A3B8]">
                {realTimeActive ? 'Real-time shield is on' : 'Your PC is monitored'}
              </div>
            </div>
          </div>
        </div>
      </aside>
    </>
  );
};
