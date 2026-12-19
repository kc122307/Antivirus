import React, { useState } from 'react';
import { Bell, CheckCheck, LogOut, Menu, Moon, Radio, Sun, Wifi, WifiOff } from 'lucide-react';
import { useAuthStore } from '@/stores/authStore';
import { useSecurityStore } from '@/stores/securityStore';
import { useThemeStore } from '@/stores/themeStore';
import { authService } from '@/services/authService';
import { disconnectSocket } from '@/services/socketService';
import { api } from '@/services/api';
import { SeverityBadge } from '@/components/common/SeverityBadge';
import { formatDateTime } from '@/utils/format';

export const TopNav: React.FC<{ onOpenMenu: () => void }> = ({ onOpenMenu }) => {
  const { user, logout } = useAuthStore();
  const { realTimeActive, agentConnected, notifications, setNotifications } = useSecurityStore();
  const { theme, toggleTheme } = useThemeStore();
  const [notifOpen, setNotifOpen] = useState(false);

  const unreadCount = notifications.filter((n) => !n.read).length;

  const handleLogout = async () => {
    try {
      await authService.logout();
    } catch {
      // ignore
    }
    disconnectSocket();
    logout();
  };

  const handleMarkAllRead = async () => {
    try {
      await api.post('/notifications/read-all');
      setNotifications(notifications.map((n) => ({ ...n, read: true })));
    } catch {
      // ignore
    }
  };

  return (
    <header className="sticky top-0 z-20 flex h-16 items-center justify-between gap-3 border-b border-[#E2E8F0] bg-white/85 px-4 backdrop-blur-md dark:border-[#263449] dark:bg-[#0B1220]/90 sm:px-6">
      <div className="flex items-center gap-2 text-xs sm:gap-3">
        <button
          type="button"
          onClick={onOpenMenu}
          className="rounded-lg border border-[#E2E8F0] bg-white p-2 text-[#0F172A] hover:bg-[#F8FAFC] dark:border-[#263449] dark:bg-[#172438] dark:text-[#F8FAFC] lg:hidden"
          aria-label="Open navigation"
        >
          <Menu className="h-4 w-4" />
        </button>

        <div
          className={`flex items-center gap-1.5 rounded-full border px-2.5 py-1 sm:px-3 ${
            realTimeActive
              ? 'border-[#86EFAC] bg-[#DCFCE7] text-[#15803D] dark:border-[#22C55E]/30 dark:bg-[#22C55E]/15 dark:text-[#22C55E]'
              : 'border-[#E2E8F0] bg-[#F8FAFC] text-[#64748B] dark:border-[#263449] dark:bg-[#172438] dark:text-[#94A3B8]'
          }`}
        >
          <Radio className="h-3.5 w-3.5" />
          <span className="hidden sm:inline">
            Real-Time: {realTimeActive ? 'Active' : 'Paused'}
          </span>
          <span className="sm:hidden">{realTimeActive ? 'On' : 'Off'}</span>
        </div>

        <div
          className={`hidden items-center gap-1.5 rounded-full border px-3 py-1 sm:flex ${
            agentConnected
              ? 'border-[#C7D2FE] bg-[#EEF2FF] text-[#4F46E5] dark:border-[#38BDF8]/30 dark:bg-[#38BDF8]/15 dark:text-[#38BDF8]'
              : 'border-[#E2E8F0] bg-[#F8FAFC] text-[#64748B] dark:border-[#263449] dark:bg-[#172438] dark:text-[#94A3B8]'
          }`}
        >
          {agentConnected ? <Wifi className="h-3.5 w-3.5" /> : <WifiOff className="h-3.5 w-3.5" />}
          <span>Agent: {agentConnected ? 'Connected' : 'Local Engine'}</span>
        </div>
      </div>

      <div className="flex items-center gap-2.5 sm:gap-3">
        <button
          type="button"
          onClick={toggleTheme}
          className="rounded-full border border-[#E2E8F0] bg-white p-2 text-[#475569] hover:bg-[#F8FAFC] hover:text-[#0F172A] dark:border-[#263449] dark:bg-[#172438] dark:text-[#94A3B8] dark:hover:text-[#F8FAFC]"
          title={theme === 'dark' ? 'Switch to Light Mode' : 'Switch to Dark Mode'}
          aria-label="Toggle theme"
        >
          {theme === 'dark' ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
        </button>

        <div className="relative">
          <button
            type="button"
            onClick={() => setNotifOpen((v) => !v)}
            className="relative rounded-full border border-[#E2E8F0] bg-white p-2 text-[#475569] hover:bg-[#F8FAFC] hover:text-[#0F172A] dark:border-[#263449] dark:bg-[#172438] dark:text-[#94A3B8] dark:hover:text-[#F8FAFC]"
            aria-label="Notifications"
          >
            <Bell className="h-4 w-4" />
            {unreadCount > 0 && (
              <span className="absolute -right-1 -top-1 flex h-4 w-4 items-center justify-center rounded-full bg-[#EF4444] text-[10px] font-bold text-white">
                {unreadCount > 9 ? '9+' : unreadCount}
              </span>
            )}
          </button>

          {notifOpen && (
            <div className="fixed right-4 top-16 z-30 w-[calc(100vw-2rem)] max-w-sm rounded-2xl border border-[#E2E8F0] bg-white p-3 shadow-xl dark:border-[#263449] dark:bg-[#172438] sm:absolute sm:right-0 sm:top-auto sm:mt-2 sm:w-80">
              <div className="mb-2 flex items-center justify-between border-b border-[#E2E8F0] pb-2 dark:border-[#263449]">
                <span className="text-xs font-semibold text-[#0F172A] dark:text-[#F8FAFC]">
                  Security Notifications
                </span>
                {unreadCount > 0 && (
                  <button
                    type="button"
                    onClick={handleMarkAllRead}
                    className="flex items-center gap-1 text-[11px] font-medium text-[#059669] hover:underline dark:text-[#38BDF8]"
                  >
                    <CheckCheck className="h-3 w-3" />
                    Mark all read
                  </button>
                )}
              </div>
              <div className="max-h-72 space-y-2 overflow-y-auto">
                {notifications.length === 0 ? (
                  <p className="py-4 text-center text-xs text-[#64748B] dark:text-[#94A3B8]">
                    No notifications yet.
                  </p>
                ) : (
                  notifications.map((n) => (
                    <div
                      key={n._id}
                      className={`rounded-xl border p-2.5 text-xs ${
                        n.read
                          ? 'border-[#E2E8F0] bg-[#F8FAFC] opacity-80 dark:border-[#263449]/70 dark:bg-[#0B1220]/50'
                          : 'border-[#C7D2FE] bg-[#EEF2FF]/60 dark:border-[#38BDF8]/30 dark:bg-[#101B2B]'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-medium text-[#0F172A] dark:text-[#F8FAFC]">
                          {n.title}
                        </span>
                        <SeverityBadge severity={n.severity} />
                      </div>
                      <p className="mt-1 text-[#475569] dark:text-[#94A3B8]">{n.message}</p>
                      <p className="mt-1 text-[10px] text-[#94A3B8]">
                        {formatDateTime(n.createdAt)}
                      </p>
                    </div>
                  ))
                )}
              </div>
            </div>
          )}
        </div>

        <div className="flex items-center gap-2 border-l border-[#E2E8F0] pl-3 dark:border-[#263449] sm:gap-3 sm:pl-4">
          <div className="hidden text-right sm:block">
            <div className="text-xs font-medium text-[#0F172A] dark:text-[#F8FAFC]">
              {user?.name || 'User'}
            </div>
            <div className="text-[11px] text-[#64748B] dark:text-[#94A3B8]">{user?.email}</div>
          </div>
          <button
            type="button"
            onClick={handleLogout}
            className="rounded-full border border-[#E2E8F0] bg-white p-2 text-[#475569] hover:bg-[#FEE2E2] hover:text-[#DC2626] dark:border-[#263449] dark:bg-[#172438] dark:text-[#94A3B8] dark:hover:text-[#EF4444]"
            title="Sign out"
          >
            <LogOut className="h-4 w-4" />
          </button>
        </div>
      </div>
    </header>
  );
};
