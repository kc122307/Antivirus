import React, { useEffect, useState } from 'react';
import { Outlet } from 'react-router-dom';
import { useQueryClient } from '@tanstack/react-query';
import { Sidebar } from './Sidebar';
import { TopNav } from './TopNav';
import { useAuthStore } from '@/stores/authStore';
import { useSecurityStore } from '@/stores/securityStore';
import { connectSocket } from '@/services/socketService';
import { api } from '@/services/api';

export const MainLayout: React.FC = () => {
  const token = useAuthStore((s) => s.token);
  const queryClient = useQueryClient();
  const { setNotifications, setRealTimeActive } = useSecurityStore();
  const [sidebarOpen, setSidebarOpen] = useState(false);

  useEffect(() => {
    if (!token) return;
    const sock = connectSocket(token);

    const refreshAll = () => {
      void queryClient.invalidateQueries({ queryKey: ['dashboard-overview'] });
      void queryClient.invalidateQueries({ queryKey: ['dashboard-statistics'] });
      void queryClient.invalidateQueries({ queryKey: ['dashboard-recent'] });
      void queryClient.invalidateQueries({ queryKey: ['threats'] });
      void queryClient.invalidateQueries({ queryKey: ['quarantine'] });
      void queryClient.invalidateQueries({ queryKey: ['scans'] });
    };

    sock.on('scan:completed', refreshAll);
    sock.on('scan:cancelled', refreshAll);
    sock.on('threat:detected', refreshAll);
    sock.on('quarantine:updated', refreshAll);

    api
      .get('/notifications')
      .then((res) => setNotifications(res.data.data || []))
      .catch(() => {});

    api
      .get('/monitoring/status')
      .then((res) => setRealTimeActive(Boolean(res.data.data?.running)))
      .catch(() => {});

    return () => {
      sock.off('scan:completed', refreshAll);
      sock.off('scan:cancelled', refreshAll);
      sock.off('threat:detected', refreshAll);
      sock.off('quarantine:updated', refreshAll);
    };
  }, [token, queryClient, setNotifications, setRealTimeActive]);

  return (
    <div className="min-h-screen bg-transparent text-[#0F172A] dark:text-[#F8FAFC]">
      <Sidebar open={sidebarOpen} onClose={() => setSidebarOpen(false)} />
      <div className="lg:pl-64">
        <TopNav onOpenMenu={() => setSidebarOpen(true)} />
        <main className="mx-auto max-w-7xl p-4 sm:p-6">
          <Outlet />
        </main>
      </div>
    </div>
  );
};
