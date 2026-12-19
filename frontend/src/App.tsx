import React from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { useAuthStore } from '@/stores/authStore';
import { MainLayout } from '@/components/layout/MainLayout';
import { Dashboard } from '@/pages/Dashboard';
import { ScannerHub } from '@/pages/hubs/ScannerHub';
import { ProtectionHub } from '@/pages/hubs/ProtectionHub';
import { ThreatsHub } from '@/pages/hubs/ThreatsHub';
import { DefenseHub } from '@/pages/hubs/DefenseHub';
import { SystemToolsHub } from '@/pages/hubs/SystemToolsHub';
import { AIIntelligence } from '@/pages/AIIntelligence';
import { Settings } from '@/pages/Settings';
import { Login } from '@/pages/Login';
import { Register } from '@/pages/Register';

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      retry: 1,
      refetchOnWindowFocus: false,
    },
  },
});

const ProtectedRoute: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const token = useAuthStore((s) => s.token);
  if (!token) {
    return <Navigate to="/login" replace />;
  }
  return <>{children}</>;
};

export const App: React.FC = () => {
  return (
    <QueryClientProvider client={queryClient}>
      <BrowserRouter>
        <Routes>
          <Route path="/login" element={<Login />} />
          <Route path="/register" element={<Register />} />
          <Route
            path="/"
            element={
              <ProtectedRoute>
                <MainLayout />
              </ProtectedRoute>
            }
          >
            <Route index element={<Dashboard />} />
            <Route path="scan/quick" element={<ScannerHub activeTab="quick" />} />
            <Route path="scan/full" element={<ScannerHub activeTab="full" />} />
            <Route path="scan/custom" element={<ScannerHub activeTab="custom" />} />
            <Route path="history" element={<ScannerHub activeTab="history" />} />

            <Route path="protection" element={<ProtectionHub activeTab="realtime" />} />
            <Route path="activity" element={<ProtectionHub activeTab="activity" />} />

            <Route path="threats" element={<ThreatsHub activeTab="threats" />} />
            <Route path="quarantine" element={<ThreatsHub activeTab="quarantine" />} />

            <Route path="ai-intelligence" element={<AIIntelligence />} />

            <Route path="recommendations" element={<DefenseHub activeTab="recommendations" />} />
            <Route path="vulnerability" element={<DefenseHub activeTab="vulnerability" />} />
            <Route path="web-protection" element={<DefenseHub activeTab="web" />} />
            <Route path="network" element={<DefenseHub activeTab="network" />} />

            <Route path="defender" element={<SystemToolsHub activeTab="defender" />} />
            <Route path="privacy" element={<SystemToolsHub activeTab="privacy" />} />

            <Route path="settings" element={<Settings />} />
          </Route>
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </BrowserRouter>
    </QueryClientProvider>
  );
};

export default App;
