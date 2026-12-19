import React from 'react';
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';

interface TimelinePoint {
  date: string;
  scannedFiles: number;
  threatsDetected: number;
  suspiciousFiles: number;
}

export const ScanTimelineChart: React.FC<{ data: TimelinePoint[] }> = ({ data }) => {
  if (!data || data.length === 0) {
    return (
      <div className="flex h-60 items-center justify-center text-xs text-[#64748B]">
        No scan history available yet. Run a scan to view activity over time.
      </div>
    );
  }

  const formatted = data.map((d) => ({
    ...d,
    label: new Date(d.date).toLocaleDateString(undefined, { month: 'short', day: 'numeric' }),
  }));

  return (
    <div className="h-60 w-full">
      <ResponsiveContainer width="100%" height="100%">
        <AreaChart data={formatted} margin={{ top: 10, right: 12, left: 0, bottom: 0 }}>
          <defs>
            <linearGradient id="scanFilesGrad" x1="0" y1="0" x2="0" y2="1">
              <stop offset="5%" stopColor="#6366F1" stopOpacity={0.28} />
              <stop offset="95%" stopColor="#6366F1" stopOpacity={0} />
            </linearGradient>
          </defs>
          <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" />
          <XAxis dataKey="label" stroke="#64748B" fontSize={11} />
          <YAxis stroke="#64748B" fontSize={11} />
          <Tooltip
            contentStyle={{
              backgroundColor: '#FFFFFF',
              borderColor: '#E2E8F0',
              borderRadius: '10px',
              color: '#0F172A',
              fontSize: '12px',
            }}
          />
          <Area
            type="monotone"
            dataKey="scannedFiles"
            name="Files Scanned"
            stroke="#6366F1"
            fill="url(#scanFilesGrad)"
            strokeWidth={2}
          />
          <Area
            type="monotone"
            dataKey="threatsDetected"
            name="Threats"
            stroke="#EF4444"
            fill="transparent"
            strokeWidth={2}
          />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  );
};
