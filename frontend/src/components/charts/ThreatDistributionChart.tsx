import React from 'react';
import { Bar, BarChart, CartesianGrid, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';

const COLORS: Record<string, string> = {
  clean: '#10B981',
  low: '#3B82F6',
  medium: '#F59E0B',
  high: '#EF4444',
  critical: '#DC2626',
};

export const ThreatDistributionChart: React.FC<{
  data: Array<{ severity: string; count: number }>;
}> = ({ data }) => {
  if (!data || data.length === 0) {
    return (
      <div className="flex h-60 items-center justify-center text-xs text-[#64748B]">
        No threat detections recorded yet.
      </div>
    );
  }

  return (
    <div className="h-60 w-full">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={data} margin={{ top: 10, right: 12, left: 0, bottom: 0 }}>
          <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" />
          <XAxis dataKey="severity" stroke="#64748B" fontSize={11} />
          <YAxis stroke="#64748B" fontSize={11} allowDecimals={false} />
          <Tooltip
            contentStyle={{
              backgroundColor: '#FFFFFF',
              borderColor: '#E2E8F0',
              borderRadius: '10px',
              color: '#0F172A',
              fontSize: '12px',
            }}
          />
          <Bar dataKey="count" name="Detections" radius={[6, 6, 0, 0]}>
            {data.map((entry) => (
              <Cell
                key={entry.severity}
                fill={COLORS[entry.severity.toLowerCase()] || '#6366F1'}
              />
            ))}
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
};
