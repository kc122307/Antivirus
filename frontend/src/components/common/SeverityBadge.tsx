import React from 'react';
import { cn } from '@/utils/cn';

const STYLES: Record<string, string> = {
  clean: 'bg-[#DCFCE7] text-[#15803D] border-[#86EFAC]',
  low: 'bg-[#E0F2FE] text-[#0369A1] border-[#7DD3FC]',
  medium: 'bg-[#FEF3C7] text-[#B45309] border-[#FCD34D]',
  high: 'bg-[#FEE2E2] text-[#B91C1C] border-[#FCA5A5]',
  critical: 'bg-[#FECACA] text-[#991B1B] border-[#F87171]',
};

export const SeverityBadge: React.FC<{ severity: string; className?: string }> = ({
  severity,
  className,
}) => {
  const key = severity.toLowerCase();
  return (
    <span
      className={cn(
        'inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs font-medium capitalize',
        STYLES[key] || 'bg-slate-100 text-slate-700 border-slate-300',
        className
      )}
    >
      {severity}
    </span>
  );
};
