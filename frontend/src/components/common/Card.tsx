import React from 'react';
import { cn } from '@/utils/cn';

export const Card: React.FC<React.HTMLAttributes<HTMLDivElement>> = ({
  className,
  children,
  ...props
}) => (
  <div
    className={cn(
      'rounded-2xl border border-[#E2E8F0] bg-white p-6 shadow-sm shadow-slate-200/60 dark:border-[#263449] dark:bg-[#172438] dark:shadow-none',
      className
    )}
    {...props}
  >
    {children}
  </div>
);

export const CardHeader: React.FC<{
  title: string;
  subtitle?: string;
  action?: React.ReactNode;
}> = ({ title, subtitle, action }) => (
  <div className="mb-4 flex items-start justify-between gap-4">
    <div>
      <h3 className="text-base font-semibold text-[#0F172A] dark:text-[#F8FAFC]">{title}</h3>
      {subtitle && <p className="mt-0.5 text-xs text-[#64748B] dark:text-[#94A3B8]">{subtitle}</p>}
    </div>
    {action}
  </div>
);
