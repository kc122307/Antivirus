import React from 'react';
import { LucideIcon } from 'lucide-react';

export const EmptyState: React.FC<{
  icon: LucideIcon;
  title: string;
  description: string;
  action?: React.ReactNode;
}> = ({ icon: Icon, title, description, action }) => (
  <div className="flex flex-col items-center justify-center rounded-xl border border-dashed border-[#CBD5E1] bg-[#F8FAFC] px-6 py-10 text-center">
    <div className="mb-3 rounded-full bg-[#EEF2FF] p-3 text-[#6366F1]">
      <Icon className="h-6 w-6" />
    </div>
    <h4 className="text-sm font-semibold text-[#0F172A]">{title}</h4>
    <p className="mt-1 max-w-md text-xs text-[#64748B]">{description}</p>
    {action && <div className="mt-4">{action}</div>}
  </div>
);
