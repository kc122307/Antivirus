import React from 'react';
import { cn } from '@/utils/cn';

interface ButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: 'primary' | 'secondary' | 'danger' | 'ghost' | 'outline';
  size?: 'sm' | 'md' | 'lg';
}

export const Button: React.FC<ButtonProps> = ({
  variant = 'primary',
  size = 'md',
  className,
  children,
  disabled,
  ...props
}) => {
  const base =
    'inline-flex items-center justify-center gap-2 rounded-full font-semibold transition-all duration-150 focus:outline-none focus:ring-2 focus:ring-[#38BDF8]/50 disabled:opacity-50 disabled:pointer-events-none';

  const variants: Record<NonNullable<ButtonProps['variant']>, string> = {
    primary:
      'bg-[#10B981] text-white hover:bg-[#059669] dark:bg-[#38BDF8] dark:text-[#0B1220] dark:hover:bg-[#38BDF8]/90',
    secondary:
      'bg-white text-[#0F172A] hover:bg-[#F1F5F9] border border-[#CBD5E1] dark:bg-[#1E293B] dark:text-[#F8FAFC] dark:border-[#263449] dark:hover:bg-[#283548]',
    danger: 'bg-[#EF4444] text-white hover:bg-[#DC2626]',
    ghost:
      'text-[#475569] hover:text-[#0F172A] hover:bg-[#E2E8F0]/60 dark:text-[#94A3B8] dark:hover:text-[#F8FAFC] dark:hover:bg-[#1E293B]',
    outline:
      'border border-[#10B981] text-[#059669] hover:bg-[#10B981]/10 dark:border-[#38BDF8]/60 dark:text-[#38BDF8] dark:hover:bg-[#38BDF8]/10',
  };

  const sizes: Record<NonNullable<ButtonProps['size']>, string> = {
    sm: 'px-4 py-1.5 text-xs',
    md: 'px-5 py-2.5 text-sm',
    lg: 'px-6 py-3 text-sm',
  };

  return (
    <button
      className={cn(base, variants[variant], sizes[size], className)}
      disabled={disabled}
      {...props}
    >
      {children}
    </button>
  );
};
