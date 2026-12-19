import React, { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { useForm } from 'react-hook-form';
import { zodResolver } from '@hookform/resolvers/zod';
import { z } from 'zod';
import { Shield } from 'lucide-react';
import { authService } from '@/services/authService';
import { useAuthStore } from '@/stores/authStore';
import { Button } from '@/components/common/Button';

const loginSchema = z.object({
  email: z.string().email('Enter a valid email address'),
  password: z.string().min(1, 'Password is required'),
});

type LoginForm = z.infer<typeof loginSchema>;

export const Login: React.FC = () => {
  const navigate = useNavigate();
  const setAuth = useAuthStore((s) => s.setAuth);
  const [serverError, setServerError] = useState<string | null>(null);

  const {
    register,
    handleSubmit,
    formState: { errors, isSubmitting },
  } = useForm<LoginForm>({
    resolver: zodResolver(loginSchema),
  });

  const onSubmit = async (data: LoginForm) => {
    setServerError(null);
    try {
      const res = await authService.login(data.email, data.password);
      setAuth(res.token, res.user);
      navigate('/');
    } catch (err: unknown) {
      const msg =
        (err as { response?: { data?: { error?: { message?: string } } } })?.response?.data?.error
          ?.message || 'Sign in failed. Verify your credentials and backend connection.';
      setServerError(msg);
    }
  };

  return (
    <div className="flex min-h-screen items-center justify-center bg-[#F4F7FB] px-4">
      <div className="w-full max-w-md rounded-2xl border border-[#E2E8F0] bg-white p-8 shadow-lg shadow-slate-200/70">
        <div className="mb-6 flex items-center gap-3">
          <div className="flex h-11 w-11 items-center justify-center rounded-xl bg-[#EEF2FF] text-[#6366F1]">
            <Shield className="h-6 w-6" />
          </div>
          <div>
            <h1 className="text-xl font-bold text-[#0F172A]">KunalShield</h1>
            <p className="text-xs text-[#64748B]">Your Laptop. Your Security. Your Control.</p>
          </div>
        </div>

        <h2 className="text-lg font-semibold text-[#0F172A]">Sign in to your security console</h2>
        <p className="mt-1 text-xs text-[#64748B]">
          Authenticate to manage scans, real-time protection, and quarantine.
        </p>

        {serverError && (
          <div className="mt-4 rounded-xl border border-[#FCA5A5] bg-[#FEE2E2] p-3 text-xs text-[#B91C1C]">
            {serverError}
          </div>
        )}

        <form onSubmit={handleSubmit(onSubmit)} className="mt-6 space-y-4">
          <div>
            <label className="mb-1.5 block text-xs font-medium text-[#475569]">Email</label>
            <input
              type="email"
              {...register('email')}
              placeholder="kunal@example.com"
              className="w-full rounded-xl border border-[#CBD5E1] bg-white px-3.5 py-2.5 text-sm text-[#0F172A] focus:border-[#10B981] focus:outline-none"
            />
            {errors.email && (
              <p className="mt-1 text-xs text-[#DC2626]">{errors.email.message}</p>
            )}
          </div>

          <div>
            <label className="mb-1.5 block text-xs font-medium text-[#475569]">Password</label>
            <input
              type="password"
              {...register('password')}
              placeholder="••••••••"
              className="w-full rounded-xl border border-[#CBD5E1] bg-white px-3.5 py-2.5 text-sm text-[#0F172A] focus:border-[#10B981] focus:outline-none"
            />
            {errors.password && (
              <p className="mt-1 text-xs text-[#DC2626]">{errors.password.message}</p>
            )}
          </div>

          <Button type="submit" className="w-full" disabled={isSubmitting}>
            {isSubmitting ? 'Signing in...' : 'Sign In'}
          </Button>
        </form>

        <p className="mt-5 text-center text-xs text-[#64748B]">
          First time setting up KunalShield?{' '}
          <Link to="/register" className="font-medium text-[#059669] hover:underline">
            Create an account
          </Link>
        </p>
      </div>
    </div>
  );
};
