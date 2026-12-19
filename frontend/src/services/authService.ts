import { api } from './api';
import { User } from '@/types';

export const authService = {
  async login(email: string, password: string): Promise<{ token: string; user: User }> {
    const res = await api.post('/auth/login', { email, password });
    return res.data.data;
  },

  async register(name: string, email: string, password: string): Promise<{ token: string; user: User }> {
    const res = await api.post('/auth/register', { name, email, password });
    return res.data.data;
  },

  async me(): Promise<User> {
    const res = await api.get('/auth/me');
    return res.data.data;
  },

  async logout(): Promise<void> {
    await api.post('/auth/logout');
  },
};
