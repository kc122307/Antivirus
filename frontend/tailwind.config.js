/** @type {import('tailwindcss').Config} */
export default {
  darkMode: ['class'],
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        background: '#0B1220',
        sidebar: '#101B2B',
        card: '#172438',
        accent: {
          DEFAULT: '#38BDF8',
          foreground: '#0B1220',
        },
        success: '#22C55E',
        warning: '#F59E0B',
        danger: '#EF4444',
        foreground: '#F8FAFC',
        muted: {
          DEFAULT: '#1E293B',
          foreground: '#94A3B8',
        },
        border: '#263449',
      },
      fontFamily: {
        sans: ['Inter', 'system-ui', '-apple-system', 'Segoe UI', 'sans-serif'],
        mono: ['JetBrains Mono', 'Cascadia Code', 'Consolas', 'monospace'],
      },
    },
  },
  plugins: [],
};
