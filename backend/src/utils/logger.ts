type LogLevel = 'info' | 'warn' | 'error' | 'debug';

function formatMessage(level: LogLevel, scope: string, message: string, meta?: unknown): string {
  const ts = new Date().toISOString();
  const base = `[${ts}] [${level.toUpperCase()}] [${scope}] ${message}`;
  if (meta !== undefined) {
    try {
      return `${base} ${JSON.stringify(meta)}`;
    } catch {
      return `${base} [unserializable meta]`;
    }
  }
  return base;
}

export const logger = {
  info(scope: string, message: string, meta?: unknown): void {
    console.log(formatMessage('info', scope, message, meta));
  },
  warn(scope: string, message: string, meta?: unknown): void {
    console.warn(formatMessage('warn', scope, message, meta));
  },
  error(scope: string, message: string, meta?: unknown): void {
    console.error(formatMessage('error', scope, message, meta));
  },
  debug(scope: string, message: string, meta?: unknown): void {
    if (process.env.NODE_ENV !== 'production') {
      console.debug(formatMessage('debug', scope, message, meta));
    }
  },
};
