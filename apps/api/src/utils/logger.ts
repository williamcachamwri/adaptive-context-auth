export const logger = {
  info(message: string, metadata?: Record<string, unknown>): void {
    console.log(`[INFO] ${message}`, metadata ?? "");
  },
  warn(message: string, metadata?: Record<string, unknown>): void {
    console.warn(`[WARN] ${message}`, metadata ?? "");
  },
  error(message: string, metadata?: Record<string, unknown>): void {
    console.error(`[ERROR] ${message}`, metadata ?? "");
  }
};
