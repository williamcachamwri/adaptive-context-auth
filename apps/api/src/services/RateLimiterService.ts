import { AppError } from "../utils/errors";

type Entry = {
  count: number;
  resetAt: number;
};

export class RateLimiterService {
  private store = new Map<string, Entry>();

  hit(key: string, limit: number, windowMs: number): void {
    const now = Date.now();
    const current = this.store.get(key);
    if (!current || current.resetAt <= now) {
      this.store.set(key, { count: 1, resetAt: now + windowMs });
      return;
    }

    if (current.count >= limit) {
      throw new AppError(429, "RATE_LIMITED", "Too many attempts. Please retry later.");
    }

    current.count += 1;
    this.store.set(key, current);
  }
}
