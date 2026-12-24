/** Counts sign-in attempts that have not succeeded, per user name and in total. Kept in memory, so a restart clears it. */
export class SignInLimiter {
  private attempts: Array<{ username: string; at: number }> = [];
  constructor(
    private readonly limits = { perUser: 5, total: 30, windowMs: 15 * 60_000 },
    private readonly now: () => number = Date.now,
  ) {}

  /** Counts the attempt before its password is checked, so parallel guesses are limited too. Returns the seconds to wait if refused. */
  begin(username: string): { allowed: true } | { allowed: false; retryAfterSeconds: number } {
    const now = this.now(),
      { perUser, total, windowMs } = this.limits;
    this.attempts = this.attempts.filter(({ at }) => now - at < windowMs);
    const own = this.attempts.filter((attempt) => attempt.username === username);
    const blocking =
      own.length >= perUser ? own[own.length - perUser] : this.attempts.length >= total ? this.attempts[0] : undefined;
    if (blocking)
      return { allowed: false, retryAfterSeconds: Math.max(1, Math.ceil((blocking.at + windowMs - now) / 1000)) };
    // The total limit also bounds this list.
    this.attempts.push({ username, at: now });
    return { allowed: true };
  }
  succeeded(username: string): void {
    this.attempts = this.attempts.filter((attempt) => attempt.username !== username);
  }
}
