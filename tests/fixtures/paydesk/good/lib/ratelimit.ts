const hits = new Map<string, { count: number; reset: number }>();

// Rate limiting for login, password reset and the AI assistant: at most `limit` requests per key per window.
export function rateLimit(key: string, limit = 5, windowMs = 60_000): boolean {
  const now = Date.now();
  const entry = hits.get(key);
  if (!entry || entry.reset < now) {
    hits.set(key, { count: 1, reset: now + windowMs });
    return true;
  }
  entry.count += 1;
  return entry.count <= limit;
}
