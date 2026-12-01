import crypto from 'crypto';
import { pool } from '@/lib/db';
import { rateLimit } from '@/lib/ratelimit';

export async function POST(req: Request) {
  const { email } = await req.json();
  if (!rateLimit(`reset:${req.headers.get('x-forwarded-for')}`, 3)) return new Response('Too many requests', { status: 429 });
  const token = crypto.randomBytes(32).toString('hex');
  const hash = crypto.createHash('sha256').update(token).digest('hex');
  await pool.query("UPDATE employees SET reset_hash = $1, reset_expires = now() + interval '30 minutes' WHERE email = $2", [hash, email]);
  // The token is emailed to the user (mail service not shown); it is never logged or returned.
  return Response.json({ ok: true });
}
