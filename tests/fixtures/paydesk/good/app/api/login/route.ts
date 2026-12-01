import { NextResponse } from 'next/server';
import { z } from 'zod';
import { findEmployeeByEmail } from '@/lib/db';
import { issueSession, verifyPassword } from '@/lib/auth';
import { rateLimit } from '@/lib/ratelimit';
import { securityEvent } from '@/lib/audit';

const Body = z.object({ email: z.string().email(), password: z.string().min(1).max(200) });

export async function POST(req: Request) {
  const ip = req.headers.get('x-forwarded-for');
  if (!rateLimit(`login:${ip}`)) return NextResponse.json({ error: 'Too many attempts' }, { status: 429 });
  const parsed = Body.safeParse(await req.json());
  if (!parsed.success) return NextResponse.json({ error: 'Incorrect email or password' }, { status: 401 });
  const user = await findEmployeeByEmail(parsed.data.email);
  if (!user || !user.active || !(await verifyPassword(parsed.data.password, user.password_hash))) {
    await securityEvent('login-failed', user?.id ?? null, ip);
    return NextResponse.json({ error: 'Incorrect email or password' }, { status: 401 });
  }
  await securityEvent('login', user.id, ip);
  const res = NextResponse.json({ ok: true });
  res.cookies.set('session', await issueSession(user), { httpOnly: true, secure: true, sameSite: 'strict', maxAge: 1800 });
  return res;
}
