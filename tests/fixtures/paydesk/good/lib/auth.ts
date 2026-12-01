import bcrypt from 'bcryptjs';
import { SignJWT, jwtVerify } from 'jose';
import { cookies } from 'next/headers';
import { JWT_SECRET } from './config';

export type Session = { sub: string; role: 'employee' | 'hr' | 'admin' };

export async function verifyPassword(password: string, hash: string) {
  return bcrypt.compare(password, hash);
}

export async function issueSession(user: { id: string; role: Session['role'] }) {
  return new SignJWT({ role: user.role })
    .setProtectedHeader({ alg: 'HS256' })
    .setSubject(user.id)
    .setAudience('paydesk')
    .setIssuedAt()
    .setExpirationTime('30m')
    .sign(JWT_SECRET);
}

export async function verifySession(token: string | undefined): Promise<Session | null> {
  if (!token) return null;
  try {
    const { payload } = await jwtVerify(token, JWT_SECRET, { algorithms: ['HS256'], audience: 'paydesk' });
    return { sub: String(payload.sub), role: payload.role as Session['role'] };
  } catch {
    return null;
  }
}

export async function requireSession(): Promise<Session> {
  const session = await verifySession((await cookies()).get('session')?.value);
  if (!session) throw new Response('login required', { status: 401 });
  return session;
}

export async function requireRole(...roles: Session['role'][]): Promise<Session> {
  const session = await requireSession();
  if (!roles.includes(session.role)) throw new Response('forbidden', { status: 403 });
  return session;
}
