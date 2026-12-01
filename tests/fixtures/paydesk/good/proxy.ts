import { NextResponse, type NextRequest } from 'next/server';
import { verifySession } from '@/lib/auth';

const PUBLIC = ['/login', '/api/login', '/api/password-reset', '/auth/callback'];

export async function proxy(req: NextRequest) {
  if (PUBLIC.some((p) => req.nextUrl.pathname === p)) return NextResponse.next();
  const session = await verifySession(req.cookies.get('session')?.value);
  if (!session) {
    if (req.nextUrl.pathname.startsWith('/api/')) return NextResponse.json({ error: 'login required' }, { status: 401 });
    return NextResponse.redirect(new URL('/login', req.url));
  }
  return NextResponse.next();
}

// Every page and API route goes through the login check; static assets are left out.
export const config = { matcher: ['/((?!_next/static|_next/image|favicon.ico).*)'] };
