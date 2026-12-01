import { NextResponse, type NextRequest } from 'next/server';
import { verifySession } from '@/lib/auth';

export function middleware(req: NextRequest) {
  const token = req.cookies.get('session')?.value;
  if (!token || !verifySession(token)) {
    return NextResponse.redirect(new URL('/login', req.url));
  }
  return NextResponse.next();
}

// Pages are protected; the API protects itself.
export const config = { matcher: ['/employees/:path*', '/assistant/:path*'] };
