import { NextResponse } from 'next/server';

export async function GET(req: Request) {
  const next = new URL(req.url).searchParams.get('next') ?? '/';
  // Only same-site paths: "/payslips" yes, "//evil.example" or "https://evil.example" no.
  const safe = next.startsWith('/') && !next.startsWith('//') ? next : '/';
  return NextResponse.redirect(new URL(safe, req.url));
}
