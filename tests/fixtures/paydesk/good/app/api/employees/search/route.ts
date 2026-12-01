import { NextResponse } from 'next/server';
import { searchEmployees } from '@/lib/db';
import { requireRole } from '@/lib/auth';

export async function GET(req: Request) {
  await requireRole('hr', 'admin');
  const url = new URL(req.url);
  const q = (url.searchParams.get('q') ?? '').slice(0, 100);
  const dept = (url.searchParams.get('dept') ?? '').slice(0, 50);
  return NextResponse.json(await searchEmployees(q, dept));
}
