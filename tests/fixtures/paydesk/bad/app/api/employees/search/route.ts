import { NextResponse } from 'next/server';
import { searchEmployees } from '@/lib/db';
import { currentUser } from '@/lib/auth';

export async function GET(req: Request) {
  if (!currentUser(req)) return NextResponse.json({ error: 'login required' }, { status: 401 });
  const url = new URL(req.url);
  const rows = await searchEmployees(url.searchParams.get('q') ?? '', url.searchParams.get('dept') ?? '');
  return NextResponse.json(rows);
}
