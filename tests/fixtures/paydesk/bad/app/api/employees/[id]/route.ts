import { NextResponse } from 'next/server';
import { getEmployee, updateEmployee } from '@/lib/db';
import { currentUser } from '@/lib/auth';

export async function GET(req: Request, { params }: { params: { id: string } }) {
  if (!currentUser(req)) return NextResponse.json({ error: 'login required' }, { status: 401 });
  return NextResponse.json(await getEmployee(params.id));
}

export async function PATCH(req: Request, { params }: { params: { id: string } }) {
  if (!currentUser(req)) return NextResponse.json({ error: 'login required' }, { status: 401 });
  const body = await req.json();
  await updateEmployee(params.id, body);
  return NextResponse.json({ ok: true });
}
