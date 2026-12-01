import { NextResponse } from 'next/server';
import { z } from 'zod';
import { getEmployee, updateEmployee } from '@/lib/db';
import { requireSession } from '@/lib/auth';

const Update = z.object({
  phone: z.string().max(20).optional(),
  address: z.string().max(200).optional(),
  emergency_contact: z.string().max(100).optional(),
}).strict();

export async function GET(_req: Request, { params }: { params: Promise<{ id: string }> }) {
  const session = await requireSession();
  const { id } = await params;
  if (id !== session.sub && session.role === 'employee') return NextResponse.json({ error: 'forbidden' }, { status: 403 });
  return NextResponse.json(await getEmployee(id));
}

export async function PATCH(req: Request, { params }: { params: Promise<{ id: string }> }) {
  const session = await requireSession();
  const { id } = await params;
  if (id !== session.sub) return NextResponse.json({ error: 'forbidden' }, { status: 403 });
  const parsed = Update.safeParse(await req.json());
  if (!parsed.success) return NextResponse.json({ error: 'invalid fields' }, { status: 400 });
  await updateEmployee(id, parsed.data);
  return NextResponse.json({ ok: true });
}
