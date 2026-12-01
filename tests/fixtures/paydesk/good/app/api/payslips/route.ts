import fs from 'fs/promises';
import path from 'path';
import { requireSession } from '@/lib/auth';
import { PAYSLIP_DIR } from '@/lib/config';
import { payslipFile } from '@/lib/db';

export async function GET(req: Request) {
  const session = await requireSession();
  const id = new URL(req.url).searchParams.get('id') ?? '';
  const name = await payslipFile(session.sub, id);
  if (!name) return new Response('not found', { status: 404 });
  const full = path.resolve(PAYSLIP_DIR, path.basename(name));
  if (!full.startsWith(PAYSLIP_DIR + path.sep)) return new Response('not found', { status: 404 });
  return new Response(await fs.readFile(full), { headers: { 'Content-Type': 'application/pdf' } });
}
