import fs from 'fs/promises';
import path from 'path';
import { currentUser } from '@/lib/auth';
import { PAYSLIP_DIR } from '@/lib/config';

export async function GET(req: Request) {
  if (!currentUser(req)) return new Response('login required', { status: 401 });
  const file = new URL(req.url).searchParams.get('file') ?? '';
  const pdf = await fs.readFile(path.join(PAYSLIP_DIR, file));
  return new Response(pdf, { headers: { 'Content-Type': 'application/pdf' } });
}
