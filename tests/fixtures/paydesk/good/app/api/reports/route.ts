import { execFile } from 'child_process';
import { z } from 'zod';
import { requireRole } from '@/lib/auth';

const Body = z.object({ month: z.string().regex(/^\d{4}-(0[1-9]|1[0-2])$/) });

export async function POST(req: Request) {
  await requireRole('hr', 'admin');
  const parsed = Body.safeParse(await req.json());
  if (!parsed.success) return new Response('month must be YYYY-MM', { status: 400 });
  execFile('python3', ['scripts/payroll_report.py', '--month', parsed.data.month]);
  return Response.json({ queued: true });
}
