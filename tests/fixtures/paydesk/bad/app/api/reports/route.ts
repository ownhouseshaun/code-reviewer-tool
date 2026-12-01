import { exec } from 'child_process';
import { currentUser } from '@/lib/auth';

export async function POST(req: Request) {
  if (!currentUser(req)) return new Response('login required', { status: 401 });
  const { month } = await req.json();
  exec(`python3 scripts/payroll_report.py --month ${month} --out /tmp/report.csv`);
  return Response.json({ queued: true });
}
