import { pool } from '@/lib/db';
import { requireRole } from '@/lib/auth';
import { securityEvent } from '@/lib/audit';

export async function GET(req: Request) {
  const session = await requireRole('admin');
  await securityEvent('admin-salaries-viewed', session.sub, req.headers.get('x-forwarded-for'));
  const { rows } = await pool.query('SELECT id, name, department, salary FROM employees');
  return Response.json(rows);
}
