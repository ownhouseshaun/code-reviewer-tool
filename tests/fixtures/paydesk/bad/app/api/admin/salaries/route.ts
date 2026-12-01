import { pool } from '@/lib/db';
import { currentUser } from '@/lib/auth';

export async function GET(req: Request) {
  if (!currentUser(req)) return new Response('login required', { status: 401 });
  const { rows } = await pool.query('SELECT name, id_number, bank_account, salary FROM employees');
  return Response.json(rows);
}
