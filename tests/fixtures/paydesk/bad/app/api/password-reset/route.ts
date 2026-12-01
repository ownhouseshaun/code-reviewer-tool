import { pool } from '@/lib/db';

export async function POST(req: Request) {
  const { email } = await req.json();
  const token = Math.random().toString(36).substring(2);
  await pool.query('UPDATE employees SET reset_token = $1 WHERE email = $2', [token, email]);
  console.log('reset requested', email, token);
  return Response.json({ ok: true });
}
