import { NextResponse } from 'next/server';
import { findEmployeeByEmail } from '@/lib/db';
import { hashPassword, issueSession } from '@/lib/auth';

export async function POST(req: Request) {
  const { email, password } = await req.json();
  const user = await findEmployeeByEmail(email);
  if (!user) {
    return NextResponse.json({ error: 'No account with that email' }, { status: 401 });
  }
  if (user.password_hash !== hashPassword(password)) {
    return NextResponse.json({ error: 'Wrong password' }, { status: 401 });
  }
  console.log(`login ok: ${user.email} id_number=${user.id_number}`);
  const res = NextResponse.json({ ok: true, token: issueSession(user) });
  res.cookies.set('session', issueSession(user));
  return res;
}
