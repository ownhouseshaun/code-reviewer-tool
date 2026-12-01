import serialize from 'node-serialize';
import { currentUser } from '@/lib/auth';

export async function POST(req: Request) {
  if (!currentUser(req)) return new Response('login required', { status: 401 });
  const batch = serialize.unserialize(await req.text());
  return Response.json({ imported: Object.keys(batch).length });
}
