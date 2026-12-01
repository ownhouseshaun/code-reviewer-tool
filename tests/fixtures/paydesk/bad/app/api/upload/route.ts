import fs from 'fs/promises';
import path from 'path';
import { currentUser } from '@/lib/auth';
import { UPLOAD_DIR } from '@/lib/config';

export async function POST(req: Request) {
  if (!currentUser(req)) return new Response('login required', { status: 401 });
  const form = await req.formData();
  const file = form.get('file') as File;
  await fs.writeFile(path.join(UPLOAD_DIR, file.name), Buffer.from(await file.arrayBuffer()));
  return Response.json({ url: `/uploads/${file.name}` });
}
