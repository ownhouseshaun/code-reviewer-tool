import crypto from 'crypto';
import fs from 'fs/promises';
import path from 'path';
import { requireSession } from '@/lib/auth';
import { UPLOAD_DIR } from '@/lib/config';

const ALLOWED = new Map([['application/pdf', '.pdf'], ['image/png', '.png'], ['image/jpeg', '.jpg']]);
const MAX_BYTES = 5 * 1024 * 1024;

export async function POST(req: Request) {
  const session = await requireSession();
  const file = (await req.formData()).get('file');
  if (!(file instanceof File)) return new Response('no file', { status: 400 });
  const ext = ALLOWED.get(file.type);
  if (!ext || file.size > MAX_BYTES) return new Response('file type or size not allowed', { status: 400 });
  const stored = `${session.sub}-${crypto.randomUUID()}${ext}`;
  await fs.writeFile(path.join(UPLOAD_DIR, stored), Buffer.from(await file.arrayBuffer()));
  return Response.json({ id: stored });
}
