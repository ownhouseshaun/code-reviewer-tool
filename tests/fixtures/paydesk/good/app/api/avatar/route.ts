import { z } from 'zod';
import { requireSession } from '@/lib/auth';
import { AVATAR_HOSTS } from '@/lib/config';

const Body = z.object({ imageUrl: z.string().url() });

export async function POST(req: Request) {
  await requireSession();
  const parsed = Body.safeParse(await req.json());
  if (!parsed.success) return new Response('invalid', { status: 400 });
  const url = new URL(parsed.data.imageUrl);
  if (url.protocol !== 'https:' || !AVATAR_HOSTS.has(url.hostname)) return new Response('host not allowed', { status: 400 });
  const img = await fetch(url, { redirect: 'error', signal: AbortSignal.timeout(5000) });
  return new Response(await img.arrayBuffer(), { headers: { 'Content-Type': 'image/png' } });
}
