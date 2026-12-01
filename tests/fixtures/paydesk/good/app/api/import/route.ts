import { z } from 'zod';
import { requireRole } from '@/lib/auth';

const Batch = z.array(z.object({ name: z.string().max(100), department: z.string().max(50) })).max(1000);

export async function POST(req: Request) {
  await requireRole('hr', 'admin');
  const parsed = Batch.safeParse(await req.json());
  if (!parsed.success) return new Response('invalid batch', { status: 400 });
  return Response.json({ imported: parsed.data.length });
}
