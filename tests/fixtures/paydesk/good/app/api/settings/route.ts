import { z } from 'zod';
import { requireSession } from '@/lib/auth';

const Settings = z.object({
  theme: z.enum(['light', 'dark']).default('light'),
  locale: z.enum(['en-ZA', 'af-ZA', 'zu-ZA']).default('en-ZA'),
  notifications: z.object({ email: z.boolean() }).default({ email: true }),
}).strict();

export async function PUT(req: Request) {
  await requireSession();
  const parsed = Settings.safeParse(await req.json());
  if (!parsed.success) return new Response('invalid settings', { status: 400 });
  return Response.json(parsed.data);
}
