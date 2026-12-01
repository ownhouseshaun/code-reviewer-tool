import axios from 'axios';
import { currentUser } from '@/lib/auth';

export async function POST(req: Request) {
  if (!currentUser(req)) return new Response('login required', { status: 401 });
  const { imageUrl } = await req.json();
  const img = await axios.get(imageUrl, { responseType: 'arraybuffer' });
  return new Response(img.data, { headers: { 'Content-Type': 'image/png' } });
}
