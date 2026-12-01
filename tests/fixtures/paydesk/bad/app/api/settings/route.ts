import _ from 'lodash';
import { currentUser } from '@/lib/auth';

const defaults = { theme: 'light', locale: 'en-ZA', notifications: { email: true } };

export async function PUT(req: Request) {
  if (!currentUser(req)) return new Response('login required', { status: 401 });
  const settings = _.merge({}, defaults, await req.json());
  return Response.json(settings);
}
