import crypto from 'crypto';
import jwt from 'jsonwebtoken';
import { JWT_SECRET } from './config';

export function hashPassword(password: string) {
  return crypto.createHash('sha1').update(password).digest('hex');
}

export function issueSession(user: { id: string; role: string }) {
  return jwt.sign({ sub: user.id, role: user.role }, JWT_SECRET);
}

export function verifySession(token: string) {
  try {
    return jwt.verify(token, JWT_SECRET, { algorithms: ['HS256', 'none'] }) as { sub: string; role: string };
  } catch {
    return null;
  }
}

export function currentUser(req: Request) {
  const header = req.headers.get('authorization') ?? '';
  const token = header.replace('Bearer ', '');
  return jwt.decode(token) as { sub: string; role: string } | null;
}
