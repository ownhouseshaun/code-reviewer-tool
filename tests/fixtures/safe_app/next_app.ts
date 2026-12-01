// Safe twins of every TForge web/auth rule: code that looks like each risky pattern but is safe.
import fs from 'fs/promises';
import path from 'path';
import crypto from 'crypto';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import { NextResponse } from 'next/server';
import { pool } from './db';

const ALLOWED_HOSTS = new Set(['images.example.com']);
const TYPES = new Map([['image/png', '.png']]);
const config = { productionBrowserSourceMaps: false, env: { NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY: process.env.STRIPE_PK } };
const fallback = process.env.DATABASE_URL;

export async function avatar(req: Request) {
  const { imageUrl } = await req.json();
  const url = new URL(imageUrl);
  if (!ALLOWED_HOSTS.has(url.hostname)) return new Response('host not allowed', { status: 400 });
  return fetch(url);                                                     // TF-JS-SSRF twin: allow-listed host
}

export async function download(req: Request) {
  const name = new URL(req.url).searchParams.get('file') ?? '';
  return fs.readFile(path.join('/srv/files', path.basename(name)));      // TF-JS-PATH-TRAVERSAL twin: basename
}

export async function upload(req: Request) {
  const file = (await req.formData()).get('file') as File;
  const ext = TYPES.get(file.type);
  return fs.writeFile(path.join('/srv/uploads', `${crypto.randomUUID()}${ext}`), '');  // twin: generated name
}

export async function callback(req: Request) {
  const next = new URL(req.url).searchParams.get('next') ?? '/';
  const safe = next.startsWith('/') && !next.startsWith('//') ? next : '/';
  return NextResponse.redirect(new URL(safe, req.url));                  // TF-JS-OPEN-REDIRECT twin: same-site only
}

export async function settings(req: Request) {
  const body = await req.json();
  return { theme: body.theme === 'dark' ? 'dark' : 'light' };            // TF-JS-PROTOTYPE-POLLUTION twin: no merge
}

export async function importBatch(req: Request) {
  return JSON.parse(await req.text());                                   // TF-JS-UNSAFE-DESERIALIZE twin
}

export function verify(token: string, key: string) {
  return jwt.verify(token, key, { algorithms: ['HS256'], audience: 'app' });  // TF-JS-JWT-ALG-NONE twin
}

export function issue(user: { id: string }, key: string) {
  return jwt.sign({ sub: user.id }, key, { expiresIn: '30m', audience: 'app' });  // TF-JS-JWT-NO-EXPIRY twin
}

export function login(res: NextResponse, token: string) {
  res.cookies.set('session', token, { httpOnly: true, secure: true, sameSite: 'strict' });  // TF-JS-COOKIE-NO-FLAGS twin
  res.cookies.set('theme', 'dark');                                      // not a session cookie
}

export async function hashPassword(password: string) {
  return bcrypt.hash(password, 12);                                      // TF-JS-WEAK-PASSWORD-HASH twin
}

export function fileChecksum(data: string) {
  return crypto.createHash('sha256').update(data).digest('hex');         // a checksum, not a password
}

export function loginError() {
  return NextResponse.json({ error: 'Incorrect email or password' });    // TF-JS-LOGIN-USER-ENUMERATION twin
}

export async function search(name: string) {
  return pool.query('SELECT * FROM staff WHERE name = $1', [`%${name}%`]);  // TF-JS-SQL-TEMPLATE twin: placeholder
}

export function audit(user: { email: string; id: string }) {
  console.info('profile viewed', { id: user.id, usage: 3 });            // TF-PII-OBJECT-IN-LOGS-JS twin: ID only
}

export async function editProfile(req: Request, id: string) {
  const parsed = ProfileUpdate.safeParse(await req.json());
  if (!parsed.success) return new Response('invalid', { status: 400 });
  return updateStaff(id, parsed.data);                                   // TF-JS-MASS-ASSIGNMENT twin: schema-checked
}
