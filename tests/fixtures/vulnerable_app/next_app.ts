// Deliberately insecure Next.js-style handlers: one planted flaw per TForge web/auth rule. Do not copy.
import fs from 'fs/promises';
import path from 'path';
import crypto from 'crypto';
import axios from 'axios';
import jwt from 'jsonwebtoken';
import _ from 'lodash';
import serialize from 'node-serialize';
import { NextResponse } from 'next/server';
import { pool } from './db';

const config = { productionBrowserSourceMaps: true, env: { NEXT_PUBLIC_STRIPE_SECRET_KEY: process.env.STRIPE_SECRET_KEY } };
const fallback = 'postgres://app:Sup3r-Real-Pass-91@db.internal:5432/app';

export async function avatar(req: Request) {
  const { imageUrl } = await req.json();
  return axios.get(imageUrl);                                            // TF-JS-SSRF
}

export async function download(req: Request) {
  const name = new URL(req.url).searchParams.get('file') ?? '';
  return fs.readFile(path.join('/srv/files', name));                     // TF-JS-PATH-TRAVERSAL
}

export async function callback(req: Request) {
  const next = new URL(req.url).searchParams.get('next') ?? '/';
  return NextResponse.redirect(next);                                    // TF-JS-OPEN-REDIRECT
}

export async function settings(req: Request) {
  return _.merge({}, { theme: 'light' }, await req.json());              // TF-JS-PROTOTYPE-POLLUTION
}

export async function importBatch(req: Request) {
  return serialize.unserialize(await req.text());                        // TF-JS-UNSAFE-DESERIALIZE
}

export function verify(token: string, key: string) {
  return jwt.verify(token, key, { algorithms: ['HS256', 'none'] });      // TF-JS-JWT-ALG-NONE
}

export function whoIsCalling(token: string) {
  return jwt.decode(token);                                              // TF-JS-JWT-DECODE-AS-AUTH
}

export function issue(user: { id: string }, key: string) {
  return jwt.sign({ sub: user.id }, key);                                // TF-JS-JWT-NO-EXPIRY
}

export function login(res: NextResponse, token: string) {
  res.cookies.set('session', token);                                     // TF-JS-COOKIE-NO-FLAGS
}

export function hashPassword(password: string) {
  return crypto.createHash('sha1').update(password).digest('hex');       // TF-JS-WEAK-PASSWORD-HASH
}

export function loginError() {
  return NextResponse.json({ error: 'No account with that email' });     // TF-JS-LOGIN-USER-ENUMERATION
}

export async function search(name: string) {
  return pool.query(`SELECT * FROM staff WHERE name = '${name}'`);       // TF-JS-SQL-TEMPLATE
}

export async function update(id: string, fields: Record<string, string>) {
  const cols = Object.keys(fields).map((k, i) => `${k} = $${i + 2}`).join(', ');
  return pool.query(`UPDATE staff SET ${cols} WHERE id = $1`, [id, ...Object.values(fields)]);  // TF-JS-SQL-DYNAMIC-NAMES
}

export function audit(user: { email: string; id: string }) {
  console.info('profile viewed', { id: user.id, email: user.email });   // TF-PII-OBJECT-IN-LOGS-JS
}

export async function editProfile(req: Request, id: string) {
  const body = await req.json();
  return updateStaff(id, body);                                          // TF-JS-MASS-ASSIGNMENT
}
