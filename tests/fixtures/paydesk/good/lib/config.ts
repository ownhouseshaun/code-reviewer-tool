function required(name: string): string {
  const value = process.env[name];
  if (!value) throw new Error(`${name} is not set`);
  return value;
}

export const APP_ENV = process.env.APP_ENV ?? 'production';
export const DATABASE_URL = required('DATABASE_URL');
export const JWT_SECRET = new TextEncoder().encode(required('JWT_SECRET'));
export const UPLOAD_DIR = '/srv/paydesk/uploads';
export const PAYSLIP_DIR = '/srv/paydesk/payslips';
export const AVATAR_HOSTS = new Set(['images.paydesk.example.com']);
