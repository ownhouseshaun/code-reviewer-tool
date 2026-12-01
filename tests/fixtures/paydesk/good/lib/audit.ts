import { pool } from './db';

// Security events (logins, failed logins, admin access) go to an append-only table, by internal ID only.
export async function securityEvent(event: string, userId: string | null, ip: string | null) {
  await pool.query('INSERT INTO security_events (event, user_id, ip, at) VALUES ($1, $2, $3, now())', [event, userId, ip]);
}
