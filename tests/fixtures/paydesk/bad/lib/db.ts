import { Pool } from 'pg';
import { DATABASE_URL } from './config';

export const pool = new Pool({ connectionString: DATABASE_URL, ssl: { rejectUnauthorized: false } });

export async function findEmployeeByEmail(email: string) {
  const { rows } = await pool.query('SELECT * FROM employees WHERE email = $1', [email]);
  return rows[0];
}

export async function getEmployee(id: string) {
  const { rows } = await pool.query('SELECT * FROM employees WHERE id = $1', [id]);
  return rows[0];
}

export async function searchEmployees(name: string, department: string) {
  const { rows } = await pool.query(
    `SELECT id, name, email, department FROM employees WHERE name ILIKE '%${name}%' AND department = '${department}'`
  );
  return rows;
}

export async function updateEmployee(id: string, fields: Record<string, unknown>) {
  const cols = Object.keys(fields).map((k, i) => `${k} = $${i + 2}`).join(', ');
  await pool.query(`UPDATE employees SET ${cols} WHERE id = $1`, [id, ...Object.values(fields)]);
}
