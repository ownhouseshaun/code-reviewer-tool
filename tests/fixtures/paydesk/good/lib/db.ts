import { Pool } from 'pg';
import { DATABASE_URL } from './config';

export const pool = new Pool({ connectionString: DATABASE_URL, ssl: { rejectUnauthorized: true } });

export async function findEmployeeByEmail(email: string) {
  const { rows } = await pool.query('SELECT * FROM employees WHERE email = $1', [email]);
  return rows[0];
}

export async function getEmployee(id: string) {
  const { rows } = await pool.query('SELECT id, name, email, department, notes FROM employees WHERE id = $1', [id]);
  return rows[0];
}

export async function searchEmployees(name: string, department: string) {
  const { rows } = await pool.query(
    'SELECT id, name, email, department FROM employees WHERE name ILIKE $1 AND department = $2',
    [`%${name}%`, department]
  );
  return rows;
}

const WRITABLE = ['phone', 'address', 'emergency_contact'] as const;
export type EmployeeUpdate = Partial<Record<(typeof WRITABLE)[number], string>>;

export async function updateEmployee(id: string, fields: EmployeeUpdate) {
  await pool.query(
    'UPDATE employees SET phone = COALESCE($2, phone), address = COALESCE($3, address), emergency_contact = COALESCE($4, emergency_contact) WHERE id = $1',
    [id, fields.phone ?? null, fields.address ?? null, fields.emergency_contact ?? null]
  );
}

export async function payslipFile(employeeId: string, payslipId: string): Promise<string | undefined> {
  const { rows } = await pool.query('SELECT file_name FROM payslips WHERE id = $1 AND employee_id = $2', [payslipId, employeeId]);
  return rows[0]?.file_name;
}
