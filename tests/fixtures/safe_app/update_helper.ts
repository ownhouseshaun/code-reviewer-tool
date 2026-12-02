// Safe twin: keys checked against a fixed allow-list first.
const ALLOWED = ['name', 'phone'];
export async function updateUser(pool: any, id: string, fields: Record<string, unknown>) {
  const keys = Object.keys(fields).filter((k) => ALLOWED.includes(k));
  const cols = keys.map((k, i) => `${k} = $${i + 2}`).join(', ');
  await pool.query(`UPDATE users SET ${cols} WHERE id = $1`, [id, ...keys.map((k) => fields[k])]);
}
