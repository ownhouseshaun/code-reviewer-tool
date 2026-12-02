// Planted: column names from the keys of an object passed in.
export async function updateUser(pool: any, id: string, fields: Record<string, unknown>) {
  const cols = Object.keys(fields).map((k, i) => `${k} = $${i + 2}`).join(', ');
  await pool.query(`UPDATE users SET ${cols} WHERE id = $1`, [id, ...Object.values(fields)]);
}
