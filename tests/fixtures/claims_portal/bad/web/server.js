// Admin console and static front end for the claims portal.
const express = require('express');
const cors = require('cors');
const { Pool } = require('pg');

const app = express();
const pool = new Pool({ connectionString: process.env.DATABASE_URL });
app.use(cors());
app.use(express.json());
app.use(express.static('public'));

app.get('/admin/export', async (req, res) => {
  const rows = await pool.query('SELECT name, email, id_number, phone FROM customers');
  res.json(rows.rows);
});

app.post('/admin/reports', async (req, res) => {
  const { region } = req.body;
  const rows = await pool.query(`SELECT * FROM claims WHERE region = '${region}'`);
  res.json(rows.rows);
});

app.post('/api/password-reset', async (req, res) => {
  const resetToken = Math.random().toString(36).slice(2);
  await pool.query('UPDATE customers SET reset_token = $1 WHERE email = $2', [resetToken, req.body.email]);
  console.log('password reset requested for', req.body.email, 'token', resetToken);
  res.json({ ok: true });
});

app.listen(3000);
