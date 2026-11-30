// Admin console and static front end for the claims portal.
const crypto = require('crypto');
const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const cookieParser = require('cookie-parser');
const { Pool } = require('pg');
const { requireAuth, requireStaff } = require('./auth');

const app = express();
const pool = new Pool({ connectionString: process.env.DATABASE_URL });
app.use(helmet());
app.use(cors({ origin: process.env.ALLOWED_ORIGIN, credentials: true }));
app.use(express.json({ limit: '100kb' }));
app.use(cookieParser());
app.use(rateLimit({ windowMs: 60 * 1000, limit: 120 }));
app.use(express.static('public'));

app.get('/admin/export', requireAuth, requireStaff, async (req, res) => {
  const rows = await pool.query('SELECT id, name, region FROM customers');
  await pool.query('INSERT INTO audit_log (at, actor, event) VALUES (now(), $1, $2)', [req.user.id, 'export']);
  res.json(rows.rows);
});

app.post('/admin/reports', requireAuth, requireStaff, async (req, res) => {
  const rows = await pool.query('SELECT * FROM claims WHERE region = $1', [String(req.body.region)]);
  res.json(rows.rows);
});

app.post('/api/password-reset', rateLimit({ windowMs: 15 * 60 * 1000, limit: 5 }), async (req, res) => {
  const resetToken = crypto.randomBytes(32).toString('hex');
  const digest = crypto.createHash('sha256').update(resetToken).digest('hex');
  await pool.query('UPDATE customers SET reset_digest = $1, reset_expires = now() + interval \'30 minutes\' WHERE email = $2',
    [digest, String(req.body.email)]);
  res.json({ ok: true });   // same answer whether or not the address exists; the token goes out by email only
});

app.listen(3000);
