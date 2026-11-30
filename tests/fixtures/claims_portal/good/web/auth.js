// Session checks for the admin console: a signed, HttpOnly session cookie set by the API at login.
const crypto = require('crypto');

function verify(cookie) {
  if (!cookie) return null;
  const [payload, sig] = cookie.split('.');
  const expected = crypto.createHmac('sha256', process.env.SESSION_SECRET).update(payload).digest('base64url');
  if (!sig || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null;
  const session = JSON.parse(Buffer.from(payload, 'base64url').toString());
  return session.exp > Date.now() ? session : null;
}

function requireAuth(req, res, next) {
  const session = verify(req.cookies.session);
  if (!session) return res.status(401).json({ error: 'Not signed in' });
  req.user = session;
  return next();
}

function requireStaff(req, res, next) {
  return req.user.role === 'staff' ? next() : res.status(403).json({ error: 'Staff only' });
}

module.exports = { requireAuth, requireStaff };
