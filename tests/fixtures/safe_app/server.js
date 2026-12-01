// Safe twins of every TForge JavaScript rule. The accuracy benchmark requires ZERO findings here.
const express = require('express');
const cors = require('cors');
const https = require('https');
const jwt = require('jsonwebtoken');
const { execFile } = require('child_process');
const Anthropic = require('@anthropic-ai/sdk');

const app = express();
const client = new Anthropic();
app.use(cors({ origin: 'https://app.tforge.co.za' }));                      // TF-JS-CORS-ANY-ORIGIN twin

function requireAuth(req, res, next) { return req.user ? next() : res.status(401).end(); }

app.get('/admin/users', requireAuth, async (req, res) => {                 // TF-JS-ROUTE-NO-AUTH twin: login required
  const rows = await db.query('SELECT name FROM users WHERE team = $1', [req.query.team]);  // TF-JS-SQL twins
  console.log('listed users for team', req.user.id);                       // TF-JS-PII-IN-LOGS twin: an ID only
  res.json(rows);
});

app.post('/ask', requireAuth, async (req, res) => {
  // TF-AI-PROMPT-INJECTION-JS twin: user text in the user turn, fixed system prompt
  const reply = await client.messages.create({ model: 'claude-opus-5-5', max_tokens: 512,
    system: 'You answer questions about TForge.', messages: [{ role: 'user', content: req.body.q }] });
  res.json(JSON.parse(reply.content[0].text));                              // TF-JS-EVAL twin: parsed, not run
});

function show(el, text) {
  el.innerHTML = '';                                                        // TF-JS-RAW-HTML twins: fixed text,
  el.textContent = text;                                                    // and textContent for user text
}

function gitStatus(dir, cb) { execFile('git', ['-C', dir, 'status'], cb); }  // TF-JS-SHELL-EXEC twin: no shell

function newSession() {
  const sessionToken = crypto.randomUUID();                                 // TF-JS-INSECURE-RANDOM-TOKEN twin
  const jitterMs = Math.random() * 100;                                     // randomness that is not a secret
  localStorage.setItem('theme', 'dark');                                    // TF-JS-TOKEN-IN-LOCALSTORAGE twin
  return { sessionToken, jitterMs };
}

const signed = jwt.sign({ sub: 'u1' }, process.env.JWT_SECRET, { expiresIn: '15m' });  // TF-JS-JWT-HARDCODED-SECRET twin
const agent = new https.Agent({ rejectUnauthorized: true });                // TF-JS-TLS-OFF twin

module.exports = { app, show, gitStatus, newSession, signed, agent };
