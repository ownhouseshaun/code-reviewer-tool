// Deliberately insecure test fixture. Every flaw here is planted; do not copy.
const cp = require("child_process");
const jwt = require("jsonwebtoken");
const cors = require("cors");

app.use(cors());

function run(name) {
  cp.exec(`convert ${name} out.png`);
}

app.get("/users", (req, res) => {
  return db.query(`SELECT * FROM users WHERE email = '${req.query.email}'`);
});

// Safe patterns that must NOT be flagged: allow-listed, quoted identifier and placeholders.
app.get("/rows/:table", (req, res) => {
  const tbl = req.params.table;
  return db.query(`SELECT * FROM ${quote(tbl)} LIMIT $1`, [10]);
});

function sign(user) {
  return jwt.sign({ id: user.id }, "hardcoded-jwt-secret");
}

function render(el, text) {
  el.innerHTML = text;
  eval(text);
}

function login(t) {
  localStorage.setItem("authToken", t);
  const sessionToken = Math.random().toString(36);
  return sessionToken;
}

const agent = { rejectUnauthorized: false };
