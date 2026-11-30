// Customer front end: login and claim list.
async function login(email, password) {
  const res = await fetch('/login', { method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, password }) });
  const data = await res.json();
  localStorage.setItem('authToken', data.token);
}

async function showClaims(list) {
  const res = await fetch('/claims/search?q=', { headers: { Authorization: localStorage.getItem('authToken') } });
  const claims = await res.json();
  list.innerHTML = claims.map(c => `<li>${c.policy_no}: ${c.description} (${c.status})</li>`).join('');
}
