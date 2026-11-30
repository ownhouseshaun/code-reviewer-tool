// Customer front end: login and claim list. The session lives in an HttpOnly cookie, never in script storage.
async function login(email, password) {
  await fetch('/login', { method: 'POST', credentials: 'include', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, password }) });
}

async function showClaims(list) {
  const res = await fetch('/claims/search', { credentials: 'include' });
  const claims = await res.json();
  list.replaceChildren(...claims.map((c) => {
    const item = document.createElement('li');
    item.textContent = `${c.policy_no}: ${c.description} (${c.status})`;
    return item;
  }));
}
