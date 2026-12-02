const log = document.getElementById("log");

async function send(message) {
  const res = await fetch("/chat", {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ message, tone: "friendly" }),
  });
  const data = await res.json();
  const div = document.createElement("div");
  div.textContent = data.answer;
  log.appendChild(div);
}

document.getElementById("form").addEventListener("submit", (e) => {
  e.preventDefault();
  send(document.getElementById("msg").value);
});
