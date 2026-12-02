const log = document.getElementById("log");

async function send(message) {
  const res = await fetch("/chat", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ message, customer_id: localStorage.getItem("customerId"), tone: "friendly" }),
  });
  const data = await res.json();
  const div = document.createElement("div");
  div.innerHTML = data.answer;
  log.appendChild(div);
}

document.getElementById("form").addEventListener("submit", (e) => {
  e.preventDefault();
  send(document.getElementById("msg").value);
});
