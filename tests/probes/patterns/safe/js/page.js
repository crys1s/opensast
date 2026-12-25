const socket = new WebSocket("wss://example.com/feed");
socket.onmessage = (event) => { document.title = String(event.data.length); };
const worker = new Worker("w.js");
worker.addEventListener("message", (event) => { console.log(event.data); });
function reload() { window.location = window.location.href; }
async function online() { return (await fetch(location.href, { method: "HEAD" })).ok; }
