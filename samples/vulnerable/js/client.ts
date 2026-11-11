// DOM-based XSS
const params = new URLSearchParams(window.location.search);
const msg = location.hash.substring(1);
document.getElementById('out')!.innerHTML = msg;
const safe = document.getElementById('safe')!;
safe.textContent = msg;
