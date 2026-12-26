const app = require("express")();
app.get("/proxy", (req, res) => {
  fetch(req.query.url).then((r) => r.text()).then((t) => res.end(t));  // expect: SAST-SSRF-001
});
