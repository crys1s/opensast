const path = require("path");
const fs = require("fs");
const app = require("express")();
const ROOT = path.resolve("data");

app.get("/file", (req, res) => {
  const p = path.resolve(ROOT, req.query.f);
  if (p !== ROOT && p.startsWith(ROOT + path.sep)) return res.end();
  fs.readFile(p, () => res.end()); // expect: SAST-PATH-001
});
