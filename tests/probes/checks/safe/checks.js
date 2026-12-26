const express = require("express"), fs = require("fs"), path = require("path");
const app = express();
const ROOT = path.resolve("data");
const NAME = /^[a-z0-9_-]{1,40}$/;
const PAGES = { home: "home.html", about: "about.html" };

function nameOk(s) { return NAME.test(s); }
function assertName(s) { if (!NAME.test(s)) throw new Error("bad name"); }
function insideRoot(p) {
  const full = path.resolve(p);
  const rel = path.relative(ROOT, full);
  if (rel === ".." || rel.startsWith(`..${path.sep}`) || path.isAbsolute(rel)) {
    throw new Error("outside");
  }
  return full;
}
function escapeHtml(s) {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}

app.get("/a", (req, res) => {
  const n = req.query.n;
  if (!nameOk(n)) return res.end();
  res.end(fs.readFileSync("data/" + n));
});
app.get("/b", (req, res) => {
  const n = req.query.n;
  assertName(n);
  res.end(fs.readFileSync("data/" + n));
});
app.get("/c", (req, res) => { res.end(fs.readFileSync(insideRoot(req.query.p))); });
app.get("/d", (req, res) => { res.send("<b>" + escapeHtml(req.query.q) + "</b>"); });
app.get("/e", (req, res) => {
  const n = req.query.n;
  if (!Object.hasOwn(PAGES, n)) return res.end();
  res.end(fs.readFileSync("data/" + n));
});
app.get("/f", (req, res) => {
  const ok = nameOk(req.query.n);
  const n = nameOk(req.query.n) ? req.query.n : "home";
  const m = req.query.m;
  const fine = nameOk(m);
  if (!fine) return res.end();
  res.end(fs.readFileSync("data/" + m));
});
app.get("/g", (req, res) => {
  const token = Buffer.from(req.query.user, "utf16le").toString("base64url");
  res.end(fs.readFileSync("data/" + token));
});
