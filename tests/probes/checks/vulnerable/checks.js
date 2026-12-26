const express = require("express"), fs = require("fs"), path = require("path");
const app = express();
const ROOT = path.resolve("data");
const LOOSE = /[a-z0-9_-]+/;
const NAME = /^[a-z0-9_-]{1,40}$/;
const seen = {};

function nameOk(s) { return LOOSE.test(s); }
function nameBad(s) { return !NAME.test(s); }
function assertName(s) { if (!NAME.test(s)) console.log("bad name"); }
function insideRoot(p) {
  const full = path.resolve(p);
  const rel = path.relative(ROOT, full);
  if (rel === "") throw new Error("empty");
  return full;
}
function escapeHtml(s) { return s.replace(/&/g, "&amp;").replace(/>/g, "&gt;"); }
function escapeOnce(s) { return s.replace("<", "&lt;").replace('"', "&quot;"); }

app.get("/a", (req, res) => {
  const n = req.query.n;
  if (!nameOk(n)) return res.end();
  res.end(fs.readFileSync("data/" + n));              // expect: SAST-PATH-001
});
app.get("/a2", (req, res) => {
  const n = req.query.n;
  if (!nameBad(n)) return res.end();
  res.end(fs.readFileSync("data/" + n));              // expect: SAST-PATH-001
});
app.get("/b", (req, res) => {
  const n = req.query.n;
  assertName(n);
  res.end(fs.readFileSync("data/" + n));              // expect: SAST-PATH-001
});
app.get("/c", (req, res) => { res.end(fs.readFileSync(insideRoot(req.query.p))); });      // expect: SAST-PATH-001
app.get("/d", (req, res) => { res.send("<b>" + escapeHtml(req.query.q) + "</b>"); });      // expect: SAST-XSS-001
app.get("/d2", (req, res) => { res.send("<b>" + escapeOnce(req.query.q) + "</b>"); });     // expect: SAST-XSS-001
app.get("/e", (req, res) => {
  const n = req.query.n;
  if (!Object.hasOwn(seen, n)) { seen[n] = 1; return res.end(); }
  res.end(fs.readFileSync("data/" + n));              // expect: SAST-PATH-001
});
app.get("/f", (req, res) => {
  let m = req.query.m;
  const fine = NAME.test(m);
  m = req.query.other;
  if (!fine) return res.end();
  res.end(fs.readFileSync("data/" + m));              // expect: SAST-PATH-001
});
