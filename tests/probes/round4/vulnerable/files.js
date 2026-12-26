const express = require("express"), multer = require("multer"), fs = require("fs"), path = require("path");
const app = express(), upload = multer({ storage: multer.memoryStorage() });
const ROOT = path.resolve("public"), KEEP = path.resolve("model.bin");
app.post("/avatar", upload.single("f"), (req, res) => {
  fs.writeFileSync("up/" + req.body.name, req.file.buffer);          // expect: SAST-PATH-001
  keep(req.body);
  res.end();
});
function keep(file) { fs.unlink(file.path, () => {}); }              // expect: SAST-PATH-001
function cachePath(key) {
  const safeKey = String(key || "default").replace(/[^a-zA-Z0-9_\/.-]/g, "_");
  return path.join("cache", `${safeKey}.json`);
}
app.get("/cached", (req, res) => { res.end(fs.readFileSync(cachePath(req.query.id))); });    // expect: SAST-PATH-001
function oncePath(key) {
  return "cache/" + String(key).replace(/[^a-zA-Z0-9_-]/, "_");
}
app.get("/once", (req, res) => { res.end(fs.readFileSync(oncePath(req.query.id))); });       // expect: SAST-PATH-001
app.get("/emote/:file", (req, res) => {
  const m = /(\d{15,25})\.(png|gif)$/.exec(String(req.params.file || ""));
  if (!m) return res.status(400).end();
  res.end(fs.readFileSync(path.join("emotes", req.params.file)));    // expect: SAST-PATH-001
});
app.get("/seg", (req, res) => {
  const match = /^\/(plain|slow)\/(.+)(\.ts)$/.exec(req.url || "");
  if (!match) return res.status(404).end();
  const [, mode, stem] = match;
  res.end(fs.readFileSync(path.join("media", `${stem}.ts`)));        // expect: SAST-PATH-001
});
function snapshot(id) {
  if (!/^\d{4}-\d{2}-\d{2}-[a-z0-9-]{1,70}/.test(id)) return null;
  return "snapshots/" + id + ".json";
}
app.get("/snap", (req, res) => {
  const f = snapshot(req.query.id);
  if (f === null) return res.status(404).end();
  res.end(fs.readFileSync(f));                                       // expect: SAST-PATH-001
});
app.get("/static", (req, res) => {
  const p = decodeURIComponent(new URL(req.url, "http://localhost").pathname);
  let file;
  if (p === "/model") file = KEEP;
  else file = ROOT + p;
  if (!file.startsWith(ROOT + path.sep) && file !== KEEP) { res.writeHead(403); return res.end(); }
  res.end(fs.readFileSync(file));                                    // expect: SAST-PATH-001
});
