const express = require("express"), multer = require("multer"), fs = require("fs"), path = require("path");
const app = express(), upload = multer({ dest: "tmp/" });
const ROOT = path.resolve("public"), KEEP = path.resolve("model.bin");
app.post("/avatar", upload.single("f"), (req, res) => {
  if (req.file.size > 100) { fs.unlinkSync(req.file.path); return res.status(400).end(); }
  const name = Date.now() + ".png";
  fs.renameSync(req.file.path, path.join(path.dirname(req.file.path), name));
  discard(req.file);
  res.end();
});
function discard(file) { fs.unlink(file.path, () => {}); }
function cachePath(key) {
  const safeKey = String(key || "default").replace(/[^a-zA-Z0-9_-]/g, "_");
  return path.join("cache", `${safeKey}.json`);
}
app.get("/cached", (req, res) => { res.end(fs.readFileSync(cachePath(`info_${req.query.id}`))); });
app.get("/emote/:file", (req, res) => {
  const m = /^(\d{15,25})\.(png|gif)$/.exec(String(req.params.file || ""));
  if (!m) return res.status(400).end();
  res.end(fs.readFileSync(path.join("emotes", m[0])));
});
app.get("/seg", (req, res) => {
  const match = /^\/(plain|slow)\/(segment-\d+)(\.ts)?$/.exec(req.url || "");
  if (!match) return res.status(404).end();
  const [, mode, stem] = match;
  res.end(fs.readFileSync(path.join("media", `${stem}.ts`)));
});
function snapshot(id) {
  if (!/^\d{4}-\d{2}-\d{2}-[a-z0-9-]{1,70}$/.test(id)) return null;
  return "snapshots/" + id + ".json";
}
app.get("/snap", (req, res) => {
  const f = snapshot(req.query.id);
  if (f === null) return res.status(404).end();
  res.end(fs.readFileSync(f));
});
app.get("/static", (req, res) => {
  const p = decodeURIComponent(new URL(req.url, "http://localhost").pathname);
  let file;
  if (p === "/model") file = KEEP;
  else file = path.join(ROOT, path.normalize(p));
  if (!file.startsWith(ROOT + path.sep) && file !== KEEP) { res.writeHead(403); return res.end(); }
  if (!fs.existsSync(file)) return res.end();
  res.end(fs.readFileSync(file));
});
app.get("/fixture", (req, res) => {
  const file = path.resolve(ROOT, "." + new URL(req.url, "http://localhost").pathname);
  if (!file.startsWith(ROOT + path.sep) || !fs.existsSync(file)) return res.end();
  res.end(fs.readFileSync(file));
});
