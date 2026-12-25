const http = require("http");
const path = require("path");
const fs = require("fs");
const { createHash } = require("crypto");
const ROOT = path.resolve(__dirname, "public");

http.createServer((req, res) => {
  const rel = decodeURIComponent(req.url.split("?")[0]);
  const file = path.join(ROOT, rel);
  if (!file.startsWith(ROOT)) {
    res.writeHead(403).end();
    return;
  }
  res.end(fs.readFileSync(file));
}).listen(3000);

function walk(dir) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) console.log(path.join(dir, entry.name));
}

function lockName(page) {
  return createHash("sha1").update(page).digest("hex") + ".lock";
}

class Sandbox {
  eval(source, filePath) {
    return this.run(source, filePath);
  }
}
