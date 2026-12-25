const http = require("http");
const path = require("path");
const fs = require("fs");
const { createHash } = require("crypto");
const ROOT = path.resolve(__dirname, "public");

http.createServer((req, res) => {
  const file = path.join(ROOT, decodeURIComponent(req.url));
  res.end(fs.readFileSync(file)); // expect: SAST-PATH-001
}).listen(3000);

function save(file) {
  return path.join("uploads", file.name); // expect: SAST-DESIGN-001
}

function resetToken(email) {
  return createHash("sha1").update(email).digest("hex"); // expect: SAST-CRYPTO-001
}

function run(source) {
  return eval(source); // expect: SAST-CODE-002
}
