const express = require("express");
const helmet = require("helmet");
const app = express();

app.use(helmet({ frameguard: false }));                         // expect: SAST-HDR-001
app.use(helmet({ contentSecurityPolicy: false }));              // expect: SAST-HDR-002
app.use(express.static(__dirname));                             // expect: SAST-CONF-009
const upload = multer({ limits: { fileSize: Infinity } });     // expect: SAST-DOS-003

app.post("/forgot", (req, res) => {
  const resetLink = `https://${req.headers.host}/reset?t=${makeToken()}`;  // expect: SAST-RESET-001
  mailer.send(req.body.email, resetLink);
  res.end();
});

app.use((req, res, next) => {
  if (req.url.startsWith("/admin") && !req.user) return res.sendStatus(403);  // expect: SAST-AUTHZ-004
  next();
});
