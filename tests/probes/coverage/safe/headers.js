const express = require("express");
const helmet = require("helmet");
const path = require("path");
const app = express();

app.use(helmet({ frameguard: { action: "deny" } }));
app.use(helmet({ contentSecurityPolicy: { directives: { defaultSrc: ["'self'"] } } }));
app.use(express.static(path.join(__dirname, "public")));
const upload = multer({ limits: { fileSize: 5 * 1024 * 1024 } });

app.post("/forgot", (req, res) => {
  const resetLink = `${process.env.PUBLIC_URL}/reset?t=${makeToken()}`;
  mailer.send(req.body.email, resetLink);
  res.end();
});

app.use("/admin", requireAdmin);
