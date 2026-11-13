const express = require("express");
const crypto = require("crypto");
const app = express();

app.post("/login", (req, res) => {
  res.cookie("sessionId", crypto.randomUUID() + Date.now(), { httpOnly: true, secure: true });
  res.cookie("lastVisit", Date.now().toString(), { httpOnly: true, secure: true });
  res.send("ok");
});
