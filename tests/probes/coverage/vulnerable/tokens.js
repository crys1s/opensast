const express = require("express");
const app = express();

app.post("/login", (req, res) => {
  res.cookie("sessionId", Date.now().toString(36), { httpOnly: true, secure: true }); // expect: SAST-SESS-001
  res.send("ok");
});
