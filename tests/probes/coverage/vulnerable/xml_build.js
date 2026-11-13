const express = require("express");
const libxmljs = require("libxmljs");
const app = express();

app.post("/x", (req, res) => {
  const doc = libxmljs.parseXml(`<user><name>${req.body.name}</name><role>user</role></user>`); // expect: SAST-XMLI-001
  res.send(doc.root().name());
});
