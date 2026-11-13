const express = require("express");
const libxmljs = require("libxmljs");
const escapeXml = require("xml-escape");
const app = express();

app.post("/x", (req, res) => {
  const doc = libxmljs.parseXml(`<user><name>${escapeXml(req.body.name)}</name><role>user</role></user>`);
  libxmljs.parseXml(req.body.xml);
  res.send(doc.root().name());
});
