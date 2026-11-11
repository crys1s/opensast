// Deliberately vulnerable Express app: CWEs from the Mend list for JavaScript.
const express = require("express");
const fs = require("fs");
const path = require("path");
const { exec } = require("child_process");
const ldap = require("ldapjs");
const libxmljs = require("libxmljs");
const app = express();
const DB_PASSWORD = "s3cr3t-Pa55word";                                  // CWE-798

app.get("/file", (req, res) => {
  res.send(fs.readFileSync(path.join("/data", req.query.name)));        // CWE-22
});

app.get("/ping", (req, res) => {
  exec("ping -c1 " + req.query.host);                                   // CWE-78
  res.send("<h1>" + req.query.host + "</h1>");                          // CWE-79
});

app.get("/user", (req, res) => {
  db.query("SELECT * FROM users WHERE id = '" + req.query.id + "'");    // CWE-89
  client.search("dc=example,dc=com", { filter: "(uid=" + req.query.uid + ")" });  // CWE-90
  eval(req.query.code);                                                 // CWE-94 / CWE-242
  res.setHeader("X-User", req.query.id);                                // CWE-113
  console.log("lookup " + req.query.id);                                // CWE-117
  const resetToken = Math.random().toString(36);                        // CWE-338
  res.send(" ".repeat(req.query.n));                                    // CWE-400
});

app.get("/go", (req, res) => {
  fetch(req.query.url);                                                 // CWE-918
  res.redirect(req.query.next);                                         // CWE-601
});

app.post("/xml", (req, res) => {
  const doc = libxmljs.parseXml(req.body, { noent: true });             // CWE-611
  const buf = new Buffer(10);                                           // CWE-676
  users.find(req.body);                                                 // CWE-943
  if (/[a-z0-9]+/.test(req.query.name)) { }                             // CWE-20
});

app.listen(3000);
