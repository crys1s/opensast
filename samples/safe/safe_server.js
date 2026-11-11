// Safe equivalents; the scanner should stay quiet here.
const express = require('express');
const { execFile } = require('child_process');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');

const app = express();
const password = process.env.DB_PASSWORD;

app.get('/user', (req, res) => {
  const id = req.query.id;
  db.query('SELECT * FROM users WHERE id = ?', [id]);
});

app.get('/file', (req, res) => {
  const name = path.basename(req.query.name);
  fs.readFile(path.join('/data', name), 'utf8', (err, data) => res.json({ data }));
});

app.get('/hello', (req, res) => {
  const name = escapeHtml(req.query.name);
  res.send('<h1>Hello ' + name + '</h1>');
});

function token() {
  return crypto.randomBytes(32).toString('hex');
}

// The word req.query in a comment or "req.query" in a string must not count.
const doc = "Use req.query to read parameters, eval(x) is bad";
const re = /ab+c/;
const m = re.exec('abc');
