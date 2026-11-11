// Deliberately vulnerable Express app used to test the scanner. Do not deploy.
const express = require('express');
const { exec } = require('child_process');
const fs = require('fs');
const crypto = require('crypto');
const mysql = require('mysql');
const axios = require('axios');

const app = express();
const db = mysql.createConnection({ host: 'localhost', user: 'root', password: 'Sup3rS3cretDbPw!' });
const stripeKey = "sk_live_51HxQ2KJ8sd7fG3hJk9LmNoPqRsTuVwXy";

app.get('/user', (req, res) => {
  const id = req.query.id;
  db.query("SELECT * FROM users WHERE id = " + id, (err, rows) => res.json(rows));
});

app.get('/ping', (req, res) => {
  const { host } = req.query;
  exec(`ping -c 1 ${host}`, (err, out) => res.send(out));
});

app.get('/file', (req, res) => {
  const name = req.params.name;
  fs.readFile('/data/' + name, 'utf8', (err, data) => res.send(data));
});

app.get('/hello', (req, res) => {
  res.send('<h1>Hello ' + req.query.name + '</h1>');
});

app.get('/proxy', async (req, res) => {
  const target = req.query.url;
  const r = await axios.get(target);
  res.json(r.data);
});

app.get('/go', (req, res) => {
  res.redirect(req.query.next);
});

app.post('/calc', (req, res) => {
  res.json({ result: eval(req.body.expr) });
});

app.get('/safe', (req, res) => {
  const id = parseInt(req.query.id, 10);
  db.query("SELECT * FROM users WHERE id = ?", [id]);
  res.send('ok');
});

function hashPassword(pw) {
  return crypto.createHash('md5').update(pw).digest('hex');
}

function resetToken() {
  const token = Math.random().toString(36).slice(2);
  return token;
}

const agent = new (require('https').Agent)({ rejectUnauthorized: false });
app.listen(3000);
