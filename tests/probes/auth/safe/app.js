// The same app, done safely: nothing here may be reported
const express = require('express');
const jsonwebtoken = require('jsonwebtoken');
const session = require('express-session');
const app = express();

app.use(session({
  secret: process.env.SESSION_SECRET,
  resave: false,
  cookie: { maxAge: 1000 * 60 * 60 * 8, secure: true, httpOnly: true },
}));

app.post('/token', (req, res) => {
  res.send(jsonwebtoken.sign({ sub: req.body.user }, process.env.JWT_KEY));
});

app.put('/profile', (req, res) => {
  const { name, email } = req.body;
  Object.assign(req.user, { name, email });
});

const opts = { secretOrKey: process.env.JWT_KEY };

window.addEventListener('message', (event) => {
  if (event.origin !== 'https://app.example.com') return;
  document.getElementById('out').textContent = event.data;
});
