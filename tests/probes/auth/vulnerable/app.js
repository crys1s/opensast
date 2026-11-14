// Express / JWT / passport (expect: lines must be reported)
const express = require('express');
const jsonwebtoken = require('jsonwebtoken');
const session = require('express-session');
const JwtStrategy = require('passport-jwt').Strategy;
const app = express();
const KEY = 'hard-coded-key';

app.use(session({
  secret: 'keyboard cat',                                   // expect: SAST-SECRET-001
  resave: false,
  cookie: { maxAge: 1000 * 60 * 60 * 24 * 365 },           // expect: SAST-JWT-004
}));

app.post('/token', (req, res) => {
  res.send(jsonwebtoken.sign({ sub: req.body.user }, KEY)); // expect: SAST-JWT-002
});

app.put('/profile', (req, res) => {
  Object.assign(req.user, req.body);                        // expect: SAST-INTEG-004
});

const opts = { secretOrKey: 'shhhhh' };                     // expect: SAST-JWT-002

window.addEventListener('message', (event) => {             // expect: SAST-WEB-001
  document.getElementById('out').textContent = event.data;
});
