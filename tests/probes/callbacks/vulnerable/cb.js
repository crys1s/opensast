const express = require('express');
const { exec } = require('child_process');
const { run, withCmd, wrap, twice } = require('./lib');
const app = express();

app.get('/a', (req, res) => {
  run(exec, req.query.cmd);   // expect: SAST-CMDI-001
});
app.get('/b', (req, res) => {
  withCmd(req, c => {
    exec(c);   // expect: SAST-CMDI-001
  });
});
app.get('/c', wrap(c => {
  exec(c);   // expect: SAST-CMDI-001
}));
app.get('/d', (req, res) => {
  twice(exec, req.query.cmd);   // expect: SAST-CMDI-001
});
