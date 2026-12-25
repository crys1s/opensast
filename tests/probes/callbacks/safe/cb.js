const express = require('express');
const { exec } = require('child_process');
const { run, withCmd, wrap, twice } = require('./lib');
const app = express();

app.get('/a', (req, res) => {
  run(exec, "ls -l");
});
app.get('/b', (req, res) => {
  withCmd(req, c => {
    console.log(c);
  });
});
app.get('/c', wrap(c => {
  exec("ls");
}));
app.get('/d', (req, res) => {
  twice(console.log, req.query.cmd);
});
