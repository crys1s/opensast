const express = require('express');
const path = require('path');
const store = require('./store');
const app = express();
app.get('/items/:id/:name', async (req, res) => {
  const item = await store.getById(req.params.id);
  if (!item) return res.sendStatus(404);
  res.sendFile(path.join('/srv/files', req.params.name));  // expect: SAST-PATH-001
});
app.get('/pick/:name', (req, res) => {
  const name = [req.params.name].find((n) => n.length > 2);
  res.sendFile(path.join('/srv/files', name));  // expect: SAST-PATH-001
});
app.get('/go', (req, res) => {
  res.redirect('/' + req.query.next);  // expect: SAST-REDIR-001
});
app.get('/kinds/:kind/:id/:name', async (req, res) => {
  const file = await store.getFilePath(req.params.id);
  if (file) return res.sendFile(file);  // expect: SAST-PATH-001
  const other = await store.getTemplate(req.params.name);
  res.sendFile(path.resolve(other));  // expect: SAST-PATH-001
});
