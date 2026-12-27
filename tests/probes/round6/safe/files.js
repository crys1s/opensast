const express = require('express');
const path = require('path');
const store = require('./store');
const app = express();
app.get('/items/:id/:attId', async (req, res) => {
  const item = await store.getById(req.params.id);
  const att = item.attachments.find((a) => a.id === req.params.attId);
  if (!att) return res.sendStatus(404);
  res.sendFile(path.join('/srv/files', att.storedName));
});
app.get('/go', (req, res) => {
  res.redirect(`/items/${req.query.next}`);
});
app.get('/kinds/:kind/:id', async (req, res) => {
  const { kind, id } = req.params;
  const item = await store[GETTERS[kind]](req.params.id);
  const other = await store.getTemplate?.(kind, id);
  const gone = await store.removeAttachment(req.params.id);
  if (item) return res.sendFile(path.resolve(item.file));
  if (other) return res.sendFile(path.resolve(other.file));
  res.sendFile(path.resolve(gone.file));
});
