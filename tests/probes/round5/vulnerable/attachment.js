const express = require('express');
const app = express();
app.get('/export/:name', (req, res) => {
  res.download('/srv/exports/' + req.params.name);                   // expect: SAST-PATH-001
});
