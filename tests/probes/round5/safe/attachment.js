const express = require('express');
const app = express();
app.get('/export/:name', (req, res) => {
  res.attachment(req.params.name);
  res.send('a,b');
});
