// rimraf on a path the server chooses.
const express = require('express');
const rimraf = require('rimraf');
const app = express();
app.get('/clean', (req, res) => {
  rimraf.sync('/tmp/uploads/cache');
  res.send('ok');
});
