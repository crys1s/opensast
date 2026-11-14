// Sinks only the CodeQL packs model (opensast/packs/codeql/javascript): rimraf.
const express = require('express');
const rimraf = require('rimraf');
const app = express();
app.get('/clean', (req, res) => {
  rimraf.sync('/tmp/uploads/' + req.query.dir);                    // expect: SAST-PATH-001
  res.send('ok');
});
