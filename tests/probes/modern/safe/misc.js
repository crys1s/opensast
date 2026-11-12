const express = require('express'); const _ = require('lodash'); const cors = require('cors');
const app = express();
app.post('/b', (req, res) => {
  _.merge({}, { a: 1 });
  res.cookie('sid', 'x', { secure: true, httpOnly: true, sameSite: 'lax' });
  res.render('page', { name: req.body.name });
});
app.use(cors({ origin: ['https://a.example'], credentials: true }));
