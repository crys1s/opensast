const express = require('express'); const _ = require('lodash');
const app = express();
app.post('/a', (req, res) => {
  _.merge({}, req.body);                                   // expect: SAST-PROTO-001
  res.cookie('sid', req.body.sid);                         // expect: SAST-CONF-004
  res.render('page', req.body);                            // expect: SAST-SSTI-001
});
app.use(require('cors')({ origin: true, credentials: true }));   // expect: SAST-CONF-003
