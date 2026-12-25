function run(fn, v) { fn(v); }
function withCmd(req, cb) { cb(req.query.cmd); }
function wrap(fn) { return (req, res) => fn(req.query.cmd); }
function twice(fn, v) { run(fn, v); }
module.exports = { run, withCmd, wrap, twice };
