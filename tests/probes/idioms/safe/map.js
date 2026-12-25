const { exec } = require('child_process');
const app = require('express')();
const TOOLS = new Map([['a', 'ls']]);
app.get('/a', (req, res) => { exec(TOOLS.get(req.query.k) || 'ls'); });
