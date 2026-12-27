const http = require('http');
http.createServer((req, res) => {
  const name = new URL(req.url, 'http://x').searchParams.get('name');
  res.writeHead(200, { 'Content-Type': 'application/json' });
  res.end('<b>' + name + '</b>');
}).listen(80);
