const http = require('http');
http.createServer((req, res) => {
  const name = new URL(req.url, 'http://x').searchParams.get('name');
  res.writeHead(200, { 'Content-Type': 'text/html' });
  res.end('<b>' + name + '</b>');      // expect: SAST-XSS-001
}).listen(80);
