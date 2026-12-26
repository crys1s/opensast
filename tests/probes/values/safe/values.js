const express = require("express"), http = require("http");
const app = express();
app.get("/r", async (req, res) => {
  const page = await browser.newPage();
  await page.evaluate(req.query.expr);
  res.redirect(await storage.getSignedUrl(req.query.key));
});
app.get("/u", (req, res) => { res.redirect(new URL(decide(1).to, req.url)); });
function pathForLocale(p, l) { return "/" + l + p; }
function change(l) { window.location.assign(pathForLocale(window.location.pathname, l)); }
http.createServer(async (request, response) => {
  const result = await api(new Request(new URL(request.url, "http://x.internal")));
  response.writeHead(result.status, Object.fromEntries(result.headers));
  response.end(Buffer.from(await result.arrayBuffer()));
});
