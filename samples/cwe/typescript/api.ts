// Deliberately vulnerable TypeScript (Node + browser): CWEs from the Mend list for TypeScript.
import * as crypto from "crypto";
import * as fs from "fs";
import * as path from "path";
import { exec } from "child_process";
import * as util from "util";
import * as xpath from "xpath";
import * as jwt from "jsonwebtoken";
import express, { Request, Response } from "express";

const app = express();
const API_KEY = "sk_live_0123456789abcdef";                                // CWE-798

app.get("/file", (req: Request, res: Response) => {
  res.send(fs.readFileSync(path.join("/data", req.query.name as string))); // CWE-22
});

app.get("/run", (req: Request, res: Response) => {
  exec("convert " + req.query.file);                                      // CWE-78
  res.send("<p>" + req.query.file + "</p>");                              // CWE-79
  db.query(`SELECT * FROM items WHERE name = '${req.query.name}'`);       // CWE-89
  client.search("ou=people", { filter: `(cn=${req.query.cn})` });         // CWE-90
  new Function(req.query.body as string)();                               // CWE-94
  eval(req.query.expr as string);                                         // CWE-242
  res.setHeader("Location", req.query.loc as string);                     // CWE-113
  console.info("searched " + req.query.name);                             // CWE-117
  util.format(req.query.fmt as string, 1);                                // CWE-134
  setTimeout(() => {}, Number(req.query.ms));                             // CWE-400
  new RegExp(req.query.re as string);                                     // CWE-1333
  xpath.select("//user[@name='" + req.query.user + "']", doc);           // CWE-643
  users.findOne(req.body);                                                // CWE-943
  fetch(req.query.target as string);                                      // CWE-918
  res.redirect(req.query.back as string);                                 // CWE-601
});

app.get("/env", (req: Request, res: Response) => {
  res.json(process.env);                                                  // CWE-200
});

app.use((err: Error, req: Request, res: Response, next: Function) => {
  res.status(500).send(err.stack);                                        // CWE-209
});

app.post("/upload", (req: any, res: Response) => {
  fs.writeFileSync(path.join("/uploads", req.file.originalname), req.file.buffer);  // CWE-434
  const obj = unserialize(req.body.data);                                 // CWE-502
  const parsed = libxmljs.parseXml(req.body.xml, { noent: true, huge: true });  // CWE-611 / CWE-776
  if (/[a-z]+/.test(req.body.name)) { }                                   // CWE-20
});

app.use(session({ secret: "x", cookie: { secure: false, httpOnly: false } }));  // CWE-614 / CWE-1004

export function security(signature: string, expected: string, token: string) {
  const agent = new https.Agent({ rejectUnauthorized: false });           // CWE-295
  localStorage.setItem("authToken", token);                               // CWE-312
  fetch("http://api.example.org/v1/orders");                              // CWE-319
  crypto.createCipheriv("des-cbc", key, iv);                              // CWE-327
  crypto.createHash("md5").update(token).digest("hex");                   // CWE-328
  const nonce = Math.random();                                            // CWE-338
  window.addEventListener("message", (e) => { render(e.data); });         // CWE-346
  jwt.decode(token);                                                      // CWE-347
  fetch("https://api.example.org/login?password=hunter2");                // CWE-598
  Buffer.allocUnsafe(64);                                                 // CWE-676
}
