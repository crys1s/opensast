"""The JavaScript/TypeScript tree-sitter engine: modules, types, callbacks, sinks and the checks it makes."""
import io
import os
import tempfile
import unittest
from contextlib import redirect_stdout

from opensast.analyzers.js_taint import JSProject
from opensast.cli import main
from opensast.engine import ScanOptions, scan


def analyze(files, local_sources=False):
    """{path: source} -> sorted [(path, line, rule id, message)]."""
    p = JSProject(local_sources=local_sources)
    for path, src in files.items():
        p.add_file(path, src)
    out = sorted((f.file, f.line, f.rule.id, f.message) for f in p.analyze())
    assert not p.crashes, p.crashes
    return out


def hits(files, **kw):
    return {(f, line, rule) for f, line, rule, _ in analyze(files, **kw)}


EXPRESS = """const express = require('express');
const app = express();
"""


class Sinks(unittest.TestCase):
    def test_express_handler_sinks(self):
        src = EXPRESS + """const { exec } = require('child_process');
const fs = require('fs');
const mysql = require('mysql');
const conn = mysql.createConnection({});
app.get('/a', (req, res) => {
  exec('ping ' + req.query.host);
  conn.query("SELECT * FROM u WHERE id = " + req.params.id);
  res.send('<h1>' + req.query.name + '</h1>');
  fs.readFile('/data/' + req.query.f, () => {});
  res.redirect(req.query.next);
  eval(req.body.code);
});
"""
        self.assertEqual({(line, rule) for _, line, rule in hits({"app.js": src})},
                         {(8, "SAST-CMDI-001"), (9, "SAST-SQLI-001"), (10, "SAST-XSS-001"), (11, "SAST-PATH-001"),
                          (12, "SAST-REDIR-001"), (13, "SAST-CODE-001")})

    def test_safe_variants(self):
        src = EXPRESS + """const { exec } = require('child_process');
const path = require('path');
const fs = require('fs');
const axios = require('axios');
app.get('/a', async (req, res) => {
  db.query("SELECT * FROM u WHERE id = ?", [req.params.id]);
  res.send({ name: req.query.name });
  res.send(parseInt(req.query.n));
  res.send(escapeHtml(req.query.name));
  res.sendFile(path.basename(req.query.f));
  await axios.get('https://api.example.com/u/' + req.query.id);
  exec('ls ' + 'tmp');
  res.send(" ".repeat(req.query.n));
  const mode = req.query.mode;
  if (['a', 'b'].includes(mode)) { exec('run ' + mode); }
});
"""
        # " ".repeat(n) is no XSS, but the request does choose how much memory it takes
        self.assertEqual(hits({"app.js": src}), {("app.js", 15, "SAST-DOS-001")})

    def test_callback_gets_the_call_result(self):
        src = EXPRESS + """const { exec } = require('child_process');
app.get('/a', (req, res) => {
  exec('ping ' + req.query.h, (err, out) => res.send(out));   // the output is not the request echoed
  [req.query.x].forEach(x => exec(x));                         // elements of the receiver
  Promise.resolve(req.query.y).then(y => exec(y));
});
"""
        self.assertEqual({(line, rule) for _, line, rule in hits({"app.js": src})},
                         {(5, "SAST-CMDI-001"), (6, "SAST-CMDI-001"), (7, "SAST-CMDI-001")})

    def test_dom_and_jquery(self):
        src = """const q = new URLSearchParams(location.search).get('q');
document.getElementById('out').innerHTML = q;
document.write(location.hash);
el.textContent = q;
location.href = q;
$('#x').html(q);
"""
        self.assertEqual({(line, rule) for _, line, rule in hits({"dom.js": src})},
                         {(2, "SAST-XSS-001"), (3, "SAST-XSS-001"), (5, "SAST-REDIR-001"), (6, "SAST-XSS-001")})

    def test_koa(self):
        src = """const Koa = require('koa');
const app = new Koa();
app.use(async ctx => {
  ctx.body = '<p>' + ctx.query.name + '</p>';
  ctx.redirect(ctx.request.query.to);
});
"""
        self.assertEqual({(line, rule) for _, line, rule in hits({"koa.js": src})},
                         {(4, "SAST-XSS-001"), (5, "SAST-REDIR-001")})

    def test_page_url_with_its_origin_swapped_is_not_an_open_redirect(self):
        src = r"""if (location.hostname === 'old.example') {
  const next = location.href.replace(/^https?:\/\/old\.example/, 'https://new.example');
  location.replace(next);
}
location.replace(location.hash.slice(1).replace(/^https?:\/\/old\.example/, 'https://new.example'));
"""
        self.assertEqual({(line, rule) for _, line, rule in hits({"dom.js": src})}, {(5, "SAST-REDIR-001")})

    def test_react_dangerously_set_inner_html(self):
        src = """export function Page() {
  const q = location.hash;
  return <div dangerouslySetInnerHTML={{ __html: q }}>{q}</div>;
}
"""
        self.assertEqual({(line, rule) for _, line, rule in hits({"page.jsx": src})}, {(3, "SAST-XSS-001")})

    def test_xxe_only_with_noent(self):
        src = EXPRESS + """const libxmljs = require('libxmljs');
app.post('/x', (req, res) => {
  libxmljs.parseXml(req.body, { noent: true });
  libxmljs.parseXml(req.body, { noblanks: true });
});
"""
        self.assertEqual({(line, rule) for _, line, rule in hits({"x.js": src})}, {(5, "SAST-XXE-001")})


class NoSQL(unittest.TestCase):
    def test_where_and_operator_objects(self):
        src = EXPRESS + """app.post('/r', (req, res) => {
  db.reviewsCollection.find({ $where: 'this.product == ' + req.params.id });
  db.reviewsCollection.update({ _id: req.body.id }, { $set: { m: 1 } });
  db.reviewsCollection.update({ _id: String(req.body.id) }, {});
  db.ordersCollection.update({ _id: req.params.id }, {});
  UserModel.findOne({ where: { email: req.body.email } });
  user.update({ name: req.body.name });
  users.find(req.body);
});
"""
        self.assertEqual({(line, rule) for _, line, rule in hits({"r.js": src})},
                         {(4, "SAST-NOSQL-001"), (5, "SAST-NOSQL-001"), (10, "SAST-NOSQL-001")})

    def test_where_built_by_a_local_helper(self):
        src = EXPRESS + """app.get('/a', (req, res) => {
  const t = req.query.threshold;
  const criteria = () => {
    if (t) { return { $where: `this.stocks > '${t}'` }; }
    return { userId: 1 };
  };
  allocationsCol.find(criteria());
});
"""
        self.assertEqual({(line, rule) for _, line, rule in hits({"a.js": src})}, {(9, "SAST-NOSQL-001")})


class Modules(unittest.TestCase):
    def test_require_of_a_project_module(self):
        files = {"app.js": EXPRESS + """const utils = require('./lib/utils');
const { run } = require('./lib/utils');
app.get('/a', (req, res) => { utils.run(req.query.a); run(req.query.b); });
""", "lib/utils.js": """const { execSync } = require('child_process');
function run(c) { return execSync(c); }
module.exports = { run };
"""}
        found = analyze(files)
        self.assertEqual([(f, line, rule) for f, line, rule, _ in found], [("lib/utils.js", 2, "SAST-CMDI-001")])
        self.assertIn("app.js:5", found[0][3])

    def test_es_imports_and_typescript(self):
        files = {"routes/search.ts": """import { type Request, type Response } from 'express'
import * as models from '../models/index'
import { exec as run } from 'node:child_process'
export function search () {
  return (rq: Request, rs: Response) => {
    let q: any = rq.query.q ?? ''
    models.sequelize.query(`SELECT * FROM p WHERE name LIKE '%${q}%'`)
    run('grep ' + (rq.query.g as string))
  }
}
"""}
        self.assertEqual({(line, rule) for _, line, rule in hits(files)}, {(7, "SAST-SQLI-001"), (8, "SAST-CMDI-001")})

    def test_destructured_typed_parameter(self):
        files = {"r.ts": """import { Request, Response } from 'express'
export function go () {
  return ({ query }: Request, res: Response) => { res.redirect(query.to as string) }
}
"""}
        self.assertEqual({(line, rule) for _, line, rule in hits(files)}, {(3, "SAST-REDIR-001")})

    def test_classes_and_constructor_functions(self):
        files = {"dao.js": """const { exec } = require('child_process');
function Dao(db) {
  const coll = db.collection('x');
  this.run = (cmd) => { exec(cmd); };
}
class Svc { go(x) { exec('do ' + x); } }
module.exports = { Dao, Svc };
""", "app.js": EXPRESS + """const { Dao, Svc } = require('./dao');
const dao = new Dao(null);
app.get('/a', (req, res) => { dao.run(req.query.c); new Svc().go(req.query.d); });
"""}
        self.assertEqual({(f, line) for f, line, _ in hits(files)}, {("dao.js", 4), ("dao.js", 6)})

    def test_angular_inject_and_route(self):
        files = {"c.component.ts": """import { ActivatedRoute } from '@angular/router'
import { DomSanitizer } from '@angular/platform-browser'
export class C {
  private readonly route = inject(ActivatedRoute)
  constructor (private readonly sanitizer: DomSanitizer) {}
  show () {
    const q: string = this.route.snapshot.queryParams.q
    this.value = this.sanitizer.bypassSecurityTrustHtml(q)
  }
}
"""}
        self.assertEqual({(line, rule) for _, line, rule in hits(files)}, {(8, "SAST-XSS-001")})


class Checks(unittest.TestCase):
    def test_json_and_event_stream_responses_are_not_html(self):
        src = EXPRESS + """app.get('/s', (req, res) => {
  res.setHeader('Content-Type', 'text/event-stream');
  res.write(`data: ${req.query.m}\\n\\n`);
});
app.get('/h', (req, res) => { res.write('<p>' + req.query.m); });
"""
        self.assertEqual({(line, rule) for _, line, rule in hits({"s.js": src})}, {(7, "SAST-XSS-001")})

    def test_path_guards(self):
        src = EXPRESS + """const path = require('path');
app.get('/f', (req, res) => {
  const file = req.params.file;
  if (!file.includes('/')) { res.sendFile(path.resolve('ftp/', file)); }
  const p = path.resolve('base', req.query.p);
  if (p.startsWith(path.resolve('base'))) { res.sendFile(p); }
  res.sendFile(req.query.q);
});
"""
        self.assertEqual({(line, rule) for _, line, rule in hits({"f.js": src})}, {(9, "SAST-PATH-001")})

    def test_local_sources(self):
        src = """const fs = require('fs');
const { exec } = require('child_process');
exec(fs.readFileSync('cmd.txt', 'utf8'));
exec(process.argv[2]);
"""
        self.assertEqual(hits({"c.js": src}), set())
        self.assertEqual({line for _, line, _ in hits({"c.js": src}, local_sources=True)}, {3, 4})


class Scanner(unittest.TestCase):
    def test_scan_uses_the_engine_and_keeps_pattern_rules(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "app.js"), "w") as fh:
                fh.write(EXPRESS + """const crypto = require('crypto');
app.get('/a', (req, res) => {
  const h = crypto.createHash('md5');
  db.query("SELECT * FROM u WHERE id = ?", [req.query.id]);   // regex alone would flag this
  res.send('<b>' + req.query.x);
});
""")
            with open(os.path.join(d, "types.d.ts"), "w") as fh:
                fh.write("declare function f(x: string): void;\n")
            result = scan(d, ScanOptions(scan_secrets=False))
            rules_found = {(f.line, f.rule.id) for f in result.findings}
            self.assertIn((5, "SAST-CRYPTO-001"), rules_found)          # pattern rules still run
            self.assertIn((7, "SAST-XSS-001"), rules_found)
            self.assertNotIn(6, {line for line, rid in rules_found if rid.startswith("SAST-SQLI")})
            self.assertEqual(result.errors, [])

    def test_engines_command_lists_javascript(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(main(["engines"]), 0)
        self.assertIn("javascript", buf.getvalue())

    def test_packs_command(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(main(["packs", "--language", "javascript"]), 0)
        self.assertIn("express", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
