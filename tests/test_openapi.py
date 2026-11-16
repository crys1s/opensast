"""`opensast routes --openapi`: the route inventory against an OpenAPI or Swagger file (G6.1, API9)."""
import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stdout

from opensast.cli import main
from opensast.routes import openapi

HERE = os.path.dirname(os.path.abspath(__file__))
EXPRESS = os.path.join(HERE, "probes", "routes", "vulnerable", "express")

YAML = """openapi: 3.0.3
info:
  title: probe
  version: "1"
servers:
  - url: https://api.example.com
paths:
  /profile:
    get:
      summary: own profile
  /login:
    post: {}
  /orders:
    post: {}
  "/orders/{id}":
    get: {}
  /items/{id}:
    get: {}
  /legacy/report:
    get: {}
"""


class OpenApiDiff(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)

    def run_cli(self, spec_name, spec_text):
        path = os.path.join(self.dir, spec_name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(spec_text)
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(["routes", EXPRESS, "--openapi", path, "-f", "json"])
        self.assertEqual(code, 0)
        return json.loads(buf.getvalue())

    def test_undocumented_and_missing(self):
        d = self.run_cli("spec.yaml", YAML)
        undocumented = {(r["method"], r["path"]) for r in d["undocumented"]}
        self.assertEqual(undocumented, {("GET", "/admin/users"), ("DELETE", "/items/:id"), ("POST", "/account/email")})
        self.assertEqual(d["missing"], [{"method": "GET", "path": "/legacy/report"}])

    def test_swagger2_base_path(self):
        spec = {"swagger": "2.0", "basePath": "/v1",
                "paths": {"/profile": {"get": {}}, "/orders/{orderId}": {"get": {}}}}
        d = self.run_cli("spec.json", json.dumps(spec))
        self.assertEqual(d["base_path"], "/v1")
        self.assertEqual(d["missing"], [])
        undocumented = {(r["method"], r["path"]) for r in d["undocumented"]}
        self.assertNotIn(("GET", "/orders/:id"), undocumented)
        self.assertIn(("POST", "/login"), undocumented)

    def test_reader_without_pyyaml(self):
        spec = openapi._mini_yaml(YAML)
        self.assertEqual(openapi.base_path(spec), "")
        self.assertIn(("GET", "/orders/{id}"), openapi.operations(spec))
        self.assertEqual(len(openapi.operations(spec)), 6)


if __name__ == "__main__":
    unittest.main()
