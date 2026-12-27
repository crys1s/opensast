"""Route inventory (opensast.routes) and the access-control rules built on it."""
import json
import os
import tempfile
import textwrap
import unittest

from opensast import routes
from opensast.engine import ScanOptions, scan

HERE = os.path.dirname(__file__)
PROBES = os.path.join(HERE, "probes", "routes")
RULES = ("SAST-ACL-", "SAST-RATE-")

# (file, line, rule) every vulnerable probe must produce
EXPECTED = {
    ("express/app.js", 7, "SAST-RATE-001"), ("express/app.js", 8, "SAST-ACL-001"), ("express/app.js", 9, "SAST-ACL-003"),
    ("express/app.js", 10, "SAST-ACL-004"), ("express/app.js", 12, "SAST-ACL-002"),
    ("flask/app.py", 15, "SAST-RATE-001"), ("flask/app.py", 20, "SAST-ACL-001"), ("flask/app.py", 27, "SAST-ACL-003"),
    ("flask/app.py", 33, "SAST-ACL-004"),
    ("fastapi/main.py", 15, "SAST-ACL-003"), ("fastapi/main.py", 20, "SAST-ACL-002"),
    ("django/shop/urls.py", 7, "SAST-ACL-003"), ("django/shop/urls.py", 8, "SAST-ACL-001"),
    ("django/shop/urls.py", 9, "SAST-ACL-004"),
    ("spring/AccountController.java", 14, "SAST-ACL-003"), ("spring/AccountController.java", 19, "SAST-ACL-002"),
    ("spring/AccountController.java", 25, "SAST-ACL-004"),
    ("aspnet/Program.cs", 8, "SAST-RATE-001"), ("aspnet/Program.cs", 9, "SAST-ACL-001"),
    ("aspnet/Program.cs", 20, "SAST-ACL-003"), ("aspnet/Program.cs", 24, "SAST-ACL-004"),
    ("laravel/routes/web.php", 6, "SAST-RATE-001"), ("laravel/routes/web.php", 9, "SAST-ACL-003"),
    ("laravel/routes/web.php", 11, "SAST-ACL-004"), ("laravel/routes/web.php", 15, "SAST-ACL-002"),
    ("rails/app/controllers/messages_controller.rb", 4, "SAST-ACL-003"),
    ("rails/app/controllers/messages_controller.rb", 8, "SAST-ACL-002"),
    # ids sent in the body or form (forged references), each beside a safe twin that checks the owner
    ("express/app.js", 14, "SAST-ACL-003"), ("flask/app.py", 38, "SAST-ACL-003"),
    ("rails/app/controllers/accounts_controller.rb", 2, "SAST-ACL-003"),
    # a model the app filters by tenant elsewhere, queried here without a tenant filter
    ("flask_tenant/app.py", 23, "SAST-ACL-005"),
    ("gin/main.go", 7, "SAST-RATE-001"), ("gin/main.go", 9, "SAST-ACL-003"), ("gin/main.go", 10, "SAST-ACL-002"),
    ("nestjs/users.controller.ts", 9, "SAST-ACL-003"), ("nestjs/users.controller.ts", 14, "SAST-ACL-002"),
    ("nextjs/app/api/orders/[id]/route.ts", 10, "SAST-ACL-002"),
}


def _found(path):
    res = scan(path, ScanOptions(scan_secrets=False, coverage_rules=True))
    return {(f.file, f.line, f.rule.id) for f in res.findings if f.rule.id.startswith(RULES) and
                "route" in f.extra}, res


def _inventory(files: dict):
    with tempfile.TemporaryDirectory() as d:
        for rel, text in files.items():
            p = os.path.join(d, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w", encoding="utf-8") as fh:
                fh.write(textwrap.dedent(text))
        res = scan(d, ScanOptions(scan_secrets=False, coverage_rules=True))
        return res.routes, {(f.file, f.line, f.rule.id) for f in res.findings if f.rule.id.startswith(RULES) and
                "route" in f.extra}


class Probes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.vuln, cls.vres = _found(os.path.join(PROBES, "vulnerable"))
        cls.safe, cls.sres = _found(os.path.join(PROBES, "safe"))

    def test_every_vulnerable_route_is_reported(self):
        self.assertEqual(EXPECTED - self.vuln, set())

    def test_nothing_else_is_reported(self):
        self.assertEqual(self.vuln - EXPECTED, set())

    def test_safe_twins_are_clean(self):
        self.assertEqual(self.safe, set())

    def test_no_errors(self):
        self.assertEqual([e for e in self.vres.errors + self.sres.errors if e.get("kind") == "error"], [])

    def test_inventory_lists_every_framework(self):
        fws = {r.framework for r in self.vres.routes.routes}
        for fw in ("express", "flask", "fastapi", "django", "spring", "minimal-api", "aspnetcore", "laravel", "rails",
                   "go", "nestjs", "nextjs"):
            self.assertIn(fw, fws)


class Inventory(unittest.TestCase):
    def test_express_mounts_add_prefix_and_guard(self):
        inv, _ = _inventory({
            "package.json": "{}",
            "app.js": """
                const express = require("express");
                const api = require("./routes/api");
                const app = express();
                app.use("/api", requireAuth, api);
            """,
            "routes/api.js": """
                const router = require("express").Router();
                router.post("/orders", (req, res) => { Order.create(req.body); res.end(); });
                module.exports = router;
            """})
        r = next(r for r in inv.routes if r.method == "POST")
        self.assertEqual(r.path, "/api/orders")
        self.assertIn("requireAuth", r.guards)

    def test_express_router_use_guards_later_routes_only(self):
        inv, _ = _inventory({"app.js": """
            const router = require("express").Router();
            router.get("/public", (req, res) => res.end());
            router.use(passport.authenticate("jwt"));
            router.post("/private", (req, res) => res.end());
        """})
        by = {r.path: r for r in inv.routes}
        self.assertEqual(by["/public"].guards, [])
        self.assertTrue(by["/private"].guards)

    def test_spring_global_guard_and_permit_all(self):
        inv, found = _inventory({
            "SecurityConfig.java": """
                class SecurityConfig {
                  SecurityFilterChain chain(HttpSecurity http) throws Exception {
                    http.authorizeHttpRequests(a -> a.requestMatchers("/public/**").permitAll()
                        .requestMatchers("/admin/**").hasRole("ADMIN").anyRequest().authenticated());
                    return http.build();
                  }
                }
            """,
            "Api.java": """
                @RestController
                class Api {
                  @PostMapping("/orders") public void create(@RequestBody Order o) { repo.save(o); }
                  @PostMapping("/public/contact") public void contact(@RequestBody Msg m) { repo.save(m); }
                  @PostMapping("/admin/wipe") public void wipe() { repo.deleteAll(); }
                }
            """})
        by = {r.path: r for r in inv.routes}
        self.assertTrue(by["/orders"].guards[0].startswith("global: anyRequest().authenticated()"))
        self.assertIn("permitAll", by["/public/contact"].public)
        self.assertIn("hasRole", by["/admin/wipe"].guards[0])
        self.assertEqual({x for x in found if x[2] != "SAST-RATE-001"}, set())

    def test_aspnet_group_and_fallback(self):
        inv, _ = _inventory({"Program.cs": """
            var app = builder.Build();
            var api = app.MapGroup("/api").RequireAuthorization();
            var v1 = api.MapGroup("/v1");
            v1.MapDelete("/items/{id:int}", (int id, Db db) => db.Remove(id));
            app.MapGet("/health", () => "ok").AllowAnonymous();
        """})
        by = {r.path: r for r in inv.routes}
        self.assertEqual(by["/api/v1/items/{id}"].guards, ["RequireAuthorization()"])
        self.assertEqual(by["/health"].public, "AllowAnonymous()")

    def test_laravel_nested_groups_and_resource(self):
        inv, _ = _inventory({"routes/web.php": """<?php
            Route::prefix('admin')->middleware(['auth', 'can:admin'])->group(function () {
                Route::resource('users', UserController::class)->only(['index', 'destroy']);
            });
        """})
        got = {(r.method, r.path, tuple(r.guards)) for r in inv.routes}
        self.assertEqual(got, {("GET", "/admin/users", ("auth", "can:admin")),
                               ("DELETE", "/admin/users/{id}", ("auth", "can:admin"))})

    def test_django_include_and_drf_viewset(self):
        inv, _ = _inventory({
            "manage.py": "",
            "proj/urls.py": """
                from django.urls import include, path
                urlpatterns = [path("api/", include("shop.urls"))]
            """,
            "shop/urls.py": """
                from django.urls import path
                from rest_framework.routers import DefaultRouter
                from .views import OrderViewSet
                router = DefaultRouter()
                router.register(r"orders", OrderViewSet)
                urlpatterns = []
            """,
            "shop/views.py": """
                from rest_framework import viewsets, permissions
                class OrderViewSet(viewsets.ModelViewSet):
                    permission_classes = [permissions.IsAuthenticated]
                    queryset = Order.objects.all()
            """,
            "settings.py": "MIDDLEWARE = []\n"})
        methods = {(r.method, r.path) for r in inv.routes}
        self.assertIn(("DELETE", "/orders/:pk"), methods)
        self.assertTrue(all("permissions.IsAuthenticated" in r.guards for r in inv.routes))

    def test_rails_skip_before_action(self):
        inv, _ = _inventory({
            "app/controllers/application_controller.rb": "class ApplicationController < ActionController::Base\n"
                                                         "  before_action :require_login\nend\n",
            "app/controllers/reports_controller.rb": "class ReportsController < ApplicationController\n"
                                                     "  skip_before_action :require_login, only: :index\n"
                                                     "  def index\n  end\n\n  def destroy\n  end\nend\n"})
        by = {r.handler: r for r in inv.routes}
        self.assertEqual(by["ReportsController#index"].guards, [])
        self.assertEqual(by["ReportsController#destroy"].guards, [":require_login"])

    def test_separate_apps_do_not_lend_each_other_evidence(self):
        # an authenticated main app and a separate demo app in a subfolder: the demo's open routes are its design
        _, found = _inventory({
            "requirements.txt": "",
            "main.py": """
                from flask import Flask
                app = Flask(__name__)
                @app.get("/account")
                @login_required
                def account():
                    return "x"
            """,
            "labs/demo/requirements.txt": "",
            "labs/demo/app.py": """
                from flask import Flask, request
                app = Flask(__name__)
                @app.post("/comments")
                def comment():
                    db.save(request.form["text"])
                    return "ok"
            """})
        self.assertEqual({x for x in found if x[2] == "SAST-ACL-001"}, set())

    def test_no_auth_anywhere_reports_nothing(self):
        # an app without authentication by design is not flagged route by route
        _, found = _inventory({"app.js": """
            const app = require("express")();
            app.post("/orders", (req, res) => { Order.create(req.body); res.end(); });
        """})
        self.assertEqual({x for x in found if x[2].startswith("SAST-ACL")}, set())


class GuardsFollowed(unittest.TestCase):
    """Guards that well-known projects set in ways a route-by-route reading misses (24 December 2026)."""

    def routes(self, files):
        return {f"{r.method} {r.path}": r.guards for r in _inventory(files)[0].routes}

    def test_go_router_passed_to_another_file(self):
        got = self.routes({
            "main.go": """
                package main
                func main() {
                    r := gin.Default()
                    v1 := r.Group("/api")
                    articles.Anonymous(v1.Group("/articles"))
                    v1.Use(users.AuthMiddleware(true))
                    articles.Register(v1.Group("/articles"))
                }
            """,
            "articles/routers.go": """
                package articles
                func Register(router *gin.RouterGroup) {
                    router.PUT("/:slug", Update)
                }
                func Anonymous(router *gin.RouterGroup) {
                    router.GET("/:slug", Show)
                }
            """})
        self.assertEqual(got["PUT /api/articles/:slug"], ["users.AuthMiddleware(true)"])
        self.assertEqual(got["GET /api/articles/:slug"], [])

    def test_go_nested_blocks_with_and_mount(self):
        got = self.routes({"main.go": """
            package main
            func main() {
                r := chi.NewRouter()
                r.Route("/articles", func(r chi.Router) {
                    r.Post("/", Create)
                    r.With(requireAdmin).Delete("/{id}", Delete)
                    r.Route("/{id}", func(r chi.Router) {
                        r.Use(jwtauth.Authenticator)
                        r.Put("/", Update)
                    })
                })
                r.Mount("/admin", adminRouter())
            }
            func adminRouter() http.Handler {
                r := chi.NewRouter()
                r.Use(AdminOnly)
                r.Get("/users", ListUsers)
                return r
            }
        """})
        self.assertEqual(got["POST /articles/"], [])
        self.assertEqual(got["DELETE /articles/{id}"], ["requireAdmin"])
        self.assertEqual(got["PUT /articles/{id}/"], ["jwtauth.Authenticator"])
        self.assertEqual(got["GET /admin/users"], ["AdminOnly"])

    def test_go_guard_after_the_closure(self):
        got = self.routes({"cmd/web.go": """
            package cmd
            func routes(m *macaron.Macaron) {
                m.Group("/admin", func() {
                    m.Post("/users", NewUser)
                }, reqSignIn, adminReq)
                m.Post("/hook", Hook)
            }
        """})
        self.assertEqual(got["POST /admin/users"], ["reqSignIn", "adminReq"])
        self.assertEqual(got["POST /hook"], [])

    def test_go_one_unguarded_caller_is_enough(self):
        got = self.routes({"main.go": """
            package main
            func main() {
                r := gin.New()
                open := r.Group("/open")
                closed := r.Group("/closed", AuthRequired())
                register(closed)
                register(open)
            }
            func register(g *gin.RouterGroup) {
                g.POST("/things", Create)
            }
        """})
        self.assertEqual(list(got.values()), [[]])

    def test_spring_central_rules_without_any_request(self):
        with tempfile.TemporaryDirectory() as d:
            for name, text in {"Security.java": """
                    class Security {
                      SecurityFilterChain chain(HttpSecurity http) {
                        http.authorizeHttpRequests(a -> a
                            .requestMatchers("/api/register").permitAll()
                            .requestMatchers("/api/**").authenticated());
                        return http.build();
                      }
                    }""", "Labels.java": """
                    @RestController @RequestMapping("/api/labels")
                    class Labels {
                      @PostMapping("") public void create(@RequestBody Label l) { repo.save(l); }
                    }"""}.items():
                with open(os.path.join(d, name), "w", encoding="utf-8") as fh:
                    fh.write(text)
            res = scan(d, ScanOptions(scan_secrets=False))
        self.assertTrue(res.routes.routes[0].guards)

    def test_symfony_combined_attribute(self):
        got = self.routes({"src/UserController.php": """
            <?php
            #[Route('/profile'), IsGranted(User::ROLE_USER)]
            final class UserController extends AbstractController {
                #[Route('/edit', name: 'edit', methods: ['POST'])]
                public function edit(Request $request) { $em->flush(); }
            }
        """})
        self.assertEqual(got["POST /profile/edit"], ["IsGranted(User::ROLE_USER)"])

    def test_express_options_guard_only_through_hooks(self):
        got = self.routes({"app.js": """
            const app = require('fastify')();
            app.get('/a', { schema: { headers: { 'X-Admin': { type: 'string' } } } }, (req, res) => {});
            app.get('/b', { preHandler: [verifyJWT] }, (req, res) => {});
        """})
        self.assertEqual(got["GET /a"], [])
        self.assertEqual(len(got["GET /b"]), 1)

    def test_examples_are_listed_but_not_judged(self):
        files = {"go.mod": "module x", "_examples/main.go": """
            package main
            func main() {
                r := chi.NewRouter()
                r.With(RequireLogin).Get("/x", X)
                r.Post("/things", func(w http.ResponseWriter, r *http.Request) { db.Save(r) })
            }
        """}
        inv = _inventory(files)[0]
        self.assertEqual(len(inv.routes), 2)
        self.assertEqual(routes.check(inv, {}), [])


class ChecksInsideTheProject(unittest.TestCase):
    """The check is in a wrapper, a middleware or a dependency with a name that says nothing, or behind a typed parameter."""

    EXPRESS = """
        import express, { Request, Response } from "express";
        const router = express.Router();
        router.get("/me", requireAuth, (req, res) => res.json(db.me()));
        function captureRoute(action: (req: Request, res: Response) => void) {
            return async (req: Request, res: Response): Promise<void> => {
                if (KEY && !same(req, KEY)) { res.status(%s).json({}); return; }
                await action(req, res);
            };
        }
        function gate(req, res, next) { if (!known(req)) return res.sendStatus(%s); next(); }
        router.post("/start", captureRoute((req, res) => { store.save(req.body); }));
        router.post("/stop", gate, (req, res) => { store.save(req.body); });
        router.post("/typed", async (req: Request<{ id: string }, unknown, { a?: number }>, res: Response) => {
            if (!same(req, KEY)) return res.status(%s).json({});
            store.save(req.body);
        });
    """

    def _acl(self, files):
        return sorted((line, rule) for _, line, rule in _inventory({"package.json": "{}", **files})[1] if "ACL" in rule)

    def test_express(self):
        self.assertEqual(self._acl({"a.ts": self.EXPRESS % (403, 401, 403)}), [])
        # the same code answering 400: it checks something, but not who is calling
        self.assertEqual(self._acl({"a.ts": self.EXPRESS % (400, 429, 400)}),
                         [(12, "SAST-ACL-001"), (13, "SAST-ACL-001"), (14, "SAST-ACL-001")])

    HELPERS = """
        import express from "express";
        export const fail = (c, code) => c.json({ code }, STATUS[code]);
        export const need = (c, p) => c.get("who").perms.has(p) ? null : fail(c, "%s");
        export function admin(req, res) { const u = userOf(req); if (!u) { res.status(%s).end(); return null; } return u; }
    """
    USES = """
        import express from "express";
        const app = express();
        app.get("/me", requireAuth, (req, res) => res.json(db.me()));
        app.post("/a", async (c) => { const denied = need(c, "x"); %s await store.save(c.body); return c.json({}); });
        app.post("/b", (req, res) => { %s store.save(req.body); res.end(); });
    """

    def test_a_helper_the_handler_stops_for(self):
        stops = ("if (denied) return denied;", "if (!admin(req, res)) return;")
        two = [(5, "SAST-ACL-001"), (6, "SAST-ACL-001")]
        files = lambda codes, how: {"h.ts": self.HELPERS % codes, "a.ts": self.USES % how}     # noqa: E731
        self.assertEqual(self._acl(files(("forbidden", 403), stops)), [])
        self.assertEqual(self._acl(files(("forbidden", 403), ("", "admin(req, res);"))), two)     # nobody looks at the answer
        self.assertEqual(self._acl(files(("invalid", 400), stops)), two)                          # it checks something else

    def test_an_answer_that_is_handed_on(self):
        app = """
            const app = require("express")();
            app.get("/me", requireAuth, (req, res) => res.json(db.me()));
            function admin(req, res) { if (!known(req)) { res.status(403).end(); return null; } return known(req); }
            app.post("/run", (req, res) => { const u = admin(req, res); const e = u && find(req, u); %s run(e); res.end(); });
            app.post("/mute", (req, res) => { const a = who(req); if (a.error) return res.status(a.status || %s).end(); mute(); res.end(); });
        """
        self.assertEqual(self._acl({"a.js": app % ("if (!e) return;", 401)}), [])
        self.assertEqual(self._acl({"a.js": app % ("", 400)}), [(5, "SAST-ACL-001"), (6, "SAST-ACL-001")])

    def test_middleware_without_a_name(self):
        app = """
            const app = new Hono();
            app.use("%s", async (c, next) => { const s = await %s(c); if (!s) return fail(c, "%s"); await next(); });
            app.post("/api/start", (c) => { store.save(c.body); return c.json({}); });
            app.get("/me", requireAuth, (c) => c.json(db.me()));
        """
        reported = [(4, "SAST-ACL-001")]
        self.assertEqual(self._acl({"a.ts": app % ("/api/*", "sessionOf", "unauthenticated")}), [])
        self.assertEqual(self._acl({"a.ts": app % ("*", "sessionOf", "unauthenticated")}), [])
        self.assertEqual(self._acl({"a.ts": app % ("/other/*", "sessionOf", "unauthenticated")}), reported)
        self.assertEqual(self._acl({"a.ts": app % ("/api/*", "sameOrigin", "forbidden")}), reported)       # not about the caller
        self.assertEqual(self._acl({"a.ts": app % ("/api/*", "sizeOf", "too_large")}), reported)

    def test_limiter_among_the_routes_own_middleware(self):
        app = """
            const app = require("express")();
            app.post("/login", %s(req, res) => { check(req.body.password); res.end(); });
        """
        rate = lambda mid: [r for _, _, r in _inventory({"a.js": app % mid})[1] if "RATE" in r]            # noqa: E731
        self.assertEqual(rate("loginLimit, "), [])
        self.assertEqual(rate("parseBody, "), ["SAST-RATE-001"])

    def test_a_wrapper_that_hands_over_the_record(self):
        app = """
            const app = require("express")();
            app.get("/box/:id", withBox((box, req, res) => { res.json(box.find(req.params.id)); }));
            app.get("/all/:id", withAuth((req, res) => { res.json(db.find(req.params.id)); }));
            function withBox(f) { return (req, res) => { if (!req.user) return res.status(401).end(); f(boxOf(req.user), req, res); }; }
        """
        self.assertEqual(self._acl({"a.js": app}), [(4, "SAST-ACL-003")])

    def test_fixed_reply(self):
        app = """
            const app = require("express")();
            app.get("/me", requireAuth, (req, res) => res.json(db.me()));
            app.post("/start", async (_req, res) => { try { res.json({ ok: true }); } catch (e) { res.status(500).json({}); } });
            app.post("/stop", (_req, res) => { browser.close(); res.json({ ok: true }); });
        """
        self.assertEqual(self._acl({"a.js": app}), [(5, "SAST-ACL-001")])

    def test_a_wrapped_step_is_judged_by_what_it_does(self):
        code = ("const express = require('express'); const app = express();\n"
                "app.post('/login', wrap(async (req, res, next) => { await login(req.body); next(); }), respond);\n"
                "app.post('/pay', wrap(async (req, res, next) => { if (!req.user) return res.status(401).end(); next(); }), respond);\n")
        self.assertEqual([False, True], [bool(r.guards) for r in routes.build({"a.js": code}).routes])

    def test_fastapi_tutorial_guard_name(self):
        code = ("from fastapi import FastAPI, Depends\napp = FastAPI()\n"
                "@app.post('/x', dependencies=[Depends(get_current_active_user)])\ndef x(): save()\n")
        self.assertTrue(routes.build({"m.py": code}).routes[0].guards)

    def test_guards_behind_a_name(self):
        """dependencies=_auth, CurrentUser = Annotated[...] in another module, a middleware that answers 401."""
        main = ("from fastapi import FastAPI, Depends\nfrom api import books, open_\nfrom api.auth import require_auth\n"
                "app = FastAPI()\n_auth = [Depends(require_auth)]\n_plain = [Depends(count_visit)]\n"
                "app.include_router(books.router, prefix='/books', dependencies=_auth)\n"
                "app.include_router(open_.router, prefix='/open', dependencies=_plain)\n")
        router = "from fastapi import APIRouter\nfrom api.auth import Caller\nrouter = APIRouter()\n@router.post('/add')\ndef add(): save()\n"
        more = "@router.delete('/mine')\ndef mine(who: Caller): remove()\n"
        auth = ("from typing import Annotated\nfrom fastapi import Depends\ndef require_auth(): pass\n"
                "Caller = Annotated[str, Depends(require_auth)]\n")
        inv = routes.build({"main.py": main, "api/books.py": router, "api/open_.py": router + more, "api/auth.py": auth})
        guarded = {r.path: bool(r.guards) for r in inv.routes}
        self.assertEqual({"/books/add": True, "/open/add": False, "/open/mine": True}, guarded)

    def test_own_django_middleware(self):
        urls = ("from django.urls import path\nfrom . import views\nurlpatterns = [path('api/save', views.save), path('web/save', views.save)]\n")
        views = "def save(request):\n    Item.objects.create(n=request.POST['n'])\n"
        settings = "MIDDLEWARE = (\n    'shop.mw.KeyMiddleware',\n)\n"
        mw = ("class KeyMiddleware(MiddlewareMixin):\n    def process_request(self, request):\n"
              "        if not request.path.startswith('/api/'):\n            return\n"
              "        if not has_key(request.META):\n            return reply({'error': '%s'}, %s)\n")
        def guarded(code, listed=settings, why="unauthorized"):
            inv = routes.build({"shop/urls.py": urls, "shop/views.py": views, "shop/settings.py": listed, "shop/mw.py": mw % (why, code)})
            return {r.path: bool(r.guards) for r in inv.routes}
        self.assertEqual({"/api/save": True, "/web/save": False}, guarded(401))
        self.assertEqual({"/api/save": False, "/web/save": False}, guarded(503, why="down for maintenance"))
        self.assertEqual({"/api/save": False, "/web/save": False}, guarded(401, "MIDDLEWARE = ()\n"))

    def test_fastapi_http_middleware(self):
        code = ("from fastapi import FastAPI\napp = FastAPI()\n@app.middleware('http')\nasync def check(request, call_next):\n"
                "    if request.headers.get('Authorization') != TOKEN:\n        return JSONResponse(status_code=%s, content={})\n"
                "    return await call_next(request)\n@app.post('/x')\ndef x(): save()\n")
        self.assertTrue(routes.build({"m.py": code % "status.HTTP_401_UNAUTHORIZED"}).routes[0].guards)
        self.assertFalse(routes.build({"m.py": code % "503"}).routes[0].guards)

    def test_read_only_viewset_and_own_default_permission(self):
        urls = "from rest_framework import routers\nfrom .views import V\nr = routers.DefaultRouter()\nr.register('v', V)\nurlpatterns = r.urls\n"
        views = "from rest_framework import viewsets\nclass V(viewsets.%s):\n    queryset = 1\n"
        settings = "REST_FRAMEWORK = {'DEFAULT_PERMISSION_CLASSES': ('%s',)}\n"
        def verbs(kind): return {r.method for r in routes.build({"a/urls.py": urls, "a/views.py": views % kind}).routes}
        self.assertEqual({"GET"}, verbs("ReadOnlyModelViewSet"))
        self.assertIn("DELETE", verbs("ModelViewSet"))
        for cls, ok in (("shop.permissions.ShopPermission", True), ("rest_framework.permissions.AllowAny", False)):
            inv = routes.build({"a/urls.py": urls, "a/views.py": views % "ModelViewSet", "settings.py": settings % cls})
            self.assertEqual(ok, all(r.guards for r in inv.routes), cls)

    def test_fastapi_dependency(self):
        api = """
            from fastapi import FastAPI, Depends, HTTPException
            app = FastAPI()
            def who(token: str = ""):
                if token != KEY:
                    raise HTTPException(status_code=%s)
            @app.get("/me")
            def me(u=Depends(get_current_user)):
                return u
            @app.post("/report")
            def report(r: dict, _p=Depends(who)):
                store.save(r)
            @app.post("/other")
            def other(r: dict, _p=Depends(require_api_token_no_rate_limit)):
                store.save(r)
        """
        self.assertEqual(self._acl({"main.py": api % 401}), [])
        self.assertEqual(self._acl({"main.py": api % 429}), [(10, "SAST-ACL-001")])

    def test_next_session(self):
        me = "export async function GET() { const s = await getServerSession(); return Response.json(s); }"
        route = """
            export const POST = apiHandler(async (request: Request) => {
                const session = await auth.api.getSession({ headers: h });
                %s
                await db.save(await request.json());
            });
        """
        files = lambda line: {"app/api/me/route.ts": me, "app/api/admin/x/route.ts": route % line}     # noqa: E731
        self.assertEqual(self._acl(files("if (!session?.user || !env.ADMIN_EMAILS.includes(session.user.email)) notFound();")), [])
        self.assertEqual(self._acl(files("if (!session?.user) notFound();")), [(2, "SAST-ACL-004")])

    def test_laravel_lists(self):
        web = """<?php
            Route::apiResource('items', ItemController::class, ['except' => ['store', 'update', 'destroy']]);
            Route::apiResource('tags', TagController::class)->only('index', 'show');
            Route::middleware(['auth'])->group(function () {
                Route::apiResource('items', ItemController::class, ['only' => ['store']]);
            });
        """
        got = [(r.method, r.path, bool(r.guards)) for r in _inventory({"composer.json": "{}", "routes/api.php": web})[0].routes]
        self.assertEqual(got, [("GET", "/items", False), ("GET", "/items/{id}", False), ("GET", "/tags", False),
                               ("GET", "/tags/{id}", False), ("POST", "/items", True)])


    def test_laravel_groups_with_a_return_type(self):
        web = """<?php
            Route::middleware('auth')->group(function (): void {
                Route::post('/a', [A::class, 'store']);
            });
            Route::prefix('b')->group(static function (): ?Foo {
                Route::post('/c', [A::class, 'store']);
            });
        """
        got = [(r.path, bool(r.guards)) for r in _inventory({"composer.json": "{}", "routes/web.php": web})[0].routes]
        self.assertEqual(got, [("/a", True), ("/b/c", False)])

    def test_laravel_route_files_loaded_in_a_group(self):
        route = "<?php\nRoute::post('/x', [A::class, 'store']);\n"
        boot = """<?php
            Route::prefix('admin')->middleware(['web', 'auth'])->as('admin.')->group(base_path('routes/admin.php'));
            Route::prefix('open')->middleware('web')->group(base_path('routes/open.php'));
            Route::middleware('auth')->group(__DIR__ . '/../routes/twice.php');
            Route::middleware('web')->group(__DIR__ . '/../routes/twice.php');
        """
        for top in ("", "backend/"):
            files = {top + "routes/admin.php": route, top + "routes/open.php": route, top + "routes/twice.php": route,
                     top + "bootstrap/app.php": boot, top + "composer.json": "{}"}
            got = {(r.file, r.path, bool(r.guards)) for r in _inventory(files)[0].routes}
            self.assertEqual(got, {(top + "routes/admin.php", "/admin/x", True), (top + "routes/open.php", "/open/x", False),
                                   (top + "routes/twice.php", "/x", False)})     # one of the two places has no check

    def test_nextjs_helper_of_the_file_that_refuses_strangers(self):
        def guards(answer, call):
            route = f"""
                async function findContext(request) {{
                  const user = await load(request);
                  if (!user) return {{ failure: Response.json({{ error: "no" }}, {{ status: {answer} }}) }};
                  return {{ user }};
                }}
                export async function POST(request: Request) {{
                  {call}
                  await db.items.create({{ data: await request.json() }});
                  return Response.json({{ ok: true }});
                }}
            """
            return [r.guards for r in _inventory({"package.json": "{}", "app/api/items/route.ts": route})[0].routes]
        asked = "const { failure } = await findContext(request); if (failure) return failure;"
        self.assertEqual(guards(401, asked), [["findContext()"]])
        self.assertEqual(guards(404, asked), [[]])
        self.assertEqual(guards(401, "const x = 1;"), [[]])
        self.assertEqual(guards(401, "await findContext(request);"), [[]])       # nobody looks at the answer


class Cli(unittest.TestCase):
    def test_routes_command_json(self):
        import contextlib
        import io
        from opensast.cli import main
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = main(["routes", os.path.join(PROBES, "vulnerable", "express"), "-f", "json"])
        self.assertEqual(code, 0)
        data = json.loads(buf.getvalue())
        self.assertIn({"method": "DELETE", "path": "/items/:id"},
                      [{"method": r["method"], "path": r["path"]} for r in data["routes"]])
        self.assertIsNone(data["rate_limiter"])

    def test_no_routes_flag(self):
        res = scan(os.path.join(PROBES, "vulnerable", "express"), ScanOptions(scan_secrets=False, routes=False))
        self.assertFalse([f for f in res.findings if f.rule.id.startswith(RULES)])
        self.assertIsNone(res.routes)


if __name__ == "__main__":
    unittest.main()
