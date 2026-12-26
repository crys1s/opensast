"""opensast actions: what outsiders can start, the checks around it, and what differs from its neighbours."""
import io
import json
import os
import shutil
import tempfile
import textwrap
import unittest
from contextlib import redirect_stdout

from opensast import actions
from opensast.cli import main

FLASK = """
    from flask import Flask, request
    from auth import login_required, require_role
    app = Flask(__name__)

    @app.route("/orders/<int:id>", methods=["GET"])
    @login_required
    def show_order(id):
        check_permission("orders.read")
        return Order.query.get(id)

    @app.route("/orders/<int:id>", methods=["DELETE"])
    @login_required
    def delete_order(id):
        {check}
        db.session.delete(Order.query.get(id))
        return "ok"

    @app.route("/orders", methods=["POST"])
    @login_required
    def create_order():
        guarded_save(request.json)
        return "ok"

    def guarded_save(data):
        check_permission("orders.write")
        db.session.add(Order(**data))
"""
JENKINS = """
    package x;
    import org.kohsuke.stapler.QueryParameter;
    import jenkins.model.Jenkins;
    public class PluginConfig {{
        public ListBoxModel doFillProfileItems() {{
            if (!Jenkins.get().hasPermission(Item.CONFIGURE)) {{ return null; }}
            return profiles.find("a");
        }}
        public FormValidation doTestConnection(@QueryParameter String url) {{
            Jenkins.get().checkPermission(Jenkins.ADMINISTER);
            return client.find(url);
        }}
        public ListBoxModel doFillApplicationItems(@QueryParameter String profile) {{
            {check}
            return apps.find(profile);
        }}
        private ListBoxModel doFillHidden() {{ return apps.find("x"); }}
    }}
"""
RAILS = """
    class LinksController < ApplicationController
      before_action :authorize_base
      before_action :authorize_attach, only: {only}
      before_action :authorize_detach, only: :destroy
      def index
        @links = Link.where(a: 1)
      end
      def new
        @link = Link.new
      end
      def create
        Link.create(params[:link])
      end
      def destroy
        Link.find(params[:id]).destroy
      end
    end
"""
PHP = """
    <?php
    class ReportService {{
        public function deleteReport($id) {{
            if (!$this->user->canDelete()) {{ throw new Exception('no'); }}
            $this->repo->delete($id);
        }}
        public function publishReport($id) {{
            if (!$this->user->canPublish()) {{ throw new Exception('no'); }}
            $this->repo->save($id);
        }}
        public function archiveReport($id) {{
            {check}
            $this->repo->update($id);
        }}
        private function deleteAll() {{ $this->repo->delete(0); }}
    }}
"""


class Actions(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root, True)

    def list(self, **files):
        for name, text in files.items():
            path = os.path.join(self.root, *name.replace("__", "/").rsplit("_", 1)[0].split("/")) + "." + name.rsplit("_", 1)[1]
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(textwrap.dedent(text).lstrip())
        found, errors = actions.collect(self.root)
        self.assertEqual(errors, [])
        return found

    def differing(self, found):
        return [d.action.name for _g, d in found.differences()]

    def test_route_without_the_check_of_its_neighbours(self):
        found = self.list(app_py=FLASK.format(check="pass"))
        self.assertEqual(self.differing(found), ["DELETE /orders/<int:id>"])
        by = {a.name: a for a in found.actions}
        self.assertEqual(by["POST /orders"].level, actions.PERMISSION)           # the check is in a function it calls
        self.assertIn("via guarded_save", [c.where for c in by["POST /orders"].checks])
        self.assertEqual(by["DELETE /orders/<int:id>"].level, actions.SIGN_IN)

    def test_route_with_the_check_does_not_differ(self):
        self.assertEqual(self.differing(self.list(app_py=FLASK.format(check='check_permission("orders.delete")'))), [])

    def test_check_in_a_comment_does_not_count(self):
        found = self.list(app_py=FLASK.format(check='pass  # check_permission("orders.delete")'))
        self.assertEqual(self.differing(found), ["DELETE /orders/<int:id>"])

    def test_method_called_by_jenkins(self):
        found = self.list(PluginConfig_java=JENKINS.format(check=""))
        self.assertEqual(self.differing(found), ["PluginConfig.doFillApplicationItems"])
        self.assertNotIn("PluginConfig.doFillHidden", [a.name for a in found.actions])
        self.assertEqual({a.started_by for a in found.actions}, {"Jenkins web method"})

    def test_method_called_by_jenkins_with_the_check(self):
        check = "if (!Jenkins.get().hasPermission(Item.CONFIGURE)) { return null; }"
        self.assertEqual(self.differing(self.list(PluginConfig_java=JENKINS.format(check=check))), [])

    def test_form_checked_but_not_saving_it(self):
        self.assertEqual(self.differing(self.list(app__controllers__links_controller_rb=RAILS.format(only=":new")))[:1], ["POST /links"])
        shutil.rmtree(os.path.join(self.root, "app"))
        found = self.list(app__controllers__links_controller_rb=RAILS.format(only="[:new, :create]"))
        self.assertNotIn("POST /links", self.differing(found))

    def test_method_of_a_class_that_checks_elsewhere(self):
        found = self.list(ReportService_php=PHP.format(check=""))
        self.assertEqual(self.differing(found), ["ReportService.archiveReport"])
        self.assertNotIn("ReportService.deleteAll", [a.name for a in found.actions])

    def test_method_with_its_own_check(self):
        found = self.list(ReportService_php=PHP.format(check="if (!$this->user->canArchive()) { return; }"))
        self.assertEqual(self.differing(found), [])

    def test_command(self):
        self.list(app_py=FLASK.format(check="pass"))
        texts = {}
        for fmt in ("text", "markdown", "json"):
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(main(["actions", self.root, "-f", fmt, "--all"]), 0)
            texts[fmt] = buf.getvalue()
        self.assertIn("DELETE /orders/<int:id>", texts["text"])
        self.assertIn("questions, not findings", texts["text"])
        self.assertIn("| `DELETE /orders/<int:id>` |", texts["markdown"])
        data = json.loads(texts["json"])
        self.assertEqual(len(data["differences"]), 1)
        self.assertEqual({a["protection"] for a in data["actions"]}, {"permission", "signed in"})


SLIM = """<?php
use Slim\\Routing\\RouteCollectorProxy;
return static function (RouteCollectorProxy $group) {
    $group->group('/admin/files', function (RouteCollectorProxy $group) {
        $group->put('/{id}', Files::class . ':edit')->add(new Permissions('media'));
        $group->delete('/{id}', Files::class . ':delete')->add(new Permissions('media'));
        $group->post('/copy', Files::class . ':copy')%s;
    })->add(RequireLogin::class);
};
"""
GIN = """package routes
import "github.com/gin-gonic/gin"
func Init(r *gin.Engine) {
	policy := r.Group("/admin/policy", middleware.IsAdmin())
	{
		policy.PUT("", middleware.RequiredScopes(types.AdminWrite), controllers.FromJSON[adminsvc.Save](x), handlers.Save)
		policy.DELETE(":id", middleware.RequiredScopes(types.AdminWrite), handlers.Remove)
		policy.POST("signin", %scontrollers.FromJSON[adminsvc.Sign](x), handlers.Signin)
	}
}
"""


class RoutesOnlyTheListReads(unittest.TestCase):
    """Slim's nested groups and gin paths without a slash: in the list of actions, never in the scan's own rules."""

    def differing(self, name, code):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, name), "w", encoding="utf-8") as f:
                f.write(code)
            al, _errors = actions.collect(d)
            return al, {d_.action.name for _g, d_ in al.differences()}

    def test_slim_group(self):
        al, bad = self.differing("routes.php", SLIM % "")
        self.assertEqual({"PUT /admin/files/{id}", "DELETE /admin/files/{id}", "POST /admin/files/copy"}, {a.name for a in al.actions})
        self.assertEqual({"POST /admin/files/copy"}, bad)
        self.assertEqual(set(), self.differing("routes.php", SLIM % "->add(new Permissions('media'))")[1])

    def test_gin_path_without_slash_and_request_parser(self):
        self.assertEqual({"POST /admin/policy/signin"}, self.differing("router.go", GIN % "")[1])
        self.assertEqual(set(), self.differing("router.go", GIN % "middleware.RequiredScopes(types.AdminWrite), ")[1])

    def test_the_scan_rules_do_not_see_them(self):
        from opensast import routes
        inv = routes.build({"routes.php": SLIM % "", "router.go": GIN % ""})
        self.assertEqual(5, len(inv.unjudged))              # three of Slim, two of gin
        self.assertNotIn("/admin/policy/signin", [r.path for r in inv.routes])


class ChecksOnTheRecord(unittest.TestCase):
    def test_kinds_of_check(self):
        level = lambda code: max((c.level for c in actions.direct_checks(code, "a.py", 1)), default=0)
        self.assertEqual(actions.PERMISSION, level("if not user.has_perm('app.edit'): return\n"))
        self.assertEqual(actions.RECORD, level("if not self.can_edit(document): return\n"))
        self.assertEqual(actions.RECORD, level("if order.owner_id != request.user.id: abort(404)\n"))


if __name__ == "__main__":
    unittest.main()
