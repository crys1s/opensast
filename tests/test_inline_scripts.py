"""opensast/inline_scripts.py: inline <script> blocks of a PHP page, cut out on their own lines."""
import unittest

from opensast import inline_scripts


class Extract(unittest.TestCase):
    def test_keeps_dom_blocks_on_their_lines(self):
        page = "<?php\n$x = 1;\n?>\n<script>\nvar a = location.hash;\ndocument.write(a);\n</script>\n<p>end</p>\n"
        js = inline_scripts.extract(page)
        self.assertEqual(js.count("\n"), page.count("\n"))
        lines = js.split("\n")
        self.assertEqual(lines[4].strip(), "var a = location.hash;")
        self.assertEqual(lines[1].strip(), "")                     # the PHP code is blanked

    def test_skips_blocks_that_cannot_hold_a_dom_flow(self):
        self.assertIsNone(inline_scripts.extract("<script>var a = 1;</script>"))
        self.assertIsNone(inline_scripts.extract('<script src="a.js">location</script>'))
        self.assertIsNone(inline_scripts.extract('<script type="text/template">{{location}}</script>'))
        self.assertIsNone(inline_scripts.extract("<p>no scripts</p>"))
        self.assertIsNotNone(inline_scripts.extract('<script type="text/javascript">location.hash</script>'))

    def test_php_tags_inside_a_block_become_a_value(self):
        js = inline_scripts.extract("<script>var u = '<?= $user ?>'; document.write(location.hash);</script>")
        self.assertIn("var u = '0", js)
        self.assertNotIn("$user", js)

    def test_template_tags_inside_a_block_become_a_value(self):
        for tag in ("<%= user %>", "{{ user }}", "{% if a %}"):
            js = inline_scripts.extract(f"<script>var u = '{tag}'; document.write(location.hash);</script>")
            self.assertIn("var u = '0", js)
            self.assertNotIn("user", js.replace("var u", ""))


if __name__ == "__main__":
    unittest.main()
