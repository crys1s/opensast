"""The intermediate language and control-flow graph (opensast/ir), the input of engine v2."""
import ast
import glob
import os
import unittest

from opensast.ir import il
from opensast.ir.lower_python import lower_body, lower_module

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def lower(src: str) -> il.FunctionIL:
    """Lower the body of the first function in ``src``."""
    fn = ast.parse(src).body[0]
    return lower_body(fn.name, fn.body)


def text(fn: il.FunctionIL):
    return [str(i) for i in fn.instructions()]


def block_of(fn: il.FunctionIL, needle: str) -> il.BasicBlock:
    return next(b for b in fn.blocks if any(needle in str(i) for i in b.instrs))


def reachable(a: il.BasicBlock, b: il.BasicBlock) -> bool:
    seen, todo = set(), [a]
    while todo:
        x = todo.pop()
        if x is b:
            return True
        if id(x) not in seen:
            seen.add(id(x))
            todo.extend(x.succs)
    return False


class Lowering(unittest.TestCase):
    def test_nested_expression_becomes_three_address_code(self):
        fn = lower("def f(a, b):\n    run(a + b.c)\n")
        self.assertEqual(text(fn), ["%1 = b.c", "%2 = a + %1", "%3 = call run(%2)"])

    def test_method_call_keeps_receiver_and_dotted_name(self):
        fn = lower("def f(cur, q):\n    cur.execute(q, timeout=3)\n")
        call = next(i for i in fn.instructions() if isinstance(i, il.Call))
        self.assertEqual(call.name, "cur.execute")
        self.assertEqual(call.receiver, il.Var("cur"))
        self.assertEqual(call.args, (il.Var("q"),))
        self.assertEqual(call.kwargs, (("timeout", il.Const(3)),))

    def test_attribute_load_records_its_path(self):
        fn = lower("def f():\n    x = request.args\n")
        load = next(i for i in fn.instructions() if isinstance(i, il.LoadAttr))
        self.assertEqual((load.path, load.attr), ("request.args", "args"))

    def test_stores(self):
        fn = lower("def f(self, v, d):\n    self.x = v\n    d['k'] = v\n    a, b = v\n")
        self.assertEqual(text(fn), ["self.x = v", "d['k'] = v", "a = v", "b = v"])

    def test_augmented_assignment_reads_then_writes(self):
        fn = lower("def f(q, v):\n    q += v\n")
        self.assertEqual(text(fn), ["%1 = q + v", "q = %1"])

    def test_comprehension_variable_is_renamed(self):
        fn = lower("def f(items, x):\n    y = [x for x in items]\n    return x\n")
        got = text(fn)
        self.assertIn("x@1 = items", got)
        self.assertIn("%1 = list(x@1)", got)
        self.assertIn("return x", got)             # the function's own x is untouched

    def test_temporaries_are_assigned_once(self):
        fn = lower("def f(a):\n    while a:\n        a = g(a.b + a[0], k=h(a))\n    return a\n")
        dsts = [i.defines() for i in fn.instructions() if (i.defines() or "").startswith("%")]
        self.assertEqual(len(dsts), len(set(dsts)))
        self.assertEqual(set(dsts), set(fn.defs))

    def test_instructions_keep_their_source_line(self):
        fn = lower("def f(a):\n\n    x = a\n    return x\n")
        self.assertEqual([i.line for i in fn.instructions()], [3, 4])


class ControlFlow(unittest.TestCase):
    def test_if_else_forks_and_joins(self):
        fn = lower("def f(c):\n    if c:\n        a = 1\n    else:\n        a = 2\n    use(a)\n")
        cond, then, els, after = (block_of(fn, s) for s in ("branch", "a = 1", "a = 2", "call use"))
        self.assertEqual(cond.succs, [then, els])
        self.assertEqual(then.succs, [after])
        self.assertEqual(els.succs, [after])
        self.assertEqual(set(map(id, after.preds)), {id(then), id(els)})

    def test_blocks_are_in_reverse_post_order(self):
        fn = lower("def f(c):\n    if c:\n        a = 1\n    else:\n        a = 2\n    use(a)\n")
        order = [b.id for b in (block_of(fn, s) for s in ("branch", "a = 1", "a = 2", "call use"))]
        self.assertEqual(order, sorted(order))
        self.assertEqual([b.id for b in fn.blocks], list(range(len(fn.blocks))))
        self.assertIs(fn.blocks[0], fn.entry)
        self.assertIs(fn.blocks[-1], fn.exit)

    def test_loop_has_a_back_edge(self):
        fn = lower("def f(xs):\n    for x in xs:\n        use(x)\n    done()\n")
        body = block_of(fn, "call use")
        self.assertTrue(reachable(body, body))
        self.assertTrue(reachable(fn.entry, block_of(fn, "call done")))

    def test_break_skips_the_loop_else_and_continue_returns_to_the_header(self):
        fn = lower("def f(xs):\n"
                   "    for x in xs:\n"
                   "        if x:\n"
                   "            a(x)\n"
                   "            break\n"
                   "        b(x)\n"
                   "        continue\n"
                   "    else:\n"
                   "        c()\n"
                   "    d()\n")
        a, b, c, d = (block_of(fn, f"call {n}(") for n in "abcd")
        self.assertEqual(a.succs, [d])                 # break: straight past the else
        self.assertTrue(reachable(b, a))               # continue: round the loop again
        self.assertTrue(reachable(c, d))
        self.assertFalse(reachable(a, c))

    def test_code_after_return_is_dropped(self):
        fn = lower("def f(x):\n    return x\n    dead(x)\n")
        self.assertEqual(text(fn), ["return x"])

    def test_code_after_raise_is_dropped(self):
        fn = lower("def f(x):\n    if x:\n        raise ValueError(x)\n        dead(x)\n    live(x)\n")
        self.assertFalse(any("dead" in t for t in text(fn)))
        self.assertTrue(any("live" in t for t in text(fn)))

    def test_while_true_only_leaves_through_break(self):
        endless = lower("def f():\n    while True:\n        work()\n    after()\n")
        self.assertFalse(any("after" in t for t in text(endless)))
        breaks = lower("def f():\n    while True:\n        if work():\n            break\n    after()\n")
        self.assertTrue(any("after" in t for t in text(breaks)))

    def test_except_handler_is_reachable_from_every_point_of_the_try_body(self):
        fn = lower("def f():\n"
                   "    try:\n"
                   "        a()\n"
                   "        b()\n"
                   "    except Exception:\n"
                   "        h()\n"
                   "    end()\n")
        a, b, h, end = (block_of(fn, f"call {n}(") for n in ("a", "b", "h", "end"))
        self.assertIsNot(a, b)                         # split, so the handler sees the state between them
        self.assertTrue(reachable(fn.entry, h) and reachable(a, h) and reachable(b, h))
        self.assertTrue(reachable(h, end) and reachable(b, end))
        self.assertFalse(reachable(h, a))

    def test_finally_runs_after_body_and_handlers(self):
        fn = lower("def f():\n    try:\n        a()\n    except E:\n        h()\n    finally:\n        fin()\n")
        fin = block_of(fn, "call fin(")
        self.assertTrue(reachable(block_of(fn, "call a("), fin))
        self.assertTrue(reachable(block_of(fn, "call h("), fin))

    def test_return_value_reaches_exit(self):
        fn = lower("def f(c):\n    if c:\n        return 1\n    return 2\n")
        returns = [b for b in fn.blocks if any(isinstance(i, il.Return) for i in b.instrs)]
        self.assertEqual(len(returns), 2)
        self.assertTrue(all(b.succs == [fn.exit] for b in returns))


class WellFormed(unittest.TestCase):
    """Every function in this repository and its samples lowers to a consistent graph."""

    def test_all_repository_python_lowers_cleanly(self):
        files = [p for pat in ("opensast/**/*.py", "samples/**/*.py", "tests/*.py", "bench/*.py")
                 for p in glob.glob(os.path.join(ROOT, pat), recursive=True)]
        self.assertGreater(len(files), 20)
        count = 0
        for path in files:
            with open(path, encoding="utf-8") as fh:
                tree = ast.parse(fh.read())
            for fn in lower_module(tree):
                count += 1
                ids = {id(b) for b in fn.blocks}
                self.assertIn(id(fn.entry), ids, f"{path}:{fn.name}")
                defined = set()
                for b in fn.blocks:
                    for s in b.succs:
                        self.assertIn(id(s), ids, f"{path}:{fn.name}: edge to a pruned block")
                        self.assertIn(b, s.preds, f"{path}:{fn.name}: succ without matching pred")
                    for p in b.preds:
                        self.assertIn(b, p.succs, f"{path}:{fn.name}: pred without matching succ")
                    for ins in b.instrs:
                        self.assertIsNotNone(ins.node, f"{path}:{fn.name}: instruction without origin")
                        d = ins.defines()
                        if d and d.startswith("%"):
                            self.assertNotIn(d, defined, f"{path}:{fn.name}: {d} assigned twice")
                            defined.add(d)
                used = {o.name for b in fn.blocks for ins in b.instrs for o in ins.uses()
                        if isinstance(o, il.Var) and o.is_temp}
                self.assertLessEqual(used, defined, f"{path}:{fn.name}: temporary used but never defined")
                self.assertTrue(fn.dump().startswith("function "))
        self.assertGreater(count, 300)


if __name__ == "__main__":
    unittest.main()
