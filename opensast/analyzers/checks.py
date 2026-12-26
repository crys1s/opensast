"""What a check proves about the value it looks at, whoever wrote the check.

Shared by every tree-sitter language and the Python engine (a mixin of ``FunctionAnalysisV2``). A fact is
``(side, variable, action)``: on the branch where the condition is ``side``, the variable is safe for some
sinks (``("sanitize", categories)``) or holds nothing the attacker chose (``("clean", None)``).

Understood here: a whole-value regular expression, membership in a fixed list or map, a ``path.relative()`` that must not
start with ``..``, a hand-written HTML escape, and all of these inside a helper of the project: ``if (!nameOk(x)) return``
and ``assertInside(path)`` (it throws) prove what their bodies prove (``note_exit``, kept in the summary as ``proves``).
"""
from __future__ import annotations

import re
from typing import Dict, List, Optional, Tuple

from .. import rules
from ..ir import il

ALL_SAFE = frozenset(rules.TAINT_RULE_FOR) - rules.NUMERIC_SINKS | {"numeric"}
EVERYTHING = frozenset(rules.TAINT_RULE_FOR) | {"numeric"}
WORD = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")
PROBES = "'\"<>;&|`$()*\\/.-: =,%#\n\t{}[]!?@+~^"
NAME_ONLY = frozenset({"path", "sql", "xss", "cmd", "code", "ssti", "ldap", "xpath", "header", "log", "mail", "memcache", "xmli", "el"})
SUPER = "@super:"                         # env key of one entry of a PHP superglobal
HANDLER = ("exception dispatch", "except", "catch")

_MEMBER = {"has", "contains", "containsKey", "ContainsKey", "Contains", "include?", "key?", "has_key?", "member?", "includes",
           "hasOwnProperty"}
_MEMBER_ARG = {"array_key_exists": (0, 1), "hasOwn": (1, 0), "Contains": (1, 0)}      # name -> (subject, collection)
_RELATIVE = {"relative": 1, "relpath": 0, "Rel": 1, "GetRelativePath": 1, "relativize": 0}
_PREFIX = {"startsWith", "startswith", "StartsWith", "HasPrefix", "start_with?", "str_starts_with"}
_REPLACE = {"replace", "replaceAll", "gsub", "Replace", "ReplaceAll", "str_replace"}
_SUBSTITUTE = {"sub", "preg_replace", "\\preg_replace", "ReplaceAllString", "Replace"}
_NAMED_REGEX = re.compile(
    r"(?:^|[\s.])([A-Za-z_]\w*)\s*(?::\s*[\w<>.]+\s*)?:?=\s*(?:(?:re|regexp)\.(?:compile|MustCompile)\(\s*r?|Pattern\.compile\(\s*|"
    r"new Reg(?:ex|Exp)\(\s*@?|Regex\(\s*|(?=/))(\"(?:[^\"\\\n]|\\.)*\"|'(?:[^'\\\n]|\\.)*'|`[^`\n]*`|/(?:[^/\\\n\[]|\\.|\[(?:[^\]\\\n]|\\.)*\])+/[a-z]*)")


def regex_proves(pattern: str, icase: bool = False, whole: bool = False) -> frozenset:
    """The sinks a string is safe for once it matched ``pattern``. Only a check of the whole value proves anything: anchored at
    both ends, or ``whole`` for functions that match everything (fullmatch, Java's matches())."""
    body = pattern
    if not whole:
        if not body.startswith(("^", "\\A")) or not body.endswith(("$", "\\z", "\\Z")) or body.endswith("\\$"):
            return frozenset()
    try:
        rx = re.compile(re.sub(r"\\z$", r"\\Z", body), re.I if icase else 0)
    except (re.error, OverflowError):
        return frozenset()
    if "|" in body and not whole:                           # ^a|b$ anchors one half each
        depth = 0
        for i, c in enumerate(body):
            if body[i - 1:i] != "\\":
                depth += (c in "([") - (c in ")]")
                if c == "|" and depth <= 0:
                    return frozenset()
    seeds = [s for s in ("a", "1", "abc", "123", "a1", "abcdefgh", "12345678", "a" * 12, "a" * 32, "ab-cd", "a.b", "A", "ABC")
             if rx.fullmatch(s)]
    # a plain alternation of words, ^(sh|py|txt)$, is a fixed list
    if re.fullmatch(r"(?:\^|\\A)?\(?(?:\?:)?[\w\-]+(?:\|[\w\-]+)*\)?(?:\$|\\[zZ])?", body):
        return ALL_SAFE
    if not seeds:                                           # no sample fits (a date, 15 digits): what can stand in it at all
        chars = alphabet(body)
        if chars is None:
            return frozenset()
        bad = chars & set(PROBES)
        if not bad:
            return ALL_SAFE
        dots = rx.fullmatch("..") or rx.fullmatch(".")
        return NAME_ONLY if bad <= set(".-") and not dots else \
            frozenset({"path"}) if not bad & set("/\\%") and not dots else frozenset()
    bad = {c for c in PROBES for s in seeds for t in (s + c, c + s, s[:1] + c + s[1:], s[:-1] + c, c + s[1:], s[:1] + c + s[2:],
                                                         s + c + s) if rx.fullmatch(t)}
    if not bad:
        return ALL_SAFE
    if bad <= set(".-") and not rx.fullmatch("..") and not rx.fullmatch("."):
        return NAME_ONLY
    return frozenset({"path"}) if not bad & set("/\\") and not rx.fullmatch("..") and "%" not in bad else frozenset()


def alphabet(pattern: str) -> Optional[set]:
    """Every character a match of ``pattern`` can contain (of those that matter here), None when that cannot be told."""
    try:
        import re._parser as parser                         # Python 3.11 and later
    except ImportError:
        import sre_parse as parser                          # type: ignore[no-redef]
    everything = set(PROBES) | WORD

    def one(op, av) -> set:
        name = str(op)
        if name == "LITERAL":
            return {chr(av)}
        if name == "NOT_LITERAL":
            return everything - {chr(av)}
        if name == "IN":
            inside = [i for i in av if str(i[0]) != "NEGATE"]
            found: set = set()
            for o, v in inside:
                if str(o) == "LITERAL":
                    found.add(chr(v))
                elif str(o) == "RANGE":
                    found |= {c for c in everything if v[0] <= ord(c) <= v[1]}
                elif str(o) == "CATEGORY":
                    cls = {"CATEGORY_DIGIT": r"\d", "CATEGORY_WORD": r"\w", "CATEGORY_SPACE": r"\s", "CATEGORY_NOT_DIGIT": r"\D",
                           "CATEGORY_NOT_WORD": r"\W", "CATEGORY_NOT_SPACE": r"\S"}.get(str(v))
                    if cls is None:
                        return everything
                    found |= {c for c in everything if re.fullmatch(cls, c)}
            return everything - found if len(inside) != len(av) else found
        if name in ("AT", "ASSERT", "ASSERT_NOT"):
            return set()
        if name in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT"):
            return many(av[2])
        if name == "SUBPATTERN":
            return many(av[-1])
        if name == "ATOMIC_GROUP":
            return many(av)
        if name == "BRANCH":
            return set().union(*(many(b) for b in av[1]))
        return everything

    def many(items) -> set:
        return set().union(*(one(o, v) for o, v in items)) if len(items) else set()

    try:
        return many(parser.parse(pattern))
    except (re.error, OverflowError, RecursionError, ValueError):
        return None


def groups_of(pattern: str) -> List[str]:
    """The source of every numbered group of a regular expression, in order."""
    out: List[Tuple[int, int]] = []
    stack: List[int] = []
    i, inside = 0, False
    while i < len(pattern):
        c = pattern[i]
        if c == "\\":
            i += 2
            continue
        if inside:
            inside = c != "]"
        elif c == "[":
            inside = True
            if pattern[i + 1:i + 2] == "]":
                i += 1
        elif c == "(":
            named = re.match(r"\(\?P?<(?![=!])\w+>", pattern[i:])
            if named or pattern[i + 1:i + 2] != "?":
                out.append((i + (named.end() if named else 1), -1))
                stack.append(len(out) - 1)
            else:
                stack.append(-1)
        elif c == ")" and stack:
            k = stack.pop()
            if k >= 0:
                out[k] = (out[k][0], i)
        i += 1
    return [pattern[a:b] if b >= 0 else "" for a, b in out]


class Checks:
    prove_for: Optional[str] = None       # the parameter a summary run asks about

    # -- conditions --------------------------------------------------------------------------------------------

    def assigned(self) -> Dict[str, list]:
        """Source variable -> what it is assigned from, over the whole function."""
        found = self.fn.__dict__.get("_assigned")
        if found is None:
            found = self.fn.__dict__["_assigned"] = {}
            for i in self.fn.instructions():
                if isinstance(i, il.Assign):
                    found.setdefault(i.dst, []).append(i.src)
        return found

    def single(self, op):
        """``const ok = isAllowed(x)``: the call, for ``ok`` assigned once."""
        for _ in range(3):
            if not isinstance(op, il.Var) or op.is_temp:
                return op
            srcs = self.assigned().get(op.name, ())
            if len(srcs) != 1 or op.name in getattr(self, "params", ()):
                return op
            op = srcs[0]
        return op

    def facts_of(self, cond) -> list:
        """Everything ``cond`` proves, on both sides."""
        if self._facts_depth > 60:
            return []
        self._facts_depth += 1
        try:
            src = self.single(cond)
            d = self.fn.defs.get(src.name) if isinstance(src, il.Var) and src.is_temp else None
            if d is None:                                   # if (x): where it does not hold, x is empty
                return [(False, cond.name, ("clean", None))] if isinstance(cond, il.Var) and not cond.is_temp else []
            if isinstance(d, il.Build) and d.kind == "cast" and len(d.parts) == 1:
                return self.facts_of(d.parts[0])
            if isinstance(d, il.Call) and d.name in ("bool", "Boolean", "boolval") and len(d.args) == 1 and d.receiver is None:
                return self.facts_of(d.args[0])
            out = [] if isinstance(d, il.Build) and d.inlined is not None else list(self.guard_facts(src))
            out += self.known_facts(d)
            if src is not cond:                             # decided earlier: only about variables that did not change since
                out = [f for f in out if len(self.assigned().get(f[1], ())) <= 1]
            return out
        finally:
            self._facts_depth -= 1

    def known_facts(self, d) -> list:
        call = self.call_of(d)
        if call is not None and isinstance(d, il.Build) and not self.callee_summaries(call):
            return self.inlined_facts(d)
        if call is not None:
            return self.member_facts(call) + self.regex_facts(call) + self.relative_facts(call) + self.helper_facts(call)
        if isinstance(d, il.LoadSub) and self.fixed(d.obj):             # if (!PAGES[x]) return
            var = self.subject(d.index)
            return [(True, var, ("clean", None))] if var else []
        if isinstance(d, il.Compare) and len(d.ops) == 1:
            op, (a, b) = d.ops[0], d.operands
            for x, lit in ((a, b), (b, a)):
                c = self.cval(lit)
                y = self.single(x)
                src = self.fn.defs.get(y.name) if isinstance(y, il.Var) and y.is_temp else None
                call = self.call_of(src)
                if isinstance(lit, il.Const) and lit.value is None:
                    c = None
                if call is None and not isinstance(src, il.LoadSub):
                    continue
                if call is not None and call.method in ("indexOf", "IndexOf", "index_of") and x is a and \
                        (op, c) in ((">", -1), ("!=", -1), ("!==", -1), (">=", 0), ("==", -1), ("===", -1), ("<", 0)):
                    var = self.subject(call.args[0]) if call.args else None
                    if var and call.receiver is not None and self.fixed(call.receiver):
                        return [(op in (">", "!=", "!==", ">="), var, ("clean", None))]
                    return []
                if op in ("==", "===", "!=", "!==", "is", "is not") and (c is None or c is True or c is False or c == ""):
                    same = op in ("==", "===", "is")
                    side = bool(c)                          # what the call is where the comparison is an equality
                    return [((same if s == side else not same), v, f) for s, v, f in self.known_facts(src)]
        return []

    def checked(self, op, side: bool, facts):
        """The taint of ``op`` where a condition with these facts came out as ``side``."""
        t = self.val(op)
        var = self.subject(op) if t is not None and any(s == side for s, _, _ in facts) else None
        for s, v, (action, what) in facts:
            if t is not None and v == var and s == side:
                t = t.sanitize(what, ("a check in the same expression", self.m.path, 0)) if action == "sanitize" else None
        return t

    def inlined_facts(self, d: il.Build) -> list:
        """A helper lowered in place that is one expression: what it proves about its parameter holds for the argument."""
        out = []
        for side, var, fact in self.facts_of(d.parts[0]):
            srcs = self.assigned().get(var, ())
            arg = self.root(srcs[0]) if len(srcs) == 1 else None
            out += [(side, v, fact) for v in (var, arg) if v]
        return out

    def subject(self, op) -> Optional[str]:
        """The variable (or superglobal entry) a check is about, if it holds untrusted data."""
        var = self.root(op)
        if var is None:
            var = self.entry_of(op)
        return var if var and (self.env.get(var) is not None or var.startswith(SUPER)) else None

    def fixed(self, op) -> bool:
        """A list or map the program wrote down: nothing in this file adds to it, and it is not request data itself.
        ``sessions.has(id)`` proves nothing when an earlier request could have put that id there."""
        if self.val(op) is not None or isinstance(self.cval(op), str):
            return False
        for _ in range(3):
            if not isinstance(op, il.Var):
                return True
            d = self.fn.defs.get(op.name) if op.is_temp else None
            if isinstance(d, il.LoadSub):
                op = d.obj                                  # TABLE[kind].has(x)
                continue
            name = d.attr if isinstance(d, il.LoadAttr) else None if op.is_temp else op.name.rsplit(".", 1)[-1]
            break
        else:
            return False
        if not name:
            return True
        if name in getattr(self.p.model, "superglobals", ()):
            return False
        name = name.split("@")[0]
        cache = self.p.__dict__.setdefault("_grown", {})
        key = (self.m.path, name)
        if key not in cache:
            n = re.escape(name)
            cache[key] = re.search(rf"(?<![\w]){n}\s*(?:\[[^\]\n]*\]\s*(?:=(?![=>])|<-)|(?:\.|->|\?\.)(?:set|add|push|put|append|Add|TryAdd|store|"
                                   rf"unshift|setdefault|update|merge!|addAll|putIfAbsent|computeIfAbsent)\(|\s*<<\s)",
                                   "\n".join(self.m.lines)) is None
        return cache[key]

    def catalogue(self, op) -> bool:
        """A map named like a constant that nothing in this file adds to."""
        d = self.fn.defs.get(op.name) if isinstance(op, il.Var) and op.is_temp else None
        name = d.attr if isinstance(d, il.LoadAttr) else op.name.rsplit(".", 1)[-1] if isinstance(op, il.Var) else ""
        return bool(re.fullmatch(r"[A-Z][A-Z0-9_]+", name or "")) and self.fixed(op)

    def entry_of(self, op) -> Optional[str]:
        return None                                         # PHP: $_COOKIE['lang']

    def member_facts(self, call: il.Call) -> list:
        name, args = (call.method or "").rsplit("\\", 1)[-1], call.args
        if name in ("isset", "empty") and len(args) == 1:   # isset($allowed[$x])
            d = self.fn.defs.get(args[0].name) if isinstance(args[0], il.Var) and args[0].is_temp else None
            if name == "empty" and self.subject(args[0]):
                return [(True, self.subject(args[0]), ("clean", None))]
            if isinstance(d, il.LoadSub) and self.fixed(d.obj):
                var = self.subject(d.index)
                return [(name == "isset", var, ("clean", None))] if var else []
            return []
        if name in _MEMBER_ARG and len(args) == 2:          # array_key_exists($x, $map), Object.hasOwn(MAP, x), slices.Contains(l, x)
            who, where = _MEMBER_ARG[name]
            var = self.subject(args[who])
            if var and self.fixed(args[where]):
                return [(True, var, ("clean", None))]
        if name in ("get", "Get") and call.receiver is not None and len(args) == 1 and self.catalogue(call.receiver):
            var = self.subject(args[0])                     # CATALOGUE.get(id) == null: not one of ours
            return [(True, var, ("clean", None))] if var else []
        if name in _MEMBER and call.receiver is not None and len(args) == 1 and self.fixed(call.receiver):
            var = self.subject(args[0])
            return [(True, var, ("clean", None))] if var else []
        return []

    # -- regular expressions ------------------------------------------------------------------------------------

    def named_regexes(self) -> dict:
        """Name -> pattern of the regular expressions this file gives a name (None when it has two)."""
        cache = self.p.__dict__.setdefault("_named_regexes", {})
        if self.m.path not in cache:
            out: dict = {}
            for line in self.m.lines:
                if len(line) < 400 and "=" in line:
                    for m in _NAMED_REGEX.finditer(line):
                        out[m.group(1)] = m.group(2) if out.get(m.group(1), m.group(2)) == m.group(2) else None
            cache[self.m.path] = out
        return cache[self.m.path]

    def pattern_of(self, op) -> Optional[Tuple[str, str]]:
        """(pattern, flags) of a regex literal, a string that holds one, or a named regex."""
        text = self.cval(op)
        if not isinstance(text, str):
            name = None
            if isinstance(op, il.Var):
                d = self.fn.defs.get(op.name) if op.is_temp else None
                name = d.attr if isinstance(d, il.LoadAttr) else op.name.rsplit(".", 1)[-1] if d is None else None
                if isinstance(d, il.Call) and (d.method or "") in ("compile", "MustCompile", "Regex", "RegExp", "<init>") and d.args:
                    return self.pattern_of(d.args[0])
            text = self.named_regexes().get(name) if name else None
            if not text:
                return None
            if text[0] in "\"'`":
                quoted, text = text[0], text[1:-1]
                return (text if quoted == "`" else text.replace("\\\\", "\\")), ""
        m = re.fullmatch(r"/(.*)/([a-z]*)", text, re.S)
        return (m.group(1), m.group(2)) if m else (text, "")

    def regex_facts(self, call: il.Call) -> list:
        name, args, recv = call.method or "", call.args, call.receiver
        whole = name == "fullmatch" or name in ("matches", "matchEntire") and self.m.path.endswith((".java", ".kt", ".kts"))
        pat = who = None
        if name == "matches" and recv is not None and not args:      # P.matcher(x).matches()
            d = self.fn.defs.get(recv.name) if isinstance(recv, il.Var) and recv.is_temp else None
            if isinstance(d, il.Call) and d.method == "matcher" and d.receiver is not None and d.args:
                pat, who = self.pattern_of(d.receiver), d.args[0]
        elif name.lstrip("\\") == "preg_match" and len(args) >= 2:
            m = re.fullmatch(r"\s*([^\w\s\\])(.*)([^\w\s\\])([a-zA-Z]*)", self.cval(args[0]) if isinstance(self.cval(args[0]), str) else "", re.S)
            if m:
                pat, who = (m.group(2), m.group(4)), args[1]
        elif name in ("test", "exec", "match", "fullmatch", "matches", "match?", "MatchString", "IsMatch", "matchEntire") and args:
            if len(args) >= 2 and name in ("match", "fullmatch", "MatchString", "matches"):   # re.match(p, x), Pattern.matches(p, x)
                pat, who = self.pattern_of(args[0]), args[1]
            elif len(args) >= 2 and name == "IsMatch":                                         # Regex.IsMatch(x, p)
                pat, who = self.pattern_of(args[1]), args[0]
            elif recv is not None and self.subject(args[0]):
                pat, who = self.pattern_of(recv), args[0]
            elif recv is not None and self.subject(recv):
                pat, who = self.pattern_of(args[0]), recv
        var = self.subject(who) if pat is not None else None
        if not var:
            return []
        body, flags = pat
        if name == "match" and self.m.path.endswith(".py") and not body.startswith("^"):
            body = "^" + body                               # re.match() starts at the beginning
        if "m" in flags or self.m.path.endswith(".rb") and not body.startswith("\\A"):
            return []                                       # ^ and $ match at every line
        cats = regex_proves(body, "i" in flags, whole)
        return [(True, var, ("sanitize", cats))] if cats else []

    # -- paths --------------------------------------------------------------------------------------------------

    def leading(self, op) -> Optional[str]:
        """The text a string starts with: '..' for ``'..'``, ``'..' + sep`` and ```..${sep}```."""
        for _ in range(4):
            v = self.cval(op)
            if isinstance(v, str):
                return v
            d = self.fn.defs.get(op.name) if isinstance(op, il.Var) and op.is_temp else None
            if isinstance(d, il.BinOp):
                op = d.left
            elif isinstance(d, il.Build) and d.parts:
                op = d.parts[0]
            else:
                return None
        return None

    def relative_facts(self, call: il.Call) -> list:
        """``rel = path.relative(BASE, p); if (rel.startsWith('..')) throw``: afterwards p is inside BASE."""
        if call.method not in _PREFIX or not call.args:
            return []
        rel, prefix = (call.receiver, call.args[0]) if len(call.args) == 1 else (call.args[0], call.args[1])
        if not (self.leading(prefix) or "").startswith(".."):
            return []
        src = self.single(rel)
        d = self.fn.defs.get(src.name) if isinstance(src, il.Var) and src.is_temp else None
        if isinstance(d, il.LoadSub) and isinstance(d.obj, il.Var):     # rel, err := filepath.Rel(base, p)
            d = self.fn.defs.get(d.obj.name)
        at = _RELATIVE.get(d.method or "") if isinstance(d, il.Call) else None
        if at is None or len(d.args) <= at or len(d.args) > 1 and self.val(d.args[1 - at]) is not None:
            return []
        var = self.subject(d.args[at])
        return [(False, var, ("sanitize", {"path", "include"}))] if var else []

    # -- hand-written HTML escapes ------------------------------------------------------------------------------

    def earlier_parts(self) -> Dict[int, list]:
        """Instruction -> the conditions that were already decided when it runs, and how: the second half of ``a || b`` runs
        where ``a`` is false, the first value of ``ok ? x : y`` where ``ok`` is true."""
        found = self.fn.__dict__.get("_earlier")
        if found is None:
            found = self.fn.__dict__["_earlier"] = {}
            for b in self.fn.instructions():
                if not isinstance(b, il.Build) or b.inlined is not None:
                    continue
                if b.kind in ("or", "and"):
                    known = [[(p, b.kind == "and") for p in b.parts[:i]] for i in range(len(b.parts))]
                elif b.kind == "select" and b.cond is not None and len(b.parts) == 2:
                    known = [[(b.cond, True)], [(b.cond, False)]]
                else:
                    continue
                for part, facts in zip(b.parts, known):
                    todo, seen = [part] if facts else [], set()
                    while todo and len(seen) < 60:
                        op = todo.pop()
                        d = self.fn.defs.get(op.name) if isinstance(op, il.Var) and op.is_temp else None
                        if d is None or id(d) in seen:
                            continue
                        seen.add(id(d))
                        found.setdefault(id(d), []).extend(facts)
                        todo += d.uses()
        return found

    def step_over(self, ins) -> None:
        """One instruction, knowing what the conditions before it in the same expression proved."""
        decided = self.earlier_parts().get(id(ins))
        before: Dict[str, object] = {}
        for part, held in decided or ():
            for side, var, (action, what) in self.facts_of(part):
                t = self.env.get(var)
                if side == held and t is not None and action in ("sanitize", "clean"):
                    before.setdefault(var, t)
                    self.env[var] = t.sanitize(what, ("a check in the same expression", self.m.path, ins.line)) \
                        if action == "sanitize" else None
        self.transfer(ins)
        for var, t in before.items():
            if ins.defines() != var:
                self.env[var] = t                            # type: ignore[assignment]

    def after_call(self, ins) -> None:
        """What a call that returned normally proves about its arguments, and about its result."""
        call = self.call_of(ins)
        if call is None:
            return
        if call.method in _REPLACE:
            self.escape_step(call)
        if call.method in _REPLACE or call.method in _SUBSTITUTE:
            self.cleaning_step(call)
        for var, cats in self.helper_proofs(call, None):
            t = self.env.get(var)
            if t is not None:
                self.before_check.setdefault(var, t)        # a handler sees the value the helper refused
                self.env[var] = None if cats >= EVERYTHING else \
                    t.sanitize(cats, (f"{call.method}() throws otherwise", self.m.path, call.line))

    def cleaning_step(self, call: il.Call) -> None:
        """``key.replace(/[^a-z0-9_-]/g, "_")``: whatever is left is made of the characters in the class."""
        t = self.env.get(call.dst)
        name, args = (call.method or "").lstrip("\\"), call.args
        if t is None or not args:
            return
        rx = self.pattern_of(call.receiver) if name in ("sub", "ReplaceAllString", "Replace") and len(args) == 2 and \
            call.receiver is not None else None
        if rx is not None:                                  # CLEAN.sub("_", x), re.ReplaceAllString(x, "_")
            by = args[0] if name == "sub" else args[1]
        elif name in ("sub", "preg_replace") and len(args) >= 3:
            text = self.cval(args[0])                       # re.sub(p, "_", x), preg_replace('/p/', '_', $x)
            if name == "preg_replace" and isinstance(text, str):
                m = re.fullmatch(r"([^\w\s\\])(.*)([^\w\s\\])([a-zA-Z]*)", text, re.S)
                rx = (m.group(2), m.group(4)) if m else None
            else:
                rx = self.pattern_of(args[0])
            by = args[1]
        elif name == "Replace" and len(args) >= 3:          # Regex.Replace(x, p, "_")
            rx, by = self.pattern_of(args[1]), args[2]
        elif len(args) >= 2:
            text, by = self.cval(args[0]), args[1]
            literal = isinstance(text, str) and re.fullmatch(r"/.*/[a-z]*", text, re.S)
            script = self.m.path.endswith((".js", ".ts", ".tsx", ".jsx", ".mjs", ".cjs", ".mts", ".cts"))
            if script and not (literal and "g" in text.rsplit("/", 1)[1]) or \
                    not literal and not (name == "replaceAll" and self.m.path.endswith(".java")):
                return                                      # only the first one, or a plain string
            rx = self.pattern_of(args[0])
        if rx is None:
            return
        m = re.fullmatch(r"\[\^((?:[^\]\\]|\\.)+)\][+*]?", rx[0])
        filler = self.cval(by)
        if not m or not isinstance(filler, str) or not re.fullmatch(r"[\w\-]*", filler):
            return
        cats = regex_proves(f"(?:[{m.group(1)}]|[\\w-])*" if filler else f"[{m.group(1)}]*", "i" in rx[1], whole=True)
        if cats:
            self.env[call.dst] = t.sanitize(cats, ("every other character replaced", self.m.path, call.line))

    def matched_part(self, op, index) -> frozenset:
        """What ``m[index]`` is safe for, where m is the match of a known pattern."""
        src = self.single(op)
        call = self.call_of(self.fn.defs.get(src.name)) if isinstance(src, il.Var) and src.is_temp else None
        if call is None or call.method not in ("exec", "match") or not call.args or not isinstance(index, int) or index < 0:
            return frozenset()
        pat = self.pattern_of(call.receiver) if call.method == "exec" and call.receiver is not None else self.pattern_of(call.args[0])
        if pat is None or "g" in pat[1] and call.method == "match":
            return frozenset()
        body = re.sub(r"\(\?<(?![=!])", "(?P<", pat[0])
        if index:
            groups = groups_of(body)
            body = groups[index - 1] if index <= len(groups) else ""
        elif body.startswith("^") and body.endswith("$") and not body.endswith("\\$"):
            body = body[1:-1]
        return regex_proves(body, "i" in pat[1], whole=True) if body else frozenset()

    def escape_step(self, call: il.Call) -> None:
        """``s.replace(/</g, '&lt;').replace(/"/g, '&quot;')``: once < and " are both gone, the text cannot leave its place in a
        page. The halves are kept as the pseudo-sinks ``html<`` and ``html"``."""
        t = self.env.get(call.dst)
        if t is None or len(call.args) < 2:
            return
        what, by = self.cval(call.args[0]), self.cval(call.args[1])
        if not isinstance(what, str) or isinstance(by, str) and by and not by.startswith("&") or \
                self.val(call.args[1]) is not None:
            return
        m = re.fullmatch(r"/(.*)/([a-z]*)", what, re.S)
        if m:
            if "g" not in m.group(2) and call.method == "replace":
                return
            what = m.group(1)
        elif self.m.path.endswith((".js", ".ts", ".tsx", ".jsx", ".mjs", ".cjs", ".mts", ".cts")) and call.method == "replace":
            return                                          # a plain string: only the first one is replaced
        chars = set(what[1:-1]) if re.fullmatch(r"\[[^\]^][^\]]*\]", what) else {what.lstrip("\\\\")}
        done = {f"html{c}" for c in '<"' if c in chars}
        if done:
            have = t.sanitized | done
            if {"html<", 'html"'} <= have:
                done.add("xss")
            self.env[call.dst] = t.sanitize(done, ("an HTML escape written by hand", self.m.path, call.line))

    # -- helpers of the project ---------------------------------------------------------------------------------

    def callee_summaries(self, call: il.Call) -> List[Tuple[object, int]]:
        """(summary, index of the first argument's parameter) of every project function the call may reach."""
        return []

    def helper_proofs(self, call: il.Call, side: Optional[bool]) -> list:
        """(variable, sinks) each argument is safe for when the call answers ``side``, or whenever it returns (None)."""
        found = self.callee_summaries(call)
        if not found or any(s is None or not s.proves for s, _ in found):
            return []
        out = []
        for i, op in enumerate(call.args):
            cats = frozenset.intersection(*(s.proves.get((i + first, side), frozenset()) for s, first in found))
            var = self.subject(op) if cats else None
            if var and not var.startswith(SUPER):
                out.append((var, cats))
        return out

    def helper_facts(self, call: il.Call) -> list:
        return [(side, var, ("clean", None) if cats >= EVERYTHING else ("sanitize", set(cats)))
                for side in (True, False) for var, cats in self.helper_proofs(call, side)]

    def note_exit(self, b: il.BasicBlock) -> None:
        """At a way out of a function: what is known about the parameter there, for each answer the function can give."""
        last = b.instrs[-1] if b.instrs else None
        if isinstance(last, il.Raise) or self.ends_here(b) or self.stops_here(b):
            return                                          # the caller does not continue from here
        if isinstance(last, il.Branch):                     # if (!ok(x)) throw, and nothing after it
            before = self.env
            for s, env, _ in list(self.out_edges(b)):
                if s is self.fn.exit:
                    self.env = env
                    self.note_answer(il.Const(None))
            self.env = before
            return
        self.note_answer(last.src if isinstance(last, il.Return) else il.Const(None))

    def note_answer(self, src) -> None:
        name = self.prove_for
        t = self.env.get(name)
        have = EVERYTHING if t is None else t.sanitized
        known = self.cval(src)
        if isinstance(src, il.Const) and src.value is None:
            known = None
        fixed = known is None or isinstance(known, (bool, int, str))
        facts = [] if fixed else self.facts_of(src)
        for side in (True, False, None):
            if side is not None and fixed and bool(known) != side:
                continue                                    # never this answer
            cats = set(have)
            for s, var, (action, what) in facts:
                if side is not None and s == side and var == name:
                    cats |= what if action == "sanitize" else EVERYTHING
            old = self.proofs.get(side)
            self.proofs[side] = frozenset(cats) if old is None else old & cats

    def proved(self, index) -> Dict[Tuple[int, Optional[bool]], frozenset]:
        """The proofs of a finished summary run, for the summary; nothing when the parameter was overwritten."""
        if self.assigned().get(self.prove_for):
            return {}
        return {(index, side): cats for side, cats in self.proofs.items() if cats}


def signature(proves: dict) -> tuple:
    return tuple(sorted((k[0], str(k[1]), tuple(sorted(v))) for k, v in proves.items()))
