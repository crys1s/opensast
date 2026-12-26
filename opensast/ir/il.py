"""The OpenSAST intermediate language: three-address instructions in a control-flow graph.

Why an IL
---------
The v1 Python engine walks the syntax tree directly, so every analysis has to know every
kind of expression and statement, and control flow (``break``, ``return``, ``try``) is only
approximated. Lowering each function to this IL first gives every analysis the same small,
flat input:

* **Three-address instructions.** Nested expressions are split into steps that each do one
  thing and store the result in a temporary: ``run(a + b.c)`` becomes
  ``%1 = b.c``, ``%2 = a + %1``, ``%3 = call run(%2)``. An analysis handles about a dozen
  instruction kinds instead of every syntax node.
* **A control-flow graph (CFG).** Instructions sit in basic blocks (straight-line runs with
  one entry and one exit) joined by edges for every possible jump. Loops, early returns,
  ``break``/``continue`` and exception handlers are all just edges, so a dataflow analysis
  is one worklist loop over the graph.

The IL is language-neutral. A frontend (``lower_python`` today, tree-sitter Java later)
produces it, and analyses such as the taint solver consume it without knowing the source
language. Each instruction keeps ``node``, the syntax node it came from, for positions and
for the few checks that still look at literal syntax (``shell=True``).

Operands are either a variable (``Var``: a source variable or a ``%n`` temporary) or a
constant (``Const``). Temporaries are assigned exactly once.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple, Union


# ----------------------------------------------------------------------------------------------
# Operands
# ----------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Var:
    name: str

    @property
    def is_temp(self) -> bool:
        return self.name.startswith("%")

    def __str__(self) -> str:
        return self.name


@dataclass(frozen=True)
class Const:
    value: Any = None

    def __str__(self) -> str:
        text = repr(self.value)
        return text if len(text) <= 32 else text[:29] + "..."


Operand = Union[Var, Const]


# ----------------------------------------------------------------------------------------------
# Instructions
# ----------------------------------------------------------------------------------------------

class Instr:
    """Base class. ``node`` is the syntax node this instruction was lowered from; the
    frontend sets it when it emits the instruction."""
    node: Any = None

    @property
    def line(self) -> int:
        return getattr(self.node, "lineno", 0)

    def uses(self) -> List[Operand]:
        return []

    def defines(self) -> Optional[str]:
        return getattr(self, "dst", None)


@dataclass(eq=False)
class Assign(Instr):
    """``dst = src`` where dst is a source variable. ``label`` is the name shown in traces
    (it differs from ``dst`` for renamed comprehension variables); ``quiet`` assignments
    bind a value without adding a trace step (``match`` captures)."""
    dst: str
    src: Operand
    label: str = ""
    quiet: bool = False

    def uses(self):
        return [self.src]

    def __str__(self):
        return f"{self.dst} = {self.src}"


@dataclass(eq=False)
class LoadAttr(Instr):
    """``dst = obj.attr``. ``path`` is the full dotted expression when it is a plain name
    chain (``request.args``), used to recognise sources and per-attribute facts;
    ``env_path`` is the same chain with comprehension variables renamed."""
    dst: str
    obj: Operand
    attr: str
    path: Optional[str] = None
    env_path: Optional[str] = None

    def uses(self):
        return [self.obj]

    def __str__(self):
        return f"{self.dst} = {self.obj}.{self.attr}"


@dataclass(eq=False)
class StoreAttr(Instr):
    """``obj.attr = src``."""
    obj: Operand
    attr: str
    src: Operand
    path: Optional[str] = None
    label: str = ""

    def uses(self):
        return [self.obj, self.src]

    def defines(self):
        return None

    def __str__(self):
        return f"{self.obj}.{self.attr} = {self.src}"


@dataclass(eq=False)
class LoadSub(Instr):
    """``dst = obj[index]``."""
    dst: str
    obj: Operand
    index: Operand

    def uses(self):
        return [self.obj, self.index]

    def __str__(self):
        return f"{self.dst} = {self.obj}[{self.index}]"


@dataclass(eq=False)
class StoreSub(Instr):
    """``obj[index] = src``. ``path`` is the dotted name of ``obj`` when it has one."""
    obj: Operand
    index: Operand
    src: Operand
    path: Optional[str] = None
    label: str = ""

    def uses(self):
        return [self.obj, self.index, self.src]

    def defines(self):
        return None

    def __str__(self):
        return f"{self.obj}[{self.index}] = {self.src}"


@dataclass(eq=False)
class BinOp(Instr):
    dst: str
    op: str
    left: Operand
    right: Operand

    def uses(self):
        return [self.left, self.right]

    def __str__(self):
        return f"{self.dst} = {self.left} {self.op} {self.right}"


@dataclass(eq=False)
class UnaryOp(Instr):
    dst: str
    op: str
    operand: Operand

    def uses(self):
        return [self.operand]

    def __str__(self):
        return f"{self.dst} = {self.op} {self.operand}"


@dataclass(eq=False)
class Compare(Instr):
    """``dst = a < b`` (any comparison chain). The result is a boolean."""
    dst: str
    ops: Tuple[str, ...]
    operands: Tuple[Operand, ...]

    def uses(self):
        return list(self.operands)

    def __str__(self):
        parts = [str(self.operands[0])]
        for op, o in zip(self.ops, self.operands[1:]):
            parts += [op, str(o)]
        return f"{self.dst} = {' '.join(parts)}"


@dataclass(eq=False)
class Build(Instr):
    """``dst`` is built from ``parts``: a list/tuple/set/dict display, an f-string, or a
    value that is one of several: ``kind='select'`` for ``a if cond else b`` (parts
    ``(a, b)``), ``'or'``/``'and'`` for ``a or b`` / ``a and b``."""
    dst: str
    kind: str
    parts: Tuple[Operand, ...]
    cond: Optional[Operand] = None
    inlined = None           # the Call this value stands for, when the callee's body was lowered in its place

    def uses(self):
        return list(self.parts) + ([self.cond] if self.cond is not None else [])

    def __str__(self):
        if self.cond is not None:
            return f"{self.dst} = {self.parts[0]} if {self.cond} else {self.parts[1]}"
        return f"{self.dst} = {self.kind}({', '.join(map(str, self.parts))})"


@dataclass(eq=False)
class Call(Instr):
    """``dst = name(args, kwargs)``.

    ``name`` is the dotted callee as written (``cursor.execute``) or None for a computed
    callee, whose value is then in ``func``. ``receiver`` is the object a method is called
    on and ``method`` the method's name, so analyses never need the language's syntax for
    it. A kwarg named None is a ``**mapping`` argument. ``new`` marks a constructor call
    (Java ``new T(...)``; Python constructors are ordinary calls).
    """
    dst: str
    name: Optional[str]
    args: Tuple[Operand, ...]
    kwargs: Tuple[Tuple[Optional[str], Operand], ...] = ()
    receiver: Optional[Operand] = None
    func: Optional[Operand] = None
    method: Optional[str] = None
    new: bool = False

    def uses(self):
        out = list(self.args) + [v for _, v in self.kwargs]
        if self.receiver is not None:
            out.append(self.receiver)
        if self.func is not None:
            out.append(self.func)
        return out

    def __str__(self):
        args = [str(a) for a in self.args] + [f"{k}={v}" if k else f"**{v}" for k, v in self.kwargs]
        return f"{self.dst} = call {self.name or self.func}({', '.join(args)})"


@dataclass(eq=False)
class Branch(Instr):
    """Ends a block with two successors: ``on_true`` is taken when ``cond`` is true and
    ``on_false`` otherwise. Either can be None (``while True`` has no exit edge). A block
    inside a ``try`` also has an edge to the handlers, which is not one of these two."""
    cond: Operand
    on_true: Optional["BasicBlock"] = field(default=None, repr=False)
    on_false: Optional["BasicBlock"] = field(default=None, repr=False)

    def uses(self):
        return [self.cond]

    def __str__(self):
        t = f"B{self.on_true.id}" if self.on_true is not None else "-"
        f = f"B{self.on_false.id}" if self.on_false is not None else "-"
        return f"branch {self.cond} ? {t} : {f}"


@dataclass(eq=False)
class Return(Instr):
    """``return src`` (also used for ``yield``-free function ends with a value)."""
    src: Operand

    def uses(self):
        return [self.src]

    def __str__(self):
        return f"return {self.src}"


@dataclass(eq=False)
class Raise(Instr):
    src: Optional[Operand] = None

    def uses(self):
        return [self.src] if self.src is not None else []

    def __str__(self):
        return f"raise {self.src}" if self.src is not None else "raise"


# ----------------------------------------------------------------------------------------------
# Control-flow graph
# ----------------------------------------------------------------------------------------------

@dataclass(eq=False)
class BasicBlock:
    id: int
    instrs: List[Instr] = field(default_factory=list)
    succs: List["BasicBlock"] = field(default_factory=list)
    preds: List["BasicBlock"] = field(default_factory=list)
    note: str = ""          # what this block is for ("loop header", "except", ...), for dumps

    def __repr__(self):
        return f"B{self.id}"


@dataclass(eq=False)
class FunctionIL:
    """One function (or a module body) as a CFG. ``blocks`` holds only reachable blocks,
    in reverse post-order, so a single pass sees a block after its non-loop predecessors."""
    name: str
    entry: BasicBlock = None
    exit: BasicBlock = None
    blocks: List[BasicBlock] = field(default_factory=list)
    operand_of: Dict[int, Operand] = field(default_factory=dict)   # id(syntax node) -> its value
    defs: Dict[str, Instr] = field(default_factory=dict)           # temporary -> defining instruction

    def instructions(self):
        for b in self.blocks:
            yield from b.instrs

    def assigns(self, name: str) -> list:
        """The assignments to a variable, in order. Indexed once: the solver asks for each condition it passes."""
        index = self.__dict__.get("_assigns")
        if index is None:
            index = self.__dict__["_assigns"] = {}
            for ins in self.instructions():
                if isinstance(ins, Assign):
                    index.setdefault(ins.dst, []).append(ins)
        return index.get(name, [])

    def dump(self) -> str:
        """Readable listing: one block per paragraph with its edges."""
        out = [f"function {self.name}"]
        for b in self.blocks:
            head = f"  B{b.id}"
            if b is self.entry:
                head += " (entry)"
            if b is self.exit:
                head += " (exit)"
            if b.note:
                head += f"  ; {b.note}"
            out.append(head)
            for ins in b.instrs:
                out.append(f"    {ins.line:>4}  {ins}" if ins.line else f"          {ins}")
            if b.succs:
                out.append("          -> " + ", ".join(f"B{s.id}" for s in b.succs))
        return "\n".join(out)
