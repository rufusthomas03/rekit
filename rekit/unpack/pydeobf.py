"""Static deobfuscator for ``chr()``-obfuscated Python loaders.

The input is only *parsed* with :mod:`ast`; it is never executed or imported.

Transformations:
  * ``chr(111) + chr(115)``                  -> ``'os'``
  * ``'a\\x01b'.replace(chr(1), '')``        -> ``'ab'``
  * constant arithmetic / comparisons        -> folded value
  * ``b2 = lambda a, b: a & b`` helpers      -> inlined operator
  * ``getattr(obj, 'name')``                 -> ``obj.name``
  * ``x = __import__('mod')`` aliases        -> renamed to ``mod``
  * bytes literals larger than a threshold   -> saved to ``blob_<name>.bin``
"""
from __future__ import annotations

import ast
import operator
import os
from dataclasses import dataclass, field
from typing import Dict, List, Tuple

OPS = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul,
       ast.Mod: operator.mod, ast.FloorDiv: operator.floordiv,
       ast.BitAnd: operator.and_, ast.BitOr: operator.or_, ast.BitXor: operator.xor,
       ast.LShift: operator.lshift, ast.RShift: operator.rshift}
CMPS = {ast.Eq: operator.eq, ast.NotEq: operator.ne, ast.Lt: operator.lt,
        ast.LtE: operator.le, ast.Gt: operator.gt, ast.GtE: operator.ge}
MAX_CONST_LEN = 1 << 20      # never let folding build huge values (e.g. 'a' * 10**9)


def _const(n, *types):
    return isinstance(n, ast.Constant) and (not types or isinstance(n.value, types))


def _safe_value(v) -> bool:
    if isinstance(v, bool):
        return True
    if isinstance(v, int):
        return v.bit_length() <= 4096
    if isinstance(v, (str, bytes)):
        return len(v) <= MAX_CONST_LEN
    return False


@dataclass
class DeobfResult:
    source: str
    lambdas: List[str] = field(default_factory=list)
    aliases: Dict[str, str] = field(default_factory=dict)
    blobs: List[Tuple[str, int, str]] = field(default_factory=list)   # (name, size, path)


class _Deobf(ast.NodeTransformer):
    def __init__(self, lambdas, outdir, blob_min):
        self.lambdas, self.outdir, self.blob_min = lambdas, outdir, blob_min
        self.aliases: Dict[str, str] = {}
        self.blobs: List[Tuple[str, int, str]] = []

    def visit_BinOp(self, node):
        self.generic_visit(node)
        op = OPS.get(type(node.op))
        if op and _const(node.left) and _const(node.right):
            l, r = node.left.value, node.right.value
            if isinstance(node.op, ast.LShift) and isinstance(r, int) and abs(r) > 4096:
                return node
            if isinstance(node.op, ast.Mult) and isinstance(l, (str, bytes)) and isinstance(r, int) \
                    and len(l) * max(r, 0) > MAX_CONST_LEN:
                return node
            try:
                v = op(l, r)
            except Exception:
                return node
            if _safe_value(v):
                return ast.copy_location(ast.Constant(v), node)
        return node

    def visit_UnaryOp(self, node):
        self.generic_visit(node)
        if _const(node.operand, int) and isinstance(node.op, (ast.USub, ast.UAdd, ast.Invert)):
            v = {ast.USub: operator.neg, ast.UAdd: operator.pos, ast.Invert: operator.invert}[type(node.op)](node.operand.value)
            return ast.copy_location(ast.Constant(v), node)
        return node

    def visit_Compare(self, node):
        self.generic_visit(node)
        if len(node.ops) == 1 and _const(node.left) and _const(node.comparators[0]):
            f = CMPS.get(type(node.ops[0]))
            if f:
                try:
                    return ast.copy_location(ast.Constant(f(node.left.value, node.comparators[0].value)), node)
                except Exception:
                    pass
        return node

    def visit_Call(self, node):
        self.generic_visit(node)
        f = node.func
        if isinstance(f, ast.Name) and f.id in self.lambdas and len(node.args) == 2 and not node.keywords:
            new = ast.BinOp(left=node.args[0], op=self.lambdas[f.id](), right=node.args[1])
            return self.visit_BinOp(ast.copy_location(new, node))
        if isinstance(f, ast.Name) and f.id == "chr" and len(node.args) == 1 and _const(node.args[0], int):
            try:
                return ast.copy_location(ast.Constant(chr(node.args[0].value)), node)
            except (ValueError, OverflowError):
                return node
        if (isinstance(f, ast.Attribute) and f.attr == "replace" and _const(f.value, str)
                and len(node.args) == 2 and all(_const(a, str) for a in node.args)):
            v = f.value.value.replace(node.args[0].value, node.args[1].value)
            if _safe_value(v):
                return ast.copy_location(ast.Constant(v), node)
        if (isinstance(f, ast.Name) and f.id == "getattr" and len(node.args) == 2
                and _const(node.args[1], str) and node.args[1].value.isidentifier()):
            return ast.copy_location(ast.Attribute(value=node.args[0], attr=node.args[1].value, ctx=ast.Load()), node)
        return node

    def visit_Assign(self, node):
        self.generic_visit(node)
        tgt = node.targets[0].id if len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) else None
        v = node.value
        if (tgt and isinstance(v, ast.Call) and isinstance(v.func, ast.Name)
                and v.func.id == "__import__" and v.args and _const(v.args[0], str)):
            self.aliases[tgt] = v.args[0].value
        if tgt and _const(v, bytes) and len(v.value) >= self.blob_min and self.outdir:
            path = os.path.join(self.outdir, "blob_%s.bin" % tgt)
            with open(path, "wb") as fh:
                fh.write(v.value)
            self.blobs.append((tgt, len(v.value), path))
            node.value = ast.Constant("<%d bytes -> %s>" % (len(v.value), os.path.basename(path)))
        return node


class _Rename(ast.NodeTransformer):
    def __init__(self, aliases):
        self.aliases = aliases

    def visit_Name(self, node):
        if node.id in self.aliases:
            node.id = self.aliases[node.id]
        return node


def find_operator_lambdas(tree) -> Dict[str, type]:
    """Top-level ``name = lambda a, b: a <op> b`` helpers."""
    out = {}
    for st in tree.body:
        if (isinstance(st, ast.Assign) and len(st.targets) == 1 and isinstance(st.targets[0], ast.Name)
                and isinstance(st.value, ast.Lambda) and isinstance(st.value.body, ast.BinOp)):
            a = [x.arg for x in st.value.args.args]
            b = st.value.body
            if (len(a) == 2 and isinstance(b.left, ast.Name) and isinstance(b.right, ast.Name)
                    and [b.left.id, b.right.id] == a and type(b.op) in OPS):
                out[st.targets[0].id] = type(b.op)
    return out


def deobfuscate(source: str, outdir: str = "", blob_min: int = 200, passes: int = 3) -> DeobfResult:
    """Deobfuscate Python ``source``. Bytes literals >= ``blob_min`` go to ``outdir``."""
    tree = ast.parse(source)
    lambdas = find_operator_lambdas(tree)
    if outdir:
        os.makedirs(outdir, exist_ok=True)
    d = _Deobf(lambdas, outdir, blob_min)
    for _ in range(max(passes, 1)):            # repeated passes fold values exposed by earlier ones
        tree = d.visit(tree)
    tree = _Rename(d.aliases).visit(tree)
    ast.fix_missing_locations(tree)
    return DeobfResult(ast.unparse(tree), sorted(lambdas), dict(d.aliases), list(d.blobs))


def module_constants(source: str) -> Dict[str, object]:
    """Top-level ``NAME = <constant>`` assignments of a (deobfuscated) module, without running it."""
    out = {}
    for st in ast.parse(source).body:
        if (isinstance(st, ast.Assign) and len(st.targets) == 1
                and isinstance(st.targets[0], ast.Name) and isinstance(st.value, ast.Constant)):
            out[st.targets[0].id] = st.value.value
    return out
