#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: GoCortexIO
"""verify_rule.py <rule.xql> <sample.(json|jsonl)> [--expect expected.json]
                 [--coverage] [--prepend-check] [--observer] [--dataset DS]

Evaluate a MODEL rule against a raw log sample offline and print the
resulting xdm.* map per record. This replaces the "paste into a tenant
and wait" loop for the majority of edits: it runs the rule's extraction
and mapping logic in pure Python over the supported XQL subset.

Supported: filter / alter stages, and a `config case_sensitive = true`
(or `false`) line at the head of the rule; the arrow operator
(`col -> a.b`, `col -> field[]`, `col -> []`); json_extract_scalar /
json_extract_array / json_extract_scalar_array, with a numeric index in
the JSON path (`$.urls[0]`, `$.target[0].id`); to_string / to_number /
to_integer / to_float / to_boolean; coalesce; concat; if; lowercase /
uppercase / trim / ltrim / rtrim / replace / replex; split / arrayindex / arraycreate /
arraystring / arraydistinct / arrayconcat / array_length; arraymap /
arrayfilter (with "@element"); add / subtract / multiply / divide;
parse_epoch; regextract; incidr / incidr6; the comparison and logical
operators (= != ~= !~= >= <= > < contains in and or); and XDM_CONST.*
tokens (evaluated as opaque symbols).

A construct outside that subset is reported as an unsupported
construct: any other function or operator, any other `config` option,
`config` after the first stage, and any other text before the first
stage, a MODEL header's own line included. Inside the subset the
evaluator follows the engine where the engine has been seen, and RE2's
documented syntax for `$`, the Perl classes and a braced hex escape, and
it is NOT a proof of what the engine does:

  * Case. `=`, `~=`, `contains`, regextract and replex fold case.
    OBSERVED in one ad hoc query of constants on the owner's tenant,
    2026-11-11 (references/xql-language.md records it). That contradicts
    the vendor's command-reference pages for the two regex functions,
    "Regular expression matching is case-sensitive by default"
    (regextract,
    https://cortex-docs.paloaltonetworks.com/xql-command-reference-guide/readme/functions/regextract)
    and "By default, regex patterns are case-sensitive" (replex,
    https://cortex-docs.paloaltonetworks.com/xql-command-reference-guide/readme/functions/replex).
    `!=` and `!~=` fold too, which is REASONED from `=` and `~=`, not
    seen.
  * End of text. DOCUMENTED: "Cortex Query Language (XQL) uses RE2 for
    its regular expression implementation" (the vendor's regextract
    page, https://cortex-docs.paloaltonetworks.com/cortex-xdr-3.x/cortex-xdr-3.x-documentation/cortex-xdr-xql/functions/regextract),
    and RE2 reads `$` as the end of the text only, where Python's `$`
    also matches before a final newline. An unescaped `$` outside a
    character class is therefore compiled as `\\Z` for `~=`, `!~=`,
    regextract and replex, and left alone under an inline `m` flag, where
    both read it as end of line (see _re2_pattern). RE2's `\\d`, `\\s` and
    `\\w` are ASCII, and are given their ASCII sets. Not run on a tenant.
  * json_extract_array returns each element as its JSON text, so a
    string element keeps its quotes, and json_extract_scalar returns
    the decoded string (both seen in read-only queries, reported
    2026-10-31); json_extract_scalar_array is modelled as decoded too.
  * trim strips spaces (reported 2026-10-31); concat returns null when
    any argument is null (seen in a lab run, 2026-11-06).
  * ltrim and rtrim remove every character of the SET their second
    argument names from the start or the end, and with no set the spaces
    and tabs, as the vendor's ltrim / rtrim / trim function reference
    documents (`rtrim("explorer.exe", ".ex")` is "explorer"; "If you do
    not specify trim_characters, then whitespace (spaces and tabs) are
    removed"). Not run on a tenant. trim keeps its observed spaces-only
    model below.
    The bundle prescribes `rtrim(<name>, ".")` to strip a DNS name's root
    dot (references/xti-mapping.md).
  * Not established, and modelled as written here:
      - what `config case_sensitive = true` reaches: it is modelled as
        switching off every fold above for the whole rule, which is
        REASONED and not run on a tenant;
      - a comparison with a null operand: `=` and `!=` never propagate
        null, so `null != ""` is true, while `~=` and `!~=` propagate
        it, so a filter on them drops the record. A null field this
        tool prints for a shipped rule -- a description built through
        such a test, say -- may therefore be this tool's artefact and
        not a defect in the rule;
      - whether trim strips tabs or line breaks: they are kept;
      - the text of a non-string json_extract_array element: an
        object's spacing and key order, a number's formatting (it is
        re-serialised, so 1e5 prints as 100000.0) and a JSON null
        (kept null);
      - arraystring over an EMPTY list (returns "");
      - the elements an arrow cast (`-> []`) returns;
      - what `in` does with case (it is not folded);
      - what `\\"` reads as inside a double-quoted string: it is modelled
        as a quote that does not end the string, as the upstream corpus
        writes it, while the vendor's string-manipulation page, which says
        such a string processes no escape sequences, gives `"\\test\\"` as
        meaning `\\test\\`. That example is refused here, not misread;
      - what `\\\\` reads as outside a regex. It is modelled as two
        characters in every double-quoted string, as that page documents
        and as a tenant showed for a regex only, so `concat(a, "\\\\", b)`
        joins with two backslashes here.

Each record's environment binds every top-level key as a column, so both
Pattern A (json_extract_scalar on _raw_log) and Pattern D (arrow on
parsed columns) work. For a JSON object record, `_raw_log` is bound to the
record's JSON text. For a raw-text record (a JSON string in the sample,
for example a syslog line), `_raw_log` is bound to the literal text, so
envelope anchors such as the leading ^<NNN> priority token behave as they
do on a tenant.

Exit codes:
    0   evaluated; with --expect, all records matched
    1   argument error, unsupported construct, a malformed rule (a stage
        with no body, or an empty item in an alter stage), an --expect
        mismatch, or a --prepend-check finding: a field that differs behind
        the BSD relay header, or no record modelled direct or behind it.
        The RFC 5424 relay header is advisory and never sets it, and
        --observer is a report that never sets it either
    2   cannot read or parse an input file

Python 3.9+ stdlib only.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
import textwrap
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


class UnsupportedConstruct(Exception):
    pass


class MalformedRule(Exception):
    """The rule text is not a valid rule, as opposed to valid XQL outside
    the evaluator's subset. Kept apart from UnsupportedConstruct so the
    report says which: a stage with no body is the author's defect, not a
    gap in this tool."""


# --------------------------------------------------------------------
# Tokeniser
# --------------------------------------------------------------------

_TOKEN_RE = re.compile(
    r"""
    (?P<ws>\s+)
  | (?P<string>"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')
  | (?P<number>\d+\.\d+|\d+)
  | (?P<arrow>->)
  | (?P<op2>!~=|!=|>=|<=|~=)
  | (?P<lbracket>\[)
  | (?P<rbracket>\])
  | (?P<punct>[=<>(),.])
  | (?P<quoted_ident>`[^`\n]+`)
  | (?P<ident>@?[A-Za-z_][A-Za-z0-9_]*)
    """,
    re.VERBOSE,
)

_KEYWORDS = {"and", "or", "contains", "in", "null", "true", "false"}


def _tokenise(s: str) -> List[Tuple[str, str]]:
    out: List[Tuple[str, str]] = []
    i = 0
    while i < len(s):
        m = _TOKEN_RE.match(s, i)
        if not m:
            raise UnsupportedConstruct(f"cannot tokenise near: {s[i:i+20]!r}")
        i = m.end()
        kind = m.lastgroup
        if kind == "ws":
            continue
        val = m.group()
        if kind == "quoted_ident":
            # A backtick-quoted column name. This is the escape ERR-034
            # prescribes for a column whose NAME is a query-language
            # construct, and it is what shipped rules use, so the verifier
            # has to read it or the bundle's own remediation makes a rule
            # impossible to verify offline. Strip the backticks and emit a
            # plain identifier -- and do NOT keyword-match the result, since
            # the whole point of the quoting is that `in` here is a COLUMN
            # and not the membership operator.
            out.append(("ident", val[1:-1]))
        elif kind == "ident" and val in _KEYWORDS:
            out.append(("kw", val))
        else:
            out.append((kind, val))
    out.append(("eof", ""))
    return out


# --------------------------------------------------------------------
# Parser -- recursive descent. AST nodes are tuples.
# --------------------------------------------------------------------


class _Parser:
    def __init__(self, tokens: List[Tuple[str, str]]):
        self.toks = tokens
        self.pos = 0

    def _peek(self) -> Tuple[str, str]:
        return self.toks[self.pos]

    def _next(self) -> Tuple[str, str]:
        t = self.toks[self.pos]
        self.pos += 1
        return t

    def _expect(self, kind: str, val: Optional[str] = None) -> Tuple[str, str]:
        t = self._next()
        if t[0] != kind or (val is not None and t[1] != val):
            raise UnsupportedConstruct(f"expected {val or kind}, got {t[1]!r}")
        return t

    def parse(self):
        node = self._or()
        if self._peek()[0] != "eof":
            raise UnsupportedConstruct(f"trailing tokens at {self._peek()[1]!r}")
        return node

    def _or(self):
        node = self._and()
        while self._peek() == ("kw", "or"):
            self._next()
            node = ("or", node, self._and())
        return node

    def _and(self):
        node = self._cmp()
        while self._peek() == ("kw", "and"):
            self._next()
            node = ("and", node, self._cmp())
        return node

    _CMP_OPS = {"=", "!=", ">=", "<=", ">", "<", "~=", "!~="}

    def _cmp(self):
        node = self._postfix()
        t = self._peek()
        if (t[0] in ("punct", "op2") and t[1] in self._CMP_OPS) or t == ("kw", "contains") or t == ("kw", "in"):
            op = self._next()[1]
            right = self._postfix()
            return ("cmp", op, node, right)
        return node

    def _postfix(self):
        node = self._primary()
        while self._peek() == ("arrow", "->"):
            self._next()
            node = ("arrow", node, self._arrowpath())
        return node

    def _arrowpath(self):
        # path := IDENT ("." IDENT)* ("[]" )?   |   "[]"
        parts: List[str] = []
        if self._peek() == ("lbracket", "["):
            self._next()
            self._expect("rbracket", "]")
            return ("cast_array", [])
        parts.append(self._expect("ident")[1])
        while self._peek() == ("punct", "."):
            self._next()
            parts.append(self._expect("ident")[1])
        is_array = False
        if self._peek() == ("lbracket", "["):
            self._next()
            self._expect("rbracket", "]")
            is_array = True
        return ("path", parts, is_array)

    def _primary(self):
        t = self._peek()
        if t == ("punct", "("):
            self._next()
            node = self._or()
            self._expect("punct", ")")
            return node
        if t[0] == "string":
            self._next()
            return ("str", _unquote(t[1]))
        if t[0] == "number":
            self._next()
            return ("num", float(t[1]) if "." in t[1] else int(t[1]))
        if t == ("kw", "null"):
            self._next()
            return ("null",)
        if t in (("kw", "true"), ("kw", "false")):
            self._next()
            return ("bool", t[1] == "true")
        if t[0] == "ident":
            name = self._next()[1]
            # XDM_CONST.NAME -> opaque symbol
            if name == "XDM_CONST" and self._peek() == ("punct", "."):
                self._next()
                const = self._expect("ident")[1]
                return ("const", f"XDM_CONST.{const}")
            if self._peek() == ("punct", "("):
                return self._call(name)
            return ("ident", name)
        raise UnsupportedConstruct(f"unexpected token {t[1]!r}")

    def _call(self, name: str):
        self._expect("punct", "(")
        args = []
        if self._peek() != ("punct", ")"):
            args.append(self._or())
            while self._peek() == ("punct", ","):
                self._next()
                args.append(self._or())
        self._expect("punct", ")")
        return ("call", name.lower(), args)


def _unquote(tok: str) -> str:
    """The body of a string literal, as the engine receives it. An escaped
    quote of the literal's own kind is the quote -- what `\\"` reads as is
    not established (see the module docstring) -- and the other kind of
    quote's escape is left as written. A doubled backslash is NOT
    collapsed: the tenant passes `\\\\s` to the regex engine as a backslash
    and an s, which references/xql-language.md records, and the vendor's
    "Understanding string manipulation in XQL" page says a double-quoted
    string processes no escape sequences. Until 2.18.1 this collapsed
    `\\\\` to one backslash, so a pattern read one way offline and the
    other way on a tenant, and the upstream idiom `"^([^\\\\]+)\\\\"` failed
    to compile here."""
    body = tok[1:-1]
    if tok[:1] == "'":
        return body.replace("\\'", "'")
    return body.replace('\\"', '"')


def parse_expr(text: str):
    return _Parser(_tokenise(text)).parse()


# --------------------------------------------------------------------
# Evaluator
# --------------------------------------------------------------------

_LAZY = {"if", "coalesce", "arraymap", "arrayfilter"}


def _truthy(v: Any) -> bool:
    return v is not None and v is not False


def _to_str(v: Any) -> Optional[str]:
    if v is None:
        return None
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, float) and v.is_integer():
        return str(int(v))
    return str(v)


def _jsonpath_keys(path: str) -> List[Any]:
    """Split a JSON path into keys. A quoted bracket segment is a key; a
    bracketed non-negative integer, as in ``$.urls[0]`` or
    ``$.target[0].id``, is a list index and comes back as an int. Any other
    bracket form (``[*]``, ``[-1]``, a slice) is refused."""
    p = path.strip()
    if p.startswith("$"):
        p = p[1:]
    keys: List[Any] = []
    i = 0
    while i < len(p):
        if p[i] == ".":
            i += 1
            continue
        if p[i] == "[":
            m = re.match(r"\[\s*'([^']*)'\s*\]|\[\s*\"([^\"]*)\"\s*\]", p[i:])
            if m:
                keys.append(m.group(1) if m.group(1) is not None else m.group(2))
                i += m.end()
                continue
            m = re.match(r"\[\s*(\d+)\s*\]", p[i:])
            if not m:
                raise UnsupportedConstruct(f"bad json path segment: {p[i:]!r}")
            keys.append(int(m.group(1)))
            i += m.end()
            continue
        m = re.match(r"[^.\[]+", p[i:])
        keys.append(m.group())
        i += m.end()
    return keys


def _walk(obj: Any, keys: List[Any]) -> Any:
    cur = obj
    for k in keys:
        if isinstance(k, int):
            if isinstance(cur, list) and k < len(cur):
                cur = cur[k]
            else:
                return None
        elif isinstance(cur, dict) and k in cur:
            cur = cur[k]
        else:
            return None
    return cur


def _as_obj(v: Any) -> Any:
    """Coerce a value to a parsed object/array if it is a JSON string."""
    if isinstance(v, str):
        try:
            return json.loads(v)
        except (ValueError, TypeError):
            return v
    return v


class Evaluator:
    """Evaluates one expression against one record's columns.

    ``case_sensitive`` is False unless the rule opens with
    ``config case_sensitive = true``: string equality, ``contains``, the
    regex operators, regextract and replex then compare exactly instead
    of folding case."""

    def __init__(self, env: Dict[str, Any], case_sensitive: bool = False):
        self.env = env
        self.case_sensitive = case_sensitive

    def eval(self, node) -> Any:
        kind = node[0]
        if kind == "str":
            s = node[1]
            if s == "@element" and "@element" in self.env:
                return self.env["@element"]
            return s
        if kind == "num":
            return node[1]
        if kind == "null":
            return None
        if kind == "bool":
            return node[1]
        if kind == "const":
            return node[1]  # opaque XDM_CONST symbol
        if kind == "ident":
            return self.env.get(node[1])
        if kind == "and":
            return _truthy(self.eval(node[1])) and _truthy(self.eval(node[2]))
        if kind == "or":
            return _truthy(self.eval(node[1])) or _truthy(self.eval(node[2]))
        if kind == "cmp":
            return self._cmp(node[1], node[2], node[3])
        if kind == "arrow":
            return self._arrow(node[1], node[2])
        if kind == "call":
            return self._call(node[1], node[2])
        raise UnsupportedConstruct(f"cannot evaluate node {kind}")

    def _cmp(self, op, lnode, rnode) -> Any:
        left = self.eval(lnode)
        right = self.eval(rnode)
        fold = not self.case_sensitive
        # Equality is an explicit check (handles `x = null` / `x != null`,
        # the idiomatic null guard) and never propagates null. Strings
        # compare with case folded, as the engine does by default.
        if op == "=":
            return _eq(left, right, fold)
        if op == "!=":
            return not _eq(left, right, fold)
        # Ordering propagates null.
        if op in (">=", "<=", ">", "<"):
            ln, rn = _num(left), _num(right)
            if ln is None or rn is None:
                return None
            return {">=": ln >= rn, "<=": ln <= rn, ">": ln > rn, "<": ln < rn}[op]
        if op in ("~=", "!~="):
            if left is None or right is None:
                return None
            hit = re.search(_re2_pattern(str(right)), str(left), _re_flags(fold)) is not None
            return hit if op == "~=" else not hit
        if op == "contains":
            if left is None or right is None:
                return None
            if fold:
                return str(right).lower() in str(left).lower()
            return str(right) in str(left)
        if op == "in":
            if isinstance(right, list):
                return left in right
            return None
        raise UnsupportedConstruct(f"operator {op!r}")

    def _arrow(self, objnode, pathnode) -> Any:
        obj = _as_obj(self.eval(objnode))
        if pathnode[0] == "cast_array":
            if obj is None:
                return None
            return obj if isinstance(obj, list) else [obj]
        _, parts, is_array = pathnode
        val = _walk(obj, parts) if isinstance(obj, (dict, list)) else None
        if is_array:
            if val is None:
                return None
            return val if isinstance(val, list) else [val]
        return val

    def _call(self, name, argnodes) -> Any:
        if name in _LAZY:
            return self._call_lazy(name, argnodes)
        args = [self.eval(a) for a in argnodes]
        fn = _EAGER.get(name)
        if fn is None:
            raise UnsupportedConstruct(f"function {name}()")
        try:
            if name in _CASE_AWARE:
                return fn(*args, fold=not self.case_sensitive)
            return fn(*args)
        except TypeError as exc:
            # A supported function called in a form this evaluator does
            # not model, such as an optional argument it does not take.
            # Reported as the tool's limit, never as a traceback: once
            # block comments were read as comments, upstream
            # PrismaCloud.xif got far enough to reach one of these.
            raise UnsupportedConstruct(
                f"function {name}() called with {len(args)} argument(s): {exc}"
            ) from exc

    def _call_lazy(self, name, argnodes) -> Any:
        if name == "coalesce":
            for a in argnodes:
                v = self.eval(a)
                if v is not None:
                    return v
            return None
        if name == "if":
            i = 0
            while i + 1 < len(argnodes):
                if _truthy(self.eval(argnodes[i])):
                    return self.eval(argnodes[i + 1])
                i += 2
            if i < len(argnodes):  # trailing default
                return self.eval(argnodes[i])
            return None
        if name in ("arraymap", "arrayfilter"):
            if len(argnodes) != 2:
                raise UnsupportedConstruct(f"{name}() needs 2 args")
            arr = _as_obj(self.eval(argnodes[0]))
            if arr is None:
                return None
            if not isinstance(arr, list):
                raise UnsupportedConstruct(f"{name}() arg is not an array")
            out = []
            for el in arr:
                child = Evaluator({**self.env, "@element": el}, self.case_sensitive)
                if name == "arraymap":
                    out.append(child.eval(argnodes[1]))
                else:  # arrayfilter
                    if _truthy(child.eval(argnodes[1])):
                        out.append(el)
            return out
        raise UnsupportedConstruct(f"lazy function {name}()")


def _eq(a: Any, b: Any, fold: bool = True) -> bool:
    an, bn = _num(a), _num(b)
    if an is not None and bn is not None:
        return an == bn
    sa, sb = _to_str(a), _to_str(b)
    if fold and sa is not None and sb is not None:
        return sa.lower() == sb.lower()
    return sa == sb


def _re_flags(fold: bool) -> int:
    return re.IGNORECASE if fold else 0


_INLINE_FLAGS_RE = re.compile(r"\(\?([A-Za-z]*)(?:-([A-Za-z]*))?([:)])")

# RE2's Perl classes, which are ASCII: escape -> (negated, class body).
_RE2_ASCII_CLASSES = {
    "d": (False, "0-9"), "D": (True, "0-9"),
    "s": (False, "\\t\\n\\f\\r "), "S": (True, "\\t\\n\\f\\r "),
    "w": (False, "0-9A-Za-z_"), "W": (True, "0-9A-Za-z_"),
}


def _re2_pattern(pattern: str) -> str:
    r"""Rewrite an XQL regex so Python's ``re`` reads ``$``, the Perl
    classes and a braced hex escape as RE2 does.

    DOCUMENTED: the vendor's XQL pages say "Cortex Query Language (XQL)
    uses RE2 for its regular expression implementation" (regextract,
    https://cortex-docs.paloaltonetworks.com/cortex-xdr-3.x/cortex-xdr-3.x-documentation/cortex-xdr-xql/functions/regextract)
    and "XQL uses the RE2 regular expression implementation" (replex,
    https://cortex-docs.paloaltonetworks.com/xql-command-reference-guide/readme/functions/replex).
    RE2's syntax page, which the first links to
    (https://github.com/google/re2/wiki/Syntax), gives ``$`` as "at end of
    text (like \z not \Z) or line (m=true)". Python's ``$`` also matches
    before a final newline, so without this a pattern ending in ``$``
    matched a value ending in a newline here, which RE2 as documented
    does not.

    An unescaped ``$`` outside a character class becomes ``\Z``, Python's
    end of text. One inside a class, an escaped ``\$``, and one in scope of
    an inline ``m`` flag (``(?m)``, ``(?m:...)``), where both engines read it
    as end of line, are left alone. Applied to ``~=``, ``!~=``, regextract
    and replex. The operators page names no engine, so ``~=`` and ``!~=``
    rest on the language-wide sentence above.

    Two more RE2 readings, from the same syntax page, are applied here:

    * RE2's Perl classes are ASCII: ``\d`` is ``[0-9]``, ``\s`` is
      ``[\t\n\f\r ]`` and ``\w`` is ``[0-9A-Za-z_]``. Python's are Unicode,
      so ``\d``, ``\s``, ``\w`` and, outside a class, ``\D``, ``\S`` and
      ``\W`` are rewritten to those ASCII sets. Inside a class a negated
      one (``[\S...]``) cannot be rewritten and is left to Python, and so
      is ``\b``; on non-ASCII whitespace, digits or letters those few can
      still read differently offline. A Perl class as the END of a range
      inside a class, ``[+-\d]``, is refused, as RE2 refuses it. The
      scan keeps the state of the class: only a ``-`` after a single
      character, literal or escaped, opens a range, and a ``-`` after a
      completed range or after a Perl class is a literal, as RE2 reads
      it, so ``[a-z-\d]`` and ``[\w-\d]`` are read, not refused. A ``-``
      straight after a Perl class is escaped so Python does not read a
      range from the expansion's last character.
    * ``\x{10FFFF}`` is RE2's braced "hex character code"; Python has no
      braced form and spells it ``\U0010FFFF``, so it is given that, and
      a pattern written that way compiles here. This is the verifier
      reading RE2's syntax; no page of this bundle teaches the form, and
      whether the XQL editor accepts it is not established."""
    out: List[str] = []
    # One frame per open group: whether the m flag is on inside it.
    frames: List[bool] = [False]
    i, n = 0, len(pattern)
    in_class = False
    # Inside a class: whether the last item can START a range (a single
    # character, literal or escaped, that does not itself end a range),
    # and whether a '-' after such an item has opened one, so the next item
    # is a range END. A Perl class can do neither (split re-review, F1).
    range_start = False
    range_open = False
    while i < n:
        ch = pattern[i]
        if ch == "\\":
            esc = pattern[i + 1:i + 2]
            if esc == "x" and pattern.startswith("{", i + 2):
                close = pattern.find("}", i + 3)
                digits = pattern[i + 3:close] if close > 0 else ""
                if re.fullmatch(r"[0-9A-Fa-f]{1,6}", digits) and int(digits, 16) <= 0x10FFFF:
                    if in_class:
                        # One character: it ends an open range, or can
                        # start one.
                        range_start = not range_open
                        range_open = False
                    out.append("\\U%08X" % int(digits, 16))
                    i = close + 1
                    continue
            ascii_set = _RE2_ASCII_CLASSES.get(esc)
            if ascii_set is not None:
                negated, body = ascii_set
                if in_class:
                    if range_open:
                        # A Perl class as the END of a range, `[+-\\d]`. RE2
                        # refuses it; expanded here it would become a Python
                        # range that ends on the expansion's first
                        # character and silently match something else
                        # (split review, F23). A '-' after a completed
                        # range or after a Perl class is a literal, so
                        # `[a-z-\\d]` and `[\\w-\\d]` are not refused.
                        raise UnsupportedConstruct(
                            f"a Perl class as the end of a range in "
                            f"{pattern!r}, which RE2 refuses")
                    range_start = False
                    out.append(pattern[i:i + 2] if negated else body)
                    # RE2 reads a '-' after a Perl class as a literal; the
                    # expansion ends on one character, which Python would
                    # read as the start of a range (2.18.1 re-review, F12).
                    if (pattern[i + 2:i + 3] == "-"
                            and pattern[i + 3:i + 4] not in ("]", "")):
                        out.append("\\-")
                        # That literal '-' is one character, and RE2 lets
                        # it start a range, as in `[\\w--z]`.
                        range_start = True
                        i += 3
                        continue
                else:
                    out.append("[" + ("^" if negated else "") + body + "]")
                i += 2
                continue
            # `\\xHH` is one character, as `\\.` is.
            width = 4 if (esc == "x" and re.fullmatch(
                r"[0-9A-Fa-f]{2}", pattern[i + 2:i + 4])) else 2
            if in_class:
                # An escaped single character: it ends an open range, or
                # can start one.
                range_start = not range_open
                range_open = False
            out.append(pattern[i:i + width])
            i += width
            continue
        if in_class:
            out.append(ch)
            if ch == "]":
                in_class = False
            elif ch == "-" and range_start and pattern[i + 1:i + 2] not in ("]", ""):
                range_open = True
                range_start = False
            else:
                range_start = not range_open
                range_open = False
            i += 1
            continue
        if ch == "[":
            # A ']' first in the class, or first after '^', is a literal.
            j = i + 1
            if j < n and pattern[j] == "^":
                j += 1
            range_start = j < n and pattern[j] == "]"  # a literal ']' first
            range_open = False
            if range_start:
                j += 1
            out.append(pattern[i:j])
            in_class = True
            i = j
            continue
        if ch == "(":
            m = _INLINE_FLAGS_RE.match(pattern, i)
            if m:
                on, off, end = m.group(1), m.group(2) or "", m.group(3)
                mode = frames[-1]
                if "m" in on:
                    mode = True
                if "m" in off:
                    mode = False
                if end == ")":
                    frames[-1] = mode  # (?m) holds to the end of its group
                else:
                    frames.append(mode)  # (?m:...) opens a group
                out.append(m.group(0))
                i = m.end()
                continue
            frames.append(frames[-1])
            out.append(ch)
            i += 1
            continue
        if ch == ")":
            if len(frames) > 1:
                frames.pop()
            out.append(ch)
            i += 1
            continue
        out.append(ch if ch != "$" or frames[-1] else r"\Z")
        i += 1
    return "".join(out)


def _num(v: Any) -> Optional[float]:
    if isinstance(v, bool):
        return None
    if isinstance(v, (int, float)):
        return float(v)
    if isinstance(v, str):
        try:
            return float(v)
        except ValueError:
            return None
    return None


# ----- eager function implementations -----


def _json_extract_scalar(s, path):
    obj = _as_obj(s)
    if not isinstance(obj, (dict, list)):
        return None
    val = _walk(obj, _jsonpath_keys(path))
    if isinstance(val, (dict, list)) or val is None:
        return None
    return _to_str(val)


def _json_text(v: Any) -> Any:
    """An element as json_extract_array returns it: its JSON text, so a
    string keeps its quotes. A JSON null element stays null here, which
    is not established either way."""
    if v is None:
        return None
    return json.dumps(v, separators=(",", ":"), ensure_ascii=False)


def _json_extract_array(s, path):
    # Each element comes back as its JSON TEXT, not decoded. Seen in
    # read-only queries (reported by the pack-building session,
    # 2026-10-31): arrayindex(json_extract_array(j, "$.urls"), 0) keeps
    # the quotes, while json_extract_scalar(j, "$.urls[0]") returns the
    # decoded string. This evaluator returned decoded elements, so a rule
    # that compared or mapped such an element verified clean offline and
    # carried the quotes live.
    obj = _as_obj(s)
    if not isinstance(obj, (dict, list)):
        return None
    val = _walk(obj, _jsonpath_keys(path))
    if not isinstance(val, list):
        return None
    return [_json_text(x) for x in val]


def _json_extract_scalar_array(s, path):
    # Decoded scalars, as the function's name says. An element that is an
    # object or an array is not modelled, and is refused rather than
    # guessed.
    obj = _as_obj(s)
    if not isinstance(obj, (dict, list)):
        return None
    val = _walk(obj, _jsonpath_keys(path))
    if not isinstance(val, list):
        return None
    if any(isinstance(x, (dict, list)) for x in val):
        raise UnsupportedConstruct(
            "json_extract_scalar_array() over an element that is an object "
            "or an array"
        )
    return [_to_str(x) for x in val]


def _to_number(v):
    return _num(v)


def _to_integer(v):
    n = _num(v)
    return None if n is None else int(n)


def _to_boolean(v):
    if v is None:
        return None
    if isinstance(v, bool):
        return v
    return str(v).strip().lower() in ("true", "1")


def _arrayindex(arr, i):
    if not isinstance(arr, list):
        return None
    try:
        return arr[int(i)]
    except (IndexError, ValueError, TypeError):
        return None


def _arraystring(arr, delim):
    if not isinstance(arr, list):
        return None
    return str(delim).join(_to_str(x) for x in arr if x is not None)


def _split(s, delim):
    if s is None:
        return None
    return str(s).split(str(delim))


def _regextract(s, pattern, fold=True):
    if s is None:
        return []
    return re.findall(_re2_pattern(pattern), str(s), _re_flags(fold))


def _replex(s, pattern, replacement, fold=True):
    # The replacement is inserted literally. A group reference in it is
    # not modelled, because which syntax the engine reads is not known
    # here, so a backslash or a dollar sign is refused.
    if s is None:
        return None
    rep = _to_str(replacement)
    if rep is None:
        return None
    if "\\" in rep or "$" in rep:
        raise UnsupportedConstruct(
            "replex() with a backslash or '$' in the replacement"
        )
    return re.sub(_re2_pattern(pattern), lambda _m: rep, str(s),
                  flags=_re_flags(fold))


def _incidr(ip, cidr):
    try:
        return ipaddress.ip_address(str(ip)) in ipaddress.ip_network(str(cidr), strict=False)
    except ValueError:
        return None


def _concat(*args):
    # Any null argument makes the whole concat null. Seen in a lab run
    # (reported by the pack-building session, 2026-11-06): an argument
    # that was null emptied the description it fed. This evaluator
    # mapped a null to "" and verified such a rule as "a=x m=".
    if any(a is None for a in args):
        return None
    return "".join(_to_str(a) for a in args)


def _trim(s):
    # Spaces only (reported 2026-10-31). str.strip() with no argument also
    # strips tabs and newlines, which the engine was not seen to do.
    return None if s is None else str(s).strip(" ")


def _rtrim(s, chars=" \t"):
    # Every character of the set, from the end; with no set, spaces and
    # tabs (the vendor's function reference). Not run on a tenant.
    return None if s is None or chars is None else str(s).rstrip(str(chars))


def _ltrim(s, chars=" \t"):
    return None if s is None or chars is None else str(s).lstrip(str(chars))


_EAGER = {
    "json_extract_scalar": _json_extract_scalar,
    "json_extract_array": _json_extract_array,
    "json_extract_scalar_array": _json_extract_scalar_array,
    "to_string": _to_str,
    "to_number": _to_number,
    "to_integer": _to_integer,
    "to_float": lambda v: _num(v),
    "to_boolean": _to_boolean,
    "concat": _concat,
    "lowercase": lambda s: None if s is None else str(s).lower(),
    "uppercase": lambda s: None if s is None else str(s).upper(),
    "trim": _trim,
    "ltrim": _ltrim,
    "rtrim": _rtrim,
    "replace": lambda s, a, b: None if s is None else str(s).replace(str(a), str(b)),
    "split": _split,
    "arrayindex": _arrayindex,
    "arraycreate": lambda *a: list(a),
    "arraystring": _arraystring,
    "arraydistinct": lambda arr: list(dict.fromkeys(arr)) if isinstance(arr, list) else None,
    "arrayconcat": lambda a, b: (a or []) + (b or []) if (isinstance(a, list) or isinstance(b, list)) else None,
    "array_length": lambda arr: len(arr) if isinstance(arr, list) else None,
    "add": lambda a, b: None if _num(a) is None or _num(b) is None else _num(a) + _num(b),
    "subtract": lambda a, b: None if _num(a) is None or _num(b) is None else _num(a) - _num(b),
    "multiply": lambda a, b: None if _num(a) is None or _num(b) is None else _num(a) * _num(b),
    # A zero numerator is 0, not null: only the divisor is guarded. Until
    # 2.18.1 `not _num(a)` read 0 as missing, so PRI 0 (kern.emerg)
    # decoded to a null facility and severity offline.
    "divide": lambda a, b: None if _num(a) is None or not _num(b) else _num(a) / _num(b),
    "parse_epoch": lambda s, *rest: _to_integer(s),
    "regextract": _regextract,
    "replex": _replex,
    "incidr": _incidr,
    "incidr6": _incidr,
}

# Eager functions that take the evaluator's case mode as ``fold``.
_CASE_AWARE = {"regextract", "replex"}


# --------------------------------------------------------------------
# Rule executor
# --------------------------------------------------------------------


def _strip_comment(line: str) -> str:
    in_dq = in_sq = False
    for i in range(len(line) - 1):
        ch = line[i]
        if ch == '"' and not in_sq:
            in_dq = not in_dq
        elif ch == "'" and not in_dq:
            in_sq = not in_sq
        elif ch == "/" and line[i + 1] == "/" and not in_dq and not in_sq:
            return line[:i]
    return line


def _split_items(body: str) -> Tuple[List[str], List[int]]:
    """Split an alter body at its top-level commas, keeping every item,
    empty ones included. Returns ``(items, ends)``, where ``ends[k]`` is
    the offset in ``body`` of the comma that closes item ``k`` (``len(body)``
    for the last item)."""
    out: List[str] = []
    ends: List[int] = []
    depth = 0
    start = 0
    in_str = None
    for i, ch in enumerate(body):
        if in_str:
            if ch == in_str:
                # The quote closes the string only if it is not escaped. A
                # run of backslashes before it escapes the quote only when the
                # run length is ODD; an even run (e.g. a regex ending in
                # `\\\\"`, two literal backslashes) leaves the quote bare.
                bs = 0
                j = i - 1
                while j >= start and body[j] == "\\":
                    bs += 1
                    j -= 1
                if bs % 2 == 0:
                    in_str = None
            continue
        if ch in ('"', "'"):
            in_str = ch
        elif ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
        elif ch == "," and depth == 0:
            out.append(body[start:i])
            ends.append(i)
            start = i + 1
    out.append(body[start:])
    ends.append(len(body))
    return out, ends


def _empty_item_ends(body: str) -> List[int]:
    """Offsets of the stray comma of every EMPTY item in an alter body that
    holds at least one real item: two top-level commas with only whitespace
    or comments between them (a ',,'), a comma before the first item, or a
    comma after the last. A body of only commas is a stage with no body,
    refused as such. A comma after the last item of the rule's LAST stage
    is the one before the terminal ';', which lint_rule.py reports as
    ERR-010; it is refused here too."""
    items, ends = _split_items(body)
    if len(items) < 2 or not any(item.strip() for item in items):
        return []
    out: List[int] = []
    for k, item in enumerate(items):
        if item.strip():
            continue
        out.append(ends[k - 1] if k == len(items) - 1 else ends[k])
    return out


def _empty_item_message(where: str) -> str:
    return (
        f"{where}: an empty item in an alter stage -- a stray comma, with "
        "nothing before it, after it, or between it and the next comma. "
        "What the platform does with it has not been observed, so it is "
        "refused rather than evaluated as if the comma were not there, "
        "which is what this verifier did until 2.18.1 and is a reading the "
        "engine may not share. Delete the stray comma. lint_rule.py reports "
        "the same text as WARN-060, or as ERR-010 when the comma is the one "
        "before the rule's terminal ';'."
    )


def _split_assignments(body: str, line: Optional[int] = None) -> List[str]:
    """Split an alter body into its top-level comma-separated items.

    Raises MalformedRule on an empty item (see _empty_item_ends), naming
    the line of the stray comma when ``line``, the line the body starts
    on, is given. Until 2.18.1 it dropped the empty item without a word,
    so a rule carrying ',,' printed a map byte-identical to the clean
    rule's (reported by the pack-building session, 2026-11-11)."""
    empties = _empty_item_ends(body)
    if empties:
        where = ("an alter stage" if line is None
                 else f"line {line + body.count(chr(10), 0, empties[0])}")
        raise MalformedRule(_empty_item_message(where))
    items, _ends = _split_items(body)
    return [a.strip() for a in items if a.strip()]


# --------------------------------------------------------------------
# A stage with no body
#
# lint_rule.py reports this as ERR-035. The lexer copy here
# (empty_stages) is local, like split_model_blocks below, so the two CLIs
# stay independent; a shared test vector in the suite pins that copy to
# the linter, and any change to one is made to the other. The verifier
# refuses one thing more: an empty filter or alter its own stage reader
# finds where the lexer copy abstains (see empty_stage_findings), so the
# two CLIs can differ next to a line whose reading depends on what a
# backslash means, and only in the direction of the verifier refusing.
#
# An empty stage is not a no-op. Reported by the pack-building session on
# a Huawei NE modelling rule (OBSERVED on its tenant): the pack uploaded
# without error, the rule was never applied, and the platform kept serving
# the version installed before it. This verifier used to evaluate the same
# text as if the empty stage were not there, which is the opposite of what
# the platform did, so it now refuses the rule before evaluating anything.
# --------------------------------------------------------------------


def _xql_spans(text: str, escapes: str = "pairs"):
    r"""Yield ``(kind, start, end, closed)`` for every string literal,
    backtick identifier, line comment and block comment, in ONE walk, so a
    '/*' inside a string or a '//' comment never opens a block comment. A
    /*...*/ regex over the raw text does exactly that, and blanks real code
    up to the next '*/' (upstream CiscoCatalyst_1_3.xif). A string or
    backtick identifier ends at its closing quote or the end of the line;
    an unclosed block comment runs to the end.

    What a backslash does inside a string is not settled by the shipped
    corpus, which needs three readings: "pairs" (it escapes whatever
    follows, so "\\" closes), "quote" (it escapes only the opening quote,
    so \\" is a backslash and an escaped quote) and "none" (it escapes
    nothing, so "\" closes). empty_stages lexes with "pairs" and abstains
    wherever the readings disagree."""
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch in "\"'`":
            j = i + 1
            while j < n and text[j] != ch and text[j] != "\n":
                if (ch != "`" and escapes != "none" and text[j] == "\\"
                        and j + 1 < n and text[j + 1] != "\n"
                        and (escapes == "pairs" or text[j + 1] == ch)):
                    j += 2
                    continue
                j += 1
            closed = j < n and text[j] == ch
            if closed:
                j += 1
            yield ("backtick" if ch == "`" else "string", i, j, closed)
            i = j
            continue
        if text.startswith("//", i):
            j = text.find("\n", i)
            j = n if j < 0 else j
            yield ("line_comment", i, j, True)
            i = j
            continue
        if text.startswith("/*", i):
            j = text.find("*/", i + 2)
            closed = j >= 0
            j = j + 2 if closed else n
            yield ("block_comment", i, j, closed)
            i = j
            continue
        i += 1


def _blank_keeping_newlines(chunk: str) -> str:
    return "".join(c if c == "\n" else " " for c in chunk)


def _blank_block_comments(text: str) -> str:
    """Blank every /* ... */ comment, keeping its newlines. Strings,
    backtick identifiers and line comments pass through untouched."""
    out: List[str] = []
    last = 0
    for kind, start, end, _closed in _xql_spans(text):
        if kind == "block_comment":
            out.append(text[last:start])
            out.append(_blank_keeping_newlines(text[start:end]))
            last = end
    out.append(text[last:])
    return "".join(out)


def _mask_literals_and_comments(text: str, escapes: str = "pairs") -> str:
    """Blank both comment forms and the bodies of string literals and
    backtick identifiers, keeping newlines, columns and the quotes."""
    out: List[str] = []
    last = 0
    for kind, start, end, closed in _xql_spans(text, escapes):
        out.append(text[last:start])
        if kind in ("line_comment", "block_comment"):
            out.append(_blank_keeping_newlines(text[start:end]))
        else:
            body_end = end - 1 if closed else end
            out.append(text[start])
            out.append(_blank_keeping_newlines(text[start + 1:body_end]))
            out.append(text[body_end:end])
        last = end
    out.append(text[last:])
    return "".join(out)


def _lexically_doubtful_lines(text: str) -> set:
    """Lines the three backslash readings mask differently, and lines where
    the default reading leaves a literal unclosed."""
    masks = [_mask_literals_and_comments(text, e).split("\n")
             for e in ("pairs", "quote", "none")]
    doubtful = {i + 1 for i, row in enumerate(zip(*masks))
                if row[0] != row[1] or row[0] != row[2]}
    for kind, start, _end, closed in _xql_spans(text):
        if kind in ("string", "backtick") and not closed:
            doubtful.add(text.count("\n", 0, start) + 1)
    return doubtful


_BLOCK_HEADER_RE = re.compile(
    r"^\s*\[(?:MODEL|RULE|INGEST|CONST)\b[^\]]*\]", re.I
)
_LONE_WORD_RE = re.compile(r"[A-Za-z_]\w*\Z")
# Every processing stage. After a pipe ANY lone word is a stage with no
# body; at the head of a pipeline a lone word is one only when it names a
# stage. Source stages (dataset / datamodel / preset) are left out.
_STAGE_HEADS = frozenset({
    "alter", "arrayexpand", "bin", "call", "comp", "config", "dedup",
    "fields", "filter", "getrole", "iploc", "join", "limit", "replacenull",
    "sort", "tag", "target", "top", "transaction", "union", "view",
    "windowcomp",
})


def empty_stages(rule_text: str) -> List[Tuple[int, str]]:
    """Return ``[(line, what)]`` for every stage with no body and every
    '|' with no stage after it, once strings and comments are blanked.
    ``line`` is 1-based within ``rule_text``. A stage touching a line
    whose lexing depends on what a backslash means is not reported (see
    _xql_spans): a misread literal can expose a '|' or ';' that is really
    inside it, and a refusal of valid XQL is the expensive direction."""
    lines = _mask_literals_and_comments(rule_text).split("\n")
    segs: List[tuple] = []
    seg: Dict[str, Any] = {"intro": "start", "open": 1, "first": None, "chars": []}

    def close(end: str, end_line: int) -> None:
        segs.append((seg["intro"], seg["open"], seg["first"] or seg["open"],
                     "".join(seg["chars"]).split(), end, end_line))
        seg.update(intro="pipe" if end == "|" else "start",
                   open=end_line, first=None, chars=[])

    depth = 0
    for i, raw in enumerate(lines):
        ln = i + 1
        hdr = _BLOCK_HEADER_RE.match(raw)
        if hdr:
            close("header", ln)
            depth = 0
            raw = " " * hdr.end() + raw[hdr.end():]
        for ch in raw:
            if ch in "([":
                depth += 1
            elif ch in ")]":
                depth = max(0, depth - 1)
            elif depth == 0 and ch in "|;":
                close(ch, ln)
                continue
            if seg["first"] is None and not ch.isspace():
                seg["first"] = ln
            seg["chars"].append(ch)
        seg["chars"].append(" ")
    close("eof", len(lines))

    doubtful: Optional[set] = None
    found: List[Tuple[int, str]] = []
    for intro, open_line, line_no, words, end, end_line in segs:
        if end not in ("|", ";"):
            continue
        if not words or (len(words) == 1 and _LONE_WORD_RE.match(words[0])):
            if doubtful is None:
                doubtful = _lexically_doubtful_lines(rule_text)
            if any(ln in doubtful for ln in range(open_line, end_line + 1)):
                continue
        if intro == "pipe" and not words:
            found.append((line_no, "a '|' with no stage after it"))
            continue
        if len(words) != 1 or not _LONE_WORD_RE.match(words[0]):
            continue
        word = words[0].lower()
        if intro == "start" and word not in _STAGE_HEADS:
            continue
        found.append((line_no, f"the '{word}' stage has no body"))
    return found


def _bodiless(kind: str, body: str) -> bool:
    """True when a filter, alter or config body, as _read_stages cut it,
    holds nothing to evaluate. Text before the first stage is never a
    stage, so it is never bodiless."""
    if kind == "head":
        return False
    if kind in ("filter", "config"):
        return not body.strip()
    return not any(item.strip() for item in _split_items(body)[0])


def empty_stage_findings(rule_text: str) -> List[Tuple[int, str]]:
    """Every empty stage this verifier refuses, as ``[(line, what)]``.

    Two readings, and they are not the same set. empty_stages() is the
    lexer copy of lint_rule.py's ERR-035 and abstains on a stage touching
    a line the three backslash readings mask differently. The verifier's
    own stage reader (_read_stages) does not abstain: a filter or alter it
    reads with nothing in it is refused here too, up front and with its
    line, whether or not the sample has a record that would reach it. So
    next to such a line the linter can be silent where this refuses.

    REASONED, and measured on no counter-example: that reader does not
    turn a valid body into an empty one. A body holds at least one literal
    or name, which no comment strip removes, and a literal misread so that
    it opens a block comment swallows the stage keyword after it along
    with the body, so the stage is never seen and the rule fails later as
    an unsupported construct instead."""
    found = empty_stages(rule_text)
    named = {ln for ln, _what in found}
    for kind, body, line in _read_stages(rule_text):
        if line not in named and _bodiless(kind, body):
            found.append((line, f"the '{kind}' stage has no body"))
    return sorted(found)


def empty_item_findings(rule_text: str) -> List[int]:
    """1-based lines, within ``rule_text``, of every empty item of an alter
    stage (see _empty_item_ends), each named on the line of its stray
    comma."""
    found: List[int] = []
    for kind, body, line in _read_stages(rule_text):
        if kind != "alter":
            continue
        for end in _empty_item_ends(body):
            found.append(line + body.count("\n", 0, end))
    return found


def _refuse_empty_stages(rule_text: str, line_offset: int = 0) -> None:
    """Raise MalformedRule when the rule has a stage with no body (see
    empty_stage_findings), or an empty item in an alter stage (see
    empty_item_findings). Called before any record is evaluated."""
    found = empty_stage_findings(rule_text)
    if not found:
        items = empty_item_findings(rule_text)
        if items:
            where = ", ".join(str(ln + line_offset) for ln in items)
            raise MalformedRule(_empty_item_message(
                ("line " if len(items) == 1 else "lines ") + where))
        return
    where = "; ".join(f"line {ln + line_offset}: {what}" for ln, what in found)
    raise MalformedRule(
        f"{where}. An empty stage was observed to upload without error "
        "while the rule was never applied and the platform kept serving "
        "the version installed before it, so it is refused rather than "
        "evaluated as a no-op. Delete the empty stage or restore its "
        "assignment. lint_rule.py reports the same defect as ERR-035, "
        "except on a stage next to a line whose reading depends on what a "
        "backslash inside a literal means, where it abstains and this "
        "verifier does not."
    )


_MODEL_HEADER_RE = re.compile(r"\s*\[MODEL:[^\]]*\]")


def _read_stages(rule_text: str) -> List[Tuple[str, str, int]]:
    """Return [(stage_kind, body, line)] for filter / alter / config
    stages as this verifier reads them, refusing nothing. ``line`` is the
    1-based line of the stage keyword within ``rule_text``; the body runs
    to the line before the next stage keyword. Any other text before the
    first stage comes back as a ``("head", text, line)`` entry, so that
    _stage_plan can refuse it: a head line used to be dropped without a
    word, which is how a ``config case_sensitive = true`` that upstream
    rules carry was silently ignored.

    Block comments are blanked first by the string-aware walk, keeping
    newlines, so a block comment inside a body reads as a comment rather
    than as an assignment this parser cannot read. The MODEL header is
    blanked up to its closing ']' rather than dropped, so line numbers
    stay those of the rule text, and anything written after the ']' on
    the same line is read like any other line: a stage, a config line,
    or head text that _stage_plan refuses. It used to be blanked with the
    header, so a config line written there was ignored without a word."""
    rule_text = _blank_block_comments(rule_text)
    lines: List[str] = []
    for ln in rule_text.splitlines():
        ln = _strip_comment(ln)
        hdr = _MODEL_HEADER_RE.match(ln)
        if hdr:
            ln = " " * hdr.end() + ln[hdr.end():]
        elif re.match(r"\s*\[MODEL:", ln):
            ln = ""
        lines.append(ln)
    # Tokenise into stages by the stage keywords at statement start.
    stages: List[Tuple[str, str, int]] = []
    cur_kind: Optional[str] = None
    cur_body: List[str] = []
    cur_line = 0
    stage_re = re.compile(r"^\s*\|?\s*(filter|alter)\b(.*)$")
    # `config` is a stage only when an option follows it, so a column
    # named config at the start of an assignment line is not one.
    config_re = re.compile(r"^\s*\|?\s*(config)\s+([A-Za-z_]\w*\s*=.*)$")
    for idx, ln in enumerate(lines, 1):
        m = stage_re.match(ln) or config_re.match(ln)
        if m and _at_depth_zero(stages, cur_body):
            if cur_kind is not None:
                stages.append((cur_kind, "\n".join(cur_body), cur_line))
            cur_kind = m.group(1)
            cur_body = [m.group(2)]
            cur_line = idx
        else:
            if cur_kind is not None:
                cur_body.append(ln)
            elif ln.strip():
                stages.append(("head", ln.strip(), idx))
    if cur_kind is not None:
        stages.append((cur_kind, "\n".join(cur_body), cur_line))
    # Strip a trailing ';' from the last stage body.
    if stages:
        k, b, n = stages[-1]
        stages[-1] = (k, b.rstrip().rstrip(";"), n)
    return stages


_CONFIG_CASE_RE = re.compile(r"case_sensitive\s*=\s*(true|false)\s*\Z", re.I)


def _stage_plan(
    rule_text: str, line_offset: int = 0
) -> Tuple[List[Tuple[str, str]], bool]:
    """Return ``([(stage_kind, body)], case_sensitive)`` for the filter and
    alter stages, having read the rule's head.

    ``config case_sensitive = true`` (or ``false``) before the first
    filter or alter is honoured as switching off every fold for the whole
    rule, which is REASONED and not run on a tenant (see the module
    docstring); upstream carries the line per pipeline, and a second
    pipeline's config is refused below. Everything else outside a filter or alter is refused as an
    unsupported construct, naming its line: any other config option,
    config after the first stage, and any other text before the first
    stage. Evaluating such a rule as though the line were not there would
    print a map the engine does not produce."""
    plan: List[Tuple[str, str]] = []
    case_sensitive = False
    for kind, body, line in _read_stages(rule_text):
        where = f"line {line + line_offset}"
        if kind == "head":
            raise UnsupportedConstruct(
                f"{where}: {body[:60]!r} before the first filter or alter "
                "stage is not evaluated"
            )
        if kind == "config":
            if plan:
                raise UnsupportedConstruct(
                    f"{where}: config after the first filter or alter stage"
                )
            opt = body.strip().rstrip(";").strip()
            m = _CONFIG_CASE_RE.match(opt)
            if not m:
                raise UnsupportedConstruct(
                    f"{where}: config option {opt[:60]!r}; only "
                    "case_sensitive = true / false is modelled"
                )
            case_sensitive = m.group(1).lower() == "true"
            continue
        plan.append((kind, body))
    return plan, case_sensitive


def _parse_stages(rule_text: str) -> List[Tuple[str, str]]:
    """Return [(stage_kind, body)] for filter / alter stages.

    Raises MalformedRule for a stage with no body (see
    empty_stage_findings), before anything is evaluated, and
    UnsupportedConstruct for anything _stage_plan refuses."""
    _refuse_empty_stages(rule_text)
    return _stage_plan(rule_text)[0]


def _at_depth_zero(stages, cur_body) -> bool:
    """A stage keyword only starts a new stage when not inside an open
    paren of the current body."""
    text = "\n".join(cur_body)
    depth = 0
    in_str = None
    for i, ch in enumerate(text):
        if in_str:
            if ch == in_str and text[i - 1] != "\\":
                in_str = None
            continue
        if ch in ('"', "'"):
            in_str = ch
        elif ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
    return depth == 0


def evaluate_rule(rule_text: str, record: Any) -> Optional[Dict[str, Any]]:
    """Run the rule over one record. Returns the xdm.* map, or None if a
    filter dropped the record."""
    env: Dict[str, Any] = {}
    if isinstance(record, dict):
        # A structured (JSON) source: bind every top-level key as a column
        # and present _raw_log as the record's JSON text, the way Cortex
        # does for a JSON-bodied dataset.
        for k, v in record.items():
            env[k] = v
        # An explicit _raw_log column wins. A syslog sample is most
        # naturally handed over as {"_raw_log": "<190>Jun 10 ..."}, and
        # overwriting that with the record's JSON text would silently
        # change the subject of every regex: ^-anchored patterns stop
        # matching and captures pick up trailing JSON syntax. Only
        # synthesise _raw_log when the record does not carry one.
        if "_raw_log" not in record:
            env["_raw_log"] = json.dumps(record)
    elif isinstance(record, str):
        # A raw-text source (for example a syslog line): _raw_log is the
        # literal text, byte for byte, so regextract anchors such as
        # ^<\d{1,3}> behave exactly as they do on a tenant. Feed these as a
        # JSONL sample where each line is a JSON string.
        env["_raw_log"] = record
    else:
        env["_raw_log"] = json.dumps(record)
    xdm: Dict[str, Any] = {}

    _refuse_empty_stages(rule_text)
    stages, case_sensitive = _stage_plan(rule_text)
    for kind, body in stages:
        if kind == "filter":
            pred = body.strip()
            if not pred:
                # Unreachable: _refuse_empty_stages has already refused
                # every body _bodiless() calls empty, with its line. Kept
                # so that an empty filter can never again be skipped,
                # which is the no-op reading the platform does not share.
                raise MalformedRule("a 'filter' stage has no body")
            if not _truthy(Evaluator(env, case_sensitive).eval(parse_expr(pred))):
                return None
            continue
        # alter: evaluate all RHS against the pre-stage env (parallel
        # semantics), then commit.
        updates: List[Tuple[str, Any]] = []
        items = _split_assignments(body)
        if not items:
            # Unreachable for the same reason as the empty filter above.
            raise MalformedRule("an 'alter' stage has no body")
        for item in items:
            mm = re.match(r"\s*(xdm\.[\w.]+|_[A-Za-z]\w*|[A-Za-z]\w*)\s*=(?!=)(.*)$", item, re.DOTALL)
            if not mm:
                raise UnsupportedConstruct(f"cannot parse assignment: {item.strip()[:60]!r}")
            lhs = mm.group(1)
            rhs = mm.group(2).strip()
            value = Evaluator(env, case_sensitive).eval(parse_expr(rhs))
            updates.append((lhs, value))
        for lhs, value in updates:
            if lhs.startswith("xdm."):
                xdm[lhs] = value
            else:
                env[lhs] = value
    return xdm


def _load_records(text: str) -> List[Any]:
    text = text.strip()
    if not text:
        return []
    try:
        parsed = json.loads(text)
        return parsed if isinstance(parsed, list) else [parsed]
    except json.JSONDecodeError:
        records = []
        for ln in text.splitlines():
            ln = ln.strip()
            if ln:
                records.append(json.loads(ln))
        return records


def _normalise(v: Any) -> Any:
    """Compare-friendly form: stringify scalars, recurse arrays."""
    if isinstance(v, list):
        return [_normalise(x) for x in v]
    if isinstance(v, bool) or v is None:
        return v
    if isinstance(v, (int, float)):
        return _to_str(v)
    return v


# Synthetic relay headers, of the shapes an intermediate syslog relay
# prepends: its own priority, timestamp, hostname and tag. Deliberately
# unlike anything a payload token would match, so a token-anchored
# extraction is unaffected and a positional one shifts. One per header
# form, because a capture can survive one form and not the other: until
# 2.18.1 only the BSD form was exercised (reported by the pack-building
# session, 2026-11-11), so a capture keyed on an RFC 5424 header was
# never tested against a relay that writes one.
_RELAY_PREFIXES: Tuple[Tuple[str, str], ...] = (
    ("rfc3164", "<13>Jan  1 00:00:00 relay-host relayd[1]: "),
    ("rfc5424", "<13>1 2026-01-01T00:00:00Z relay-host relayd 1 - - "),
)
# The BSD form, kept under its old name for callers of prepend_relay().
_RELAY_PREFIX = _RELAY_PREFIXES[0][1]

# The BSD form is MANDATORY: a difference behind it, or no record modelled
# in it, exits 1, as in 2.18.0. The RFC 5424 form is ADVISORY in 2.18.1: it
# is computed and reported under its own key and never changes the exit
# code, for the reason _ADVISORY_NOTE gives.
_MANDATORY_FORM = "rfc3164"
_ADVISORY_FORM = "rfc5424"
_ADVISORY_NOTE = (
    "ADVISORY: the RFC 5424 relay form does not change the exit code. "
    "Stage 0 as references/syslog-envelope.md writes it in 2.18.1, which "
    "is 2.18.0's design with the T3 fix, reads the host of the FIRST RFC "
    "5424 header in the line, and on an RFC 5424 origin its priority too, "
    "so behind a relay that prepends one, Z-stamped or offset-stamped, it "
    "reads the relay's host and, on an RFC 5424 origin, the relay's "
    "priority. Every rule built on it differs here, and so does every "
    "field the rule derives from that host or priority. An anchored "
    "Stage 0 redesign is deferred to 2.18.2, pending a tenant probe. Read "
    "a difference in a field the rule does not derive from Stage 0 as you "
    "would a mandatory one."
)

# The catch-all classification sentinel. A field that falls back to it is
# populated but carries no information, so coverage counts it separately.
_CATCHALL_SENTINEL = "GOCORTEX_UNMODELLED"

# The pseudo-field of the --prepend-check entry that says no record was
# modelled in the mandatory comparison.
_UNMODELLED_FIELD = "(no record modelled, direct or behind the BSD relay)"


def _carries_sentinel(val: Any) -> bool:
    return isinstance(val, str) and _CATCHALL_SENTINEL in val


def _modelled(res: Optional[Dict[str, Any]]) -> bool:
    """True when a record was kept and no field of it fell back to the
    catch-all sentinel, the same test coverage() counts as 'sentinel'."""
    return res is not None and not any(
        _carries_sentinel(v) for v in res.values())


def prepend_relay(record: Any, prefix: str = _RELAY_PREFIX) -> Any:
    """Return ``record`` as it would arrive behind a relay that prepends
    ``prefix``, its own syslog header. Only the raw text changes."""
    if isinstance(record, str):
        return prefix + record
    if isinstance(record, dict) and isinstance(record.get("_raw_log"), str):
        out = dict(record)
        out["_raw_log"] = prefix + record["_raw_log"]
        return out
    return record


def _compare(i: int, form: str, direct, res) -> List[Dict[str, Any]]:
    if direct is None and res is None:
        return []
    if direct is None or res is None:
        return [{"record": i, "form": form,
                 "field": "(record dropped by filter)",
                 "direct": "kept" if direct is not None else "dropped",
                 "relayed": "kept" if res is not None else "dropped"}]
    out = []
    for key in sorted(set(direct) | set(res)):
        a, b = direct.get(key), res.get(key)
        if a != b:
            out.append({"record": i, "form": form, "field": key,
                        "direct": a, "relayed": b})
    return out


def prepend_check_forms(
    rule_text: str, records: List[Any]
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Evaluate the rule against each record as supplied and behind each
    relay header form in _RELAY_PREFIXES, and return ``(mandatory,
    advisory)``: every field whose value differs from the direct one,
    behind the BSD form and behind the RFC 5424 form. Each entry names its
    form under ``form``.

    Syslog reaches Cortex both direct off the device and behind a relay
    that prepends its own header, and one rule has to model both. That is
    a property of the rule which can be tested rather than reviewed: if
    any mapped field changes when the header is added, the extraction is
    anchored on position rather than on the payload's own tokens.

    Equal output proves that only where something was modelled. When at
    least one record was compared and none is modelled in the mandatory
    comparison -- every one dropped by the filter or carrying the
    catch-all sentinel in some field, direct and behind the BSD relay --
    the two agree because nothing was classified, so one entry under the
    pseudo-field _UNMODELLED_FIELD says so in ``mandatory``, and a caller
    treating any mandatory entry as a failure fails. Until 2.18.1 that
    case came back empty, which reads as a pass (reported by the
    pack-building session, 2026-11-11). A field that is null in every form
    is not caught by this; --coverage reports it. A record with no raw
    text to prepend to is not compared."""
    prefixes = dict(_RELAY_PREFIXES)
    mandatory: List[Dict[str, Any]] = []
    advisory: List[Dict[str, Any]] = []
    compared = 0
    modelled_any = False
    errored = False
    for i, rec in enumerate(records):
        bsd = prepend_relay(rec, prefixes[_MANDATORY_FORM])
        if bsd is rec:
            continue  # nothing to prepend to
        compared += 1
        try:
            direct = evaluate_rule(rule_text, rec)
            behind_bsd = evaluate_rule(rule_text, bsd)
        except UnsupportedConstruct as exc:
            errored = True
            mandatory.append(
                {"record": i, "form": None, "field": None, "direct": None,
                 "relayed": None, "error": str(exc)}
            )
            continue
        modelled_any = modelled_any or _modelled(direct) or _modelled(behind_bsd)
        mandatory += _compare(i, _MANDATORY_FORM, direct, behind_bsd)
        # The advisory form in its own try, after the mandatory comparison:
        # a construct that fails only on the RFC 5424-relayed text is an
        # advisory finding, and neither fails the run nor skips the BSD
        # comparison (split review, F2).
        try:
            behind_5424 = evaluate_rule(
                rule_text, prepend_relay(rec, prefixes[_ADVISORY_FORM]))
        except UnsupportedConstruct as exc:
            advisory.append(
                {"record": i, "form": _ADVISORY_FORM, "field": None,
                 "direct": None, "relayed": None, "error": str(exc)}
            )
            continue
        advisory += _compare(i, _ADVISORY_FORM, direct, behind_5424)
    if compared and not modelled_any and not errored:
        mandatory.append(
            {"record": None, "form": _MANDATORY_FORM, "field": _UNMODELLED_FIELD,
             "direct": "not modelled", "relayed": "not modelled",
             "records": compared}
        )
    return mandatory, advisory


def prepend_check(
    rule_text: str, records: List[Any]
) -> List[Dict[str, Any]]:
    """The MANDATORY comparison of prepend_check_forms: behind the BSD
    relay header, with the no-record-modelled verdict. Any entry is a
    failure."""
    return prepend_check_forms(rule_text, records)[0]


def prepend_check_advisory(
    rule_text: str, records: List[Any]
) -> List[Dict[str, Any]]:
    """The ADVISORY comparison of prepend_check_forms: behind the RFC 5424
    relay header. Reported, never a failure (see _ADVISORY_NOTE)."""
    return prepend_check_forms(rule_text, records)[1]


def _advisory_payload(advisory: List[Dict[str, Any]]) -> Dict[str, Any]:
    return {"form": _ADVISORY_FORM,
            "relay_header": dict(_RELAY_PREFIXES)[_ADVISORY_FORM],
            "differences": advisory,
            "changes_exit_code": False,
            "note": _ADVISORY_NOTE}


def _format_diff_lines(diffs: List[Dict[str, Any]], limit: int) -> List[str]:
    lines = []
    for d in diffs[:limit]:
        if d.get("error"):
            lines.append(f"record {d['record']}: unsupported construct: {d['error']}")
            continue
        lines.append(
            f"record {d['record']}  [{d['form']}]  {d['field']}\n"
            f"    direct  = {d['direct']!r}\n"
            f"    relayed = {d['relayed']!r}"
        )
    if len(diffs) > limit:
        lines.append(f"... and {len(diffs) - limit} more")
    return lines


def _format_prepend_check(diffs: List[Dict[str, Any]], n: int,
                          advisory: Optional[List[Dict[str, Any]]] = None) -> str:
    prefixes = dict(_RELAY_PREFIXES)
    unmodelled = [d for d in diffs if d.get("field") == _UNMODELLED_FIELD]
    rest = [d for d in diffs if d.get("field") != _UNMODELLED_FIELD]
    lines = [
        f"--- prepend check: {n} records, direct against the {_MANDATORY_FORM} "
        f"relay header {prefixes[_MANDATORY_FORM]!r} (MANDATORY) ---",
        ("output identical" if not rest else f"{len(rest)} difference(s)"),
    ]
    if unmodelled:
        lines += ["", "No record was modelled, direct or behind the BSD relay."] + textwrap.wrap(
            f"Every one of the {unmodelled[0]['records']} record(s) "
            "compared was dropped by the filter or carried the catch-all "
            f"sentinel {_CATCHALL_SENTINEL} in some field, direct and behind "
            "the BSD relay header. The rule classified none of them, so the "
            "comparison cannot show that its classification survives a "
            "relay; any field it did extract was compared. Fix the "
            "classification first, against a sample the rule classifies. A "
            "field that is null in every form is not caught here: "
            "--coverage reports it.", 72)
    if rest:
        lines += [
            "",
            "The rule does not model both arrival forms.",
        ] + textwrap.wrap(
            "A field below changes when a relay header is prepended, so its "
            "extraction depends on position rather than on the payload's own "
            "token.", 72) + [""] + _format_diff_lines(rest, 40)
    if advisory is not None:
        lines += [
            "",
            f"--- prepend check, ADVISORY: the {_ADVISORY_FORM} relay header "
            f"{prefixes[_ADVISORY_FORM]!r} ---",
            ("output identical" if not advisory
             else f"{len(advisory)} difference(s), which do not change the exit code"),
        ] + textwrap.wrap(_ADVISORY_NOTE, 72)
        if advisory:
            lines += [""] + _format_diff_lines(advisory, 20)
    return "\n".join(lines) + "\n"


# A rule file routinely holds several [MODEL: ...] blocks, one per
# dataset. The evaluator models a single rule, so a multi-block file is
# split and each block evaluated on its own. Kept local rather than
# imported from lint_rule.py so the two CLIs stay independent.
# Anchor on the header LINE. `\s*` would also swallow the preceding
# newline(s), so a block with a blank line before it -- the normal way to
# format a multi-block rule -- would start on that blank line and its
# dataset name would parse as None. Horizontal whitespace only.
_MODEL_BLOCK_RE = re.compile(r"^[ \t]*\[MODEL:", re.MULTILINE)
_DATASET_RE = re.compile(r'\s*\[MODEL:\s*dataset\s*=\s*"?(\w+)')


# --------------------------------------------------------------------
# --observer: the observer law at runtime (references/hard-rules.md)
# --------------------------------------------------------------------
#
# ERR-037 is static, so it cannot see a payload token that names the
# device itself, a relay substituted at runtime, or whether a declared gate
# is honest. This counts what it cannot: per xdm.event.original_event_type,
# the records where an XTI-matched value equals the rule's own
# xdm.observer.name or a syslog header HOSTNAME of the raw line, outside
# the classes the header declares in its OBSERVER AS PARTY section. It is
# a report, never a verdict, and never changes the exit code: a value can
# equal the device's name on a record where the law allows it.

# The fifteen, kept local so this CLI stays independent of the others;
# tests/test_verify_rule.py pins this copy against scripts/_xti.py.
_XTI_FIELDS = (
    "xdm.source.ipv4", "xdm.source.ipv6", "xdm.target.ipv4", "xdm.target.ipv6",
    "xdm.intermediate.ipv4", "xdm.intermediate.ipv6",
    "xdm.target.host.ipv4_addresses",
    "xdm.source.host.fqdn", "xdm.target.host.fqdn", "xdm.intermediate.host.fqdn",
    "xdm.network.dns.dns_question.name",
    "xdm.target.file.sha256", "xdm.target.file.md5",
    "xdm.target.process.executable.sha256", "xdm.target.process.executable.md5",
)

# A relay whose HOSTNAME is an address, the shape the static check cannot
# see: behind it, any rule that derives a party from the envelope host
# puts the relay's address in an XTI field. The --prepend-check relay is
# named, so it could not show this.
_OBSERVER_RELAY_PREFIX = "<190>Jan 11 00:00:05 198.51.100.77 relayd[1]: "

_HDR_PRI = re.compile(r"<[0-9]+>")
_HDR_CLOCK = re.compile(r"^[0-9]{1,2}:[0-9]{2}:[0-9]{2}")
_DECLARED_ROW = re.compile(
    r"^\s*//\s+(xdm\.[\w.]+)\s+--\s+gate\s+\S+?;\s*class\s+([^;]+);")
# The header headings, kept local so this CLI stays independent; a test
# pins this copy and the section walk below against lint_rule.py's, so the
# two tools read one header the same way. A section runs from its heading,
# across any prose, to the next of these or the end of the comment run.
_HEADER_HEADING_RE = re.compile(
    r"^(?:OBSERVER AS PARTY|NAMED PARTIES|NOTES|NOT MAPPED|TODO / NOT MAPPED|"
    r"REVIEW UNMODELLED|RAISE SKILL ISSUES|ALERT / EVENT FIELD MAPPING|"
    r"SOURCE FIELD MAPPING|EVENT FIELD MAPPING|FIELD MAPPING|MAPPED)\b")


def envelope_hosts(raw: Any) -> List[str]:
    """Every syslog header HOSTNAME in a raw line, read naively by token
    after each <PRI>: RFC 5424 ``VERSION TIMESTAMP HOST``, or RFC 3164
    ``Mmm dd hh:mm:ss HOST`` with an optional fraction and year. A relay's
    header counts; it is observer identity too."""
    if not isinstance(raw, str):
        return []
    out: List[str] = []
    for m in _HDR_PRI.finditer(raw):
        toks = raw[m.end():].split()
        host = None
        if len(toks) >= 3 and toks[0].isdigit() and "-" in toks[1]:
            host = toks[2]
        elif len(toks) >= 4 and toks[0].isalpha() and len(toks[0]) == 3 \
                and toks[1].isdigit() and _HDR_CLOCK.match(toks[2]):
            host = toks[3]
            if host.isdigit() and len(host) == 4 and len(toks) >= 5:
                host = toks[4]
        if host and host != "-":
            out.append(host)
    return out


def declared_observer_classes(rule_text: str) -> Dict[str, set]:
    """``{xti field: {class, ...}}`` from the header's OBSERVER AS PARTY
    rows, ``//   <field> -- gate <temp>; class <class>; role <role>``. The
    class is compared exactly, case-folded, with the record's
    xdm.event.type and xdm.event.original_event_type, so it must be the
    value the rule assigns, not a description of it."""
    out: Dict[str, set] = {}
    inside = False
    for line in rule_text.splitlines():
        stripped = line.lstrip()
        if not stripped.startswith("//"):
            inside = False
            continue
        known = _HEADER_HEADING_RE.match(stripped[2:].strip())
        if known:
            inside = known.group(0) == "OBSERVER AS PARTY"
            continue
        m = _DECLARED_ROW.match(line)
        if inside and m and m.group(1) in _XTI_FIELDS \
                and not re.search(r"<[^<>]+>", line):
            out.setdefault(m.group(1), set()).add(m.group(2).strip().lower())
    return out


def _xti_values(res: Dict[str, Any], field: str) -> List[str]:
    val = res.get(field)
    vals = val if isinstance(val, list) else [val]
    return [str(v).strip().lower() for v in vals if v not in (None, "")]


def observer_check(rule_text: str, records: List[Any],
                   header: Optional[str] = None) -> Dict[str, Any]:
    """The --observer report: hits per original_event_type and field, as
    supplied and behind a relay whose HOSTNAME is an address. ``header``,
    when given, is the text whose OBSERVER AS PARTY rows the block
    declares (block_headers), in place of the block's own text."""
    declared = declared_observer_classes(rule_text if header is None else header)
    counts: Dict[Tuple[str, str, str, str], int] = {}
    checked = 0
    for form, prefix in (("direct", ""), ("address-named relay", _OBSERVER_RELAY_PREFIX)):
        for rec in records:
            shaped = prepend_relay(rec, prefix) if prefix else rec
            res = evaluate_rule(rule_text, shaped)
            if res is None:
                continue
            if form == "direct":
                checked += 1
            raw = shaped if isinstance(shaped, str) else (
                shaped.get("_raw_log") if isinstance(shaped, dict) else None)
            witnesses = {}
            name = res.get("xdm.observer.name")
            if name not in (None, ""):
                witnesses[str(name).strip().lower()] = "xdm.observer.name"
            for host in envelope_hosts(raw):
                witnesses.setdefault(host.lower(), "envelope host")
            if not witnesses:
                continue
            classes = {str(res.get(k) or "").strip().lower()
                       for k in ("xdm.event.type", "xdm.event.original_event_type")}
            event = str(res.get("xdm.event.original_event_type") or "(none)")
            for field in _XTI_FIELDS:
                for v in _xti_values(res, field):
                    if v not in witnesses:
                        continue
                    state = ("declared" if declared.get(field, set()) & classes
                             else "outside the declared classes")
                    key = (form, event, field, witnesses[v] + "|" + state)
                    counts[key] = counts.get(key, 0) + 1
    hits = []
    for (form, event, field, kind), n in sorted(counts.items()):
        witness, state = kind.split("|")
        hits.append({"form": form, "original_event_type": event, "field": field,
                     "equals": witness, "state": state, "records": n})
    return {"records_checked": checked, "declared": {k: sorted(v) for k, v in declared.items()},
            "hits": hits}


def _format_observer_check(rep: Dict[str, Any]) -> str:
    lines = [f"--- observer check (report-only): {rep['records_checked']} records ---"]
    outside = [h for h in rep["hits"] if h["state"] != "declared"]
    if not rep["hits"]:
        lines.append("no XTI-matched value equals the observer's name or a header host")
    for h in rep["hits"]:
        tag = "[CHECK]" if h["state"] != "declared" else "[declared]"
        lines.append(
            f"{tag} {h['form']}: {h['original_event_type']} {h['field']} equals "
            f"{h['equals']} on {h['records']} record(s), {h['state']}")
    if outside:
        lines.append(
            "Read each [CHECK] against the observer law in "
            "references/hard-rules.md: the device is a party only as the "
            "source of a connection it initiates or as its own interface on "
            "a flow or tunnel record, each gated and declared, or as a "
            "resident agent's host on a host-scoped record, declared.")
    return "\n".join(lines) + "\n"


def split_model_blocks(source: str) -> List[Dict[str, Any]]:
    """Return ``[{dataset, line_offset, text}]``, one entry per MODEL
    block. ``line_offset`` is the number of file lines before the block,
    so a line inside ``text`` plus it is a line of the file."""
    starts = [m.start() for m in _MODEL_BLOCK_RE.finditer(source)]
    if len(starts) <= 1:
        header = source[starts[0]:].splitlines()[0] if starts else ""
        m = _DATASET_RE.match(header)
        return [{"dataset": m.group(1) if m else None, "line_offset": 0,
                 "text": source}]
    bounds = starts + [len(source)]
    out = []
    for i, begin in enumerate(starts):
        text = source[begin:bounds[i + 1]]
        lines = text.splitlines()
        m = _DATASET_RE.match(lines[0]) if lines else None
        out.append({"dataset": m.group(1) if m else None,
                    "line_offset": source[:begin].count("\n"),
                    "text": text})
    return out


_COMMENT_LINE_RE = re.compile(r"^\s*//")


def block_headers(source: str, blocks: List[Dict[str, Any]]) -> List[str]:
    """The header text each block declares from, as the linter reads it: the
    file's text before its first block, which every block reads, then the
    comment run immediately above the block's own [MODEL:] line, which the
    splitter leaves at the end of the previous block, then the block's text
    without the run that heads the NEXT block."""
    starts = [source.find(b["text"]) for b in blocks]
    preamble = source[:starts[0]] if starts else ""
    texts = [b["text"].splitlines() for b in blocks]
    heads: List[List[str]] = [[] for _ in blocks]
    for i in range(len(blocks) - 1):
        lines = texts[i]
        end = len(lines)
        while end and not lines[end - 1].strip():
            end -= 1
        start = end
        while start and (_COMMENT_LINE_RE.match(lines[start - 1])
                         or not lines[start - 1].strip()):
            start -= 1
        while start < end and not lines[start].strip():
            start += 1
        if start < end:
            heads[i + 1] = lines[start:]
            texts[i] = lines[:start]
    return ["\n".join([preamble, ""] + heads[i] + [""] + texts[i])
            for i in range(len(blocks))]


def coverage(results: List[Optional[Dict[str, Any]]]) -> Dict[str, Any]:
    """Per-field population across the evaluated records.

    A match count is not evidence that a capture works. A field has three
    failure states that all read as populated:

      * the empty string -- a pattern matched but captured nothing;
      * the catch-all sentinel -- an extraction failed and the field fell
        back to GOCORTEX_UNMODELLED, which IS a value, so a population
        count reports it as healthy;
      * a genuine value.

    Counting only null against non-null therefore misses two of the three.
    This reports all three per field so the failure is visible."""
    mapped = [r for r in results if r is not None]
    fields: Dict[str, Dict[str, int]] = {}
    for res in mapped:
        for key, val in res.items():
            slot = fields.setdefault(
                key, {"populated": 0, "empty": 0, "sentinel": 0}
            )
            if val is None:
                continue
            slot["populated"] += 1
            if isinstance(val, str) and val.strip() == "":
                slot["empty"] += 1
            elif isinstance(val, str) and _CATCHALL_SENTINEL in val:
                slot["sentinel"] += 1
    return {
        "records": len(results),
        "mapped": len(mapped),
        "dropped_by_filter": len(results) - len(mapped),
        "fields": fields,
    }


def _format_coverage(cov: Dict[str, Any]) -> str:
    lines = [
        "--- coverage: {mapped} of {records} records mapped, "
        "{dropped_by_filter} dropped by filter ---".format(**cov)
    ]
    mapped = cov["mapped"] or 1
    width = max([len(k) for k in cov["fields"]] + [5])
    for key in sorted(cov["fields"]):
        slot = cov["fields"][key]
        pop, empty = slot["populated"], slot["empty"]
        sent = slot.get("sentinel", 0)
        note = ""
        if pop and empty == pop:
            # Complete and useless: the field satisfies every mandatory-set
            # and population check while carrying nothing. The usual cause
            # is padding a field that could have been DERIVED from one
            # already mapped, so point at that rather than reporting a
            # statistic.
            note = (
                "  [DEFECT] populated on every record and empty on every "
                "record -- if the value can be derived from another mapped "
                "field, derive it"
            )
        elif pop and sent == pop:
            note = "  [DEFECT] every value is the catch-all sentinel"
        elif pop and empty > pop / 2:
            note = "  [WARN] most values are the empty string"
        elif pop and sent > pop / 2:
            note = "  [WARN] most values are the catch-all sentinel"
        elif pop and sent:
            note = "  [WARN] some values fell back to the sentinel"
        elif pop == 0:
            # A field mapped in the rule and populated on no record means
            # the capture never fired. That is usually a pattern that
            # matches nothing -- and a pattern that matches nothing
            # returns a clean zero, indistinguishable from a sample set
            # that genuinely lacks the event. Point at the pattern.
            note = (
                "  [WARN] never populated -- read the pattern that feeds it "
                "before concluding the samples lack the event"
            )
        lines.append(
            f"{key:<{width}}  {pop:>5}/{mapped:<5} populated"
            f"  {empty:>5} empty  {sent:>5} sentinel{note}"
        )
    return "\n".join(lines) + "\n"


def _run_one_block(
    rule_text: str, records: List[Any], args: Any, name: str,
    line_offset: int = 0, noted: Optional[List[str]] = None,
    header: Optional[str] = None,
) -> int:
    """Evaluate one MODEL block and emit its section of the report. When
    the block's "nothing modelled" verdict is moved to a note, its name is
    appended to ``noted``, so main can fail a file in which no block
    models the sample at all."""
    try:
        # Up front, so a malformed rule is refused even when the sample
        # has no record to evaluate, and with file line numbers.
        _refuse_empty_stages(rule_text, line_offset)
        _stage_plan(rule_text, line_offset)
        results = [evaluate_rule(rule_text, rec) for rec in records]
    except MalformedRule as exc:
        sys.stderr.write(f"error [{name}]: malformed rule: {exc}\n")
        return 1
    except UnsupportedConstruct as exc:
        sys.stderr.write(f"error [{name}]: unsupported construct: {exc}\n")
        return 1
    diffs = advisory = None
    if args.prepend_check:
        diffs, advisory = prepend_check_forms(rule_text, records)
    observer = observer_check(rule_text, records, header) if args.observer else None
    note = None
    if diffs and not args.dataset:
        # Several blocks, one sample, no --dataset: a block the sample is
        # not for classifies none of it, and that is no finding about the
        # rule. Said, not failed; main fails the file when no block at all
        # models the sample.
        note = [d for d in diffs if d.get("field") == _UNMODELLED_FIELD]
        diffs = [d for d in diffs if d.get("field") != _UNMODELLED_FIELD]
        if note and noted is not None:
            noted.append(name)
    if args.format == "json":
        payload: Any = {"dataset": name, "records": results}
        if args.coverage:
            payload["coverage"] = coverage(results)
        if diffs is not None:
            payload["prepend_check"] = diffs
            payload["prepend_check_advisory"] = _advisory_payload(advisory or [])
        if observer is not None:
            payload["observer_check"] = observer
        if note:
            payload["prepend_check_note"] = (
                "no record of this sample is modelled by this block; with "
                "several blocks and no --dataset that is not counted as a "
                "failure unless no block models any record. Name the block "
                "with --dataset to judge it.")
        sys.stdout.write(json.dumps(payload, indent=2, default=str) + "\n")
    else:
        for i, res in enumerate(results):
            sys.stdout.write(f"--- record {i} ---\n")
            if res is None:
                sys.stdout.write("(dropped by filter)\n")
                continue
            for k in sorted(res):
                sys.stdout.write(f"{k} = {res[k]!r}\n")
        if args.coverage:
            sys.stdout.write("\n" + _format_coverage(coverage(results)))
        if diffs is not None:
            sys.stdout.write("\n" + _format_prepend_check(diffs, len(records), advisory))
        if observer is not None:
            sys.stdout.write("\n" + _format_observer_check(observer))
        if note:
            sys.stdout.write(
                f"note [{name}]: no record of this sample is modelled by this "
                "block. With several blocks and no --dataset that is not "
                "counted as a failure unless no block models any record; name "
                "the block with --dataset to judge it.\n")
    return 1 if diffs else 0


def main(argv: List[str]) -> int:
    ap = argparse.ArgumentParser(
        description="Evaluate a MODEL rule against a sample offline."
    )
    ap.add_argument("rule", help="path to the .xql rule")
    ap.add_argument("sample", help="path to a JSON or JSONL sample")
    ap.add_argument(
        "--expect",
        default=None,
        help="path to expected xdm.* maps (JSON array) to diff against",
    )
    ap.add_argument("--format", choices=("json", "text"), default="json")
    ap.add_argument(
        "--coverage",
        action="store_true",
        help="summarise per-field population, flagging fields whose values "
        "are predominantly the empty string",
    )
    ap.add_argument(
        "--dataset",
        default=None,
        help="when the file holds several [MODEL:] blocks, evaluate only "
        "the block for this dataset",
    )
    ap.add_argument(
        "--prepend-check",
        action="store_true",
        help="evaluate every record as supplied and behind an RFC 3164 (BSD) "
        "relay header, and report any field whose value differs. Mandatory "
        "for a syslog rule: exits 1 on any difference, and when no record "
        "is modelled (every one dropped or carrying the GOCORTEX_UNMODELLED "
        "sentinel) direct and behind that header. A field null in every "
        "form still passes; --coverage reports it. Also evaluates each "
        "record behind an RFC 5424 relay header and reports that under "
        "prepend_check_advisory, ADVISORY in 2.18.1: it never changes the "
        "exit code, because the 2.18.0-design Stage 0 reads an RFC 5424 "
        "relay's host. Name --dataset for a multi-block rule file",
    )
    ap.add_argument(
        "--observer",
        action="store_true",
        help="report-only: per xdm.event.original_event_type, count the "
        "records where an XTI-matched value equals xdm.observer.name or a "
        "syslog header host of the raw line, as supplied and behind a relay "
        "whose hostname is an address, outside the classes the header's "
        "OBSERVER AS PARTY section declares. A declared class must be the "
        "xdm.event.type or xdm.event.original_event_type value of those "
        "records, matched exactly and case-folded. Never changes the exit "
        "code (references/hard-rules.md, the observer law)",
    )
    args = ap.parse_args(argv[1:])

    try:
        rule_text = Path(args.rule).read_text(encoding="utf-8")
        sample_text = Path(args.sample).read_text(encoding="utf-8")
    except OSError as exc:
        sys.stderr.write(f"error: cannot read input: {exc}\n")
        return 2

    try:
        records = _load_records(sample_text)
    except json.JSONDecodeError as exc:
        # A RAW-LINE corpus is the normal shape for a syslog source, and it is what a
        # pack-building sample collector writes as `<dataset>.log`. Refusing it meant this
        # bundle's verifier could not read the file such a collector produces, for a source
        # family this bundle documents at length.
        #
        # Wrapping is not a convenience: `_raw_log` is what the ingest path actually presents to
        # a MODEL rule for an unparsed source (Pattern D), so a wrapped line is closer to what
        # the rule will see than a hand-built JSON object would be. Reported, so nobody reads a
        # field report and believes the sample was structured.
        lines = [l for l in sample_text.splitlines() if l.strip()]
        if lines and not lines[0].lstrip().startswith(("{", "[")):
            records = [{"_raw_log": l} for l in lines]
            sys.stderr.write(
                f"note: sample is not JSON, so it was read as {len(records)} RAW LINE(S) and "
                "each wrapped as {\"_raw_log\": <line>}, which is what the ingest path presents "
                "for an unparsed source. Fields other than _raw_log will read as absent because "
                "the sample carries none.\n"
            )
        else:
            sys.stderr.write(f"error: sample is not valid JSON / JSONL: {exc}\n")
            return 2

    try:
        blocks = split_model_blocks(rule_text)
        if args.dataset:
            blocks = [b for b in blocks if b["dataset"] == args.dataset]
            if not blocks:
                sys.stderr.write(
                    f"error: no [MODEL:] block for dataset {args.dataset!r}\n"
                )
                return 1
        if len(blocks) > 1:
            # One rule file, several datasets. Evaluate each block on its
            # own and label the output, rather than failing to parse the
            # concatenation.
            rc = 0
            noted: List[str] = []
            headers = dict(zip((id(b) for b in blocks),
                               block_headers(rule_text, blocks)))
            for blk in blocks:
                name = blk["dataset"] or "(unnamed)"
                sys.stdout.write(f"\n===== dataset {name} =====\n")
                rc |= _run_one_block(
                    blk["text"], records, args, name, blk["line_offset"],
                    noted, headers[id(blk)],
                )
            if args.prepend_check and len(noted) == len(blocks):
                # The note is for a block the sample is not for. When no
                # block models any record, the sample is for none of them,
                # and that IS the finding.
                sys.stderr.write(
                    "error: no block of this file models any record of the "
                    "sample, direct or behind the BSD relay. A sample that "
                    "nothing classifies is not a pass.\n")
                rc = 1
            return rc
        rule_text = blocks[0]["text"]
        _refuse_empty_stages(rule_text, blocks[0]["line_offset"])
        _stage_plan(rule_text, blocks[0]["line_offset"])
        results = [evaluate_rule(rule_text, rec) for rec in records]
    except MalformedRule as exc:
        sys.stderr.write(f"error: malformed rule: {exc}\n")
        return 1
    except UnsupportedConstruct as exc:
        sys.stderr.write(f"error: unsupported construct: {exc}\n")
        return 1

    prepend_diffs: Optional[List[Dict[str, Any]]] = None
    prepend_advisory: Optional[List[Dict[str, Any]]] = None
    if args.prepend_check:
        prepend_diffs, prepend_advisory = prepend_check_forms(rule_text, records)
    observer = observer_check(rule_text, records) if args.observer else None

    if args.format == "json":
        payload: Any = results
        if args.coverage or prepend_diffs is not None or observer is not None:
            payload = {"records": results}
            if args.coverage:
                payload["coverage"] = coverage(results)
            if prepend_diffs is not None:
                payload["prepend_check"] = prepend_diffs
                payload["prepend_check_advisory"] = _advisory_payload(prepend_advisory or [])
            if observer is not None:
                payload["observer_check"] = observer
        sys.stdout.write(json.dumps(payload, indent=2, default=str) + "\n")
    else:
        for i, res in enumerate(results):
            sys.stdout.write(f"--- record {i} ---\n")
            if res is None:
                sys.stdout.write("(dropped by filter)\n")
                continue
            for k in sorted(res):
                sys.stdout.write(f"{k} = {res[k]!r}\n")
        if args.coverage:
            sys.stdout.write("\n" + _format_coverage(coverage(results)))
        if prepend_diffs is not None:
            sys.stdout.write(
                "\n" + _format_prepend_check(prepend_diffs, len(records),
                                             prepend_advisory)
            )
        if observer is not None:
            sys.stdout.write("\n" + _format_observer_check(observer))

    if prepend_diffs:
        return 1

    if args.expect:
        try:
            expected = json.loads(Path(args.expect).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            sys.stderr.write(f"error: cannot read --expect file: {exc}\n")
            return 2
        mismatches = []
        for i, (got, want) in enumerate(zip(results, expected)):
            got_n = {k: _normalise(v) for k, v in (got or {}).items()}
            want_n = {k: _normalise(v) for k, v in (want or {}).items()}
            for key, wv in want_n.items():
                if got_n.get(key) != wv:
                    mismatches.append((i, key, got_n.get(key), wv))
        if mismatches:
            sys.stderr.write(f"{len(mismatches)} mismatch(es) vs --expect:\n")
            for i, key, gv, wv in mismatches:
                sys.stderr.write(f"  record {i} {key}: got {gv!r}, expected {wv!r}\n")
            return 1

    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
