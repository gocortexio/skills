# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Reader and writer for the YAML subset that playbook files use.

The bundle's scripts depend on the Python standard library alone, and YAML
is not in it, so this module supplies the two operations the scripts need:
parse a playbook file into Python objects, and emit Python objects in the
shape the Cortex XSOAR user interface itself writes.

Scope is deliberately the playbook subset, not YAML in general: block
mappings, block sequences, plain and quoted scalars (including the
multi-line continuation forms), literal and folded block scalars with all
three chomping indicators, empty flow collections, comments and document
markers. Anchors and aliases are parsed but never emitted, because not one
playbook in the upstream checkout measured for 0.1.0 uses them, and a file
that does would be the only one of its shape in the ecosystem.

Resolution follows YAML 1.1, which is what the platform and the wider
ecosystem tooling use. This matters more than it looks: under 1.1 a bare
``yes`` is the boolean true, so an unquoted ``yes:`` branch key parses to
``True`` rather than to the string. That is not a defect to correct here.
The corpus contains 294 branch keys that are boolean ``True`` for exactly
this reason, and a reader that silently disagreed with the platform would
mis-describe real content. See references/gotchas.md.

The parser was verified for 0.1.0 against every playbook in the upstream
checkout measured then. That needs the corpus checked out, so it is not
part of the test suite and no shipped tool repeats it; tests/test_pbyaml.py
holds the fixtures that pin the behaviour.
"""

from __future__ import annotations

import re

__all__ = ["load", "dump", "PlaybookYamlError"]


class PlaybookYamlError(ValueError):
    """Raised when the input is outside the playbook YAML subset."""


# --------------------------------------------------------------- resolution

_WS = " \t"

_BOOL_TRUE = {"true", "True", "TRUE", "yes", "Yes", "YES", "on", "On", "ON"}
_BOOL_FALSE = {"false", "False", "FALSE", "no", "No", "NO", "off", "Off", "OFF"}
_NULL = {"", "~", "null", "Null", "NULL"}
_INT_RE = re.compile(r"^[-+]?[0-9]+$")
_FLOAT_RE = re.compile(r"^[-+]?(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?$")


def _resolve(token):
    """Map an unquoted scalar to a Python value, YAML 1.1 style."""
    if token in _NULL:
        return None
    if token in _BOOL_TRUE:
        return True
    if token in _BOOL_FALSE:
        return False
    if _INT_RE.match(token):
        try:
            return int(token)
        except ValueError:
            return token
    if _FLOAT_RE.match(token) and token not in (".", "-", "+"):
        try:
            return float(token)
        except ValueError:
            return token
    return token


def _unescape_double(s):
    out, i = [], 0
    simple = {"n": "\n", "t": "\t", "r": "\r", "0": "\0", "a": "\a", "b": "\b",
              '"': '"', "\\": "\\", "/": "/", "e": "\x1b", " ": " "}
    while i < len(s):
        c = s[i]
        if c == "\\" and i + 1 < len(s):
            nxt = s[i + 1]
            if nxt in simple:
                out.append(simple[nxt])
                i += 2
                continue
            if nxt in "xuU":
                width = {"x": 2, "u": 4, "U": 8}[nxt]
                hexs = s[i + 2:i + 2 + width]
                if len(hexs) == width:
                    try:
                        out.append(chr(int(hexs, 16)))
                        i += 2 + width
                        continue
                    except ValueError:
                        pass
            out.append(nxt)
            i += 2
            continue
        out.append(c)
        i += 1
    return "".join(out)


# ------------------------------------------------------------------ reading

class _Line:
    __slots__ = ("indent", "text", "raw", "no")

    def __init__(self, raw, no):
        self.raw = raw.rstrip("\n")
        self.no = no
        stripped = self.raw.lstrip(" ")
        self.indent = len(self.raw) - len(stripped)
        self.text = stripped


def _strip_comment(text):
    """Remove a trailing comment, respecting quotes."""
    out, quote, i = [], None, 0
    while i < len(text):
        c = text[i]
        if quote:
            out.append(c)
            if c == quote:
                if quote == "'" and i + 1 < len(text) and text[i + 1] == "'":
                    out.append(text[i + 1])
                    i += 2
                    continue
                quote = None
            elif quote == '"' and c == "\\" and i + 1 < len(text):
                out.append(text[i + 1])
                i += 2
                continue
        elif c in "'\"":
            quote = c
            out.append(c)
        elif c == "#" and (not out or out[-1] in " \t"):
            break
        else:
            out.append(c)
        i += 1
    return "".join(out).rstrip(_WS)


_QUOTED_KEY_RE = re.compile(
    r"""^(?:
          (?P<sq>'(?:[^']|'')*')
        | (?P<dq>"(?:[^"\\]|\\.)*")
        )\s*:(?:\s+(?P<val>.*))?$""",
    re.VERBOSE,
)


def _split_key(text):
    """Split ``key: value``. Returns (key, value_text) or None.

    A plain key may itself contain colons: the separator is the first colon
    followed by whitespace or end of line, not simply the first colon. The
    schema's marketplace variants depend on this -- ``description:xsoar`` and
    ``simple:marketplacev2`` are single keys, and treating the inner colon as
    the separator silently splits them into nonsense.
    """
    m = _QUOTED_KEY_RE.match(text)
    if m:
        if m.group("sq") is not None:
            key = m.group("sq")[1:-1].replace("''", "'")
        else:
            key = _unescape_double(m.group("dq")[1:-1])
        val = m.group("val")
        return key, (val.strip(_WS) if val else "")

    if text.startswith(("- ", "[", "{", "#", "?")) or text in ("-", "?"):
        return None
    for idx, ch in enumerate(text):
        if ch != ":":
            continue
        rest = text[idx + 1:]
        if rest == "" or rest[0] in " \t":
            key = text[:idx].strip(_WS)
            if key.startswith(("- ", "[", "{")) or key == "-":
                return None
            resolved = key if key in _NULL else _resolve(key)
            return resolved, rest.strip(_WS)
        if ch == ":" and idx == 0:
            return None
    return None


class _Parser:
    def __init__(self, text):
        raw_lines = text.split("\n")
        self.lines = [_Line(l, i + 1) for i, l in enumerate(raw_lines)]
        self.i = 0
        self.anchors = {}

    # -- line helpers -----------------------------------------------------
    def _skip_blanks(self):
        while self.i < len(self.lines):
            t = self.lines[self.i].text
            if t == "" or t.startswith("#") or t in ("---", "..."):
                self.i += 1
            else:
                return

    def _peek(self):
        self._skip_blanks()
        return self.lines[self.i] if self.i < len(self.lines) else None

    # -- scalars ----------------------------------------------------------
    def _read_block_scalar(self, header, parent_indent):
        style = header[0]
        rest = header[1:]
        chomp = ""
        explicit_indent = 0
        for ch in rest:
            if ch in "+-":
                chomp = ch
            elif ch.isdigit():
                explicit_indent = int(ch)
        body, block_indent = [], None
        while self.i < len(self.lines):
            ln = self.lines[self.i]
            if ln.text == "":
                body.append("")
                self.i += 1
                continue
            if ln.indent <= parent_indent:
                break
            if block_indent is None:
                block_indent = (parent_indent + explicit_indent
                                if explicit_indent else ln.indent)
            body.append(ln.raw[block_indent:] if len(ln.raw) > block_indent else "")
            self.i += 1
        while body and body[-1] == "":
            body.pop()
        if style == "|":
            text = "\n".join(body)
        else:
            folded, prev_blank = [], False
            for ln in body:
                if ln == "":
                    folded.append("\n")
                    prev_blank = True
                elif folded and not prev_blank:
                    folded.append(" " + ln)
                    prev_blank = False
                else:
                    folded.append(ln)
                    prev_blank = False
            text = "".join(folded)
        if chomp == "-":
            return text
        if chomp == "+":
            return text + "\n"
        return text + "\n" if text else text

    @staticmethod
    def _ends_with_escape(text):
        """True when a double-quoted line ends on an escape backslash, which
        suppresses the folded line break rather than emitting a space."""
        n = 0
        for ch in reversed(text):
            if ch == "\\":
                n += 1
            else:
                break
        return n % 2 == 1

    def _read_multiline_quoted(self, first, quote):
        """Consume a quoted scalar that continues onto later lines.

        Folding is the YAML rule, not a join: a line break becomes one space,
        a blank line becomes a newline, and in a double-quoted scalar a
        trailing backslash suppresses the break entirely. Playbook ``view``
        payloads rely on all three, because the editor writes JSON with
        escaped newlines wrapped across source lines.
        """
        segments = [first]
        self.i += 1
        while self.i < len(self.lines):
            ln = self.lines[self.i]
            segments.append(ln.text)
            self.i += 1
            if self._quote_closed(self._fold(segments, quote), quote):
                break
        return self._fold(segments, quote)

    @classmethod
    def _fold(cls, segments, quote):
        text = segments[0].rstrip(_WS)
        for seg in segments[1:]:
            nxt = seg.strip(_WS)
            if quote == '"' and cls._ends_with_escape(text):
                text = text[:-1] + nxt
            elif nxt == "":
                text = text + "\n"
            elif text.endswith("\n"):
                text = text + nxt
            else:
                text = text + " " + nxt
        return text

    @staticmethod
    def _quote_closed(text, quote):
        body = text.strip()
        if not body.startswith(quote):
            return True
        i, n = 1, len(body)
        while i < n:
            c = body[i]
            if quote == "'" and c == "'":
                if i + 1 < n and body[i + 1] == "'":
                    i += 2
                    continue
                return i == n - 1
            if quote == '"':
                if c == "\\":
                    i += 2
                    continue
                if c == '"':
                    return i == n - 1
            i += 1
        return False

    def _parse_scalar_value(self, value_text, parent_indent):
        """Interpret the text after ``key:`` on one line."""
        if value_text.startswith(("|", ">")):
            self.i += 1
            return self._read_block_scalar(value_text, parent_indent)
        if value_text.startswith("&"):
            parts = value_text.split(None, 1)
            name = parts[0][1:]
            rest = parts[1] if len(parts) > 1 else ""
            val = self._parse_scalar_value(rest, parent_indent) if rest else None
            if rest:
                self.anchors[name] = val
                return val
            self.i += 1
            nested = self._parse_node(parent_indent)
            self.anchors[name] = nested
            return nested
        if value_text.startswith("*"):
            self.i += 1
            return self.anchors.get(value_text[1:].strip(_WS))
        if value_text in ("{}", "{ }"):
            self.i += 1
            return {}
        if value_text in ("[]", "[ ]"):
            self.i += 1
            return []
        if value_text.startswith(("'", '"')):
            quote = value_text[0]
            if not self._quote_closed(value_text, quote):
                text = self._read_multiline_quoted(value_text, quote)
            else:
                text = value_text
                self.i += 1
            inner = text.strip(_WS)[1:-1]
            return (inner.replace("''", "'") if quote == "'"
                    else _unescape_double(inner))
        if value_text.startswith(("[", "{")):
            self.i += 1
            return self._parse_flow(value_text)
        # plain scalar, possibly folded across following lines
        parts = [value_text]
        self.i += 1
        while self.i < len(self.lines):
            ln = self.lines[self.i]
            if ln.text == "" or ln.indent <= parent_indent:
                break
            parts.append(ln.text)
            self.i += 1
        if len(parts) == 1:
            return _resolve(parts[0])
        return " ".join(p.strip(_WS) for p in parts)

    def _parse_flow(self, text):
        """Minimal flow parser. Playbooks only use empty or simple flow."""
        body = text.strip()
        try:
            import json
            return json.loads(body)
        except Exception:
            pass
        if body in ("[]", "{}"):
            return [] if body == "[]" else {}
        if body.startswith("["):
            inner = body[1:-1].strip()
            return [_resolve(p.strip().strip("'\""))
                    for p in inner.split(",")] if inner else []
        inner = body[1:-1].strip()
        out = {}
        if inner:
            for pair in inner.split(","):
                if ":" in pair:
                    k, _, v = pair.partition(":")
                    out[k.strip().strip("'\"")] = _resolve(v.strip().strip("'\""))
        return out

    # -- nodes ------------------------------------------------------------
    def _parse_node(self, parent_indent):
        ln = self._peek()
        if ln is None or ln.indent <= parent_indent:
            return None
        return self._parse_node_at(ln.indent)

    def _parse_node_at(self, indent):
        """Parse whatever node begins at exactly ``indent``: a sequence, a
        mapping, or a scalar. One dispatch point keeps the nested cases
        (a sequence of sequences, a sequence of mappings) from needing
        special handling at each call site."""
        ln = self._peek()
        if ln is None or ln.indent < indent:
            return None
        text = _strip_comment(ln.text)
        if text == "-" or text.startswith("- "):
            return self._parse_sequence(indent)
        if text == "?" or text.startswith("? "):
            # An explicit key opens a mapping just as a plain key does.
            return self._parse_mapping(indent)
        if _split_key(text) is not None:
            return self._parse_mapping(indent)
        return self._parse_scalar_value(text, indent - 1)

    def _parse_mapping(self, indent):
        out = {}
        while True:
            ln = self._peek()
            if ln is None or ln.indent < indent:
                break
            if ln.indent > indent:
                raise PlaybookYamlError(
                    f"line {ln.no}: unexpected indent in mapping")
            text = _strip_comment(ln.text)
            if text.startswith("- "):
                break
            if text == "?" or text.startswith("? "):
                key, value = self._parse_explicit_pair(indent, text, ln)
                try:
                    out[key] = value
                except TypeError:
                    out[str(key)] = value
                continue
            split = _split_key(text)
            if split is None:
                raise PlaybookYamlError(
                    f"line {ln.no}: expected 'key: value', got {ln.text!r}")
            key, value_text = split
            if value_text:
                out[key] = self._parse_scalar_value(value_text, indent)
            else:
                self.i += 1
                nxt = self._peek()
                if nxt is None or nxt.indent < indent:
                    out[key] = None
                elif nxt.indent == indent and nxt.text.startswith("-"):
                    out[key] = self._parse_sequence(indent)
                elif nxt.indent > indent:
                    out[key] = self._parse_node(indent)
                else:
                    out[key] = None
        return out

    def _parse_indicator_node(self, indent, text, ln):
        """Parse the node introduced by a ``?`` or ``:`` indicator line."""
        after = text[1:]
        spaces = len(after) - len(after.lstrip(" "))
        content = after.lstrip(" ")
        if content:
            col = indent + 1 + spaces
            self.lines[self.i] = _Line(" " * col + content, ln.no)
            return self._parse_node_at(col)
        self.i += 1
        return self._parse_node(indent)

    def _parse_explicit_pair(self, indent, text, ln):
        """Parse an explicit ``? key`` / ``: value`` mapping entry.

        The editor falls back to this form when a key cannot be written
        plainly. In practice that means a key that picked up a trailing
        newline, which two corpus playbooks carry: the key is emitted as a
        literal block scalar and the value follows on a ``:`` line. Rare, but
        a reader aimed at real content has to accept it rather than abort the
        whole file over one entry.
        """
        key = self._parse_indicator_node(indent, text, ln)
        nxt = self._peek()
        if nxt is not None and nxt.indent == indent:
            vtext = _strip_comment(nxt.text)
            if vtext == ":" or vtext.startswith(": "):
                return key, self._parse_indicator_node(indent, vtext, nxt)
        return key, None

    def _parse_sequence(self, indent):
        """Parse a block sequence whose dashes sit at ``indent``.

        Each entry is handled by rewriting the current line so the content
        after the dash sits at its true column, then parsing a node there.
        That one move covers a scalar entry, a mapping entry, and a nested
        sequence entry ("- - left:", which the condition filters use) without
        a separate branch for each.
        """
        out = []
        while True:
            ln = self._peek()
            if ln is None or ln.indent != indent:
                break
            text = _strip_comment(ln.text)
            if text != "-" and not text.startswith("- "):
                break
            if text == "-":
                self.i += 1
                nxt = self._peek()
                out.append(self._parse_node(indent)
                           if nxt and nxt.indent > indent else None)
                continue
            after = text[1:]
            spaces = len(after) - len(after.lstrip(" "))
            content = after.lstrip(" ")
            content_col = indent + 1 + spaces
            self.lines[self.i] = _Line(" " * content_col + content, ln.no)
            out.append(self._parse_node_at(content_col))
        return out

    def parse(self):
        ln = self._peek()
        if ln is None:
            return None
        return (self._parse_sequence(ln.indent)
                if ln.text.startswith("- ") or ln.text == "-"
                else self._parse_mapping(ln.indent))


def load(text):
    """Parse playbook YAML text into Python objects."""
    if not isinstance(text, str):
        text = text.decode("utf-8")
    return _Parser(text).parse()


# ------------------------------------------------------------------ writing

_PLAIN_SAFE = re.compile(r"^[A-Za-z_][A-Za-z0-9_ ./@+-]*$")
_RESERVED = _BOOL_TRUE | _BOOL_FALSE | _NULL | {"~"}


def _needs_quote(s):
    if s == "":
        return True
    if s in _RESERVED:
        return True
    if s.strip(_WS) != s:
        return True
    if _INT_RE.match(s) or _FLOAT_RE.match(s):
        return True
    if s[0] in "-?:,[]{}#&*!|>'\"%@`":
        return True
    if ": " in s or " #" in s or ":" == s[-1]:
        return True
    return not _PLAIN_SAFE.match(s)


_CTRL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def _block_safe(s):
    """True when a literal block scalar can carry this string exactly.

    A block scalar takes its indentation from the first content line, so a
    string whose first line already begins with a space needs an explicit
    indentation indicator; without one the reader eats the space and the
    value comes back subtly different. Trailing whitespace and control
    characters are equally unrepresentable. In all of those cases the double
    quoted form is the honest choice, which is what the platform editor also
    falls back to.
    """
    if "\n" not in s or s == "":
        return False
    if _CTRL_RE.search(s):
        return False
    for line in s.split("\n"):
        if line[:1] in (" ", "\t") or line[-1:] in (" ", "\t"):
            return False
    return True


def _emit_double_quoted(s):
    out = ['"']
    for ch in s:
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\t":
            out.append("\\t")
        elif ch == "\r":
            out.append("\\r")
        elif ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F:
            out.append("\\x%02x" % ord(ch))
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _emit_scalar(v):
    if v is None:
        return ""
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, (int, float)):
        return repr(v) if isinstance(v, float) else str(v)
    s = str(v)
    if "\n" in s:
        if _block_safe(s):
            return None  # caller emits a block scalar
        return _emit_double_quoted(s)
    if _CTRL_RE.search(s):
        return _emit_double_quoted(s)
    if _needs_quote(s):
        return "'" + s.replace("'", "''") + "'"
    return s


def _emit_key(k):
    """Render a mapping key, always inline.

    A key has no block form available to it: the block scalar header would be
    read as the value. So a key carrying a newline -- which two corpus
    playbooks have, from a name that picked up a trailing break -- must go out
    double quoted, not as a block.
    """
    if k is None:
        return "null"
    if k is True:
        return "true"
    if k is False:
        return "false"
    if isinstance(k, (int, float)):
        return str(k)
    s = str(k)
    if s == "":
        return "''"
    if "\n" in s or _CTRL_RE.search(s):
        return _emit_double_quoted(s)
    if _needs_quote(s):
        return "'" + s.replace("'", "''") + "'"
    return s


def _emit_block_scalar(s, indent):
    pad = " " * (indent + 2)
    trailing = s.endswith("\n")
    body = s[:-1] if trailing else s
    header = "|" if trailing else "|-"
    lines = [pad + ln if ln else "" for ln in body.split("\n")]
    return header + "\n" + "\n".join(lines)


def _emit(obj, indent, out, width):
    pad = " " * indent
    if isinstance(obj, dict):
        if not obj:
            return
        for k, v in obj.items():
            key = _emit_key(k)
            if isinstance(v, dict):
                if not v:
                    out.append(f"{pad}{key}: {{}}")
                else:
                    out.append(f"{pad}{key}:")
                    _emit(v, indent + 2, out, width)
            elif isinstance(v, list):
                if not v:
                    out.append(f"{pad}{key}: []")
                else:
                    out.append(f"{pad}{key}:")
                    _emit(v, indent, out, width)
            else:
                scalar = _emit_scalar(v)
                if scalar is None:
                    out.append(f"{pad}{key}: " + _emit_block_scalar(str(v), indent))
                elif scalar == "":
                    out.append(f"{pad}{key}:")
                else:
                    out.append(f"{pad}{key}: {scalar}")
    elif isinstance(obj, list):
        for item in obj:
            if isinstance(item, dict):
                if not item:
                    out.append(f"{pad}- {{}}")
                    continue
                sub = []
                _emit(item, indent + 2, sub, width)
                first = sub[0].lstrip(" ")
                out.append(f"{pad}- {first}")
                out.extend(sub[1:])
            elif isinstance(item, list):
                sub = []
                _emit(item, indent + 2, sub, width)
                out.append(f"{pad}-")
                out.extend(sub)
            else:
                scalar = _emit_scalar(item)
                if scalar is None:
                    out.append(f"{pad}- " + _emit_block_scalar(str(item), indent))
                else:
                    out.append(f"{pad}- {scalar}")


def dump(obj, width=100):
    """Emit Python objects as playbook YAML.

    Block style throughout, two-space indent, sequences at their parent key's
    indent, and no anchors: the shape the platform's own editor writes.
    """
    out = []
    _emit(obj, 0, out, width)
    return "\n".join(out) + "\n"
