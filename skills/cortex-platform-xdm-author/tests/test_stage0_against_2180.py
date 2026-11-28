# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Stage 0 against 2.18.0, reading by reading: the permanent control for
2.18.1's one change to it.

2.18.1 changes one thing in Stage 0. The page's RFC 5424 host capture lets
a Z-stamped timestamp through (`Z?` after the class, T3). An anchored Stage 0
was built and reviewed for the same release and deferred, so this release
keeps 2.18.0's design, and this test holds it there.

ORACLES_2180 is 2.18.0's text of the page's Stage 0 block and of every copy
of Stage 0 in the bundle, copied from the 2.18.0 release and pinned by
sha256. Each block, as the bundle now writes it, and its own 2.18.0 text are
run as rules over a broad line set:

* every shape of the 2.18.1 review grid (the shape table, the blind
  review's relayed lines and the third review's extra shapes) in each of
  13 arrival forms: direct, behind an RFC 3164, RFC 5424, numeric-zone BSD,
  RFC 3339 and colonless-tag relay header, behind two stacked headers,
  behind a collector's prefix (logstash, a PRI-less BSD header, `fwd: `),
  after a byte-order mark, after an RFC 6587 octet count, and with the
  line's own <PRI> stripped;
* the upstream syslog test lines (demisto/content, Packs/Syslog/
  Integrations/Syslogv2/test_data);
* every raw line of tests/fixtures.

The host and the priority each block reads, every reading of the
priority decode a copy carries (facility, severity under either temporary
name, log level and severity band, read out under fields no copy maps), and
the copy's own xdm.event.log_level and xdm.alert.severity wherever its
mapping derives them from the priority, must differ from its 2.18.0 reading
ONLY on a line that carries a Z-stamped RFC 5424 header (Z_STAMPED below,
folding case, as regextract does), and equal it on every other line. Which
readings move there is pinned by count and digest. The page must gain the
host of a direct Z-stamped RFC 5424 line, so reverting the fix is red too.
Every Stage 0 signature (STAGE0_SIGNATURES, or a regextract on _raw_log of
Stage 0's shape, stage0_literal) in a scanned file (_scanned_files) must
sit in a block this test runs, or in EXEMPT_SIGNATURES with its reason. A
copy spelled in none of those shapes, or outside those files, is not
found.
Measured offline with this bundle's verifier, not run on a tenant.

A LIMIT A REVIEWER MUST CHECK. The sha256 pin of each oracle sits in this
file, beside the oracle, so it is not independent of an edit to the oracle:
an edit that re-pins the digest passes it. The independent check is
test_the_oracle_is_the_release_text_where_git_can_show_it, which compares
ORACLES_2180 with the 2.18.0 release commit, and it skips where that commit
is not in the history. The commit is in the maintainers' repository only,
so in a public checkout it always skips. The release workflow runs this
suite on an extracted archive of a fetch-depth-1 checkout, so there it does
not run. A reviewer of any change to this file must run it in a full
checkout of the maintainers' repository, or compare ORACLES_2180
with `git show 01bd87c:...` by hand.
"""

from __future__ import annotations

import functools
import hashlib
import importlib.util
import json
import re
import subprocess
import sys
import unittest
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))

from _helpers import bundle_root  # noqa: E402

ROOT = bundle_root()
FIXTURES = Path(__file__).resolve().parent / "fixtures"

_spec = importlib.util.spec_from_file_location(
    "verify_rule_stage0_control", ROOT / "scripts" / "verify_rule.py")
V = importlib.util.module_from_spec(_spec)
assert _spec.loader is not None
_spec.loader.exec_module(V)
# The rules are fixed and parsing one is most of an evaluation, so this
# module's own instance of the verifier memoises it.
V._refuse_empty_stages = functools.lru_cache(maxsize=None)(V._refuse_empty_stages)
V._stage_plan = functools.lru_cache(maxsize=None)(V._stage_plan)
V.parse_expr = functools.lru_cache(maxsize=None)(V.parse_expr)
V._split_assignments = functools.lru_cache(maxsize=None)(V._split_assignments)

# Every reading that moves against 2.18.0 over the embedded line set (see
# embedded()): how many, and their digest (moved_digest). 2.18.1 moves the
# page's host on Z-stamped lines and nothing in any copy; a block not named
# here moves nothing.
MOVED_PINNED = {"page": (703, "b8fdb27be5028bc38443aac0f9ac45b5a588d0d2e6a3600f983b8fd10c7be891")}

# A line that carries a Z-stamped RFC 5424 header, `<PRI>VERSION` and then
# a timestamp ending in Z: the only line on which a block may read a host or
# a priority other than its 2.18.0 one. Case is folded, as regextract folds
# it (OBSERVED 2026-11-11), so a timestamp stamped with a lower-case t or z
# counts (split review, F8). A Z-stamped RFC 3339 timestamp with no
# `<PRI>VERSION` before it is not such a header, so a move on that line is
# not excused (split blind review, F1).
Z_STAMPED = re.compile(r"<\d{1,3}>\d{1,3}\s+\d{4}-\d{2}-\d{2}T[\d:.+\-]+Z\s", re.IGNORECASE)

# The 2.18.0 release, whose text ORACLES_2180 holds.
RELEASE_2180 = "01bd87c"


# ----- the blocks

_HEAD = "[MODEL: dataset=demo_raw]\n"
_NULLF = "filter\n    _raw_log != null\n"
_MAP = ("| alter\n    xdm.observer.name = tmp_syslog_host,\n"
        "    xdm.event.id = to_string(tmp_pri)\n;\n")
_PROBE = "| alter\n    xdm.event.id = to_string(tmp_pri)\n;\n"

# The priority decode a copy may carry, each read out under its own field
# after the copy's own stages (split review, F9). The probe fields are ones
# no copy maps, so the copy's own mapping stays visible (split re-review,
# F3); `tmp_pri_sev` is the severity walkthrough 16 and the Nokia fixture
# decode.
_DECODE = {
    "fac": ("tmp_pri_facility", "xdm.alert.original_threat_id", "to_string(tmp_pri_facility)"),
    "sev": ("tmp_pri_severity", "xdm.alert.description", "to_string(tmp_pri_severity)"),
    "psev": ("tmp_pri_sev", "xdm.alert.original_threat_name", "to_string(tmp_pri_sev)"),
    "level": ("tmp_pri_log_level", "xdm.alert.subcategory", "tmp_pri_log_level"),
    "band": ("tmp_pri_sev_band", "xdm.alert.category", "tmp_pri_sev_band"),
}

# The copy's own fields, read as its mapping writes them, where that mapping
# derives them from the priority (split re-review, F3).
_OWN = {"own_level": "xdm.event.log_level", "own_sev": "xdm.alert.severity"}


def _assigned_from_priority(text: str, field: str) -> bool:
    """True when ``text`` assigns ``field`` from an expression that reads a
    priority temporary (tmp_pri or a tmp_pri_* decode)."""
    for m in re.finditer(re.escape(field) + r"\s*=", text):
        rhs = re.split(r"\n\s*xdm\.|\n\s*;|\n\s*\|", text[m.end():], maxsplit=1)[0]
        if re.search(r"\btmp_pri\w*\b", rhs):
            return True
    return False


def _decode_parts(text: str) -> Tuple[str, ...]:
    """The decode components the block's own text assigns, and the fields
    of its own it derives from the priority."""
    return (tuple(c for c, (temp, _f, _e) in _DECODE.items()
                  if re.search(r"\b" + temp + r"\s*=", text))
            + tuple(c for c, f in _OWN.items() if _assigned_from_priority(text, f)))


def _decode_probe(parts: Tuple[str, ...]) -> str:
    return "".join(f",\n    {_DECODE[c][1]} = {_DECODE[c][2]}" for c in parts if c in _DECODE)


def _fences(text: str) -> List[str]:
    blocks, cur = [], None
    for line in text.splitlines(keepends=True):
        if line.lstrip().startswith("```"):
            if cur is None:
                cur = []
            else:
                blocks.append("".join(cur))
                cur = None
        elif cur is not None:
            cur.append(line)
    return blocks


def _model_block(text: str, dataset: str) -> str:
    i = text.index("[MODEL: dataset = " + dataset + "]")
    return text[i:text.index("\n;\n", i) + 3]


def _recipe(text: str, n: int) -> str:
    sec = text[text.index("## Recipe %d --" % n):]
    sec = sec[:sec.index("\n## Recipe %d --" % (n + 1))]
    return next(b for b in _fences(sec) if b.startswith("[MODEL:"))


def _scaffold_stage0(text: str) -> str:
    i = text.index('_SYSLOG_STAGE0 = r"""') + len('_SYSLOG_STAGE0 = r"""')
    return text[i:text.index('"""', i)]


def extract_blocks(read: Callable[[str], str]) -> Dict[str, str]:
    """name -> the block's text, as the file ``read`` returns writes it."""
    page = read("references/syslog-envelope.md")
    recipes = read("references/extraction-recipes.md")
    wt = "references/worked-examples/"
    return {
        "page": next(b for b in _fences(page)
                     if b.startswith("filter") and "tmp_syslog_host_raw" in b),
        "r5": _recipe(recipes, 5),
        "r11": _recipe(recipes, 11),
        "scaffold": _scaffold_stage0(read("scripts/scaffold_rule.py")),
        "wt07": _model_block(read(wt + "07-fortigate-network-multi-format.md"),
                             "fortinet_fortigate_syslog_raw"),
        "wt08": _model_block(read(wt + "08-cisco-tacacs-aaa-multi-shape.md"),
                             "cisco_tacacs_raw"),
        "wt16": _model_block(read(wt + "16-nokia-nfmp-management-plane.md"),
                             "nokia_nfmp_raw"),
        "fx_env": read("tests/fixtures/syslog_envelope.xql"),
        "fx_nokia": read("tests/fixtures/nokia_nfmp.xql"),
    }


# The file each block of extract_blocks is read from.
BLOCK_FILES = {
    "page": "references/syslog-envelope.md",
    "r5": "references/extraction-recipes.md",
    "r11": "references/extraction-recipes.md",
    "scaffold": "scripts/scaffold_rule.py",
    "wt07": "references/worked-examples/07-fortigate-network-multi-format.md",
    "wt08": "references/worked-examples/08-cisco-tacacs-aaa-multi-shape.md",
    "wt16": "references/worked-examples/16-nokia-nfmp-management-plane.md",
    "fx_env": "tests/fixtures/syslog_envelope.xql",
    "fx_nokia": "tests/fixtures/nokia_nfmp.xql",
}


def _with_probe(rule: str, parts: Tuple[str, ...] = ()) -> str:
    """The rule with its tmp_pri, and the decode it carries, read out after
    every stage of its own."""
    k = rule.rstrip().rindex(";")
    return rule[:k] + _PROBE.replace("\n;\n", _decode_probe(parts) + "\n;\n")


def as_rule(name: str, text: str, parts: Tuple[str, ...] = ()) -> str:
    """The block as a rule whose xdm.observer.name is its host, whose
    xdm.event.id is its priority, and whose decode components are read out
    under _DECODE's fields. Recipes 5 and 11 read no priority."""
    if name == "page":
        return _HEAD + text + _MAP
    if name == "scaffold":
        return _HEAD + _NULLF + text + "\n" + _MAP.replace("\n;\n", _decode_probe(parts) + "\n;\n")
    if name in ("r5", "r11"):
        return text
    return _with_probe(text, parts)


COMPONENTS = {"r5": ("host",), "r11": ("host",)}


def _components(name: str) -> Tuple[str, ...]:
    """Host and priority, and the decode the block's 2.18.0 text carries."""
    base = COMPONENTS.get(name, ("host", "pri"))
    return base + (_decode_parts(ORACLES_2180[name]) if base != ("host",) else ())


def _read_tree(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


# ----- the line set

_OPENING = re.compile(r"^(\s*(?:[^\x00-\x7F]\s*)?(?:\d+\s+(?:[^\x00-\x7F]\s*)?)?)<(\d{1,3})>")

# (form, prefix). None is the RFC 6587 octet count, the line's own length;
# "STRIP" removes the <PRI> the line opens with.
FORMS: List[Tuple[str, Optional[str]]] = [
    ("direct", ""),
    ("rfc3164", "<13>Jan  1 00:00:00 relay-host relayd[1]: "),
    ("rfc5424", "<13>1 2026-01-01T00:00:00Z relay-host relayd 1 - - "),
    ("bsd-numeric-zone", "<13>Nov 11 10:15:33 +0000 relay-z "),
    ("rfc3339", "<13>2026-11-11T10:15:33.123+00:00 relay-b rsyslogd: "),
    ("colonless-tag", "<13>Nov 11 10:15:33 relay-a syslog-ng[1] "),
    ("two-stacked", "<13>Nov 11 10:15:34 relay-e relayd[2]: "
                    "<13>1 2026-11-11T10:15:33Z relay-d rsyslogd - - - "),
    ("logstash", "2026-11-11T10:15:33.123Z 192.0.2.5 "),
    ("splunk-bsd-no-pri", "Nov 11 10:15:33 splunk-hf-01 "),
    ("fwd", "fwd: "),
    ("bom", "\ufeff"),
    ("octet", None),
    ("stripped", "STRIP"),
]


def apply_form(line: str, prefix: Optional[str]) -> Optional[str]:
    if prefix == "STRIP":
        m = _OPENING.match(line)
        return None if not m else m.group(1) + line[m.end():]
    if prefix is None:
        return str(len(line)) + " " + line
    return prefix + line


def fixture_lines() -> List[str]:
    out: List[str] = []
    for path in sorted(FIXTURES.glob("*.log")):
        out += [ln for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    for path in sorted(FIXTURES.glob("*.jsonl")):
        for ln in path.read_text(encoding="utf-8").splitlines():
            try:
                v = json.loads(ln)
            except ValueError:
                continue
            if isinstance(v, dict):
                v = v.get("_raw_log")
            if isinstance(v, str) and v.strip():
                out.append(v)
    return out


@functools.lru_cache(maxsize=None)
def line_set() -> Tuple[Tuple[str, str], ...]:
    """((where, line), ...), each distinct line once."""
    seen: Dict[str, str] = {}
    for name, line in SHAPES:
        for form, prefix in FORMS:
            got = apply_form(line, prefix)
            if got is not None:
                seen.setdefault(got, f"shape {name!r} [{form}]")
    for i, line in enumerate(UPSTREAM):
        seen.setdefault(line, f"upstream line {i}")
    for i, line in enumerate(fixture_lines()):
        seen.setdefault(line, f"fixture line {i}")
    return tuple((where, line) for line, where in seen.items())


# ----- the signatures of a Stage 0 copy

# Literal fragments of the shipped spellings.
STAGE0_SIGNATURES = (
    r"<\d{1,3}>[A-Za-z]{3}\s+\d+\s+[\d:]+",
    r"<(\d{1,3})>[A-Za-z]{3}",
    r"(?:<\d{1,3}>)?[A-Za-z]{3}",
    r"<\d{1,3}>\d\s+\d{4}-\d{2}-\d{2}T",
    r"<(\d{1,3})>\d\s+\d{4}-\d{2}-\d{2}T",
    r"^<\d{1,3}>\d+\s+\S+\s+",
    "tmp_syslog_host_raw",
)

# And shapes (split re-review, F5): ANY regextract on _raw_log whose literal
# opens on `^<` or `^.*<`, holds a <PRI> token (`<\d{1,3}>`, `<(\d{1,3})>`,
# `<\d+>`, `<(\d+)>`, `<[0-9]...>`), or carries `<\d` with a date token
# (a month class, `\d{4}-`, `\d{2}:`, `[\d:]`, a month name).
_REGEXTRACT_RAW = re.compile(r'regextract\(\s*_raw_log\s*,\s*\\?"(.*?)\\?"\s*\)')
_PRI_TOKEN = re.compile(r"<\(?(?:\\d|\[0-9\])(?:\{1,3\}|\+|\{1,3\}\??)?\)?>")
_PRI_OPEN = re.compile(r"<\(?(?:\\d|\[0-9\])")
_DATE_TOKEN = re.compile(r"\[A-Za-z\]\{3\}|\[A-Z\]\[a-z\]\{2\}|\\d\{4\}-|\\d\{2\}:|\[\\d:\]|"
                         r"\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\|")


def stage0_literal(literal: str) -> bool:
    """True when a regextract literal on _raw_log has a Stage 0 shape."""
    lit = literal.replace("\\\\", "\\")  # a Python string's doubled backslash
    return (lit.startswith(("^<", "^.*<")) or bool(_PRI_TOKEN.search(lit))
            or (bool(_PRI_OPEN.search(lit)) and bool(_DATE_TOKEN.search(lit))))


def carries_stage0_signature(line: str) -> bool:
    return (any(sig in line for sig in STAGE0_SIGNATURES)
            or any(stage0_literal(m.group(1)) for m in _REGEXTRACT_RAW.finditer(line)))

# (file, a fragment of the line): why that signature is not a Stage 0 copy.
EXEMPT_SIGNATURES = {
    ("references/syslog-envelope.md", "tmp_app_5424 = "):
        "the page's optional APP-NAME capture, not a host or a priority",
    ("references/syslog-envelope.md", "tmp_tag_3164 = "):
        "the page's optional tag capture, not a host or a priority",
    ("tests/fixtures/warn041_pri_no_severity.xql", ""):
        "a lint fixture that exists to fail WARN-041",
    ("tests/fixtures/warn061_timestamp_without_z.xql", ""):
        "a lint fixture that exists to fail WARN-061",
}


def _code_lines(rel: str, text: str) -> List[Tuple[int, str]]:
    """The lines of ``text`` that are code: inside a fence in Markdown,
    every line elsewhere."""
    lines = text.splitlines()
    if not rel.endswith(".md"):
        return list(enumerate(lines, 1))
    out, fenced = [], False
    for n, line in enumerate(lines, 1):
        if line.lstrip().startswith("```"):
            fenced = not fenced
        elif fenced:
            out.append((n, line))
    return out


def _scanned_files() -> List[Path]:
    """Every text file of the shipped bundle and of tests/fixtures: SKILL.md,
    README.md, and every file under references/, scripts/, assets/ and
    tests/fixtures/ (split re-review, F5)."""
    paths = [ROOT / "SKILL.md", ROOT / "README.md"]
    for top in (ROOT / "references", ROOT / "scripts", ROOT / "assets", FIXTURES):
        paths += sorted(p for p in top.rglob("*")
                        if p.is_file() and "__pycache__" not in p.parts)
    out = []
    for path in paths:
        try:
            path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        out.append(path)
    return out


@functools.lru_cache(maxsize=None)
def stage0_signature_lines() -> Tuple[Tuple[str, int, str], ...]:
    """(file, line number, line) for every code line of the shipped bundle
    and its fixtures that carries a Stage 0 signature: a literal fragment
    of STAGE0_SIGNATURES, or a regextract on _raw_log of Stage 0's shape
    (stage0_literal). In Markdown only a fenced line is code."""
    out = []
    for path in _scanned_files():
        rel = str(path.relative_to(ROOT))
        for n, line in _code_lines(rel, path.read_text(encoding="utf-8")):
            if carries_stage0_signature(line):
                out.append((rel, n, line))
    return tuple(out)


# ----- readings

_FIELD = {"host": "xdm.observer.name", "pri": "xdm.event.id"}
_FIELD.update({c: f for c, (_t, f, _e) in _DECODE.items()})
_FIELD.update(_OWN)
ALL_COMPONENTS = ("host", "pri") + tuple(_DECODE) + tuple(_OWN)


@functools.lru_cache(maxsize=None)
def _readings(rule: str) -> Tuple[Tuple[Optional[str], ...], ...]:
    comps = ALL_COMPONENTS
    out = []
    for _where, line in line_set():
        res = V.evaluate_rule(rule, line) or {}
        row = []
        for c in comps:
            v = res.get(_FIELD[c])
            if c == "pri" and v is not None:
                v = str(int(v))
            row.append(v)
        out.append(tuple(row))
    return tuple(out)


def moved_digest(rows) -> str:
    """sha256 over the sorted (where, component, 2.18.0, now) of ``rows``."""
    keys = sorted(json.dumps([w, c, o, n]) for w, _l, c, o, n in rows)
    return hashlib.sha256("\n".join(keys).encode("utf-8")).hexdigest()


def embedded(rows):
    """The rows on a line of SHAPES in FORMS or of UPSTREAM: the fixtures
    are left out, so a new fixture line does not move a pin."""
    return [r for r in rows if not r[0].startswith("fixture ")]


def moved(name: str, old_text: str, new_text: str) -> List[Tuple[str, str, str, object, object]]:
    """Every (where, line, component, 2.18.0, now) at which the block reads
    a value other than its 2.18.0 one."""
    parts = _decode_parts(ORACLES_2180[name])
    old = _readings(as_rule(name, old_text, parts))
    new = _readings(as_rule(name, new_text, parts))
    comps = _components(name)
    out = []
    for (where, line), o, n in zip(line_set(), old, new):
        for k, c in enumerate(ALL_COMPONENTS):
            if c in comps and o[k] != n[k]:
                out.append((where, line, c, o[k], n[k]))
    return out


class TestTheOracleIs2180(unittest.TestCase):
    """The oracle is fixed history: 2.18.0 does not change, so neither may
    its text here."""

    def test_each_oracle_is_pinned_by_digest(self):
        self.assertEqual(set(ORACLES_2180), set(ORACLE_SHA256))
        for name, text in ORACLES_2180.items():
            with self.subTest(block=name):
                self.assertEqual(hashlib.sha256(text.encode("utf-8")).hexdigest(),
                                 ORACLE_SHA256[name],
                                 "2.18.0's text does not change; restore the oracle")

    def test_the_oracle_is_the_release_text_where_git_can_show_it(self):
        top = subprocess.run(["git", "rev-parse", "--show-toplevel"], cwd=ROOT,
                             capture_output=True, text=True, check=False)
        if top.returncode != 0:
            self.skipTest("not a git checkout")
        prefix = str(ROOT.resolve().relative_to(Path(top.stdout.strip()).resolve()))
        probe = subprocess.run(["git", "cat-file", "-e", RELEASE_2180 + "^{commit}"],
                               cwd=ROOT, capture_output=True, check=False)
        if probe.returncode != 0:
            self.skipTest("the 2.18.0 release commit is not in this checkout")

        def read(rel: str) -> str:
            return subprocess.run(["git", "show", f"{RELEASE_2180}:{prefix}/{rel}"], cwd=ROOT,
                                  capture_output=True, text=True, check=True).stdout
        self.assertEqual(extract_blocks(read), ORACLES_2180)

    def test_every_copy_is_found(self):
        self.assertEqual(set(extract_blocks(_read_tree)), set(ORACLES_2180))
        self.assertEqual(set(BLOCK_FILES), set(ORACLES_2180))

    def test_no_stage0_copy_falls_outside_the_control(self):
        # Split review (F13): the key sets above are fixed by construction,
        # so a new copy could never be found. Every line in the bundle's
        # code that carries a Stage 0 signature must sit in a block this
        # test runs, or be exempt with its reason. Prose outside a code
        # fence is not a copy.
        blocks = extract_blocks(_read_tree)
        stray = []
        for rel, n, line in stage0_signature_lines():
            # Inside a block extracted from THIS file: a verbatim copy of a
            # known line in another file is a new copy.
            if any(BLOCK_FILES[name] == rel and line.strip() in text
                   for name, text in blocks.items()):
                continue
            if any(rel == f and frag in line for (f, frag), _why in EXEMPT_SIGNATURES.items()):
                continue
            stray.append(f"{rel}:{n}")
        self.assertEqual(stray, [], "a Stage 0 copy outside the control: add it to "
                         "extract_blocks and ORACLES_2180, or to EXEMPT_SIGNATURES with its reason")
        self.assertGreaterEqual(len(stage0_signature_lines()), 36)

    def test_the_decode_is_read_where_a_copy_carries_it(self):
        # Split re-review (F3): the `tmp_pri_sev` decode of walkthrough 16 and
        # the Nokia fixture, and each copy's own log level and alert severity
        # where its mapping derives them from the priority, are read too.
        want = {
            "page": ("host", "pri"), "r5": ("host",), "r11": ("host",),
            "scaffold": ("host", "pri", "fac", "sev", "level", "band"),
            "wt07": ("host", "pri", "fac", "sev", "level", "own_level"),
            "wt08": ("host", "pri", "fac", "sev", "level", "own_level"),
            "wt16": ("host", "pri", "fac", "psev", "own_level"),
            "fx_env": ("host", "pri", "fac", "sev", "level", "band", "own_level", "own_sev"),
            "fx_nokia": ("host", "pri", "fac", "psev", "own_level"),
        }
        self.assertEqual({name: _components(name) for name in ORACLES_2180}, want)
        rule = as_rule("scaffold", ORACLES_2180["scaffold"], _decode_parts(ORACLES_2180["scaffold"]))
        out = V.evaluate_rule(rule, "<12>Nov 11 10:00:00 host1 app: x") or {}
        self.assertEqual(tuple(out.get(_FIELD[c]) for c in ("fac", "sev", "level", "band")),
                         ("1", "4", "XDM_CONST.LOG_LEVEL_WARNING", "Medium"))
        # The probe writes no field a copy maps, so a copy's own reading
        # survives it: walkthrough 16 falls back to the priority's severity.
        rule = as_rule("wt16", ORACLES_2180["wt16"], _decode_parts(ORACLES_2180["wt16"]))
        out = V.evaluate_rule(rule, "<12>Nov 11 10:00:00 host1 app: x") or {}
        self.assertEqual((out.get(_FIELD["psev"]), out.get(_FIELD["own_level"])),
                         ("4", "XDM_CONST.LOG_LEVEL_WARNING"))
        probe_fields = {f for _t, f, _e in _DECODE.values()}
        for name, text in ORACLES_2180.items():
            with self.subTest(block=name):
                self.assertFalse(probe_fields & set(re.findall(r"(xdm\.[\w.]+)\s*=", text)))


class TestTheLineSetIsBroad(unittest.TestCase):

    def test_its_parts(self):
        self.assertGreaterEqual(len(SHAPES), 150)
        self.assertEqual(len(FORMS), 13)
        self.assertGreaterEqual(len(UPSTREAM), 9)
        self.assertGreaterEqual(len(fixture_lines()), 200)
        lines = [ln for _w, ln in line_set()]
        self.assertGreaterEqual(len(lines), 2000)
        z = sum(1 for ln in lines if Z_STAMPED.search(ln))
        self.assertGreater(z, 300)
        self.assertGreater(len(lines) - z, 1000)

    def test_z_stamped_is_the_rfc_5424_header(self):
        # Final check (F4): the anchor on <PRI>VERSION is pinned, so a revert
        # to the bare Z-stamped RFC 3339 timestamp, or a VERSION that may be
        # missing, is red. 716 of the lines carry the header, and 278 more
        # carry only a Z-stamped RFC 3339 timestamp, whose moves the anchor
        # no longer excuses.
        lines = [ln for _w, ln in line_set()]
        loose = re.compile(r"\d{4}-\d{2}-\d{2}T[\d:.+\-]+Z\s", re.IGNORECASE)
        self.assertEqual(sum(1 for ln in lines if Z_STAMPED.search(ln)), 716)
        self.assertEqual(sum(1 for ln in lines
                             if loose.search(ln) and not Z_STAMPED.search(ln)), 278)
        for line in ("<165>1 2026-11-11T10:00:00Z host1 app - - - msg",
                     "<165>1 2026-11-11t10:00:00.123z host1 app - - - msg",
                     "<13>Nov 11 10:00:01 relay-a relayd[1]: "
                     "<165>1 2026-11-11T10:00:00Z host1 app - - - msg"):
            with self.subTest(line=line):
                self.assertTrue(Z_STAMPED.search(line))
        for line in ("<13>2026-11-11T10:00:00Z host1 sshd[1]: x",
                     # Cisco ASA with `logging timestamp rfc5424`: no VERSION.
                     "<166>2026-11-11T10:00:00Z fw01 : %ASA-6-302013: Built inbound TCP connection",
                     "2026-11-11T10:00:00.123Z 192.0.2.5 <13>Nov 11 10:00:00 host1 app: x",
                     "<165>1 2026-11-11T10:00:00+00:00 host1 app - - - msg"):
            with self.subTest(line=line):
                self.assertFalse(Z_STAMPED.search(line))


class TestStage0MovesOnlyOnZStampedLines(unittest.TestCase):
    """Each block's host and priority against its own 2.18.0 text."""

    def test_every_block_equals_2180_off_the_z_stamped_lines(self):
        now = extract_blocks(_read_tree)
        for name, old in ORACLES_2180.items():
            with self.subTest(block=name):
                off = [m for m in moved(name, old, now[name]) if not Z_STAMPED.search(m[1])]
                self.assertEqual(
                    off[:8], [],
                    f"{name}: {len(off)} reading(s) moved on a line with no "
                    "Z-stamped RFC 5424 header (where, line, component, "
                    "2.18.0, now)")

    def test_what_moves_on_the_z_stamped_lines_is_pinned(self):
        # The contract above lets a reading move on a Z-stamped line; this
        # pins which do, so a further move there is deliberate too.
        now = extract_blocks(_read_tree)
        for name, old in ORACLES_2180.items():
            with self.subTest(block=name):
                rows = embedded(moved(name, old, now[name]))
                want = MOVED_PINNED.get(name, (0, moved_digest([])))
                self.assertEqual((len(rows), moved_digest(rows)), want,
                                 f"{name}: the readings that move against 2.18.0 changed")

    def test_the_page_reads_the_z_stamped_host_2180_could_not(self):
        now = extract_blocks(_read_tree)
        diffs = moved("page", ORACLES_2180["page"], now["page"])
        self.assertTrue(diffs, "the page reads every line as 2.18.0 did: the T3 fix is gone")
        self.assertEqual({c for _w, _l, c, _o, _n in diffs}, {"host"},
                         "the page's priority moved; 2.18.1 changes the host capture only")
        line = "<165>1 2026-11-11T10:00:00Z host1 app - - - msg"
        rule_old = as_rule("page", ORACLES_2180["page"])
        rule_new = as_rule("page", now["page"])
        self.assertIsNone((V.evaluate_rule(rule_old, line) or {}).get("xdm.observer.name"))
        self.assertEqual((V.evaluate_rule(rule_new, line) or {}).get("xdm.observer.name"), "host1")


# ----- data: generated once from the sources named in the docstring, ASCII

SHAPES = [
    ('direct BSD', "<34>Oct 11 22:14:15 mymachine su: 'su root' failed"),
    ('direct 5424, Z', '<165>1 2026-11-11T10:00:00Z host1 app - - - msg'),
    ('direct 5424, offset', '<165>1 2026-11-11T10:00:00.123+00:00 host1 app - - - msg'),
    ('BOM before <PRI>', '\ufeff<13>Nov 11 10:00:00 host1 app: x'),
    ('RFC 6587 octet count', '86 <34>Nov 11 10:00:00 origin1 sshd[1]: msg'),
    ('file-template prefix (fallback)', '2026-11-11T10:00:05+00:00 relay1 <34>Nov 11 10:00:00 origin1 sshd[1]: msg'),
    ('BSD relay over BSD', '<13>Nov 11 10:00:05 relay1 relayd[1]: <34>Nov 11 10:00:00 origin1 sshd[1]: msg'),
    ('BSD relay over 5424', '<13>Nov 11 10:00:05 relay1 relayd[1]: <165>1 2026-11-11T10:00:00Z origin1 app - - - msg'),
    ('5424 relay over BSD', '<13>1 2026-01-01T00:00:00Z relay1 relayd 1 - - <34>Nov 11 10:00:00 origin1 sshd[1]: msg'),
    ('5424 relay with offset over BSD', '<13>1 2026-01-01T00:00:00+00:00 relay1 relayd 1 - - <34>Nov 11 10:00:00 origin1 sshd[1]: msg'),
    ('5424 relay over 5424', '<13>1 2026-11-11T10:00:05Z relay1 - - - - <165>1 2026-11-11T10:00:00Z origin1 app - - - msg'),
    ('fractional BSD relay', '<13>Nov 11 10:00:05.123 relay1 <34>Nov 11 10:00:00 origin1 sshd[1]: msg'),
    ('year-before-time relay', '<13>Nov 11 2026 10:00:05 relay1 <34>Nov 11 10:00:00 origin1 sshd[1]: msg'),
    ('year-after-time relay', '<13>Nov 11 10:00:05 2026 relay1 fwd: <34>Nov 11 10:00:00 origin1 sshd[1]: msg'),
    ('RFC 3339 relay, no version, over BSD', '<13>2026-11-11T10:00:05.123456+00:00 relay1 <34>Nov 11 10:00:00 origin1 sshd[1]: msg'),
    ('RFC 3339 relay, no version, over 5424', '<13>2026-11-11T10:00:05.123456+00:00 relay1 <165>1 2026-11-11T10:00:00Z origin1 app - - - msg'),
    ('two-token relay tag', '<13>Nov 11 10:00:05 relay1 syslog-ng[9]: forwarded: <34>Nov 11 10:00:00 origin1 sshd[1]: msg'),
    ('two-token relay tag, first without a colon', '<13>Nov 11 10:00:05 relay1 fwd tag: <34>Nov 11 10:00:00 origin1 sshd[1]: msg'),
    ('5424 relay SD with escaped ]', '<13>1 2026-11-11T10:00:05Z relay1 - - - [ex@32473 a="x\\]y" b="q\\"r" c="t\\\\"] <34>Nov 11 10:00:00 origin1 sshd[1]: msg'),
    ('5424 relay, then a BOM', '<13>1 2026-11-11T10:00:05Z relay1 - - - - \ufeff<34>Nov 11 10:00:00 origin1 sshd[1]: msg'),
    ('relay host is an address', '<13>Nov 11 10:00:05 192.0.2.99 relayd[1]: <34>Nov 11 10:00:00 origin1 sshd[1]: msg'),
    ('no seconds (fallback)', '<13>Nov 11 10:00 host1 app: x'),
    ('year before time (Huawei VRP)', '<189>Nov 11 2026 10:00:00 HUAWEI %%01SHELL/5/CMDRECORD(s)[0]:x'),
    ('year after time (Aruba)', '<13>Nov 11 10:00:00 2026 192.0.2.1 authmgr[3456]: <522008> <NOTI> x'),
    ('fractional origin', '<28>Nov 11 10:00:00.123 srx-01 mgd[1]: UI_COMMIT: x'),
    ('RFC 3339 origin, no version', '<13>2026-11-11T10:00:00.123456+00:00 host1 sshd[123]: Accepted'),
    ('5424 NILVALUE timestamp', '<165>1 - mymachine myproc 8710 - - msg'),
    ('space after <PRI>', '<13> Nov 11 10:00:00 host1 app: x'),
    ('IOS show-timezone, no host (both wrong)', '<189>Nov 11 10:00:00 UTC: %SYS-5-CONFIG_I: x'),
    ('PRI-only origin', '<189>date=2026-11-11 time=10:00:00 devname="FGT1" type="traffic"'),
    ('PRI-only origin behind a relay', '<13>Nov 11 10:00:05 relay1 <189>date=2026-11-11 devname="FGT1"'),
    ('quote after the tag and a word', '<134>Jun 30 12:00:04 originhost app: msg "<13>Jan  1 00:00:00 evil-host x: hi"'),
    ('quote glued to the tag', '<134>Jun 30 12:00:04 originhost app:"<13>Jan  1 00:00:00 evil-host x: hi"'),
    ('quote glued after the host', '<134>Jun 30 12:00:04 originhost "<13>Jan  1 00:00:00 evil-host x: hi"'),
    ('quote inside a key=value', '<134>Jun 30 12:00:04 originhost msg="<13>Jan  1 00:00:00 evil-host x: hi"'),
    ('header after the tag and a word', '<14>Nov 11 10:00:00 host1 app: x <0>Nov 11 10:00:00 evil y'),
    ('header straight after the tag (by construction)', '<14>Nov 11 10:00:00 host1 app[1]: <0>Nov 11 10:00:00 evil x'),
    ('header after two colon tokens (by construction)', '<14>Nov 11 10:00:00 host1 app: note: <0>Nov 11 10:00:00 evil x'),
    ('<N> after the tag', '<14>Nov 11 10:00:00 host1 app: <500> stray token'),
    ('<N> glued to the tag', '<134>Jun 30 12:00:04 originhost app:<0> x'),
    ('kernel level after the tag', '<6>Jan  1 00:00:00 hostA kernel: <4>[ 1.0] usb'),
    ('<N> after 5424 SD', '<165>1 2026-11-11T10:00:00Z host1 app - - [a@1 b="c"] <7>x'),
    ('<N> after a 5424 header', '<165>1 2026-11-11T10:00:00Z host1 app 1 - - <500> x'),
    ('ASA, no host (both wrong)', '<166>Nov 11 2026 10:00:00: %ASA-6-302013: Built outbound TCP connection 1'),
    ('ASA, no host, behind a BSD relay (both wrong)', '<13>Jan  1 00:00:00 relay-host relayd[1]: <166>Nov 11 2026 10:00:00: %ASA-6-302013: Built outbound TCP connection 1'),
    ('ASA, no host, behind a 5424 relay (both wrong)', '<13>1 2026-01-01T00:00:00Z relay-host relayd 1 - - <166>Nov 11 2026 10:00:00: %ASA-6-302013: Built outbound TCP connection 1'),
    ('hostless BSD (both wrong)', '<134>Nov 11 10:00:00 filterlog[123]: 5,,,1000000103,igb0,match,block'),
    ('hostless BSD, behind a BSD relay (both wrong)', '<13>Jan  1 00:00:00 relay-host relayd[1]: <134>Nov 11 10:00:00 filterlog[123]: 5,,,1000000103,igb0,match,block'),
    ('IOS show-timezone, behind a BSD relay (both wrong)', '<13>Jan  1 00:00:00 relay-host relayd[1]: <189>Nov 11 10:00:00 UTC: %SYS-5-CONFIG_I: x'),
    ('IOS show-timezone, behind a 5424 relay (both wrong)', '<13>1 2026-01-01T00:00:00Z relay-host relayd 1 - - <189>Nov 11 10:00:00 UTC: %SYS-5-CONFIG_I: x'),
    ('no seconds, behind a BSD relay', '<13>Nov 11 10:00:05 relay1 relayd[1]: <14>Nov 11 10:00 host1 sshd: msg'),
    ('no seconds, behind a 5424 relay', '<13>1 2026-01-01T00:00:00Z relay-host relayd 1 - - <14>Nov 11 10:00 host1 sshd: msg'),
    ('PRI-only origin behind a 5424 relay', '<13>1 2026-01-01T00:00:00Z relay-host relayd 1 - - <189>date=2026-11-11 devname="FGT1"'),
    ('PRI-only origin behind an RFC 3339 relay', '<13>2026-11-11T10:15:33Z relay1 rsyslogd: <189>date=2026-11-11 devname="FGT1"'),
    ('zone name in a relay header', '<13>Nov 11 10:15:33 UTC relay1 <134>Nov 11 10:15:32 origin1 app: x'),
    ('numeric zone in a relay header', '<13>Nov 11 10:15:33 +0000 relay1 <134>Nov 11 10:15:32 origin1 app: x'),
    ('numeric zone with a colon in a relay header', '<13>Nov 11 10:15:33 +01:00 relay1 <134>Nov 11 10:15:32 origin1 app: x'),
    ('numeric zone in the origin header', '<134>Nov 11 10:15:32 +0000 origin1 app: x'),
    ('colonless one-token relay tag', '<13>Nov 11 10:15:33 relay1 syslog-ng[1] <134>Nov 11 10:15:32 origin1 app: x'),
    ('year-like host', '<13>Nov 11 10:00:00 2050 sshd[1]: x'),
    ('year-like host, no colon on the tag', '<13>Nov 11 10:00:00 2050 sshd x'),
    ('5424 header with a dash at message start', '<134>Nov 11 10:15:32 origin1 app: <14>1 - evil - - - -'),
    ('5424 header stamped Z at message start', '<134>Nov 11 10:15:32 origin1 app: <14>1 2026-11-11T10:15:33Z evil - - - -'),
    ('5424 header with an offset at message start', '<134>Nov 11 10:15:32 origin1 app: <14>1 2026-11-11T10:15:33+00:00 evil - - - -'),
    ('RFC 3339 header at message start', '<134>Nov 11 10:15:32 origin1 app: <14>2026-11-11T10:15:33Z evil x'),
    ('R01', '<13>Nov 11 10:15:33 relay-a <134>Nov 11 10:15:32 origin-01 sshd[123]: Failed password for invalid user test from 203.0.113.7 port 4444 ssh2'),
    ('R02', '<13>Nov 11 10:15:33 relay-a syslog-ng[987]: <134>Nov 11 10:15:32 origin-02 sshd[124]: Accepted password for ops from 10.0.0.9 port 51515 ssh2'),
    ('R03', '<13>2026-11-11T10:15:33.123456+00:00 relay-b rsyslogd: <166>Nov 11 2026 10:15:32 asa-edge-04 : %ASA-6-302013: Built outbound TCP connection 1'),
    ('R04', '<13>1 2026-11-11T10:15:33.123Z relay-b rsyslogd - - - <14>Nov 11 10:15:32 pa-fw-05 1,2026/11/11 10:15:32,013201001236,TRAFFIC,end'),
    ('R05', '<13>1 2026-11-11T10:15:33.123Z relay-c syslog-ng 4567 - [origin ip="192.0.2.70" software="syslog-ng"][meta sequenceId="42"] <189>Nov 11 10:15:32 leaf-03 Ebra: %LINEPROTO-5-UPDOWN: Line protocol on Interface Ethernet1, changed state to up'),
    ('R06', '<13>1 2026-11-11T10:15:33Z relay-c syslog-ng - - [meta note="a \\"quoted\\" \\] value\\\\"] <38>Nov 11 10:15:32 bastion-02 sshd[999]: Connection closed by 198.51.100.4 port 22'),
    ('R07', '2026-11-11T10:15:33.123Z logstash-01 <134>Nov 11 10:15:32 origin-03 app[1]: event one'),
    ('R08', '<13>Nov 11 10:15:33 logstash-01 LOGSTASH[-]: <134>Nov 11 10:15:32 origin-04 app[2]: event two'),
    ('R09', '<13>1 2026-11-11T10:15:33.123Z logstash-01 LOGSTASH - - - <134>Nov 11 10:15:32 origin-05 app[3]: event three'),
    ('R10', '<13>Nov 11 10:15:33 splunk-hf-01 <166>Nov 11 2026 10:15:32: %ASA-6-302014: Teardown TCP connection 2 for outside:198.51.100.20/443 to inside:10.0.0.5/51515'),
    ('R11', 'Nov 11 10:15:33 splunk-hf-02 <14>1 2026-11-11T10:15:32Z pa-fw-06 - - - - 1,2026/11/11 10:15:32,013201001237,THREAT,vulnerability'),
    ('R12', '<14>1 2026-11-11T10:15:33.456789Z bindplane-01 otelcol - - - <30>Nov 11 10:15:32 dns-01 named[55]: zone example.test/IN: loaded serial 2026111101'),
    ('R13', '<134>1 2026-11-11T10:15:33Z azmon-fwd-01 rsyslogd - - [timeQuality tzKnown="1" isSynced="1" syncAccuracy="12345"] <86>Nov 11 10:15:32 vm-web-01 sudo: deploy : TTY=pts/0 ; COMMAND=/bin/ls'),
    ('R14', '<13>2026-11-11T10:15:33Z cribl-w-01 cribl worker: <166>Nov 11 10:15:32 asa-edge-05 %ASA-4-106023: Deny udp src outside:203.0.113.7/53 dst inside:10.0.0.5/53'),
    ('R15', '<13>Nov 11 10:15:33.123 relay-d <134>Nov 11 10:15:32 origin-06 cron[77]: (root) CMD (run-parts /etc/cron.hourly)'),
    ('R16', '<13>Nov 11 2026 10:15:33 relay-d <134>Nov 11 10:15:32 origin-07 cron[78]: x'),
    ('R17', '<13>Nov 11 10:15:33 2026 relay-d <134>Nov 11 10:15:32 origin-08 cron[79]: x'),
    ('R18', '<13>Nov 11 10:15:33 +0000 relay-d <134>Nov 11 10:15:32 origin-09 app: x'),
    ('R18b', '<13>Nov 11 10:15:33 +01:00 relay-d <134>Nov 11 10:15:32 origin-09b app: x'),
    ('R19', '<13>Nov 11 10:15:33 UTC relay-d <134>Nov 11 10:15:32 origin-10 app: x'),
    ('R20', '<13>Nov 11 10:15:34 relay-e <13>Nov 11 10:15:33 relay-d <134>Nov 11 10:15:32 origin-11 sshd[5]: x'),
    ('R21', '<13>1 2026-11-11T10:15:35Z relay-f syslog-ng - - - <13>2026-11-11T10:15:34Z relay-e rsyslogd: <134>Nov 11 10:15:32 origin-12 sshd[6]: x'),
    ('R22', '<13>Nov 11 10:15:36 relay-g fwd: <13>1 2026-11-11T10:15:35Z relay-f syslog-ng - - [meta sequenceId="7"] <13>2026-11-11T10:15:34.5+01:00 relay-e rsyslogd: <166>Nov 11 2026 10:15:32 ftd-02 : %FTD-6-430003: x'),
    ('R23', '<13>Nov 11 10:15:33 relay-a syslog-ng[987]: <14>1 2026-11-11T10:15:32.123Z srx-edge-04 RT_FLOW - RT_FLOW_SESSION_DENY [junos@2636 source-address="203.0.113.7" destination-address="192.0.2.1"] session denied'),
    ('R24', '<13>Nov 11 10:15:33 relay-a <14>1 2026-11-11T10:15:32Z - app - - - msg'),
    ('R25', '211 <13>1 2026-11-11T10:15:33Z relay-b rsyslogd - - - <134>Nov 11 10:15:32 origin-13 app: x'),
    ('R26', '<13>1 2026-11-11T10:15:33Z relay-b rsyslogd - - - \ufeff<134>Nov 11 10:15:32 origin-14 app: x'),
    ('R27', '<13>Nov 11 10:15:33 2001:db8::10 <134>Nov 11 10:15:32 origin-15 app: x'),
    ('R28', '<13>2026-11-11T10:15:33Z 2001:db8:0:1::20 rsyslogd: <134>Nov 11 10:15:32 2001:db8:0:2::30 sshd[1]: x'),
    ('R29', '<13>Nov 11 10:15:33 relay-h local7 fwd v2: <134>Nov 11 10:15:32 origin-16 app: x'),
    ('R30', '<13>2026-11-11T10:15:33Z relay-h a b c: <134>Nov 11 10:15:32 origin-16b app: x'),
    ('R31', '<13>Nov 11 10:15:33 relay-a syslog-ng[1] <134>Nov 11 10:15:32 origin-17 app: x'),
    ('R32', '<13>1 2026-11-11T10:15:33Z - relayd - - - <134>Nov 11 10:15:32 origin-18 app: x'),
    ('R33', '<13>1 - relay-b rsyslogd - - - <134>Nov 11 10:15:32 origin-19 app: x'),
    ('R34', '<13>Nov 11 10:15:33 relay-a CEF:0|Vendor|Product|1.0|100|Login|5|src=10.0.0.5 suser=ops'),
    ('R35', '<13>Nov 11 10:15:33 relay-a Nov 11 10:15:32 origin-20 app: x'),
    ('R36', '<13><134>Nov 11 10:15:32 origin-21 app: x'),
    ('R37', '<13>1 2026-11-11T10:15:33Z relay-c syslog-ng - - [ex0@32473 k0="v0 with \\"q\\" and \\] and \\\\ end"][ex1@32473 k1="v1 with \\"q\\" and \\] and \\\\ end"] <134>Nov 11 10:15:32 origin-22 app: x'),
    ('R38', '<13>Nov  1 10:15:33 relay-a <134>Nov  1 10:15:32 origin-23 app: x'),
    ('R39', '<13>2026-11-11 10:15:33 relay-a <134>Nov 11 10:15:32 origin-24 app: x'),
    ('R40', '2026-11-11 10:15:33\tLocal7.Info\t192.0.2.80\tNov 11 10:15:32 origin-25 app: x'),
    ('R41', '<14>Nov 11 10:15:33 nxlog-relay-01 <14>Nov 11 10:15:32 DC04.corp.example.test Microsoft-Windows-Security-Auditing[640]: 4625: An account failed to log on.'),
    ('R42', '<13>Nov 11 10:15:33 relay-a rsyslogd: <166>2026-11-11T10:15:32.123Z esxi-05 Hostd: info hostd[1] x'),
    ('R43', '<13>Nov 11 10:15:33.123456 +01:00 relay-a <134>Nov 11 10:15:32 origin-26 app: x'),
    ('R44', '<13>Nov 11 10:15:33.123 2026 relay-a <134>Nov 11 10:15:32 origin-27 app: x'),
    ('R45', '<13>1 2026-11-11T10:15:33.123+01:00 relay-c.example.test syslog-ng 1234 FWD - <134>Nov 11 10:15:32 origin-28 app: x'),
    ('R46', '<13>Nov 11 10:15:33 192.0.2.90 <134>Nov 11 10:15:32 ::1 app: x'),
    ('R47', '<13>Nov 11 10:15:33 relay-a <134>1 2026-11-11T10:15:32Z origin-29 app - - - x'),
    ('R48', '<13>Nov 11 10:15:33 relay-a <166>Nov 11 2026 10:15:32 asa-edge-06 : %ASA-6-302013: Built outbound'),
    ('R49', '<13>Nov 11 10:15:33 relay-a <14>Nov 11 10:15:32 2026 10.20.30.41 stm[2345]: <501199> <NOTI> |stm| x'),
    ('R50', '<13>2026-11-11T10:15:33Z relay-b rsyslogd: <189>date=2026-11-11 time=10:15:32 devname="fgt-branch-04" logid="0000000013"'),
    ('R51', '<13>2026-11-11T10:15:33Z relay-b rsyslogd: <134>CEF:0|Vendor|Product|1.0|100|Login|5|src=10.0.0.5'),
    ('R52', '<13>1 2026-11-11T10:15:33Z relay-b rsyslogd - - - <189>45: *Nov 11 10:15:32.123: %SYS-5-CONFIG_I: Configured from console'),
    ('R53', '<13>Nov 11 10:15:33 relay-a <14>Nov 11 10:15:32 WIN-SRV03\tMSWinEventLog\t1\tSecurity\t1'),
    ('R54', '<13>1 2026-11-11T10:15:33Z relay-b rsyslogd - - - <14>1 2026-11-11T10:15:32Z cp-gw-04 CheckPoint 1 - [action:"Accept"; src:"10.0.0.5"]'),
    ('R55', '<13>Nov 11 10:15:33 relay-a: <134>Nov 11 10:15:32 origin-30 app: x'),
    ('R56', '<13>Nov 11 10:15:33 relay-a [fwd]: <134>Nov 11 10:15:32 origin-31 app: x'),
    ('R57', '<13>Nov 11 10:15:33 relay-a syslog-ng[987]:<134>Nov 11 10:15:32 origin-32 app: x'),
    ('R58', '<13>Nov 11 10:15:33 relay-a  <134>Nov 11 10:15:32 origin-33 app: x'),
    ('R59', '<13>Nov 11 10:15:33 relay-a\t<134>Nov 11 10:15:32 origin-34 app: x'),
    ('PRI-only FortiOS, header in a field', '<185>date=2026-11-11 time=10:15:30 devname="FGT-HQ" logid="0100032002" type="event" user="<13>Nov 11 10:15:30 evil-host x:" action="login" status="failed"'),
    ('PRI-only FortiOS, 5424 header in a field', '<189>date=2026-11-11 time=10:15:30 devname="FGT-HQ" logid="0100032002" type="event" user="<13>1 2026-11-11T10:15:30Z evil-host - - -" action="login"'),
    ('PRI-only FortiOS, field first', '<189>logver=0 user="<13>Nov 11 10:15:30 evil-host x:" date=2026-11-11 time=10:15:30 devname="FGT-HQ"'),
    ('PRI-only ASA, header in a field', '<164>%ASA-4-106023: Deny tcp src outside:203.0.113.50/40000 dst inside:10.1.2.3/22 by access-group "<13>Nov 11 10:15:30 evil-host x:" [0x0, 0x0]'),
    ('PRI-only SonicWall, header in a field', '<134>id=firewall sn=0017C5000001 time="2026-11-11 10:15:30 UTC" fw=198.51.100.1 pri=6 m=97 msg="Web site hit" dstname=<13>Nov 11 10:15:30 evil-host arg=/'),
    ('PRI-only Sophos, header in a field', '<30>device="SFW" date=2026-11-11 time=10:15:30 timezone="UTC" device_name="XG230" log_type="Event" user_name="<13>Nov 11 10:15:30 evil-host x:" src_ip=198.51.100.66'),
    ('PRI-only CEF, header in an extension', '<131>CEF:0|Vendor|Product|14.7|Signature Violation|Web Attack|High|act=Block src=198.51.100.77 msg=<13>Nov 11 10:15:30 evil-host x: y requestClientApplication=<190>Nov 11 2026 10:15:30 forged : %ASA-1-0'),
    ('bare colonless relay tag', '<13>Nov 11 10:15:33 cribl-wkr-01 Cribl <38>Nov 11 10:15:32 web-01 sshd[2345]: Accepted publickey for deploy'),
    ('one-word colonless relay tag', '<13>Nov 11 10:15:33 relay-a tag1 <38>Nov 11 10:15:32 web-01 sshd[2345]: x'),
    ('ISO timestamp with a space', '<142>2026-11-11 10:15:30,123 cppm-01 CPPM_Session_Logs 2345 1 0 session_id=R00001234-01'),
    ('colon-date timestamp', '<30>2026:11:11-10:15:30 utm-01 ulogd[4567]: id="2001" severity="info" sys="SecureNet"'),
    ('year-first timestamp', '<189>: 2026 Nov 11 10:15:30 UTC: %ETHPORT-5-IF_UP: Interface Ethernet1/1 is up in mode access'),
    ('hostless BSD without a <PRI>', 'Nov 11 10:15:30 nss-01: LEEF:1.0|Vendor|NSS|4.1|Allowed|cat=x\tdevTime=Nov 11 2026 10:15:30 UTC\tsrc=10.1.1.5'),
    ('loose 5424 origin, comma fraction, behind an RFC 3339 relay', '<13>2026-11-11T10:15:33Z relay-b rsyslogd: <14>1 2026-11-11T10:15:32,5Z origin-x app - - - x'),
    ('loose 5424 origin cut after the date, behind an RFC 3339 relay', '<13>2026-11-11T10:15:33Z relay-b rsyslogd: <14>1 2026-11-11T'),
    ('loose 5424 NILVALUE origin, behind an RFC 3339 relay', '<13>2026-11-11T10:15:33Z relay-b rsyslogd: <14>1 -'),
    ('loose RFC 3339 origin, comma fraction, behind a BSD relay', '<13>Nov 11 10:15:33 relay-a relayd[1]: <30>2026-11-11T10:15:32,5Z web-02 systemd[1]: x'),
    ('no seconds, then a header in the message', '<14>Nov 11 10:00 host1 sshd: msg <0>Nov 11 10:00:00 evil x'),
    ('year-after-time relay, two tag tokens', '<13>Nov 11 10:00:05 2026 relay1 local7 fwd: <34>Nov 11 10:00:00 origin1 sshd[1]: msg'),
    ('header glued to a colonless tag', '<14>Nov 11 10:00:00 host1 app<0>Nov 11 10:00:00 evil x'),
    ('four-digit host above the year range', '<13>Nov 11 10:00:00 3050 sshd x'),
    ('four-digit host below the year range', '<13>Nov 11 10:00:00 1899 sshd x'),
    ('four-digit host outside the range, behind a BSD relay', '<13>Nov 11 10:15:33 relay-a relayd[1]: <13>Nov 11 10:00:00 4521 pos x'),
    ('no <PRI>, kernel level in the message', 'Jan  1 00:00:00 hostA kernel: <4>[ 1.0] usb'),
    ('no <PRI>, a <N> in a field', 'Nov 11 10:15:33 host1 app: user=<1> x'),
    ('no <PRI>, CEF with a <N>', 'CEF:0|Vendor|Product|1.0|100|Login|5|msg=<0> test'),
    ('no <PRI>, an RFC 3339 header in the message', 'Nov 11 10:15:33 host1 app: <11>2026-11-11T10:15:30Z evil x'),
    # Split review F8: regextract folds case, so a lower-case t or z is a
    # T or a Z to the page's capture.
    ('lower-case z, direct 5424', '<165>1 2026-11-12T10:00:00z orig-lz app - - - x'),
    ('lower-case t and z, direct 5424', '<165>1 2026-11-12t10:00:00z orig-ltz app - - - x'),
    ('lower-case t, offset-stamped 5424', '<165>1 2026-11-12t10:00:00+01:00 orig-lt app - - - x'),
    ('lower-case z header in a BSD message', '<13>Nov 12 10:00:00 orig-lzm app: <165>1 2026-11-12t10:00:00z msg-lz lower'),
    # Split review F11: shapes no earlier line carried.
    ('BSD header whose HOSTNAME ends the line', '<34>Nov 11 10:00:00 origin1'),
    ('BSD header whose HOSTNAME ends the line, behind a BSD relay', '<13>Nov 11 10:00:05 relay1 <34>Nov 11 10:00:00 origin1'),
    ('5424 HOSTNAME with a comma', '<165>1 2026-11-11T10:00:00Z host,1 app - - - msg'),
    ('5424 HOSTNAME with a comma, offset-stamped', '<165>1 2026-11-11T10:00:00+01:00 host,2 app - - - msg'),
    ('multi-digit VERSION', '<165>12 2026-11-11T10:00:00Z host12 app - - - msg'),
    ('multi-digit VERSION, offset-stamped', '<165>12 2026-11-11T10:00:00+01:00 host13 app - - - msg'),
]

UPSTREAM = [
    '<116>Nov  9 17:07:20 HostName softwareupdated[288]: Removing client SUUpdateServiceClient pid=90550, uid=375597002, installAuth=NO rights=(), transactions=0 (/System/Library/PreferencePanes/SoftwareUpdate.prefPane/Contents/XPCServices/com.apple.preferences.softwareupdate.remoteservice.xpc/Contents/MacOS/com.apple.preferences.softwareupdate.remoteservice)',
    "<34>Oct 11 22:14:15 mymachine su: 'su root' failed for lonvick on /dev/pts/8",
    '<165>1 2003-10-11T22:14:15.003Z mymachine.example.com evntslog - ID47 [exampleSDID@32473 iut="3" eventSource="Application" eventID="1011"] BOMAn application event log entry',
    '<116>Nov  9 17:07:20zxc ',
    "<165>1 2003-08-24T05:14:15.000003-07:00 192.0.2.1 myproc 8710 - - %% It's time to make the do-nuts.",
    '172 <165>1 2003-10-11T22:14:15.003Z mymachine.example.com evntslog - ID47 [exampleSDID@32473 iut="3" eventSource="Application" eventID="1011"] BOMAn application event log entry',
    "99 <165>1 2003-08-24T05:14:15.000003-07:00 192.0.2.1 myproc 8710 - - %% It's time to make the do-nuts.",
    '356 <116>Nov  9 17:07:20 HostName softwareupdated[288]: Removing client SUUpdateServiceClient pid=90550, uid=375597002, installAuth=NO rights=(), transactions=0 (/System/Library/PreferencePanes/SoftwareUpdate.prefPane/Contents/XPCServices/com.apple.preferences.softwareupdate.remoteservice.xpc/Contents/MacOS/com.apple.preferences.softwareupdate.remoteservice)',
    "76 <34>Oct 11 22:14:15 mymachine su: 'su root' failed for lonvick on /dev/pts/8",
]

ORACLES_2180 = {
    'page': (
        'filter\n'
        '    _raw_log != null\n'
        '| alter\n'
        '    tmp_pri        = to_integer(to_number(coalesce(arrayindex(regextract(_raw_log, "^.*<(\\d{1,3})>[A-Za-z]{3}\\s+\\d+\\s+[\\d:]+"), 0), arrayindex(regextract(_raw_log, "<(\\d{1,3})>\\d\\s+\\d{4}-\\d{2}-\\d{2}T"), 0)))),\n'
        '    tmp_host_5424  = arrayindex(regextract(_raw_log, "<\\d{1,3}>\\d\\s+\\d{4}-\\d{2}-\\d{2}T[\\d:.+\\-]+\\s+(\\S+)"), 0),\n'
        '    tmp_host_3164  = arrayindex(regextract(_raw_log, "^.*<\\d{1,3}>[A-Za-z]{3}\\s+\\d+\\s+[\\d:]+\\s+(\\S+)\\s"), 0)\n'
        '| alter\n'
        '    tmp_syslog_host_raw = coalesce(tmp_host_5424, tmp_host_3164)\n'
        '| alter\n'
        '    tmp_syslog_host = if(tmp_syslog_host_raw != "-", tmp_syslog_host_raw)\n'
    ),
    'r5': (
        '[MODEL: dataset=vendor_nix_raw]\n'
        'filter\n'
        '    _raw_log != null\n'
        '| alter\n'
        '    tmp_host = arrayindex(regextract(_raw_log, "^.*(?:<\\d{1,3}>)?[A-Za-z]{3}\\s+\\d+\\s+[\\d:]+\\s+(\\S+)\\s"), 0),\n'
        '    tmp_proc = arrayindex(regextract(_raw_log, "(\\w+)\\[\\d+\\]:"), 0),\n'
        '    tmp_pid = arrayindex(regextract(_raw_log, "\\[(\\d+)\\]:"), 0)\n'
        '| alter\n'
        '    xdm.observer.name = tmp_host,\n'
        '    xdm.source.process.name = tmp_proc,\n'
        '    xdm.source.process.pid = to_integer(to_number(tmp_pid))\n'
        ';\n'
    ),
    'r11': (
        '[MODEL: dataset=cisco_wlc_raw]\n'
        'filter\n'
        '    _raw_log != null\n'
        '| alter\n'
        '    tmp_wlc_host     = arrayindex(regextract(_raw_log, "^.*<\\d{1,3}>[A-Za-z]{3}\\s+\\d+\\s+[\\d:]+\\s+(\\S+)\\s"), 0),\n'
        '    tmp_wlc_mnemonic = arrayindex(regextract(_raw_log, "%(\\w+-\\d-\\w+):"), 0),\n'
        '    tmp_wlc_mac      = arrayindex(regextract(_raw_log, "for mobile ([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})"), 0)\n'
        '| alter\n'
        '    xdm.observer.name = tmp_wlc_host,\n'
        '    xdm.event.original_event_type = tmp_wlc_mnemonic,\n'
        '    xdm.source.host.mac_addresses = arraycreate(tmp_wlc_mac)\n'
        ';\n'
    ),
    'scaffold': (
        '| alter\n'
        '    tmp_pri        = to_integer(to_number(coalesce(arrayindex(regextract(_raw_log, "^.*<(\\d{1,3})>[A-Za-z]{3}\\s+\\d+\\s+[\\d:]+"), 0), arrayindex(regextract(_raw_log, "^<(\\d{1,3})>"), 0)))),\n'
        '    tmp_host_5424  = arrayindex(regextract(_raw_log, "^<\\d{1,3}>\\d+\\s+\\S+\\s+(\\S+)\\s"), 0),\n'
        '    tmp_host_3164  = arrayindex(regextract(_raw_log, "^.*<\\d{1,3}>[A-Za-z]{3}\\s+\\d+\\s+[\\d:]+\\s+(\\S+)\\s"), 0)\n'
        '| alter\n'
        '    tmp_syslog_host_raw = coalesce(tmp_host_5424, tmp_host_3164)\n'
        '| alter\n'
        '    tmp_syslog_host = if(tmp_syslog_host_raw != "-", tmp_syslog_host_raw)\n'
        '| alter\n'
        '    tmp_pri_facility = to_integer(divide(tmp_pri, 8))\n'
        '| alter\n'
        '    tmp_pri_severity = to_integer(subtract(tmp_pri, multiply(tmp_pri_facility, 8)))\n'
        '| alter\n'
        '    tmp_pri_log_level = if(\n'
        '        tmp_pri_severity <= 2, XDM_CONST.LOG_LEVEL_CRITICAL,\n'
        '        tmp_pri_severity = 3,  XDM_CONST.LOG_LEVEL_ERROR,\n'
        '        tmp_pri_severity = 4,  XDM_CONST.LOG_LEVEL_WARNING,\n'
        '        tmp_pri_severity = 5,  XDM_CONST.LOG_LEVEL_NOTICE,\n'
        '        tmp_pri_severity != null, XDM_CONST.LOG_LEVEL_INFORMATIONAL),\n'
        '    tmp_pri_sev_band = if(\n'
        '        tmp_pri_severity <= 2, "Critical",\n'
        '        tmp_pri_severity = 3,  "High",\n'
        '        tmp_pri_severity = 4,  "Medium",\n'
        '        tmp_pri_severity != null, "Low")'
    ),
    'wt07': (
        '[MODEL: dataset = fortinet_fortigate_syslog_raw]\n'
        'filter\n'
        '    _raw_log != null\n'
        '| alter\n'
        '    tmp_pri        = to_integer(to_number(arrayindex(regextract(_raw_log, "^<(\\d{1,3})>"), 0))),\n'
        '    tmp_host_5424  = arrayindex(regextract(_raw_log, "^<\\d{1,3}>\\d+\\s+\\S+\\s+(\\S+)\\s"), 0),\n'
        '    tmp_host_3164  = arrayindex(regextract(_raw_log, "^<\\d{1,3}>[A-Za-z]{3}\\s+\\d+\\s+[\\d:]+\\s+(\\S+)\\s"), 0)\n'
        '| alter\n'
        '    tmp_syslog_host_raw = coalesce(tmp_host_5424, tmp_host_3164)\n'
        '| alter\n'
        '    tmp_syslog_host = if(tmp_syslog_host_raw != "-", tmp_syslog_host_raw)\n'
        '| alter\n'
        '    tmp_pri_facility = to_integer(divide(tmp_pri, 8))\n'
        '| alter\n'
        '    tmp_pri_severity = to_integer(subtract(tmp_pri, multiply(tmp_pri_facility, 8)))\n'
        '| alter\n'
        '    tmp_pri_log_level = if(\n'
        '        tmp_pri_severity <= 2, XDM_CONST.LOG_LEVEL_CRITICAL,\n'
        '        tmp_pri_severity = 3,  XDM_CONST.LOG_LEVEL_ERROR,\n'
        '        tmp_pri_severity = 4,  XDM_CONST.LOG_LEVEL_WARNING,\n'
        '        tmp_pri_severity = 5,  XDM_CONST.LOG_LEVEL_NOTICE,\n'
        '        tmp_pri_severity != null, XDM_CONST.LOG_LEVEL_INFORMATIONAL)\n'
        '| alter\n'
        '    tmp_action = arrayindex(regextract(_raw_log, "action=\\"?([\\w-]+)"), 0),\n'
        '    tmp_proto = arrayindex(regextract(_raw_log, "proto=\\"?(\\w+)"), 0),\n'
        '    tmp_src_ip = arrayindex(regextract(_raw_log, "srcip=([\\d.]+)"), 0),\n'
        '    tmp_src_port = arrayindex(regextract(_raw_log, "srcport=(\\d+)"), 0),\n'
        '    tmp_dst_ip = arrayindex(regextract(_raw_log, "dstip=([\\d.]+)"), 0),\n'
        '    tmp_dst_port = arrayindex(regextract(_raw_log, "dstport=(\\d+)"), 0),\n'
        '    tmp_sent = arrayindex(regextract(_raw_log, "sentbyte=(\\d+)"), 0),\n'
        '    tmp_rcvd = arrayindex(regextract(_raw_log, "rcvdbyte=(\\d+)"), 0),\n'
        '    tmp_devid = arrayindex(regextract(_raw_log, "devid=\\"?(\\w+)"), 0)\n'
        '| alter\n'
        '    xdm.observer.vendor = "Fortinet",\n'
        '    xdm.observer.product = "FortiGate",\n'
        '    xdm.observer.name = tmp_syslog_host,\n'
        '    xdm.event.log_level = tmp_pri_log_level,\n'
        '    xdm.event.type = "network",\n'
        '    xdm.event.tags = arraycreate(XDM_CONST.EVENT_TAG_NETWORK),\n'
        '    xdm.event.outcome = if(\n'
        '        tmp_action = "accept", XDM_CONST.OUTCOME_SUCCESS,\n'
        '        tmp_action = "close", XDM_CONST.OUTCOME_SUCCESS,\n'
        '        tmp_action = "timeout", XDM_CONST.OUTCOME_SUCCESS,\n'
        '        tmp_action = "server-rst", XDM_CONST.OUTCOME_SUCCESS,\n'
        '        tmp_action = "client-rst", XDM_CONST.OUTCOME_SUCCESS,\n'
        '        tmp_action = "deny", XDM_CONST.OUTCOME_FAILED,\n'
        '        tmp_action = "ip-conn", XDM_CONST.OUTCOME_FAILED,\n'
        '        XDM_CONST.OUTCOME_UNKNOWN),\n'
        '    xdm.network.ip_protocol = if(\n'
        '        tmp_proto = "6", XDM_CONST.IP_PROTOCOL_TCP,\n'
        '        tmp_proto = "17", XDM_CONST.IP_PROTOCOL_UDP,\n'
        '        tmp_proto = "1", XDM_CONST.IP_PROTOCOL_ICMP,\n'
        '        XDM_CONST.IP_PROTOCOL_IP),\n'
        '    xdm.network.protocol_layers = if(\n'
        '        tmp_proto = "6", arraycreate("TCP"),\n'
        '        tmp_proto = "17", arraycreate("UDP"),\n'
        '        tmp_proto = "1", arraycreate("ICMP"),\n'
        '        arraycreate("IP")),\n'
        '    xdm.source.ipv4 = tmp_src_ip,\n'
        '    xdm.source.ipv6 = "",\n'
        '    xdm.source.is_internal_ip = if(\n'
        '        incidr(tmp_src_ip, "10.0.0.0/8"), true,\n'
        '        incidr(tmp_src_ip, "172.16.0.0/12"), true,\n'
        '        incidr(tmp_src_ip, "192.168.0.0/16"), true,\n'
        '        false),\n'
        '    xdm.source.port = to_integer(to_number(tmp_src_port)),\n'
        '    xdm.source.sent_bytes = to_integer(to_number(tmp_sent)),\n'
        '    xdm.observer.unique_identifier = tmp_devid,\n'
        '    xdm.source.host.device_id = "",\n'
        '    xdm.target.ipv4 = tmp_dst_ip,\n'
        '    xdm.target.ipv6 = "",\n'
        '    xdm.target.is_internal_ip = if(\n'
        '        incidr(tmp_dst_ip, "10.0.0.0/8"), true,\n'
        '        incidr(tmp_dst_ip, "172.16.0.0/12"), true,\n'
        '        incidr(tmp_dst_ip, "192.168.0.0/16"), true,\n'
        '        false),\n'
        '    xdm.target.port = to_integer(to_number(tmp_dst_port)),\n'
        '    xdm.target.sent_bytes = to_integer(to_number(tmp_rcvd)),\n'
        '    xdm.target.host.device_id = ""\n'
        ';\n'
    ),
    'wt08': (
        '[MODEL: dataset = cisco_tacacs_raw]\n'
        'filter\n'
        '    _raw_log != null\n'
        '| alter\n'
        '    tmp_pri        = to_integer(to_number(arrayindex(regextract(_raw_log, "^<(\\d{1,3})>"), 0))),\n'
        '    tmp_host_5424  = arrayindex(regextract(_raw_log, "^<\\d{1,3}>\\d+\\s+\\S+\\s+(\\S+)\\s"), 0),\n'
        '    tmp_host_3164  = arrayindex(regextract(_raw_log, "^<\\d{1,3}>[A-Za-z]{3}\\s+\\d+\\s+[\\d:]+\\s+(\\S+)\\s"), 0)\n'
        '| alter\n'
        '    tmp_syslog_host_raw = coalesce(tmp_host_5424, tmp_host_3164)\n'
        '| alter\n'
        '    tmp_syslog_host = if(tmp_syslog_host_raw != "-", tmp_syslog_host_raw)\n'
        '| alter\n'
        '    tmp_pri_facility = to_integer(divide(tmp_pri, 8))\n'
        '| alter\n'
        '    tmp_pri_severity = to_integer(subtract(tmp_pri, multiply(tmp_pri_facility, 8)))\n'
        '| alter\n'
        '    tmp_pri_log_level = if(\n'
        '        tmp_pri_severity <= 2, XDM_CONST.LOG_LEVEL_CRITICAL,\n'
        '        tmp_pri_severity = 3,  XDM_CONST.LOG_LEVEL_ERROR,\n'
        '        tmp_pri_severity = 4,  XDM_CONST.LOG_LEVEL_WARNING,\n'
        '        tmp_pri_severity = 5,  XDM_CONST.LOG_LEVEL_NOTICE,\n'
        '        tmp_pri_severity != null, XDM_CONST.LOG_LEVEL_INFORMATIONAL)\n'
        '| alter\n'
        '    tmp_kv_type = arrayindex(regextract(_raw_log, "type=(\\w+)"), 0),\n'
        '    tmp_kv_action = arrayindex(regextract(_raw_log, "action=(\\w+)"), 0),\n'
        '    tmp_kv_user = arrayindex(regextract(_raw_log, "user=\\"([^\\"]+)\\""), 0),\n'
        '    tmp_kv_dvc_ip = arrayindex(regextract(_raw_log, "dvc_ip=([\\d.]+)"), 0),\n'
        '    tmp_kv_src_ip = arrayindex(regextract(_raw_log, "src_ip=([\\d.]+)"), 0),\n'
        '    tmp_kv_reason = arrayindex(regextract(_raw_log, "reason=\\"([^\\"]+)\\""), 0),\n'
        '    tmp_kv_rule = arrayindex(regextract(_raw_log, "rule=\\"([^\\"]+)\\""), 0),\n'
        '    tmp_kv_task = arrayindex(regextract(_raw_log, "task_id=(\\d+)"), 0),\n'
        '    tmp_kv_priv = arrayindex(regextract(_raw_log, "priv_lvl=(\\d+)"), 0),\n'
        '    tmp_kv_cmd = arrayindex(regextract(_raw_log, "cmd=\\"([^\\"]+)\\""), 0),\n'
        '    tmp_kv_elapsed = arrayindex(regextract(_raw_log, "elapsed_time=(\\d+)"), 0),\n'
        '    tmp_az_result = arrayindex(regextract(_raw_log, "Authorization (permitted|denied) for"), 0),\n'
        '    tmp_az_user = arrayindex(regextract(_raw_log, "Authorization (?:permitted|denied) for ([A-Za-z0-9._-]+)"), 0),\n'
        '    tmp_az_ip = arrayindex(regextract(_raw_log, "Authorization (?:permitted|denied) for \\S+ at ([\\d.]+)"), 0),\n'
        '    tmp_az_group = arrayindex(regextract(_raw_log, "group ([^,.]+)"), 0),\n'
        '    tmp_lg_result = arrayindex(regextract(_raw_log, "(Logged in Successfully|Login Failure)"), 0),\n'
        '    tmp_lg_user = arrayindex(regextract(_raw_log, "user=(.+?) from "), 0),\n'
        '    tmp_lg_from_ip = arrayindex(regextract(_raw_log, "from ([\\d.]+) to "), 0),\n'
        '    tmp_lg_to_ip = arrayindex(regextract(_raw_log, " to ([\\d.]+)"), 0)\n'
        '| alter\n'
        '    tmp_user = coalesce(tmp_kv_user, tmp_az_user, tmp_lg_user),\n'
        '    tmp_src_ip = coalesce(tmp_kv_src_ip, tmp_lg_from_ip),\n'
        '    tmp_dvc_ip = coalesce(tmp_kv_dvc_ip, tmp_az_ip, tmp_lg_to_ip),\n'
        '    tmp_outcome_token = coalesce(tmp_kv_action, tmp_az_result, tmp_lg_result),\n'
        '    tmp_oet_kv = if(tmp_kv_type != null, concat(tmp_kv_type, " ", tmp_kv_action)),\n'
        '    tmp_oet_az = if(tmp_az_result != null, concat("Authorization ", tmp_az_result))\n'
        '| alter\n'
        '    tmp_oet = coalesce(tmp_oet_kv, tmp_oet_az, tmp_lg_result)\n'
        '| alter\n'
        '    xdm.observer.vendor = "Cisco",\n'
        '    xdm.observer.product = "Secure ACS TACACS+",\n'
        '    xdm.observer.name = tmp_syslog_host,\n'
        '    xdm.event.log_level = tmp_pri_log_level,\n'
        '    xdm.event.type = if(\n'
        '        tmp_kv_cmd != null, "process",\n'
        '        tmp_oet != null, "authentication",\n'
        '        "GOCORTEX_UNMODELLED"),\n'
        '    xdm.event.tags = if(\n'
        '        tmp_kv_cmd != null, null,\n'
        '        tmp_oet != null, arraycreate(XDM_CONST.EVENT_TAG_AUTHENTICATION),\n'
        '        null),\n'
        '    xdm.event.original_event_type = coalesce(tmp_oet, "GOCORTEX_UNMODELLED"),\n'
        '    xdm.event.operation = if(\n'
        '        tmp_kv_type = "ACCOUNTING", XDM_CONST.OPERATION_TYPE_AUDIT,\n'
        '        tmp_az_result != null, XDM_CONST.OPERATION_TYPE_AUDIT,\n'
        '        tmp_oet != null, XDM_CONST.OPERATION_TYPE_AUTH_LOGIN),\n'
        '    xdm.event.operation_sub_type = if(\n'
        '        tmp_kv_type = "AUTHENTICATION", "password",\n'
        '        tmp_lg_result != null, "password"),\n'
        '    xdm.target.process.command_line = tmp_kv_cmd,\n'
        '    xdm.event.outcome = if(\n'
        '        tmp_outcome_token = "PERMIT", XDM_CONST.OUTCOME_SUCCESS,\n'
        '        tmp_outcome_token = "permitted", XDM_CONST.OUTCOME_SUCCESS,\n'
        '        tmp_outcome_token = "Logged in Successfully", XDM_CONST.OUTCOME_SUCCESS,\n'
        '        tmp_outcome_token = "DENY", XDM_CONST.OUTCOME_FAILED,\n'
        '        tmp_outcome_token = "denied", XDM_CONST.OUTCOME_FAILED,\n'
        '        tmp_outcome_token = "Login Failure", XDM_CONST.OUTCOME_FAILED),\n'
        '    xdm.event.outcome_reason = if(\n'
        '        tmp_kv_reason = "Bad Password", "bad_credentials",\n'
        '        tmp_kv_reason = "No such user", "user_does_not_exist",\n'
        '        tmp_kv_reason != null, tmp_kv_reason),\n'
        '    xdm.event.duration = to_integer(multiply(to_number(tmp_kv_elapsed), 1000)),\n'
        '    xdm.event.description = concat("TACACS+ ", tmp_oet, " for ", tmp_user),\n'
        '    xdm.auth.service = "Universal",\n'
        '    xdm.auth.auth_method = "TACACS+",\n'
        '    xdm.network.application_protocol = "tacacs-plus",\n'
        '    xdm.auth.privilege_level = if(\n'
        '        tmp_kv_priv = "15", XDM_CONST.PRIVILEGE_LEVEL_ADMIN,\n'
        '        tmp_kv_priv != null, XDM_CONST.PRIVILEGE_LEVEL_USER),\n'
        '    xdm.source.user.upn = if(\n'
        '        tmp_user contains "@", tmp_user,\n'
        '        tmp_user != null, concat(tmp_user, "@localhost")),\n'
        '    // Identity mirror (recommended tier): same derivations, appended beside user.* -- never instead of it.\n'
        '    xdm.source.identity.upn = if(\n'
        '        tmp_user contains "@", tmp_user,\n'
        '        tmp_user != null, concat(tmp_user, "@localhost")),\n'
        '    xdm.source.user.identity_type = if(\n'
        '        tmp_user != null, XDM_CONST.IDENTITY_TYPE_USER,\n'
        '        XDM_CONST.IDENTITY_TYPE_UNKNOWN),\n'
        '    xdm.source.identity.identity_type = if(\n'
        '        tmp_user != null, XDM_CONST.IDENTITY_TYPE_USER,\n'
        '        XDM_CONST.IDENTITY_TYPE_UNKNOWN),\n'
        '    xdm.source.user.user_type = if(\n'
        '        tmp_user = null, XDM_CONST.USER_TYPE_REGULAR,\n'
        '        tmp_user ~= "\\$$", XDM_CONST.USER_TYPE_MACHINE_ACCOUNT,\n'
        '        lowercase(tmp_user) ~= "^svc[-_.]|service|gserviceaccount",\n'
        '            XDM_CONST.USER_TYPE_SERVICE_ACCOUNT,\n'
        '        XDM_CONST.USER_TYPE_REGULAR),\n'
        '    xdm.source.identity.user_type = if(\n'
        '        tmp_user = null, XDM_CONST.USER_TYPE_REGULAR,\n'
        '        tmp_user ~= "\\$$", XDM_CONST.USER_TYPE_MACHINE_ACCOUNT,\n'
        '        lowercase(tmp_user) ~= "^svc[-_.]|service|gserviceaccount",\n'
        '            XDM_CONST.USER_TYPE_SERVICE_ACCOUNT,\n'
        '        XDM_CONST.USER_TYPE_REGULAR),\n'
        '    xdm.source.user.username = tmp_user,\n'
        '    xdm.source.identity.username = tmp_user,\n'
        '    xdm.source.user.groups = if(tmp_az_group != null, arraycreate(tmp_az_group), null),\n'
        '    xdm.source.ipv4 = tmp_src_ip,\n'
        '    xdm.source.port = to_integer(0),\n'
        '    xdm.target.ipv4 = coalesce(tmp_dvc_ip, ""),\n'
        '    xdm.target.port = to_integer(0),\n'
        '    xdm.target.resource.name = tmp_dvc_ip,\n'
        '    xdm.network.ip_protocol = XDM_CONST.IP_PROTOCOL_TCP,\n'
        '    xdm.network.session_id = tmp_kv_task,\n'
        '    xdm.network.rule = tmp_kv_rule\n'
        ';\n'
    ),
    'wt16': (
        '[MODEL: dataset = nokia_nfmp_raw]\n'
        'filter\n'
        '    _raw_log != null\n'
        '| alter\n'
        '    // Stage 0 -- syslog envelope, relay-aware and prepend-robust\n'
        '    tmp_pri = to_integer(to_number(arrayindex(regextract(_raw_log, "^.*<(\\d{1,3})>[A-Za-z]{3}\\s+\\d+\\s+[\\d:]+"), 0))),\n'
        '    tmp_host_3164 = arrayindex(regextract(_raw_log, "^.*<\\d{1,3}>[A-Za-z]{3}\\s+\\d+\\s+[\\d:]+\\s+(\\S+)\\s"), 0)\n'
        '| alter\n'
        '    tmp_syslog_host = if(tmp_host_3164 != "-", tmp_host_3164)\n'
        '| alter\n'
        '    tmp_pri_facility = if(tmp_pri != null, to_integer(divide(tmp_pri, 8)))\n'
        '| alter\n'
        '    tmp_pri_sev = if(tmp_pri != null, to_integer(subtract(tmp_pri, multiply(tmp_pri_facility, 8))))\n'
        '| alter\n'
        "    // Stage 1 -- the application's OWN header, each field on its real delimiter\n"
        '    tmp_app_comp = arrayindex(regextract(_raw_log, "NFM-P-(\\w+):"), 0),\n'
        '    tmp_app_sev = arrayindex(regextract(_raw_log, "\\d{2}:\\d{2}:\\d{2}\\s+\\d+\\s+[+\\-]\\d{4}><([IWE])>"), 0),\n'
        '    tmp_app_thread = arrayindex(regextract(_raw_log, "><[IWE]><[^>]*><([^>]*)>"), 0),\n'
        '    tmp_app_class_raw = arrayindex(regextract(_raw_log, "><[IWE]><[^>]*><[^>]*><([^>]*)>"), 0)\n'
        '| alter\n'
        '    // an EMPTY class field is not a value -- null it so the catch-all applies\n'
        '    tmp_app_class = if(tmp_app_class_raw != "", tmp_app_class_raw)\n'
        '| alter\n'
        '    // Stage 2 -- classify on the CLASS, never on the message prose\n'
        '    tmp_is_audit = if(tmp_app_class contains "sysact.ActivityTask", "y"),\n'
        '    tmp_is_mediation = if(tmp_app_class contains "server.mediator", "y"),\n'
        '    tmp_is_continuation = if(tmp_app_sev = null, "y")\n'
        '| alter\n'
        '    // the audit record: named actor, verb, target object, outcome\n'
        '    tmp_audit_user = arrayindex(regextract(_raw_log, "User Activity for User:\\s+(\\S+)"), 0),\n'
        '    tmp_audit_type = arrayindex(regextract(_raw_log, "\\sType:\\s+(.*\\S)\\s+ObjectId:"), 0),\n'
        '    tmp_audit_object = arrayindex(regextract(_raw_log, "\\sObjectId:\\s+(\\S+)"), 0),\n'
        '    tmp_audit_state = arrayindex(regextract(_raw_log, "\\sState:\\s+(\\w+)"), 0),\n'
        '    // the management address: bound on the CONTENT, not on the bracket --\n'
        '    // the vendor writes "[198.51.100.28 ]" with the space inside it\n'
        '    tmp_mgmt_ip = arrayindex(regextract(_raw_log, "management IP Address \\[\\s*(\\d{1,3}(?:\\.\\d{1,3}){3})\\s*\\]"), 0),\n'
        '    tmp_ne_ip = arrayindex(regextract(_raw_log, "\\bNE:\\s*(\\d{1,3}(?:\\.\\d{1,3}){3})"), 0)\n'
        '| alter\n'
        '    tmp_target_ip = coalesce(tmp_mgmt_ip, tmp_ne_ip)\n'
        '| alter\n'
        '    xdm.observer.vendor = "Nokia",\n'
        '    xdm.observer.product = "NFM-P",\n'
        '    xdm.observer.name = tmp_syslog_host,\n'
        '    xdm.event.log_level = if(\n'
        '        tmp_app_sev = "E", XDM_CONST.LOG_LEVEL_ERROR,\n'
        '        tmp_app_sev = "W", XDM_CONST.LOG_LEVEL_WARNING,\n'
        '        tmp_app_sev = "I", XDM_CONST.LOG_LEVEL_INFORMATIONAL,\n'
        '        tmp_pri_sev != null and tmp_pri_sev <= 3, XDM_CONST.LOG_LEVEL_ERROR,\n'
        '        tmp_pri_sev != null and tmp_pri_sev = 4, XDM_CONST.LOG_LEVEL_WARNING,\n'
        '        tmp_pri_sev != null, XDM_CONST.LOG_LEVEL_INFORMATIONAL),\n'
        '    xdm.event.type = if(\n'
        '        tmp_is_audit != null, "nfmp_user_activity",\n'
        '        tmp_is_mediation != null, "nfmp_mediation",\n'
        '        tmp_is_continuation != null, "nfmp_continuation",\n'
        '        "nfmp_platform"),\n'
        '    // the CLASS is the per-event identity; the prose never is\n'
        '    xdm.event.original_event_type = coalesce(tmp_app_class, "GOCORTEX_UNMODELLED"),\n'
        '    // the thread records the access channel a privileged operation arrived on\n'
        '    xdm.source.process.name = tmp_app_thread,\n'
        '    xdm.source.application.name = tmp_app_comp,\n'
        '    // the audit trail is a COMMAND EXECUTION, not a login\n'
        '    xdm.source.user.username = tmp_audit_user,\n'
        '    xdm.target.process.command_line = if(\n'
        '        tmp_is_audit != null,\n'
        '        concat(coalesce(tmp_audit_type, "?"), " ", coalesce(tmp_audit_object, "?"))),\n'
        '    xdm.event.operation = if(tmp_is_audit != null, XDM_CONST.OPERATION_TYPE_AUDIT),\n'
        '    xdm.event.outcome = if(\n'
        '        tmp_audit_state = "Success", XDM_CONST.OUTCOME_SUCCESS,\n'
        '        tmp_audit_state != null, XDM_CONST.OUTCOME_FAILED,\n'
        '        tmp_app_sev = "E", XDM_CONST.OUTCOME_FAILED),\n'
        '    xdm.target.ipv4 = tmp_target_ip,\n'
        '    // NO xdm.event.tags: this source carries no authentication and no\n'
        '    // transport flow, so no story tag applies (see the walkthrough)\n'
        '    xdm.event.description = tmp_app_class\n'
        ';\n'
    ),
    'fx_env': (
        '// SPDX-FileCopyrightText: GoCortexIO\n'
        '// SPDX-License-Identifier: AGPL-3.0-or-later\n'
        '//\n'
        '// Fixture: the canonical syslog Stage 0 envelope (references/syslog-envelope.md).\n'
        '// Anchors on the PRI token, never on a vendor literal; decodes the priority\n'
        '// into facility / severity with function-form arithmetic; and bands the\n'
        '// severity onto the XDM_CONST log levels. Used by test_syslog_envelope.py to\n'
        '// prove <134> -> severity 6 (Informational) and <12> -> severity 4 (Warning)\n'
        '// in the offline verifier, and to prove the idiom lints WARN-040 / WARN-041\n'
        '// clean.\n'
        '\n'
        '[MODEL: dataset=demo_raw]\n'
        'filter\n'
        '    _raw_log != null\n'
        '| alter\n'
        '    tmp_pri        = to_integer(to_number(coalesce(arrayindex(regextract(_raw_log, "^.*<(\\d{1,3})>[A-Za-z]{3}\\s+\\d+\\s+[\\d:]+"), 0), arrayindex(regextract(_raw_log, "^<(\\d{1,3})>"), 0)))),\n'
        '    tmp_host_5424  = arrayindex(regextract(_raw_log, "^<\\d{1,3}>\\d+\\s+\\S+\\s+(\\S+)\\s"), 0),\n'
        '    tmp_host_3164  = arrayindex(regextract(_raw_log, "^.*<\\d{1,3}>[A-Za-z]{3}\\s+\\d+\\s+[\\d:]+\\s+(\\S+)\\s"), 0)\n'
        '| alter\n'
        '    tmp_syslog_host_raw = coalesce(tmp_host_5424, tmp_host_3164)\n'
        '| alter\n'
        '    tmp_syslog_host = if(tmp_syslog_host_raw != "-", tmp_syslog_host_raw)\n'
        '| alter\n'
        '    tmp_pri_facility = to_integer(divide(tmp_pri, 8))\n'
        '| alter\n'
        '    tmp_pri_severity = to_integer(subtract(tmp_pri, multiply(tmp_pri_facility, 8)))\n'
        '| alter\n'
        '    tmp_pri_log_level = if(\n'
        '        tmp_pri_severity <= 2, XDM_CONST.LOG_LEVEL_CRITICAL,\n'
        '        tmp_pri_severity = 3,  XDM_CONST.LOG_LEVEL_ERROR,\n'
        '        tmp_pri_severity = 4,  XDM_CONST.LOG_LEVEL_WARNING,\n'
        '        tmp_pri_severity = 5,  XDM_CONST.LOG_LEVEL_NOTICE,\n'
        '        tmp_pri_severity != null, XDM_CONST.LOG_LEVEL_INFORMATIONAL),\n'
        '    tmp_pri_sev_band = if(\n'
        '        tmp_pri_severity <= 2, "Critical",\n'
        '        tmp_pri_severity = 3,  "High",\n'
        '        tmp_pri_severity = 4,  "Medium",\n'
        '        tmp_pri_severity != null, "Low")\n'
        '| alter\n'
        '    xdm.observer.vendor = "Acme",\n'
        '    xdm.event.type = "ALERT",\n'
        '    xdm.observer.name = tmp_syslog_host,\n'
        '    xdm.event.log_level = tmp_pri_log_level,\n'
        '    xdm.alert.severity = tmp_pri_sev_band,\n'
        '    xdm.event.id = to_string(tmp_pri_severity)\n'
        ';\n'
    ),
    'fx_nokia': (
        '// SPDX-FileCopyrightText: GoCortexIO\n'
        '// SPDX-License-Identifier: AGPL-3.0-or-later\n'
        '//\n'
        '// Nokia NFM-P (NSP) management-plane application log carried over syslog.\n'
        '[MODEL: dataset = nokia_nfmp_raw]\n'
        'filter\n'
        '    _raw_log != null\n'
        '| alter\n'
        '    // Stage 0 -- syslog envelope, relay-aware and prepend-robust\n'
        '    tmp_pri = to_integer(to_number(arrayindex(regextract(_raw_log, "^.*<(\\d{1,3})>[A-Za-z]{3}\\s+\\d+\\s+[\\d:]+"), 0))),\n'
        '    tmp_host_3164 = arrayindex(regextract(_raw_log, "^.*<\\d{1,3}>[A-Za-z]{3}\\s+\\d+\\s+[\\d:]+\\s+(\\S+)\\s"), 0)\n'
        '| alter\n'
        '    tmp_syslog_host = if(tmp_host_3164 != "-", tmp_host_3164)\n'
        '| alter\n'
        '    tmp_pri_facility = if(tmp_pri != null, to_integer(divide(tmp_pri, 8)))\n'
        '| alter\n'
        '    tmp_pri_sev = if(tmp_pri != null, to_integer(subtract(tmp_pri, multiply(tmp_pri_facility, 8))))\n'
        '| alter\n'
        "    // Stage 1 -- the application's OWN header, each field on its real delimiter\n"
        '    tmp_app_comp = arrayindex(regextract(_raw_log, "NFM-P-(\\w+):"), 0),\n'
        '    tmp_app_sev = arrayindex(regextract(_raw_log, "\\d{2}:\\d{2}:\\d{2}\\s+\\d+\\s+[+\\-]\\d{4}><([IWE])>"), 0),\n'
        '    tmp_app_thread = arrayindex(regextract(_raw_log, "><[IWE]><[^>]*><([^>]*)>"), 0),\n'
        '    tmp_app_class_raw = arrayindex(regextract(_raw_log, "><[IWE]><[^>]*><[^>]*><([^>]*)>"), 0)\n'
        '| alter\n'
        '    // an EMPTY class field is not a value -- null it so the catch-all applies\n'
        '    tmp_app_class = if(tmp_app_class_raw != "", tmp_app_class_raw)\n'
        '| alter\n'
        '    // Stage 2 -- classify on the CLASS, never on the message prose\n'
        '    tmp_is_audit = if(tmp_app_class contains "sysact.ActivityTask", "y"),\n'
        '    tmp_is_mediation = if(tmp_app_class contains "server.mediator", "y"),\n'
        '    tmp_is_continuation = if(tmp_app_sev = null, "y")\n'
        '| alter\n'
        '    // the audit record: named actor, verb, target object, outcome\n'
        '    tmp_audit_user = arrayindex(regextract(_raw_log, "User Activity for User:\\s+(\\S+)"), 0),\n'
        '    tmp_audit_type = arrayindex(regextract(_raw_log, "\\sType:\\s+(.*\\S)\\s+ObjectId:"), 0),\n'
        '    tmp_audit_object = arrayindex(regextract(_raw_log, "\\sObjectId:\\s+(\\S+)"), 0),\n'
        '    tmp_audit_state = arrayindex(regextract(_raw_log, "\\sState:\\s+(\\w+)"), 0),\n'
        '    // the management address: bound on the CONTENT, not on the bracket --\n'
        '    // the vendor writes "[198.51.100.28 ]" with the space inside it\n'
        '    tmp_mgmt_ip = arrayindex(regextract(_raw_log, "management IP Address \\[\\s*(\\d{1,3}(?:\\.\\d{1,3}){3})\\s*\\]"), 0),\n'
        '    tmp_ne_ip = arrayindex(regextract(_raw_log, "\\bNE:\\s*(\\d{1,3}(?:\\.\\d{1,3}){3})"), 0)\n'
        '| alter\n'
        '    tmp_target_ip = coalesce(tmp_mgmt_ip, tmp_ne_ip)\n'
        '| alter\n'
        '    xdm.observer.vendor = "Nokia",\n'
        '    xdm.observer.product = "NFM-P",\n'
        '    xdm.observer.name = tmp_syslog_host,\n'
        '    xdm.event.log_level = if(\n'
        '        tmp_app_sev = "E", XDM_CONST.LOG_LEVEL_ERROR,\n'
        '        tmp_app_sev = "W", XDM_CONST.LOG_LEVEL_WARNING,\n'
        '        tmp_app_sev = "I", XDM_CONST.LOG_LEVEL_INFORMATIONAL,\n'
        '        tmp_pri_sev != null and tmp_pri_sev <= 3, XDM_CONST.LOG_LEVEL_ERROR,\n'
        '        tmp_pri_sev != null and tmp_pri_sev = 4, XDM_CONST.LOG_LEVEL_WARNING,\n'
        '        tmp_pri_sev != null, XDM_CONST.LOG_LEVEL_INFORMATIONAL),\n'
        '    xdm.event.type = if(\n'
        '        tmp_is_audit != null, "nfmp_user_activity",\n'
        '        tmp_is_mediation != null, "nfmp_mediation",\n'
        '        tmp_is_continuation != null, "nfmp_continuation",\n'
        '        "nfmp_platform"),\n'
        '    // the CLASS is the per-event identity; the prose never is\n'
        '    xdm.event.original_event_type = coalesce(tmp_app_class, "GOCORTEX_UNMODELLED"),\n'
        '    // the thread records the access channel a privileged operation arrived on\n'
        '    xdm.source.process.name = tmp_app_thread,\n'
        '    xdm.source.application.name = tmp_app_comp,\n'
        '    // the audit trail is a COMMAND EXECUTION, not a login\n'
        '    xdm.source.user.username = tmp_audit_user,\n'
        '    xdm.target.process.command_line = if(\n'
        '        tmp_is_audit != null,\n'
        '        concat(coalesce(tmp_audit_type, "?"), " ", coalesce(tmp_audit_object, "?"))),\n'
        '    xdm.event.operation = if(tmp_is_audit != null, XDM_CONST.OPERATION_TYPE_AUDIT),\n'
        '    xdm.event.outcome = if(\n'
        '        tmp_audit_state = "Success", XDM_CONST.OUTCOME_SUCCESS,\n'
        '        tmp_audit_state != null, XDM_CONST.OUTCOME_FAILED,\n'
        '        tmp_app_sev = "E", XDM_CONST.OUTCOME_FAILED),\n'
        '    xdm.target.ipv4 = tmp_target_ip,\n'
        '    // NO xdm.event.tags: this source carries no authentication and no\n'
        '    // transport flow, so no story tag applies (see the walkthrough)\n'
        '    xdm.event.description = tmp_app_class\n'
        ';\n'
    ),
}

ORACLE_SHA256 = {
    'page': '4b7dd657dc2af7e5fe3a8effd514a7d6d52c4d1b05aaa3f34ef6066de3c2550c',
    'r5': '3009e8058ae7118b0c888ebdbac9b73564ce2d20f6f3b895a579787b4818fdeb',
    'r11': '49857ad87a8ee23b65dc00e95739f628ba4dc8af29153ab36e57496b407f962f',
    'scaffold': 'a797b09c7a92a93c9da360822612e1c17518e0b2f95f960ebe134d85e58400e2',
    'wt07': 'fdf75ea6ce50bcf24326e8319c8bcf0608a17abfe792a1593f05ce9aaa3c671c',
    'wt08': '0e79a5ba2a21870849b7881bc62714b047cde47150225fe2447cd808b90967c4',
    'wt16': '67fa381fac06465151ad4e1369fa99ff9cdb5e55174573e8d89103398ffe71f2',
    'fx_env': 'd05d701af46a39730e665f114be4572ebf399603a8687df6ae0330992dc710ed',
    'fx_nokia': 'dc3a33e51f44588a69c66fab981a6778becf9914c532c8d8d990ed8dbbb7a5c5',
}
