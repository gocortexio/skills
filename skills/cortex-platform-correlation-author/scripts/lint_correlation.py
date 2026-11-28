#!/usr/bin/env python3
# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Predicates that judge one correlation rule from its own text.

Every function here answers a question about a PARSED correlation document and nothing else: it
is handed the loaded YAML, and optionally a `dataset -> assigned xdm.* fields` map, which may also
say what each field can carry (THE MODELLED MAP CONTRACT, above `category_problems`), and returns
findings as sentences. None of it reads a repository, walks a directory, or knows what a pack
looks like. That is the whole boundary: a cause reachable from the RULE TEXT is this bundle's, a
cause needing the pack's FILES is the caller's.

WHY THESE LIVE HERE NOW. They were first written inside a pack-building method, beside the
release gate that calls them, because this bundle did not exist. The correlation SUBJECT moved
here first -- suppression keys, thresholds, alert fields, provenance, archetypes -- and the code
that judges that subject followed. What did NOT follow is the half that reads files: building the
modelled-field map by parsing every `.xif` in a repository, and walking
`Packs/*/CorrelationRules/*.yml`, are both statements about a repository layout this bundle has
no opinion about.

HOW A CALLER USES THEM. A caller that builds packs computes the modelled map from its own pack
files, passes it in, reads the findings back, and applies its OWN severity policy -- which is why
the same finding can be a refusal there and a notice here without either side being wrong. That
is deliberate, and it is how a release gate consumes `cortex-platform-xdm-author`'s linter too:
the instrument decides WHAT is true, the gate decides what to do about it.

FOUR LABELS ARE AN INTERFACE, AND STAY. A22, A41, A47 and N21 name checks this file defines: A22
a field named outside the query that the query does not emit, A41 the suppression key's entity
test, A47 the alert-field mapping, N21 a query fragment leaked into a prose field. Some finding
text carries A41 and A47, and three docstrings open with `LAW` and A41, N21 or A47, because an
importing caller matches on them; renaming one breaks that caller, so they change only with it.
They are labels, and nothing in this file rests on a page that defines them anywhere else.

Every predicate that needs the query's STRUCTURE -- its columns, groups, datasets and pinned
filters -- reads it through one model of its pipeline (XQL COLUMN FLOW, below).

Nothing here imports from another bundle, so this file runs wherever this skill is installed.

Usage: lint_correlation.py [--format json] [--modelled <map.json>] <correlation.yml> ...
"""

import fnmatch
import functools
import json
import pathlib
import re
import sys
from collections import namedtuple
# NOT imported at module level, deliberately. `_load()` below carries a guarded import that
# prints "PyYAML is required to read a correlation file" -- and a bare import here executed
# first, so that guard could never fire and the module failed with ModuleNotFoundError before
# any of its own error handling was reached. A check that cannot report its own missing
# dependency is the same shape as a check that cannot run.

# Keys that must never load as null. A correlation with any of these absent installs
# incomplete, and the usual cause is punctuation rather than an omission.
REQUIRED_SCALARS = ("name", "xql_query")

# Where a number is allowed to come from. A rule carrying a threshold must say which.
THRESHOLD_PROVENANCE = r"threshold|measured|gap|chosen|operating point|existence guard"

# The provenance block's required set, enforced on the ONE part of it that is unambiguous: a
# claim of external corroboration has to be traceable to something. The reason -- provenance
# must separate CORROBORATED (others write this rule) from OBSERVED (this happened), and only
# the second is evidence. A corroboration claim with no link is neither, because nobody can
# check it, and it reads as the stronger of the two.
#
# Deliberately NOT a blanket "every rule needs a URL". Measured across the shipped corpus, that
# would flag 14 of 74 rules including correct ones: a licence-violation rule maps to no ATT&CK
# technique, and a rule whose basis is this estate's own measurement has no external link to
# give. Requiring the link only where the rule CLAIMS corroboration flags 3 of 74, and all three
# are genuine -- one of them claiming "corroborated by external rule sets" and citing none.
#
# It flagged a FOURTH, and that one was the check's own defect rather than the rule's: see the
# DISCLAIMER note below. Nobody counted it as a false positive at the time because the rule was
# reworded to clear the release, which is why the count above reads as clean.
#
# The rules it correctly leaves alone are the point. One states "Basis: ORIGINAL. Reasoned by
# analogy ... named rather than given a loose technique citation implying corroboration it does
# not have", which is exemplary provenance and carries no link because it is owed none.
# `rule set` carries a second reading this pattern could not see. As a plural NOUN ("corroborated
# by external rule sets") it is the claim. As a VERB it is the opposite -- "the modelling rule sets
# it from the audit record" cites an artefact in this pack, which is the strongest provenance a
# rule can have, and it was being flagged as an unsupported claim of external support.
#
# That is the DISCLAIMER defect again in a new place: a check that punishes correct English teaches
# authors to write worse comments to clear the gate. Both readings were found in one review, by an
# author who then had to reword accurate prose twice.
#
# The lookbehinds name the artefacts THIS repository writes; the lookahead catches the verb by its
# object. Each lookbehind is separately fixed-width, which Python's `re` requires.
_RULE_SET = (
    r"(?<!modelling )(?<!modeling )(?<!parsing )(?<!correlation )"
    r"rule sets?\b(?! +(?:it|them|this|that|the|a|an|_)\b)"
)
CORROBORATION_CLAIM = (
    r"corroborat|advisory|\bCISA\b|library pattern|" + _RULE_SET + r"|\bsigma\b|\bsplunk\b"
    r"|consultation|published"
)
SOURCE_LINK = r"https?://"

# A DENIAL of corroboration is not a claim of it, and the first version of this check could not
# tell them apart: it matched the substring and flagged the rule quoted above for the very
# sentence in which it disclaims the support it is being accused of claiming.
#
# The damage is the incentive, not the one finding. "Basis: ORIGINAL, no external corroboration"
# failed the gate and saying nothing about corroboration at all passed it, so the check rewarded
# silence on exactly the axis the corroborated-or-observed split exists to make explicit. It was
# not hypothetical for long: a shipped rule had "implying corroboration it does not have"
# reworded to "implying external support it does not have" to clear the gate, which is a
# detection gate teaching an author to write vaguer provenance.
#
# Two bounds, both deliberate. The scope below is PERMISSIVE where it is unsure, so a claim can
# still be talked past it by putting a denial in its clause; that direction is the right one to
# fail in, because a claim that slips through is caught by the next person to read the rule and
# a punished disclaimer is caught by nobody. And a single URL anywhere in the block still excuses
# every claim in it, which is the pre-existing shape of the check and is not addressed here.
DISCLAIMER = (
    r"\bno\b|\bnot\b|\bnone\b|\bnever\b|\bnothing\b|\bneither\b|\bnor\b|\bwithout\b"
    r"|\blacks?\b|\blacking\b|\babsent\b"
)

# What ends a clause, for the purpose of deciding whether a denial governs a claim. Punctuation,
# and any connective, because a connective is where English stops talking about one thing and
# starts on another. That bound is what keeps the check honest in both directions: "corroborated
# by external rule sets, but no incident sits behind it" ASSERTS in its first clause, and a
# looser scope that accepted a negation anywhere in the sentence would let it through.
#
# "yet" belongs on this list as a contrast word and is deliberately off it, because it is also
# a temporal adverb: it splits "not yet corroborated" into a denial and a bare claim and flags
# the claim, which is the exact defect this scoping exists to fix. Its contrastive use always
# follows a comma in practice, and the comma already breaks the clause.
CLAUSE_END = r"[.;,]|\b(?:and|but|with|though|although|whereas|while|however)\b"

# A provenance block is labelled fields whose values wrap onto indented continuation
# lines. A line break inside a field is therefore not a boundary, and the start of the next
# field is. Bounded to a short label so an ordinary prose colon is not mistaken for one.
FIELD_LABEL = r"([A-Za-z][A-Za-z &/]{0,23}):\s*(.*)"


# =================================================================================================
# XQL COLUMN FLOW
#
# One reading of a query, shared by every predicate that needs the query's STRUCTURE: its
# columns, its groups, the datasets it reads and the filters that pin a field. The readers it
# replaced each found that structure with their own pattern over the raw text, and they
# disagreed. The group of the last `comp` came back empty whenever `by` shared the comp's line,
# and as comment text when a comment followed it; a `comp` inside a join subquery was read as the
# rule's own group; a `|` inside a string literal ended a stage.
#
# The query is read once. Comments are blanked outside string literals, keeping every offset so a
# stage can name its line; stages split only on a `|` at bracket depth 0; a `join` or `union`
# subquery is walked as a pipeline of its own. After every stage the model holds the ROW: which
# columns exist, whether that list is complete, and for each column its KIND (scalar, array, or
# an array on some rows) and its LINEAGE, meaning which source fields its value comes from and in
# what role:
#
#   value    the value IS one of that source's values, perhaps re-shaped: values(), min(),
#            coalesce(), an if() branch, lowercase(), a `by` key, a rename
#   derived  built from it but not its value: concat(), regextract(), arraystring(), split(),
#            to_epoch(), and ANY function this model does not know, so lineage can never grant
#            a clear it cannot see
#   measure  a number or truth about it: count_distinct(), array_length(), a comparison, the
#            condition of an if()
#
# NOTHING HERE JUDGES A RULE. The predicates below read it; this section only records.
#
# IT ABSTAINS RATHER THAN GUESSES, which is what keeps it from refusing correct content. A row it
# cannot read is UNKNOWN: `has()` answers None, and a refusing predicate may act only on False.
# A walk that fails, or a query whose text can be read more than one way, sets `Flow.error`, and
# every reader that used to find the structure by pattern then answers exactly as it did before
# this model existed. A `Flow.error` is never itself a finding.
#
# The lexical question that has two answers is the backslash. XQL's documentation says a string
# in single double quotes processes no escape sequences, so `"\test\"` is a complete literal;
# shipped XQL elsewhere writes `\"` as an escaped quote. Both readings occur in real content, so
# a query whose string literals hold a backslash before a double quote, or whose literal,
# backticked name or block comment never closes, is not read by this model at all.
#
# Not a parser for XQL, and its limits are stated rather than hidden:
#   - join and union semantics are the documentation's, not an installed correlation's, so the
#     row after either is marked incomplete until a projection declares it again;
#   - an inner query inside a stage argument (`filter x in (dataset = y | ...)`) is not read, and
#     makes the whole query abstain;
#   - XDM field TYPES (IPv4 against IPv6, string against integer) are not modelled. They are
#     cortex-platform-xdm-author's schema, which this bundle may not read; the array-typed XDM
#     paths below are carried as a pattern for the same reason;
#   - every name lookup falls back to a case-insensitive match, so a case-only difference is
#     never refused.
#
# Function and class names here are chosen not to collide with an importing caller's own
# function names, because a law census there merges its functions with this file's by name.

VALUE, DERIVED, MEASURE = "value", "derived", "measure"
_ROLE_RANK = {MEASURE: 0, DERIVED: 1, VALUE: 2}

SCALAR, ARRAY, MIXED, UNKNOWN, NULL = "scalar", "array", "mixed", "unknown", "null"

#: XDM paths whose schema type is an array: the 31 array-typed paths of the XDM schema, carried as
#: a pattern rather than read from cortex-platform-xdm-author, because each bundle ships alone.
XDM_ARRAY_FIELD = re.compile(
    r"^xdm\.(?:source|target|intermediate)\.host\."
    r"(?:ipv4_addresses|ipv4_public_addresses|ipv6_addresses|ipv6_public_addresses|mac_addresses)$"
    r"|^xdm\.(?:source|target|intermediate)\.user\.(?:groups|roles)$"
    r"|^xdm\.(?:event\.tags|alert\.mitre_tactics|alert\.mitre_techniques|alert\.risks"
    r"|database\.tables|email\.bcc|email\.cc|email\.recipients|network\.protocol_layers"
    r"|logon\.assigned_rights)$")

#: System columns the platform keeps on a row it has not aggregated. `fields` cannot exclude them.
#: The dataset list is the common ones, named so their lineage can be followed; it is NOT the
#: whole set. The documentation says a dataset query returns "all current system fields", stated
#: or not, and upstream content reads others (`_collector_name`, `_reporting_device_name`,
#: `_final_reporting_device_ip`), so on a raw row no comp has closed ANY name beginning `_` is
#: one the model cannot rule out (`Row.system_open`). A datamodel query adds `_time` alone, and a
#: comp drops every system field, `_time` included.
SYSTEM_COLUMNS_DATASET = ("_time", "_insert_time", "_raw_log", "_product", "_vendor", "_tag",
                          "_snapshot_id", "_snapshot_log_count", "_snapshot_collection_ts", "_id")
SYSTEM_COLUMNS_DATAMODEL = ("_time",)

# The function table: name -> (argument roles, result kind).
#   argument roles: "all:<role>" for every argument; "first" (argument 0 carries VALUE, the rest
#   MEASURE); "first-derived" (argument 0 carries DERIVED, the rest MEASURE); "if" (the value
#   positions carry VALUE, the conditions MEASURE).
#   result kind: SCALAR, ARRAY, "arg0" (a scalar where argument 0 is one, unknown otherwise),
#   "args" (the combined kind of the VALUE arguments), "element" (a scalar element of an array
#   argument).
_FUNCTIONS = {}


def _fn(names, roles, kind):
    for n in names.split():
        _FUNCTIONS[n] = (roles, kind)


# Aggregates (comp) and their windowcomp cousins.
_fn("values list", "all:" + VALUE, ARRAY)
_fn("first last min max any earliest latest first_value last_value lag", "first", "arg0")
_fn("count count_distinct approx_count sum avg median stddev stddev_sample stddev_population "
    "var variance rank row_number", "all:" + MEASURE, SCALAR)
_fn("approx_quantiles", "all:" + MEASURE, ARRAY)
_fn("approx_top", "first", ARRAY)
# Value-preserving functions.
_fn("coalesce", "all:" + VALUE, "args")
_fn("if", "if", "args")
_fn("to_string lowercase uppercase trim ltrim rtrim", "first", "arg0")
_fn("arraydistinct arraymerge arrayfilter", "first", ARRAY)
_fn("arrayconcat arraycreate", "all:" + VALUE, ARRAY)
_fn("arrayindex", "first", "element")
# Re-shaped into something that is no longer one of the source's values: a joined display string,
# or the pieces of one value. `arraystring(values(user), ", ")` names several accounts in one
# string and `arrayindex(split(user, "@"), 1)` is a domain, so neither carries the user's value.
_fn("arraystring", "first-derived", SCALAR)
_fn("split", "first-derived", ARRAY)
# Derived: built from the input, but not its value.
_fn("regextract json_extract_array json_extract_scalar_array arraymap arrayrange",
    "all:" + DERIVED, ARRAY)
_fn("concat format_string replace replex regexcapture json_extract json_extract_scalar "
    "to_json_string to_integer to_number to_float to_boolean to_timestamp parse_timestamp "
    "format_timestamp to_epoch extract_time date_floor timestamp_diff timestamp_seconds "
    "extract_url_host extract_url_pub_suffix extract_url_registered_domain string_count "
    "object_create object_merge len uri_parse", "all:" + DERIVED, SCALAR)
# Measures: a number or truth about the input.
_fn("array_length arrayindexof array_all array_any incidr incidr6 add subtract multiply divide "
    "floor ceil round pow abs", "all:" + MEASURE, SCALAR)
_fn("current_time rand", "all:" + MEASURE, SCALAR)

# Comparison and boolean operators. An expression that applies one at its top level is a truth
# or a number, so every path it reads is MEASURED, never carried.
_OPERATOR_WORDS = {"and", "or", "not", "in", "contains", "incidr", "incidr6"}
_LITERAL_WORDS = {"null", "true", "false"}


# --- lexing ------------------------------------------------------------------------------------

def _lex(q, escapes=True):
    """One lexical reading of `q`: (text, pipes, unclosed, escaped_quote).

    `text` is `q` with every comment blanked, keeping its length and line breaks. `pipes` are the
    offsets of every `|` at bracket depth 0 outside literals. `unclosed` names what never closes
    (a string literal, a backticked name, a block comment), or is None. `escaped_quote` is True
    when, reading backslash as an escape, a literal holds a backslash before a double quote.

    `escapes` chooses the reading of a backslash inside a literal. With it, `\\x` is one escaped
    character; without it, a backslash is an ordinary character, as XQL's documentation says of
    a string in single double quotes.
    """
    q = q or ""
    out, n, i, depth = list(q), len(q), 0, 0
    pipes, unclosed, escaped_quote = [], None, False
    while i < n:
        c = q[i]
        if q.startswith('"""', i) or c == '"':
            triple = q.startswith('"""', i)
            j = i + (3 if triple else 1)
            while j < n and not (q.startswith('"""', j) if triple else q[j] == '"'):
                if escapes and q[j] == "\\" and j + 1 < n:
                    escaped_quote = escaped_quote or q[j + 1] == '"'
                    j += 2
                else:
                    j += 1
            if j >= n:
                unclosed = "a triple-quoted string" if triple else "a string literal"
                break
            i = j + (3 if triple else 1)
        elif c == "`":
            j = q.find("`", i + 1)
            if j < 0:
                unclosed = "a backticked name"
                break
            i = j + 1
        elif q.startswith("//", i):
            j = q.find("\n", i)
            j = n if j < 0 else j
            for k in range(i, j):
                out[k] = " "
            i = j
        elif q.startswith("/*", i):
            j = q.find("*/", i + 2)
            if j < 0:
                unclosed = "a block comment"
                break
            for k in range(i, j + 2):
                if out[k] != "\n":
                    out[k] = " "
            i = j + 2
        else:
            if c in "([{":
                depth += 1
            elif c in ")]}":
                depth -= 1
            elif c == "|" and depth == 0:
                pipes.append(i)
            i += 1
    return "".join(out), tuple(pipes), unclosed, escaped_quote


def _lexical_ambiguity(q):
    """Why `q` cannot be read one way only, or None when it can.

    Read twice, once with backslash escapes and once without. The model reads a query only when
    both readings close every literal, agree on the comments and on every stage boundary, and no
    literal holds a backslash before a double quote, which is the one place the two readings
    can disagree about where a literal ends.
    """
    esc, raw = _lex(q, True), _lex(q, False)
    for lexed, how in ((esc, "with backslash escapes"), (raw, "without backslash escapes")):
        if lexed[2]:
            return f"{lexed[2]} never closes when the text is read {how}"
    if esc[3]:
        return ("a string literal holds a backslash before a double quote, which XQL's "
                "documentation and shipped content read in two different ways")
    if esc[0] != raw[0] or esc[1] != raw[1]:
        return "the two readings of a backslash disagree on the comments or the stages"
    return None


def strip_comments(q):
    """`q` with every comment blanked, keeping its length and its line breaks.

    `//` runs to the end of the line and `/* */` may span lines; both are comments only OUTSIDE a
    string literal and outside a backticked name. Blanking rather than deleting keeps every
    offset, so a stage can say which line it starts on.
    """
    return _lex(q, True)[0]


def _scan(text):
    """Yield (index, char, depth) for every character OUTSIDE literals and backticks."""
    depth, i, n = 0, 0, len(text)
    while i < n:
        if text.startswith('"""', i):
            j = i + 3
            while j < n and not text.startswith('"""', j):
                j += 2 if text[j] == "\\" else 1
            i = j + 3
            continue
        c = text[i]
        if c == '"':
            i += 1
            while i < n and text[i] != '"':
                i += 2 if text[i] == "\\" else 1
            i += 1
            continue
        if c == "`":
            j = text.find("`", i + 1)
            i = n if j < 0 else j + 1
            continue
        if c in "([{":
            yield i, c, depth
            depth += 1
        elif c in ")]}":
            depth -= 1
            yield i, c, depth
        else:
            yield i, c, depth
        i += 1


def split_top(text, sep):
    """Split on the one-character `sep` at bracket depth 0, outside literals and backticks.

    Returns (piece, offset) pairs so a caller can map a piece back to a line.
    """
    parts, start = [], 0
    for i, c, d in _scan(text):
        if c == sep and d == 0:
            parts.append((text[start:i], start))
            start = i + 1
    parts.append((text[start:], start))
    return parts


def _top_word_offsets(text, word):
    """Every offset of a whole-word, depth-0 `word` outside literals, in one pass.

    Whole-word means neither side is a word character, a dot or a backtick (and `@` before), so
    `by` inside `xdm.by.x` or `standby` never matches. Case-insensitive, as XQL keywords are.
    """
    hits, wl, n = [], len(word), len(text)
    for i, c, d in _scan(text):
        if d != 0 or text[i:i + wl].lower() != word:
            continue
        before = text[i - 1] if i else " "
        after = text[i + wl] if i + wl < n else " "
        if re.match(r"[\w.@`]", before) or re.match(r"[\w.`]", after):
            continue
        hits.append(i)
    return hits


def find_top_word(text, word, start=0, last=False):
    """Offset of a whole-word, depth-0 `word` outside literals at or after `start`, or -1."""
    hits = [i for i in _top_word_offsets(text, word) if i >= start]
    if not hits:
        return -1
    return hits[-1] if last else hits[0]


def _line_of(text, offset):
    return text.count("\n", 0, max(0, offset)) + 1


# --- tokens and expressions --------------------------------------------------------------------

_TOKEN = re.compile(r"""
    (?P<ws>\s+)
  | (?P<str3>\"\"\"[\s\S]*?\"\"\")
  | (?P<str>"(?:\\.|[^"\\])*")
  | (?P<bq>`[^`]*`)
  | (?P<num>\d+(?:\.\d+)?)
  | (?P<ident>@?[A-Za-z_][\w]*(?:\.[A-Za-z_0-9][\w]*)*)
  | (?P<op>->|!=|<=|>=|~=|==|[=<>+\-*/%])
  | (?P<punct>[(),\[\]{}:])
  | (?P<other>.)
""", re.X)


def tokens(text):
    """[(kind, text)] for an expression. Kinds: str, num, ident, op, punct, other."""
    out = []
    for m in _TOKEN.finditer(text or ""):
        kind = m.lastgroup
        if kind == "ws":
            continue
        if kind == "str3":
            kind = "str"
        if kind == "bq":
            out.append(("ident", m.group()[1:-1]))
            continue
        out.append((kind, m.group()))
    return out


class Lineage(dict):
    """path -> the strongest role in which the value reaches it."""

    def add(self, path, role):
        if path not in self or _ROLE_RANK[role] > _ROLE_RANK[self[path]]:
            self[path] = role

    def merge(self, other, cap=None):
        for p, r in other.items():
            if cap is not None and _ROLE_RANK[r] > _ROLE_RANK[cap]:
                r = cap
            self.add(p, r)
        return self

    def paths(self, role=VALUE):
        """Paths reached in `role` or stronger."""
        return {p for p, r in self.items() if _ROLE_RANK[r] >= _ROLE_RANK[role]}


def combine_kinds(kinds):
    ks = {k for k in kinds if k != NULL}
    if not ks:
        return NULL if kinds else UNKNOWN
    if len(ks) == 1:
        return ks.pop()
    if ARRAY in ks or MIXED in ks:
        return MIXED
    return UNKNOWN


class Expr:
    """What an expression produces: its lineage, its kind, and every column it reads."""

    __slots__ = ("lineage", "kind", "reads", "unknown_functions")

    def __init__(self, lineage=None, kind=UNKNOWN, reads=None, unknown_functions=None):
        self.lineage = lineage if lineage is not None else Lineage()
        self.kind = kind
        self.reads = reads if reads is not None else []
        self.unknown_functions = unknown_functions if unknown_functions is not None else set()


class _Parser:
    """A small recursive reader for one expression, evaluated against a row."""

    def __init__(self, toks, row):
        self.t, self.i, self.row = toks, 0, row

    def peek(self, k=0):
        j = self.i + k
        return self.t[j] if j < len(self.t) else (None, None)

    def take(self):
        tok = self.peek()
        self.i += 1
        return tok

    # An expression: operands joined by operators. If any operator joins two operands at this
    # level, the whole is a truth or a number, so every path it reaches is MEASURED.
    def expr(self, stop=(",", ")", "]")):
        parts, ops = [], 0
        while True:
            kind, text = self.peek()
            if kind is None or (kind == "punct" and text in stop):
                break
            if kind == "op" and text != "->":
                self.take()
                ops += 1
                continue
            if kind == "ident" and text.lower() in _OPERATOR_WORDS:
                self.take()
                ops += 1
                continue
            parts.append(self.operand())
        if not parts:
            return Expr(kind=NULL)
        if ops == 0 and len(parts) == 1:
            return parts[0]
        out = Expr(kind=SCALAR)
        for p in parts:
            out.lineage.merge(p.lineage, cap=MEASURE)
            out.reads += p.reads
            out.unknown_functions |= p.unknown_functions
        return out

    def operand(self):
        kind, text = self.take()
        if kind in ("str", "num"):
            res = Expr(kind=SCALAR)
        elif kind == "punct" and text == "(":
            res = self.expr(stop=(")",))
            if self.peek() == ("punct", ")"):
                self.take()
        elif kind == "punct" and text == "[":
            # an array literal, e.g. the second argument of `in [...]`
            depth = 1
            while depth and self.peek()[0] is not None:
                k, t = self.take()
                if k == "punct" and t == "[":
                    depth += 1
                elif k == "punct" and t == "]":
                    depth -= 1
            res = Expr(kind=ARRAY)
        elif kind == "ident":
            if self.peek() == ("punct", "("):
                res = self.function_call(text.lower())
            elif text.lower() in _LITERAL_WORDS:
                res = Expr(kind=NULL if text.lower() == "null" else SCALAR)
            elif text.startswith("@") or text.upper().startswith(("XDM_CONST.", "ENUM.")):
                res = Expr(kind=SCALAR)
            else:
                res = self.row.read(text)
        else:
            res = Expr(kind=UNKNOWN)
        # JSON arrow: `col -> path` or `col -> path[]`
        while self.peek() == ("op", "->"):
            self.take()
            self.take()
            arr = False
            if self.peek() == ("punct", "[") and self.peek(1) == ("punct", "]"):
                self.take()
                self.take()
                arr = True
            res = Expr(Lineage().merge(res.lineage, cap=DERIVED), ARRAY if arr else UNKNOWN,
                       res.reads, res.unknown_functions)
        return res

    def function_call(self, name):
        self.take()                                   # "("
        args = []
        if self.peek() == ("punct", ")"):
            self.take()
        else:
            while True:
                args.append(self.expr())
                k, t = self.take()
                if k is None or t == ")":
                    break
        return apply_function(name, args)


def apply_function(name, args):
    """Lineage and kind of `name(args)`, from the function table."""
    out = Expr()
    for a in args:
        out.reads += a.reads
        out.unknown_functions |= a.unknown_functions
    spec = _FUNCTIONS.get(name)
    if spec is None:
        out.unknown_functions.add(name)
        for a in args:
            out.lineage.merge(a.lineage, cap=DERIVED)
        out.kind = UNKNOWN
        return out
    roles, kind = spec
    n = len(args)
    value_args = []
    for idx, a in enumerate(args):
        if roles == "if":
            role = MEASURE if (idx % 2 == 0 and idx != n - 1) else VALUE
        elif roles == "first":
            role = VALUE if idx == 0 else MEASURE
        elif roles == "first-derived":
            role = DERIVED if idx == 0 else MEASURE
        else:
            role = roles.split(":", 1)[1]
        out.lineage.merge(a.lineage, cap=role)
        if role == VALUE:
            value_args.append(a)
    if kind == "arg0":
        k0 = args[0].kind if args else UNKNOWN
        # Over a scalar the result is a scalar. Over an array it is documented for none of these:
        # an aggregate (min/max/first) and a string function (to_string, lowercase, trim) alike
        # are left unknown, which no check refuses, rather than guessed to stay an array.
        out.kind = SCALAR if k0 in (SCALAR, NULL) else UNKNOWN
    elif kind == "args":
        out.kind = combine_kinds([a.kind for a in value_args]) if value_args else UNKNOWN
    elif kind == "element":
        out.kind = SCALAR
    else:
        out.kind = kind
    return out


def evaluate(text, row):
    """Expr for the expression `text` against `row`. Reads may be recorded on `row`."""
    return _Parser(tokens(text), row).expr(stop=())


# --- rows and columns --------------------------------------------------------------------------

class Column:
    __slots__ = ("name", "kind", "lineage", "origin", "stage", "line")

    def __init__(self, name, kind, lineage, origin, stage=None, line=None):
        self.name, self.kind, self.lineage = name, kind, lineage
        self.origin, self.stage, self.line = origin, stage, line

    def __repr__(self):
        lin = ",".join(f"{p}:{r[0]}" for p, r in sorted(self.lineage.items()))
        return f"<{self.name} {self.kind} {self.origin} [{lin}]>"


def source_kind(name):
    if name.startswith("xdm."):
        return ARRAY if XDM_ARRAY_FIELD.match(name) else SCALAR
    if name.startswith("_"):
        return SCALAR
    return UNKNOWN


def source_column(name):
    lin = Lineage()
    lin.add(name, VALUE)
    return Column(name, source_kind(name), lin, "source")


class Row:
    """The columns that exist after a stage.

    open      source columns nobody has named may still exist (before any comp or projection)
    globs     projection wildcards still open over source columns
    complete  False once a stage this model cannot read, or an aggregate with no alias, leaves a
              column whose NAME is unknown
    closed_by "comp", "fields" or None: what last fixed the row's columns
    abstain   names a read must not resolve (set only on an alter's evaluation scope)
    system_open
              a raw dataset's row no comp has closed: the platform returns every system field
              on it whether or not a projection names one, so a name beginning `_` is never
              ruled out
    """

    def __init__(self):
        self.cols = {}
        self.open = True
        self.globs = []
        self.complete = True
        self.closed_by = None
        self.unresolved = []         # names a stage read that the bounded row could not hold
        self.qualified = {}          # "alias.col" -> Column, from a join
        self.abstain = frozenset()
        self.system_open = False

    def copy(self):
        r = Row()
        r.cols = dict(self.cols)
        r.open, r.globs, r.complete = self.open, list(self.globs), self.complete
        r.closed_by = self.closed_by
        r.qualified = dict(self.qualified)
        r.system_open = self.system_open
        return r

    @property
    def bounded(self):
        """Every column the row holds is named (wildcards aside)."""
        return not self.open and self.complete

    def lookup(self, name):
        if name in self.cols:
            return self.cols[name]
        if name in self.qualified:
            return self.qualified[name]
        low = name.lower()
        for k, c in self.cols.items():
            if k.lower() == low:
                return c
        return None

    def has(self, name):
        """True, False, or None when the model cannot rule the name in or out."""
        if self.lookup(name) is not None:
            return True
        if self.open or not self.complete:
            return None
        if any(fnmatch.fnmatchcase(name, g) for g in self.globs):
            return None
        if self.system_open and name.startswith("_"):
            return None
        return False

    def read(self, name):
        """Expr for a bare column reference."""
        if name.lower() in self.abstain:
            return Expr(kind=UNKNOWN, reads=[name])
        col = self.lookup(name)
        if col is not None:
            return Expr(Lineage(col.lineage), col.kind, [name])
        if (self.open or any(fnmatch.fnmatchcase(name, g) for g in self.globs)
                or (self.system_open and name.startswith("_"))):
            c = source_column(name)
            return Expr(Lineage(c.lineage), c.kind, [name])
        if not self.complete:
            return Expr(kind=UNKNOWN, reads=[name])
        self.unresolved.append(name)
        return Expr(kind=UNKNOWN, reads=[name])


# --- stages ------------------------------------------------------------------------------------

class Stage:
    __slots__ = ("index", "cmd", "args", "line", "offset", "sub", "detail")

    def __init__(self, index, cmd, args, line, offset):
        self.index, self.cmd, self.args, self.line, self.offset = index, cmd, args, line, offset
        self.sub = []                # nested Pipeline objects (join / union subqueries)
        self.detail = {}

    def __repr__(self):
        return f"<stage {self.index} {self.cmd} line {self.line}>"


class Pipeline:
    def __init__(self, stages, text):
        self.stages, self.text = stages, text


_STAGE_WORD = re.compile(r"\s*([A-Za-z_]+)\b")
_SOURCE_WORDS = {"dataset", "datamodel", "preset", "config"}


def parse_pipeline(text, base_offset=0, full=None):
    """Split comment-stripped `text` into stages, recursing into join/union subqueries.

    `full` is the whole query, for line numbers; offsets are relative to it.
    """
    full = text if full is None else full
    stages = []
    for piece, off in split_top(text, "|"):
        if not piece.strip():
            continue
        m = _STAGE_WORD.match(piece)
        lead = len(piece) - len(piece.lstrip())
        abs_off = base_offset + off + lead
        if not m:
            stages.append(Stage(len(stages), "?", piece.strip(), _line_of(full, abs_off),
                                abs_off))
            continue
        cmd = m.group(1).lower()
        args = piece[m.end():]
        st = Stage(len(stages), cmd, args, _line_of(full, abs_off), abs_off)
        if cmd in ("join", "union"):
            # The first depth-0 bracket opens the subquery.
            arg_off = base_offset + off + m.end()
            for i, c, d in _scan(args):
                if c == "(" and d == 0:
                    close = _matching(args, i)
                    if close > i:
                        inner = args[i + 1:close]
                        word = _STAGE_WORD.match(inner)
                        if word and word.group(1).lower() in _SOURCE_WORDS:
                            st.sub.append(parse_pipeline(inner, arg_off + i + 1, full))
                            st.detail["sub_span"] = (i, close)
                    break
        stages.append(st)
    return Pipeline(stages, text)


def _matching(text, open_at):
    for i, c, d in _scan(text):
        if i > open_at and c in ")]}" and d == 0:
            return i
    return -1


def _ident(text):
    t = text.strip()
    if t.startswith("`") and t.endswith("`") and len(t) >= 2:
        return t[1:-1]
    return t


_IDENT = r"(?:`[^`]+`|@?[A-Za-z_][\w]*(?:\.[A-Za-z_0-9][\w]*)*)"


def _inner_query_at(st):
    """Offset of an inner query inside the stage's arguments, or -1.

    `filter x in (dataset = lookup | fields name)` is documented XQL. Its stage words would read
    as columns and its dataset would be lost, so the model does not read such a query at all. A
    join or union's own subquery is not an inner query: it is walked as a pipeline.
    """
    skip = st.detail.get("sub_span", (None,))[0]
    for i, c, _ in _scan(st.args):
        if c == "(" and i != skip:
            word = _STAGE_WORD.match(st.args[i + 1:])
            if word and word.group(1).lower() in _SOURCE_WORDS:
                return i
    return -1


def parse_comp(args):
    """{"aggs": [(func, expr text, alias or None)], "keys": [...], "rawdata": alias or None,
    "rawdata_on": bool, "wildcard": bool, "unreadable": [text]}"""
    out = {"aggs": [], "keys": [], "rawdata": None, "rawdata_on": False, "wildcard": False,
           "unreadable": []}
    raw_at = find_top_word(args, "addrawdata")
    if raw_at >= 0:
        args, tail = args[:raw_at], args[raw_at:]
        on = re.match(r"addrawdata\s*=\s*(\w+)", tail.strip(), re.I)
        out["rawdata_on"] = not on or on.group(1).lower() != "false"
        m = re.search(rf"\bas\s+({_IDENT})\s*$", tail.strip())
        out["rawdata"] = _ident(m.group(1)) if m else None
    by_at = find_top_word(args, "by")
    aggs, by = (args, "") if by_at < 0 else (args[:by_at], args[by_at + 2:])
    for piece, _ in split_top(aggs, ","):
        piece = piece.strip()
        if not piece:
            continue
        as_at = find_top_word(piece, "as", last=True)
        alias = _ident(piece[as_at + 2:]) if as_at >= 0 else None
        expr = piece[:as_at].strip() if as_at >= 0 else piece
        m = re.match(r"([A-Za-z_]\w*)\s*\(", expr)
        func = m.group(1).lower() if m else None
        if re.search(r"\(\s*\*\s*\)", expr):
            out["wildcard"] = True
        if alias == "*":
            out["wildcard"] = True
            alias = None
        out["aggs"].append((func, expr, alias))
    for piece, _ in split_top(by, ","):
        k = re.sub(r"^(?:asc|desc)\s+", "", piece.strip(), flags=re.I)
        if not k:
            continue
        if re.fullmatch(_IDENT, k):
            out["keys"].append(_ident(k))
        else:
            out["unreadable"].append(k)
    return out


def parse_alter(args):
    """[(target name, expression text)] and a list of unreadable assignments."""
    pairs, bad = [], []
    for piece, _ in split_top(args, ","):
        if not piece.strip():
            continue
        m = re.match(rf"\s*({_IDENT})\s*=(?!=)", piece)
        if m:
            pairs.append((_ident(m.group(1)), piece[m.end():]))
        else:
            bad.append(piece.strip())
    return pairs, bad


def parse_fields(args):
    """{"exclude": bool, "names": [(src, dst)], "globs": [...], "fieldsets": [...]}"""
    text = args.strip()
    out = {"exclude": False, "names": [], "globs": [], "fieldsets": []}
    if text.startswith("-"):
        out["exclude"], text = True, text[1:]
    for piece, _ in split_top(text, ","):
        f = piece.strip()
        if not f:
            continue
        if f.lower().startswith("fieldset."):
            out["fieldsets"].append(f)
            continue
        m = re.fullmatch(rf"({_IDENT})\s+as\s+({_IDENT})", f, re.I)
        if m:
            out["names"].append((_ident(m.group(1)), _ident(m.group(2))))
        elif "*" in f:
            out["globs"].append(f.replace("`", ""))
        else:
            out["names"].append((_ident(f), _ident(f)))
    return out


def parse_source(cmd, args):
    """(mode, [datasets], [presets]) for a source stage.

    A preset is recorded APART from the datasets. A dataset name is something a modelling rule
    can model, and the A41 not-evaluable test reads the dataset list as exactly that; a preset
    name is not one, and counting it would change which rules that test judges.
    """
    text = f"{cmd} {args}"
    m = re.search(r"\bdataset\s*(=|\bin\b)\s*(.*)", text, re.S | re.I)
    names, presets = [], []
    if m:
        rest = m.group(2).strip()
        if rest.startswith("("):
            close = _matching(rest, 0)
            rest = rest[1:close] if close > 0 else rest[1:]
            names = [x.strip().strip('"') for x, _ in split_top(rest, ",")]
        else:
            names = [rest.split()[0].strip('"')] if rest.split() else []
    elif cmd == "preset":
        p = re.search(r"=\s*([\w.]+)", args)
        presets = [p.group(1)] if p else []
    return (cmd, [n for n in names if re.fullmatch(r"[\w.]+", n or "")],
            [n for n in presets if re.fullmatch(r"[\w.]+", n or "")])


# --- the walk ----------------------------------------------------------------------------------

#: One `xdm.*` name WRITTEN by a stage of a datamodel query. `how` is one of: "comp alias",
#: "windowcomp alias", "alter", "fields rename", "iploc alias", "addrawdata alias", "replacenull",
#: "arrayexpand". `nested` is True for a write inside a join or union subquery. Recorded, never
#: judged here: which of these the correlation editor rejects is a predicate's question.
XdmWrite = namedtuple("XdmWrite", "stage line name how nested")

#: One read, inside an `alter` stage, of a name the same stage assigns. `target` is the name being
#: assigned and `name` the one it reads. `shape`: "self" (x = f(x)); "sibling-pre" (a sibling the
#: stage reassigns, which existed before it); "sibling-new" (a sibling the stage introduces);
#: "sibling-unknown" (a sibling the model cannot place, on a raw row nobody has named).
#: `assignments` is how many assignments the stage carries.
SameStageRead = namedtuple("SameStageRead", "stage line target name shape assignments")


class Step:
    """One stage, the row before it and the row after it."""

    __slots__ = ("stage", "row", "before", "reads", "assigned", "same_stage_reads", "notes")

    def __init__(self, stage, row):
        self.stage, self.row, self.before = stage, row, None
        self.reads = []              # column names the stage reads
        self.assigned = []           # names the stage creates or overwrites
        self.same_stage_reads = []   # names an alter reads that the SAME alter assigns
        self.notes = []              # what this model could not read in the stage


class Flow:
    """The result of walking one query. Every list is in stage order.

    Shared through a cache, so treat it as read-only: to evaluate an expression against its
    final row, use `Flow.evaluate`, which works on a copy. The diagnostics below are the TOP
    level's; a join or union subquery's own are on its entry in `subflows`, and `all_flows()`
    yields both.
    """

    def __init__(self, query):
        self.query = query or ""
        self.text = strip_comments(self.query)
        self.pipeline = None
        self.steps = []
        self.final = Row()
        self.mode = None             # "datamodel", "dataset", "preset"
        self.datasets = []           # every dataset read, nested subqueries included
        self.presets = []            # every preset read
        self.comps = []              # top-level comp Steps, in order
        self.unproduced = []         # (stage index, line, name): projected after a comp, never made
        self.reprojected = []        # (stage index, line, name): projected after one dropped it
        self.unresolved = []         # (stage index, line, name): read, the bounded row lacking it
        self.same_stage_reads = []   # (stage index, line, name), once per stage and name
        self.same_stage_detail = []  # SameStageRead, one per (target, name) pair
        self.xdm_writes = []         # XdmWrite, subqueries included (nested=True)
        self.unknown_functions = set()
        self.notes = []              # (stage index, line, text) for anything not modelled
        self.subflows = []           # Flow objects for join/union subqueries
        self.error = None            # set when the model cannot read the query; consumers abstain

    # convenience readers -----------------------------------------------------------------------

    @property
    def bounded(self):
        return self.final.bounded

    def has(self, name):
        return self.final.has(name)

    def column(self, name):
        return self.final.lookup(name)

    def kind(self, name):
        c = self.final.lookup(name)
        return c.kind if c is not None else None

    def lineage(self, name, role=VALUE):
        """Source paths `name` carries in `role` or stronger; None when unknown."""
        c = self.final.lookup(name)
        if c is None:
            return None
        return c.lineage.paths(role)

    @property
    def last_comp(self):
        return self.comps[-1] if self.comps else None

    def last_comp_keys(self):
        """Ordered by-keys of the last TOP-LEVEL comp, [] for a comp with no by, None for none."""
        if not self.comps:
            return None
        return list(self.comps[-1].stage.detail.get("keys", []))

    def emitted(self):
        """Names the final row holds, system columns excluded, or None when not bounded."""
        if not self.final.bounded:
            return None
        return {n for n, c in self.final.cols.items() if c.origin != "system"}

    def all_flows(self):
        """This flow, then every subquery's flow, depth first."""
        yield self
        for sub in self.subflows:
            yield from sub.all_flows()

    def evaluate(self, text):
        """Expr for an expression read against a COPY of the final row."""
        return evaluate(text, self.final.copy())


def column_flow(query):
    """Walk `query` once and return its Flow. Never raises on query text.

    CACHED on the query text, because one rule is read by several predicates. The Flow returned
    is shared: treat it as read-only.
    """
    return _column_flow_cached(query or "")


@functools.lru_cache(maxsize=1024)
def _column_flow_cached(query):
    return _column_flow_uncached(query)


def _column_flow_uncached(query):
    fl = Flow(query)
    why = _lexical_ambiguity(fl.query)
    try:
        if why:
            raise ValueError(f"the query text is ambiguous: {why}")
        fl.pipeline = parse_pipeline(fl.text)
        _walk(fl, fl.pipeline, 0)
    except Exception as e:                                   # noqa: BLE001 -- reported, not raised
        # The model ABSTAINS. Recorded on the Flow so a predicate checks it first: an unknown row
        # reads as "cannot judge", but an empty dataset list or an empty group reads, to A41, as
        # something it CAN judge, which is why every reader falls back on this.
        fl.error = f"{type(e).__name__}: {e}"
        fl.final = Row()
        fl.final.complete = False
        fl.notes.append((None, None, f"not read: {fl.error}"))
    return fl


def _system(row, mode):
    names = SYSTEM_COLUMNS_DATAMODEL if mode == "datamodel" else SYSTEM_COLUMNS_DATASET
    for n in names:
        if n not in row.cols:
            row.cols[n] = Column(n, SCALAR, Lineage({n: VALUE}), "system")
    # Every system field, not only the ones listed, on anything but a datamodel query: a preset
    # is read the dataset way too, because abstaining here can only withhold a finding.
    row.system_open = mode != "datamodel"


def _xdm_write(fl, st, name, how, depth):
    if fl.mode == "datamodel" and name.lower().startswith("xdm."):
        fl.xdm_writes.append(XdmWrite(st.index, st.line, name, how, depth > 0))


def _existed(before, name, mode):
    """Whether `name` existed on the row before a stage: True, False, or None when unknown.

    On a datamodel row every column nobody has named is an `xdm.*` path or a system column, so a
    bare name that is neither, and that no earlier stage made, did not exist. On a raw dataset row
    any bare name may be a source column nobody has named, so that is unknown, and so it is on a
    datamodel row after a join or union, which brings another source's columns and leaves the
    row incomplete until a projection declares it.
    """
    h = before.has(name)
    if h is not None:
        return h
    if mode == "datamodel" and before.complete and "." not in name and not name.startswith("_"):
        return False
    return None


def _walk(fl, pipeline, depth):
    row = Row()
    for st in pipeline.stages:
        step = Step(st, None)
        step.before = row
        cmd, args = st.cmd, st.args
        if _inner_query_at(st) >= 0:
            raise ValueError(f"stage `{cmd}` (line {st.line}) carries an inner query, which "
                             "this model does not read")
        if cmd in ("dataset", "datamodel", "preset"):
            mode, names, presets = parse_source(cmd, args)
            fl.mode = fl.mode or mode
            fl.datasets += [n for n in names if n not in fl.datasets]
            fl.presets += [n for n in presets if n not in fl.presets]
            st.detail.update(mode=mode, datasets=names, presets=presets)
            row = Row()
            _system(row, mode)
        elif cmd == "config":
            pass
        elif cmd == "filter":
            row = row.copy()
            e = evaluate(args, row)
            step.reads = e.reads
            fl.unknown_functions |= e.unknown_functions
        elif cmd == "alter":
            row = _walk_alter(fl, st, step, row, depth)
        elif cmd == "comp":
            row = _walk_comp(fl, st, step, row, depth)
        elif cmd == "fields":
            row = _walk_fields(fl, st, step, row, depth)
        elif cmd in ("sort", "dedup", "limit", "view", "target", "tag", "search"):
            row = row.copy()
            if cmd in ("sort", "dedup"):
                body_ = re.sub(r"\b(?:asc|desc|by)\b", " ", args, flags=re.I)
                for piece, _ in split_top(body_, ","):
                    for name in piece.split():
                        if re.fullmatch(_IDENT, name):
                            step.reads.append(_ident(name))
                            row.read(_ident(name))
                if cmd == "dedup":
                    by_at = find_top_word(args, "by")
                    keys = args[:by_at] if by_at >= 0 else args
                    st.detail["keys"] = [_ident(p.strip()) for p, _ in split_top(keys, ",")
                                         if p.strip()]
        elif cmd == "arrayexpand":
            row = row.copy()
            m = re.match(rf"\s*({_IDENT})", args)
            if m:
                name = _ident(m.group(1))
                e = row.read(name)
                row.cols[name] = Column(name, SCALAR, e.lineage, "arrayexpand", st.index, st.line)
                step.reads.append(name)
                _xdm_write(fl, st, name, "arrayexpand", depth)
        elif cmd == "windowcomp":
            row = row.copy()
            for piece, _ in split_top(args, ","):
                as_at = find_top_word(piece, "as", last=True)
                if as_at < 0:
                    row.complete = False
                    step.notes.append("windowcomp function without an alias")
                    continue
                alias = _ident(piece[as_at + 2:])
                head = piece[:as_at]
                cut = min([i for i in (find_top_word(head, w) for w in
                                       ("by", "sort", "between", "frame_type")) if i >= 0]
                          or [len(head)])
                e = evaluate(head[:cut], row)
                step.reads += e.reads
                fl.unknown_functions |= e.unknown_functions
                row.cols[alias] = Column(alias, e.kind, e.lineage, "windowcomp", st.index,
                                         st.line)
                step.assigned.append(alias)
                _xdm_write(fl, st, alias, "windowcomp alias", depth)
        elif cmd == "iploc":
            row = row.copy()
            m = re.match(rf"\s*({_IDENT})(.*)", args, re.S)
            if m:
                src = _ident(m.group(1))
                e = row.read(src)
                lin = Lineage().merge(e.lineage, cap=DERIVED)
                rest = m.group(2)
                suffix = re.search(r"suffix\s*=\s*(\w+)", rest)
                named = re.findall(rf"\b(loc_\w+)(?:\s+as\s+({_IDENT}))?", rest, re.I)
                locs = named or [(n, "") for n in ("loc_asn_org", "loc_asn_is_proxy", "loc_asn",
                                                   "loc_city", "loc_continent", "loc_country",
                                                   "loc_latlon", "loc_region", "loc_timezone")]
                for loc, alias in locs:
                    name = _ident(alias) if alias else loc + (suffix.group(1) if suffix else "")
                    row.cols[name] = Column(name, SCALAR, Lineage(lin), "iploc", st.index, st.line)
                    step.assigned.append(name)
                    if alias:
                        _xdm_write(fl, st, name, "iploc alias", depth)
        elif cmd == "bin":
            row = row.copy()
            m = re.match(rf"\s*({_IDENT})", args)
            if m:
                name = _ident(m.group(1))
                e = row.read(name)
                row.cols[name] = Column(name, SCALAR, Lineage().merge(e.lineage, cap=DERIVED),
                                        "bin", st.index, st.line)
        elif cmd == "replacenull":
            row = row.copy()
            m = re.match(rf"\s*({_IDENT})\s*=", args)
            if m:
                name = _ident(m.group(1))
                e = row.read(name)
                row.cols[name] = Column(name, e.kind, e.lineage, "replacenull", st.index, st.line)
                _xdm_write(fl, st, name, "replacenull", depth)
        elif cmd == "getrole":
            row = row.copy()
            m = re.search(rf"\bas\s+({_IDENT})\s*$", args.strip())
            name = _ident(m.group(1)) if m else "asset_roles"
            row.cols[name] = Column(name, ARRAY, Lineage(), "getrole", st.index, st.line)
        elif cmd in ("join", "union"):
            row = _combine(fl, st, row, args, depth, step)
        else:
            # call, top, transaction, or a stage this model does not know: the row's names are no
            # longer knowable.
            row = Row()
            row.complete = False
            step.notes.append(f"stage `{cmd}` is not modelled; the row is unknown after it")
        for name in row.unresolved:
            fl.unresolved.append((st.index, st.line, name))
        for name in step.same_stage_reads:
            fl.same_stage_reads.append((st.index, st.line, name))
        for n in step.notes:
            fl.notes.append((st.index, st.line, n))
        row.unresolved = []
        step.row = row
        fl.steps.append(step)
    fl.final = row
    return row


def _walk_alter(fl, st, step, row, depth):
    """An alter stage. Every target is evaluated against the row as it stood BEFORE the stage,
    because Cortex evaluates the assignments of one alter in parallel.

    So a target reading ITSELF, or a sibling the stage reassigns, reads the value from before
    the stage (the engine ran `x = arraystring(x)`, as the pack-building session observed). A
    target reading a sibling the stage INTRODUCES has nothing to read: the model abstains there
    (unknown kind, no lineage) rather than invent a sequential value. Every such read is
    recorded with its shape; whether the correlation editor accepts it is a predicate's question.
    """
    before = row
    row = row.copy()
    pairs, bad = parse_alter(st.args)
    targets = {t.lower(): t for t, _ in pairs}
    count = len(pairs) + len(bad)
    seen = set()
    for target, expr in pairs:
        scope = before.copy()
        scope.abstain = frozenset(
            low for low, t in targets.items()
            if low != target.lower() and _existed(before, t, fl.mode) is not True)
        e = evaluate(expr, scope)
        row.unresolved += scope.unresolved
        step.reads += e.reads
        fl.unknown_functions |= e.unknown_functions
        for r in e.reads:
            low = r.lower()
            if low not in targets:
                continue
            if low == target.lower():
                shape = "self"
            else:
                shape = {True: "sibling-pre", False: "sibling-new",
                         None: "sibling-unknown"}[_existed(before, r, fl.mode)]
            if (target, r) not in seen:
                seen.add((target, r))
                fl.same_stage_detail.append(
                    SameStageRead(st.index, st.line, target, r, shape, count))
            if r not in step.same_stage_reads:
                step.same_stage_reads.append(r)
        row.cols[target] = Column(target, e.kind, e.lineage, "alter", st.index, st.line)
        step.assigned.append(target)
        _xdm_write(fl, st, target, "alter", depth)
    for b in bad:
        step.notes.append(f"unreadable assignment {b[:60]!r}")
        row.complete = False
    return row


def _walk_comp(fl, st, step, row, depth):
    """A comp stage: the row RESETS to the by keys plus the aliases."""
    c = parse_comp(st.args)
    st.detail.update(c)
    row = row.copy()                 # reads are recorded on the copy, never on the step before
    new = Row()
    new.open, new.closed_by = False, "comp"
    for k in c["keys"]:
        src = row.lookup(k)
        if src is None:
            e = row.read(k)
            col = Column(k, e.kind, e.lineage, "by", st.index, st.line)
        else:
            col = Column(k, src.kind, src.lineage, "by", st.index, st.line)
        new.cols[k] = col
        step.reads.append(k)
    for func, expr, alias in c["aggs"]:
        e = evaluate(expr, row)
        step.reads += e.reads
        fl.unknown_functions |= e.unknown_functions
        if alias is None:
            new.complete = False
            step.notes.append(f"aggregate without an alias: {expr[:60]!r}")
            continue
        new.cols[alias] = Column(alias, e.kind, e.lineage, f"agg:{func}", st.index, st.line)
        step.assigned.append(alias)
        _xdm_write(fl, st, alias, "comp alias", depth)
    if c["rawdata"]:
        new.cols[c["rawdata"]] = Column(c["rawdata"], ARRAY, Lineage(), "addrawdata",
                                        st.index, st.line)
        step.assigned.append(c["rawdata"])
        _xdm_write(fl, st, c["rawdata"], "addrawdata alias", depth)
    elif c["rawdata_on"]:
        # The documentation makes the alias optional and does not name the default column, so
        # the row now holds a column whose name this model does not know.
        new.complete = False
        step.notes.append("addrawdata without an alias: its column name is not documented")
    # A comp's output NAMES are exactly its keys and aliases, whatever the row before it held;
    # only a wildcard, an unreadable key or an unaliased aggregate hides one.
    if c["wildcard"] or c["unreadable"]:
        new.complete = False
    new.unresolved = row.unresolved
    fl.comps.append(step)
    return new


def _walk_fields(fl, st, step, row, depth):
    """A projection: the row becomes exactly the named columns, plus wildcard matches, plus the
    system columns the platform keeps. An exclusion removes; it never removes a system column."""
    f = parse_fields(st.args)
    st.detail.update(f)
    row = row.copy()
    if f["fieldsets"]:
        row.complete = False
        step.notes.append("fieldset projection: its members are not modelled")
    if f["exclude"]:
        for src, _ in f["names"]:
            c = row.cols.get(src)
            if c is not None and c.origin != "system":
                del row.cols[src]
        for g in f["globs"]:
            for k in [k for k in row.cols if fnmatch.fnmatchcase(k, g)
                      and row.cols[k].origin != "system"]:
                del row.cols[k]
        return row
    new = {}
    for src, dst in f["names"]:
        col = row.lookup(src)
        if col is None:
            # Absent only where the row rules the name OUT: not on an open or incomplete row,
            # not under a wildcard, and not a system field a raw row returns unasked.
            if row.has(src) is False:
                where = fl.unproduced if row.closed_by == "comp" else fl.reprojected
                where.append((st.index, st.line, src))
                col = Column(dst, UNKNOWN, Lineage(), "unproduced", st.index, st.line)
            else:
                col = source_column(src)
        origin = col.origin if src == dst else "rename"
        if origin == "system":
            origin = "projected"         # named explicitly, so it is emitted
        new[dst] = Column(dst, col.kind, col.lineage, origin, col.stage, col.line)
        step.reads.append(src)
        if src != dst:
            _xdm_write(fl, st, dst, "fields rename", depth)
    for g in f["globs"]:
        for k, c in row.cols.items():
            if fnmatch.fnmatchcase(k, g):
                new.setdefault(k, c)
    # system columns survive a projection on a row that still has them
    for k, c in row.cols.items():
        if c.origin == "system":
            new.setdefault(k, c)
    # Over an open row a wildcard stays open on the source; over a row an earlier wildcard left
    # partly open it stays open too; after a comp it matches only the columns already named,
    # which `new` holds.
    globs = list(f["globs"]) if (row.open or row.globs) else []
    if row.open:
        row.closed_by = "fields"
    row.cols, row.globs, row.open = new, globs, False
    # A projection DECLARES the row: after it the names are exactly these, whatever an earlier
    # stage hid. A name this model could not see produced is not called unproduced (above), but
    # the row is now known.
    if not f["fieldsets"]:
        row.complete = True
    return row


def _combine(fl, st, row, args, depth, step):
    """join / union: the outer row merged with the subquery's final row.

    The merge follows the documentation (a join's conflict strategy, the inner columns also
    reachable as `<alias>.<col>`), which no installed correlation has confirmed. So the row after
    it is INCOMPLETE: its names are recorded for lineage and kind, and nothing may be refused on
    their absence until a projection declares the row again.
    """
    out = row.copy()
    if not st.sub:
        if st.cmd == "union":
            m = re.match(r"\s*([\w.]+)\s*$", args)
            if m:
                if m.group(1) not in fl.datasets:
                    fl.datasets.append(m.group(1))
                # A union with a dataset brings that dataset's own columns, raw names and its
                # system fields among them, so on a datamodel row too a bare name nobody has
                # named may now exist: the row is incomplete, like the row after any union.
                out.open = True
                out.complete = False
                out.system_open = True
                return out
        out.complete = False
        out.open = True
        step.notes.append(f"`{st.cmd}` without a readable subquery; the row is unknown after it")
        return out
    inner = _walk_sub(fl, st.sub[0], depth)
    strategy = "right"
    m = re.search(r"\bconflict_strategy\s*=\s*(\w+)", args[:st.detail["sub_span"][0]])
    if m:
        strategy = m.group(1).lower()
    alias = None
    if st.cmd == "join":
        close = st.detail["sub_span"][1]
        m = re.match(rf"\s*as\s+({_IDENT})", args[close + 1:])
        alias = _ident(m.group(1)) if m else None
        st.detail["alias"] = alias
        st.detail["strategy"] = strategy
    suffix = 10
    for name, col in inner.cols.items():
        if col.origin == "system" and name in out.cols:
            continue
        if alias:
            out.qualified[f"{alias}.{name}"] = col
        if name in out.cols and st.cmd == "join":
            if strategy == "left":
                continue
            if strategy == "both":
                out.cols[f"{name}_joined_{suffix}"] = col
                suffix += 1
                continue
        if name in out.cols and st.cmd == "union":
            merged = Lineage(out.cols[name].lineage).merge(col.lineage)
            out.cols[name] = Column(name, combine_kinds([out.cols[name].kind, col.kind]), merged,
                                    "union", st.index, st.line)
            continue
        out.cols[name] = col
    out.open = out.open or inner.open
    out.complete = False
    out.system_open = out.system_open or inner.system_open
    out.globs = out.globs + inner.globs
    if st.cmd == "join":
        rest = args[st.detail["sub_span"][1] + 1:]
        m = re.match(rf"\s*as\s+{_IDENT}(.*)", rest, re.S)
        cond = m.group(1) if m else rest
        e = evaluate(cond, out)
        step.reads += e.reads
    return out


def _walk_sub(fl, pipeline, depth):
    """Walk a subquery as its own pipeline; its datasets and xdm writes are raised to `fl`."""
    if depth > 8:
        raise ValueError("subqueries nested deeper than 8")
    sub = Flow(None)
    sub.text = fl.text
    row = _walk(sub, pipeline, depth + 1)
    fl.datasets += [d for d in sub.datasets if d not in fl.datasets]
    fl.presets += [p for p in sub.presets if p not in fl.presets]
    fl.unknown_functions |= sub.unknown_functions
    fl.subflows.append(sub)
    fl.xdm_writes += [w._replace(nested=True) for w in sub.xdm_writes]
    return row


def filter_pinned(q):
    """Fields a top-level filter pins to ONE string literal before the LAST top-level comp.

    A stage whose top level carries `or` pins nothing; an `or` inside brackets voids only the
    conjunct it sits in. `!=`, `<=`, `>=` and `==` never pin, and nor does a literal holding `*`,
    which XQL's documentation reads as a wildcard match rather than one value.
    """
    fl = column_flow(q)
    cutoff = fl.comps[-1].stage.index if fl.comps else len(fl.steps)
    pinned = set()
    for step in fl.steps[:cutoff]:
        if step.stage.cmd != "filter":
            continue
        conj = _conjuncts(step.stage.args)
        if conj is not None:
            pinned |= _pins(conj)
    return pinned


def _conjuncts(text):
    """Top-level `and` conjuncts of `text`, or None when a top-level `or` makes it a choice."""
    if _top_word_offsets(text, "or"):
        return None
    out, start = [], 0
    for at in _top_word_offsets(text, "and"):
        out.append(text[start:at])
        start = at + 3
    out.append(text[start:])
    return out


def _pins(conj):
    """Fields a list of conjuncts pins to one string literal. A bracketed conjunct is opened and
    read the same way; one that carries `or` pins nothing, and voids nothing else."""
    out = set()
    for c in conj:
        c = c.strip()
        while c.startswith("(") and _matching(c, 0) == len(c) - 1:
            c = c[1:-1].strip()
        inner = _conjuncts(c)
        if inner is None:
            continue
        if len(inner) > 1:
            out |= _pins(inner)
            continue
        m = re.fullmatch(rf"\s*({_IDENT})\s*=\s*\"((?:\\.|[^\"\\])*)\"\s*", c)
        if m and "*" not in m.group(2):
            out.add(_ident(m.group(1)))
    return out

# =================================================================================================
# END OF XQL COLUMN FLOW. The stage readers below read it, and each keeps the body it had before
# the model existed, which it returns whenever the model reports `Flow.error`.
# =================================================================================================


def output_fields(q):
    """Fields the query actually emits, or None if it cannot be bounded statically.

    Read off the column-flow model's FINAL row, after every comp, alter and projection, so a key
    a later comp drops is not emitted, a column an alter makes after the last comp is, and a
    backticked alias is read whole. A projection wildcard ending in `*` is returned verbatim, so
    a caller testing `endswith("*")` behaves as it always has; any other wildcard (`*.id`) makes
    the output unbounded, because no caller can test it that way. After a join or union the row
    is unbounded until a projection declares it.

    Should the model not read the query (`Flow.error`), this returns what it returned before
    the model existed: the LAST `| fields` clause, else the union of every `as` alias and `by`
    clause when the query aggregates.
    """
    fl = column_flow(q)
    if fl.error:
        return _output_fields_v070(q)
    row = fl.final
    if not row.bounded:
        return None
    names = {n for n, c in row.cols.items() if c.origin != "system"}
    globs = set(row.globs)
    last = [s for s in fl.steps if s.stage.cmd == "fields" and not s.stage.detail.get("exclude")]
    if last:
        globs |= set(last[-1].stage.detail.get("globs", []))
    if any(not g.endswith("*") for g in globs):
        return None
    return names | globs


def _output_fields_v070(q):
    """`output_fields` as it read before the column-flow model: the fallback on `Flow.error`.

    Bound worth knowing: it reads the LAST `| fields` clause and stops there, so a `comp` or an
    `alter` AFTER that clause would be missed.
    """
    q = "\n".join(l for l in q.splitlines() if not l.strip().startswith("//"))
    tail = re.findall(r"\|\s*fields\s+((?:[^\n|]+)(?:\n(?!\s*\|)[^\n]+)*)", q)
    if tail:
        return {x.strip() for x in tail[-1].replace("\n", " ").split(",") if x.strip()}
    if not re.search(r"\|\s*comp\b", q):
        return None                       # no aggregation: raw fields survive
    out = set(re.findall(r"\bas\s+([A-Za-z_][\w.]*)", q))
    for by in re.findall(r"\bby\s+((?:[^\n|]+)(?:\n(?!\s*\|)[^\n]+)*)", q):
        out |= {x.strip() for x in by.replace("\n", " ").split(",") if x.strip()}
    return out


def comp_by_fields(q):
    """The `by` keys of the LAST top-level `comp`, set() for a comp with no `by`, or None when
    the query does not aggregate.

    Deliberately NOT `output_fields`, which answers "what survives the pipeline". This answers a
    different question: what defines a GROUP. Only the last comp's by-clause does. An earlier
    comp's keys have already been aggregated away by the time the last one runs, an `as` alias is
    a measure rather than a group key, and a comp inside a join or union subquery groups the
    subquery's rows, never the rule's.

    Falls back to its reading from before the column-flow model on `Flow.error`, and when the
    last comp has a `by` key the model cannot read as a name.
    """
    fl = column_flow(q)
    if fl.error or (fl.comps and fl.comps[-1].stage.detail.get("unreadable")):
        return _comp_by_fields_v070(q)
    keys = fl.last_comp_keys()
    return None if keys is None else set(keys)


def _comp_by_fields_v070(q):
    """`comp_by_fields` as it read before the column-flow model: the fallback on `Flow.error`.

    `[^|]*?` spans the gap between `comp` and `by` across newlines but never across a stage
    boundary, so a `by` belonging to a later stage cannot be attributed to this comp.
    """
    body = "\n".join(l for l in q.splitlines() if not l.strip().startswith("//"))
    clauses = re.findall(
        r"\|\s*comp\b(?:[^|]*?)\bby\s+((?:[^\n|]+)(?:\n(?!\s*\|)[^\n]+)*)", body)
    if not clauses:
        return None
    return {x.strip() for x in clauses[-1].replace("\n", " ").split(",") if x.strip()}


def query_datasets(q):
    """Datasets a correlation reads, join and union subqueries included. Empty when nothing can
    be read statically.

    It reads BOTH modes: `dataset = <x>` and `dataset in (...)`, whether or not `datamodel`
    precedes it. That matters more than it used to. This docstring once said "every shipped
    correlation opens `datamodel dataset = <one dataset>`", which stopped being true without a
    line of code changing, once rules reading a raw `dataset` shipped. The claim was a stale
    census, not a contract: the raw-dataset law is
    retired, and a bisect clears only what it varies. A `preset` is not a dataset and is not
    returned.

    Empty means UNKNOWN, and the caller must treat it as "cannot check" rather than as "reads
    nothing": a gate that guesses here would fail correct rules. Falls back to its reading from
    before the column-flow model on `Flow.error`.
    """
    fl = column_flow(q)
    if fl.error:
        return _query_datasets_v070(q)
    return set(fl.datasets)


def _query_datasets_v070(q):
    """`query_datasets` as it read before the column-flow model: the fallback on `Flow.error`."""
    body = "\n".join(l for l in q.splitlines() if not l.strip().startswith("//"))
    out = set()
    for m in re.finditer(r"\bdataset\s*(?:=|\bin\b)\s*(\()?([^\n|]+)", body):
        chunk = m.group(2).split(")")[0] if m.group(1) else m.group(2)
        out |= {x.strip().strip('"') for x in chunk.split(",")}
    return {x for x in out if re.fullmatch(r"[\w.]+", x or "")}


def provenance_fields(comments):
    """Comment lines, reassembled into the (label, value) pairs a claim can be made in.

    Two joins, both of which matter. A continuation line is folded back into the field it
    belongs to, so a claim that WRAPS is still read as one clause. The label is kept apart from
    its own value, so `Threshold: none` on the next line cannot disclaim `Basis: corroborated`
    on this one, and the field literally called `Corroboration:` does not read as a claim
    merely by being named.
    """
    fields = []
    for line in comments.splitlines():
        text = re.sub(r"^\s*//\s?", "", line).strip()
        if not text:
            continue
        label = re.match(FIELD_LABEL, text)
        if label:
            fields.append([label.group(1).strip(), label.group(2)])
        elif fields:
            fields[-1][1] += " " + text
        else:
            fields.append(["", text])
    return fields


def uncited_corroboration_claim(comments):
    """The first clause CLAIMING external corroboration with nothing to follow, or None.

    Deliberately permissive where it is unsure. A clause that carries a denial alongside its
    claim is let through, so the residual failure is a claim slipping past a gate rather than
    an author being taught that precise provenance is what trips it. The first of those is
    caught by the next person to read the rule; the second is not caught at all.
    """
    if re.search(SOURCE_LINK, comments):
        return None
    for label, value in provenance_fields(comments):
        for clause in re.split(CLAUSE_END, value):
            claim = re.search(CORROBORATION_CLAIM, clause, re.I)
            if claim and not re.search(DISCLAIMER, clause, re.I):
                return claim.group(0)
        # The field a prescribed provenance block calls `Corroboration:` IS the claim, so its
        # value is one however few words it uses. Without this, `Corroboration: STRONG` and
        # `Corroboration: YES` say the strongest thing a provenance block can say and say it
        # in words the claim pattern cannot see, while `Corroboration: NONE FOUND` and
        # `ESSENTIALLY NONE`, both of which are shipped, stay correctly silent.
        if re.fullmatch(r"corroboration", label, re.I) and value.strip():
            if not re.search(DISCLAIMER, value, re.I):
                return f"{label}: {value.strip()}"
    return None


# A41. A suppression key must name the ENTITY the alert is about.
#
# The fields form a TUPLE and rows sharing that tuple of VALUES are suppressed, so FEWER
# fields is a COARSER key and suppresses MORE. The instinct "suppress on the noisy field" is
# exactly backwards: the noisy field is the one guaranteeing collapse.
#
# ARITY IS NOT THE SAFETY PROPERTY, which is why this check is not "more than one field". A
# tuple of four CLASSES (event type, protocol, port, severity) is a class mute wearing four
# hats, and a single per-event id is a de-duplicator that is entirely correct. What separates
# them is whether any field in the tuple names a THING in the estate.
#
# The identity twins. cortex-platform-xdm-author's house convention asks a modelling rule to
# write `xdm.<side>.identity.<leaf>` beside `xdm.<side>.user.<leaf>` for the same principal, so a
# key on the twin names the same account as a key on the user path and must be judged the same.
# The two families are pinned against each other by a test in this bundle; a caller holding both
# instruments can compare them with xdm-author's own list.
ENTITY_SHAPED = re.compile(
    r"\.((?:user|identity)\.(username|upn|identifier)|ipv[46]|host\.hostname|hostname|device_id"
    r"|resource\.(id|name|parent_id)|observer\.name|agent\.identifier|event\.id"
    r"|cloud\.project|process\.(pid|name)|url|domain_name|mac)$"
)

# Fields that identify the SUBJECT of a finding uniquely, so a one-field key is legitimate.
# NOTE: this is a shape test on the NAME and cannot see the source. `xdm.event.id` is a
# per-event id on one vendor and the log TYPE id on another, and on a polled snapshot it is
# the OBJECT id, where suppressing on it alone is not merely safe but required, since the
# same object returns every poll. The check therefore asks for a justification rather than
# refusing, because only reading the modelling rule settles it.
UNIQUE_SHAPED = re.compile(r"\.(event\.id|resource\.id|alert\.id|session\.id|transaction_id)$")

SUPPRESSION_JUSTIFIED = re.compile(
    r"//.*\b(suppression|suppress(es|ed)?)\b.*\b(unique|per[- ]event|per[- ]object|snapshot"
    r"|identifie[sr]|de-?dup\w*)\b", re.I)


def _name_lineage(query, name, role):
    """Source paths reaching the column `name` in `role` or stronger, over the final row and
    EVERY assignment of that name anywhere in the query, subqueries included; None when the
    column-flow model does not read the query.

    Every assignment and not only the last, because a name reassigned in place (`actor =
    lowercase(actor)`) or built inside a join subquery is still the thing it was built from.
    """
    fl = column_flow(query or "")
    if fl.error:
        return None
    low = name.lower()
    paths = set()
    col = fl.final.lookup(name)
    if col is not None:
        paths |= col.lineage.paths(role)
    for f in fl.all_flows():
        for step in f.steps:
            if step.row is None:
                continue
            for t in step.assigned:
                if t.lower() == low:
                    c = step.row.lookup(t)
                    if c is not None:
                        paths |= c.lineage.paths(role)
    return paths


def _is_entity(field, query):
    """Whether this suppression field names a thing in the estate.

    A suppression field is not always a dotted XDM path. A comp by-key is frequently an ALIAS
    the query alters into existence, and the entity is then whatever the alias was built from:
    `| alter actor = coalesce(xdm.source.user.username, "UNATTRIBUTED")` keyed as `actor` is
    the actor, and reading only the name would call it a class and refuse correct content.

    WIDEN-ONLY, because a False here is an A41 refusal. A name accepted before the column-flow
    model is accepted still (`_is_entity_v070`). The model then ALSO accepts a bare name whose
    column carries an entity-shaped path as its value or as something derived from it, over
    every assignment of the name: the second assignment of a multi-assignment alter, an alias
    reassigned after the comp, one built inside a join subquery. Derived counts, because a key
    built by `concat(xdm.source.user.username, "@", ...)` or `extract_url_host(xdm.target.url)`
    still separates one thing from another. A measure does not: `count_distinct(user)` is a
    number about users, not a user.
    """
    if _is_entity_v070(field, query):
        return True
    if "." in field:
        return False
    paths = _name_lineage(query, field, DERIVED)
    return bool(paths) and any(ENTITY_SHAPED.search(p) for p in paths)


def _is_entity_v070(field, query):
    """`_is_entity` as it read before the column-flow model, and still its floor."""
    if ENTITY_SHAPED.search(field):
        return True
    if "." in field:
        return False
    m = re.search(rf"^\s*\|?\s*alter\s+{re.escape(field)}\s*=\s*(.+)$", query, re.M)
    if not m:
        return False
    # The RHS is an EXPRESSION, so the entity sits mid-string: `coalesce(xdm...username, "X")`.
    # ENTITY_SHAPED is end-anchored for judging a bare field name and cannot match here.
    rhs = m.group(1).split("//")[0]
    return any(ENTITY_SHAPED.search(tok) for tok in re.findall(r"[A-Za-z_][\w.]*", rhs))


def _suppression_key(doc):
    """The suppression key as a clean list, or [] when A41 does not apply to this rule.

    Factored out because the PROBLEM and NOTICE paths must agree about what the key is; two
    copies of this normalisation would be two chances to disagree about a `|`-separated string.
    """
    if not doc.get("suppression_enabled"):
        return []
    return _suppression_list(doc.get("suppression_fields"))


def _suppression_list(sup):
    """The field names a `suppression_fields` value holds, as a clean list, whatever its form.

    A list, the form a tenant export writes, keeps its string items; a string, the form the merged
    upstream correlations write, is split on `|` and on a comma (WARN-CORR-SUPPRESSION-COMMA asks
    for the first). Any other value, and any item that is not a string, holds no field name, and a
    check that reads the key must not crash on it, because a crash stops every other check from
    reporting. Blank names drop.
    """
    if isinstance(sup, str):
        items = re.split(r"[|,]", sup)
    elif isinstance(sup, (list, tuple)):
        items = [s for s in sup if isinstance(s, str)]
    else:
        return []
    return [s.strip() for s in items if s.strip()]


_COMP_BY_V070 = re.compile(r"\|\s*comp\b.*?(?:^|\n)\s*by\s+(.+?)(?=\n\s*\||\Z)", re.S)
_CRON_EVERY_N_HOURS = re.compile(r"^\s*\S+\s+\*/(\d+)\s+\*\s+\*\s+\*\s*$")
_DURATION = re.compile(r"^\s*(\d+)\s*(hour|hours|minute|minutes|day|days)\s*$", re.I)
_UNIT_HOURS = {"hour": 1, "hours": 1, "minute": 1 / 60.0, "minutes": 1 / 60.0,
               "day": 24, "days": 24}


def final_comp_group(query):
    """The fields the LAST top-level `comp` groups by, in order, or [] when that cannot be read.

    The LAST one, because a two-stage rollup groups by the device first and by the thing a
    responder owns second, and it is the second that the emitted rows -- and therefore the
    suppression key -- are keyed to. Reading the first stage instead makes a correct key look
    like it names a field the comp does not emit. A comp inside a join or union subquery is never
    the rule's group.

    [] where a key cannot be read as a name, because its one consumer is an EXEMPTION from the
    A41 refusal, and an exemption must fail closed. Falls back to its reading from before the
    column-flow model on `Flow.error`; that reading needed `by` at the start of a line.
    """
    fl = column_flow(query or "")
    if fl.error:
        return _final_comp_group_v070(query)
    if fl.comps and fl.comps[-1].stage.detail.get("unreadable"):
        return []
    return fl.last_comp_keys() or []


def _final_comp_group_v070(query):
    """`final_comp_group` as it read before the column-flow model: the fallback on `Flow.error`."""
    out = []
    for m in _COMP_BY_V070.finditer(query or ""):
        fields = [f.strip() for f in m.group(1).replace("\n", " ").split(",")]
        out = [f for f in fields if f and not f.startswith("|")]
    return out


def suppression_expires_before_next_run(doc):
    """True when the mute has ALWAYS lapsed before the rule next runs, so it cannot silence a
    scheduled alert and can only collapse duplicates inside one run.

    Reads ONLY the `*/N` hourly form with bare day fields, and returns False on anything else.
    A cron this cannot parse is one whose period is unknown, and an unknown period is not a
    safe one -- the exemption this feeds must fail closed, because getting it wrong restores
    exactly the class mute A41 exists to refuse.
    """
    cron = str(doc.get("crontab") or "")
    m = _CRON_EVERY_N_HOURS.match(cron)
    if not m:
        return False
    period = int(m.group(1))
    d = _DURATION.match(str(doc.get("suppression_duration") or ""))
    if not d:
        return False
    hours = int(d.group(1)) * _UNIT_HOURS[d.group(2).lower()]
    return 0 < hours < period


def _a41_rollup_is_inert(doc):
    """The two conditions under which a class-only key on a rollup is safe, and they are only
    safe TOGETHER. Either alone leaves the hazard intact.

    KEY EQUALS THE FINAL GROUP. Every field the comp groups by is also in the key, so a
    collapse can only ever remove a true duplicate of a group already reported. A key NARROWER
    than the group does not stay inert: it merges two different groups -- the same finding on
    two platforms, say -- and reports whichever the run emitted first.

    THE MUTE LAPSES BEFORE THE NEXT RUN. A duration shorter than the cron period cannot silence
    a scheduled alert, because it has always expired by the time the next run begins.

    WHY THE EXEMPTION EXISTS AT ALL. A rollup counts entities instead of naming them -- "47
    devices affected" rather than "device X" -- which is the whole point of a summary, and
    references/suppression.md's own Aggregate archetype instructs an author to key on the
    dimensions the rule does NOT count. For a rollup that counts every entity dimension it
    reads, that instruction leaves nothing ENTITY_SHAPED accepts, so the page prescribed a
    shape this check refused. Four tenant-verified rules sat in that contradiction.

    NOT A GENERAL RELAXATION. Three narrower proposals were offered and each checked only one
    of the two conditions: exempting on duration alone admits a key narrower than its group,
    and exempting on the rollup shape alone admits a class key with a long duration. The
    conjunction is what makes the hazard arithmetically impossible rather than merely unlikely.
    """
    key = _suppression_key(doc)
    if not key:
        return False
    group = final_comp_group(doc.get("xql_query") or "")
    if not group:
        return False
    if sorted(key) != sorted(group):
        return False
    return suppression_expires_before_next_run(doc)


def _a41_unjudgeable_dataset(doc, modelled):
    """The dataset this rule reads that NOTHING models, or None when A41 can be judged.

    ENTITY_SHAPED is end-anchored on a literal dot, so every name it accepts is an `xdm.*`
    path, and those exist only where a modelling rule assigns them. On a dataset nothing
    models there is no such name to key on: every column is bare, so no HONEST key can pass
    and the only way to a green gate is to `| alter` an xdm.* field into the correlation and
    key on that -- asserting a mapping that does not exist. The platform's own internal audit
    dataset cannot be modelled AT ALL: the console refuses by name, so no rule can ever supply
    the vocabulary this check requires.

    `model_assignments` already states the principle this reads on: "A dataset absent from this
    mapping is one nothing models, which is UNKNOWN rather than broken." A41 was the check that
    called unknown broken.

    Only when EVERY dataset read is unmodelled. A rule joining a modelled dataset to an
    unmodelled one has a vocabulary available and is judged normally.

    A dataset read through `datamodel` is MODELLED, by the platform where nothing in the
    caller's repository models it, and is judged normally too. The caller's map is built from
    the repository's own modelling rules, so a dataset the platform models natively is absent
    from it, and every rule over one was reported here as carrying an `xdm.*` name "introduced
    by an `| alter`" -- false, the names come from the platform's model (reported by the
    pack-building session, 2026-11-05, on eight rules reading `datamodel dataset = panw_ngfw_*`).
    On a `datamodel` read an honest `xdm.*` key exists, and the fiction this function guards
    against is refused there on its own (`ERR-CORR-XDM-WRITE`), so the entity-shape judgement is
    both possible and honest. What the platform's model fills cannot be read from a repository,
    so a key on a path it never fills is not caught; and a `datamodel` read of a dataset nothing
    models at all, platform included, reads the same way (REASONED: the file cannot tell them
    apart).
    """
    # `is None` and NOT a falsy test. An EMPTY map is a real repository state -- nothing models
    # anything -- and is a different fact from a caller that supplied no map at all. Conflating
    # them made this return None on an empty map, so A41 judged strictly and the notice never
    # fired. Every unit test here passed a NON-EMPTY dict and agreed with itself; only the
    # end-to-end gate test, whose fixture has no modelling rules, could see it.
    if modelled is None:
        return None
    q = doc.get("xql_query") or ""
    ds = query_datasets(q)
    if not ds:                                    # unknown, not unmodelled (query_datasets)
        return None
    platform = _datamodel_datasets(q)
    unmodelled = sorted(d for d in ds if not modelled.get(d) and d not in platform)
    return ", ".join(unmodelled) if len(unmodelled) == len(ds) else None


def _datamodel_datasets(q):
    """Datasets a query reads through a `datamodel` source stage, subqueries included.

    A `dataset = <x>` read, and anything the column-flow model could not read, are not in it:
    on `Flow.error` this falls back to a regex over the uncommented text, which reads only the
    `datamodel dataset = <x>` and `datamodel dataset in (...)` forms.
    """
    fl = column_flow(q)
    if fl.error:
        body = "\n".join(l for l in q.splitlines() if not l.strip().startswith("//"))
        out = set()
        for m in re.finditer(r"\bdatamodel\s+dataset\s*(?:=|\bin\b)\s*(\()?([^\n|]+)", body,
                             re.I):
            chunk = m.group(2).split(")")[0] if m.group(1) else m.group(2).split()[0]
            out |= {x.strip().strip('"') for x in chunk.split(",")}
        return {x for x in out if re.fullmatch(r"[\w.]+", x or "")}
    out = set()
    for f in fl.all_flows():
        for step in f.steps:
            if step.stage.cmd == "datamodel":
                out |= set(step.stage.detail.get("datasets") or ())
    return out


def _is_unique_identifier(field, query):
    """Whether this key field identifies its group uniquely, so nothing can vary within it.

    Mirrors `_is_entity`, including following a bare ALIAS to what it was built from, and tests
    against `UNIQUE_SHAPED` rather than `ENTITY_SHAPED`. Those are different questions:
    entity-shaped means "names a thing", unique means "names ONE thing", and only the second
    makes a narrower key safe.

    This exists because the subset check contradicted `UNIQUE_SHAPED` two hundred lines above
    it, refusing keys on `xdm.target.resource.id` that the constant's own comment calls "not
    merely safe but required". A check that argues with its neighbour is one of them being
    wrong, and it was this one.

    A `coalesce()` is only as unique as its WEAKEST operand. It returns the first operand that
    is set, so the alias holds each operand's value on some records: `coalesce(<name>, <id>)`
    names the object by its NAME wherever one is set, and a literal default gives every record
    lacking the id one shared value. So an alias any assignment of which is a coalesce with an
    operand that is not itself an identifier is not unique, whatever else it is built from. The
    0.7.0 reading accepted it because ANY token was enough, and the id usually sits second.

    Otherwise as before the change, and read through the column-flow model at VALUE: an
    identifier is unique only as its own value, so a name built by concatenating one with
    something else is not accepted, and every path the alias carries as its value must be an
    identifier, because on some rows it holds each of them. This narrows nothing but the
    narrower-key exemption in `suppression_notices`, whose finding is a notice, or a refusal
    for a caller that passes no notice list and folds notices into its problems.

    The coalesce narrowing holds when the column-flow model abstains too: the right-hand sides
    are then the one line the 0.7.0 reader found (`_assignments_of`), so on a coalesce alias
    this answers False where 0.7.0 answered True. That is the one reader whose answer under
    `Flow.error` is not its 0.7.0 answer, deliberately.
    """
    if UNIQUE_SHAPED.search(field):
        return True
    if "." in field:
        return False
    if any(_coalesce_weak_operands(rhs) for rhs in _assignments_of(field, query)):
        return False
    if _is_unique_identifier_v070(field, query):
        return True
    paths = _name_lineage(query, field, VALUE)
    return bool(paths) and all(UNIQUE_SHAPED.search(p) for p in paths)


def _assignments_of(name, query):
    """Every right-hand side the query assigns `name` in an alter, subqueries included.

    Read through the column-flow model; when it abstains, the one line the 0.7.0 reader found.
    """
    fl = column_flow(query or "")
    if fl.error:
        m = re.search(rf"^\s*\|?\s*alter\s+{re.escape(name)}\s*=\s*(.+)$", query or "", re.M)
        return [m.group(1).split("//")[0]] if m else []
    out, low = [], name.lower()
    for f in fl.all_flows():
        for step in f.steps:
            if step.stage.cmd != "alter":
                continue
            out += [rhs for t, rhs in parse_alter(step.stage.args)[0] if t.lower() == low]
    return out


def _unwrap_parens(text):
    t = (text or "").strip()
    while t.startswith("(") and _matching(t, 0) == len(t) - 1:
        t = t[1:-1].strip()
    return t


def _top_call(text):
    """(function name, [argument texts]) when `text` is exactly one call, else (None, None)."""
    t = _unwrap_parens(text)
    m = re.match(r"([A-Za-z_]\w*)\s*\(", t)
    if not m or _matching(t, m.end() - 1) != len(t) - 1:
        return None, None
    inner = t[m.end():-1]
    return m.group(1).lower(), [a.strip() for a, _ in split_top(inner, ",") if a.strip()]


def _coalesce_weak_operands(rhs):
    """The operands of a top-level `coalesce()` that are not identifiers by shape, or []."""
    fn, args = _top_call(rhs)
    if fn != "coalesce":
        return []
    return [a for a in args
            if not (re.fullmatch(_IDENT, _unwrap_parens(a))
                    and UNIQUE_SHAPED.search(_ident(_unwrap_parens(a))))]


def _is_unique_identifier_v070(field, query):
    """`_is_unique_identifier` as it read before the column-flow model, and still its floor."""
    if UNIQUE_SHAPED.search(field):
        return True
    if "." in field:
        return False
    m = re.search(rf"^\s*\|?\s*alter\s+{re.escape(field)}\s*=\s*(.+)$", query, re.M)
    if not m:
        return False
    rhs = m.group(1).split("//")[0]
    return any(UNIQUE_SHAPED.search(tok) for tok in re.findall(r"[A-Za-z_][\w.]*", rhs))


#: An omitted field that names a CONTAINER the finding sits inside -- an account, a workspace,
#: a project, a tenant. This list is not a guess. Audited across one estate, most subset findings
#: were false positives and a few were real, and the real ones the author chose to FIX AND DEPLOY
#: all had a container as the omitted field, while the real ones they left alone were all
#: ATTRIBUTES of an actor the key already identified. The container fields those fixed findings
#: omitted were real at every occurrence in that estate.
#:
#: The distinction is the one a message cannot otherwise make. Two rows differing in a CONTAINER
#: are two findings in two places and collapsing them loses one. Two rows differing only in an
#: attribute of one already-identified actor are strange data about one finding, which is a
#: judgement no static read settles -- so those stay a notice and only containers warn.
CONTAINER_SHAPED = re.compile(
    r"\.(cloud\.project|resource\.parent_id|tenant_id|account_id|organization|workspace)$")


def _filter_pinned(q):
    """Fields the query pins to ONE literal value BEFORE its comp, so they cannot partition.

    Mechanism (2) of the estate audit. `| filter xdm.event.type = "authentication"` means every
    row reaching the comp carries that one value, so omitting it from the suppression key merges
    nothing: there is only ever one group along that axis.

    Conservative twice over, because a wrong exemption here HIDES a real finding rather than
    merely adding noise. A top-level `or` pins nothing, since `x = "a" or x = "b"` leaves two
    values open, and a bracketed `or` voids only its own conjunct. Only text before the LAST
    top-level comp counts, because a filter after the aggregation cannot constrain what the
    aggregation grouped. Read off the column-flow model (`filter_pinned`); falls back to its
    reading from before the model on `Flow.error`.
    """
    if column_flow(q).error:
        return _filter_pinned_v070(q)
    return filter_pinned(q)


def _filter_pinned_v070(q):
    """`_filter_pinned` as it read before the column-flow model: the fallback on `Flow.error`.

    It stopped at the FIRST comp, and any `or` anywhere voided the whole stage.
    """
    body = "\n".join(l for l in q.splitlines() if not l.strip().startswith("//"))
    head = re.split(r"\|\s*comp\b", body)[0]
    pinned = set()
    for stage in re.findall(r"\|\s*filter\s+([^|]+)", head):
        if re.search(r"\bor\b", stage, re.I):
            continue
        for m in re.finditer(r"([A-Za-z_][\w.]*)\s*=\s*\"", stage):
            if not re.search(r"[!<>]\s*=?\s*$", stage[:m.start(1)][-3:]):
                pinned.add(m.group(1))
    return pinned


def suppression_notices(doc, modelled=None, warnings=None):
    """A41, the case the check cannot judge, reported rather than refused.

    Staged as a NOTICE on A47's model: counted apart and never folded into the exit status.
    Refusing here is a FALSE refusal, and passing silently would be a false clear, so the gate
    says which it is. It is not clearable by renaming: an invented `| alter xdm...` sits in the
    CORRELATION and gives the dataset no modelling rule, so this notice stands either way,
    which is the property the reporting session asked for.
    """
    sup = _suppression_key(doc)
    if not sup:
        return []
    out = []
    by = comp_by_fields(doc.get("xql_query") or "")
    keys = {s.strip() for s in sup if s.strip()}
    # A key NARROWER than the group merges rows the query separated and reports whichever the
    # run emitted first. It is a NOTICE and not a refusal, because the predicate is only half
    # decidable: the collision is impossible where the omitted fields are FUNCTIONALLY
    # DETERMINED by the key, and no static read settles that in general. It once shipped as a
    # refusal on the claim that it refused nothing, which was never measured against an
    # estate: run over one, it refused dozens of rules, several of them correct. A47's staging
    # is the precedent -- notice until somebody has swept the estate, then promote.
    if by and keys and keys < by:
        if not all(_is_unique_identifier(k, doc.get("xql_query") or "") for k in keys):
            q = doc.get("xql_query") or ""
            # Mechanism (2): a field the rule itself pins to one literal cannot partition.
            lost = sorted(by - keys - _filter_pinned(q))
            containers = [f for f in lost if CONTAINER_SHAPED.search(f)]
            if lost and containers and warnings is not None:
                warnings.append(
                    f"suppression key {sorted(keys)} omits {containers}, which name the "
                    f"CONTAINER the finding sits in, while the comp groups by {sorted(by)}. Two "
                    "findings in two different containers therefore share a suppression key, and "
                    "the second is muted as a duplicate of the first. They are not duplicates: "
                    "they are the same condition in two places, and one of them is now invisible. "
                    f"Fix: add {containers} to suppression_fields. This is the shape an estate "
                    "audit found REAL every time it occurred, which is why it warns rather than "
                    "merely noting."
                )
            elif lost:
                out.append(
                    f"suppression key {sorted(keys)} is NARROWER than the group it suppresses: "
                    f"the comp groups by {sorted(by)}. If two rows can differ in {lost} while "
                    "sharing the key, the second is muted as a duplicate of the first when it is "
                    "a different group. "
                    "CHECK, do not assume: across one estate, most findings of this kind were "
                    "false positives, so the odds are it is fine. It is fine when the key already "
                    f"identifies the group uniquely, when the model pins {lost} to one value on "
                    "this dataset, or when they are derived from a field already in the key. "
                    f"It is REAL when {lost} names a container the finding sits in, or otherwise "
                    "partitions it. That last case warns instead of noting."
                )

    ds = _a41_unjudgeable_dataset(doc, modelled)
    if not ds:
        return out
    common = (f"Nothing in this repository models `{ds}` and the rule reads it as a raw "
              "`dataset`, not through `datamodel`, so no `xdm.*` name exists on it and "
              "the entity test has no vocabulary to judge the key with. This is NOT a pass: read "
              "the key and satisfy yourself it names the thing the alert is about, not a class.")
    # Deliberately fired whatever the key looks like. Gating this on "names no entity" is what
    # the FIRST version did, and it rewarded the fiction: an author who alters an `xdm.*` field
    # into the correlation makes `entities` non-empty, takes no notice and no refusal, and ends
    # up better off than one who keyed honestly on the raw columns. The reporting session asked
    # that the check not be clearable by renaming; this is what makes that true.
    if [s for s in sup if _is_entity(s, doc.get("xql_query") or "")]:
        return out + [
            f"A41 not evaluable: suppression key {sup} carries an `xdm.*` name on a dataset "
            f"nothing models, so that name can only have been introduced by an `| alter` in "
            f"this correlation. {common} An altered name asserts a mapping the data does not "
            "have, and where the platform refuses to model the dataset at all it asserts one "
            "that cannot exist -- a later reader would reasonably conclude it is modelled."
        ]
    return out + [
        f"A41 not evaluable: suppression key {sup} names no `xdm.*` entity, and no honest key "
        f"could, because every column on this dataset is a bare name. {common} Do NOT clear "
        "this by altering an `xdm.*` field into the correlation: that is the same finding with "
        "a fiction attached, and it is reported identically."
    ]


def suppression_problems(doc, modelled=None):
    """LAW A41. Whether this rule's suppression key names an entity, and can be defended.

    `modelled` is `model_assignments(repo_root)`. Without it the no-entity branch refuses on
    every unmodelled dataset, which is where this check used to call correct content broken.
    """
    problems = []
    sup = _suppression_key(doc)
    if not sup:
        return problems
    q = doc.get("xql_query") or ""

    if _a41_unjudgeable_dataset(doc, modelled):
        return problems                  # suppression_notices reports it instead

    entities = [s for s in sup if _is_entity(s, q)]
    if not entities and _a41_rollup_is_inert(doc):
        return problems              # key == the final comp group AND the mute lapses first
    if not entities:
        problems.append(
            f"suppression key {sup} names NO entity, only classes, so the FIRST alert mutes "
            "that whole class across every actor, source and target for the duration. Adding "
            "more class fields does not fix it: arity is not the safety property. Fix: put the "
            "entity the alert is ABOUT in the key, and if the rule counts that entity it "
            "cannot also key on it, so key on the dimensions it does not count."
        )
    elif len(sup) == 1:
        if not UNIQUE_SHAPED.search(sup[0]):
            problems.append(
                f"suppression key is the single field '{sup[0]}', which is not an "
                "incident-unique identifier, so the first alert mutes every OTHER finding "
                "sharing that one value for the whole duration. Fix: add the dimensions that "
                "make two findings different, usually actor, source and target."
            )
        elif not SUPPRESSION_JUSTIFIED.search(q):
            problems.append(
                f"suppression key is the single field '{sup[0]}'. That is legitimate ONLY "
                "where the field identifies the subject of the finding uniquely, and the same "
                "field name does not mean the same thing on every source: an event id is "
                "per-event on one vendor, the log TYPE id on another, and the OBJECT id on a "
                "polled snapshot. Read the modelling rule, then say which it is in a comment "
                "on the query so the next author does not have to re-derive it. Put it on ONE "
                "LINE: this is matched without re.DOTALL, so a justification wrapped across "
                "two or three comment lines is correct prose that the check cannot see."
            )
    return problems


# N21. A scripted bulk edit audited with its own matcher agrees with itself.
#
# This is the one shape of that failure a script CAN see: a query fragment that has landed in a
# PROSE scalar. A patch script meant for an aggregation key matched "bounded by the size of the
# estate" in a description and appended `, xdm.event.type` to the sentence. The rule still parsed,
# still installed, and the script reported success.
QUERY_IN_PROSE = re.compile(
    r"(,\s*xdm\.[a-z0-9_.]+\s*$)"            # an xdm path appended to the end of a sentence
    r"|(\|\s*(comp|filter|fields|alter|dedup|sort)\b)",   # a pipeline stage inside prose
    re.I,
)
PROSE_KEYS = ("description", "alert_description", "alert_name", "name", "suggestion_reason")


def prose_problems(doc):
    """LAW N21. A query fragment that has leaked into a prose field."""
    problems = []
    for key in PROSE_KEYS:
        v = doc.get(key)
        if not isinstance(v, str):
            continue
        m = QUERY_IN_PROSE.search(v)
        if m:
            problems.append(
                f"{key} carries what looks like QUERY TEXT ({m.group(0).strip()!r}). A scripted "
                "edit meant for the query almost certainly matched the prose: these fields sit "
                "beside the query and share its vocabulary. Read the field, and audit the whole "
                "sweep on a different predicate from the one that made it."
            )
    return problems


def outcome_constant_comparisons(query):
    """Comparisons the platform rejects with a 101704 that names nothing.

    A correlation comparing `xdm.event.outcome` to an `XDM_CONST` symbol fails the ENTIRE pack
    install. The error names no file and no field, so nothing points at the correlation, let alone
    at the clause; two packs sat un-installable for it with no established cause until a bisect
    found it, and every offline check passed in the meantime -- including this linter.

    THE GENERAL FORM DOES NOT HOLD, which is why this predicate is narrow. `xdm.event.operation =
    XDM_CONST.OPERATION_TYPE_DELETE` and `..._CREATE` ship in two packs that install and run today,
    so a check reading "any XDM_CONST in a correlation" would refuse working content, and a check
    whose findings are wrong advice does not ship. The boundary is either the OUTCOME_* constant
    group or comparisons against
    `xdm.event.outcome` specifically, and establishing which would mean breaking a working pack on a
    live tenant.

    So this fires on the UNION of the two candidates: the field is `xdm.event.outcome`, or the
    symbol is `XDM_CONST.OUTCOME_*`. Whichever boundary is real, the union contains it, and neither
    working rule is inside it. Measured against every correlation shipping today: 0 findings, and
    all three rules that carried the defect would have been named.

    Comments are the caller's to strip before calling; a symbol inside `//` never counted.
    """
    hits = []
    for raw in query.splitlines():
        line = raw.strip()
        if line.startswith("//"):
            continue
        for m in re.finditer(r"(xdm\.[A-Za-z0-9_.]+)\s*(?:=|!=|==)\s*(XDM_CONST\.[A-Za-z0-9_]+)", line):
            field, const = m.group(1), m.group(2)
            if field == "xdm.event.outcome" or const.startswith("XDM_CONST.OUTCOME_"):
                hits.append((field, const))
        for m in re.finditer(r"(XDM_CONST\.[A-Za-z0-9_]+)\s*(?:=|!=|==)\s*(xdm\.[A-Za-z0-9_.]+)", line):
            const, field = m.group(1), m.group(2)
            if field == "xdm.event.outcome" or const.startswith("XDM_CONST.OUTCOME_"):
                hits.append((field, const))
    return hits


# --- WHAT THE RULE EMITS, WHAT ITS TEXT SUBSTITUTES, AND WHAT THE EDITOR ACCEPTS -----------------
#
# Every predicate in this section reads the column-flow model's final row and stage records, and
# every one ABSTAINS when the model does (`Flow.error`): none of them has a reading from before the
# model to fall back to, so on a query the model cannot read it says nothing. A row the model
# cannot bound is UNKNOWN, and a refusal here acts only on a name the bounded row does not hold.
#
# Evidence is labelled in each message. OBSERVED means the pack-building session saw it on a
# tenant or in the correlation editor and reported it; REASONED means it follows from that or from
# the documentation and has not been seen.

#: A `$name` in alert text. The author's intended column is the longest dotted name, and a dot is
#: taken into the name only when a name character follows it, so a full stop straight after the
#: name is punctuation (REASONED: no alert has been seen rendering one). `$.x` (JSONPath) is not a
#: substitution: a name starts with a letter or `_`.
TEMPLATE_REF = re.compile(r"\$([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)")

#: The alert text a missing column is REFUSED in. The drill-down link substitutes the same way as
#: far as anyone has seen, but how it renders a missing column has not been observed, so a missing
#: column there only warns.
TEMPLATE_KEYS = ("alert_name", "alert_description")
TEMPLATE_LINK_KEY = "investigation_query_link"


def _template_flow(doc):
    """The column-flow model of `doc`'s query, or None when there is nothing to judge."""
    if not isinstance(doc, dict):
        return None
    fl = column_flow(doc.get("xql_query") or "")
    return None if fl.error else fl


def _template_refs(doc, key):
    """[(name, offset)] for every `$name` in the text field `key`."""
    text = doc.get(key)
    if not isinstance(text, str):
        return []
    return [(m.group(1), m.start(1)) for m in TEMPLATE_REF.finditer(text)]


def _placeholder_column(fl, name):
    """The final-row column `$name` substitutes, or None.

    Exact first, case aside. Failing that, the longest column that is a prefix of the name and is
    followed in it by a dot: `$xdm.source.ipv4.Next` substitutes `xdm.source.ipv4` and leaves the
    rest as text. REASONED from the dotted prefix capture the pack-building session OBSERVED, so
    such a name is never refused as missing.
    """
    col = fl.final.lookup(name)
    if col is not None:
        return col
    low = name.lower()
    best = None
    for k, c in fl.final.cols.items():
        if low.startswith(k.lower() + ".") and (best is None or len(k) > len(best[0])):
            best = (k, c)
    return best[1] if best else None


def _query_names(fl):
    """Every name the query text reads or assigns, lower-cased: the vocabulary a `$name` is
    judged against before a missing one is refused rather than merely reported."""
    return {t.lower() for k, t in tokens(fl.text) if k == "ident"}


def _carried_into(fl, name):
    """Final-row columns whose value is built from `name` in any role, for a remedy to name."""
    low = name.lower()
    return sorted(k for k, c in fl.final.cols.items()
                  if c.origin != "system" and any(p.lower() == low for p in c.lineage))


def projection_problems(doc):
    """ERR-CORR-PROJECT-UNPRODUCED. A projection after a comp naming a column nothing produced.

    After a comp the row holds the comp's `by` keys and `as` aliases and whatever an alter after
    it assigns, and nothing else (the documentation: a comp drops every other field, `_time`
    included). A `| fields` naming anything else names a column that does not exist. The
    pack-building session found this shape failing the whole pack install with a 101704 that
    named no file and no field, and found it only by a bisect; the category, suppression and
    alert-field checks all passed it, because each asked only whether the projection lists the
    field. Top-level stages only: a subquery's projection is its own pipeline's.
    """
    fl = _template_flow(doc)
    if fl is None:
        return []
    out = []
    for _, line, name in fl.unproduced:
        out.append(
            f"ERR-CORR-PROJECT-UNPRODUCED: the `| fields` on query line {line} names {name!r}, "
            "which nothing after the comp before it produced: it is not one of that comp's `by` "
            "keys or `as` aliases, and no alter after the comp assigns it. A comp keeps only "
            "those. The pack-building session observed this shape fail the WHOLE PACK INSTALL "
            "with a 101704 that names no file and no field. Fix: drop it from the projection, "
            "carry it through the comp as an aggregate of its own (`values(...) as <name>`), or "
            "assign it in an alter after the comp. Make it a `by` key only where it is "
            "one-to-one with the group: a `by` key splits groups."
        )
    return out


def alert_template_problems(doc):
    """ERR-CORR-TEMPLATE-UNRESOLVED. A `$name` in the alert name or description that is not a
    column of the row the rule emits.

    The FINAL row, after every comp, alter and projection: a column an alter makes after the comp
    is there, and a field an aggregate consumed is not. The same requirement A22 states for
    every field a correlation names outside its query, applied to the alert text.

    Refused only for a name the rule itself vouches for: an `xdm.*` path, or a name the query
    reads or assigns. Any other `$WORD` may be literal text (a payload quoted in a description,
    a shell variable), and what the platform renders for an unmatched name has not been
    observed, so that is reported by `alert_template_warnings` instead.
    """
    fl = _template_flow(doc)
    if fl is None:
        return []
    vocab = _query_names(fl)
    out = []
    for key in TEMPLATE_KEYS:
        seen = set()
        for name, _ in _template_refs(doc, key):
            if name.lower() in seen or fl.final.has(name) is not False:
                continue
            if _placeholder_column(fl, name) is not None:
                continue
            seen.add(name.lower())
            if not (name.lower().startswith("xdm.") or name.lower() in vocab):
                continue                         # alert_template_warnings reports it
            into = _carried_into(fl, name)
            where = (f" Here it reaches the row only inside {into}." if into else "")
            emitted = sorted(fl.emitted() or ())
            out.append(
                f"ERR-CORR-TEMPLATE-UNRESOLVED: {key} substitutes ${name}, which is not a "
                f"column of the row this rule emits (after every comp, alter and projection: "
                f"{emitted}), so the alert text cannot carry its value. What the platform "
                "renders for a missing column has not been observed. A comp keeps only its `by` "
                f"keys and `as` aliases, so a field an aggregate consumed is gone.{where} Fix: "
                "substitute a column the row holds, or emit this one: assign it in an alter "
                "after the comp and name it in the final `| fields`."
            )
    return out


def _dotted_capturers(fl, name):
    """Final-row columns that could capture `$name` in the one shape seen captured, shortest first.

    Both names dotted, the shorter a prefix of the longer, and the longer going on at a `.` or a
    `_` straight after it: `xdm.event.operation` against `$xdm.event.operation_sub_type`, where the
    shorter column was substituted and `_sub_type` printed as text (OBSERVED once, in a
    description, by the pack-building session). Plain names are not read: `$<name>_display`
    beside `<name>` was OBSERVED to render the longer column's own value, in a description, with
    the shorter column earlier in the row, as it was in the dotted case. Which rule decides in
    general is not established, and alert_name was observed for neither.
    """
    low = name.lower()
    if "." not in low:
        return []
    return sorted((k for k, c in fl.final.cols.items()
                   if c.origin != "system" and "." in k and len(k) < len(low)
                   and low.startswith(k.lower()) and low[len(k)] in "._"), key=len)


def alert_template_warnings(doc):
    """WARN-CORR-TEMPLATE-UNRESOLVED and WARN-CORR-TEMPLATE-PREFIX.

    Three cases that never refuse. A missing `$name` in the drill-down link, whose rendering of a
    missing column nobody has seen. A missing `$WORD` in the name or description that is neither
    an `xdm.*` path nor anything the query reads, so it may be literal text. And a dotted `$name`
    the row DOES hold while a shorter dotted column it also holds is a prefix of it, ending at a
    `.` or `_` (`_dotted_capturers`): on one tenant the shorter column won there and the rest of
    the name was printed as text (OBSERVED by the pack-building session). Plain names were
    observed the other way and are not reported; which rule decides in general is not
    established, which is why the dotted case warns rather than refuses.
    """
    fl = _template_flow(doc)
    if fl is None:
        return []
    vocab = _query_names(fl)
    out = []
    for key in TEMPLATE_KEYS + (TEMPLATE_LINK_KEY,):
        seen = set()
        for name, _ in _template_refs(doc, key):
            low = name.lower()
            if low in seen:
                continue
            seen.add(low)
            has = fl.final.has(name)
            if has is False and _placeholder_column(fl, name) is None:
                if key == TEMPLATE_LINK_KEY:
                    out.append(
                        f"WARN-CORR-TEMPLATE-UNRESOLVED: {key} substitutes ${name}, which is not "
                        "a column of the row this rule emits. How the drill-down substitutes a "
                        "missing column has not been observed, so this warns rather than "
                        "refuses. Fix: substitute a column the row holds."
                    )
                elif not (low.startswith("xdm.") or low in vocab):
                    out.append(
                        f"WARN-CORR-TEMPLATE-UNRESOLVED: {key} carries ${name}, which is not a "
                        "column of the row this rule emits and is neither an `xdm.*` path nor a "
                        "name the query reads, so it may be meant as literal text. What the "
                        "platform renders for an unmatched `$name` has not been observed. If it "
                        "is text, reword it so it does not read as a substitution; if it names a "
                        "column, emit that column."
                    )
                continue
            if has is not True or key == TEMPLATE_LINK_KEY:
                continue
            shorter = _dotted_capturers(fl, name)
            if shorter:
                out.append(
                    f"WARN-CORR-TEMPLATE-PREFIX: {key} substitutes ${name} while {shorter[0]!r}, "
                    "which the row also holds, is a prefix of it. That is the one shape seen "
                    "captured: with two dotted paths in the row, the shorter column was "
                    "substituted and the rest of the name printed as literal text (OBSERVED "
                    "once, in a description, by the pack-building session). Plain names were "
                    "observed the other way, also in a description, the longer name rendering its "
                    "own value, so they are not reported; which rule decides in general is not "
                    "established, and neither was seen in alert_name. Fix: copy the value into a "
                    "plain column in an `| alter`, add it to the final `| fields` and substitute "
                    "that."
                )
    return out


def _display_name(name):
    """A plain column name to suggest for a display copy of `name`.

    `text_<leaf>` is a convention, not a requirement. A plain `<name>_display` beside `<name>`
    was OBSERVED to render its own value in a description, and the prefix capture this once
    guarded against was seen only between dotted paths (WARN-CORR-TEMPLATE-PREFIX).
    """
    return "text_" + re.sub(r"\W", "_", name.split(".")[-1])


def _array_placeholders(fl, doc, key):
    """[(name, kind)] for each `$name` in `key` whose column holds an array, on every row or on
    some, at the end of the query. A raw column whose kind the model cannot know is never one."""
    out, seen = [], set()
    for name, _ in _template_refs(doc, key):
        if name.lower() in seen:
            continue
        seen.add(name.lower())
        col = _placeholder_column(fl, name)
        if col is not None:
            kind = col.kind
        elif fl.final.has(name) is None and name.lower().startswith("xdm."):
            kind = source_kind(name)             # an xdm path the open row carries unnamed
        else:
            continue
        if kind in (ARRAY, MIXED):
            out.append((name, kind))
    return out


def alert_text_problems(doc):
    """ERR-CORR-ARRAY-IN-NAME. An array substituted into the alert NAME.

    The name is what every queue shows, and an array there renders as INVALID_VALUE on every alert
    (OBSERVED by the pack-building session, on a tenant). Judged by the KIND of the column at the
    end of the query, so every array producer the model knows counts -- values(), split(),
    regextract(), an array-typed `xdm.*` path, an if() or coalesce() with an array branch -- and a
    join into a NEW name leaves the old name an array. A raw column's kind is unknown and is never
    refused.
    """
    fl = _template_flow(doc)
    if fl is None:
        return []
    out = []
    for name, kind in _array_placeholders(fl, doc, "alert_name"):
        what = "an array" if kind == ARRAY else "an array on some rows (an array branch)"
        new = _display_name(name)
        out.append(
            f"ERR-CORR-ARRAY-IN-NAME: alert_name substitutes ${name}, which holds {what} at the "
            "end of the query. An alert name renders an array as INVALID_VALUE (OBSERVED on a "
            "tenant by the pack-building session), and the name is what every queue shows. Fix: "
            f"a display column under a NEW name, in its own `| alter` stage after the last comp: "
            f"`| alter {new} = arraystring({name}, \", \")`; add {new} to the final `| fields` "
            f"and substitute ${new}. Keep {name} emitted as the evidence. Do not join it back "
            f"into {name} itself, because the correlation editor marks a stage that reads what "
            f"it assigns. If {name} holds numbers (ports, counts), arraystring() fails the "
            "editor's type check (OBSERVED): convert it first, in a stage of its own, with "
            f"`arraymap({name}, to_string(\"@element\"))`, then join that."
        )
    return out


#: The address families of one XDM prefix, which a record carries one or the other of.
_ADDRESS_FAMILY = re.compile(
    r"^(?P<stem>xdm\.(?:source|target|intermediate)(?:\.host)?)\.(?P<fam>ipv4|ipv6)"
    r"(?P<tail>(?:_public)?_addresses)?$", re.I)


def _address_family(path):
    """(stem + tail, family) for an IPv4 or IPv6 XDM path, or None."""
    m = _ADDRESS_FAMILY.match(path)
    if not m or (".host" in m.group("stem")) != bool(m.group("tail")):
        return None
    return (m.group("stem").lower() + (m.group("tail") or "").lower(), m.group("fam").lower())


def _declared_alternatives(fl, doc):
    """Sets of `xdm.*` address paths the rule itself treats as ALTERNATIVES.

    Two declarations, both limited to the IPv4 and IPv6 siblings of one path, because only there
    does a record carrying one mean the other is null: a filter, or one conjunct of it, that is
    nothing but `<p>.ipv4 != null or <p>.ipv6 != null`, and the alert text substituting both
    siblings. An
    `a != null or b != null` filter over two different things says at least one is present, not
    exactly one, and is not read as a declaration.
    """
    sets = []

    def add(paths):
        fams = {}
        for p in paths:
            f = _address_family(p)
            if f is None:
                return
            fams.setdefault(f[0], set()).add((f[1], p))
        for members in fams.values():
            if {fam for fam, _ in members} == {"ipv4", "ipv6"}:
                s = frozenset(p.lower() for _, p in members)
                if s not in sets:
                    sets.append(s)

    def unwrap(t):
        t = t.strip()
        while t.startswith("(") and _matching(t, 0) == len(t) - 1:
            t = t[1:-1].strip()
        return t

    def split_on(t, word):
        cuts = _top_word_offsets(t, word)
        starts = [0] + [i + len(word) for i in cuts]
        return [t[a:b] for a, b in zip(starts, cuts + [len(t)])]

    def read(t):
        """An OR of `x != null` terms declares; a conjunct of an AND is read the same way."""
        t = unwrap(t)
        if _top_word_offsets(t, "or"):
            names = []
            for term in split_on(t, "or"):
                m = re.fullmatch(rf"({_IDENT})\s*!=\s*null", unwrap(term), re.I)
                if not m:
                    return
                names.append(_ident(m.group(1)))
            add(names)
        elif _top_word_offsets(t, "and"):
            for conj in split_on(t, "and"):
                read(conj)

    for step in fl.steps:
        if step.stage.cmd == "filter":
            read(step.stage.args)
    for key in TEMPLATE_KEYS:
        add_names = [n for n, _ in _template_refs(doc, key) if _address_family(n)]
        if len(add_names) >= 2:
            add(add_names)
    return sets


def alert_text_warnings(doc):
    """WARN-CORR-ARRAY-IN-DESCRIPTION, WARN-CORR-NULL-ALTERNATIVE and
    WARN-CORR-TEXT-POINTS-AT-FIELD (`_points_at_column`, below).

    An array in the DESCRIPTION renders as a bracketed, quoted list, `['a', 'b']` (OBSERVED by the
    pack-building session): legible, and probably not what was meant, so it warns.

    A null renders as the word NULL wherever it is substituted (OBSERVED in a description), and no
    static read can say which fields will be null on which rows. What a rule CAN say is that two
    fields are alternatives: the IPv4 and IPv6 siblings of one address, declared as such by a
    filter or by substituting both. Then every row of one family renders the other as NULL, so a
    substitution of ANY member of the set, alone or beside the other, warns. A column built from
    every member does not, guarded against the empty string or not: the fix offers the guarded
    `coalesce(if(to_string(a) != "", to_string(a), null), ...)`, because a model may pad a field
    with "" and coalesce() does not skip it.
    """
    fl = _template_flow(doc)
    if fl is None:
        return []
    out = []
    arrays = _array_placeholders(fl, doc, "alert_description")
    if arrays:
        names = ", ".join(f"${n}" for n, _ in arrays)
        out.append(
            f"WARN-CORR-ARRAY-IN-DESCRIPTION: alert_description substitutes {names}, which hold "
            "arrays at the end of the query, so the analyst reads a bracketed, quoted list such "
            "as ['a', 'b'] (OBSERVED by the pack-building session). If plain text is meant, give "
            "each a display column under a NEW name, in its own `| alter` stage after the last "
            "comp (`text_<name> = arraystring(<name>, \", \")`, converting an array of numbers "
            "with `arraymap(<name>, to_string(\"@element\"))` in a stage before it), add it to "
            "the final `| fields` and substitute it. Keep the array emitted as the evidence."
        )
    alternatives = _declared_alternatives(fl, doc)
    if alternatives:
        for key in TEMPLATE_KEYS:
            hits, sets = [], []
            for name, _ in _template_refs(doc, key):
                col = _placeholder_column(fl, name)
                if col is not None:
                    reach = {p.lower() for p in col.lineage.paths(VALUE)}
                elif fl.final.has(name) is None:
                    reach = {name.lower()}
                else:
                    continue
                for s in alternatives:
                    if reach & s and not s <= reach and f"${name}" not in hits:
                        hits.append(f"${name}")
                        if s not in sets:
                            sets.append(s)
            if not hits:
                continue
            members = sorted({p for s in sets for p in s})
            v4 = next((p for p in members if _address_family(p)[1] == "ipv4"), members[0])
            v6 = next((p for p in members if _address_family(p)[1] == "ipv6"), members[-1])
            new = v4.split(".")[1] + "_ip"
            out.append(
                f"WARN-CORR-NULL-ALTERNATIVE: {key} substitutes {', '.join(hits)}, and the rule "
                f"treats {members} as alternatives: a record carries one address family or the "
                "other. So on every row carrying the other family the text renders the word NULL "
                "(OBSERVED in an alert description by the pack-building session). Fix: one display "
                "column built from text, "
                f"in its own `| alter` stage after the last comp, ignoring empty strings: `| alter "
                f'{new} = coalesce(if(to_string({v4}) != "", to_string({v4}), null), '
                f'if(to_string({v6}) != "", to_string({v6}), null))`, added to the final '
                "`| fields` and substituted in their place. Wrap each in to_string(): the "
                "correlation editor rejects a coalesce over the two address types (OBSERVED). "
                "The guard matters where a model pads a field with \"\", which coalesce() does "
                "not skip; that form installed and pre-flighted for the pack-building session, "
                "and the correlation editor accepted it (OBSERVED, the owner's paste of "
                "2026-11-05). The unguarded "
                f"coalesce(to_string({v4}), to_string({v6})) is the form the editor accepted "
                "first."
            )
    out += _points_at_column(fl, doc)
    return out


# A bare column name stated as a CONDITION in alert text: `where account_signed_in is true`. The
# name must be one the query itself makes and carry an underscore, so an English word that
# happens to name a column never matches, and the condition must not go on to substitute a value.
_TEXT_WORD = re.compile(r"(?<![$\w.])([A-Za-z_]\w*)(?![\w.])")
_TEXT_CONDITION = re.compile(r"\s+(?:(?:is|are|was|equals)\b|==?)(?!\s*\$)", re.I)


def _points_at_column(fl, doc):
    """WARN-CORR-TEXT-POINTS-AT-FIELD: alert text that names a column the query makes and states
    a condition on it, instead of substituting what the column holds.

    "Where account_signed_in is true, treat it as taken over" sends the reader to the alert's
    fields for the one fact the sentence is about (the pack-building session shipped it, and
    replaced it with a text column substituted in its place). Narrow on purpose: a name the
    query emits or assigns, with an underscore, not `$`-substituted and not an `xdm.*` path,
    followed by is, are, was, equals or = and no substitution. A pointer to an evidence list
    ("the ids are listed in the record_ids field") is not this shape and is not reported.
    """
    made = {}
    for n in list(fl.emitted() or ()) + [n for st in fl.steps for n in st.assigned]:
        if "_" in n.strip("_") and not n.lower().startswith(("xdm.", "_")):
            made.setdefault(n.lower(), n)
    out = []
    for key in TEMPLATE_KEYS:
        text = doc.get(key)
        if not isinstance(text, str) or not made:
            continue
        named = []
        for m in _TEXT_WORD.finditer(text):
            name = made.get(m.group(1).lower())
            if name and _TEXT_CONDITION.match(text, m.end()) and name not in named:
                named.append(name)
        for name in named:
            out.append(
                f"WARN-CORR-TEXT-POINTS-AT-FIELD: {key} names the column {name} and states a "
                "condition on it instead of its value, so the reader has to open the alert's "
                "fields to learn the one fact the sentence is about. Fix: state the value. Build "
                "a text column in its own `| alter` stage after the last comp, such as "
                f'`text_{name} = if({name} = true, "<what true means>", "<what false means>")`, '
                f"add it to the final `| fields` and substitute $text_{name} in the sentence. "
                "The column name and the strings are placeholders for an illustration: the "
                "pack-building session made a change of this shape, a text column of its own "
                "substituted where the condition stood.")
    return out


# =================================================================================================
# THE DECISION VALUES BLOCK, v1
#
# An Agentic Response prompt reads the ISSUE, and an issue may carry a rule's values only in the
# alert's name and description, so for a prompt the description is a field. The block below is
# the contract between a rule and the prompt that reads it, defined in
# references/alert-field-mapping.md, "The Decision values block, a prompt's contract":
#
#   ... Decision values: <key> <value>; <key> <value>.
#
# The label starts the description's last sentence and appears once; entries are split on the
# delimiter; each is key words and one value token, a `$name` or a literal; keys are unique case
# aside. A reader takes a value only inside the block that starts at the literal label -- the
# first entry's after `Decision values: <key> `, every later one's after `; <key> ` -- and never
# matches a bare key phrase, so the prose before the block must not carry a key in either
# delimited form, which a reader that does not anchor on the label would take for an entry.
#
# The label is the version: a change to the grammar takes a new label (`Decision values v2:`),
# and this reads v1 only. cortex-platform-agentic-response carries the two constants below under
# the same names, with the same values, for its reader; a calling workflow's test compares them.
#
# Every finding is a WARNING: rules in use carried the block before its form was written down,
# and what a value holds at run time -- which must never contain the delimiter -- is beyond a
# static read.

#: The block's label, and its version.
DECISION_VALUES_LABEL = "Decision values:"

#: What separates one entry from the next. A value must never render containing it.
DECISION_VALUES_DELIMITER = "; "

#: A word of a key: letters, digits, `_`, `-` or `/`, each beginning with a letter or digit.
#: Never a substitution, so the text a reader matches is the same on every alert.
_DV_KEY_WORD = re.compile(r"[A-Za-z0-9][A-Za-z0-9_/-]*")

#: Where the block closes: a full stop before whitespace or the end of the text. A dot inside a
#: `$name`, as in `$xdm.source.ipv4`, is followed by a name character and closes nothing.
_DV_CLOSE = re.compile(r"\.(?=\s|$)")

#: Text that ends a sentence, so that what follows starts one: a full stop, `!` or `?`, perhaps
#: closed by a bracket or a quote.
_DV_SENTENCE_END = re.compile(r"[.!?][)\"']*$")

_DV_PAGE = ('references/alert-field-mapping.md, "The Decision values block, a prompt\'s '
            'contract"')


def _dv_entries(body):
    """[(number, entry text, key or None, why or None)] for the block's body, the text between
    the label and the closing full stop, its one leading space removed by the caller."""
    out = []
    for i, entry in enumerate(body.split(DECISION_VALUES_DELIMITER), 1):
        if not entry.strip():
            out.append((i, entry, None, "is empty"))
            continue
        tokens = entry.split(" ")
        if any(not t or re.search(r"\s", t) for t in tokens):
            out.append((i, entry, None, "is not its words separated by single spaces"))
            continue
        if len(tokens) < 2:
            out.append((i, entry, None, "is one token, so it has no key or no value"))
            continue
        words, value = tokens[:-1], tokens[-1]
        bad = [w for w in words if not _DV_KEY_WORD.fullmatch(w)]
        if bad:
            out.append((i, entry, None,
                        f"has {', '.join(repr(w) for w in bad)} in its key, which is words of "
                        "letters, digits, `_`, `-` or `/`, each beginning with a letter or "
                        "digit; a `$` substitution or a mark there usually means the delimiter "
                        "is not exactly `; ` or the value is not last"))
            continue
        if value.startswith("$") and not TEMPLATE_REF.fullmatch(value):
            out.append((i, entry, None,
                        f"ends on {value!r}, which is not a `$name` substitution alone"))
            continue
        if ";" in value:
            out.append((i, entry, None, f"ends on {value!r}, a literal carrying a `;`"))
            continue
        out.append((i, entry, " ".join(words), None))
    return out


def decision_values_warnings(doc):
    """WARN-CORR-DECISION-VALUES-LABEL, WARN-CORR-DECISION-VALUES-NOT-LAST,
    WARN-CORR-DECISION-VALUES-ENTRY, WARN-CORR-DECISION-VALUES-DUPLICATE-KEY and
    WARN-CORR-DECISION-VALUES-KEY-IN-PROSE: a Decision values block a prompt's reader would
    misread.

    Runs only when `alert_description` contains the label. Where the label repeats, the LAST is
    taken as the block, because the block ends the description, and the earlier one is prose
    before it. Keys are compared case aside, and a key that is the leading words of another is a
    duplicate as a reader sees it: a reader looking for `; rule ` also finds `; rule type `.
    """
    text = doc.get("alert_description") if isinstance(doc, dict) else None
    if not isinstance(text, str) or DECISION_VALUES_LABEL not in text:
        return []
    out = []
    label = DECISION_VALUES_LABEL
    count = text.count(label)
    if count > 1:
        out.append(
            f"WARN-CORR-DECISION-VALUES-LABEL: alert_description carries {label!r} {count} "
            "times. The label appears once, starting the description's last sentence, so a "
            "reader finds one block; the last is taken as the block here, and every earlier one "
            f"is prose a reader can mistake for it. Fix: keep one block, last ({_DV_PAGE}).")
    start = text.rindex(label)
    prose, after = text[:start], text[start + len(label):]

    late = []
    lead = prose.rstrip()
    if lead and not _DV_SENTENCE_END.search(lead):
        late.append("the label does not start a sentence: "
                    f"{lead[-30:]!r} runs straight into it")
    close = _DV_CLOSE.search(after)
    if close is None:
        late.append("the block has no closing full stop")
        body = after.rstrip()
    else:
        body = after[:close.start()]
        tail = after[close.end():].strip()
        if tail:
            late.append(f"{tail[:40]!r} follows the block's closing full stop")
    if late:
        out.append(
            "WARN-CORR-DECISION-VALUES-NOT-LAST: in alert_description, "
            + "; and ".join(late) + ". The block starts the description's LAST sentence and "
            "nothing follows it but its closing full stop, which is where a reader stops reading "
            f"the last value. Fix: end the description with the block ({_DV_PAGE}).")

    if not body.strip():
        entries = [(1, "", None, "is empty: the block carries no entry")]
    elif not body.startswith(" "):
        entries = _dv_entries(body)
        out.append(
            f"WARN-CORR-DECISION-VALUES-ENTRY: in alert_description, the first entry follows "
            f"{label!r} with no space, and a reader takes the first value from after `: <key> `. "
            f"Fix: one space after the label ({_DV_PAGE}).")
    else:
        entries = _dv_entries(body[1:])
    for i, entry, _key, why in entries:
        if why:
            out.append(
                f"WARN-CORR-DECISION-VALUES-ENTRY: in alert_description's Decision values, entry "
                f"{i} ({entry!r}) {why}. An entry is `<key> <value>`: key words, one space, and "
                "the value as the last token, a `$name` or a literal such as `none`, each entry "
                f"separated from the next by exactly `; ` ({_DV_PAGE}).")

    keys = [(i, k) for i, _e, k, why in entries if not why]
    seen = {}
    for i, k in keys:
        seen.setdefault(k.lower(), []).append((i, k))
    for low, hits in seen.items():
        if len(hits) > 1:
            nums = [str(i) for i, _ in hits]
            out.append(
                f"WARN-CORR-DECISION-VALUES-DUPLICATE-KEY: alert_description's Decision values "
                f"carry the key {hits[0][1]!r} in entries "
                f"{', '.join(nums[:-1])} and {nums[-1]}, case aside, so a reader keyed on it "
                f"reads whichever it meets first. Fix: one entry per key ({_DV_PAGE}).")
    for a in seen:
        for b in seen:
            if b.startswith(a + " "):
                out.append(
                    "WARN-CORR-DECISION-VALUES-DUPLICATE-KEY: alert_description's Decision values "
                    f"carry the key {seen[a][0][1]!r} and the key {seen[b][0][1]!r}, which begins "
                    f"with it, so a reader looking for `; {seen[a][0][1]} ` or "
                    f"`: {seen[a][0][1]} ` also finds the other's entry. Fix: rename one so "
                    f"neither key is the leading words of the other ({_DV_PAGE}).")

    low_prose = prose.lower()
    for low, hits in seen.items():
        forms = [f"{sep}{low} " for sep in (": ", DECISION_VALUES_DELIMITER)
                 if f"{sep}{low} " in low_prose]
        if forms:
            out.append(
                "WARN-CORR-DECISION-VALUES-KEY-IN-PROSE: alert_description's prose before the "
                f"block carries {' and '.join(repr(f) for f in forms)}, the delimited form of "
                f"the key {hits[0][1]!r}, which a reader that does not anchor on the label "
                "takes for the block's entry. A key phrase in prose is harmless only "
                "undelimited. Fix: reword the prose so neither `: <key> ` nor `; <key> ` occurs "
                f"before the block ({_DV_PAGE}).")
    return out


#: The `xdm.*` writes the correlation editor is known, or reasoned, to reject. The model records
#: more hows than these (an iploc or addrawdata alias, a replacenull, an arrayexpand), and those
#: are not judged: nothing about them has been seen.
_EDITOR_WRITES = {
    "comp alias": ("a `comp` aggregate is named", "Missing alias for computed field", True),
    "alter": ("an `alter` assigns", "<field> is not part of the selected data model", True),
    "windowcomp alias": ("a `windowcomp` result is named", None, False),
    "fields rename": ("a `| fields ... as` rename writes", None, False),
}


def editor_problems(doc):
    """ERR-CORR-XDM-WRITE and ERR-CORR-SAME-STAGE-READ: constructs the engine runs and the
    correlation editor rejects.

    A clean pre-flight proves the ENGINE runs a query, and an install proves it installs. Neither
    is the editor's verdict, and the editor is stricter: the pack-building session had rules that
    pre-flighted clean and installed while the editor marked them.

    XDM-WRITE. In a datamodel query every `xdm.*` field is read-only. The editor rejected an
    `xdm.*` path as a comp alias and as an alter target (OBSERVED, both for an array value written
    to a scalar field); the backticked alias, the windowcomp alias, the projection rename and a
    write inside a subquery are refused on the same ground and are REASONED. A raw `dataset =`
    query has no selected data model, and is not judged.

    SAME-STAGE-READ. One alter's assignments are all read against the row as it stood before the
    stage, so a target reading a sibling the SAME stage introduces has nothing to read. The
    editor's message for a field 'introduced in this stage' was OBSERVED on a self-read; that it
    covers a sibling is REASONED from its wording and from the modelling-rule validator, which
    rejects the same form. A sibling the model cannot place on a raw row is never refused.
    """
    fl = _template_flow(doc)
    if fl is None:
        return []
    out = []
    for w in fl.xdm_writes:
        spec = _EDITOR_WRITES.get(w.how)
        if spec is None:
            continue
        what, message, observed = spec
        if f"`{w.name}`" in fl.query:
            observed = False                     # the backticked alias was not seen in the editor
        if observed and not w.nested:
            evidence = (f"The correlation editor rejects this with '{message}' (OBSERVED by the "
                        "pack-building session, for an array written to a scalar field; that it "
                        "rejects every such write is REASONED)")
        else:
            evidence = ("The correlation editor rejects an `xdm.*` comp alias and an `xdm.*` alter "
                        "target (OBSERVED by the pack-building session); this form is refused on "
                        "the same ground (REASONED)")
        where = "inside a join or union subquery, " if w.nested else ""
        out.append(
            f"ERR-CORR-XDM-WRITE: on query line {w.line}, {where}{what} {w.name!r}, an `xdm.*` "
            "path. In a datamodel correlation every `xdm.*` field is read-only. "
            f"{evidence}, even where the engine runs the query and the pack installs. Fix: give "
            "the value a plain name, and align it to the alert through alert_fields. An `xdm.*` "
            "name reaches the output only unchanged: read as it is, or as a `by` key."
        )
    for f in fl.all_flows():
        for r in f.same_stage_detail:
            if r.shape != "sibling-new":
                continue
            out.append(
                f"ERR-CORR-SAME-STAGE-READ: the alter on query line {r.line} assigns "
                f"{r.target!r} from {r.name!r}, which the same stage introduces. Every assignment "
                "of one alter reads the row as it stood before the stage, so "
                f"{r.name!r} has no value there yet. The correlation editor reports a read of a "
                "field 'introduced in this stage' (OBSERVED by the pack-building session on a "
                "self-read; that it marks this sibling form is REASONED from its wording). Fix: "
                f"move {r.target!r} into its own `| alter` stage after this one."
            )
    return out


def editor_warnings(doc):
    """WARN-CORR-SAME-STAGE-READ: a target reading itself, or a sibling the stage reassigns.

    `x = arraystring(x, ...)` runs, and reads the value from before the stage. The correlation
    editor marked it once (OBSERVED by the pack-building session), in a query whose earlier stages
    it had already marked, so that marker may have been a cascade; a warning until a clean test
    settles it, whether the alter assigns one name or several. A target reading a sibling the
    stage REASSIGNS reads that sibling's OLD value, which is rarely what was meant.
    """
    fl = _template_flow(doc)
    if fl is None:
        return []
    out = []
    for f in fl.all_flows():
        for r in f.same_stage_detail:
            if r.shape == "self":
                beside = (f", beside {r.assignments - 1} other assignment(s)"
                          if r.assignments > 1 else "")
                out.append(
                    f"WARN-CORR-SAME-STAGE-READ: the alter on query line {r.line} assigns "
                    f"{r.target!r} from itself{beside}. The engine runs it and reads the value "
                    "from before the stage, but the correlation editor marked this form once with "
                    "'Cannot use field that was introduced in this stage' (OBSERVED by the "
                    "pack-building session, in a query the editor had already marked above, so "
                    "the marker may have been a cascade; not settled). Fix: write the result to a "
                    f"NEW name, such as {_display_name(r.target)}, and use that."
                )
            elif r.shape == "sibling-pre":
                out.append(
                    f"WARN-CORR-SAME-STAGE-READ: the alter on query line {r.line} assigns "
                    f"{r.target!r} from {r.name!r}, which the same stage also reassigns, so "
                    f"{r.target!r} reads the value {r.name!r} had BEFORE the stage, not the new "
                    "one. If the new value was meant, move it into its own `| alter` stage after "
                    "this one. Whether the correlation editor accepts this form has not been "
                    "observed."
                )
    return out


# --- the suppression key's form ------------------------------------------------------------------
#
# Two forms are read alike: the LIST a tenant export writes, which is the form a rule here carries,
# and the ONE `|`-joined string the merged upstream correlations write. Nothing below refuses
# either. Two string shapes are warned, because a string is where the two readings can part.


def _suppression_string(fields):
    """The `|`-joined string a list of field names is written as. A null, a blank or any other
    item that is not a string names no field and is left out, never printed as `None`."""
    return "|".join(_suppression_list(list(fields)))


def _yaml_value(value):
    """A loaded scalar written back as the YAML an author typed: null, true, false or the value."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    return repr(value)


def suppression_form_warnings(doc):
    """A `suppression_fields` string beside suppression that is off, or one that separates its
    fields with a comma, or a value that is neither a list nor a string.

    All are warnings, not refusals: none is known to stop the rule running, and each has a known
    fix. The third holds no field name at all; 0.9.0 refused it under the code that refused a
    list, and with that code gone nothing else here reports it.

    Suppression off: a key on a rule that does not suppress reads as a key that does, and the
    form for suppression off is the empty list (references/suppression.md, "When suppression should
    be OFF"). Only the STRING form is warned: a list is the form the tenant exports, and it is
    never second-guessed here. Where this fires the comma warning does not, because its fix would
    print a key to keep.

    A comma: what the platform does with one is not established. Not silent either, because this
    file splits on a comma as well as on `|`, so every other check reads such a key as the fields
    between the commas and would make the form look clean while upstream writes `|` and nothing
    else.
    """
    if not isinstance(doc, dict):
        return []
    sup = doc.get("suppression_fields")
    if sup is not None and not isinstance(sup, (str, list, tuple)):
        # A number, a boolean or a mapping. Every reader takes it as naming no field, so nothing
        # else here would say a word about it, with suppression on or off. Warned and never
        # refused: what the platform does with such a value is not established.
        return [
            f"WARN-CORR-SUPPRESSION-NOT-A-KEY: suppression_fields is {_yaml_value(sup)}, which is "
            "neither a list of field names nor one `|`-joined string, so it names no field and "
            "every other check reads the rule as having no key. What the platform does with it "
            "is not established (REASONED: nobody has reported a tenant reading one). Fix: the "
            "list of fields the key should hold, or suppression_fields: [] with "
            "suppression_enabled: false."
        ]
    if isinstance(sup, str) and not doc.get("suppression_enabled"):
        state = (_yaml_value(doc["suppression_enabled"]) if "suppression_enabled" in doc
                 else "absent")
        return [
            f"WARN-CORR-SUPPRESSION-OFF-FIELDS: suppression_enabled is {state} and "
            f"suppression_fields is {sup!r}. A key on a rule that does not suppress reads as one "
            "that does. Fix: suppression_fields: [], or suppression_enabled: true if the key was "
            "meant to apply."
        ]
    if not isinstance(sup, str) or "," not in sup:
        return []
    fields = [s.strip() for s in re.split(r"[|,]", sup) if s.strip()]
    return [
        f"WARN-CORR-SUPPRESSION-COMMA: suppression_fields {sup!r} separates its fields with a "
        "comma. Every multi-field key in the merged upstream correlations joins its fields with "
        "`|`, and whether the platform splits on a comma is not established: if it does not, the "
        "key is one field name the query never emits. This linter splits on both, so its other "
        f"checks read the key as {fields}. Fix: suppression_fields: "
        f'"{_suppression_string(fields)}", or the same fields as a list.'
    ]


def correlation_problems(doc, modelled=None):
    """Every defect in one PARSED correlation, as a list of sentences.

    Takes the loaded document rather than a path so that both callers share one
    implementation and neither needs to agree with the other about file discovery.
    A parse FAILURE is the caller's to report, because only the caller knows the path.

    `modelled` is the caller's modelled map (THE MODELLED MAP CONTRACT), which the A41, A22
    and filter-vocabulary checks read and the rest ignore. It is optional so the function stays
    callable on a document alone, where those checks judge only what the rule text settles.
    """
    problems = []
    if not isinstance(doc, dict):
        return ["does not load as a YAML mapping"]

    # Defect 3. safe_load succeeded, so nothing raised, but a key came back empty.
    for key in REQUIRED_SCALARS:
        if key in doc and doc[key] is None:
            problems.append(
                f"{key} loads as null. Something in the file emptied it, usually an "
                "unquoted ': ' or a mis-indented block scalar."
            )

    q = doc.get("xql_query") or ""
    body = "\n".join(l for l in q.splitlines() if not l.strip().startswith("//"))

    for field, const in outcome_constant_comparisons(q):
        problems.append(
            f"ERR-CORR-OUTCOME-CONST: `{field} = {const}` fails the WHOLE PACK INSTALL with a "
            "101704 that names no file and no field. Compare the rendered string instead, as "
            "read off the modelled dataset -- \"FAILED\", \"SUCCESS\". The symbol is correct in a "
            "modelling rule, which is where the platform accepts it."
        )

    # Defect 1. A suppression field the query never emits stops the rule running at all.
    # Read through _suppression_list, so a list and a `|` string are read alike, and a scalar or a
    # list holding a null is judged on the field names it holds (none, for a scalar), never
    # crashed on.
    sup = _suppression_list(doc.get("suppression_fields"))
    if sup and doc.get("suppression_enabled"):
        out = output_fields(q)
        if out is not None and not any(o.endswith("*") for o in out):
            # Judged on the FINAL row, after every comp: a key a later comp drops is gone. Read
            # through the model where it reads the query, so a case-only difference or a system
            # column the platform keeps is never refused; the set test is the fallback.
            fl = column_flow(q)
            if fl.error:
                missing = [s for s in sup if s not in out]
            else:
                missing = [s for s in sup if fl.final.has(s) is False]
            if missing:
                problems.append(
                    f"suppression field(s) {missing} are not emitted, so the rule WILL NOT "
                    f"RUN. Usually a comp with no by clause, or a later comp whose by clause "
                    f"drops it. Emitted: {sorted(out)}. "
                    "Fix: add a `by` clause naming the field, or drop it from "
                    "suppression_fields."
                )

    # A projection after a comp naming a column nothing produced.
    problems.extend(projection_problems(doc))

    problems.extend(suppression_problems(doc, modelled))
    problems.extend(prose_problems(doc))

    # The alert text, and the constructs the correlation editor rejects.
    problems.extend(alert_template_problems(doc))
    problems.extend(alert_text_problems(doc))
    problems.extend(editor_problems(doc))

    # Defect 4. Search the comments too: provenance is written as a comment, by design.
    if re.search(r"(>=|<=|>|<)\s*[0-9]+", body) and not re.search(
        THRESHOLD_PROVENANCE, q, re.I
    ):
        problems.append("carries a number with no record of where it came from")

    # Defect 5 (provenance, corroborated against observed). A corroboration claim with nothing to
    # follow. This earned a check the moment it was broken deliberately: a set of rules had
    # their source URLs TRIMMED to satisfy an older provenance rule that measured a block by
    # its LENGTH, which left the claims standing and removed the only thing that made them
    # checkable. That rule is gone and the check counts labelled FIELDS, but prose alone did not
    # stop it once.
    comments = "\n".join(l for l in q.splitlines() if l.strip().startswith("//"))
    claim = uncited_corroboration_claim(comments)
    if claim:
        problems.append(
            f"provenance claims external corroboration ({claim!r}) and carries no "
            "link to it, so the claim cannot be checked. Cite the advisory, rule set or "
            "consultation, or state plainly that the basis is this estate's own observation "
            "-- those are different claims and only the second is evidence. Saying "
            "the rule HAS no corroboration is a clean way past this check; deleting the "
            "sentence that says so is not, and is the worse rule."
        )

    # Defect 6 (A22's second field). `alert_category: User Defined` takes the category
    # from the field named in `user_defined_category`, so that field has exactly A22's
    # requirement and was written down nowhere: it must be one the query RETURNS.
    problems += category_problems(doc, modelled)

    # A22's third field: `severity: User Defined` takes the severity from the field named in
    # `user_defined_severity`, so it too must be one the query returns. Refuses from its first
    # release, as the category check does.
    problems += severity_problems(doc, modelled)

    # A filter literal the dataset's own modelling rule can never produce, or a field it never
    # assigns: a term that tests nothing, and a stage that can therefore never be true.
    problems += vocabulary_problems(doc, modelled)

    # Defect 7 (A47) is NOT called from here, deliberately. It is STAGED: its declaration
    # half refuses and its coverage half is a notice, and a notice cannot travel through a
    # function whose entire contract is that its return value refuses the upload. So each
    # caller calls the two halves itself and applies the staging: a release gate importing this
    # file refuses `alert_mapping_declaration_problems`, withholds the coverage half for a rule
    # it refuses, and reports `alert_mapping_coverage_problems` otherwise as notices, and this
    # file's `main()` does the same. Calling either half from here as well would report the
    # declaration twice at the gate. If the coverage half is ever promoted, it is the gate's
    # call that changes, and `main()` with it.

    return problems


# --- THE MODELLED MAP CONTRACT ------------------------------------------------------------------
#
# `modelled` is {dataset: fields}. `fields` is a collection of the `xdm.*` paths the dataset's
# modelling rules assign: iterate it, test membership, union it. It is an EXISTENCE fact, and
# every check that asks "is this field in the datamodel output" (A22's category arm, A41's
# not-evaluable test) reads only that.
#
# `fields` MAY also say what each path can CARRY, in either of two shapes:
#   - an attribute `constants` on the collection, which is what a pack-building caller emits:
#     a set subclass, so a reader that ignores the attribute sees the plain set it always saw;
#   - the collection itself being a mapping {path: facts}, which is what `--modelled` loads.
# facts = {"values": iterable, "open": bool}
#   values  every constant any branch of any assignment can produce: a string literal as its
#           text, a number, a bool, None for null, an XDM_CONST.* / ENUM.* symbol as its text.
#           Python equality decides membership, so 0 and False are one value, as are 1 and True;
#           no typed XDM path holds both.
#   open    True when any branch is not a constant, or the caller could not read it.
# When `open` is False the values are a SUPERSET of what the model can produce, and only over
# the modelling rules the caller read: closed means closed over THAT repository's rules, not over
# every rule a tenant may also run on the same dataset. A path with no entry is OPEN. Absent
# facts never produce a finding: every reader below degrades to the reading this bundle had
# before the facts existed.
#
# PLACEHOLDERS is deliberately narrow: the empty string and null, the pad the authentication
# story writes on a record with no target address. cortex-platform-xdm-author's own placeholder
# vocabulary is broader ("-", "n/a", "unknown" and more) because it judges what a modelling rule
# writes; this list judges whether a correlation can get anything out of a field, and a field
# holding "unknown" on every branch is a constant, which `closed_values` already reports.

PLACEHOLDERS = ("", None)


def field_facts(fields, path):
    """(frozenset(values), open) for `path` in one dataset's `fields`, or None when unknown.

    Reads an attribute, never a class: this bundle imports nothing from the caller that builds
    the map.
    """
    facts = getattr(fields, "constants", None)
    if facts is None and isinstance(fields, dict):
        facts = fields
    entry = (facts or {}).get(path)
    if entry is None:
        return None
    if isinstance(entry, dict):
        return frozenset(entry.get("values", ())), bool(entry.get("open", True))
    values, is_open = entry                       # a (values, open) pair is accepted too
    return frozenset(values), bool(is_open)


def is_placeholder_only(fields, path):
    """True only when the caller PROVED every branch assigns the empty string or null."""
    f = field_facts(fields, path)
    if f is None:
        return False
    values, is_open = f
    return not is_open and bool(values) and all(v in PLACEHOLDERS for v in values)


def closed_values(fields, path):
    """The closed vocabulary of `path` (its non-null values), or None when open or unknown."""
    f = field_facts(fields, path)
    if f is None or f[1]:
        return None
    return frozenset(v for v in f[0] if v is not None)


def fillable(fields):
    """The paths of one dataset that can carry a value: assigned, and not placeholder-only.

    Read per dataset and BEFORE any union: the union of two sets keeps no facts.
    """
    return {p for p in fields if not is_placeholder_only(fields, p)}


def load_modelled_json(obj):
    """`modelled` from a JSON document: {dataset: [paths]} or {dataset: {path: facts}}."""
    out = {}
    for ds, fields in (obj or {}).items():
        if isinstance(fields, dict):
            # A facts entry that is not a mapping is one this reader cannot read: OPEN.
            out[ds] = {p: ({"values": list(f.get("values", ())), "open": bool(f.get("open", True))}
                           if isinstance(f, dict) else {"values": [], "open": True})
                       for p, f in fields.items()}
        else:
            out[ds] = set(fields or ())
    return out


def _wildcard_covers(out, f):
    """Whether a projection wildcard in `out` could return the column `f`. A wildcard returns
    only names under its own prefix: `*` returns anything, but `xdm.*` returns `xdm.` paths and
    never a computed column such as `mirror_severity`, so it covers nothing outside `xdm.`."""
    fl = f.lower()
    return any(o.endswith("*") and fl.startswith(o[:-1].lower()) for o in out)


def _under_open_glob(fl, name):
    """Whether a projection wildcard still open over the source could return `name` from the
    final row. Read off the column-flow model, which keeps a wildcard open only over a row an
    earlier stage left open: after a `comp` a wildcard matches only the columns already named,
    so `xdm.*` there returns no path the `comp` did not keep."""
    return (fl is not None and not fl.error
            and any(fnmatch.fnmatchcase(name, g) for g in fl.final.globs))


def _may_emit(fl, out, name):
    """Whether the final row can carry `name`, judged for that one name: named in the output, or
    returnable by a wildcard in it. `out` is `output_fields`, so never None here. Where the
    column-flow model read the query, the wildcard is the model's (`_under_open_glob`); where it
    abstained, the projection's own prefix rule (`_wildcard_covers`) decides."""
    if name in out:
        return True
    if fl is not None and not fl.error:
        return _under_open_glob(fl, name)
    return _wildcard_covers(out, name)


def _model_rules_out(q, modelled, name):
    """The datasets read, sorted, when the caller's map shows that none of them is assigned the
    `xdm.*` path `name`; None when that cannot be said.

    A22's existence fact, the one `category_problems` reads: a projection wildcard returns what
    the data model set and conjures nothing else. Read more narrowly than there: only where a map
    is supplied and EVERY dataset the query reads has a non-empty set in it, so a read mixing a
    mapped dataset with one the map lacks stays UNKNOWN here, where `category_problems` judges
    it against the mapped ones. A dataset absent from the map -- unmodelled, or modelled only by
    the platform -- and an empty set, which is the map's parser failing rather than the content,
    are UNKNOWN, and the name may be returned. Only an `xdm.*` name is judged: a bare `*` over a
    raw column is not a data-model question.
    """
    if not modelled or not name.lower().startswith("xdm."):
        return None
    ds = query_datasets(q)
    if not ds or not all(modelled.get(d) for d in ds):
        return None
    if any(name in modelled[d] for d in ds):
        return None
    return sorted(ds)


def _unemitted_reason(fl, out, name, q, modelled):
    """Why `name` cannot reach the final row: None when it may, else (clause, ruled_out). The
    clause is "" when the projection simply does not name it; `ruled_out` is the datasets read
    when the caller's map is what rules the name out, and None otherwise, because the remedy
    differs: naming such a path in `| fields` fills nothing. `out` is `output_fields`, not None."""
    if name in out:
        return None
    open_glob = (_under_open_glob(fl, name) if fl is not None and not fl.error
                 else _wildcard_covers(out, name))
    if open_glob:
        ruled_out = _model_rules_out(q, modelled, name)
        if ruled_out is None:
            return None
        return (f"the wildcard returns what the data model set, and no modelling rule for "
                f"{ruled_out} assigns it", ruled_out)
    globs = sorted(o for o in out if o.endswith("*"))
    if not globs:
        return ("", None)
    if _wildcard_covers(out, name):
        return (f"the wildcard {globs} comes after a `comp`, or a projection, that fixed the "
                "row's columns, so it returns only the columns still there", None)
    return (f"the wildcard {globs} returns only names under its own prefix", None)


def _wildcard_note(out):
    """The clause a refusal adds when the projection carries a wildcard that does not reach."""
    globs = sorted(o for o in out if o.endswith("*"))
    if not globs:
        return ""
    return f" (the wildcard {globs} returns only names under its own prefix)"


def category_problems(doc, modelled=None):
    """`user_defined_category` naming a field the query does not return.

    A22 wearing a different hat. The tenant symptom is milder than the suppression one and
    the feedback loop is far worse: the pack installs, the correlation runs, the correlation
    FIRES, and the only evidence is a missing category on the alert record after deployment,
    where a person has to notice it. `spellbook validate` passes, this audit used to pass and
    the gate used to pass. It reached a live tenant before anybody saw it.

    Two ways the field goes missing, and the second is the one that hid:

      1. A projection that omits it. `| comp` emits ONLY its aggregate aliases and its `by`
         keys, so a field the rule merely FILTERS on is not emitted. Same fact as A22.
      2. An `xdm.*` path no MODEL block ever assigns for the dataset being queried. A bare
         `xdm.*` wildcard in a projection returns what the data model set; it does not
         conjure a field the data model never set. Measured across the shipped corpus, one
         pack's modelling rule assigns `xdm.alert.category` and 36 correlations in other
         packs name it, so this is where nearly all of them sit.

    `modelled` is the mapping from `model_assignments`. Without it only check 1 runs, which
    is a real loss rather than a nicety: pass it.
    """
    if str(doc.get("alert_category") or "").strip().lower() != "user defined":
        return []
    f = (doc.get("user_defined_category") or "").strip()
    if not f:
        return ["alert_category is 'User Defined' but user_defined_category is empty, so "
                "there is no field to take the category from."]

    q = doc.get("xql_query") or ""
    out = output_fields(q)
    if out is not None and f in out:
        return []
    if out is not None and not _wildcard_covers(out, f):
        return [
            f"user_defined_category names {f!r}, which this query does not emit. The platform "
            f"reports the field as invalid and the alert gets NO CATEGORY. Emitted: "
            f"{sorted(out)}{_wildcard_note(out)}. Fix: name a field the query returns, or add the field to the "
            "`by` clause. Adding a key SPLITS groups and never merges them, so if the rule has "
            "NO filter after its comp the split is benign and the alerts are merely more "
            "granular. If it DOES filter on a count the comp produced, a split can drop a group "
            "below that threshold and the rule stops firing while still looking healthy -- "
            "prove the field is constant under the rule's OWN filter chain first."
        ]

    # Unbounded output or an `xdm.*` wildcard. Whether the field arrives is now a question
    # about the DATA MODEL, not about the projection.
    # A dataset with an EMPTY assigned set is one whose MODEL block was found and whose fields
    # were not, which is this parser failing rather than the content being wrong. Every way that
    # can happen -- an unresolved `call`, the older uppercase `XDM.Audit.*` dialect, a header
    # shape the regex missed -- collapses to the same symptom, and the finding it produces reads
    # as "this pack is broken" rather than "the tool is". That is the report that gets a gate
    # switched off, so an empty set is UNKNOWN here, exactly like an unmodelled dataset.
    if f.startswith("xdm.") and modelled:
        reads = {d for d in query_datasets(q) if modelled.get(d)}
        if reads and not any(f in modelled[d] for d in reads):
            return [
                f"user_defined_category names {f!r}, which no modelling rule assigns for "
                f"{sorted(reads)}. A bare `xdm.*` projection returns what the data model set "
                "and does not conjure a field it never set, so the platform reports the field "
                "as invalid and the alert gets NO CATEGORY. Fix: name a field the model "
                "populates, or map this one in the modelling rule."
            ]
    return []


def severity_problems(doc, modelled=None):
    """`user_defined_severity` naming a field the query does not return.

    A22's third field, the same check as `category_problems` on the severity's key:
    `severity: User Defined` takes each alert's severity from the field named in
    `user_defined_severity`, "selected from inside the query" in the documentation's words, so
    that field must be one the query RETURNS. A projection that omits it and an `xdm.*` path no
    modelling rule assigns are the same two ways it goes missing. What the platform does with a
    severity field it cannot read is not recorded; the same omission left a category empty and
    stopped a rule on a suppression field, which is why this refuses as those do.
    """
    if str(doc.get("severity") or "").strip().lower() != "user defined":
        return []
    f = str(doc.get("user_defined_severity") or "").strip()
    if not f:
        return ["severity is 'User Defined' but user_defined_severity is empty, so there is no "
                "field to take the severity from."]

    q = doc.get("xql_query") or ""
    out = output_fields(q)
    if out is not None and f in out:
        return []
    if out is not None and not _wildcard_covers(out, f):
        return [
            f"user_defined_severity names {f!r}, which this query does not emit. The platform "
            "takes each alert's severity from that field, and a field the query does not return "
            "is one it cannot read: what it then does is not recorded, but the same omission "
            "left user_defined_category's alerts with NO CATEGORY and stopped a rule on a "
            f"suppression field. Emitted: {sorted(out)}{_wildcard_note(out)}. Fix: "
            "name a field the query "
            "returns -- add it to `| fields`, or to the `by` clause where it is one-to-one with "
            "the group, since a key that varies within the group SPLITS it."
        ]

    # Unbounded output or an `xdm.*` wildcard: whether the field arrives is a question about the
    # DATA MODEL, read exactly as `category_problems` reads it, an empty assigned set UNKNOWN.
    if f.startswith("xdm.") and modelled:
        reads = {d for d in query_datasets(q) if modelled.get(d)}
        if reads and not any(f in modelled[d] for d in reads):
            return [
                f"user_defined_severity names {f!r}, which no modelling rule assigns for "
                f"{sorted(reads)}. A bare `xdm.*` projection returns what the data model set "
                "and does not conjure a field it never set, so the query does not return the "
                "field the severity is taken from. Fix: name a field the model "
                "populates, or map this one in the modelling rule."
            ]
    return []


#: The correlation category enum, CLOSED, as the platform API spec lists it for a correlation's
#: `alert_category` (correlations insert), relayed by the pack-building session. A
#: `user_defined_category` value renders as the category only when it names one of these, and
#: anything else renders "Other" (OBSERVED on its tenant). There is no INITIAL_ACCESS,
#: COMMAND_AND_CONTROL, DEFENSE_EVASION, MALWARE or IMPACT. The tenant shows issues categorised
#: Command and Control, Initial Access and Malware, but those come from other detection sources,
#: not correlations.
CATEGORY_ENUM = frozenset({
    "OTHER", "PERSISTENCE", "EVASION", "TAMPERING", "FILE_TYPE_OBFUSCATION",
    "PRIVILEGE_ESCALATION", "CREDENTIAL_ACCESS", "LATERAL_MOVEMENT", "EXECUTION", "COLLECTION",
    "EXFILTRATION", "INFILTRATION", "DROPPER", "FILE_PRIVILEGE_MANIPULATION", "RECONNAISSANCE",
    "DISCOVERY"})


def _output_literals(rhs, depth=0):
    """The string literals an expression can RETURN, as their text: a bare literal, a value or
    the default of an `if()`, an operand of a `coalesce()`. A literal it only compares with, in
    an `if()` condition, is not returned and is not here. Anything else returns nothing this
    can name, and gives nothing."""
    if depth > 8:
        return []
    t = _unwrap_parens(rhs)
    toks = tokens(t)
    if len(toks) == 1 and toks[0][0] == "str":
        return [toks[0][1].strip('"')]
    fn, args = _top_call(t)
    if fn == "if" and args:
        picks = args[1::2] + ([args[-1]] if len(args) % 2 else [])
    elif fn == "coalesce":
        picks = args
    else:
        return []
    out = []
    for a in picks:
        out += _output_literals(a, depth + 1)
    return out


def category_enum_warnings(doc):
    """WARN-CORR-CATEGORY-OUTSIDE-ENUM: an `alter` gives the column `user_defined_category`
    names a LITERAL that names no member of the closed category enum, so every alert taking that
    value renders category "Other".

    Decided only where the file decides it: a literal the column is assigned. A value passed
    through from a vendor field cannot be judged from the rule's text and is silent, and so is a
    fixed `alert_category`, which is "User Defined" on every shipped rule. Compared upper-cased
    with spaces as underscores; only the spaced Title form ("Credential Access") is OBSERVED to
    render, so the comparison is wider than the evidence and the text says so.
    """
    if str(doc.get("alert_category") or "").strip().lower() != "user defined":
        return []
    f = str(doc.get("user_defined_category") or "").strip()
    if not f:
        return []
    bad = []
    for rhs in _assignments_of(f, doc.get("xql_query") or ""):
        for lit in _output_literals(rhs):
            if lit.strip() and re.sub(r"\s+", "_", lit.strip()).upper() not in CATEGORY_ENUM:
                if lit not in bad:
                    bad.append(lit)
    if not bad:
        return []
    return [
        f"WARN-CORR-CATEGORY-OUTSIDE-ENUM: user_defined_category names {f!r}, and an alter "
        f"assigns it {bad}, which name no member of the platform's CLOSED category enum: "
        f"{', '.join(sorted(CATEGORY_ENUM))} (the platform API spec, correlations insert, "
        "alert_category). A value that names no member renders as category \"Other\" (OBSERVED "
        "by the pack-building session: \"Initial Access\", \"Command and Control\", \"Defense "
        "Evasion\", \"Malware\" and CamelCase values such as \"CredentialAccess\" all rendered "
        "Other). Compared upper-cased with spaces as underscores, although only the spaced Title "
        "form, such as \"Credential Access\", is OBSERVED to render. Fix: map each value to a "
        "member's words in an alter before the projection -- \"Infiltration\" for an "
        "initial-access value and \"Evasion\" for a defence-evasion one rendered as themselves -- "
        "or let a value with no member render Other and say so (references/suppression.md, "
        "\"The same fact wearing a different hat: `user_defined_category`\")."
    ]


# --- A FILTER LITERAL THE MODEL CANNOT PRODUCE ---------------------------------------------------
#
# A filter that compares an `xdm.*` field with something the dataset's own modelling rule can never
# produce is dead from the moment the model deploys: modelling is applied when the `datamodel`
# query runs (the pack-building session queries a new model over records that landed before it),
# so no older population still carries a value the model stopped writing, and a "bridge" term
# keeps nothing alive. Two of the shapes this catches were made by a modelling-rule
# edit that never touched the correlation, which is why it runs on every release and not only
# when a rule is written.
#
# It reads one filter atom at a time -- `xdm.<path> <op> <literal>` with `=`, `==`, `!=`, `in` or
# `not in` -- and leaves everything else opaque: `contains`, `~=`, a function around the path, a
# path against a path. Each atom is judged on one of two arms:
#   PATH   the path is assigned by no modelling rule for any dataset read, so it is null on every
#          row. Runs on the plain path sets every caller passes.
#   VALUE  the path's vocabulary is CLOSED (THE MODELLED MAP CONTRACT) and the literal is not in
#          it. Runs only where the map carries facts for the path on every dataset read that
#          assigns it; one dataset assigning it without facts makes it open.
# A positive comparison covering the WHOLE vocabulary -- `= "webhook"` where the model assigns only
# "webhook" -- is a scope that selects every row the model writes, and is correct content: it is
# never reported.
#
# Sound under either reading of null, because XQL's semantics for `!=` on a null field are pinned
# nowhere this bundle can cite. A stage is called NEVER-MATCHES only from atoms that can never be
# true whatever null does (`= <outside>`, an unassigned path compared `=` with a value or `!=`
# with null) and the connectives that keep that (`and` with one, `or` of all); a negation is
# never turned into a never-true.

#: Paths the PATH arm does not judge. A vendor dashboard filters on both on a dataset whose model
#: sets neither, so either it is broken or the platform fills them; until a tenant reading says
#: which, an unassigned observer vendor or product is not called null.
_PATH_ARM_UNSETTLED = frozenset({"xdm.observer.vendor", "xdm.observer.product"})

_VOCAB_ERR_OUTSIDE = "ERR-CORR-FILTER-OUTSIDE-MODEL"
_VOCAB_ERR_NEVER = "ERR-CORR-FILTER-NEVER-MATCHES"


def _vocab_literal(tok):
    """A filter literal as (kind, value), or None when it is not one this check reads.

    kind: s string, n number, b bool, z null, c an XDM_CONST.* / ENUM.* member. A string holding
    `*` is NOT read: XQL takes `*` in a double-quoted string as a wildcard, so the literal is a
    pattern, not a value.
    """
    kind, text = tok
    if kind == "str":
        body = text[3:-3] if text.startswith('"""') else text[1:-1]
        if "*" in body or "\\" in body:
            return None
        return ("s", body)
    if kind == "num":
        return ("n", float(text))
    if kind == "ident":
        low = text.lower()
        if low in ("true", "false"):
            return ("b", low == "true")
        if low == "null":
            return ("z", None)
        if low.startswith(("xdm_const.", "enum.")):
            return ("c", text.split(".", 1)[1].lower())
    return None


def _vocab_model_value(v):
    """A value from the facts contract in the literal's (kind, value) form, or None."""
    if isinstance(v, bool):
        return ("b", v)
    if isinstance(v, (int, float)):
        return ("n", float(v))
    if isinstance(v, str):
        if v.lower().startswith(("xdm_const.", "enum.")):
            return ("c", v.split(".", 1)[1].lower())
        return ("s", v)
    return None


def _vocab_same(a, b):
    """True, False, or None when the two cannot be compared without guessing.

    Case is folded, as XQL folds it by default. A string against a symbol is None: how a symbol
    renders as text is pinned only for the outcome family, and a guessed rendering is a false
    refusal waiting to happen.
    """
    if a[0] != b[0]:
        return None
    if a[0] == "s":
        return a[1].casefold() == b[1].casefold()
    return a[1] == b[1]


def _vocab_atom(toks):
    """(path, op, [literal, ...]) for one comparison atom, or None when it is opaque."""
    if len(toks) == 3 and toks[1][0] == "op" and toks[1][1] in ("=", "==", "!="):
        for p, lit in ((toks[0], toks[2]), (toks[2], toks[0])):
            if p[0] == "ident" and p[1].lower().startswith("xdm."):
                v = _vocab_literal(lit)
                if v is not None:
                    return (p[1], toks[1][1], [v])
        return None
    if len(toks) >= 5 and toks[0][0] == "ident" and toks[0][1].lower().startswith("xdm."):
        i, neg = 1, False
        if toks[1][0] == "ident" and toks[1][1].lower() == "not":
            i, neg = 2, True
        if (i + 1 < len(toks) and toks[i][0] == "ident" and toks[i][1].lower() == "in"
                and toks[i + 1] == ("punct", "(") and toks[-1] == ("punct", ")")):
            items, cur = [], []
            for t in toks[i + 2:-1]:
                if t == ("punct", ","):
                    items.append(cur)
                    cur = []
                else:
                    cur.append(t)
            items.append(cur)
            lits = [_vocab_literal(it[0]) if len(it) == 1 else None for it in items]
            if lits and all(lits):
                return (toks[0][1], "not in" if neg else "in", lits)
    return None


def _vocab_tree(toks):
    """The boolean tree of one filter: ("and"|"or", [...]), ("not", x), ("atom", atom or None)."""
    pos = [0]

    def word(w):
        return (pos[0] < len(toks) and toks[pos[0]][0] == "ident"
                and toks[pos[0]][1].lower() == w)

    def disj():
        items = [conj()]
        while word("or"):
            pos[0] += 1
            items.append(conj())
        return items[0] if len(items) == 1 else ("or", items)

    def conj():
        items = [neg()]
        while word("and"):
            pos[0] += 1
            items.append(neg())
        return items[0] if len(items) == 1 else ("and", items)

    def neg():
        if word("not") and not (pos[0] + 1 < len(toks) and toks[pos[0] + 1][0] == "ident"
                                and toks[pos[0] + 1][1].lower() == "in"):
            pos[0] += 1
            return ("not", neg())
        if pos[0] < len(toks) and toks[pos[0]] == ("punct", "("):
            close, depth = None, 0
            for j in range(pos[0], len(toks)):
                if toks[j] == ("punct", "("):
                    depth += 1
                elif toks[j] == ("punct", ")"):
                    depth -= 1
                    if depth == 0:
                        close = j
                        break
            nxt = toks[close + 1] if close is not None and close + 1 < len(toks) else None
            if close is not None and (nxt is None or nxt == ("punct", ")") or (
                    nxt[0] == "ident" and nxt[1].lower() in ("and", "or"))):
                pos[0] += 1
                inner = disj()
                if pos[0] < len(toks) and toks[pos[0]] == ("punct", ")"):
                    pos[0] += 1
                return inner
        start, depth = pos[0], 0
        while pos[0] < len(toks):
            t = toks[pos[0]]
            if t[0] == "punct" and t[1] in "([":
                depth += 1
            elif t[0] == "punct" and t[1] in ")]":
                if depth == 0:
                    break
                depth -= 1
            elif depth == 0 and t[0] == "ident" and t[1].lower() in ("and", "or"):
                break
            pos[0] += 1
        return ("atom", _vocab_atom(toks[start:pos[0]]))

    tree = disj()
    return tree if pos[0] >= len(toks) else ("atom", None)


def _vocab_status(node, judge):
    """NEVER (no row can satisfy it), ALWAYS (every row with the field set does), or None."""
    if node[0] == "atom":
        return judge(node[1]) if node[1] else None
    if node[0] == "not":
        return "ALWAYS" if _vocab_status(node[1], judge) == "NEVER" else None
    states = [_vocab_status(n, judge) for n in node[1]]
    if node[0] == "and":
        if "NEVER" in states:
            return "NEVER"
        return "ALWAYS" if all(s == "ALWAYS" for s in states) else None
    if "ALWAYS" in states:
        return "ALWAYS"
    return "NEVER" if all(s == "NEVER" for s in states) else None


def _vocab_show(lit):
    if lit[0] == "s":
        return f'"{lit[1]}"'
    if lit[0] == "c":
        return f"XDM_CONST.{lit[1].upper()}"
    if lit[0] == "z":
        return "null"
    if lit[0] == "n" and float(lit[1]).is_integer():
        return str(int(lit[1]))
    return str(lit[1]).lower() if lit[0] == "b" else str(lit[1])


def _assigned_as(fields, path):
    """The spelling under which `fields` assigns `path`, case aside, or None."""
    if path in fields:
        return path
    low = path.lower()
    return next((p for p in fields if p.lower() == low), None)


def _vocabulary(modelled, datasets, path):
    """The CLOSED vocabulary of `path` over the datasets read, as literals, or None when open.

    Closed only where every dataset read that assigns the path carries facts closing it; the
    union of their values. A dataset that does not assign the path adds null and nothing else.
    """
    values, any_assigns = set(), False
    for d in datasets:
        fields = modelled[d]
        spelt = _assigned_as(fields, path)
        if spelt is None:
            continue
        any_assigns = True
        closed = closed_values(fields, spelt)
        if closed is None:
            return None
        for v in closed:
            lit = _vocab_model_value(v)
            if lit is None:
                return None
            values.add(lit)
    return frozenset(values) if any_assigns and values else None


def vocabulary_problems(doc, modelled=None):
    """ERR-CORR-FILTER-OUTSIDE-MODEL and ERR-CORR-FILTER-NEVER-MATCHES: a filter comparing an
    `xdm.*` field with something its own modelling rule cannot produce.

    A literal outside a field's closed vocabulary is dead whichever way it points: `=` and `in`
    can never select a row by it, and `!=` and `not in` exclude nothing by it. A path no modelling
    rule assigns is null on every row. A filter stage that can therefore never be true is named
    as well, because then the rule never fires and nothing on the tenant reports it. Refusing,
    from the first release: a term that tests nothing is a defect whichever way it points, and
    every instance found in the pack-building session's history was one, later fixed or retired
    by hand.

    Silent wherever it cannot judge without guessing: no map; a raw `dataset =` query (xdm facts
    do not apply); a dataset not in the map, or with an EMPTY assigned set (the caller's parser
    failing, as in `category_problems`); a query with a `config` stage (`case_sensitive` changes
    matching) or a preset; a query the column-flow model abstains on; every filter at or after
    the first `join` or `union`; a path the query itself writes before the filter (the correlation
    editor rejects such a write anyway, ERR-CORR-XDM-WRITE); an open vocabulary; an array-typed
    path; a string compared with a symbol; a literal holding a wildcard.
    """
    if not modelled or not isinstance(doc, dict):
        return []
    fl = column_flow(doc.get("xql_query") or "")
    if fl.error or fl.mode != "datamodel" or fl.presets or not fl.steps:
        return []
    datasets = list(fl.steps[0].stage.detail.get("datasets") or [])
    if not datasets or any(not modelled.get(d) for d in datasets):
        return []
    if any(s.stage.cmd == "config" for s in fl.steps):
        return []
    assigned = {p.lower() for d in datasets for p in modelled[d]}
    where = ", ".join(datasets)
    problems = []
    for step in fl.steps[1:]:
        cmd = step.stage.cmd
        if cmd in ("join", "union"):
            break
        if cmd != "filter":
            continue
        before = step.before
        found = []

        def judge(atom):
            path, op, lits = atom
            col = before.lookup(path)
            if col is not None and (col.origin not in ("source", "by", "projected")
                                    or set(col.lineage) != {col.name}):
                return None                      # the query wrote it: not the model's field
            if col is None and not before.open:
                return None                      # not on the row: another check's question
            positive = op in ("=", "==", "in")
            values = [l for l in lits if l[0] != "z"]
            if path.lower() not in assigned:
                if path.lower() in _PATH_ARM_UNSETTLED:
                    return None
                if not values:
                    if positive:
                        return "ALWAYS"          # `= null` on a field never set: every row
                    found.append((atom, "unassigned-null", None))
                    return "NEVER"
                found.append((atom, "unassigned", None))
                if positive and len(values) == len(lits):
                    return "NEVER"
                return None
            if len(values) != len(lits) or XDM_ARRAY_FIELD.match(path):
                return None
            vocab = _vocabulary(modelled, datasets, path)
            if vocab is None:
                return None
            outside = []
            for lit in values:
                same = [_vocab_same(v, lit) for v in vocab]
                if None in same:
                    return None
                if not any(same):
                    outside.append(lit)
            if outside:
                whole = len(outside) == len(values)
                found.append((atom, "outside" if whole else "partial", (outside, vocab)))
                return ("NEVER" if positive else "ALWAYS") if whole else None
            if positive and all(any(_vocab_same(v, l) for l in values) for v in vocab):
                return "ALWAYS"
            return None

        try:
            never = _vocab_status(_vocab_tree(tokens(step.stage.args)), judge) == "NEVER"
        except RecursionError:
            continue                             # nested past reading: say nothing about it
        line = step.stage.line
        for (path, op, lits), kind, extra in found:
            shown = ", ".join(_vocab_show(l) for l in lits)
            term = f"`{path} {op} {('(' + shown + ')') if op.endswith('in') else shown}`"
            if kind in ("unassigned", "unassigned-null"):
                effect = ("can never be true" if kind == "unassigned-null" else
                          "selects nothing" if op in ("=", "==", "in") else "tests nothing")
                problems.append(
                    f"{_VOCAB_ERR_OUTSIDE}: the filter on query line {line} has {term}, and no "
                    f"modelling rule assigns {path} on {where} (over the modelling rules the "
                    "caller read; a tenant may run others on the same dataset), so the field is "
                    f"null on every row and the term {effect}. Filter on a field the model sets, "
                    "or map this one in the modelling rule.")
                continue
            outside, vocab = extra
            held = ", ".join(sorted(_vocab_show(v) for v in vocab))
            out = ", ".join(_vocab_show(l) for l in outside)
            if kind == "outside":
                effect = ("can never select a row" if op in ("=", "==", "in")
                          else "excludes nothing the model can produce")
                what = f"{term} {effect}"
            elif op == "in":
                what = (f"{term} lists {out}, which can never match: the term still selects by "
                        "its other members, and this one is dead")
            else:
                what = (f"{term} lists {out}, which excludes nothing: the term still excludes "
                        "by its other members, and this one is dead")
            problems.append(
                f"{_VOCAB_ERR_OUTSIDE}: on query line {line}, {what}: every branch of the "
                f"modelling rule on {where} assigns a constant to {path}, and the set is "
                f"{{{held}}} (over the modelling rules the caller read). A term that tests a "
                "value the model does not produce is stale or mistyped, and a bridge does not "
                "excuse it: modelling is applied when the datamodel query runs, so no older "
                "population still carries the old value (OBSERVED: the pack-building session "
                "queries a new model over records that landed before it). Fix: test the value "
                "the model assigns, or a field that carries the distinction.")
        if never:
            problems.append(
                f"{_VOCAB_ERR_NEVER}: the filter stage on query line {line} can never be true on "
                f"{where}, so the rule can never return a row and never fire, and nothing on the "
                "tenant will report it.")
    return problems


# A47's table. Grouping artifacts whose ALERT COLUMN and `xdm.*` path are BOTH settled.
# The conditional core runs on this and no more: an artifact whose column is not pinned cannot
# be checked without guessing the key, and a guessed key is "a filter literal that is
# not in the field's vocabulary" wearing a gate: a zero it cannot tell from a real absence.
# cortex-platform-correlation-author's `references/alert-field-mapping.md` carries the
# unpinned ones (Domain, Causality, AGENT_ID, IPv6, External) and why each is unreachable.
GROUPING_ARTIFACTS = {
    "HOST": ("agent_hostname", ("xdm.source.host.hostname",)),
    "USER": ("actor_effective_username", ("xdm.source.user.username",)),
    "IP": ("action_remote_ip", ("xdm.target.ipv4", "xdm.target.host.ipv4_addresses")),
    "File": ("action_file_sha256", ("xdm.target.file.sha256", "xdm.target.module.sha256",
                                    "xdm.email.attachment.sha256")),
    "Process": ("action_process_image_sha256", ("xdm.target.process.executable.sha256",)),
    "Actor": ("actor_process_image_sha256", ("xdm.source.process.executable.sha256",)),
}

# The Cmd artifact groups ONLY when all of Initiator CMD, Initiator Path and Initiated By are
# mapped and non-empty, so it is a SET and never a field. Two of the three columns are settled;
# "Initiated By" is not confirmed, which is why Cmd is absent from GROUPING_ARTIFACTS above and
# is never DEMANDED here. Demanding the pair would produce exactly the partial map the platform
# does not group on, so the check fires only once an author has already started mapping Cmd.
# `actor_process_image_name` is the likely third column: a mapped one landed on the issue's
# normalised fields beside the other two on every issue read (OBSERVED by the pack-building
# session on one pack), so the key is recognised (REASONED). Whether it fills Initiated By has
# not been observed, so it is named in the message and not added to the set.
CMD_ARTIFACT = {
    "actor_process_command_line": ("xdm.source.process.command_line",),
    "actor_process_image_path": ("xdm.source.process.executable.path",),
}
CMD_INITIATED_BY = "actor_process_image_name"


# What A47 accepts as FILLING an artifact, beside the auto-map paths above that create the
# obligation. The auto-map paths stay the TRIGGER: a dataset whose model can fill one owes a
# declaration. What satisfies it is judged by the VALUE the mapped column carries, read through
# the column-flow model's value lineage, and only under the artifact's own alert column.
#
# The XDM schema's IPv4- and IPv6-typed fields, carried as patterns rather than read from
# cortex-platform-xdm-author, which owns the schema, because each bundle ships alone.
IPV4_TYPED = re.compile(
    r"^xdm\.(?:(?:source|target|intermediate)\.(?:ipv4|host\.ipv4_(?:public_)?addresses)"
    r"|network\.vpn\.allocated_ipv4|network\.dhcp\.(?:ciaddr|giaddr|siaddr|yiaddr))$")
IPV6_TYPED = re.compile(
    r"^xdm\.(?:(?:source|target|intermediate)\.(?:ipv6|host\.ipv6_(?:public_)?addresses)"
    r"|network\.vpn\.allocated_ipv6)$")
#: A user identity, either family: the user path or its identity twin.
USER_IDENTITY = re.compile(
    r"^xdm\.(?:source|target|intermediate)\.(?:user|identity)\.(?:username|upn|identifier)$")


def _ipv6_sibling(path):
    """The IPv6 path of the same side and shape as an IPv4 path, or None."""
    for v4, v6 in ((r"\.ipv4$", ".ipv6"), (r"\.ipv4_addresses$", ".ipv6_addresses"),
                   (r"\.ipv4_public_addresses$", ".ipv6_public_addresses"),
                   (r"\.allocated_ipv4$", ".allocated_ipv6")):
        if re.search(v4, path):
            return re.sub(v4, v6, path)
    return None


def _value_paths(fl, value):
    """Source paths the alert-field value `value` carries as its VALUE, or None when unknown.

    A column of the final row answers from its lineage. An `xdm.*` value the row does not name
    (an open row, say) carries itself. Anything else is unknown, and so is everything when the
    model abstained on the query.
    """
    if fl is None or fl.error:
        return None
    col = fl.final.lookup(value)
    if col is not None:
        return col.lineage.paths(VALUE)
    if value.lower().startswith("xdm."):
        return {value}
    return None


def _user_artifact_findings(fl, out_bounded, mapped, available, assigned, reads):
    """A47's USER artifact judged through value lineage, or None when the row cannot be read and
    the literal check must run instead.

    Key-aware: only `actor_effective_username` counts, and it counts when the column it maps
    CARRIES a user identity the model fills -- a `by` key, `values()` of one, a column computed
    from one. A count of accounts is not an account, and nor is text joined from them.

    Four ways to fall short, each with its own remedy, and none of them is to split the group:
      ELSEWHERE  the column is mapped to something that carries no user
      CARRIED    the output carries the accounts under another name: map that column
      COUNTED    the output only counts or tests the accounts, or joins them into text
      ABSENT     nothing in the output reaches an account: emit one, or say why not
    """
    if fl is None or fl.error or not out_bounded or not fl.final.bounded:
        return None
    column = "actor_effective_username"
    identities = {p for p in assigned if USER_IDENTITY.match(p)}
    emitted = sorted(fl.emitted() or ())

    # A name a projection wildcard returns carries itself: `xdm.source.user.username` under an
    # open `xdm.*` is that path, whether or not an earlier stage named it.
    def lineage(name, role):
        col = fl.final.lookup(name)
        if col is not None:
            return col.lineage.paths(role) if role is not None else set(col.lineage)
        return {name} if _under_open_glob(fl, name) else set()

    def carries(name):
        return lineage(name, VALUE) & identities

    def reaches(name):
        return lineage(name, None) & identities

    under = [v for v in mapped.get(column, [])
             if fl.final.has(v) is True or _under_open_glob(fl, v)]
    if any(carries(v) for v in under):
        return []
    # The identity paths an open wildcard returns are in the output too, though the final row
    # names none of them: without them a rule ending `xdm.*` with USER unmapped was told it emits
    # no account at all. The auto-map's own path first, so the remedy names it.
    globbed = ([p for p in available if p not in emitted and _under_open_glob(fl, p)]
               + sorted(p for p in identities
                        if p not in available and p not in emitted and _under_open_glob(fl, p)))
    carriers = [c for c in emitted if carries(c)] + globbed
    if under:
        hint = (f" The output carries the accounts under {carriers}; map that column instead."
                if carriers else "")
        text = (" Text joined from the accounts, or a count of them, is not an account."
                if any(reaches(v) for v in under) else "")
        return [
            f"the USER grouping artifact is fillable from {available}, and alert_fields maps "
            f"{column!r} to {under}, which carries no user identity this check can trace.{text} "
            f"Check it names the account the alert is about.{hint} (A47)"
        ]
    lead = (f"the USER grouping artifact is fillable from {available}, which the modelling rule "
            f"for {sorted(reads)} assigns, but alert_fields maps {column!r} to no column this "
            "query emits.")
    if carriers:
        last_keys = {k.lower() for k in (fl.last_comp_keys() or [])}
        keyed = [c for c in carriers if not fl.comps or c.lower() in last_keys]
        if keyed:
            return [f"{lead} Fix: alert_fields {column!r} -> {keyed[0]!r}, which already "
                    "carries the account. If the value is not an identity (attacker input in the "
                    "account field), say so in the rule's provenance on its alert fields line and "
                    "leave it unmapped (A47)."]
        return [
            f"{lead} The output already carries the accounts, under {carriers}. Fix: map "
            f"{column!r} to the column naming the accounts of concern, and where the finding has "
            "none, to the column holding the full set (an array fills the alert's user_name, "
            "OBSERVED by the pack-building session). Mapping a column leaves the group as it is: "
            "splitting the group to get an account out is not the remedy. If the value is not an "
            "identity (attacker input in the account field), or the records this rule selects "
            "never carry one, say so in the rule's provenance on its alert fields line and leave "
            "it unmapped (A47)."
        ]
    shaped = [c for c in emitted if reaches(c)]
    if shaped:
        return [
            f"{lead} The output reaches the accounts only through a count, a test or text "
            f"joined from them ({shaped}), so the alert says how many, or lists them in prose, "
            "and never names them as a field. "
            "Fix: emit them as a field of their own beside that, `values(<path>) as <name>` in "
            "the comp, or the accounts of concern computed at the grain that defines them, and "
            f"map {column!r} to that column (A47)."
        ]
    how = ("as an aggregate of its own, `values(<path>) as <name>`, leaving the group as it is"
           if fl.comps else "by naming it in the final `| fields`")
    return [
        f"{lead} It emits none of them under any name: no column of its output carries an "
        f"account. If the records this rule selects carry one, emit it {how}, and map {column!r} "
        "to it. If they never carry one (configuration or device records), or the value is not "
        "an identity, say so in the rule's provenance on its alert fields line (A47)."
    ]


def _ip_artifact_findings(fl, out_bounded, mapped, available, assigned, reads, modelled):
    """A47's IP artifact judged by the TYPE of what `action_remote_ip` maps, or None when the
    query cannot be read and the literal check must run instead.

    Satisfied by any value under `action_remote_ip`, and under no other key, whose value lineage
    reaches an IPv4-typed field the model fills, whichever side it is on: on a sign-in the far
    party is the caller, which the authentication story models as the SOURCE, while the auto-map
    reads the TARGET, where that story writes an empty placeholder. Which side is right is the
    author's judgement; the check can only see the type.
    """
    if fl is None or fl.error:
        return None
    column = "action_remote_ip"
    v4 = {p for p in assigned if IPV4_TYPED.match(p)}

    def carries(name):
        paths = _value_paths(fl, name)
        return set() if paths is None else paths & v4

    if any(carries(v) for v in mapped.get(column, [])):
        return []
    far = ("A declared Remote IP carries the far party relative to what the rule protects: the "
           "caller on a sign-in or an API audit record, the destination on an outbound flow.")
    if not (out_bounded and fl.final.bounded):
        return [
            f"the IP grouping artifact is fillable from {available}, which the modelling rule "
            f"for {sorted(reads)} assigns, and nothing under {column!r} carries an IPv4-typed "
            f"field it fills. {far} Map one under {column!r}; a mapping under any other key does "
            "not fill the IP artifact (A47)."
        ]
    auto = set(GROUPING_ARTIFACTS["IP"][1])
    facts_known = any(field_facts(modelled[d], p) is not None for d in reads for p in auto)
    candidates = []
    emitted = sorted(fl.emitted() or ())
    # As for USER: the IPv4 paths an open wildcard returns are in the output too.
    globbed = sorted(p for p in v4 if p not in emitted and _under_open_glob(fl, p))
    for c in emitted + globbed:
        paths = carries(c)
        if not paths:
            continue
        notes = []
        if paths <= auto and not facts_known:
            notes.append("the auto-map's own target path, which on a sign-in or audit "
                         "record the authentication story writes empty: check it holds an "
                         "address")
        if fl.kind(c) in (ARRAY, MIXED):
            notes.append("an array: the declaration is accepted; on IPv6, in one probe, a list "
                         "of one grouped like a scalar and a shared address after the first "
                         "element did not group (OBSERVED), and for IPv4 lists nothing is "
                         "established (references/alert-field-mapping.md, \"What a one-rule "
                         "probe showed about the IP artifact\")")
        candidates.append(f"{c} ({'; '.join(notes)})" if notes else c)
    if not candidates:
        return [
            f"the IP grouping artifact is fillable from {available}, which the modelling rule "
            f"for {sorted(reads)} assigns, but this query emits no column this check can trace "
            "to an IPv4-typed field that model fills. If the finding is about one far-party "
            f"address, emit it and map it under {column!r}. {far} If the only address on the "
            "record is the protected asset's own, there is no far party and this notice is "
            "expected: do not map the asset's own address to clear it (A47)."
        ]
    return [
        f"the IP grouping artifact is fillable from {available}, and nothing under {column!r} "
        f"carries an IPv4 address, although this query emits {candidates}. {far} Map the far "
        f"party under {column!r}; a mapping under any other key does not fill the IP artifact. "
        "If the only address is the protected asset's own, this notice is expected (A47)."
    ]


def _ipv6_in_remote_ip(fl, mapped):
    """INFO-CORR-IPV6-IN-REMOTE-IP: a value under `action_remote_ip` that can carry an IPv6
    address. The case-grouping documentation types Remote IP as an IPv4 string. Read on every
    rule that maps the column, whatever its dataset's model assigns, because the rule text alone
    settles it."""
    out = []
    for v in mapped.get("action_remote_ip", []):
        paths = _value_paths(fl, v) or set()
        six = sorted(p for p in paths if IPV6_TYPED.match(p))
        if six:
            out.append(
                f"INFO-CORR-IPV6-IN-REMOTE-IP: alert_fields maps 'action_remote_ip' to {v!r}, "
                f"which can carry an IPv6 address (from {six}), and the documentation types "
                "Remote IP as an IPv4 string. Fix: map the IPv4 path under 'action_remote_ip' and "
                "the IPv6 path under 'action_remote_ip_v6', the key for Remote IPv6: an alert "
                "from an IPv6 source carried it filled from the path mapped there (OBSERVED by "
                "the pack-building session); whether the IPv6 grouping artifact groups on it has "
                "not been observed (A47)."
            )
    return out


def _carried_always(fl, value, depth=0):
    """The `xdm.*` paths an alert-field value carries WHENEVER it is set, lower-cased: the path
    itself, a column an alter builds as that path, its `to_string()`, or a `coalesce()` whose
    FIRST operand is one of those. An `if()` carries a path only on a condition, which is how a
    near end is kept off a record with no far end, so it carries nothing here; so does anything
    else this cannot read. Empty when the model abstains."""
    if fl is None or fl.error or depth > 6:
        return set()
    col = fl.final.lookup(value) if depth == 0 else None
    if col is None or col.origin in ("source", "projected", "by"):
        return {value.lower()} if value.lower().startswith("xdm.") else set()
    if col.origin != "alter":
        return set()
    rhss = _assignments_of(value, fl.query)
    if len(rhss) != 1:
        return set()

    def bare(rhs, d):
        t = _unwrap_parens(rhs)
        if re.fullmatch(_IDENT, t):
            name = _ident(t)
            if name.lower().startswith("xdm."):
                return {name.lower()}
            inner = _assignments_of(name, fl.query)
            return bare(inner[0], d + 1) if len(inner) == 1 and d < 6 else set()
        fn, args = _top_call(t)
        if fn in ("to_string", "coalesce") and args:
            return bare(args[0], d + 1)
        return set()

    return bare(rhss[0], depth)


def _renamed_from(fl, name):
    """The column a `| fields src as name` projection renamed to `name`, or None."""
    low = name.lower()
    for f in fl.all_flows():
        for step in f.steps:
            if step.stage.cmd != "fields":
                continue
            for src, dst in parse_fields(step.stage.args)["names"]:
                if dst.lower() == low and src.lower() != low:
                    return src
    return None


def _fallback_paths(fl, value, depth=0):
    """The `xdm.*` paths an alert-field value FALLS BACK to, lower-cased: what a LATER operand of
    a `coalesce()` in the value's own definition always carries. An operand carries a path the
    way Local IP does in `_carried_always`: the path itself, a column an alter builds as it (read
    by its assignment, whether or not it is projected), its `to_string()`, or a `coalesce()`
    whose first operand is one of those. The value is read through single assignments,
    `to_string()`, nested `coalesce()` and a `| fields x as value` rename. Empty when the model
    abstains or the value is anything else. The first operand is not a fallback:
    `coalesce(xdm.source.ipv4, ...)` is the source whenever it is set, which is the same value
    under two keys, not this shape."""
    if fl is None or fl.error or depth > 6:
        return set()

    def always(rhs, d):
        t = _unwrap_parens(rhs)
        if re.fullmatch(_IDENT, t):
            name = _ident(t)
            if name.lower().startswith("xdm."):
                return {name.lower()}
            inner = _assignments_of(name, fl.query)
            return always(inner[0], d + 1) if len(inner) == 1 and d < 6 else set()
        fn, args = _top_call(t)
        if fn in ("to_string", "coalesce") and args and d < 6:
            return always(args[0], d + 1)
        return set()

    def walk(rhs, d):
        if d > 6:
            return set()
        t = _unwrap_parens(rhs)
        if re.fullmatch(_IDENT, t):
            inner = _assignments_of(_ident(t), fl.query)
            return walk(inner[0], d + 1) if len(inner) == 1 else set()
        fn, args = _top_call(t)
        if fn == "to_string" and args:
            return walk(args[0], d + 1)
        if fn != "coalesce" or len(args) < 2:
            return set()
        found = set()
        for arg in args[1:]:
            found |= always(arg, d + 1)
        for arg in args:
            found |= walk(arg, d + 1)
        return found

    rhss = _assignments_of(value, fl.query)
    if not rhss:
        src = _renamed_from(fl, value)
        rhss = _assignments_of(src, fl.query) if src else []
    if len(rhss) != 1:
        return set()
    return walk(rhss[0], depth)


def address_both_sides_warnings(doc):
    """WARN-CORR-ADDRESS-BOTH-SIDES: `action_remote_ip` falls back to the very address
    `action_local_ip` always carries, so on every record with nothing to fall back FROM, one
    address sits on both sides of the alert.

    Narrowed in 0.10.3 to the shape OBSERVED, by the owner's decision of 2026-10-27. The
    pack-building session saw it for one combined map: with `action_local_ip: xdm.source.ipv4`
    and `action_remote_ip` a `coalesce()` of the target address falling back to the source,
    every record with no target -- every Entra sign-in -- put the caller in the issue's source and
    its target fields alike. So this fires where Local IP carries an `xdm.*` path whenever it is
    set and Remote IP is a `coalesce()` that falls back to that path, read through alters.

    It no longer fires on the same column under both keys, or on a Remote IP that reaches the
    path any other way (an `if()`, an alias). Those carry the same address too, and that they
    behave the same on the issue is REASONED, never observed: 0.10.0 warned on all of them, 72
    rules on the pack repository, none of them the observed shape. A Local IP set by an `if()`
    only when there is a far end carries nothing unconditionally and stays silent. Read on the
    IPv4 pair, where the cost is observed on the issue.
    """
    mapped = alert_field_map(doc)
    local, remote = mapped.get("action_local_ip", []), mapped.get("action_remote_ip", [])
    if not local or not remote:
        return []
    fl = column_flow(doc.get("xql_query") or "")
    if fl.error:
        return []
    labels = (
        "OBSERVED by the pack-building session for this shape: Local IP xdm.source.ipv4 with a "
        "Remote IP `coalesce()` of the target falling back to the source put the caller in the "
        "issue's source and target fields on every sign-in with no target. REASONED: that the "
        "Local IP declaration fills the issue's source side. NOT KNOWN: whether leaving Local IP "
        "undeclared clears the issue's source field, since the query's own `xdm.source.ipv4` may "
        "fill it. Fix: map the target under Remote IP only when it is present and accept the A47 "
        "notice when it is not, or on a sign-in or an API record map the caller ONCE, under "
        "Remote IP, and leave Local IP undeclared "
        "(references/alert-field-mapping.md, \"One address, one side\")."
    )
    out = []
    for lv in local:
        near = _carried_always(fl, lv)
        if not near:
            continue
        for rv in remote:
            both = sorted(near & _fallback_paths(fl, rv))
            if not both:
                continue
            out.append(
                f"WARN-CORR-ADDRESS-BOTH-SIDES: alert_fields maps 'action_local_ip' to {lv!r}, "
                f"which always carries {both}, and 'action_remote_ip' to {rv!r}, a `coalesce()` "
                "that falls back to the same path, so on every record with nothing to fall back "
                "from one address sits under both keys. " + labels
            )
    return out


def _both_ip_families(fl, mapped, assigned, reads):
    """INFO-CORR-BOTH-IP-FAMILIES: an address mapped from its IPv4 field with no IPv6 twin
    mapped, on a dataset whose model fills the IPv6 field.

    An alert from an IPv6 source then has both IP columns empty, fills no IP artifact and groups
    with nothing (OBSERVED by the pack-building session). The `_v6` keys are confirmed: an alert
    from an IPv6 source carried both filled from the path mapped there (OBSERVED); whether the
    IPv6 grouping artifact groups on them is not. A notice in A47's family, never a refusal.
    """
    out, seen = [], set()
    for key in ("action_local_ip", "action_remote_ip"):
        twin = key + "_v6"
        twin_paths = set()
        for w in mapped.get(twin, []):
            twin_paths |= _value_paths(fl, w) or set()
        for v in mapped.get(key, []):
            for p in sorted(x for x in (_value_paths(fl, v) or ()) if IPV4_TYPED.match(x)):
                sib = _ipv6_sibling(p)
                if not sib or sib not in assigned or sib in twin_paths or (key, p) in seen:
                    continue
                seen.add((key, p))
                out.append(
                    f"INFO-CORR-BOTH-IP-FAMILIES: alert_fields maps {key!r} to {v!r}, an IPv4 "
                    f"address from {p}, and nothing under {twin!r} carries {sib}, which the "
                    f"modelling rule for {sorted(reads)} assigns. An alert from an IPv6 source "
                    "then has both IP columns empty, fills no IP artifact and groups with nothing "
                    f"(OBSERVED by the pack-building session). Fix: emit {sib} beside {p}, in the "
                    "final `| fields` and, where the rule aggregates on the address, as a `by` key "
                    f"with it, and map {twin!r} to it. {twin!r} is the confirmed key: an alert "
                    "from an IPv6 source carried it filled from the path mapped there (OBSERVED by "
                    "the pack-building session); whether the IPv6 grouping artifact groups on it "
                    "has not been observed (A47)."
                )
    return out


# An IPv4 field tested for PRESENCE: `x != null` or `x != ""`. A row from an IPv6 source has
# its IPv4 field empty, so a filter carrying this and no IPv6 alternative drops that source.
_IPV4_PRESENCE = re.compile(r"(?<![\w.])(xdm\.[A-Za-z0-9_.]+)\s*!=\s*(?:null\b|\"\")", re.I)


def _key_paths(fl, row, names):
    """Source paths the columns `names` carry as their VALUE, read on `row` (the final row when
    None). An `xdm.*` name the row does not hold carries itself; any other unknown carries
    nothing, which can only withhold a notice."""
    paths = set()
    for n in names:
        col = (row or fl.final).lookup(n)
        if col is not None:
            paths |= col.lineage.paths(VALUE)
        elif str(n).lower().startswith("xdm."):
            paths.add(str(n))
    return paths


def _both_ip_families_in_query(fl, doc, assigned, reads):
    """INFO-CORR-BOTH-IP-FAMILIES, the four arms that read the query rather than the map.

    Where a dataset read assigns the IPv6 twin of an IPv4 field, a rule carrying the source
    address must (1) key suppression on both families, (2) group on both, (3) never test IPv4
    presence alone, and (4) never list or count addresses from the IPv4 field alone. Each arm
    below is that consequence of the both-families law: an IPv6 source has an empty IPv4 field,
    so (1) gives every IPv6 source the same empty key and the first mutes the rest for the
    duration, (2) collapses every IPv6 source into one null group, (3) drops IPv6 sources from
    the detection, and (4) leaves them out of the list or the count a threshold reads. (1) and
    (2) are REASONED from how a key and a group work, and have not been watched happen; (3) is
    what a filter does and (4) what an aggregate reads. A key, group member or aggregate input
    that carries both families, such as a text column built from both, satisfies it. Abstains
    when the model cannot read the query. A notice, never a refusal.
    """
    if fl is None or fl.error:
        return []
    out = []
    where = sorted(reads)

    def missing(paths):
        return sorted((p, _ipv6_sibling(p)) for p in paths
                      if IPV4_TYPED.match(p) and _ipv6_sibling(p) in assigned
                      and _ipv6_sibling(p) not in paths)

    # The key exactly as every other A41 path reads it: only where suppression is enabled, and
    # a `|`- or comma-separated string split into fields, never into characters.
    sup = _suppression_key(doc)
    if sup:
        for p, sib in missing(_key_paths(fl, None, sup)):
            out.append(
                f"INFO-CORR-BOTH-IP-FAMILIES: suppression_fields {sup} key on {p} and nothing in "
                f"the key carries {sib}, which the modelling rule for {where} assigns. A record "
                f"whose address there is IPv6 has {p} empty, so every such record shares one "
                "key and the first alert among them mutes the rest for the whole "
                "suppression_duration (REASONED from how a key works; not yet watched happen). "
                f"Fix: add {sib} to the key beside {p}, or key on one text column built from both "
                "families.")

    keys = fl.last_comp_keys()
    if keys:
        for p, sib in missing(_key_paths(fl, fl.comps[-1].row, keys)):
            out.append(
                f"INFO-CORR-BOTH-IP-FAMILIES: the last comp groups by {keys}, which carries {p} "
                f"and not {sib}, assigned by the modelling rule for {where}. Every record whose "
                "address there is IPv6 then falls into one null group, so different IPv6 "
                "addresses are counted as one (REASONED from how a group works; not yet watched "
                f"happen). Fix: add {sib} to the by clause beside {p}.")

    for step in fl.steps:
        if step.stage.cmd != "filter":
            continue
        text = step.stage.args
        tested = {m.group(1) for m in _IPV4_PRESENCE.finditer(text)}
        for p, sib in missing(tested):
            if sib.lower() in text.lower():
                continue
            out.append(
                f"INFO-CORR-BOTH-IP-FAMILIES: the filter on query line {step.stage.line} tests "
                f"{p} for presence with no {sib} alternative, and the modelling rule for {where} "
                f"assigns {sib}. A record whose address there is IPv6 has {p} empty, so this "
                "drops every such record from the detection (REASONED from what the filter does). "
                "Fix: "
                f'(({p} != null and {p} != "") or ({sib} != null and to_string({sib}) != "")), '
                "bracketed so that precedence cannot change its meaning. Both halves test for "
                f'the empty string: a model that pads {sib} with "" where the source sent no '
                f"IPv6 address makes a bare `{sib} != null` true on every record, so a record "
                "with no address at all would pass, wherever that pad survives storage, which "
                "is unmeasured. The IPv6 half compares through to_string(). That form is "
                "REASONED: neither installed nor opened in the correlation editor.")

    out += _both_ip_families_in_aggregates(fl, assigned, where)
    return out


#: The aggregates that LIST or COUNT what they read, by family: an IPv4 list is answered by an
#: IPv6 list in the same comp, an IPv4 count by an IPv6 count, or either by one aggregate over a
#: column carrying both families.
_ADDRESS_AGGREGATES = {"values": "list", "list": "list", "count": "count",
                       "count_distinct": "count", "approx_count": "count"}


def _aggregate_argument(expr):
    """The argument text of an aggregate call such as `values(x)`, or None."""
    m = re.match(r"\s*[A-Za-z_]\w*\s*\(", expr)
    if not m:
        return None
    close = _matching(expr, m.end() - 1)
    return expr[m.end():close] if close > 0 else None


def _both_ip_families_in_aggregates(fl, assigned, where):
    """INFO-CORR-BOTH-IP-FAMILIES, the fourth query arm: a `comp` that LISTS or COUNTS addresses
    from the IPv4 field alone while grouped on something else (an account, a device, a key).

    `values()` or `list()` of the IPv4 field holds no IPv6 address, and `count()`,
    `count_distinct()` or `approx_count()` of it counts none, so a threshold or alert text built
    on either never sees an IPv6 source, however the rule maps its addresses. Answered by an
    aggregate of the same kind over the IPv6 twin in the same comp (the per-family arrays a
    mapping reads), or by the aggregate reading one column built from both families. Read on
    every top-level comp, from the VALUE lineage of the aggregate's ARGUMENT against the row
    before the comp, so a count of a test about the address is not an address. A comp grouped
    on the address itself is the group arm's case, not this one.

    An answered aggregate is not the end of it: a twin in the comp answers the MAPPING, and a
    threshold that still reads the IPv4 aggregate alone counts one family whatever stands beside
    it. So every top-level `filter` after the comp is read too (`_one_family_thresholds`).
    """
    out, seen = [], set()
    for comp in fl.comps:
        before = comp.before or Row()
        keyed = _key_paths(fl, before, comp.stage.detail.get("keys", []))
        read = []
        for func, expr, alias in comp.stage.detail.get("aggs", []):
            kind = _ADDRESS_AGGREGATES.get(func or "")
            arg = _aggregate_argument(expr) if kind else None
            if not arg or not arg.strip() or arg.strip() == "*":
                continue
            paths = evaluate(arg, before.copy()).lineage.paths(VALUE)
            read.append((kind, func, alias, paths))
        answered, noted = [], set()
        for kind, func, alias, paths in read:
            for p in sorted(paths):
                sib = _ipv6_sibling(p) if IPV4_TYPED.match(p) else None
                if not sib or sib not in assigned or p in keyed:
                    continue
                twins = [(f, a) for k, f, a, ps in read if k == kind and sib in ps]
                if twins:
                    if alias and sib not in paths:
                        answered.append((kind, func, alias, p, sib, twins))
                    continue
                noted.add(p)
                what = "lists" if kind == "list" else "counts"
                name = f" as {alias}" if alias else ""
                out.append(
                    f"INFO-CORR-BOTH-IP-FAMILIES: the comp on query line {comp.stage.line} "
                    f"{what} {p} ({func}(){name}) and nothing in it {what} {sib}, which the "
                    f"modelling rule for {where} assigns. A record whose address there is IPv6 "
                    f"has {p} empty, so the {kind} leaves out every IPv6 address, and so does a "
                    "threshold or alert text built on it (REASONED from what the aggregate "
                    "reads). Fix: build one text column from both families in its own `| alter` "
                    "stage before the comp, ignoring empty strings: `<name> = "
                    f'coalesce(if(to_string({p}) != "", to_string({p}), null), '
                    f'if(to_string({sib}) != "", to_string({sib}), null))`, and point this '
                    f"{func}() and every threshold and text built on it at that column. To map "
                    "the addresses, guard each family the same way in that stage, `<v4> = "
                    f'if(to_string({p}) != "", to_string({p}), null)` and `<v6>` likewise from '
                    f"{sib}, emit values(<v4>) and values(<v6>) beside it, and map each family "
                    f'from its own array. A bare values({p}) or values({sib}) holds "" as an '
                    "address wherever a model pads the field and the pad survives storage "
                    "(REASONED; that read-back is unmeasured). The bare arrays installed and "
                    "pre-flighted for the pack-building session; the guarded ones are REASONED.")
        out += _one_family_thresholds(fl, comp, answered, noted, where, seen)
    return out


def _one_family_thresholds(fl, comp, answered, noted, where, seen):
    """INFO-CORR-BOTH-IP-FAMILIES: a `filter` after `comp` that reads an IPv4 aggregate the comp
    answered with an IPv6 twin, and reads nothing that carries the twin.

    `comp count_distinct(xdm.source.ipv4) as v4n, count_distinct(xdm.source.ipv6) as v6n by user
    | filter v4n >= 3` maps both families and still counts one: an account reached from three
    IPv6 addresses never crosses the threshold. Judged by LINEAGE, so a threshold reading both
    families -- `add(v4n, v6n) >= 3`, a combined count, a column built from both in an `alter`
    -- is silent, and one reading the IPv4 aggregate through a copy is not. Lineage names the
    PATH a test reads, not the aggregate it came through, so where the same comp also holds an
    UNANSWERED aggregate of that path (`noted`, already reported above) only a test naming an
    answered alias directly is reported. Reads `filter` stages only: alert text that
    substitutes the IPv4 aggregate alone is not judged here.
    """
    if not answered:
        return []
    out = []
    at = next((i for i, st in enumerate(fl.steps) if st is comp), None)
    if at is None:
        return []
    for step in fl.steps[at + 1:]:
        if step.stage.cmd != "filter":
            continue
        e = evaluate(step.stage.args, (step.before or Row()).copy())
        got = e.lineage.paths(MEASURE)
        names = {str(r).lower() for r in e.reads}
        for p in dict.fromkeys(x[3] for x in answered):
            sib = _ipv6_sibling(p)
            if p not in got or sib in got or (step.stage.line, p) in seen:
                continue
            entries = [x for x in answered if x[3] == p]
            direct = [x for x in entries if x[2].lower() in names]
            if not direct and p in noted:
                continue
            seen.add((step.stage.line, p))
            shown = direct or entries
            via = (", ".join(f"{x[1]}() as {x[2]}" for x in direct) if direct else
                   "a column built on " + " or ".join(f"{x[1]}() as {x[2]}" for x in entries))
            kind, alias = shown[0][0], shown[0][2]
            twins = list(dict.fromkeys((f, a) for x in shown for f, a in x[5]))
            twin = ", ".join(f"{f}() as {a}" if a else f"{f}()" for f, a in twins)
            other = next((a for f, a in twins if a and _ADDRESS_AGGREGATES.get(f) == kind),
                         "<its IPv6 twin>")
            both = (f"add({alias}, {other})" if kind == "count" else "both families' lists")
            out.append(
                f"INFO-CORR-BOTH-IP-FAMILIES: the filter on query line {step.stage.line} reads "
                f"{p} through {via} and nothing that carries {sib}, although the comp on query "
                f"line {comp.stage.line} also aggregates {sib} ({twin}), which the modelling "
                f"rule for {where} assigns. Aggregating {sib} beside it does not reach this "
                f"test: no IPv6 address counts toward a test that reads the IPv4 {kind} alone "
                "(REASONED from what the filter reads). Fix: point the "
                f"threshold at a {kind} over one column built from both families in its own "
                "`| alter` stage before the comp, ignoring empty strings, or make the test read "
                f"{both}.")
    return out


def alert_field_map(doc):
    """`alert_fields` as {column: [value, ...]}, tolerating the scalar and the list form.

    The two shipped declarations use a plain scalar per column. A list is accepted because the
    auto-map carries several `xdm.*` paths for one column and a declaration may reasonably do
    the same; treating a list as a single opaque value would silently skip checking it.
    """
    af = doc.get("alert_fields")
    if not isinstance(af, dict):
        return {}
    out = {}
    for key, val in af.items():
        if isinstance(val, (list, tuple)):
            vals = [str(v).strip() for v in val if str(v).strip()]
        else:
            vals = [str(val).strip()] if val is not None and str(val).strip() else []
        out[str(key)] = vals
    return out


def alert_mapping_problems(doc, modelled=None):
    """LAW A47. A correlation must DECLARE the grouping artifacts its source can fill.

    A22's second side. A22 asks that a field named outside the query be EMITTED by it; this
    asks the same of every `alert_fields` value, and adds the half A22 never had: whether the
    rule declares a mapping at all. `mapping_strategy: AUTO` ignores `alert_fields` entirely,
    so a block written under it is inert and nothing anywhere reports that.

    Why AUTO is insufficient rather than merely undeclared: case grouping runs on artifacts,
    and several have NO auto-map entry -- DNS Query Name, CGO SHA256, Agent ID and Remote IPv6,
    the auto-map being IPv4-only throughout. Those artifacts cannot populate without a
    declaration, so a pack modelling `xdm.target.ipv6` fills no IP artifact of any kind today.

    The obligation is CONDITIONAL on what the source carries, and that is what makes it a check
    rather than a paragraph. Most of these sources are network appliances, APIs and cloud
    services that will never emit a process SHA256, so a universal demand would be
    unsatisfiable on the estate it governs. `modelled` is the caller's map of what each dataset's
    modelling rule assigns (THE MODELLED MAP CONTRACT, above): where the dataset's own modelling
    rule can FILL a grouping-artifact path, the query must emit it and `alert_fields` must map
    it, and where it cannot there is no finding. A path the modelling rule assigns only the empty
    string or null, on every branch, is assigned and fills nothing, so it creates no obligation
    either; the caller's map says which, beside the paths, and a map without that says nothing,
    so every assigned path is read as fillable. Run with no map at all, only the halves that need
    none are judged: the declaration, whether each mapped value is emitted, and whether Remote IP
    is mapped to a value that can carry an IPv6 address.

    USER and IP are judged by what the mapped column CARRIES and under its own key (the value
    lineage of the column-flow model), so a computed column satisfies them and a value under the
    wrong key does not; each remedy names the state the rule is in, and none of them is to split
    the group. An address mapped from its IPv4 field with no IPv6 twin, on a dataset whose model
    fills the IPv6 field, is noted too, and so is the same gap in the suppression key, the last
    comp's group, a filter testing the IPv4 field for presence and an aggregate listing or
    counting addresses from the IPv4 field alone.

    The mirror, as a notice: a mapping ONTO a path the modelling rule only ever pads lands empty
    on every alert. The field exists in the datamodel output, so nothing else reports it.

    Not checked, deliberately: whether an `alert_fields` KEY is a real platform column. That
    needs the platform's alert-field catalogue and a guessed list would fail correct rules.
    Until it is pinned, a misspelt column reaches the tenant, runs, fires, and lands empty.

    Never claims anything about GROUPING. The documentation is explicit that field mapping does
    not guarantee it and that platform logic makes the final call, so every finding here is
    about what the pack DECLARES.

    Two halves, callable apart because a caller may treat them differently: the DECLARATION
    (`alert_mapping_declaration_problems`), which the file alone settles, and the COVERAGE
    (`alert_mapping_coverage_problems`), which turns on what the source can fill. This returns
    both, declaration first, exactly as it always has.
    """
    return (alert_mapping_declaration_problems(doc, modelled)
            + alert_mapping_coverage_problems(doc, modelled))


def _fillable_columns(doc, modelled):
    """The alert columns the rule's source can fill, as "'<column>' from [paths]" phrases, read
    from the caller's map; None without a map that covers a dataset the query reads.

    What a declaration should be populated WITH, never whether one is owed. The account under
    `actor_effective_username` from any user identity the model fills, the far party under
    `action_remote_ip` from any IPv4-typed field and under its IPv6 key from any
    IPv6-typed one, and every other grouping artifact from the auto-map paths that create its
    obligation. Which side carries the account or the far party is the author's reading of the
    record; the list names what can be read, not what to pick.
    """
    reads = {d for d in query_datasets(doc.get("xql_query") or "") if (modelled or {}).get(d)}
    if not reads:
        return None
    can = set()
    for d in reads:
        can |= fillable(modelled[d])
    out = []
    for artifact, (column, paths) in sorted(GROUPING_ARTIFACTS.items()):
        shape = {"USER": USER_IDENTITY, "IP": IPV4_TYPED}.get(artifact)
        if shape is not None:
            avail = sorted(p for p in can if shape.match(p))
        else:
            avail = [p for p in paths if p in can]
        if avail:
            out.append(f"{column!r} from {avail}")
    six = sorted(p for p in can if IPV6_TYPED.match(p))
    if six:
        out.append(f"'action_remote_ip_v6' (the IPv6 key) from {six}")
    return out


def _populate_remedy(doc, modelled):
    """The sentence telling the author what to populate `alert_fields` WITH."""
    can = _fillable_columns(doc, modelled)
    if can:
        far = (" Remote IP carries the far party relative to what the rule protects."
               if any(c.startswith("'action_remote_ip'") for c in can) else "")
        return ("The columns this source can fill, by the modelling rule the caller read: "
                + "; ".join(can) + ". Map those the alert is about, each to a column the query "
                "emits." + far)
    if can is not None:
        return ("The modelling rule the caller read fills none of the grouping-artifact fields, "
                "so map what the alert is about from the columns the query emits.")
    return ("Map each grouping artifact the source can fill to a column the query emits: the "
            "account under 'actor_effective_username', the far-party IPv4 address under "
            "'action_remote_ip' (an IPv6 one under 'action_remote_ip_v6', which an alert from "
            "an IPv6 source was observed to fill), the host under "
            "'agent_hostname'. Which of them the source fills is in the dataset's modelling "
            "rule; given the caller's map of it, this message names them.")


def alert_mapping_declaration_problems(doc, modelled=None):
    """A47's DECLARATION half: whether the rule declares an alert-field mapping at all.

    `mapping_strategy: AUTO` (or none) never reads `alert_fields`, and CUSTOM with an empty
    `alert_fields`, or one whose every value is empty, declares a mapping and maps nothing. The
    rule's own file settles both, which is what lets a caller refuse this half while the
    coverage half stays a notice. `modelled` is read only to name, in the remedy, the alert
    columns the source can fill; it never decides whether this half fires.

    Both remedies POPULATE the map. Neither offers the other strategy: this half refuses AUTO
    and an empty CUSTOM alike, so a remedy pointing from one to the other sends the author into
    the second refusal (the first form of the CUSTOM message did exactly that).
    """
    problems = []
    strategy = str(doc.get("mapping_strategy") or "").strip().upper()
    mapped = alert_field_map(doc)

    if strategy != "CUSTOM":
        what = _populate_remedy(doc, modelled)
        problems.append(
            f"mapping_strategy is {strategy or 'absent'!r}, so alert_fields is never read and "
            "only the platform's own auto-map fills the alert. That map is IPv4-only and has no "
            "DNS, causality or agent-id entry, so those grouping artifacts can NEVER populate. "
            + (f"The {len(mapped)} entr(ies) in alert_fields are INERT under this strategy. "
               if mapped else "")
            + "Fix: mapping_strategy: CUSTOM, with alert_fields populated (the "
            "correlation-author bundle). " + what
        )
    elif not any(mapped.values()):
        # Keys with nothing behind them (`action_remote_ip: ""`) map nothing either.
        what = _populate_remedy(doc, modelled)
        problems.append(
            "mapping_strategy is CUSTOM and alert_fields "
            + ("is empty" if not mapped else f"names {sorted(mapped)} with no value behind any")
            + ", so the rule declares a mapping and maps nothing. Fix: populate it. " + what
            + " Dropping CUSTOM is no remedy: this same check refuses AUTO, whose auto-map is "
            "IPv4-only with no DNS, causality or agent-id entry."
        )
    return problems


def alert_mapping_coverage_problems(doc, modelled=None):
    """A47's COVERAGE half: what the declared mapping leaves out, or maps onto nothing.

    A mapped value the query does not emit; a Remote IP that can carry an IPv6 address; a
    grouping artifact the source can fill that the query does not emit or `alert_fields` does not
    map (USER and IP judged by the value the mapped column carries, the rest by path); a mapping
    onto a path the modelling rule only ever pads; an IPv4 address mapped, keyed, grouped on,
    tested for presence, listed or counted with no IPv6 twin the model fills; a partly mapped
    Cmd artifact. Everything but the first two needs `modelled`, and fillability is decided per
    dataset, which is why a caller may keep this half a notice.
    """
    problems = []
    mapped = alert_field_map(doc)
    q = doc.get("xql_query") or ""

    out = output_fields(q)
    # BOUNDED means the final row's names are known, a projection wildcard included. Until
    # 0.11.0 any `*` in the final `| fields` switched this off, so the shape the card prescribes,
    # a list ending `xdm.*`, was exactly the shape the emit check never read: a shipped rule with
    # one value renamed to a column the query never emits linted clean with the wildcard and drew
    # the notice without it (reported by the pack-building session, 2026-10-31). A wildcard
    # returns only names under its own prefix, so each value is judged on its own against it.
    # Where it stops: an `xdm.*` name under a wildcard still open over the source is taken as
    # returned, unless the caller's map covers every dataset read and assigns it to none.
    bounded = out is not None
    fl = column_flow(q)

    # A value the query does not emit. Pure A22: the projection decides what reaches the alert,
    # and a `comp` emits only its aggregate aliases and its `by` keys. Judged per value, and each
    # missing value carries its own reason.
    if bounded:
        for column, vals in sorted(mapped.items()):
            missing, why, unassigned, ruled = [], [], [], None
            for v in vals:
                found = _unemitted_reason(fl, out, v, q, modelled)
                if found is None:
                    continue
                reason, ruled_out = found
                missing.append(v)
                if reason:
                    why.append(f"{v!r}: {reason}")
                if ruled_out is not None:
                    unassigned.append(v)
                    ruled = ruled_out
            if missing:
                # The Fix is chosen per reason, as the clause is: for a path the map rules out,
                # naming it in `| fields` silences this check and still fills nothing.
                fixes = []
                mixed = 0 < len(unassigned) < len(missing)
                if len(unassigned) < len(missing):
                    rest = [v for v in missing if v not in unassigned]
                    fixes.append(
                        (f"for {rest}, " if mixed else "")
                        + "emit it: name it in the final `| fields`, and after a comp carry it "
                        "as an aggregate of its own, or as a `by` key only where it is "
                        "one-to-one with the group")
                if unassigned:
                    which = f"for {unassigned}, " if mixed else ""
                    fixes.append(
                        f"{which}map a path the modelling rule for {ruled} assigns (check the "
                        "spelling); naming this one in `| fields` does not fill it")
                problems.append(
                    f"alert_fields maps {column!r} to {missing}, which this query does not "
                    f"emit, so the column lands EMPTY. Emitted: {sorted(out)}"
                    + (f" ({'; '.join(why)})" if why else "")
                    + ". Fix: " + "; and ".join(fixes) + "."
                )

    # Remote IP is typed an IPv4 string, so a value that can carry an IPv6 address is noted on
    # the rule text alone, map or no map.
    problems += _ipv6_in_remote_ip(fl, mapped)

    # The conditional core. Only artifacts this source can actually fill are asked for.
    reads = {d for d in query_datasets(q) if (modelled or {}).get(d)}
    if reads:
        # FILLABLE, not merely assigned. A path padded with "" or null on every branch is in the
        # datamodel output and never holds a value: following a remedy that names it clears the
        # notice and leaves the artifact empty for good. Read per dataset, before the union,
        # because the union of two sets keeps no facts; iterating also accepts a mapping-shaped
        # entry. A path padded on one dataset read and filled on another stays fillable.
        assigned, padded = set(), set()
        for d in reads:
            fill = fillable(modelled[d])
            assigned |= fill
            padded |= {p for p in modelled[d] if p not in fill}
        padded -= assigned
        declared = {v for vals in mapped.values() for v in vals}
        for artifact, (column, paths) in sorted(GROUPING_ARTIFACTS.items()):
            available = [p for p in paths if p in assigned]
            if not available:
                continue                      # the source does not carry it: no obligation
            # USER and IP are judged by what the mapped column CARRIES, under its own key.
            # Where the model cannot read the query, the literal check below runs as it did.
            found = None
            if artifact == "USER":
                found = _user_artifact_findings(fl, bounded, mapped, available, assigned, reads)
            elif artifact == "IP":
                found = _ip_artifact_findings(fl, bounded, mapped, available, assigned, reads,
                                              modelled)
            if found is not None:
                problems += found
                continue
            if bounded and not any(_may_emit(fl, out, p) for p in available):
                problems.append(
                    f"the {artifact} grouping artifact is fillable from {available}, which the "
                    f"modelling rule for {sorted(reads)} assigns, but this query emits none of "
                    f"them. Fix: emit one and map it to {column!r} (A47)."
                )
            elif not any(p in declared for p in available):
                problems.append(
                    f"the {artifact} grouping artifact is fillable from {available} and nothing "
                    f"maps it. Fix: alert_fields {column!r} -> one of {available} (A47)."
                )

        # The mirror: a mapping onto a path every dataset read only ever pads. An IPv6 twin is
        # the usual case, mapped to follow the both-families law on a model that never fills
        # the IPv6 field: the law asks for the twin only where the model can fill it.
        for column, vals in sorted(mapped.items()):
            for v in vals:
                if v in padded:
                    six = (" The both-families law asks for an IPv6 twin only where the model "
                           "can fill the IPv6 field, and this one only pads it: drop the entry, "
                           "or model the IPv6 address first (a modelling-rule change, "
                           "cortex-platform-xdm-author's)." if IPV6_TYPED.match(v) else "")
                    problems.append(
                        f"alert_fields maps {column!r} to {v!r}, which the modelling rule for "
                        f"{sorted(reads)} assigns only the empty string or null, on every "
                        "branch, so the column lands EMPTY on every alert. The field exists in "
                        "the datamodel output, which is why nothing else reports it. Fix: map a "
                        f"field the source fills, or drop the entry.{six}"
                    )

        # Both address families: an IPv4 field mapped with no IPv6 twin the model can fill, and
        # the same gap in the suppression key, the group, a presence filter and an aggregate.
        problems += _both_ip_families(fl, mapped, assigned, reads)
        problems += _both_ip_families_in_query(fl, doc, assigned, reads)

        # Cmd is all-or-nothing and its third column is not confirmed, so this fires only once
        # the author has started mapping it. Never demanded from a standing start.
        cmd_mapped = [c for c in CMD_ARTIFACT if c in mapped and mapped[c]]
        if cmd_mapped:
            cmd_missing = [c for c, paths in sorted(CMD_ARTIFACT.items())
                           if c not in cmd_mapped and any(p in assigned for p in paths)]
            third = CMD_INITIATED_BY
            problems.append(
                (f"the Cmd artifact is partially mapped ({cmd_mapped}) and {cmd_missing} "
                 "are fillable and unmapped. " if cmd_missing else
                 f"the Cmd artifact is mapped ({cmd_mapped}). ")
                + "Cmd groups only when ALL of Initiator CMD, Initiator Path and Initiated By "
                "are mapped and non-empty, and the column for Initiated By is NOT CONFIRMED. "
                + ("" if mapped.get(third) else f"Map {third!r} beside the other two: ")
                + f"{third!r} landed on the issue with the other two (OBSERVED on one pack), "
                "so the key is recognised (REASONED), but whether it fills Initiated By, and so "
                "completes the artifact, has not been observed. Until it has, do not count this "
                "artifact as grouping (the correlation-author bundle)."
            )

    return problems


# --- THE SHAPE OF THE ALERTS A RULE RAISES -------------------------------------------------------
#
# Five notices, and never a refusal: whether one finding alerts again while its records are still
# in the window, whether a counting rule's mute outlasts its window, whether a suppression key can
# match twice at all, whether a rule's whole selection is a KIND of record, and whether a rule
# over a snapshot reports a standing condition. Each is a question the file raises and only the
# author can answer.
#
# They travel through `shape_notices` and never through `suppression_notices`. That function's
# notices are refused by a caller that passes it no notice list, which is a deliberate fallback
# there, and these must not inherit it.
#
# THE SCHEDULE IS READ EXACTLY HERE, and deliberately not by the lower bound a release gate's
# window check may use. Such a gate under-estimates the cron period because under-estimating
# it can only hide a finding there; here an under-estimated period would INVENT a re-alert (a weekly
# schedule read as daily), so the firing instants are enumerated instead. The A41 rollup exemption
# keeps its own narrower reader (`suppression_expires_before_next_run`), because an exemption must
# fail closed on any schedule it cannot read, and a notice need not. Three readings of one cron in
# one module, each stated with the direction it is safe in.

_PLATFORM_DURATION = re.compile(r"^\s*(\d+)\s+(minutes|hours|days)\s*$")
_PLATFORM_DURATION_SECONDS = {"minutes": 60, "hours": 3600, "days": 86400}
_DAY = 86400


def _shape_seconds(value):
    """Seconds in a duration written in the platform's plural form, or None for anything else."""
    m = _PLATFORM_DURATION.match(str(value or ""))
    return int(m.group(1)) * _PLATFORM_DURATION_SECONDS[m.group(2)] if m else None


def _cron_field(spec, lo, hi):
    out = set()
    for part in spec.split(","):
        m = re.fullmatch(r"(\*|\d+(?:-\d+)?)(?:/(\d+))?", part)
        if not m:
            return None
        base, step = m.group(1), int(m.group(2) or 1)
        if step < 1:
            return None
        if base == "*":
            a, b = lo, hi
        elif "-" in base:
            a, b = map(int, base.split("-"))
        else:
            a = b = int(base)
            if m.group(2):
                b = hi
        if a < lo or b > hi or a > b:
            return None
        out |= set(range(a, b + 1, step))
    return out


def cron_firings(expr, days=15):
    """The EXACT firing instants of a five-field crontab, in seconds from a Monday midnight, over
    `days` days; None for anything this cannot read.

    Day of month and month must be `*`: a schedule that sets either fires on dates this does not
    enumerate. Minute, hour and day of week take `*`, a number, a range, a list and a step.
    """
    f = str(expr or "").split()
    if len(f) != 5 or f[2] != "*" or f[3] != "*":
        return None
    minutes, hours, weekdays = _cron_field(f[0], 0, 59), _cron_field(f[1], 0, 23), \
        _cron_field(f[4], 0, 7)
    if minutes is None or hours is None or weekdays is None:
        return None
    weekdays = {d % 7 for d in weekdays}
    out = []
    for day in range(days):
        if (day + 1) % 7 in weekdays:              # day 0 is a Monday, cron weekday 1
            out += [day * _DAY + h * 3600 + m * 60 for h in sorted(hours) for m in sorted(minutes)]
    return out


def _min_cron_gap(firings):
    gaps = [b - a for a, b in zip(firings, firings[1:])]
    return min(gaps) if gaps else None


_AGE_UNITS_MS = {"millisecond": 1, "milliseconds": 1, "millis": 1, "second": 1000,
                 "seconds": 1000, "minute": 60000, "minutes": 60000, "hour": 3600000,
                 "hours": 3600000, "day": 86400000, "days": 86400000}


def _age_unit(expr):
    """(unit in milliseconds, whether it TRUNCATES) for an expression measuring how long ago
    something was, or (None, False).

    Two forms: `timestamp_diff(current_time(), <t>, "<UNIT>")` and
    `subtract(to_epoch(current_time(), "<U>"), to_epoch(<t>, "<U>"))` with one unit both sides.
    `timestamp_diff` TRUNCATES to whole units: 2 hours 28 minutes in "HOUR" is 2 (OBSERVED by
    the pack-building session, 2026-11-08). The subtraction is exact to its own unit.
    """
    t = _unwrap_parens(expr)
    m = re.fullmatch(r'timestamp_diff\(\s*current_time\(\)\s*,\s*[^,()]+\s*,\s*"(\w+)"\s*\)', t,
                     re.I)
    if m:
        unit = _AGE_UNITS_MS.get(m.group(1).lower())
        return (unit, True) if unit else (None, False)
    m = re.fullmatch(r'subtract\(\s*to_epoch\(\s*current_time\(\)\s*(?:,\s*"(\w+)"\s*)?\)\s*,'
                     r'\s*to_epoch\(\s*[^,()]+\s*(?:,\s*"(\w+)"\s*)?\)\s*\)', t, re.I)
    if m and (m.group(1) or "seconds").lower() == (m.group(2) or "seconds").lower():
        unit = _AGE_UNITS_MS.get((m.group(1) or "seconds").lower())
        return (unit, False) if unit else (None, False)
    return (None, False)


def _self_expiring_ms(fl):
    """How old, in milliseconds, a subject may be before a top-level filter drops it, or None.

    A conjunct `<age> < N` (or `<=`), where the age is an alias an alter built from the current
    time or the expression itself: a finding then cannot be raised again once its subject is older
    than that, so a mute at least that long cannot lapse onto it.

    `< N` keeps a subject younger than N units in either form. `<= N` on a TRUNCATING age keeps
    it until just under N + 1 units, since every age from N units up to N + 1 reads N: an age
    gate written `<= 6` in "HOUR" lives 7 hours, not 6. Read as 6 it silenced INFO-CORR-REALERT
    on a 6 hour mute that the subject outlives by an hour.
    """
    ages = {}
    for step in fl.steps:
        if step.stage.cmd == "alter":
            for target, rhs in parse_alter(step.stage.args)[0]:
                unit, truncates = _age_unit(rhs)
                if unit:
                    ages[target.lower()] = (unit, truncates)
    best = None
    for step in fl.steps:
        if step.stage.cmd != "filter":
            continue
        for conj in _conjuncts(step.stage.args) or []:
            m = re.fullmatch(r"\s*(.+?)\s*(<=|<)\s*(\d+)\s*", _unwrap_parens(conj), re.S)
            if not m:
                continue
            lhs = _unwrap_parens(m.group(1))
            unit, truncates = ages.get(lhs.lower()) or _age_unit(lhs)
            if unit:
                n = int(m.group(3)) + (1 if truncates and m.group(2) == "<=" else 0)
                life = n * unit
                best = life if best is None else min(best, life)
    return best


def realert_notices(doc):
    """INFO-CORR-REALERT: a later run still holding the records that raised a finding raises it
    again, because the mute lapses before the search window has moved past them.

    Overlap is never the defect -- it is what turns a threshold into a sliding window and catches
    a burst across a run boundary -- and the rule only owes a mute that outlasts it. Computed from
    `search_window`, `crontab` and `suppression_duration` with the schedule's exact firings: a
    finding raised at one run arms the mute; any later run inside the window and past the mute
    raises it again and re-arms it. A run landing on the very instant the mute lapses turns on
    query latency, and is reported as the edge.

    Silent for a rule that is not scheduled, a schedule or duration this cannot read, a query the
    column-flow model abstains on, an inert rollup (whose re-report is the intent), and a rule
    whose age filter retires the subject before the mute lapses, in either form: an alias built
    from the current time, or the expression written inline.
    """
    if str(doc.get("execution_mode") or "SCHEDULED").upper() != "SCHEDULED":
        return []
    window = _shape_seconds(doc.get("search_window"))
    mute = _shape_seconds(doc.get("suppression_duration")) if doc.get("suppression_enabled") else 0
    fires = cron_firings(doc.get("crontab"))
    if window is None or mute is None or not fires or mute >= window:
        return []
    fl = column_flow(doc.get("xql_query") or "")
    if fl.error:
        return []                                 # the age filter cannot be read: abstain
    life = _self_expiring_ms(fl)
    if life is not None and life <= mute * 1000:
        return []
    if _a41_rollup_is_inert(doc):
        return []

    def extras(i, strict):
        t0 = fires[i]
        n, until = 0, t0 + mute
        for t1 in fires[i + 1:]:
            if t1 >= t0 + window:
                break
            if t1 > until if strict else t1 >= until:
                n, until = n + 1, t1 + mute
        return n

    week = [i for i, t in enumerate(fires) if t < 7 * _DAY]
    certain = max(extras(i, True) for i in week)
    edge = max(extras(i, False) for i in week)
    if not certain and not edge:
        return []
    sw, sd, cron = (doc.get("search_window"), doc.get("suppression_duration"),
                    doc.get("crontab"))
    what = (f"suppression_duration {sd!r} is shorter than search_window {sw!r} on crontab "
            f"{cron!r}, so a later run")
    if not mute:
        lead = (f"INFO-CORR-REALERT: suppression is off and search_window {sw!r} is longer than "
                f"the gap between runs on crontab {cron!r}, so every later run still holding the "
                "records that raised a finding raises it again: up to "
                f"{certain} extra alert(s) per finding.")
    elif certain:
        lead = (f"INFO-CORR-REALERT: {what} still holding the records that raised a finding "
                f"raises it again once the mute lapses: up to {certain} extra alert(s) per "
                "finding.")
    else:
        lead = (f"INFO-CORR-REALERT: {what} lands on the very instant the mute lapses while its "
                "window still holds the records that raised a finding: whether it raises the "
                "finding again turns on query latency.")
    fix = (" Overlap itself is correct and required -- it is what catches a burst across a run "
           f"boundary -- but the mute has to outlast it. Fix: a suppression_duration of at least "
           f"{sw!r} (references/suppression.md, \"Duration follows the key's specificity\").")
    if window > _DAY:
        fix += (" That value is above a day, and a suppression_duration above 24 hours is not "
                "established to install: the pack-building session observed 168 hours refused "
                "with 101704 on its own tenants, where 24 hours installs, although packs carrying "
                "168 hours install elsewhere; nothing between was tried (OBSERVED). So where the "
                "mute cannot outlast the window, bring the window to a "
                "day or less on a schedule shorter than a day with the mute at least the window, "
                "or keep the window and state the repeat in the rule's provenance.")
    return [lead + fix]


#: The aggregates that make a rollup one that COUNTS what it folds.
_COUNTING_AGGREGATES = frozenset({"count", "count_distinct", "approx_count"})


def mute_over_window_notices(doc):
    """INFO-CORR-MUTE-OVER-WINDOW: a counting rollup whose mute is LONGER than its search window.

    The ceiling `realert_notices` never reads. A tuple short one dimension because the rule
    COUNTS it takes a duration never longer than `search_window` (references/suppression.md,
    "Duration follows the key's specificity"): once a finding's records have left the window, the
    same activity for the same key again is a separate finding, and a mute outlasting the window
    silences it. `realert_notices` returns before reading anything when the mute is at least the
    window, so a counting rule carrying a 24 hour mute on a 1 to 6 hour window linted clean
    (reported by the pack-building session, 2026-11-06, on a shipped pack).

    Silent at EQUAL, which the owner ruled on 2026-11-06 is a counting rule's duration. Silent for
    an inert rollup (whose duration is chosen to neutralise the key), for a key made only of
    unique identifiers (any duration suits one), and for a rule that is not scheduled, has
    suppression off, or carries a schedule, window or duration this cannot read.

    NOT silent under an age filter, unlike `realert_notices`, and that departs from the 2026-11-06
    reply's L3 wording, which promised the silence. In this notice's range the mute outlasts the
    window, and an age taken from `min(_time)` -- `first_seen`, the shape every shipped gate uses
    -- is bounded by the window: once a subject's rows leave it, the subject reads as new again,
    so the gate cannot make it one finding and the long mute hides that later one (REASONED). An
    age read from an attribute outside the window, a creation time say, could retire a subject
    for good, but the text does not tell the two anchors apart, so the notice stays and the
    author answers it. The owner's age-gated exception (a 48 hour window, a 24 hour mute and a
    6 hour gate) has its mute under its window and never reaches this notice.
    """
    if str(doc.get("execution_mode") or "SCHEDULED").upper() != "SCHEDULED":
        return []
    if not doc.get("suppression_enabled"):
        return []
    window = _shape_seconds(doc.get("search_window"))
    mute = _shape_seconds(doc.get("suppression_duration"))
    if window is None or mute is None or mute <= window or not cron_firings(doc.get("crontab")):
        return []
    q = doc.get("xql_query") or ""
    fl = column_flow(q)
    if fl.error or not fl.comps:
        return []
    if not any(func in _COUNTING_AGGREGATES
               for c in fl.comps for func, _, _ in c.stage.detail.get("aggs", [])):
        return []
    if _a41_rollup_is_inert(doc):
        return []
    key = [k for k in (_suppression_key(doc) or []) if k.strip()]
    if key and all(_is_unique_identifier(k.strip(), q) for k in key):
        return []
    sw, sd = doc.get("search_window"), doc.get("suppression_duration")
    return [
        f"INFO-CORR-MUTE-OVER-WINDOW: suppression_duration {sd!r} is longer than search_window "
        f"{sw!r} on a rule that counts what it folds, so once a finding's records have left the "
        "window, the same activity for the same key again -- a separate finding -- is muted "
        "until the duration lapses. A key short one dimension because the rule counts it takes "
        "a duration never longer than the window (references/suppression.md, \"Duration follows "
        "the key's specificity\"), and the owner ruled on 2026-11-06 that a counting rule's "
        f"duration EQUALS its window. Fix: suppression_duration {sw!r}, or state in the rule's "
        "provenance why the mute outlasts the window."
        + (" That value is above a day, and a suppression_duration above 24 hours is not "
           "established to install (references/suppression.md, \"Above a day, the mute is not "
           "the lever\"): there the window or the schedule is the lever, a window of a day or "
           "less on a schedule shorter than a day."
           if window > _DAY else "")
    ]


#: Aggregates whose value moves when a record LEAVES the search window, with no new evidence.
_WINDOW_AGGREGATES = frozenset({
    "count", "count_distinct", "sum", "avg", "min", "median", "var", "variance", "stddev",
    "stddev_sample", "stddev_population", "approx_count", "approx_quantiles", "approx_top",
    "values", "list", "earliest", "first", "first_value", "any"})
#: The newest record leaves a sliding window last, so these move only on a NEW record: new
#: evidence. `max` only over time; `latest` and `last` over anything, because the value they
#: return is the newest record's (the documentation: the chronologically latest value) -- for a
#: field set on every record. `earliest()` returns the earliest NON-NULL value (OBSERVED by the
#: pack-building session, 2026-11-05); that `latest()` skips nulls the same way, and so returns
#: an older record's value where the newest left the field null, is REASONED and untested.
_ADVANCING_ANY = frozenset({"latest", "last", "last_value"})
_PROSE_LEAF = re.compile(r"(?:^|[._])(?:description|message|summary|text)$", re.I)
_KEY_MOVES = re.compile(
    r"\b(?:advanc\w*|moves?|moving|changes?|changing|volatile|again|re-?alert\w*|raises?|"
    r"band\w*|leaves?|leaving)\b", re.I)


def _expression_names(expr):
    """Bare names an expression reads: no function names, operators, literals or symbols."""
    toks = tokens(expr)
    out = []
    for i, (k, t) in enumerate(toks):
        if k != "ident" or t.lower() in _OPERATOR_WORDS or t.lower() in _LITERAL_WORDS:
            continue
        if t.upper().startswith(("XDM_CONST.", "ENUM.")) or t.startswith("@"):
            continue
        if i + 1 < len(toks) and toks[i + 1] == ("punct", "("):
            continue
        out.append(t)
    return out


def _volatile_columns(fl):
    """name (lower) -> why, for every column of the final top-level row whose value can change
    between runs with no new evidence; None when the query cannot be read that far.

    Walked over the top-level stages. A comp keeps a `by` key's volatility and classes each alias
    by its aggregate; an alter passes it to a target built from a volatile name or the clock, and
    clears it on a target that is not; a projection carries it through a rename.
    """
    if fl.error or fl.subflows:
        return None
    vol, times = {}, set()
    for step in fl.steps:
        cmd, st = step.stage.cmd, step.stage
        if cmd == "comp":
            new = {k.lower(): vol[k.lower()] for k in st.detail.get("keys", [])
                   if k.lower() in vol}
            for func, expr, alias in st.detail.get("aggs", []):
                if alias is None or func is None:
                    continue
                inner = _top_call(expr)[1] or [""]
                arg = _unwrap_parens(inner[0])
                if func in _ADVANCING_ANY:
                    continue
                if func == "max" and (arg.lower() == "_time" or arg.lower() in times):
                    continue
                if func in _WINDOW_AGGREGATES or func == "max":
                    new[alias.lower()] = f"`{func}({arg})`, a window aggregate"
            vol, times = new, set()
        elif cmd == "alter":
            before = dict(vol)
            for target, rhs in parse_alter(st.args)[0]:
                low = target.lower()
                fn, args = _top_call(rhs)
                branches = (args[1::2] + ([args[-1]] if len(args) % 2 else [])
                            if fn == "if" and args else [rhs])
                if all(_unwrap_parens(b).lower() in ("_time", "null") for b in branches) and \
                        any(_unwrap_parens(b).lower() == "_time" for b in branches):
                    times.add(low)
                if re.search(r"\bcurrent_time\s*\(", rhs, re.I):
                    vol[low] = f"`{target}`, which reads the clock"
                    continue
                src = next((n for n in _expression_names(rhs) if n.lower() in before), None)
                if src is not None:
                    vol[low] = f"`{target}`, built from {src}: {before[src.lower()]}"
                else:
                    vol.pop(low, None)
        elif cmd == "fields":
            names = st.detail.get("names", [])
            if not st.detail.get("exclude"):
                vol = {dst.lower(): vol[src.lower()] for src, dst in names if src.lower() in vol}
        elif cmd == "arrayexpand":
            # One row per member: each row's value is one member, which a record leaving the
            # window removes with its row rather than changes.
            m = re.match(rf"\s*({_IDENT})", st.args)
            if m:
                vol.pop(_ident(m.group(1)).lower(), None)
        elif cmd in ("windowcomp", "call", "transaction", "top"):
            return None
    return vol


def _key_move_stated(field, fl, comments, moving=True):
    """A statement about suppression, on one comment line or in one labelled provenance field,
    that names `field` (or a name it is built from) and, where `moving`, says the key moves.

    About SUPPRESSION, and not merely about a key: in a pack whose subject is API keys, "a new key
    alerts on its own" names the credential, and read as a statement about the suppression key it
    cleared a notice it never addressed."""
    names = {field.lower()}
    for step in fl.steps if not fl.error else []:
        if step.stage.cmd == "alter":
            for target, rhs in parse_alter(step.stage.args)[0]:
                if target.lower() == field.lower():
                    names |= {n.lower() for n in _expression_names(rhs)}
    names = {n for n in names if len(n) > 3}
    texts = [f"{lab}: {val}" for lab, val in provenance_fields(comments)]
    texts += [re.sub(r"^\s*//\s?", "", l) for l in comments.splitlines()]
    for t in texts:
        if not re.search(r"suppress", t, re.I) or (moving and not _KEY_MOVES.search(t)):
            continue
        if any(re.search(rf"(?<![\w.]){re.escape(n)}(?![\w])", t, re.I) for n in names):
            return True
    return False


def volatile_key_notices(doc, modelled=None):
    """INFO-CORR-VOLATILE-KEY: a suppression key field whose value can change between runs with
    no new evidence, so one ongoing finding presents a new key and alerts again.

    The opposite failure from A41's. A41 asks whether a key is too COARSE, and a key passes it on
    its entity field whatever else the key carries; a field too FINE to match twice defeats the
    mute the other way, loudly, while the rule reads as throttled. Volatile means: a window
    aggregate (it moves when a record leaves the window as well as when one arrives, `max` over
    anything but time included), the clock, or a column built from either; and free text the
    model writes, as fine as whatever goes into it. `max` over time, `latest` and `last` move only
    on a new record, which is new evidence, and are not volatile.

    Cleared by one statement about suppression that names the field, or a name it is built from,
    and says the key moves: a key that is MEANT to advance -- a new member or a worse band alerts
    again -- is a design, and saying so is all this asks. Free text is also cleared where the
    caller's map shows the field's vocabulary closed on every dataset read: a fixed string per
    class is a signature, and a signature belongs in the key. Silent where the mute cannot span two
    runs, because then every run alerts whatever the key holds.
    """
    key = _suppression_key(doc)
    if not key:
        return []
    mute = _shape_seconds(doc.get("suppression_duration"))
    gap = _min_cron_gap(cron_firings(doc.get("crontab")) or [])
    if mute is not None and gap is not None and mute < gap:
        return []
    q = doc.get("xql_query") or ""
    fl = column_flow(q)
    vol = _volatile_columns(fl)
    if vol is None:
        return []
    comments = "\n".join(l for l in q.splitlines() if l.strip().startswith("//"))
    reads = [d for d in fl.datasets if (modelled or {}).get(d)]
    out = []
    for f in key:
        why = vol.get(f.lower())
        prose = False
        if why is None:
            col = fl.final.lookup(f)
            built = col is not None and col.origin not in ("source", "by", "projected")
            if built or not _PROSE_LEAF.search(f):
                continue
            assigning = [d for d in reads if _assigned_as(modelled[d], f)]
            if assigning and all(closed_values(modelled[d], _assigned_as(modelled[d], f))
                                 is not None for d in assigning):
                continue                          # a fixed string per class: a signature
            prose = True
        if _key_move_stated(f, fl, comments, moving=not prose):
            continue
        if prose:
            out.append(
                f"INFO-CORR-VOLATILE-KEY: suppression key field {f!r} is free text, as fine as "
                "whatever the model writes into it: a text built per record from changing values "
                "never matches twice, so the rule alerts once per record while reading as "
                "throttled. If it carries a fixed signature per class, it belongs in the key: say "
                f"so in one statement about suppression naming {f!r}. Otherwise drop it from "
                "suppression_fields and key on the entity.")
            continue
        out.append(
            f"INFO-CORR-VOLATILE-KEY: suppression key field {f!r} is {why}, a value that can "
            "change between runs with no new evidence: a window aggregate moves when a record "
            "LEAVES the search window as well as when one arrives, and the clock moves every run. "
            "One ongoing finding then presents a new key on a later run and alerts again while "
            "the rule reads as throttled. If the key is MEANT to move -- a new member or a worse "
            "band should alert again -- say so in one statement about suppression that names "
            f"{f!r} and says it moves, a record leaving the window included. If not, key on the "
            "entity and carry the measure in the alert text.")
    return out


#: Columns that name a KIND of event or object rather than a condition. Deliberately absent: the
#: vendor's own event name (`xdm.event.original_event_type`), which is usually one specific act,
#: and the `xdm.alert.*` family, where each record is already a vendor's decision. Whether
#: `xdm.event.type` names a kind depends on the model: one that copies the vendor's event name
#: into it makes a per-event selection look like a class, and this cannot see that.
CLASS_COLUMNS = frozenset({
    "xdm.event.type", "xdm.event.tags", "xdm.event.operation", "xdm.event.operation_sub_type",
    "xdm.target.resource.type", "xdm.observer.action", "xdm.target.host.device_category"})


def _selection_columns(fl):
    """(columns, any filter): the columns the top-level filters select on, an existence guard
    (`x != null`, `x != ""`) dropped and an alter alias resolved to the `xdm.*` paths it is built
    from. A name inside a function call counts as the column it is (`arrayindex(x, 0)` selects on
    `x`); the function's own name does not."""
    cols, any_filter = set(), False
    for step in fl.steps:
        if step.stage.cmd != "filter":
            continue
        any_filter = True
        toks = tokens(step.stage.args)
        guard = set()
        for i in range(len(toks) - 2):
            k, t = toks[i]
            nxt = toks[i + 2]
            if k == "ident" and toks[i + 1] == ("op", "!=") and (
                    nxt == ("str", '""') or (nxt[0] == "ident" and nxt[1].lower() == "null")):
                guard.add(i)
        names = []
        for i, (k, t) in enumerate(toks):
            if i in guard or k != "ident":
                continue
            if t.lower() in _OPERATOR_WORDS or t.lower() in _LITERAL_WORDS:
                continue
            if t.upper().startswith(("XDM_CONST.", "ENUM.")) or t.startswith("@"):
                continue
            if i + 1 < len(toks) and toks[i + 1] == ("punct", "("):
                continue
            names.append(t)
        for n in names:
            col = step.before.lookup(n)
            if col is not None and col.origin not in ("source", "by", "projected", "system"):
                paths = {p for p in col.lineage if p.lower().startswith("xdm.")}
                cols |= {p.lower() for p in paths} or {n.lower()}
            else:
                cols.add(n.lower())
    return cols, any_filter


def class_only_notices(doc):
    """INFO-CORR-CLASS-ONLY: no comp, and the rule's whole selection is one column that names a
    KIND of record, or there is no filter at all.

    Such a rule raises one alert per record of that kind, so its alert volume is that kind's
    traffic. That is right only when the selection is rare by construction, its population is
    bounded by human decisions rather than traffic, and each record needs its own follow-up;
    otherwise the rule should aggregate to the thing that receives one answer. Selectivity is
    a fact about the data, so this is a notice. A verb and an object type together are an event,
    not a kind, and are left alone, as are a join or union and a query the model abstains on.
    """
    fl = column_flow(doc.get("xql_query") or "")
    if fl.error or fl.comps or fl.subflows or not fl.steps:
        return []
    if any(s.stage.cmd in ("call", "transaction", "top", "windowcomp") for s in fl.steps):
        return []
    cols, any_filter = _selection_columns(fl)
    if any_filter and not (len(cols) == 1 and cols <= CLASS_COLUMNS):
        return []
    if any_filter:
        what = (f"the rule's whole selection is {sorted(cols)[0]}, which names a KIND of event or "
                "object rather than a condition. It raises one alert per record of that kind, so "
                "its alert volume is that kind's traffic")
    else:
        what = ("it has no filter at all. It raises one alert per record it reads, so its alert "
                "volume is the dataset's traffic")
    return [
        f"INFO-CORR-CLASS-ONLY: no comp, and {what}. One alert per record is right only when the "
        "selection is rare by construction, the population is bounded by human decisions, and "
        "each record needs its own follow-up; otherwise aggregate to the thing that receives one "
        "answer -- the actor, the owner, the asset someone has to touch. A static read cannot "
        "see how selective a value is, which is why this is a notice."
    ]


_TIME_QUANTITY = re.compile(r"current_time\s*\(|timestamp_diff\s*\(|to_epoch\s*\(\s*_time"
                            r"|(?<![\w.])_time\s*(?:<=|>=|<|>)|(?:<=|>=|<|>)\s*_time(?![\w])",
                            re.I)


def _posture_declared(comments):
    return any(re.fullmatch(r"shape", lab.strip(), re.I) and re.match(r"\s*posture\b", val, re.I)
               for lab, val in provenance_fields(comments))


def standing_condition_notices(doc, snapshots=None):
    """INFO-CORR-STANDING-CONDITION: a rule reading only snapshot datasets, with no comp and
    nothing that turns state into an event.

    On a snapshot dataset the same object returns on every collection, so such a rule reports a
    STANDING CONDITION: it raises the same object again on the first run after each suppression
    lapse, for as long as the condition holds. That can be the intent -- a reminder of an unfixed
    misconfiguration -- or a report nobody reads, and the file cannot say which; a provenance
    field `Shape: POSTURE` says it is the intent, and clears this.

    `snapshots` is the caller's: each dataset a SNAPSHOT collector writes, mapped to the
    (`xdm.*` path, literal) pairs its modelling rule assigns only while an object is new. Those are
    facts about the pack's files. None means the caller supplied none, which is UNKNOWN, and
    nothing is reported. What turns state into an event: a comp (a transition such as
    `count_distinct(<state>) > 1` by object), a filter on a time quantity or an alias built from
    one, or a filter on a literal the model assigns only while the object is new -- a freshness
    gate that lives in the MODEL, not the correlation.
    """
    if snapshots is None:
        return []
    q = doc.get("xql_query") or ""
    fl = column_flow(q)
    if fl.error or fl.comps or fl.subflows or not fl.datasets:
        return []
    snaps = {str(k): v for k, v in snapshots.items()}
    if not all(d in snaps for d in fl.datasets):
        return []
    comments = "\n".join(l for l in q.splitlines() if l.strip().startswith("//"))
    if _posture_declared(comments):
        return []
    timed = set()
    for step in fl.steps:
        if step.stage.cmd == "alter":
            for target, rhs in parse_alter(step.stage.args)[0]:
                if _TIME_QUANTITY.search(rhs) or any(n.lower() in timed
                                                     for n in _expression_names(rhs)):
                    timed.add(target.lower())
    gated = set()
    for d in fl.datasets:
        for pair in snaps[d] or ():
            try:
                path, literal = pair
            except (TypeError, ValueError):
                continue
            gated.add((str(path).lower(), str(literal).casefold()))
    for step in fl.steps:
        if step.stage.cmd != "filter":
            continue
        args = step.stage.args
        if _TIME_QUANTITY.search(args) or any(n.lower() in timed for n in _expression_names(args)):
            return []
        toks = tokens(args)
        for i, (k, t) in enumerate(toks[:-2]):
            if k != "ident" or not t.lower().startswith("xdm."):
                continue
            if toks[i + 1] in (("op", "="), ("op", "==")):
                selected = [toks[i + 2]]
            elif toks[i + 1][0] == "ident" and toks[i + 1][1].lower() == "in":
                end = next((j for j in range(i + 2, len(toks)) if toks[j] == ("punct", ")")),
                           len(toks))
                selected = toks[i + 2:end]
            else:
                continue
            if any(lk == "str" and (t.lower(), lt[1:-1].casefold()) in gated
                   for lk, lt in selected):
                return []
    mute, cron = doc.get("suppression_duration"), doc.get("crontab")
    if str(doc.get("execution_mode") or "SCHEDULED").upper() != "SCHEDULED":
        # No run and no cron: a rule that is not scheduled evaluates records as they arrive.
        cadence = (f"each time a record is ingested after a suppression lapse "
                   f"(suppression_duration {mute!r})" if doc.get("suppression_enabled")
                   else "each time a record is ingested")
    else:
        cadence = (f"on the first run after each suppression lapse (suppression_duration "
                   f"{mute!r}, crontab {cron!r})" if doc.get("suppression_enabled")
                   else "on every run")
    return [
        f"INFO-CORR-STANDING-CONDITION: this rule reads only the snapshot dataset(s) "
        f"{sorted(fl.datasets)}, has no comp, and nothing in it or in the modelling rule turns "
        "state into an event: no filter on the object's age or on a transition, and no value the "
        "model assigns only while an object is new. So it reports a STANDING CONDITION: the same "
        f"object raises again {cadence}, for as long as the condition holds. That can be the "
        "intent -- a reminder of an unfixed misconfiguration -- or a report nobody reads. If it "
        "is the intent, say so with `Shape: POSTURE` in the provenance; if an event was meant, "
        "gate on the object's age or on a transition."
    ]


# --- REAL TIME -----------------------------------------------------------------------------------
#
# The vendor documentation's limits for a real-time correlation, read 2026-10-23 on the page
# "Create a correlation rule" (cortex-docs, Cortex XSIAM, detection rules). They are the
# DOCUMENTED list, not a tested one: whether the function list is exhaustive is not known, and no
# real-time rule in the pack-building session's estate has installed, so a breach is a WARNING
# for good, never a refusal.

#: The only stages a real-time rule supports, `config` only as `config case_sensitive`.
REALTIME_STAGES = frozenset({"dataset", "datamodel", "filter", "alter", "fields", "config"})
#: The functions the documentation names as unsupported in real time.
REALTIME_UNSUPPORTED_FUNCTIONS = ("json_extract_scalar_array", "parse_epoch", "time_frame_end")


def realtime_shape_warnings(doc):
    """WARN-CORR-REALTIME-SHAPE: a rule with `execution_mode: REAL_TIME` that the vendor
    documentation says real time does not support -- a stage outside the documented list, no
    `filter` stage, one of the three documented unsupported functions -- or that carries a
    `crontab` or `search_window` that is not null, settings the documentation applies only to a
    scheduled rule and that every upstream real-time rule sets null.

    Silent on any other mode. Reads the comment-stripped text stage by stage, so a stage word in
    a comment or a function name in a string literal is never read; a join or union is reported
    as the stage it is, and its subquery is not walked.
    """
    if str(doc.get("execution_mode") or "").strip().upper() != "REAL_TIME":
        return []
    q = doc.get("xql_query") or ""
    text = strip_comments(q)
    found = []
    try:
        stages = parse_pipeline(text).stages
    except Exception:                                        # noqa: BLE001 -- abstain, not raise
        stages = None
    if stages is not None:
        outside = []
        for st in stages:
            if st.cmd == "?":
                continue
            if st.cmd not in REALTIME_STAGES or (
                    st.cmd == "config" and not re.match(r"\s*case_sensitive\b", st.args, re.I)):
                word = st.cmd
                if st.cmd == "config" and st.args.split():
                    word = f"config {st.args.split()[0]}"
                if word not in outside:
                    outside.append(word)
        if outside:
            found.append(f"the stage(s) {outside}, outside the documented list")
        if stages and not any(st.cmd == "filter" for st in stages):
            found.append("no `filter` stage, which the documentation makes mandatory")
    toks = tokens(text)
    used = sorted({t.lower() for i, (k, t) in enumerate(toks[:-1])
                   if k == "ident" and t.lower() in REALTIME_UNSUPPORTED_FUNCTIONS
                   and toks[i + 1] == ("punct", "(")})
    if used:
        found.append(f"the function(s) {used}, which the documentation says real time does not "
                     "support")
    timed = [k for k in ("crontab", "search_window") if doc.get(k) is not None]
    if timed:
        found.append(f"{' and '.join(f'{k} {doc.get(k)!r}' for k in timed)}, where every "
                     "upstream real-time rule carries null: the schedule settings belong to a "
                     "scheduled rule only")
    if not found:
        return []
    return [
        f"WARN-CORR-REALTIME-SHAPE: execution_mode is REAL_TIME, and the rule carries "
        f"{'; '.join(found)}. The vendor documentation (\"Create a correlation rule\", read "
        "2026-10-23) says a real-time rule supports only the stages dataset, datamodel, filter, "
        "alter, fields and config case_sensitive, must include a filter, and does not support "
        "json_extract_scalar_array, parse_epoch or time_frame_end. That is the DOCUMENTED list, "
        "not a tested one: whether its function list is exhaustive is not known, and the only "
        "real-time shape known to install, the one Palo Alto ships upstream, is datamodel, "
        "filter and fields. Fix: bring the rule "
        "inside the list, with `crontab: null` and `search_window: null` kept as keys, or run it "
        "SCHEDULED (references/archetypes.md, \"A mirror re-raises each vendor alert, and runs "
        "in REAL TIME\")."
    ]


def correlation_warnings(doc, modelled=None):
    """Every WARNING-severity finding about one correlation, as sentences.

    Worse than a notice and short of a refusal: a construct that runs, and that the evidence
    says is probably wrong, or that the correlation editor is reported to mark. A caller routes
    these at warning severity, never folds them into a refusal, and never into an exit status.
    `modelled` is the caller's modelled map, on the contract above; checks that need it degrade
    to what the rule text alone settles when it is None.

    The suppression check's CONTAINER warning predates this entry point and still travels
    through `suppression_notices`' own warnings channel.

    Today: the alert text (a substitution the row may not hold, a prefix collision, an array in
    the description, a null alternative, a condition stated on a column instead of its value),
    the in-place read the correlation editor once marked, a suppression key string separated
    by commas or left beside suppression that is off, a key that is neither a list nor a
    string, a real-time rule outside the documented real-time limits, a category column given a
    literal outside the closed category enum, one address mapped to both sides of the alert, and
    a Decision values block a prompt's reader would misread.
    """
    if not isinstance(doc, dict):
        return []
    warnings = []
    warnings += suppression_form_warnings(doc)
    warnings += alert_template_warnings(doc)
    warnings += alert_text_warnings(doc)
    warnings += decision_values_warnings(doc)
    warnings += editor_warnings(doc)
    warnings += realtime_shape_warnings(doc)
    warnings += category_enum_warnings(doc)
    warnings += address_both_sides_warnings(doc)
    return warnings


def shape_notices(doc, modelled=None, snapshots=None):
    """Notices about the SHAPE of the alerts a correlation raises, as sentences.

    How often the same finding can alert again, whether a counting rule's mute outlasts its
    window, whether a key or a group can only ever name a class, and whether a rule over a
    snapshot dataset reports a standing condition rather than an event. Each is a question for
    the author, never a refusal.

    `modelled` is the caller's modelled map. `snapshots` maps each dataset a SNAPSHOT collector
    writes to the set of (`xdm.*` path, literal) pairs its modelling rule assigns only under a
    time condition; those are facts about the pack's files, so the caller supplies them. None
    means the caller supplied none, which is UNKNOWN, and nothing that needs them is reported:
    the same contract `modelled` has.
    """
    if not isinstance(doc, dict):
        return []
    notices = []
    notices += realert_notices(doc)
    notices += mute_over_window_notices(doc)
    notices += volatile_key_notices(doc, modelled)
    notices += class_only_notices(doc)
    notices += standing_condition_notices(doc, snapshots)
    return notices


# --- the command-line face -----------------------------------------------------------------
#
# A caller with one correlation file and no repository still wants an answer, so this reads a
# YAML document and reports. An importing caller does not use this path: it imports the
# predicates and supplies its own modelled map, because it has the pack files and this does not.


def _load(path):
    try:
        import yaml
    except ImportError:
        print("PyYAML is required to read a correlation file", file=sys.stderr)
        return None
    try:
        return yaml.safe_load(pathlib.Path(path).read_text(encoding="utf-8"))
    except Exception as e:                                   # noqa: BLE001 -- reported, not raised
        print(f"{path}: does not parse ({type(e).__name__}: {e})", file=sys.stderr)
        return None


def _load_modelled(path):
    """`modelled` from a JSON file (THE MODELLED MAP CONTRACT), or None after saying why."""
    try:
        obj = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
    except Exception as e:                                   # noqa: BLE001 -- reported, not raised
        print(f"{path}: the modelled map does not load ({type(e).__name__}: {e})",
              file=sys.stderr)
        return None
    if not isinstance(obj, dict):
        print(f"{path}: the modelled map must be a JSON object keyed by dataset", file=sys.stderr)
        return None
    return load_modelled_json(obj)


def main():
    # The VALUE after --format is consumed with the flag. The first version stripped only
    # tokens beginning with "--", so `json` survived as a positional and was opened as a file:
    # every `--format json` run died with "json: does not parse (FileNotFoundError)" and
    # returned 2 before the JSON branch below could ever execute. A documented flag that
    # cannot reach its own code path is worse than an undocumented one, because the caller
    # reads the failure as a problem with their file. --modelled takes its value the same way.
    argv = sys.argv[1:]
    args, as_json, skip, modelled_path = [], False, False, None
    for i, a in enumerate(argv):
        if skip:
            skip = False
            continue
        if a == "--format":
            as_json = (i + 1 < len(argv)) and argv[i + 1] == "json"
            skip = True
        elif a.startswith("--format="):
            as_json = a.split("=", 1)[1] == "json"
        elif a == "--modelled":
            modelled_path = argv[i + 1] if i + 1 < len(argv) else ""
            skip = True
        elif a.startswith("--modelled="):
            modelled_path = a.split("=", 1)[1]
        elif not a.startswith("--"):
            args.append(a)
    if not args:
        print(__doc__)
        return 2
    # No map is not an empty map. Without --modelled every check that needs one is skipped or
    # degrades, exactly as when a caller passes None; an EMPTY map says nothing models anything.
    modelled = None
    if modelled_path is not None:
        if not modelled_path.strip():
            print("--modelled needs a file: a JSON map of dataset -> assigned xdm.* fields",
                  file=sys.stderr)
            return 2
        modelled = _load_modelled(modelled_path)
        if modelled is None:
            return 2
    findings = []
    for path in args:
        doc = _load(path)
        if not isinstance(doc, dict):
            return 2
        warnings: list = []
        for text in correlation_problems(doc, modelled):
            findings.append({"file": path, "severity": "problem", "text": text})
        for text in suppression_notices(doc, modelled, warnings):
            findings.append({"file": path, "severity": "notice", "text": text})
        # A47 at the severities a release gate importing it gives it, so a file this exits 0
        # on is not one that gate refuses: the DECLARATION half (AUTO, or CUSTOM mapping nothing)
        # refuses, and when it fires the coverage half is withheld, one omission getting one
        # verdict; otherwise the coverage half is a notice. The shape notices are notices.
        declared = alert_mapping_declaration_problems(doc, modelled)
        for text in declared:
            findings.append({"file": path, "severity": "problem", "text": text})
        for text in ([] if declared else alert_mapping_coverage_problems(doc, modelled)):
            findings.append({"file": path, "severity": "notice", "text": text})
        # No snapshot facts here: a single file does not say which datasets a snapshot collector
        # writes, so INFO-CORR-STANDING-CONDITION runs only under a caller that supplies them.
        for text in shape_notices(doc, modelled):
            findings.append({"file": path, "severity": "notice", "text": text})
        for text in warnings + correlation_warnings(doc, modelled):
            findings.append({"file": path, "severity": "warning", "text": text})
    if as_json:
        print(json.dumps({"findings": findings}, indent=1))
    else:
        for f in findings:
            print(f"{f['severity'].upper():8s} {f['file']}\n    {f['text']}")
        print(f"\n{len(findings)} finding(s)")
    return 1 if any(f["severity"] == "problem" for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
