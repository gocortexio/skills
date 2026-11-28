#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: GoCortexIO
"""profile_log.py <sample>

Static profiler for raw vendor log samples. Reads a single file,
detects the format, walks each record into leaf paths, infers types,
computes null rates, and attaches ranked XDM candidates per field
from the shipped anchor index.

Output is a JSON worksheet on stdout:

    {
      "source": "<input path>",
      "detected_format": "json|jsonl|cef|leef|syslog-5424|syslog-3164|
                          kv|kv-comma|kv-semicolon|kv-colon|kv-dash|
                          csv|tsv|ssv|hsv|psv",
      "record_count": <int>,
      "kv_shape": {"pair": "=|:", "delimiter": " |,|;|-",
                   "closer": null|")"|"]"|"}",
                   "closers": "<each closer, when lists differ>",
                   "mixed": [...], "repeated_keys": [...],
                   "style": "field-id|tight",
                   "key_ids": {"<name>": ["<id>", ...]},
                   "json_body": "<key>"},          # kv body only
      "columns": ["<name>", ...],                  # csv|tsv|ssv|hsv|psv
      "header": <bool>,                            # csv|tsv|ssv|hsv|psv
      "pipe_table": {"title_marker": "<first title>",   # a pipe table
                     "title_sets": [{"titles": [...],   # two title rows
                                     "report_types": [...]}, ...]},
      "fields": [
        {
          "path": "transactions[].http.method",
          "leaf": "method",
          "type": "string|integer|float|boolean|ip|timestamp|object-array|null",
          "sample": <representative value or null>,
          "null_rate": <0.0..1.0>,
          "in_object_array": <bool>,
          "xdm_candidates": [
            {"xdm_path": "...", "frequency": int, "score": int}
          ]
        }
      ],
      "object_arrays": [
        {"path": "transactions[]",
         "discriminator": "phase",
         "values": ["request", "response"]}
      ],
      "authentication": {"detected": bool, "signals": [...],
                         "mandatory_fields": [...]},
      "network": {"detected": bool, "signals": [...],
                  "mandatory_fields": [...]},
      "xti": {"detected": bool, "carried": [...], "no_xti_home": [...],
              "observer": [...], "free_text": {...}, "guidance": "..."}
    }

The ``authentication`` and ``network`` blocks are independent story
detections (an event can be both -- xdm.event.tags takes the union);
each carries the mandatory XDM field set for its story when detected.
The ``xti`` block is not a story and not a record kind: it lists the
party indicators the sample carries -- addresses, domain names, hashes --
by field, with the XTI field each belongs in, sets the observer's columns
aside, and names what needs normalising (references/xti-mapping.md).

``kv_shape`` describes a key/value body, bare or inside a syslog
envelope: the pair separator, the delimiter between pairs, and the
closing bracket when the pairs sit inside one (``(k=v, k=v)``,
``[k:"v"; k:"v"]``). ``kv`` is space-delimited; ``kv-comma`` and
``kv-semicolon`` are ``k=v,k=v`` and ``k=v;k=v`` (a space after the
delimiter is allowed); ``kv-colon`` is the ``key: value;`` shape, three
pairs or more. A comma or semicolon reading replaces the space reading
only where it is plainly better (_kv_reading), so a space-delimited line
whose first value holds commas stays space-delimited. ``mixed`` and
``repeated_keys`` name lines of another shape and keys seen twice on a
line, ``prelude_keys`` the pairs read before a list's first key
(structured data, an MDC block), and ``escaped_quotes`` a quoted value
holding a backslash-escaped quote. ``ssv`` is positional data separated
by semicolons, four fields or more. ``columns`` lists a delimited sample's column names in order; a
sample whose first row holds a value (a number, an address, a date, a
time) gets ``col_1``, ``col_2``, ... (see references/extraction-recipes.md,
Recipe 17).

Three vendor key/value shapes the generic reading misses are read behind
their own gates (references/extraction-recipes.md, Recipe 18), and
``kv_shape.style`` names the one most lines take: ``field-id`` for keys
carrying a field identifier in brackets, four digits starting with 1
(``SrcIPAddr(1003)=v;``, named by the name alone, the identifiers in
``key_ids``), or glued by dashes (``-IfName=x-MACAddr=y``, the
``kv-dash`` format when bare); ``tight`` for ``KEY:value;`` with no space
after the colon. A value that is a JSON object of three keys or more
(``jsonCdr={...}``) is unpacked into ``<key>.<name>`` fields and named in
``json_body`` (every key in ``json_bodies`` when lines differ; a key
holding a dot in ``json_dotted_keys``; ``json_trailing_brace`` when text
after the object holds a ``}``). ``psv`` is a pipe table whose title rows
(``|CDRReportType |EPTyp |...``) sit on lines of their own, each line's
text before its first ``|`` a header; relayed over syslog it keeps its
envelope format and carries ``pipe_table``, whose ``title_sets`` lists
each title row and its report types when a stream interleaves two kinds
of record. ``hsv`` is a ``#``-separated file, with a ``sep=#`` line or,
undeclared, rows agreeing on eight fields or more (_hash_rows).

``null_rate`` is per top-level record. For a field inside an object-
array, multiple elements within a single record collapse to one
observation, so ``transactions[].http.status`` with
``null_rate = 0.5`` means the path was absent or null in half the
records, not in half the transactions.

Pass ``--format text`` for a table instead of JSON.

Exit codes:
    0   profile produced
    1   argument error
    2   cannot read or parse the sample

Scope: describe the log shape. Does not write rule stages, choose an
array-projection strategy, or compile the rule. See
../references/workflow.md for the workflow.

Python 3.9+ stdlib only.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import re
import sys
from collections import OrderedDict
from pathlib import Path
from typing import Iterable, List, NamedTuple, Optional, Tuple

# Shared field-anchor helpers live in _anchor_index so this script and
# lookup_anchor.py do not duplicate the corpus knowledge.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from _anchor_index import (  # noqa: E402
    build_reverse_index,
    load_anchors,
    normalise_synonym,
)
from _xti import (  # noqa: E402
    RESIDENT_AGENT_COLUMNS,
    is_observer_column,
    normalise_column,
)

import ipaddress  # noqa: E402


# --------------------------------------------------------------------
# Format detection
# --------------------------------------------------------------------

# Order matters: more specific markers first.
_CEF_HEADER_RE = re.compile(r"^CEF:\d+\|")
_LEEF_HEADER_RE = re.compile(r"^LEEF:\d+\.\d+\|")
_SYSLOG_5424_RE = re.compile(
    r"^<\d{1,3}>\d{1,2}\s+\d{4}-\d{2}-\d{2}T"  # <PRI>VERSION YYYY-MM-DDT...
)
# The priority token is optional as a WHOLE GROUP: a relay can strip the
# <NNN> entirely (the case syslog-envelope.md documents), and the old
# pattern's `>?` only made the closing bracket optional, so those lines
# fell through to "unknown".
_SYSLOG_3164_RE = re.compile(
    r"^(?:<\d{1,3}>)?[A-Z][a-z]{2}\s+\d{1,2}\s+\d{1,2}:\d{2}:\d{2}\s"
)
_KV_LINE_RE = re.compile(r"^\s*[a-zA-Z_][\w.-]*=\S")


def detect_format(text: str) -> str:
    """Classify the sample's wire format. Single most-confident answer."""
    stripped = text.strip()
    if not stripped:
        return "unknown"

    # JSON / JSONL: parse-driven detection is the only reliable signal.
    if stripped[0] in "{[":
        try:
            json.loads(stripped)
            return "json"
        except json.JSONDecodeError:
            pass
    # JSONL: every non-blank line parses as standalone JSON.
    non_blank = [ln for ln in stripped.splitlines() if ln.strip()]
    if non_blank and all(ln.lstrip().startswith(("{", "[")) for ln in non_blank):
        try:
            for ln in non_blank:
                json.loads(ln)
            return "jsonl"
        except json.JSONDecodeError:
            pass

    first_line = non_blank[0] if non_blank else ""
    if _CEF_HEADER_RE.search(first_line):
        return "cef"
    if _LEEF_HEADER_RE.search(first_line):
        return "leef"
    if _SYSLOG_5424_RE.match(first_line):
        return "syslog-5424"
    if _SYSLOG_3164_RE.match(first_line):
        return "syslog-3164"

    # A call-record table whose title rows sit on their own lines
    # (`[S=1201] |CDRReportType |EPTyp |...`), and a `#`-separated file:
    # both before the key/value vote, which a `;tag=` or `[S=n]` in a cell
    # would otherwise win.
    if _pipe_table(non_blank) is not None:
        return "psv"
    if _hash_table(non_blank) is not None:
        return "hsv"

    # Key/value: at least two pairs per line on most lines. Each line is
    # read by _kv_reading, which keeps the space-delimited reading unless a
    # comma or semicolon reading is plainly better (see there); the sample
    # takes the majority reading.
    # A headered CSV / TSV whose header row is plain column names wins
    # before any key/value vote: a free-text column may hold `Key: v;` runs.
    early = _detect_delimited(non_blank)
    if early in ("csv", "tsv"):
        head = [c.strip() for c in _csv_cells(non_blank[0], _DELIMITER_BY_FORMAT[early])]
        if len(head) >= 3 and _has_header([head]) and not any(
            any(ch in c for ch in '=:"') or c.startswith("[") for c in head
        ):
            return early

    need = max(1, len(non_blank) // 2)
    readings = [_kv_reading(ln) for ln in non_blank]
    colon = [r for r in readings if r and r.pair == ":" and r.count >= _COLON_KV_MIN_PAIRS]
    if len(colon) >= need:
        return "kv-colon"
    # A field-identifier list or a JSON body is a key/value line though
    # its keys do not look like `key=` tokens (_kv_reading); a JSON body
    # that is the last cell of a delimited row is not (_json_votes_kv).
    kv_like = sum(
        1 for ln, r in zip(non_blank, readings)
        if (r and (r.style == "field-id" or (r.style == "json" and _json_votes_kv(ln))))
        or _looks_like_kv(ln)
    )
    if non_blank and kv_like >= need:
        votes = [r.delim for r in readings if r and r.pair == "="]
        delim = max((" ", ";", ",", "-"), key=votes.count)  # a tie keeps " "
        return _KV_FORMAT_BY_DELIMITER[delim]

    # CSV / TSV / SSV: the first rows agree on a field count. See
    # _detect_delimited for the order and the extra tests ssv must pass.
    csv_format = _detect_delimited(non_blank)
    if csv_format:
        return csv_format

    return "unknown"


def _json_votes_kv(line: str) -> bool:
    """Whether a line read as a JSON body (`key={...}`) counts as a
    key/value line in detect_format: the text before its key holds no
    `,`, `;` or tab, or holds a `key=` pair of its own. A CSV or SSV row
    whose last cell is `meta={...}` keeps its positional reading."""
    body = _json_body(line)
    if body is None:
        return False
    prefix = line[:line.rfind(body[0], 0, body[2])]
    return not any(ch in prefix for ch in ",;\t") or bool(_KV_TOKEN_RE.search(prefix))


def _looks_like_kv(line: str) -> bool:
    # Strip CEF / LEEF prefix-extension separator so the tail-as-kv case
    # does not slip through to a false positive against bare CEF.
    if _CEF_HEADER_RE.search(line) or _LEEF_HEADER_RE.search(line):
        return False
    tokens = re.findall(r"[a-zA-Z_][\w.-]*=", line)
    return len(tokens) >= 2


_DELIMITED_FORMATS = ((",", "csv"), ("\t", "tsv"), (";", "ssv"))
_DELIMITER_BY_FORMAT = {name: delim for delim, name in _DELIMITED_FORMATS}
_SSV_MIN_FIELDS = 4


def _csv_cells(line: str, delim: str) -> List[str]:
    """One line's cells, read csv-style. A semicolon-separated line skips
    the space before a cell, so `a; "x;y"; b` keeps its quoted cell."""
    try:
        return next(csv.reader([line], delimiter=delim, skipinitialspace=(delim == ";")))
    except (csv.Error, StopIteration):
        return line.split(delim)


# Spans a semicolon inside does not separate fields: anything in double
# quotes anywhere on the line (a user agent mid-line), or in parentheses.
_SSV_SHIELD_RE = re.compile(r'"[^"]*"|\([^()]*\)')


def _ssv_field_count(line: str) -> int:
    return _SSV_SHIELD_RE.sub("", line).count(";") + 1


def _detect_delimited(lines: List[str]) -> Optional[str]:
    """csv, tsv or ssv when the first five lines agree on a field count of
    two or more, counted csv-style so a quoted delimiter stays in its
    cell. Where more than one delimiter is consistent, the one that gives
    the most fields wins; a tie keeps the order above.

    A semicolon is common in prose, user agents ("compatible; ExampleBot")
    and class paths, so ssv needs more: at least four fields, counted
    outside quotes and parentheses anywhere on the line, the csv count
    agreeing with that, and at most one field in three (at least one)
    holding a space on every line."""
    if len(lines) < 2:
        return None
    head = lines[:5]
    best: Optional[Tuple[int, int, str]] = None
    for order, (delim, name) in enumerate(_DELIMITED_FORMATS):
        counts = [len(_csv_cells(ln, delim)) for ln in head]
        if counts[0] < 2 or any(c != counts[0] for c in counts):
            continue
        if name == "ssv":
            if counts[0] < _SSV_MIN_FIELDS:
                continue
            if any(_ssv_field_count(ln) != counts[0] for ln in head):
                continue
            limit = max(1, counts[0] // 3)
            if any(sum(1 for c in _csv_cells(ln, delim) if " " in c.strip()) > limit for ln in head):
                continue
            # Positional data opens with an id or a time, not prose: a
            # first cell holding a space must be a value (`Nov 27 10:00`).
            if any(" " in c and not _VALUE_CELL_RE.match(c)
                   for c in (_csv_cells(ln, delim)[0].strip() for ln in head)):
                continue
        key = (counts[0], -order, name)
        if best is None or key > best:
            best = key
    return best[2] if best else None


# A cell that is plainly a VALUE, never a column name: a number, an IPv4
# or IPv6 address, a MAC, a date or a time (numeric or with a month name),
# or the "-" a log writes for an empty field. "2xx", "95th Percentile",
# "802.1X User" and "1st_seen" are names.
_VALUE_CELL_RE = re.compile(
    r"^(?:"
    r"[-+]?\d+(?:[.,]\d+)?"
    r"|\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?"
    r"|(?=[0-9A-Fa-f:]*\d)[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,}"
    r"|(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}"
    r"|\d{4}-\d{1,2}-\d{1,2}(?:[T ].*)?"
    r"|\d{1,2}[/.-]\d{1,2}[/.-]\d{2,4}(?:[T ,].*)?"
    r"|\d{4}[/.]\d{1,2}[/.]\d{1,2}(?:[T ,].*)?"
    r"|\d{1,2}[ -](?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*[ -]\d{2,4}(?:[T :,].*)?"
    r"|\d{1,2}:\d{2}(?::\d{2})?(?:[.,]\d+)?"
    r"|(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\.? +\d{1,2}(?:[ ,].*)?"
    r"|\d{1,2} +(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*(?:[ ,].*)?"
    r"|-"
    r")$",
    re.IGNORECASE,
)


def _has_header(rows: List[List[str]]) -> bool:
    """True unless the first row is plainly data: a row holding a value
    cell (_VALUE_CELL_RE) is data, so its columns are named col_1, col_2,
    ... Every other first row is the header, which keeps the old reading
    of real header shapes ("@timestamp", "Src IP", "CPU %", "2xx",
    "sc:status", a trailing empty column, a repeated FUTURE_USE). A row of
    data whose every cell is a word is still taken as a header, as it
    always was."""
    if not rows:
        return False
    first = [c.strip() for c in rows[0]]
    if not any(first):
        return False
    return not any(c and _VALUE_CELL_RE.match(c) for c in first)


def _delimited_rows(text: str, delim: str) -> Tuple[List[str], List[dict]]:
    """(columns, records) for a delimited sample, quote-aware."""
    rows = [
        r for r in csv.reader(io.StringIO(text), delimiter=delim, skipinitialspace=(delim == ";"))
        if any(c.strip() for c in r)
    ]
    if not rows:
        return [], []
    if _has_header(rows):
        columns = [c.strip() for c in rows[0]]
        return columns, [dict(zip(columns, r)) for r in rows[1:]]
    # Headerless: col_N names license no story, so each record also keeps
    # its line as _message, as an unknown line does, for the value scan.
    # The scaffold never maps _message for delimited data.
    columns = [f"col_{i + 1}" for i in range(len(rows[0]))]
    records = []
    for r in rows:
        rec = dict(zip(columns, r))
        rec["_message"] = delim.join(r)
        records.append(rec)
    return columns, records


# A call-record table whose titles sit on a row of their own, each data row
# after it, every row's cells after its first `|`:
#   [S=1201] |CDRReportType |EPTyp |SIPCallId |...
#   [S=1202] |CALL_END |SBC |8c41d2f07a9b3e15@198.51.100.20 |...
# A title is a name, optionally with a bracketed word (`IPGroup (description)`).
_PIPE_TITLE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?: \([A-Za-z0-9_ -]*\))?$")
# On a call-record title row a title the operator renamed may be words
# separated by single spaces (`Call Length`).
_PIPE_SPACED_TITLE_RE = re.compile(
    r"^[A-Za-z][A-Za-z0-9_]*(?: [A-Za-z0-9_]+)*(?: \([A-Za-z0-9_ -]*\))?$")
# The first title of a call-record title row: `CDRReportType`,
# `SBCReportType`, `MediaReportType`.
_PIPE_REPORT_TYPE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*ReportType$")
_PIPE_MIN_TITLES = 4
# A `[S=1201]` sequence tag, the one thing a row may carry before its
# first `|` beside a syslog or relay header.
_PIPE_SEQ_TAG_RE = re.compile(r"\[S=\d+\]")
_PIPE_FOREIGN_HEADER_RE = re.compile(r"(?:CEF|LEEF):\d")


def _pipe_cells(line: str) -> Optional[List[str]]:
    """The cells after the line's first `|`, stripped, a trailing empty
    cell (a row that ends with `|`) dropped; None with no `|`, or when the
    text before that `|` is not a header: a `=`, `,`, `;` or tab there
    (a key/value or delimited line ending in a `|` list) or a CEF or LEEF
    header."""
    i = line.find("|")
    if i < 0:
        return None
    prefix = line[:i]
    if _PIPE_FOREIGN_HEADER_RE.search(prefix):
        return None
    if any(ch in _PIPE_SEQ_TAG_RE.sub("", prefix) for ch in "=,;\t"):
        return None
    cells = [c.strip() for c in line[i + 1:].split("|")]
    if cells and cells[-1] == "":
        cells.pop()
    return cells


def _is_title_row(cells: List[str], spaced: bool = False) -> bool:
    title = _PIPE_SPACED_TITLE_RE if spaced else _PIPE_TITLE_RE
    return (len(cells) >= _PIPE_MIN_TITLES
            and all(title.match(c) for c in cells)
            and not any(_VALUE_CELL_RE.match(c) for c in cells))


def _is_report_title_row(cells: List[str]) -> bool:
    """A call-record title row: its first title ends in `ReportType`."""
    return (bool(cells) and bool(_PIPE_REPORT_TYPE_RE.match(cells[0]))
            and _is_title_row(cells, spaced=True))


class _PipeTable(NamedTuple):
    titles: List[str]                     # the first title row
    records: List[Tuple[dict, str]]       # (record, line), one per data row
    # Each distinct title row, with the first cells (report types) of the
    # data rows that took it, in the order seen.
    title_sets: List[Tuple[List[str], List[str]]]


def _pipe_table(lines: List[str]) -> Optional[_PipeTable]:
    """The table of a sample whose every line is a pipe row, at least one
    a title row and one a data row; or None.

    A title row is four names or more, none a value. When any row's first
    title ends in `ReportType`, as a call-detail record's does, those rows
    are the title rows (and a title there may hold spaces, `Call Length`);
    otherwise the first row of names is the title row only where it
    repeats cell for cell, as files joined end to end carry it, and every
    other row is data: none a row of names, none holding a title as its
    value under that title. So a pipe-delimited log (a repeated event
    included), a markdown table or prose with pipes is not a table. Each
    data row takes the latest title row before it (the first, for one
    before any), cell by cell; a short row leaves the last titles out and
    a long row's extra cells are dropped. A stream that interleaves two
    kinds of record (signalling and media) carries two title rows, kept in
    ``title_sets``."""
    if not lines:
        return None
    rows = []
    for ln in lines:
        cells = _pipe_cells(ln)
        if cells is None:
            return None
        rows.append((cells, ln))
    if any(_is_report_title_row(cells) for cells, _ in rows):
        flags = [_is_report_title_row(cells) for cells, _ in rows]
    else:
        first = next((cells for cells, _ in rows if _is_title_row(cells)), None)
        if first is None:
            return None
        flags = [cells == first for cells, _ in rows]
        if sum(flags) < 2:
            return None
        # A repeated row is a header only when the rest are data: no other
        # row of names (a log whose events are sometimes all words, one of
        # them repeated), and no title standing as a value under itself
        # (`login` under `login`).
        for (cells, _), title in zip(rows, flags):
            if title:
                continue
            if _is_title_row(cells) or any(a == b for a, b in zip(first, cells)):
                return None
    if all(flags):
        return None
    current = next(cells for (cells, _), title in zip(rows, flags) if title)
    sets: "OrderedDict[tuple, List[str]]" = OrderedDict([(tuple(current), [])])
    records: List[Tuple[dict, str]] = []
    for (cells, ln), title in zip(rows, flags):
        if title:
            current = cells
            sets.setdefault(tuple(cells), [])
            continue
        records.append((dict(zip(current, cells)), ln))
        seen = sets[tuple(current)]
        if cells and cells[0] and cells[0] not in seen:
            seen.append(cells[0])
    first_titles = list(next(iter(sets)))
    return _PipeTable(first_titles, records, [(list(k), v) for k, v in sets.items()])


# A `#`-separated call-record file. Its first line may be the spreadsheet
# hint `sep=#`, after any `#` comment lines; without that line the rows
# must agree on eight fields or more, so prose holding `#` is not one.
_HASH_SEP_LINE = "sep=#"
_HASH_MIN_FIELDS = 4
_HASH_MIN_FIELDS_UNDECLARED = 8


def _is_hash_sep_line(line: str) -> bool:
    # A spreadsheet export may open with a byte-order mark.
    return line.lstrip("\ufeff").strip() == _HASH_SEP_LINE


def _hash_rows(lines: List[str]) -> Optional[List[List[str]]]:
    """The `#`-separated rows of the sample, a `sep=#` line and the comment
    lines before it dropped, or None.

    Without a `sep=#` line the first five rows must agree on eight fields
    or more, and four gates keep other shapes out: no `=`, `,`, `;` or tab
    before a row's first `#` (a key/value or delimited line ending in a
    `#` list), fewer than half the first row's cells empty (a banner of
    `#`), and three rows at least unless the first row's cells hold no
    space (two lines of hashtags)."""
    sep_at = next((i for i, ln in enumerate(lines[:5]) if _is_hash_sep_line(ln)), None)
    if sep_at is not None:
        if any(not ln.lstrip("\ufeff").lstrip().startswith("#") for ln in lines[:sep_at]):
            return None
        body = lines[sep_at + 1:]
    else:
        body = lines
    body = [ln for ln in body if not _is_hash_sep_line(ln)]
    if len(body) < 2:
        return None
    if sep_at is None:
        # Undeclared: the first rows must agree before the rest is parsed.
        head = [_csv_cells(ln, "#") for ln in body[:5]]
        width = len(head[0])
        if width < _HASH_MIN_FIELDS_UNDECLARED or any(len(r) != width for r in head):
            return None
        if any(any(ch in ln.split("#", 1)[0] for ch in "=,;\t") for ln in body[:5]):
            return None
        if sum(1 for c in head[0] if not c.strip()) * 2 >= width:
            return None
        if len(body) < 3 and any(re.search(r"\s", c.strip()) for c in head[0]):
            return None
    rows = [_csv_cells(ln, "#") for ln in body]
    if len(rows[0]) < _HASH_MIN_FIELDS:
        return None
    return rows


def _hash_table(lines: List[str]) -> Optional[Tuple[List[str], List[dict]]]:
    """(columns, records) for a `#`-separated file, or None. The header is
    the first row, unless that row holds a value (_has_header); a header
    row repeated further down (files joined end to end) is not a record,
    and a trailing empty column name (a row that ends with `#`) is dropped."""
    rows = _hash_rows(lines)
    if rows is None:
        return None
    if _has_header(rows):
        columns = [c.strip() for c in rows[0]]
        data = [r for r in rows[1:] if [c.strip() for c in r] != columns]
    else:
        columns = [f"col_{i + 1}" for i in range(len(rows[0]))]
        data = rows
    while columns and columns[-1] == "":
        columns.pop()
    records = []
    for r in data:
        rec = dict(zip(columns, r))
        if columns and columns[0] == "col_1":
            # Headerless, as _delimited_rows keeps it: the line, for the
            # value scan only.
            rec["_message"] = "#".join(r)
        records.append(rec)
    return columns, records


# --------------------------------------------------------------------
# Format-specific record parsers
# --------------------------------------------------------------------


def parse_records(text: str, fmt: str) -> List[dict]:
    """Convert the raw sample into a list of dict records for
    flattening. Each format yields one record per logical event."""
    if fmt == "json":
        data = json.loads(text)
        if isinstance(data, list):
            return [r for r in data if isinstance(r, dict)]
        if isinstance(data, dict):
            return [data]
        raise ValueError("JSON top-level must be an object or array of objects")
    if fmt == "jsonl":
        out = []
        for ln in text.splitlines():
            ln = ln.strip()
            if not ln:
                continue
            obj = json.loads(ln)
            if isinstance(obj, dict):
                out.append(obj)
        return out
    if fmt == "cef":
        return [_parse_cef(ln) for ln in _non_blank_lines(text)]
    if fmt == "leef":
        return [_parse_leef(ln) for ln in _non_blank_lines(text)]
    if fmt == "psv":
        table = _pipe_table(_non_blank_lines(text))
        return [rec for rec, _ln in table.records] if table else []
    if fmt == "hsv":
        table = _hash_table(_non_blank_lines(text))
        return table[1] if table else []
    if fmt in ("syslog-5424", "syslog-3164"):
        # We don't decompose the syslog wrapper itself -- the body is the
        # interesting payload. Record per line, with the message body
        # extracted into "_message", plus any key=value body merged in
        # alongside (see _envelope_record). A call-record table relayed
        # over syslog keeps one record per data row, its line as _message.
        table = _pipe_table(_non_blank_lines(text))
        if table:
            return [{"_message": ln, **rec} for rec, ln in table.records]
        return [_envelope_record(ln) for ln in _non_blank_lines(text)]
    if fmt in _DELIMITER_BY_KV_FORMAT or fmt == "kv-colon":
        # Each line by its own reading: a minority line with another
        # delimiter keeps its pairs (the scaffold notes the mix).
        return [_kv_record(ln) for ln in _non_blank_lines(text)]
    if fmt in _DELIMITER_BY_FORMAT:
        return _delimited_rows(text, _DELIMITER_BY_FORMAT[fmt])[1]
    # Unknown / positional text (for example a raw AWS VPC Flow export):
    # expose each line as _message, exactly like the syslog wrapper, so
    # the value-signal story detection still runs over the content
    # instead of silently seeing zero records.
    return [_envelope_record(ln) for ln in _non_blank_lines(text)]


def _non_blank_lines(text: str) -> List[str]:
    return [ln for ln in text.splitlines() if ln.strip()]


# A syslog envelope routinely wraps a key=value BODY: a relay in front of
# a FortiGate produces `Jun 16 14:23:07 fw01 <189>date=... srcip=...`,
# and detect_format answers syslog-3164 because the envelope is the more
# specific marker. Keeping the line as one opaque _message hid every one
# of the body's fields from anchor ranking and from all four story
# detectors. Merge the body's pairs in alongside _message so both halves
# are visible; the envelope stays intact, so recommended_pattern is still
# correctly B and references/syslog-envelope.md still applies.
_ENVELOPE_KV_MIN_TOKENS = 4


def _envelope_record(line: str) -> dict:
    """One record for an envelope-wrapped line: always ``_message``, plus
    the key=value body merged in when the line carries enough pairs to be
    a kv body rather than prose that happens to contain one ``foo=bar``."""
    rec: dict = {"_message": line}
    reading = _kv_reading(line)
    if reading is None or reading.count < _reading_floor(reading, _ENVELOPE_KV_MIN_TOKENS):
        return rec
    for key, value in _reading_record(reading).items():
        rec.setdefault(key, value)
    return rec


def _reading_floor(reading: "_Reading", floor: int) -> int:
    """The pairs a reading needs to count as a body. A vendor shape
    (_kv_reading) carries its own gates, so one pair of a JSON body or two
    of a field-identifier list is enough; the generic reading keeps
    ``floor``, so prose with one `foo=bar` is not taken for a body."""
    return 1 if reading.style else floor


def _reading_record(reading: "_Reading") -> dict:
    """A reading's pairs as a record: a JSON body's object replaces its
    key's placeholder, so its keys flatten to `<key>.<name>` paths."""
    rec = dict(reading.pairs)
    if reading.json_key:
        rec[reading.json_key] = reading.json_obj
    return rec


def _kv_record(line: str) -> dict:
    reading = _kv_reading(line)
    return _reading_record(reading) if reading else {}


def _parse_cef(line: str) -> dict:
    """CEF: ``CEF:0|Vendor|Product|Version|SignatureID|Name|Severity|ext``.
    The extension is space-separated key=value pairs."""
    # CEF separator is '|' but '\|' inside values is escaped.
    parts = re.split(r"(?<!\\)\|", line, maxsplit=7)
    rec: dict = {}
    if len(parts) >= 7:
        headers = [
            "cef_version", "cef_vendor", "cef_product", "cef_version_field",
            "cef_signature_id", "cef_name", "cef_severity",
        ]
        for h, v in zip(headers, parts[:7]):
            rec[h] = v.replace("\\|", "|")
        if len(parts) == 8:
            rec.update(_parse_kv(parts[7], " "))
    return rec


# LEEF 2.0 declares its attribute delimiter in a sixth header field: one
# character, or its code as x5E / 0x5E. An empty field means tab.
_LEEF2_DELIM_RE = re.compile(r"^(?:0?[xX]([0-9A-Fa-f]{2,4})|([^|=A-Za-z0-9])?)\|")
# A space-separated pair inside one attribute: the sign that a LEEF 1.0
# extension lost some of its tabs. A URL query (`?a=1&b=2`) is not one.
_SPACED_PAIR_RE = re.compile(r"\s[A-Za-z_][\w.-]*=")


def _leef_pieces(ext: str, delim: str) -> dict:
    rec: dict = {}
    for piece in ext.split(delim):
        key, sep, value = piece.partition("=")
        if sep and key.strip():
            value = value.strip()
            if value.startswith('"') and value.endswith('"') and len(value) >= 2:
                value = value[1:-1].replace('\\"', '"')
            rec[key.strip()] = value
    return rec


def _parse_leef(line: str) -> dict:
    """LEEF: ``LEEF:1.0|Vendor|Product|Version|EventID|ext`` or
    ``LEEF:2.0|Vendor|Product|Version|EventID|DelimiterChar|ext``.

    LEEF 2.0 splits on the delimiter its header declares, always; a
    declared space is read by the quote-aware space tokeniser. LEEF 1.0
    splits on its tab; an extension with no tab, or one whose attribute
    holds a space-separated pair (tabs lost part-way), is read as
    space-delimited kv, as before."""
    parts = re.split(r"(?<!\\)\|", line, maxsplit=5)
    rec: dict = {}
    if len(parts) >= 5:
        headers = [
            "leef_version", "leef_vendor", "leef_product",
            "leef_version_field", "leef_event_id",
        ]
        for h, v in zip(headers, parts[:5]):
            rec[h] = v.replace("\\|", "|")
        if len(parts) == 6:
            ext = parts[5]
            m = _LEEF2_DELIM_RE.match(ext) if parts[0].startswith("LEEF:2") else None
            if m:
                code, char = m.group(1), m.group(2)
                delim = chr(int(code, 16)) if code else (char or "\t")
                ext = ext[m.end():]
                rec.update(_parse_kv(ext, " ") if delim == " " else _leef_pieces(ext, delim))
            elif "\t" in ext and not any(
                _SPACED_PAIR_RE.search(_mask_quoted(pc)) for pc in ext.split("\t")
            ):
                rec.update(_leef_pieces(ext, "\t"))
            else:
                rec.update(_parse_kv(ext.replace("\t", " "), " "))
    return rec


_KV_TOKEN_RE = re.compile(
    r"([a-zA-Z_][\w.-]*)=(\"(?:[^\"\\]|\\.)*\"|\S*)"
)


def _parse_ws_kv(line: str) -> Tuple[dict, Tuple[str, ...], int]:
    """The space-delimited tokeniser, unchanged: (pairs, repeated keys,
    pairs read). A repeated key keeps its last value."""
    out: dict = {}
    repeated = []
    count = 0
    for m in _KV_TOKEN_RE.finditer(line):
        k, v = m.group(1), m.group(2)
        if v.startswith('"') and v.endswith('"') and len(v) >= 2:
            v = v[1:-1].replace('\\"', '"')
        if k in out:
            repeated.append(k)
        out[k] = v
        count += 1
    return out, tuple(dict.fromkeys(repeated)), count


def _parse_kv(line: str, delim: Optional[str] = None) -> dict:
    """Best-effort key=value parser. Supports `key="quoted value"` and
    `key=bareword`, delimited by whitespace, a comma or a semicolon.

    With ``delim`` None the line's own reading decides (_kv_reading). A
    space-delimited reading is the original tokeniser exactly."""
    if delim == " ":
        return _parse_ws_kv(line)[0]
    if delim is None:
        reading = _kv_reading(line)
        return (_reading_record(reading) if reading and reading.pair == "="
                else _parse_ws_kv(line)[0])
    return _parse_delimited_pairs(line, delim, "=").pairs


_KV_FORMAT_BY_DELIMITER = {" ": "kv", ",": "kv-comma", ";": "kv-semicolon", "-": "kv-dash"}
_DELIMITER_BY_KV_FORMAT = {v: k for k, v in _KV_FORMAT_BY_DELIMITER.items()}
_COLON_KV_MIN_PAIRS = 3

_KEY_COLON_RE = re.compile(r"(?<![\w.-])([A-Za-z_][\w.-]*):(?=\s|\"|$)", re.ASCII)
# After a comma or semicolon a key may be several words ("Device IP
# Address=" in Cisco ISE); after a space it cannot, because the words
# before it are the previous value.
_SEGMENT_KEY_EQ_RE = re.compile(r"\s*([A-Za-z_][\w.-]*(?: [A-Za-z_][\w.-]*)*)=", re.ASCII)
_SEGMENT_KEY_COLON_RE = re.compile(r"\s*\[?([A-Za-z_][\w.-]*):(?=\s|\"|$)\s*", re.ASCII)
_CLOSERS = {"(": ")", "[": "]", "{": "}"}


def _quote_opens(line: str, i: int, openers: str) -> bool:
    """Whether the double quote at ``i`` opens a quoted value: the nearest
    character before it, spaces skipped, is one of ``openers``, or there
    is none and ``openers`` admits the line start ("^")."""
    j = i - 1
    while j >= 0 and line[j] == " ":
        j -= 1
    if j < 0:
        return "^" in openers
    return line[j] in openers


def _closing_quote(line: str, i: int) -> int:
    """Index of the quote closing the one at ``i``, or len(line) when none
    closes. A quote preceded by an odd run of backslashes is escaped, and
    so is a doubled quote ("" as RFC 4180 writes one) -- except straight
    after the opening quote, where "" is an empty value."""
    k = i + 1
    n = len(line)
    while k < n:
        if line[k] == '"':
            b = k - 1
            while b > i and line[b] == "\\":
                b -= 1
            if (k - 1 - b) % 2 == 0:
                if k > i + 1 and k + 1 < n and line[k + 1] == '"':
                    k += 2
                    continue
                return k
        k += 1
    return n


def _mask(line: str, openers: str) -> str:
    out = list(line)
    i, n = 0, len(line)
    while i < n:
        if line[i] == '"' and _quote_opens(line, i, openers):
            k = _closing_quote(line, i)
            for m in range(i + 1, min(k, n)):
                out[m] = "x"
            i = k + 1
            continue
        i += 1
    return "".join(out)


def _mask_quoted(line: str) -> str:
    """The line with every quoted VALUE blanked to x's, same length, so a
    delimiter or a key inside quotes is not counted. A quote opens a value
    only straight after `=` or `:` (spaces allowed), so an apostrophe or a
    stray inch mark in prose does not swallow the rest of the line. Recipe
    17's scan reads quotes the same way."""
    return _mask(line, "=:")


def _mask_csv_cells(line: str) -> str:
    """Also blank a quoted CSV cell (a quote at the line start or after a
    comma or tab), so a message cell holding `Error: x; Host: y` is not
    read as key: value pairs."""
    return _mask(line, "=:,\t^")


def _split_top(line: str, delim: str) -> List[str]:
    """Split on ``delim`` outside quoted values (see _mask_quoted)."""
    masked = _mask_quoted(line)
    parts, start = [], 0
    for i, ch in enumerate(masked):
        if ch == delim:
            parts.append(line[start:i])
            start = i + 1
    parts.append(line[start:])
    return parts


class _Reading(NamedTuple):
    """One line's key/value reading."""

    pair: str                    # "=" or ":"
    delim: str                   # " ", "," or ";"
    closer: Optional[str]        # the bracket closing the pair list
    pairs: dict                  # key -> value, quotes stripped
    repeated: Tuple[str, ...]    # keys seen more than once on the line
    hides_pair: bool             # a value holds a space-separated key=
    count: int                   # pairs read, a repeated key counted each time
    prelude: Tuple[str, ...] = ()  # pairs before a list's first key (structured data, MDC)
    # The vendor shapes the generic reading misses (_kv_reading): "field-id"
    # (`Name(1003)=v;` and the glued `-Key=v-Key=v` run), "tight"
    # (`KEY:value;` with no space after the colon) or "json" (`key={...}`).
    style: str = ""
    ids: Tuple[Tuple[str, str], ...] = ()   # (name, identifier) for field-id keys
    json_key: str = ""                      # the key whose value is a JSON object
    json_obj: Optional[dict] = None         # that object, parsed


_SPACE_PAIR_RE = re.compile(r"\s[A-Za-z_][\w.-]*=")


def _open_bracket_closer(text: str) -> Optional[str]:
    """The closer of the innermost bracket left open in ``text`` (the
    prelude before a list's first key), or None. `(Task=...` and
    `[Name: text for agent=...` both open their list; a balanced `[pid]`
    in a syslog tag does not."""
    stack: List[str] = []
    for ch in text:
        if ch in _CLOSERS:
            stack.append(_CLOSERS[ch])
        elif stack and ch == stack[-1]:
            stack.pop()
    return stack[-1] if stack else None


def _first_key(seg: str, pair: str, later_keys: List[str]) -> Optional[Tuple[str, int, int]]:
    """(key, key start, value start) for the first pair, which sits in the first
    segment after any prelude: a syslog header, prose, RFC 5424 structured
    data. For `=` it is the segment's last space-delimited pair, as the
    space tokeniser would read it, so a DN or list inside the first value
    (dn=CN=a,OU=b) stays inside it. For `:` it is the last `key:` in the
    segment whose capitalisation matches the later keys (a prelude such as
    "Checkpoint:" or prose such as "Login failed:" is skipped), else the
    last."""
    masked = _mask_quoted(seg)
    if pair == "=":
        hits = list(_KV_TOKEN_RE.finditer(masked))
        if not hits:
            return None
        m = hits[-1]
        return m.group(1), m.start(1), m.start(2)
    hits = list(_KEY_COLON_RE.finditer(masked))
    if not hits:
        return None
    if later_keys:
        upper = sum(1 for k in later_keys if k[:1].isupper())
        want_upper = upper * 2 > len(later_keys)
        styled = [h for h in hits if h.group(1)[:1].isupper() == want_upper]
        if styled:
            hits = styled
    m = hits[-1]
    rest = seg[m.end():]
    return m.group(1), m.start(1), m.end() + (len(rest) - len(rest.lstrip()))


def _parse_delimited_pairs(line: str, delim: str, pair: str) -> _Reading:
    """The reading of a line whose pairs are separated by ``delim`` (`,`
    or `;`) and joined by ``pair`` (`=` or `:`).

    Text before the first key is a prelude and is dropped (_first_key). A
    segment that does not open with a key is the previous value continuing
    past a delimiter, and is joined back on. When the first key sits
    straight after an opening bracket, the matching closer is the end of
    the pair list and is cut from the last value. Quoted values lose their
    quotes."""
    seg_re = _SEGMENT_KEY_EQ_RE if pair == "=" else _SEGMENT_KEY_COLON_RE
    segments = _split_top(line, delim)
    later = [m.group(1) for m in (seg_re.match(s) for s in segments[1:]) if m]
    raw: "OrderedDict[str, str]" = OrderedDict()
    repeated: List[str] = []
    overwritten: List[str] = []
    prelude: List[str] = []
    count = 0
    last: Optional[str] = None
    closer: Optional[str] = None
    for idx, seg in enumerate(segments):
        if last is None and idx > 0 and seg_re.match(seg):
            # The first pair follows a delimiter (prose before it held no
            # pair), so it opens its segment and may be several words.
            m = seg_re.match(seg)
            key, value = m.group(1), seg[m.end():]
            closer = _open_bracket_closer(_mask_quoted(delim.join(segments[:idx])))
        elif last is None:
            found = _first_key(seg, pair, later)
            if found is None:
                continue
            key, key_start, value_start = found
            closer = _open_bracket_closer(_mask_quoted(seg[:key_start]))
            value = seg[value_start:]
            if pair == "=":
                # Space-delimited pairs before the first key (RFC 5424
                # structured data, an MDC block, `id=5`) are real pairs.
                for pm in _KV_TOKEN_RE.finditer(_mask_quoted(seg[:key_start])):
                    pk = pm.group(1)
                    pv = seg[pm.start(2):pm.end(2)]
                    if pv.startswith('"') and pv.endswith('"') and len(pv) >= 2:
                        pv = pv[1:-1]
                    raw[pk] = pv
                    prelude.append(pk)
                    count += 1
        else:
            m = seg_re.match(seg)
            if not m:
                if seg.strip():
                    raw[last] += delim + seg
                continue
            key, value = m.group(1), seg[m.end():]
        if key in raw:
            repeated.append(key)
            overwritten.append(raw[key])
        raw[key] = value
        last = key
        count += 1
    if last is not None and closer:
        cut = raw[last].rfind(closer)
        if cut >= 0:
            raw[last] = raw[last][:cut]
    out: dict = {}
    # A value overwritten by a repeated key still counts: it can be the one
    # that hides a space-separated pair (subject=CN=a,C=GB issuer=CN=b,C=US).
    # A value opening with a quote is checked after its quoted run: in
    # `rhost="a b" mpid=5` the pair after the closing quote is hidden too.
    hides = any(
        _SPACE_PAIR_RE.search(_mask(v.strip(), "=:^"))
        for k, v in list(raw.items()) + [("", o) for o in overwritten] if k not in prelude
    )
    for key, value in raw.items():
        v = value.strip()
        if v.startswith('"') and v.endswith('"') and len(v) >= 2:
            v = v[1:-1].replace('\\"', '"').replace('""', '"')
        out[key] = v
    return _Reading(pair, delim, closer, out, tuple(dict.fromkeys(repeated)), hides, count,
                    tuple(dict.fromkeys(prelude)))


# A value glued to the next pair across a comma or semicolon (`a,b=c`).
_GLUED_RE = re.compile(r"[,;]\s*[A-Za-z_][\w.-]*=")
# One level of bracketed structured data (an RFC 5424 SD element).
_SD_SPAN_RE = re.compile(r"\[[^\[\]]*\]")


def _covers(r: _Reading, tokens: list, line: str) -> bool:
    """Whether a delimited reading keeps every key the space tokeniser
    read. A key of several words keeps the space reading's last word only
    when its other words are free text, never part of an earlier space
    value: `, Device IP Address=` keeps `Address`, but in
    `cookie=a;b;vpn cat=x` the `vpn` belongs to cookie's value, so
    `vpn cat` does not keep `cat`."""
    keys = set(r.pairs)
    spans = [(m.start(), m.end()) for m in tokens]
    for m in tokens:
        k = m.group(1)
        if k in keys:
            continue
        ok = False
        for rk in keys:
            if not rk.endswith(" " + k):
                continue
            head = rk[: -len(k)]
            start = m.start(1) - len(head)
            if start >= 0 and line[start:m.start(1)] == head and not any(
                a <= start < b for a, b in spans
            ):
                ok = True
                break
        if not ok:
            return False
    return True


def _kv_reading(line: str) -> Optional[_Reading]:
    """The line's key/value reading, or None when it has none.

    Three vendor shapes the generic reading (_generic_kv_reading) cannot
    read are tried around it, each behind its own gate:

    - a field-identifier list (_field_id_reading), tried first: keys that
      carry a four-digit identifier in brackets (`SrcIPAddr(1003)=v;`) or
      run glued by dashes (`-IfName=x-MACAddr=y`);
    - a JSON object as a value (`jsonCdr={...}`, _json_body): the object
      is cut out of the line before the rest is read, so a key spelled
      inside one of its strings is never a field;
    - a tight `KEY:value;` list with no space after the colon
      (_tight_colon_reading), tried only where the generic reading finds
      fewer than two pairs."""
    if _CEF_HEADER_RE.search(line) or _LEEF_HEADER_RE.search(line):
        return None
    fid = _field_id_reading(line)
    if fid is not None:
        return fid
    body = _json_body(line)
    if body is not None:
        key, obj, start, end = body
        rest = _generic_kv_reading(line[:start] + line[end:])
        pairs = {k: v for k, v in (rest.pairs if rest else {}).items() if k != key}
        pairs[key] = ""
        return _Reading("=", rest.delim if rest else " ", None, pairs,
                        rest.repeated if rest else (), False, len(pairs),
                        style="json", json_key=key, json_obj=obj)
    reading = _generic_kv_reading(line)
    if reading is None or reading.count < 2:
        tight = _tight_colon_reading(line)
        if tight is not None:
            return tight
    return reading


# --------------------------------------------------------------------
# Field-identifier lists: `Name(1003)=value;` and `-Key=value-Key=value`
# --------------------------------------------------------------------

# A key carrying a numeric field identifier in brackets between its name
# and the `=` (`SrcIPAddr(1003)=`). The vendor numbers its fields from
# 1001, so an identifier is four digits starting with 1: `item(1)=` in a URL,
# `f(x)=` in prose and a year (`Budget(2026)=`) are never one.
_FIELD_ID = r"\(1\d{3}\)"
_FIELD_ID_KEY = r"[A-Za-z][A-Za-z0-9_]+" + _FIELD_ID
# Where such a list starts: a key with an identifier, or a key straight
# after a dash, at the line start or after a space, a colon or a semicolon
# (the end of a syslog tag such as `%%10SHELL/6/SHELL_CMD:`).
_FIELD_ID_START_RE = re.compile(
    r"(?:^|(?<=[\s:;]))(?:-[A-Za-z][A-Za-z0-9_]+(?:" + _FIELD_ID + r")?|" + _FIELD_ID_KEY + r")[ \t]*="
)
# One key of the list at a position: an optional dash, the name, an
# optional identifier and the `=`, spaces allowed around it.
_FIELD_ID_TOKEN_RE = re.compile(r"-?([A-Za-z][A-Za-z0-9_]+)(?:\((1\d{3})\))?[ \t]*=[ \t]*")
# Where a value ends: a semicolon, or a dash glued to the value and
# followed by a key of two characters or more (`0000-5e00-532b-VLANID=`).
# A one-letter key is not one, so `Zone-A=guest` stays a value.
_FIELD_ID_END_RE = re.compile(r";|(?<=\S)-(?=[A-Za-z][A-Za-z0-9_]+(?:" + _FIELD_ID + r")?[ \t]*=)")
# A later key after a semicolon: a segment that is not a key is the value
# continuing when one follows, and free text after the list when none does.
_FIELD_ID_LATER_RE = re.compile(r";[ \t]*-?[A-Za-z][A-Za-z0-9_]+(?:" + _FIELD_ID + r")?[ \t]*=")
_FIELD_ID_MIN_IDS = 2
# The prelude before a lone dashed pair: the line start, or a network
# device's syslog tag and its colon (`%%10SHELL/5/SHELL_LOGIN:`,
# `%%10UDPI/6/USER-NETLOG(l):`), so an application's `app[123]: -config=x;`
# is not one.
_FIELD_ID_SINGLE_PRELUDE_RE = re.compile(
    r"(?:^|%%\d{2}[A-Za-z0-9_]+/\d/[A-Za-z0-9_-]+(?:\(\w+\))?:)[ \t]*$")


def _closing_brace(line: str, i: int) -> int:
    """Index of the `}` closing the `{` at ``i``, nesting counted, or -1."""
    depth = 0
    for k in range(i, len(line)):
        if line[k] == "{":
            depth += 1
        elif line[k] == "}":
            depth -= 1
            if depth == 0:
                return k
    return -1


def _field_id_reading(line: str) -> Optional[_Reading]:
    """The reading of a network-device list whose keys carry a field
    identifier (`Protocol(1001)=UDP;SrcIPAddr(1003)=192.0.2.1;`) or run
    glued by dashes (`-IfName=Ethernet1/0/4-MACAddr=0000-5e00-532a`), or
    None.

    Each field is named by its name alone; the identifiers (four digits
    starting with 1) are kept in the reading's ``ids``. Pairs are separated by
    `;`, or by a dash glued to the end of a value and followed by a key. A
    value opening with `{` runs to its closing brace, a `;` inside
    included. A `;` followed by text that is not a key ends the list when
    no key follows later on the line (`-User=ops1; Command is save`), and
    is part of the value when one does; the scaffold's capture stops at
    that `;` (references/extraction-recipes.md, Recipe 18, Limits).

    Gates: two keys with identifiers, or one dash glued between two pairs;
    two pairs at least, or one dashed pair at the line start or straight
    after a network device's syslog tag (`%%10SHELL/5/SHELL_LOGIN:`) whose
    value, holding no space, a `;` ends (the location `-DevIP=192.0.2.1;
    VTY logged in`); no space in a value a glued dash ends, so prose
    quoting a run is not one; and no `key=` pair before the list's first
    key, so a generic key/value line holding one such key keeps its own
    reading."""
    start_m = _FIELD_ID_START_RE.search(line)
    if not start_m:
        return None
    start = start_m.start()
    if _KV_TOKEN_RE.search(_mask_quoted(line[:start])):
        return None
    pairs: "OrderedDict[str, str]" = OrderedDict()
    ids: List[Tuple[str, str]] = []
    repeated: List[str] = []
    seps: List[str] = []
    pos, n = start, len(line)
    # Where the line's last `;key=` starts, found once, so a long run of
    # `;` segments that are not keys costs one pass.
    last_later = max((m.start() for m in _FIELD_ID_LATER_RE.finditer(line, start)), default=-1)
    while pos < n:
        m = _FIELD_ID_TOKEN_RE.match(line, pos)
        if not m:
            break
        key, kid = m.group(1), m.group(2)
        vstart = m.end()
        scan_from = vstart
        if line.startswith("{", vstart):
            close = _closing_brace(line, vstart)
            if close >= 0:
                scan_from = close + 1
        end_m = _FIELD_ID_END_RE.search(line, scan_from)
        vend = end_m.start() if end_m else n
        # A `;` that free text or a value's own `;` follows.
        while end_m and line[vend] == ";":
            after = vend + 1
            while after < n and line[after] in " \t":
                after += 1
            if after >= n or _FIELD_ID_TOKEN_RE.match(line, after):
                break
            if last_later < vend:
                break
            end_m = _FIELD_ID_END_RE.search(line, vend + 1)
            vend = end_m.start() if end_m else n
        if key in pairs:
            repeated.append(key)
        pairs[key] = line[vstart:vend].strip()
        if kid:
            ids.append((key, kid))
        if vend >= n:
            break
        if line[vend] == "-":
            if any(c.isspace() for c in pairs[key]):
                # A glued run's values hold no space; prose quoting a run
                # (`with -Context= / -Chassis=-Slot= preludes`) does.
                return None
            seps.append("-")
            pos = vend
            continue
        # A semicolon: the next key, or the end of the list.
        after = vend + 1
        while after < n and line[after] in " \t":
            after += 1
        if after < n and _FIELD_ID_TOKEN_RE.match(line, after):
            seps.append(";")
            pos = after
            continue
        break
    count = len(pairs) + len(repeated)
    # One dashed pair straight after a network device's syslog tag, ended
    # by `;` and free text (`%%10SHELL/5/SHELL_LOGIN: -DevIP=192.0.2.1; VTY
    # logged in`).
    single = (count == 1 and line[start] == "-" and bool(_FIELD_ID_SINGLE_PRELUDE_RE.search(line[:start]))
              and vend < n and line[vend] == ";"
              and bool(pairs[key]) and not any(c.isspace() for c in pairs[key]))
    if count < 2 and not single:
        return None
    if len(ids) < _FIELD_ID_MIN_IDS and "-" not in seps and not single:
        return None
    delim = "-" if seps.count("-") > seps.count(";") else ";"
    return _Reading("=", delim, None, dict(pairs), tuple(dict.fromkeys(repeated)), False,
                    count, style="field-id", ids=tuple(dict.fromkeys(ids)))


# --------------------------------------------------------------------
# A JSON object as a value: `jsonCdr={"seq":101,...}`
# --------------------------------------------------------------------

_JSON_BODY_KEY_RE = re.compile(r"(?<![\w.-])([A-Za-z_][\w.-]*)[ \t]*=[ \t]*\{")
# An object of three keys or more is a body; `payload={"a":1}` is a value.
_JSON_BODY_MIN_KEYS = 3
_JSON_DECODER = json.JSONDecoder()


def _json_body(line: str) -> Optional[Tuple[str, dict, int, int]]:
    """(key, object, start, end) for the first `key={...}` on the line
    (spaces allowed around the `=`) whose value parses as a JSON object of
    three keys or more, the object spanning line[start:end]; or None. The
    JSON decoder reads strings, escapes and nesting, so a `}` or a quote
    inside a string never ends the object early, and a truncated or
    single-quoted object is not one."""
    for m in _JSON_BODY_KEY_RE.finditer(line):
        start = m.end() - 1
        try:
            obj, end = _JSON_DECODER.raw_decode(line, start)
        except ValueError:
            continue
        if isinstance(obj, dict) and len(obj) >= _JSON_BODY_MIN_KEYS:
            return m.group(1), obj, start, end
    return None


# --------------------------------------------------------------------
# A tight `KEY:value;` list (no space after the colon)
# --------------------------------------------------------------------

# A key: a letter, then letters, digits or underscores, two characters at
# least, with one optional second word (`CIB ID`, `ACCESS TYPE`). No dot
# or hyphen, so a host name or a drive letter is not one.
_TIGHT_SEG_RE = re.compile(r"([A-Za-z][A-Za-z0-9_]+(?: [A-Za-z][A-Za-z0-9_]+)?):(?=\S|$)")
# The first key sits at the line start, or straight after the prelude's
# `]` or `)`, or the colon that follows one
# (`...USER_ACCESSRESULT(s)[0]:DEVICEMAC:`, `...[10]:[USER_INFO]DEVICEMAC:`).
# Never after a bare colon, so the `db8` of an IPv6 relay host
# (`2001:db8::10 %%01CM/...`) or the `mac` of a value holding `ldap:mac:`
# is not a key; the scaffold's capture takes the key after the same marks.
_TIGHT_FIRST_RE = re.compile(
    r"(?:^|(?<=[\])])|(?<=[\])]:))([A-Za-z][A-Za-z0-9_]+):(?=\S)")
_SPACED_COLON_SEG_RE = re.compile(r"\s*[A-Za-z_][\w.-]*:(?:\s|$)")
_EQ_SEG_RE = re.compile(r"\s*[A-Za-z_][\w.-]*=")
_TIGHT_MIN_PAIRS = 3


def _tight_colon_reading(line: str) -> Optional[_Reading]:
    """The reading of a `KEY:value;KEY:value;` list with no space after
    the colon or the semicolon, or None.

    Gates, each against a near miss: three pairs at least; the first key
    at the line start or straight after the prelude's `]` or `)`
    (_TIGHT_FIRST_RE); no space after any `;` and no `key: value` segment
    (the spaced shape is the generic reading's); no `key=` segment; a
    segment that is not a key (the value continuing past a `;`) at most
    one in three; and most keys written in capitals, as the vendor writes
    them, so `start:10:15:02;end:...` and `src:a;dst:b` stay as they were.
    A capitalised clock-time list (`START:10:15:02;END:...`) is read."""
    segs = _split_top(line, ";")
    if len(segs) < _TIGHT_MIN_PAIRS:
        return None
    first = _TIGHT_FIRST_RE.search(segs[0])
    if not first:
        return None
    raw: "OrderedDict[str, str]" = OrderedDict()
    keys: List[str] = []
    repeated: List[str] = []
    last = first.group(1)
    raw[last] = segs[0][first.end():]
    keys.append(last)
    cont = 0
    for seg in segs[1:]:
        if seg == "":
            continue
        if seg[:1].isspace() or _SPACED_COLON_SEG_RE.match(seg) or _EQ_SEG_RE.match(seg):
            return None
        k = _TIGHT_SEG_RE.match(seg)
        if not k:
            cont += 1
            raw[last] += ";" + seg
            continue
        last = k.group(1)
        if last in raw:
            repeated.append(last)
        raw[last] = seg[k.end():]
        keys.append(last)
    count = len(keys)
    if count < _TIGHT_MIN_PAIRS or cont * 3 > count:
        return None
    capitals = sum(1 for k in keys if not any(c.islower() for c in k))
    if capitals * 2 <= count:
        return None
    pairs = {k: v.strip() for k, v in raw.items()}
    return _Reading(":", ";", None, pairs, tuple(dict.fromkeys(repeated)), False, count,
                    style="tight")


def _generic_kv_reading(line: str) -> Optional[_Reading]:
    """The generic key/value reading, or None when the line has none.

    The space-delimited reading is the default and keeps the original
    tokeniser. A comma or semicolon reading replaces it only where it KEEPS
    EVERY KEY the space reading found (a key that is the tail of a longer,
    multi-word key counts: `Device IP Address` keeps `Address`), so no pair
    the space reading read is ever lost, and then only when either:

    - most space values before the last, two at least, carry that
      delimiter on their end (`k=v; k=v`, "(Task=vty0, Ip=...)", Cisco ISE):
      the space reading's own symptom;
    - or it reads more pairs, and the space reading does not already hold
      two or more pairs with at most one of them glued, by that delimiter,
      to a following pair (`src=a user=b dn=CN=x,OU=y`: one glued DN).

    Bracketed structured data before the body is left out of those two
    tests, and none of its values may hide a space-separated `key=`. A
    `key: value;` reading is considered only when no `=` reading outside
    quoted values finds two pairs, and counts no pair inside a quoted CSV
    cell."""
    if _CEF_HEADER_RE.search(line) or _LEEF_HEADER_RE.search(line):
        return None
    ws_pairs, ws_rep, ws_count = _parse_ws_kv(line)
    best: Optional[_Reading] = (
        _Reading("=", " ", None, ws_pairs, ws_rep, False, ws_count) if ws_pairs else None
    )
    masked = _mask_quoted(line)
    all_tokens = list(_KV_TOKEN_RE.finditer(masked))
    # Structured data counts as prelude only when pairs follow it; a list
    # wholly inside brackets ("[agent=..., view=...]") is the body itself.
    last_start = all_tokens[-1].start() if all_tokens else 0
    sd_spans = [m.span() for m in _SD_SPAN_RE.finditer(masked) if m.end() <= last_start]
    ws_tokens = [m for m in all_tokens if not any(a <= m.start() < b for a, b in sd_spans)]
    # Pairs the space reading really separates by a space: the first, and
    # every later one with whitespace straight before its key.
    spaced = [m for i, m in enumerate(ws_tokens) if i == 0 or masked[m.start() - 1].isspace()]
    best_delimited: Optional[_Reading] = None
    for d in (";", ","):
        if d not in line:
            continue
        r = _parse_delimited_pairs(line, d, "=")
        if r.hides_pair or len(r.pairs) < 2:
            continue
        if not _covers(r, all_tokens, line):
            continue
        glued_re = re.compile(re.escape(d) + r"\s*[A-Za-z_][\w.-]*=")
        glued = sum(1 for m in spaced if glued_re.search(m.group(2)))
        settled = len(spaced) >= 2 and glued <= 1
        heads = [m.group(2) for m in spaced[:-1]]
        ends = sum(1 for v in heads if v.endswith(d))
        # At least two values carrying the delimiter, and a strict majority:
        # a two-pair `a=x; b=y` stays as the space tokeniser reads it.
        trailing = ends >= 2 and ends * 2 > len(heads)
        if not (trailing or (len(r.pairs) > len(ws_pairs) and not settled)):
            continue
        if best_delimited is None or len(r.pairs) > len(best_delimited.pairs):
            best_delimited = r
    if best_delimited is not None:
        best = best_delimited
    eq_pairs = max(len(all_tokens), len(best_delimited.pairs) if best_delimited else 0)
    if eq_pairs < 2 and ";" in line:
        shielded = _parse_delimited_pairs(_mask_csv_cells(line), ";", ":")
        if len(shielded.pairs) >= 2 and (best is None or len(shielded.pairs) > len(best.pairs)):
            real = _parse_delimited_pairs(line, ";", ":")
            # Count only the pairs outside quoted CSV cells.
            best = real._replace(count=min(real.count, shielded.count))
    return best


# A quoted value holding a backslash-escaped quote (`msg="say \\"hi\\""`).
_ESCAPED_QUOTE_RE = re.compile(r'[=:]\s*"(?:[^"\\]|\\.)*\\"')


def kv_shape(text: str, fmt: str) -> Optional[dict]:
    """The key/value shape of the sample's records, for the worksheet: the
    majority reading over lines that carry a real kv body (the bare kv
    formats, or a syslog envelope or unknown line whose body was merged).

    ``mixed`` lists the other readings seen, and ``repeated_keys`` the
    keys that appear more than once on a line; both are left out when
    empty."""
    if fmt not in ("kv", "kv-comma", "kv-semicolon", "kv-colon", "kv-dash",
                   "syslog-3164", "syslog-5424", "unknown"):
        return None
    floor = 2 if fmt.startswith("kv") else _ENVELOPE_KV_MIN_TOKENS
    seen: List[_Reading] = []
    escaped = False
    trailing_brace = False
    for ln in _non_blank_lines(text):
        r = _kv_reading(ln)
        if r and r.count >= _reading_floor(r, floor):
            seen.append(r)
            escaped = escaped or bool(_ESCAPED_QUOTE_RE.search(ln))
            if r.json_key:
                body = _json_body(ln)
                trailing_brace = trailing_brace or bool(body and "}" in ln[body[3]:])
    if not seen:
        return None
    keys = [(r.pair, r.delim) for r in seen]
    pair, delim = max(dict.fromkeys(keys), key=keys.count)
    mine = [r for r in seen if (r.pair, r.delim) == (pair, delim)]
    closers = [r.closer for r in mine if r.closer]
    shape: dict = {
        "pair": pair,
        "delimiter": delim,
        "closer": max(dict.fromkeys(closers), key=closers.count) if closers else None,
    }
    if len(set(closers)) > 1:
        shape["closers"] = "".join(sorted(set(closers)))
    others = sorted({f"{p}{d}" for p, d in keys if (p, d) != (pair, delim)})
    if others:
        shape["mixed"] = others
    repeated = sorted({k for r in seen for k in r.repeated})
    if repeated:
        shape["repeated_keys"] = repeated
    if escaped:
        shape["escaped_quotes"] = True
    prelude = sorted({k for r in mine for k in r.prelude})
    if prelude:
        shape["prelude_keys"] = prelude
    # A vendor shape that half or more of the majority's lines take names
    # the patterns the scaffold writes (references/extraction-recipes.md,
    # Recipe 18). A field-identifier pattern also reads a plain `k=v;`
    # line, since its identifier is optional, so a tie goes to the shape.
    styles = [r.style for r in mine if r.style in ("field-id", "tight")]
    if styles:
        style = max(dict.fromkeys(styles), key=styles.count)
        if styles.count(style) * 2 >= len(mine):
            shape["style"] = style
    ids: dict = {}
    for r in mine:
        for name, kid in r.ids:
            ids.setdefault(name, set()).add(kid)
    if ids and shape.get("style") == "field-id":
        shape["key_ids"] = {name: sorted(v) for name, v in sorted(ids.items())}
    # A JSON object carried as a value: the key most lines carry it under,
    # every key when lines differ (json_bodies), the fields whose JSON key
    # holds a dot (json_dotted_keys: `$.a.b` would read nesting), and
    # whether text after the object holds a `}` (json_trailing_brace: the
    # scaffold's cut to the line's last `}` is then no JSON).
    bodies = [r.json_key for r in seen if r.json_key]
    if bodies:
        shape["json_body"] = max(dict.fromkeys(bodies), key=bodies.count)
        if len(set(bodies)) > 1:
            shape["json_bodies"] = sorted(set(bodies))
        dotted = sorted({path for r in seen if r.json_key
                         for path in _dotted_json_paths(r.json_key, r.json_obj)})
        if dotted:
            shape["json_dotted_keys"] = dotted
        if trailing_brace:
            shape["json_trailing_brace"] = True
    return shape


def _dotted_json_paths(prefix: str, obj) -> List[str]:
    """The flattened paths under ``prefix`` whose JSON key holds a dot,
    through nested objects (an array's elements are Pattern D' leaves)."""
    out: List[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            path = f"{prefix}.{k}"
            if "." in str(k):
                out.extend(_all_json_paths(path, v))
            else:
                out.extend(_dotted_json_paths(path, v))
    return out


def _all_json_paths(prefix: str, obj) -> List[str]:
    """The flattened paths _walk gives a value at ``prefix``: an object's
    leaves, else the path itself (a list is one field)."""
    if isinstance(obj, dict):
        return [p for k, v in obj.items() for p in _all_json_paths(f"{prefix}.{k}", v)]
    return [prefix]


# --------------------------------------------------------------------
# Flattening
# --------------------------------------------------------------------


_HEADER_PAIR_KEYS = ({"name", "value"}, {"key", "value"})


def _is_header_pair_array(arr: list) -> bool:
    """Detect ``[{name: X, value: Y}, ...]`` (or key/value) so the named
    items surface as fields rather than positional array entries."""
    if not arr or not all(isinstance(el, dict) for el in arr):
        return False
    for shape in _HEADER_PAIR_KEYS:
        if all(shape.issubset(el.keys()) for el in arr):
            return True
    return False


def flatten_record(rec: dict) -> "OrderedDict[str, object]":
    """Walk a single record into ``{path: value}`` leaf entries.

    Object arrays produce a synthetic entry with the array path (value
    is the list of inner dicts; the caller infers element schema and
    discriminator), AND per-leaf entries with ``[]`` in the path so a
    consumer can render ``transactions[].http.method``.

    Primitive arrays surface as a single entry with the path unchanged
    and value of type ``list`` (the type inference handles arrays).

    Header-pair arrays (``[{name: X, value: Y}, ...]``) also surface
    each ``name`` as a synthetic field at ``<path>[name=<X>]``.
    """
    out: "OrderedDict[str, object]" = OrderedDict()
    _walk(rec, "", out)
    return out


def _walk(value: object, path: str, out: "OrderedDict[str, object]") -> None:
    if isinstance(value, dict):
        for k, v in value.items():
            sub = f"{path}.{k}" if path else k
            _walk(v, sub, out)
        return
    if isinstance(value, list):
        if not value:
            out[path] = []  # type: ignore[assignment]
            return
        if all(isinstance(el, dict) for el in value):
            # Record the array shape itself.
            out[path] = value  # whole list for discriminator detection
            if _is_header_pair_array(value):
                # Surface each header by name as a synthetic field.
                for el in value:
                    pair = el if isinstance(el, dict) else {}
                    name = pair.get("name") or pair.get("key")
                    if name is None:
                        continue
                    syn_path = f"{path}[name={name}]"
                    out[syn_path] = pair.get("value")
            # Then descend into each element to gather inner leaf paths.
            arr_path = f"{path}[]"
            for el in value:
                _walk(el, arr_path, out)
            return
        # Primitive array (or mixed). Keep as a single leaf.
        out[path] = value
        return
    # Scalar leaf.
    out[path] = value


# --------------------------------------------------------------------
# Type inference
# --------------------------------------------------------------------


_IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")

# MAC address (six pairs of hex separated by colons) and bare clock
# times (``12:34`` / ``12:34:56`` / ``12:34:56.789``) both look hex-and-
# colons enough to fool a naive IPv6 check. Reject them up front so
# they fall through to the timestamp / string typing path instead.
_MAC_RE = re.compile(r"^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")
_CLOCK_TIME_RE = re.compile(r"^\d{1,2}:\d{2}(:\d{2})?(\.\d+)?$")

# Real IPv6 form. An optional leading hex segment of 1-4 chars,
# followed by 2-7 ``:[hex?]`` repetitions. Empty segments are allowed
# so the ``::`` shorthand (and bare ``::``) is captured by the same
# regex without a separate alternative. The colon-count guard below
# rejects ``1:2``-style two-segment near-misses.
_IPV6_RE = re.compile(
    r"^([0-9a-fA-F]{1,4})?(:[0-9a-fA-F]{0,4}){2,7}$"
)
_TIMESTAMP_PATTERNS = [
    # ISO-8601 with optional fractional and Z/+/-HH:MM offset
    re.compile(
        r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}"
        r"(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?$"
    ),
    # Common epoch-second / epoch-ms representations are caught by the
    # integer/float branch.
]


def infer_type(value: object) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "float"
    if isinstance(value, list):
        if value and all(isinstance(el, dict) for el in value):
            return "object-array"
        return "array"
    if isinstance(value, dict):
        return "object"
    if isinstance(value, str):
        s = value.strip()
        if not s:
            return "string"
        if _IPV4_RE.match(s):
            # Range-check the octets to avoid mis-tagging "999.999.999.999".
            octets = s.split(".")
            if all(0 <= int(o) <= 255 for o in octets):
                return "ip"
        if s.count(":") >= 2:
            # At least two colons rules out two-segment near-misses like
            # ``1:2`` that the IPv6 alternation would otherwise accept.
            # MAC and clock-time forms fall through to the timestamp /
            # string branches instead.
            if not (_MAC_RE.match(s) or _CLOCK_TIME_RE.match(s)):
                if _IPV6_RE.match(s):
                    return "ip"
        for pat in _TIMESTAMP_PATTERNS:
            if pat.match(s):
                return "timestamp"
        # Numeric-looking strings stay strings -- they are routed through
        # to_number() at extraction time; type inference reports the
        # observed wire type.
        return "string"
    return "string"


# --------------------------------------------------------------------
# Aggregation across records
# --------------------------------------------------------------------


def aggregate_fields(records: List[dict]) -> "OrderedDict[str, dict]":
    """Walk every record, accumulate first-seen leaf paths, capture a
    representative sample value (first non-null), tally type votes, and
    compute the per-path null/absence rate across the sample.

    ``null_rate`` is per top-level record. For paths inside an object-
    array, several elements within one record collapse to a single
    observation, so a 0.5 rate on a nested-array path means the path
    was absent or null in half the records, not in half the array
    elements.
    """
    total = len(records) or 1
    agg: "OrderedDict[str, dict]" = OrderedDict()

    for rec in records:
        flat = flatten_record(rec)
        for path, value in flat.items():
            entry = agg.get(path)
            if entry is None:
                entry = {
                    "paths_seen": 0,
                    "non_null_seen": 0,
                    "types": [],
                    "sample": None,
                    "in_object_array": ("[]" in path) or ("[name=" in path),
                    "raw_first_value": value,
                }
                agg[path] = entry
            entry["paths_seen"] += 1
            t = infer_type(value)
            entry["types"].append(t)
            if value is not None and t != "null":
                entry["non_null_seen"] += 1
                if entry["sample"] is None and not isinstance(value, (list, dict)):
                    entry["sample"] = value

    finalised: "OrderedDict[str, dict]" = OrderedDict()
    for path, entry in agg.items():
        # absence rate = (total_records - times_path_was_seen) / total
        # null rate at path = (times_seen_with_null) / total
        present = entry["paths_seen"]
        present_with_null = entry["paths_seen"] - entry["non_null_seen"]
        absent = total - present
        null_rate = (present_with_null + absent) / total

        # Pick the dominant non-null type, else null.
        type_counts: dict = {}
        for t in entry["types"]:
            type_counts[t] = type_counts.get(t, 0) + 1
        non_null = {k: v for k, v in type_counts.items() if k not in ("null",)}
        if non_null:
            chosen_type = max(non_null.items(), key=lambda kv: kv[1])[0]
        else:
            chosen_type = "null"

        leaf = _leaf_name(path)
        finalised[path] = {
            "path": path,
            "leaf": leaf,
            "type": chosen_type,
            "sample": entry["sample"],
            "null_rate": round(null_rate, 3),
            "in_object_array": entry["in_object_array"],
        }
    return finalised


def _leaf_name(path: str) -> str:
    """Return the last dot-separated segment, stripped of array / pair
    markers (``transactions[].http.method`` -> ``method``;
    ``http.headers[name=User-Agent]`` -> ``User-Agent``)."""
    # Strip array markers from the tail.
    if path.endswith("[]"):
        path = path[:-2]
    # ``[name=X]`` suffix -> use X
    m = re.search(r"\[name=([^\]]+)\]$", path)
    if m:
        return m.group(1)
    tail = path.split(".")[-1]
    tail = re.sub(r"\[\]$", "", tail)
    return tail


# --------------------------------------------------------------------
# Object-array discriminator detection
# --------------------------------------------------------------------


def find_object_arrays(records: List[dict]) -> List[dict]:
    """Identify every object-array path, and within each, flag low-
    cardinality keys whose values neatly partition the array elements
    (likely discriminators -- ``phase``, ``role``, ``type``, etc.)."""
    out: List[dict] = []
    array_paths: "OrderedDict[str, list]" = OrderedDict()

    for rec in records:
        _collect_object_arrays(rec, "", array_paths)

    for path, elements in array_paths.items():
        if not elements:
            continue
        # Tally values per key across all element dicts.
        per_key: dict = {}
        per_key_count: dict = {}
        for el in elements:
            if not isinstance(el, dict):
                continue
            for k, v in el.items():
                # Discriminators are scalar string or integer values.
                # ``bool`` is a subclass of ``int`` in Python and a binary
                # flag is not a useful discriminator, so it is excluded
                # explicitly. Integer values (HTTP status code, severity
                # level, etc.) are coerced to ``str`` so the existing
                # ``values: List[str]`` contract holds end-to-end.
                if isinstance(v, (str, int)) and not isinstance(v, bool):
                    per_key.setdefault(k, []).append(str(v))
                    per_key_count[k] = per_key_count.get(k, 0) + 1

        discriminator = None
        values: List[str] = []
        for k, vals in per_key.items():
            unique = sorted(set(vals))
            present_count = per_key_count.get(k, 0)
            # Low cardinality + present on most elements + at least two
            # distinct values is the signal.
            if 2 <= len(unique) <= 5 and present_count >= max(2, len(elements) // 2):
                # Prefer keys named like classic discriminators.
                if k.lower() in ("phase", "role", "type", "kind", "action", "direction"):
                    discriminator = k
                    values = unique
                    break
                if discriminator is None:
                    discriminator = k
                    values = unique

        out.append(
            {
                "path": f"{path}[]",
                "element_count": len(elements),
                "discriminator": discriminator,
                "values": values,
            }
        )
    return out


def _collect_object_arrays(
    value: object, path: str, out: "OrderedDict[str, list]"
) -> None:
    if isinstance(value, dict):
        for k, v in value.items():
            sub = f"{path}.{k}" if path else k
            _collect_object_arrays(v, sub, out)
        return
    if isinstance(value, list):
        if value and all(isinstance(el, dict) for el in value):
            out.setdefault(path, []).extend(value)
            arr_path = f"{path}[]"
            for el in value:
                _collect_object_arrays(el, arr_path, out)


# --------------------------------------------------------------------
# XDM candidate attachment
# --------------------------------------------------------------------


def attach_xdm_candidates(
    fields: "OrderedDict[str, dict]", reverse_index: dict, limit: int = 3
) -> None:
    """Look each field's leaf name up in the reverse anchor index. If
    the leaf misses, try a parent-qualified variant (e.g.
    ``http.method`` -> ``http_method``)."""
    for path, field in fields.items():
        leaf = field["leaf"]
        candidates = _lookup(reverse_index, leaf, limit)
        if not candidates:
            parent_qual = _parent_qualified(path)
            if parent_qual and parent_qual != leaf:
                candidates = _lookup(reverse_index, parent_qual, limit)
        field["xdm_candidates"] = candidates


def _lookup(reverse_index: dict, name: str, limit: int) -> List[dict]:
    key = normalise_synonym(name)
    if not key:
        return []
    raw = reverse_index.get(key, [])
    # Compact each candidate to the fields the worksheet documents.
    return [
        {
            "xdm_path": c["xdm_path"],
            "frequency": c["frequency"],
            "score": c["score"],
        }
        for c in raw[:limit]
    ]


def _parent_qualified(path: str) -> str:
    """Build a parent-qualified candidate name from a dotted path.

    ``transactions[].http.method`` -> ``http_method``
    ``session.user_id``           -> ``user_id``
    ``foo.bar.baz``               -> ``bar_baz``
    """
    bare = path.replace("[]", "")
    # Strip ``[name=X]`` segments entirely.
    bare = re.sub(r"\[name=[^\]]+\]", "", bare)
    parts = [p for p in bare.split(".") if p]
    if len(parts) < 2:
        return ""
    return f"{parts[-2]}_{parts[-1]}"


# --------------------------------------------------------------------
# Top-level profile builder
# --------------------------------------------------------------------


def recommend_pattern(fmt: str, arrays: list, shape: Optional[dict] = None,
                      pipe: bool = False) -> dict:
    """Map the detected format and object-array shape onto the A/B/C/D
    extraction patterns from references/extraction-patterns.md. Returns
    ``{"primary": str, "reason": str, "also": [str, ...]}``. ``shape`` is
    the worksheet's kv_shape, which adds advice for a key/value body
    carried inside a syslog envelope; ``pipe`` says the payload is a pipe
    table (_pipe_table)."""
    discriminated = [
        oa for oa in arrays if oa.get("discriminator")
    ]
    header_pairs = [
        oa for oa in arrays
        if any("[name=" in (v or "") for v in [oa.get("path", "")])
    ]
    also: List[str] = []

    if fmt in ("json", "jsonl"):
        primary = "A"
        reason = (
            "JSON sample: extract with json_extract_scalar(_raw_log, "
            '"$.path"). If the tenant pre-parses into typed top-level '
            "columns (so _raw_log is null), switch to Pattern D (arrow "
            "operator)."
        )
        for oa in discriminated:
            also.append(
                f"Pattern D' for the role-tagged array {oa['path']} "
                f"(discriminator '{oa['discriminator']}'): project one "
                "scalar at a time."
            )
        if not discriminated and arrays:
            also.append(
                "label/value pairs present -- consider Pattern C "
                "(regextract on the key/value structure) if paths are not "
                "fixed."
            )
    elif fmt in ("cef", "leef", "syslog-3164", "syslog-5424"):
        primary = "B"
        reason = (
            f"{fmt} is positional / syslog-wrapped: strip the envelope with "
            "regextract, then split + arrayindex for the positional fields. "
            "Wrap arrayindex output in to_string() before any downstream "
            "split / regextract."
        )
    elif fmt in ("kv-comma", "kv-semicolon", "kv-colon"):
        primary = "B"
        reason = (
            f"{fmt} is a key/value line delimited by a comma or semicolon: "
            "extract each key from _raw_log with one quote-aware regextract "
            "that stops at the delimiter, never [^\\s]+, which runs into "
            "the next pair (Recipe 17 in extraction-recipes.md)."
        )
    elif fmt == "kv-dash":
        primary = "B"
        reason = (
            "kv-dash is a key/value run glued by dashes (`-Key=v-Key=v`): "
            "extract each key from _raw_log with one regextract that ends the "
            "value at the next glued `-Key=` or `;` (Recipe 18 in "
            "extraction-recipes.md), never at a space or a fixed position."
        )
    elif fmt == "ssv":
        primary = "B"
        reason = (
            "ssv is positional data separated by semicolons: take each column "
            "by position with the quote-aware regextract of Recipe 17. A "
            "quoted ';' inside a column splits a plain split(_raw_log, \";\")."
        )
    elif fmt in ("hsv", "psv"):
        primary = "B"
        what = ("separated by '#'" if fmt == "hsv"
                else "a pipe table whose titles sit on rows of their own")
        reason = (
            f"{fmt} is positional data {what}: take each column by position "
            "with one regextract (Recipe 18 in extraction-recipes.md). Title "
            "rows reach the dataset as rows of their own."
        )
    elif fmt == "kv":
        primary = "A"
        reason = (
            "key=value parses into a top-level column; apply Pattern A with "
            "json_extract_scalar(to_string(<column>), \"$.path\") or read "
            "the parsed columns directly (Pattern D)."
        )
    elif fmt in ("csv", "tsv"):
        primary = "D"
        reason = (
            f"{fmt} parses into named top-level columns: reference them "
            "directly (Pattern D). If the row is carried whole in _raw_log, "
            "use Pattern B (split + arrayindex)."
        )
    else:
        primary = "?"
        reason = (
            "format not recognised; inspect the sample by hand and pick a "
            "pattern from references/extraction-patterns.md."
        )

    if fmt in ("syslog-3164", "syslog-5424") and shape:
        sep = {" ": "a space", ",": "a comma", ";": "a semicolon",
               "-": "a glued dash"}[shape["delimiter"]]
        if shape.get("style") or shape.get("json_body"):
            # A vendor shape: Recipe 18's captures, each anchored on its key.
            also.append(
                f"the payload is key{shape['pair']}value pairs delimited by {sep}: "
                "extract each key on its own token (Recipe 18), never at a fixed "
                "offset from the line start."
            )
        else:
            also.append(
                f"the payload is key{shape['pair']}value pairs delimited by {sep}: "
                "extract each key on its own token (Recipe 17), never at a fixed "
                "offset from the line start; Recipe 17's quote-aware scan from ^ "
                "assumes none."
            )
    if shape and shape.get("style") == "field-id":
        also.append(
            "keys carry a bracketed field identifier (Name(1003)=) or run glued "
            "by dashes: each field is named by its name, and its pattern reads "
            "the name with any identifier (Recipe 18)."
        )
    if shape and shape.get("style") == "tight":
        also.append(
            "a tight KEY:value; list with no space after the colon: each value "
            "runs to the next ;KEY: (Recipe 18), not Recipe 17's spaced capture."
        )
    if shape and shape.get("json_body"):
        also.append(
            f"{shape['json_body']}= carries a JSON object: regextract the object "
            "and read each key with json_extract_scalar (Recipe 18)."
        )
    if fmt in ("syslog-3164", "syslog-5424") and pipe:
        also.append(
            "the payload is a pipe table whose titles sit on rows of their own: "
            "take each column by position from the first '|' (Recipe 18), which "
            "no relay header holds."
        )
    return {"primary": primary, "reason": reason, "also": also}


# --------------------------------------------------------------------
# Authentication-event detection
# --------------------------------------------------------------------

# Mandatory XDM target set for the authentication story. Mirrors
# _AUTH_MANDATORY in lint_rule.py (which raises the advisory WARN-042).
# Kept here so the profiler can surface the checklist at analysis time.
# The recommended identity mirror: each of these user leaves has an
# xdm.<side>.identity.<leaf> twin that a rule is encouraged to assign
# from the same derivation, appended beside the user field. Canonical
# source: the "Recommended fields (the identity mirror)" table in
# references/authentication-mapping.md. Mirrored in lint_rule.py as
# _IDENTITY_MIRROR_LEAVES and in scaffold_rule.py as _AUTH_RECOMMENDED;
# a test pins the three lists together.
_AUTH_IDENTITY_MIRROR = [
    "xdm.source.identity.upn",
    "xdm.source.identity.identity_type",
    "xdm.source.identity.user_type",
    "xdm.source.identity.username",
    "xdm.source.identity.identifier",
    "xdm.source.identity.domain",
]

_AUTH_MANDATORY = [
    "xdm.source.ipv4",
    "xdm.source.port",
    "xdm.target.ipv4",
    "xdm.target.port",
    "xdm.target.resource.name",
    "xdm.network.ip_protocol",
    "xdm.event.type",
    "xdm.event.tags",
    "xdm.event.operation",
    "xdm.event.original_event_type",
    "xdm.event.outcome",
    "xdm.auth.service",
    "xdm.source.user.upn",
    "xdm.source.user.identity_type",
    "xdm.source.user.user_type",
]

# Field-name signal. The (?<![a-z]) / (?![a-z]) boundaries keep "auth"
# from matching inside "author" / "authority" / "authorize" while still
# firing on "auth_method", "x.auth.result", and similar leaf segments.
_AUTH_NAME_RE = re.compile(
    r"(?<![a-z])("
    r"logon|logoff|login|logout|signin|signon|sign_in|sign_on|"
    r"authentication|authorization|authorized|unauthorized|authz|"
    r"authn|auth|mfa|2fa|otp|sso|saml|oauth|oidc|"
    r"kerberos|ntlm|credential|password|passwd|upn|idp"
    r")(?![a-z])"
)

# Value signal. A representative value matches an authentication-specific
# token. Matched with word-ish boundaries rather than a raw substring:
# now that the value scan walks EVERY record's values (not just the first
# representative sample), a loose substring would false-fire on incidental
# matches ("sso" inside "lesson", "otp" inside "crypto", "saml" inside a
# hostname). The leading boundary allows "_" / "-" so vendor mnemonics
# such as ssh_user_login and cli_user_login_failed still match "login".
# The trailing (?![a-z0-9=]) guard excludes tokens that are immediately
# followed by "=": inside a syslog / kv message, "login=alice" is a FIELD
# NAME carrying user attribution (a proxy web log, for example), not a
# login event. Event descriptions ("Logged in Successfully",
# "action=login", "ssl-login") are unaffected.
_AUTH_VALUE_RE = re.compile(
    r"(?<![a-z0-9])("
    r"logon|logoff|login|logout|logged[ _-]?in|logged[ _-]?out|"
    r"sign[ _-]?in|sign[ _-]?on|signin|signon|"
    r"authentication|authenticated|auth success|auth failure|"
    r"authorization|authorized|unauthorized|"
    r"mfa|multi-factor|two-factor|2fa|otp|sso|saml|kerberos|"
    r"password|credential"
    r")(?![a-z0-9=])",
    re.IGNORECASE,
)

# Stop scanning once we have collected this many distinct signals. The
# detection result only needs a handful; a mixed multi-event log can carry
# hundreds of auth lines, and there is no value in walking them all.
_AUTH_SIGNAL_CAP = 24

# How many signals travel in the worksheet. The list is evidence for a verdict
# that has already been reached, so a sample is enough to audit it by.
_SIGNAL_SAMPLE = 12


def _signal_block(detected: bool, signals: List[dict], capped: bool = False) -> dict:
    """The common shape of a detector's result, with an honest count.

    ``signals`` is truncated for transport, so ``len()`` of what ships is the
    sample size, not the finding. Every section but syslog_relay used to report
    that truncated length as the total: a sample carrying 20 auth-named fields
    reported "12 signal(s)", and no larger number could ever be printed however
    many the log held. The count is taken here, before truncation.

    ``capped`` is passed by the detector, which is the only thing that knows
    whether it stopped early -- the per-record scan caps but the field-name scan
    does not, so comparing the count against the cap infers truncation that
    often did not happen.
    """
    return {
        "detected": detected,
        "signal_count": len(signals),
        "signal_count_capped": capped,
        "signals": signals[:_SIGNAL_SAMPLE],
    }


_ATTRIBUTION_LEAVES = {"login", "logon", "signin", "signon", "sign_in", "sign_on"}


def _is_attribution_field(info: dict) -> bool:
    """A field named only by a login noun whose sample is an account
    (contains "@" or a backslash) names WHO, not that a login happened."""
    leaf = str(info.get("leaf") or info.get("path") or "").lower()
    sample = info.get("sample")
    return (
        leaf in _ATTRIBUTION_LEAVES
        and isinstance(sample, str)
        and ("@" in sample or "\\" in sample)
    )


def detect_authentication(
    fields: dict, records: "Optional[List[dict]]" = None
) -> dict:
    """Auto-detect whether the sample is an authentication event.

    Two independent signals:
      * name  -- a discovered field/leaf path matches _AUTH_NAME_RE.
      * value -- a record value matches _AUTH_VALUE_RE.

    The value signal scans EVERY record when ``records`` is supplied,
    not just the first representative sample. This is essential for
    positional / syslog-wrapped formats (CEF, LEEF, RFC 3164/5424), where
    every line collapses into a single ``_message`` field: the auth lines
    are frequently a minority buried among unrelated traffic, so a
    first-record-only scan silently misses them. Falls back to per-field
    sample scanning when records are not supplied.

    Conservative and deterministic: returns the list of signals so the
    author can see why it fired, plus the mandatory XDM field set to map.
    Detection feeds the advisory WARN-042 in lint_rule.py -- it never
    blocks. See references/authentication-mapping.md."""
    signals: List[dict] = []
    capped = False
    seen: set = set()

    def _add(field: str, match: str, kind: str) -> None:
        key = (kind, field, match)
        if key not in seen:
            seen.add(key)
            signals.append({"field": field, "match": match, "kind": kind})

    # Name signal -- every discovered field path, except a login noun
    # holding an account (an email / UPN or DOMAIN\\user): that field is
    # user ATTRIBUTION, the same reading the value signal's trailing "="
    # guard gives "login=alice@example.com" inside a message. It matters
    # once a comma- or semicolon-delimited body surfaces as fields.
    for info in fields.values():
        path = info.get("path", "")
        m = _AUTH_NAME_RE.search(path.lower())
        if m and not _is_attribution_field(info):
            _add(path, m.group(1), "name")

    # Value signal -- scan all records when available, else fall back to
    # the per-field representative samples.
    if records:
        for rec in records:
            for path, value in flatten_record(rec).items():
                if not isinstance(value, str):
                    continue
                vm = _AUTH_VALUE_RE.search(value)
                if vm:
                    _add(path, vm.group(1).lower(), "value")
            if len(signals) >= _AUTH_SIGNAL_CAP:
                # Only a floor if records were actually left unscanned. Stopping
                # on the last one missed nothing, and reporting "24+" there would
                # be the same overclaim in the other direction.
                capped = rec is not records[-1]
                break
    else:
        for info in fields.values():
            sample = info.get("sample")
            if isinstance(sample, str):
                vm = _AUTH_VALUE_RE.search(sample)
                if vm:
                    _add(info.get("path", ""), vm.group(1).lower(), "value")

    detected = bool(signals)
    out: dict = _signal_block(detected, signals, capped)
    if detected:
        out["mandatory_fields"] = list(_AUTH_MANDATORY)
        out["recommended_fields"] = list(_AUTH_IDENTITY_MIRROR)
        out["guidance"] = (
            "Authentication signal detected. Map the full mandatory XDM "
            "field set for the authentication story (see "
            "references/authentication-mapping.md). Enforcement is advisory "
            "(lint WARN-042), never a block. Recommended on top of the "
            "mandatory set: mirror each user.* field listed above into its "
            "xdm.<side>.identity.* twin from the SAME derivation, appended "
            "beside the user assignment and never instead of it, so the "
            "Identity data model populates. The mirror is recommended, not "
            "required -- absence is never flagged."
        )
    return out


# --------------------------------------------------------------------
# Network-event detection
# --------------------------------------------------------------------

# Mandatory XDM target set for the network story. Mirrors
# _NETWORK_MANDATORY in lint_rule.py (which raises the advisory
# WARN-043). Canonical in-bundle source: the "Mandatory fields" table in
# references/network-mapping.md (the drift-guard test keeps all three
# aligned).
_NETWORK_MANDATORY = [
    "xdm.event.outcome",
    "xdm.event.type",
    "xdm.event.tags",
    "xdm.network.ip_protocol",
    "xdm.network.protocol_layers",
    "xdm.source.host.device_id",
    "xdm.source.ipv4",
    "xdm.source.ipv6",
    "xdm.source.is_internal_ip",
    "xdm.source.port",
    "xdm.source.sent_bytes",
    "xdm.target.host.device_id",
    "xdm.target.ipv4",
    "xdm.target.ipv6",
    "xdm.target.is_internal_ip",
    "xdm.target.port",
    "xdm.target.sent_bytes",
]

# Mandatory only where the network event carries an HTTP layer (proxy,
# web gateway, WAF, CASB, DNS-over-HTTPS). Mirrors
# _NETWORK_HTTP_MANDATORY in lint_rule.py.
_NETWORK_HTTP_MANDATORY = [
    "xdm.network.http.http_header.header",
    "xdm.network.http.http_header.value",
    "xdm.network.http.url_category",
]

# Network detection is deliberately more conservative than authentication
# detection: an IP or a port appears in almost every log, so transport
# fields alone NEVER mark a sample as a network event. Only distinctive
# traffic vocabulary counts as a name signal.
# The counter half is morphology-tolerant rather than an ever-growing
# alternation: vendors spell the same idea `sent_bytes`, `sentbytes`,
# `sentbyte` (FortiGate), `orig_bytes` (Zeek) and `bytes_out`. Matching
# the direction word plus the unit covers all of them, and still refuses
# a bare `srcip` / `policyid` / `duration` / `sessionid`.
_NETWORK_NAME_RE = re.compile(
    r"(?<![a-z])("
    r"firewall|netflow|flow|traffic|conn|connection|packets|packet|pkts|"
    r"(?:sent|rcvd|recv|received|in|out|orig|resp)_?"
    r"(?:bytes|byte|pkts|pkt|packets|packet)|"
    r"bytes_sent|bytes_received|sent_bytes|recv_bytes|bytes_in|bytes_out|"
    r"ip_protocol"
    r")(?![a-z])"
)

# The same traffic vocabulary, applied to VALUES -- but only to the value
# of a discriminator-ish field. FortiGate carries the story in
# `type="traffic"`, not in a field NAME, so a name-only scan misses it
# entirely. Gating on the field name is what keeps a stray "connection"
# inside a free-text `msg` from firing.
_DISCRIMINATOR_FIELD_RE = re.compile(
    r"(?:^|[._])(?:log)?(?:type|subtype|event_?type|category|class|logtype)$"
)
_NETWORK_VALUE_VOCAB_RE = re.compile(
    r"(?<![a-z])(firewall|netflow|flow|traffic|connection|session)(?![a-z])",
    re.IGNORECASE,
)

# Value signal, in two families. These carry detection on syslog /
# positional formats, where every line collapses into a single _message
# field and only values are visible.
#
# The ACTION family (allow / deny / drop / ...) counts ONLY under an
# action-ish field name (_ACTION_FIELD_RE); see the scan for why.
# Even then it is ambiguous:
# an AAA gateway (TACACS+, RADIUS, ISE) logs PERMIT / DENY as an
# AUTHENTICATION decision, with no transport flow behind it. So when the
# sample is already detected as an authentication event and the ONLY
# network evidence is action-family values -- no traffic vocabulary in
# the field names, no transport 5-tuple, no protocol-family token --
# detection is suppressed: the permit/deny belongs to the auth story.
# The PROTOCOL family (tcp / udp / icmp) is unambiguous flow evidence
# and always counts.
_NETWORK_ACTION_VALUE_RE = re.compile(
    r"(?<![a-z0-9])("
    r"allow|allowed|permit|permitted|deny|denied|drop|dropped|"
    r"block|blocked|reset|accept|accepted|reject|rejected"
    r")(?![a-z0-9=])",
    re.IGNORECASE,
)
_NETWORK_PROTO_VALUE_RE = re.compile(
    r"(?<![a-z0-9])(tcp|udp|icmp)(?![a-z0-9])",
    re.IGNORECASE,
)

# Many firewalls emit the IANA protocol NUMBER, not the name -- FortiGate
# sends `proto=6`. A bare integer is meaningless on its own, so this only
# counts when the field name is protocol-ish (_TUPLE_PROTO_RE), which
# stops every other integer column from firing.
_NETWORK_PROTO_NUMBERS = {
    "1": "icmp", "6": "tcp", "17": "udp",
    "47": "gre", "50": "esp", "58": "ipv6-icmp",
}

# Session-teardown dispositions. These are gated to an action-ish field
# NAME, unlike the allow / deny family above which scans every value: the
# bare word "timeout" appears inside exception strings and log prose
# (measured against tests/fixtures/nokia_nfmp.jsonl), and only its
# appearance as the value of an `action` field means a flow disposition.
_ACTION_FIELD_RE = re.compile(
    r"(?:^|[._])(?:action|act|disposition|verdict|outcome|result|"
    r"event_action|utmaction)(?:$|[._])"
)
_NETWORK_TEARDOWN_VALUE_RE = re.compile(
    r"^(?:close|closed|timeout|teardown|passthrough|server-rst|client-rst|"
    r"ip-conn)$",
    re.IGNORECASE,
)
# The subset that is unambiguously a TRANSPORT event and therefore lifts
# the AAA suppression below: an authentication gateway never emits a TCP
# reset. The rest (close / timeout / passthrough / teardown) stay inside
# the suppression, because a session on an auth gateway also closes and
# also times out.
_NETWORK_TEARDOWN_FLOW_ONLY_RE = re.compile(
    r"^(?:server-rst|client-rst|ip-conn)$", re.IGNORECASE
)

# Transport-pair evidence: TWO or more IPv4:port tokens inside one value
# string describe both ends of a connection (src=IP:PORT ... dst=IP:PORT)
# and are unambiguous flow evidence even without a protocol word. One
# lone IP:port is NOT enough -- diagnostic lines routinely quote a single
# peer ("request from 10.0.76.10:40548") without describing any flow.
_NETWORK_ENDPOINT_RE = re.compile(
    r"\b\d{1,3}(?:\.\d{1,3}){3}:\d{1,5}\b"
)

# Structural signal: a complete transport 5-tuple named in the schema --
# both endpoint addresses, a port, and a protocol. Any one of these alone
# is NOT a signal; only the complete tuple is.
_TUPLE_SRC_IP_RE = re.compile(r"(?:^|[._])(?:src|source|client)[._]?(?:ip|addr)")
_TUPLE_DST_IP_RE = re.compile(
    r"(?:^|[._])(?:dst|dest|destination|remote|server)[._]?(?:ip|addr)"
)
_TUPLE_PORT_RE = re.compile(r"(?:^|[._])[a-z_]*port(?:$|[._])")
_TUPLE_PROTO_RE = re.compile(r"(?:^|[._])proto(?:col)?(?:$|[._])")

_NETWORK_SIGNAL_CAP = 24


def detect_network(
    fields: dict,
    records: "Optional[List[dict]]" = None,
    auth_detected: bool = False,
) -> dict:
    """Auto-detect whether the sample is a network / traffic event.

    Deliberately conservative (an IP alone never fires). Three signals:
      * name      -- a field path carries distinctive traffic vocabulary
                     (firewall / flow / traffic / conn / packets / byte
                     counters), never a bare address or port name.
      * value     -- a record value matches the allow / deny action
                     family or a bare protocol name (tcp / udp / icmp).
                     Scans every record when supplied, which is what
                     carries detection on syslog formats where the whole
                     line is one _message value.
      * structure -- the complete transport 5-tuple is named: source
                     address, destination address, a port, and a
                     protocol all present in the field paths.

    Precision rule for AAA sources: when ``auth_detected`` is True and
    the only evidence is action-family values (permit / deny / ...),
    detection is suppressed -- on a TACACS+ / RADIUS / ISE gateway those
    words are the AUTHENTICATION outcome, not a network action, and the
    records carry no transport flow. Any name signal, structure signal,
    or protocol-family token lifts the suppression.

    Otherwise independent of detect_authentication: a VPN login carries
    both signals and receives both worksheet blocks (the event is BOTH
    stories; xdm.event.tags takes the union). Detection feeds the
    advisory WARN-043 in lint_rule.py -- it never blocks. See
    references/network-mapping.md."""
    signals: List[dict] = []
    capped = False
    seen: set = set()
    non_action_evidence = False

    def _add(field: str, match: str, kind: str) -> None:
        key = (kind, field, match)
        if key not in seen:
            seen.add(key)
            signals.append({"field": field, "match": match, "kind": kind})

    paths = [info.get("path", "") for info in fields.values()]

    # Name signal -- distinctive traffic vocabulary only.
    for path in paths:
        m = _NETWORK_NAME_RE.search(path.lower())
        if m:
            _add(path, m.group(1), "name")
            non_action_evidence = True

    # Structural signal -- the complete 5-tuple.
    lower_paths = [p.lower() for p in paths]
    if (
        any(_TUPLE_SRC_IP_RE.search(p) for p in lower_paths)
        and any(_TUPLE_DST_IP_RE.search(p) for p in lower_paths)
        and any(_TUPLE_PORT_RE.search(p) for p in lower_paths)
        and any(_TUPLE_PROTO_RE.search(p) for p in lower_paths)
    ):
        _add("(field set)", "src+dst+port+protocol", "structure")
        non_action_evidence = True

    # Value signal -- scan all records when available, else fall back to
    # the per-field representative samples.
    def _scan_value(path: str, value: str) -> None:
        nonlocal non_action_evidence
        lower_path = path.lower()
        pm = _NETWORK_PROTO_VALUE_RE.search(value)
        if pm:
            _add(path, pm.group(1).lower(), "value")
            non_action_evidence = True
        # IANA protocol number, only under a protocol-ish field name.
        if _TUPLE_PROTO_RE.search(lower_path):
            named = _NETWORK_PROTO_NUMBERS.get(value.strip())
            if named:
                _add(path, named, "value")
                non_action_evidence = True
        # Traffic vocabulary in the value of a discriminator field --
        # FortiGate's type="traffic" and friends.
        if _DISCRIMINATOR_FIELD_RE.search(lower_path):
            vm = _NETWORK_VALUE_VOCAB_RE.search(value)
            if vm:
                _add(path, vm.group(1).lower(), "value")
                non_action_evidence = True
        if len(_NETWORK_ENDPOINT_RE.findall(value)) >= 2:
            _add(path, "ip:port pair", "value")
            non_action_evidence = True
        # Action verbs count only where the field NAME licenses the
        # reading, as every other value signal above already requires.
        # The value alone cannot tell a disposition from a description:
        # "blocked" in an HTTP body sample or a cloud status message is
        # prose, and on one real source `android_id: "blocked"` reports
        # that the identifier is UNAVAILABLE, not that traffic was
        # stopped -- a named field whose name licenses nothing.
        #
        # "_message" is the exception, and it is not a loophole: it is
        # the whole raw line, carried when the record has NO parsed
        # fields at all. Positional formats (an AWS VPC Flow export is
        # the standard case) have no field names by construction, so
        # requiring one would mean never classifying them. Where names
        # exist the name decides; where none exist the line is all there
        # is.
        if _ACTION_FIELD_RE.search(lower_path) or lower_path == "_message":
            am = _NETWORK_ACTION_VALUE_RE.search(value)
            if am:
                _add(path, am.group(1).lower(), "value")
        # Session-teardown disposition, only under an action-ish name.
        if _ACTION_FIELD_RE.search(lower_path):
            stripped = value.strip()
            if _NETWORK_TEARDOWN_VALUE_RE.match(stripped):
                _add(path, stripped.lower(), "value")
                if _NETWORK_TEARDOWN_FLOW_ONLY_RE.match(stripped):
                    non_action_evidence = True

    if records:
        for rec in records:
            for path, value in flatten_record(rec).items():
                if isinstance(value, str):
                    _scan_value(path, value)
            if len(signals) >= _NETWORK_SIGNAL_CAP:
                capped = rec is not records[-1]
                break
    else:
        for info in fields.values():
            sample = info.get("sample")
            if isinstance(sample, str):
                _scan_value(info.get("path", ""), sample)

    # AAA precision rule: action-family words inside an authentication
    # context, with no other flow evidence, are the auth outcome
    # vocabulary (PERMIT / DENY), not a network action.
    if signals and auth_detected and not non_action_evidence:
        return {
            "detected": False,
            "signals": [],
            "suppressed": (
                "action-family values (permit / deny / ...) inside an "
                "authentication event with no transport-flow evidence; "
                "treated as the authentication outcome vocabulary, not a "
                "network action"
            ),
        }

    detected = bool(signals)
    out: dict = _signal_block(detected, signals, capped)
    if detected:
        out["mandatory_fields"] = list(_NETWORK_MANDATORY)
        out["guidance"] = (
            "Network signal detected. Map the full mandatory XDM field "
            "set for the network story (see references/network-mapping.md). "
            "Enforcement is advisory (lint WARN-043), never a block."
        )
    return out


# --------------------------------------------------------------------
# Process / command-execution detection
# --------------------------------------------------------------------

# Recommended (NOT mandatory) process fields the profiler surfaces. XDM
# has no process story tag, so this is advisory only -- see
# references/process-mapping.md and lint WARN-044. Mirrored in
# lint_rule.py's _PROCESS_RECOMMENDED.
_PROCESS_RECOMMENDED = [
    "xdm.source.process.name",
    "xdm.source.process.command_line",
    "xdm.source.process.pid",
    "xdm.source.process.executable.path",
]

# Strong name signal: distinctive process / command vocabulary in a field
# path. Word-ish boundaries keep "proc" out of "procedure" and "process"
# out of "processed". A bare pid is NOT here (it is weak corroboration
# only) -- a pid appears in countless non-process logs.
_PROCESS_STRONG_RE = re.compile(
    r"(?<![a-z0-9])("
    r"command[_ ]?line|cmdline|cmdset|command[_ ]?text|"
    r"process[_ ]?name|proc[_ ]?name|process[_ ]?path|"
    r"image[_ ]?path|exec[_ ]?path|executable|"
    r"script[_ ]?block|"
    r"process|proc|cmd"
    r")(?![a-z0-9])",
    re.IGNORECASE,
)

# Weak corroboration -- recorded when a strong signal is also present, but
# never enough to mark a sample as a process event on its own.
_PROCESS_WEAK_RE = re.compile(
    r"(?<![a-z0-9])(p?pid|parent[_ ]?process|thread[_ ]?id|ppid)(?![a-z0-9])",
    re.IGNORECASE,
)

# Value signal: an executable path or an .exe reference is unambiguous
# process evidence even when no field name carries process vocabulary
# (a positional syslog line, say).
_PROCESS_VALUE_RE = re.compile(
    r"[A-Za-z]:\\[^\s\"]*\.(?:exe|dll|ps1|bat|cmd|scr|vbs)\b"
    r"|/(?:usr|bin|sbin|opt)/[^\s\"]+"
    r"|(?<![a-z0-9])[\w.-]+\.exe(?![a-z0-9])",
    re.IGNORECASE,
)

# A command-accounting token inside a value: cmd= / command= / CmdSet=
# with a value. This carries detection on positional / syslog formats
# where the executed command lives inside the single _message value --
# e.g. TACACS+ "type=ACCOUNTING ... cmd=\"show bgp neighbors\"", which is
# a command execution, not an authentication event.
_PROCESS_CMD_VALUE_RE = re.compile(
    r'(?<![a-z0-9])(?:cmd|cmdset|command)\s*=\s*"?\S',
    re.IGNORECASE,
)

# Endpoint-telemetry shape: a Windows / Sysmon / EVTX record carries an
# event-id discriminator plus an event_data container or an event channel /
# provider. Used only to enrich process guidance (the channel/verb model);
# never a detection gate on its own.
_ENDPOINT_SHAPE_RE = re.compile(
    r"(?<![a-z0-9])(event[_ ]?id|eventid|event[_ ]?data|"
    r"channel|provider[_ ]?name|provider[_ ]?guid)(?![a-z0-9])",
    re.IGNORECASE,
)

_PROCESS_SIGNAL_CAP = 24


def detect_process(
    fields: dict,
    records: "Optional[List[dict]]" = None,
) -> dict:
    """Auto-detect a process or command-execution event.

    Conservative: a lone pid never fires. Signals:
      * name  -- a field path carries distinctive process / command
                 vocabulary (command_line, process_name, executable,
                 cmd, ...). A pid / ppid is weak corroboration only.
      * value -- a record value is an executable path, an .exe
                 reference, or a cmd= / command= / CmdSet= token.
                 Carries detection on positional / syslog formats where
                 the whole line is one value (a TACACS+ type=ACCOUNTING
                 cmd= line is a command execution, not authentication).

    Independent of the auth / network blocks. A TACACS+ / AAA
    command-accounting record carries a `cmd` token, so this block fires
    on it deliberately: an accounting record with a command is a command
    execution, not authentication -- map the command to
    xdm.target.process.command_line with xdm.event.type a process value
    and operation OPERATION_TYPE_AUDIT (see references/process-mapping.md).
    Only the AUTHEN (login) and AUTHOR shapes are authentication. Feeds
    advisory WARN-044; never blocks."""
    signals: List[dict] = []
    capped = False
    seen: set = set()
    strong = False

    def _add(field: str, match: str, kind: str) -> None:
        key = (kind, field, match)
        if key not in seen:
            seen.add(key)
            signals.append({"field": field, "match": match, "kind": kind})

    paths = [info.get("path", "") for info in fields.values()]

    for path in paths:
        m = _PROCESS_STRONG_RE.search(path.lower())
        if m:
            _add(path, m.group(1), "name")
            strong = True

    def _scan_value(path: str, value: str) -> None:
        nonlocal strong
        vm = _PROCESS_VALUE_RE.search(value)
        if vm:
            _add(path, "executable path", "value")
            strong = True
        if _PROCESS_CMD_VALUE_RE.search(value):
            _add(path, "cmd=", "value")
            strong = True

    if records:
        for rec in records:
            for path, value in flatten_record(rec).items():
                if isinstance(value, str):
                    _scan_value(path, value)
            if len(signals) >= _PROCESS_SIGNAL_CAP:
                capped = rec is not records[-1]
                break
    else:
        for info in fields.values():
            sample = info.get("sample")
            if isinstance(sample, str):
                _scan_value(info.get("path", ""), sample)

    # Weak corroboration is only added once a strong signal exists, so it
    # can never trip detection on its own.
    if strong:
        for path in paths:
            m = _PROCESS_WEAK_RE.search(path.lower())
            if m:
                _add(path, m.group(1), "weak")

    # An endpoint-telemetry shape (Windows Security / Sysmon / EVTX): an
    # event-id discriminator alongside an event_data container or a channel.
    # Recorded only to tailor guidance -- it never changes the detection gate.
    endpoint_shape = any(
        _ENDPOINT_SHAPE_RE.search(p.lower()) for p in paths
    )

    out: dict = _signal_block(strong, signals, capped)
    if strong:
        out["recommended_fields"] = list(_PROCESS_RECOMMENDED)
        guidance = (
            "Process / command-execution signal detected. Map the "
            "xdm.*.process.* family the log provides (see "
            "references/process-mapping.md). Recommended, not mandatory "
            "(advisory lint WARN-044). Set xdm.event.operation to the precise "
            "XDM_CONST.OPERATION_TYPE_* verb (PROCESS_CREATE, IMAGE_LOAD, "
            "FILE_REMOVE, REGISTRY_SET_VALUE, EXECUTION, ...); do not leave it "
            "blank when a verb fits. A TACACS+ / AAA command-accounting (cmd=) "
            "record is a command execution, not authentication: map the "
            "command to xdm.target.process.command_line with operation "
            "OPERATION_TYPE_AUDIT and no outcome. That record is also the "
            "canonical VIRTUALIZATION story member -- an operator, an action, "
            "and a thing the action was performed on is the (entity, action) "
            "pair that story baselines, and it had no story of its own before. "
            "Consider tagging it xdm.event.tags = arraycreate(\"VIRTUALIZATION\") "
            "-- a bare string, not a constant -- and mirroring the "
            "command to xdm.target.virtualization.task.name and the "
            "administered device to .vm.hostname, both from temps the rule "
            "already derives (see references/virtualization-mapping.md). "
            "Recommended, never mandatory: no advisory fires on its absence."
        )
        if endpoint_shape:
            out["endpoint_shape"] = True
            guidance += (
                " This looks like Windows / Sysmon / EVTX endpoint telemetry: "
                "classify each record on three fields -- xdm.event.type = the "
                "channel / source label, xdm.event.original_event_type = the "
                "per-event semantic name, xdm.event.operation = the verb -- and "
                "expect blank xdm.event.tags (there is no process story tag). "
                "A modelled endpoint record does NOT take the "
                "GOCORTEX_UNMODELLED catch-all."
            )
        out["guidance"] = guidance
    return out


def classify(auth_block: dict, network_block: dict, process_block: dict) -> dict:
    """Summarise the per-record classification picture for the sample.

    The auth / network / process detectors are sample-level, so a sample
    that trips more than one is carrying MORE THAN ONE record kind (a
    TACACS+ feed with logins AND command accounting, a firewall feed with
    flows AND VPN sign-ins). Classification is a per-RECORD decision, so
    this block reminds the author to branch xdm.event.type and
    xdm.event.tags per record and to catch-all everything the branches do
    not recognise -- never to stamp one story across the whole feed. See
    references/record-classification.md."""
    families = [
        name
        for name, block in (
            ("authentication", auth_block),
            ("network", network_block),
            ("process", process_block),
        )
        if block.get("detected")
    ]
    multi_kind = len(families) > 1
    detected = ", ".join(families) if families else "none recognised"
    guidance = (
        "Classify PER RECORD, not per sample. Detected kind(s): "
        f"{detected}. A dataset routinely mixes kinds, so decide "
        "xdm.event.type and xdm.event.tags on EACH record via if() over "
        "its own discriminators. xdm.event.tags carries story markers: six "
        "are closed XDM_CONST.EVENT_TAG_* constants (AUTHENTICATION / "
        "NETWORK / CLOUD / SAAS / ONPREM / VPN) and the virtualization "
        'marker is the BARE STRING "VIRTUALIZATION", which has no constant '
        "behind it (references/house-conventions.md). What is closed is the "
        "constant group, not the field; invent no EVENT_TAG_* member; "
        "end the if-chain with no default so an unrecognised record gets "
        "blank tags, never a guessed marker. Never drop a record: keep "
        "only filter _raw_log != null and give any record no branch "
        'matches the catch-all xdm.event.original_event_type = '
        '"GOCORTEX_UNMODELLED", so a datamodel search returns the same row '
        "count as the raw dataset. See references/record-classification.md."
    )
    return {
        "families_detected": families,
        "multi_kind": multi_kind,
        "guidance": guidance,
    }


# A field whose NAME references MITRE, or a value shaped like an ATT&CK id
# (T#### / T####.### / TA####), signals a MITRE reference in the log.
_MITRE_NAME_RE = re.compile(r"mitre|att.?ck|technique|tactic|\bttp\b", re.IGNORECASE)
_MITRE_VALUE_RE = re.compile(r"(?<![A-Za-z0-9])TA?\d{4}(?:\.\d+)?(?![0-9])")


def detect_mitre(fields: Dict[str, dict], records: List[dict]) -> dict:
    """Flag a MITRE ATT&CK reference in the log: a field NAME carrying
    mitre / att&ck / technique / tactic / ttp, or a value shaped like an
    ATT&CK id (T#### / TA####). Enrichment, not a record kind -- reports
    the target array fields and how to map. See references/mitre-mapping.md."""
    signals: List[dict] = []
    seen: set = set()
    for path, meta in fields.items():
        if _MITRE_NAME_RE.search(path) and ("name", path) not in seen:
            signals.append({"field": path, "kind": "name"})
            seen.add(("name", path))
        sample = meta.get("sample")
        if (
            isinstance(sample, str)
            and _MITRE_VALUE_RE.search(sample)
            and ("value", path) not in seen
        ):
            signals.append({"field": path, "kind": "value"})
            seen.add(("value", path))
    # No collection cap on the MITRE scan, so the count is a true total.
    out: dict = _signal_block(bool(signals), signals)
    if signals:
        out["target_fields"] = [
            "xdm.alert.mitre_techniques",
            "xdm.alert.mitre_tactics",
        ]
        out["guidance"] = (
            "MITRE ATT&CK reference detected (both target fields are Arrays). "
            "For explicit ids/names: scripts/mitre_map.py --kind technique "
            "--ids T1078,... (full crosswalk in assets/mitre_crosswalk.json, "
            "unresolved ids omitted). For a category / name / description "
            "field carrying tactic words: scripts/mitre_map.py --fuzzy-tactics "
            "--temp <column> emits a high-confidence keyword chain that "
            "collects EVERY matched tactic into xdm.alert.mitre_tactics. See "
            "references/mitre-mapping.md."
        )
    return out


# --------------------------------------------------------------------
# XTI tier: the party indicators a sample carries
# --------------------------------------------------------------------
#
# Reports what the WARN-063 advisory cannot see from rule text: which
# fields of the sample carry a party indicator, and the XTI field each
# belongs in (references/xti-mapping.md). Kept OUT of classify(): XTI is
# not a record kind, and every network sample would read as multi-kind if
# it were. Conservative by construction:
#   * an address is a value the stdlib ipaddress module accepts, minus
#     loopback, link-local, unspecified, multicast and netmask-shaped IPv4,
#     in a field whose name is not a version, build, firmware or mask, its
#     short forms included (ver, rev, mpver, fwver); a column that carries
#     both families lists both families' fields;
#   * a domain is NAME-gated (host, hostname, fqdn, domain, server name,
#     sni, query, qname, question) and shaped: a dot, an alphabetic final
#     label, no path, @ or colon, not a dotted-hex MAC. An identity or a
#     secret is never routed to an XTI field: a field named for an account
#     (user, account, subject, principal, upn, logon, realm) or a secret
#     (password, token, secret, credential, key) is skipped, and so is one
#     named only "domain" with no DNS, web, host or mail word beside it, so
#     an account domain or realm (Windows TargetDomainName, a Kerberos
#     realm) never reads as a party's FQDN. Only a query, qname or question
#     field is offered the DNS question; a field named host never is, and a
#     web host (cs_host, http_host, request_host, Host, hostname, dhost) is
#     offered xdm.target.host.fqdn, with Recipe 16's egress and ingress
#     note;
#   * a hash is NAME-gated (md5, sha, hash, digest, checksum) and the whole
#     value is 32 or 64 hex; 40 hex (SHA-1) has no XTI field; a hash of a
#     secret (password, token, key, salt) or a session or trace id is not a
#     file's. A Sysmon-style Hashes blob is split by its keys, and on an
#     image or driver load (a record carrying ImageLoaded, Sysmon 7 and 6)
#     it is the loaded module's, xdm.target.module.*, with no XTI field;
#   * an IPv4-mapped IPv6 address (::ffff:192.0.2.5, as Windows 4769 writes
#     its client) is reported as the IPv4 address it carries.
# The observer's columns (scripts/_xti.py) are listed apart and never as
# carried: an observer value never satisfies the tier. Free text (a syslog
# line's _message) is counted, never demanded, because a token there has no
# reliable side, and the envelope host is among its tokens.

_XTI_TOKEN_SPLIT_RE = re.compile(r"[^a-z0-9]+")
_XTI_CAMEL_RE = re.compile(r"([a-z0-9])([A-Z])")
_XTI_IP_SKIP = ("version", "build", "firmware", "release", "revision", "mask", "subnet",
                "cidr")
# A version written short (final review, F9): ver, vers and rev as a name
# token of their own, and <prefix>ver for these prefixes (Trend's mpver,
# fwver, swver). A word that merely ends in "ver" -- server, driver,
# receiver, resolver, observer -- is not one.
_XTI_VER_TOKENS = ("ver", "vers", "rev")
# Words that, beside "host", make a field the host a web request names.
_XTI_WEB_HOST_CONTEXT = ("http", "cs", "request", "req", "url", "uri", "web", "site")
_XTI_VER_RE = re.compile(r"^(?:mp|fw|sw|hw|os|app|eng|sig|pat|def|dat|ptn|agent|sensor|"
                         r"engine|kernel|rule)vers?$")
_XTI_SRC = ("src", "source", "client", "sender", "caller", "initiat", "attacker",
            "orig", "local", "laddr", "forwarded")
_XTI_DST = ("dst", "dest", "target", "server", "remote", "recipient", "resp",
            "peer", "victim", "raddr")
_XTI_MID = ("nat", "xlat", "translat", "proxy", "relay", "tranip")
_XTI_DOMAIN_NAMES = ("hostname", "fqdn", "domain", "servername", "sni", "qname",
                     "query", "question", "dhost", "shost")
_XTI_IDENTITY = ("user", "account", "subject", "principal", "upn", "logon", "realm",
                 "password", "passwd", "token", "secret", "credential", "apikey")
# A "domain" field is a DNS name only beside one of these words; otherwise it
# is an account domain, an identity (fix round, F7 / F20).
_XTI_DOMAIN_CONTEXT = ("dns", "query", "qname", "question", "url", "uri", "http",
                       "web", "sni", "fqdn", "host", "server", "site", "referer",
                       "referrer", "mail", "email", "sender", "recipient")
_XTI_HASH_NAMES = ("md5", "sha1", "sha2", "sha256", "sha512", "hash", "digest",
                   "checksum")
_XTI_HASH_SKIP = ("id", "uuid", "guid", "session", "trace", "request", "correlation",
                  "imphash", "ja3", "ja3s", "thumbprint", "fingerprint", "ssdeep",
                  "tlsh", "authentihash", "cert", "certificate", "password",
                  "passwd", "pwd", "token", "secret", "key", "apikey", "credential",
                  "salt", "hmac", "nonce")
_XTI_PROCESS = ("process", "image", "exe", "executable", "proc")
_XTI_CREATOR = ("parent", "initiating", "creator", "actor")
_XTI_MODULE = ("module", "dll", "loaded", "imageloaded", "attachment", "before")
_XTI_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_XTI_BLOB_RE = re.compile(r"\b(MD5|SHA1|SHA256|IMPHASH)=([0-9A-Fa-f]+)", re.IGNORECASE)
_XTI_DOMAIN_RE = re.compile(
    r"^(?=.{4,253}\.?$)[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)+\.?$")
_XTI_DOTTED_MAC_RE = re.compile(r"^[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}$")
_XTI_IP_TOKEN_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")


def _xti_tokens(path: str) -> List[str]:
    """Lower-case name tokens of a field path, split on punctuation and
    camelCase: ``event_data.SourceIp`` -> ``[event, data, source, ip]``."""
    return [t for t in _XTI_TOKEN_SPLIT_RE.split(_XTI_CAMEL_RE.sub(r"\1_\2", path).lower())
            if t]


def _xti_has(tokens: List[str], words: tuple) -> bool:
    return any(t.startswith(w) for t in tokens for w in words)


def _xti_versionish(tokens: List[str]) -> bool:
    """A field named for a version, a build, a mask or the like, whose
    dotted value is no address: version, firmware, ..., and the short
    forms ver, vers, rev, mpver, fwver."""
    return _xti_has(tokens, _XTI_IP_SKIP) or any(
        t in _XTI_VER_TOKENS or _XTI_VER_RE.match(t) for t in tokens)


def _xti_address(value: object) -> Optional[str]:
    """``"ipv4"`` / ``"ipv6"`` for a party-shaped address, else None."""
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        ip = ipaddress.ip_address(value.strip())
    except ValueError:
        return None
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast:
        return None
    if ip.version == 4:
        inverse = (~int(ip)) & 0xFFFFFFFF
        if (inverse & (inverse + 1)) == 0:  # contiguous ones: a netmask
            return None
        return "ipv4"
    return "ipv6"


def _xti_ip_party(tokens: List[str]) -> str:
    """The party a field's name gives, read from its leaf back to its root,
    so ``destination.ip`` is the target."""
    for tok in reversed(tokens):
        if tok in ("to",) or any(tok.startswith(w) for w in _XTI_DST):
            return "target"
        if tok in ("from",) or any(tok.startswith(w) for w in _XTI_SRC):
            return "source"
        if any(tok.startswith(w) for w in _XTI_MID):
            return "intermediate"
    return "unknown"


def _xti_ip_fields(version: str, party: str) -> List[str]:
    if party == "unknown":
        return [f"xdm.source.{version}", f"xdm.target.{version}"]
    return [f"xdm.{party}.{version}"]


def detect_xti(fields: dict, records: List[dict]) -> dict:
    """The party indicators a sample carries, field by field, with the XTI
    field each belongs in. See the block comment above and
    references/xti-mapping.md. Advisory; never blocks."""
    carried: "OrderedDict[tuple, dict]" = OrderedDict()
    no_home: "OrderedDict[str, str]" = OrderedDict()
    observer: "OrderedDict[str, str]" = OrderedDict()
    free_text = 0

    def add(path: str, family: str, party: str, xti: List[str], note: str = "") -> dict:
        key = (path, family)
        entry = carried.get(key)
        if entry is None:
            entry = {"field": path, "family": family, "party": party,
                     "xti_fields": [], "records": 0, "normalise": []}
            if party == "intermediate":
                entry["note"] = ("a DIFFERENT hop the record names only: the "
                                 "device's own interface, a source NAT on itself, "
                                 "is never mapped (O7)")
            carried[key] = entry
        # A column can carry both address families (a DNS server's client,
        # a Windows IpAddress): every family seen is listed (F16).
        for x in xti:
            if x not in entry["xti_fields"]:
                entry["xti_fields"].append(x)
        if note and note not in entry["normalise"]:
            entry["normalise"].append(note)
        return entry

    for rec in records:
        flat = flatten_record(rec)
        seen_in_record: set = set()
        # An image or driver load (Sysmon 7 and 6 carry ImageLoaded): its
        # keyed Hashes are the loaded module's, xdm.target.module.*, which
        # no XTI field reads (F17).
        module_load = any(_leaf_name(k).lower() == "imageloaded" for k in flat)
        for path, value in flat.items():
            if path == "_message":
                if isinstance(value, str) and any(
                        _xti_address(t) for t in _XTI_IP_TOKEN_RE.findall(value)):
                    free_text += 1
                continue
            leaf = _leaf_name(path)
            values = value if isinstance(value, list) else [value]
            values = [v for v in values if isinstance(v, str) and v.strip()]
            if not values:
                continue
            tokens = _xti_tokens(path)
            if is_observer_column(leaf):
                observer.setdefault(path, "names the device that wrote or relayed "
                                    "the record: xdm.observer.*, never an XTI field")
                continue
            if normalise_column(leaf) in RESIDENT_AGENT_COLUMNS:
                observer.setdefault(path, "an on-host sensor's own host: a party only "
                                    "on a host-scoped record, declared under "
                                    "OBSERVER AS PARTY")
                continue
            for v in values:
                v = v.strip()
                version = _xti_address(v)
                if version and not _xti_versionish(tokens):
                    party = _xti_ip_party(tokens)
                    entry = add(path, "ip", party, _xti_ip_fields(version, party))
                    seen_in_record.add((path, "ip"))
                    continue
                if _xti_has(tokens, _XTI_HASH_NAMES) and not any(
                        t in _XTI_HASH_SKIP for t in tokens):
                    pairs = _XTI_BLOB_RE.findall(v)
                    items = ([(alg.lower(), h) for alg, h in pairs] if pairs else
                             [("", v)] if _XTI_HEX_RE.match(v) else [])
                    for alg, h in items:
                        length = len(h)
                        sub = f"{path}[{alg.upper()}]" if alg else path
                        if alg == "imphash":
                            no_home.setdefault(sub, "an import hash, not the file's: no XTI field")
                            continue
                        if length == 40:
                            no_home.setdefault(sub, "a SHA-1: no XDM hash field takes one")
                            continue
                        if length not in (32, 64):
                            continue
                        algo = "md5" if length == 32 else "sha256"
                        if _xti_has(tokens, _XTI_MODULE):
                            no_home.setdefault(sub, "a loaded module's, an attachment's or a "
                                               "prior file's hash: no XTI field")
                            continue
                        if alg and module_load:
                            no_home.setdefault(sub, "on an image or driver load (it carries "
                                               "ImageLoaded), the loaded module's hash: "
                                               "xdm.target.module.*, which no XTI field "
                                               "reads; never a process or file field")
                            continue
                        if _xti_has(tokens, _XTI_CREATOR):
                            no_home.setdefault(sub, "the creating or acting process's hash: "
                                               "XTI reads the target process only; never "
                                               "copy a creator's hash there")
                            continue
                        if _xti_has(tokens, _XTI_PROCESS):
                            party = "process"
                            xti = [f"xdm.target.process.executable.{algo}"]
                        elif alg:
                            # A keyed blob (Sysmon's Hashes) is the image's
                            # on a process record and the file's on a file
                            # record; only the record class decides.
                            party = "unknown"
                            xti = [f"xdm.target.process.executable.{algo}",
                                   f"xdm.target.file.{algo}"]
                        else:
                            party = "file"
                            xti = [f"xdm.target.file.{algo}"]
                        note = "lowercase()" if any(c in "ABCDEF" for c in h) else ""
                        add(sub, "hash", party, xti, note)
                        seen_in_record.add((sub, "hash"))
                    if items:
                        continue
                joined = "".join(tokens)
                if any(w in joined for w in _XTI_DOMAIN_NAMES) or "host" in tokens:
                    if _xti_has(tokens, _XTI_IDENTITY):
                        continue
                    if "domain" in joined and not _xti_has(tokens, _XTI_DOMAIN_CONTEXT):
                        continue
                    if not _XTI_DOMAIN_RE.match(v) or _XTI_DOTTED_MAC_RE.match(v):
                        continue
                    if not re.search(r"[A-Za-z]{2,}\.?$", v):
                        continue
                    # A field named host is a host, never a DNS question,
                    # which only a query, qname or question field is (a
                    # requested web host's home is the FQDN, Recipe 16;
                    # final review F8 / F14). CEF's shost and dhost name
                    # their side.
                    hostish = any(t == "host" or t.endswith("host") or t == "hostname"
                                  for t in tokens)
                    # The host a web request names: a host field with an
                    # HTTP word beside it (cs_host, http_host, request_host,
                    # url_host) or nothing beside it (Host, hostname).
                    web_host = hostish and (
                        _xti_has(tokens, _XTI_WEB_HOST_CONTEXT)
                        or all(t in ("host", "hostname") for t in tokens))
                    requested = ""
                    if not hostish and _xti_has(tokens, ("query", "qname", "question", "dns")):
                        party, xti = "dns", ["xdm.network.dns.dns_question.name"]
                    elif _xti_has(tokens, _XTI_SRC) or "shost" in tokens:
                        party, xti = "source", ["xdm.source.host.fqdn"]
                    elif _xti_has(tokens, _XTI_DST) or _xti_has(tokens, ("sni",)) \
                            or "dhost" in tokens:
                        party, xti = "target", ["xdm.target.host.fqdn"]
                    elif web_host:
                        party, xti = "target", ["xdm.target.host.fqdn"]
                        requested = ("if this is the host a client requested, on "
                                     "egress it goes to xdm.target.host.fqdn as "
                                     "well as xdm.network.http.domain (Recipe "
                                     "16), and on ingress it is declared NOT "
                                     "MAPPED; it is never the DNS question")
                    else:
                        party, xti = "unknown", ["xdm.target.host.fqdn",
                                                 "xdm.source.host.fqdn"]
                    entry = add(path, "domain", party, xti,
                                'if(x = ".", x, rtrim(x, "."))' if v.endswith(".") else "")
                    if requested:
                        entry.setdefault("note", requested)
                    seen_in_record.add((path, "domain"))
        for key in seen_in_record:
            carried[key]["records"] += 1

    out: dict = {
        "detected": bool(carried),
        "carried": list(carried.values()),
        "no_xti_home": [{"field": k, "why": v} for k, v in no_home.items()],
        "observer": [{"field": k, "why": v} for k, v in observer.items()],
        "free_text": {"field": "_message", "records_with_addresses": free_text},
    }
    if carried or no_home or observer:
        out["guidance"] = (
            "XTI tier (references/xti-mapping.md): every party indicator a record "
            "carries reaches an XTI field of its family -- the address, domain or "
            "hash fields listed per carried field -- decided per record, never "
            "padded, and never from the observer's columns listed apart. Write an "
            "address kept in a host address array to its side's ipv4 / ipv6 as "
            "well; on a process create write the created image's hash to "
            "xdm.target.process.executable.* as well as the source (O8). "
            'Normalise as noted: lowercase() a hex hash, if(x = ".", x, '
            'rtrim(x, ".")) a DNS '
            "name's root dot; never an identity field. Free-text tokens are "
            "listed, never demanded. Lint advisory WARN-063; never blocks."
        )
    return out


# --------------------------------------------------------------------
# Relay / prepend advisory
# --------------------------------------------------------------------
#
# An intermediate syslog server prepends its own header to the payload, so
# a source arrives both direct and relay-wrapped. Two strong, low-false-
# positive signatures: a second <PRI> token (the relay wraps the whole
# original line), or a second RFC-3164 timestamp (the transport header plus
# a device that restates its own clock, e.g. Cisco WLC). A direct single-
# header line -- one <PRI>, one timestamp -- never matches, so normal Cisco
# syslog is not flagged. Advisory only: it points the author at the
# relay-aware Stage 0 and the token-anchoring hard rule (ERR-030); it does
# not change detected_format or classification.
_DOUBLE_PRI_RE = re.compile(r"<\d{1,3}>.*<\d{1,3}>")
_TS_3164 = r"[A-Za-z]{3}\s+\d{1,2}\s+\d{1,2}:\d{2}:\d{2}"
_DOUBLE_TS_RE = re.compile(_TS_3164 + r".*" + _TS_3164)


def detect_syslog_relay(text: str) -> dict:
    """Flag lines that show an intermediate-relay prepend (double <PRI> or a
    transport header in front of a device that restates its timestamp).
    Advisory; feeds the relay-aware Stage 0 + ERR-030 guidance."""
    signals: List[dict] = []
    for ln in _non_blank_lines(text):
        s = ln.strip()
        if _DOUBLE_PRI_RE.search(s):
            kind = "double-pri"
        elif _DOUBLE_TS_RE.search(s):
            kind = "wrapped-device-message"
        else:
            continue
        signals.append({"kind": kind, "sample": s[:80]})
    out: dict = {"detected": bool(signals), "signal_count": len(signals),
                 "signals": signals[:5]}
    if signals:
        out["guidance"] = (
            "Relay/prepend shape detected: an intermediate syslog server has "
            "prepended its own header. Capture the envelope relay-aware (the "
            "Stage 0 greedy ^.* prefix takes the origin host/PRI) and anchor "
            "every payload field on its own token, never at a fixed offset from "
            "^ (Recipe 17's quote-aware scan assumes none) -- so extraction "
            "is identical whether the record arrives direct or prepended. See "
            "references/syslog-envelope.md (HARD RULE); ERR-030 flags "
            "^-anchored body captures."
        )
    return out


def detect_cloud(fields: dict) -> dict:
    """Auto-detect a cloud audit-log source (AWS CloudTrail, Azure Activity /
    Entra sign-in, GCP Cloud Audit) by its distinctive JSON field paths.
    Conservative: each provider needs two corroborating markers so an ordinary
    JSON log that happens to carry one generic key does not trip it. Advisory --
    steers toward references/cloud-mapping.md; never blocks."""
    paths = " ".join(
        info.get("path", "").lower() for info in fields.values()
    )

    def has(*needles: str) -> bool:
        return all(n in paths for n in needles)

    provider = None
    if has("eventname") and (
        "eventsource" in paths or "useridentity" in paths
        or "recipientaccountid" in paths
    ):
        provider = "aws"
    elif (has("operationname") and ("resulttype" in paths or "calleripaddress" in paths)) \
            or (has("userprincipalname") and "conditionalaccessstatus" in paths):
        provider = "azure"
    elif has("protopayload", "methodname") or has("authenticationinfo", "principalemail"):
        provider = "gcp"

    out: dict = {"detected": provider is not None}
    if provider:
        out["provider"] = provider
        out["guidance"] = (
            f"Cloud audit-log source detected ({provider}). Map on the cloud "
            "model: xdm.event.type = the service, xdm.event.original_event_type "
            "= the raw action (eventName / operationName / methodName), "
            "xdm.event.operation = the verb DERIVED from the action-naming "
            "convention, and xdm.event.tags = CLOUD (plus AUTHENTICATION for a "
            "console login / interactive sign-in). Set xdm.source.cloud.provider "
            "reliably and set xdm.source.cloud.service only on a confident known "
            "match; otherwise record the raw service name in NOT MAPPED (never "
            "xdm.source.cloud.source_type -- it is banned, lint ERR-029). "
            "See references/cloud-mapping.md."
        )
    return out


def profile(source_path: str, text: str) -> dict:
    fmt = detect_format(text)
    try:
        records = parse_records(text, fmt)
    except (json.JSONDecodeError, ValueError) as exc:
        raise ValueError(f"could not parse {source_path} as {fmt}: {exc}") from exc

    fields = aggregate_fields(records)
    arrays = find_object_arrays(records)
    reverse_index = build_reverse_index(load_anchors())
    attach_xdm_candidates(fields, reverse_index)

    auth_block = detect_authentication(fields, records)
    network_block = detect_network(
        fields, records, auth_detected=bool(auth_block.get("detected"))
    )
    process_block = detect_process(fields, records)
    cloud_block = detect_cloud(fields)
    pipe = (_pipe_table(_non_blank_lines(text))
            if fmt in ("psv", "syslog-3164", "syslog-5424") else None)
    # A pipe table's cells are positional; a `;cause=16` inside one is no
    # key/value body.
    shape = None if pipe else kv_shape(text, fmt)
    out = {
        "source": source_path,
        "detected_format": fmt,
        "record_count": len(records),
        "recommended_pattern": recommend_pattern(fmt, arrays, shape, pipe=bool(pipe)),
        "classification": classify(auth_block, network_block, process_block),
        "authentication": auth_block,
        "network": network_block,
        "process": process_block,
        "cloud": cloud_block,
        "mitre": detect_mitre(fields, records),
        "xti": detect_xti(fields, records),
        "syslog_relay": detect_syslog_relay(text),
        "fields": list(fields.values()),
        "object_arrays": arrays,
    }
    if shape:
        out["kv_shape"] = shape
    if fmt in _DELIMITER_BY_FORMAT:
        columns = _delimited_rows(text, _DELIMITER_BY_FORMAT[fmt])[0]
        out["columns"] = columns
        out["header"] = not all(c == f"col_{i + 1}" for i, c in enumerate(columns))
    elif fmt == "hsv":
        columns = (_hash_table(_non_blank_lines(text)) or ([], []))[0]
        out["columns"] = columns
        out["header"] = not all(c == f"col_{i + 1}" for i, c in enumerate(columns))
    elif pipe:
        # The columns are the first title row's; pipe_table names the title
        # that marks a title row, which reaches a dataset as a row of its own.
        # A stream carrying a second title row (media records beside
        # signalling ones) lists every title row and the report types its
        # data rows carried: the same position is another column there.
        out["columns"] = pipe.titles
        out["header"] = True
        out["pipe_table"] = {"title_marker": pipe.titles[0]}
        if len(pipe.title_sets) > 1:
            out["pipe_table"]["title_sets"] = [
                {"titles": titles, "report_types": kinds}
                for titles, kinds in pipe.title_sets
            ]
    return out


# --------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------


def _signal_summary(section: dict, shown: int) -> str:
    """The count phrase for one detector, distinguishing total from sample.

    Falls back to the sample length only for a worksheet written before
    signal_count existed, where no better number survives.
    """
    total = section.get("signal_count", len(section.get("signals", [])))
    floor = "+" if section.get("signal_count_capped") else ""
    if shown < total:
        return f"detected -- {total}{floor} signal(s), showing {shown}"
    return f"detected -- {total}{floor} signal(s)"


def _format_text(worksheet: dict) -> str:
    rec = worksheet.get("recommended_pattern") or {}
    lines = [
        f"source:          {worksheet['source']}",
        f"detected_format: {worksheet['detected_format']}",
        f"record_count:    {worksheet['record_count']}",
        f"pattern:         {rec.get('primary', '?')} -- {rec.get('reason', '')}",
    ]
    for extra in rec.get("also", []):
        lines.append(f"                 also: {extra}")
    lines.extend(["", "fields:"])
    for f in worksheet["fields"]:
        cand = f.get("xdm_candidates") or []
        cand_str = (
            ", ".join(c["xdm_path"] for c in cand[:2]) if cand else "(no candidate)"
        )
        sample = f.get("sample")
        if isinstance(sample, str) and len(sample) > 40:
            sample = sample[:37] + "..."
        lines.append(
            f"  {f['path']:<48} {f['type']:<14} "
            f"null={f['null_rate']:<5} -> {cand_str}  sample={sample!r}"
        )
    auth = worksheet.get("authentication") or {}
    if auth.get("detected"):
        sample = auth.get("signals", [])[:5]
        rendered = ", ".join(f"{s['field']}({s['match']})" for s in sample)
        lines.append("")
        lines.append("authentication:")
        lines.append(f"  {_signal_summary(auth, len(sample))}: {rendered}")
        lines.append(
            "  map the mandatory set (advisory WARN-042): "
            + ", ".join(auth.get("mandatory_fields", []))
        )
        lines.append(
            "  recommended (identity mirror): "
            + ", ".join(auth.get("recommended_fields", []))
        )
    net = worksheet.get("network") or {}
    if net.get("detected"):
        sample = net.get("signals", [])[:5]
        rendered = ", ".join(f"{s['field']}({s['match']})" for s in sample)
        lines.append("")
        lines.append("network:")
        lines.append(f"  {_signal_summary(net, len(sample))}: {rendered}")
        lines.append(
            "  map the mandatory set (advisory WARN-043): "
            + ", ".join(net.get("mandatory_fields", []))
        )
    proc = worksheet.get("process") or {}
    if proc.get("detected"):
        sample = proc.get("signals", [])[:5]
        rendered = ", ".join(f"{s['field']}({s['match']})" for s in sample)
        lines.append("")
        lines.append("process / command execution:")
        lines.append(f"  {_signal_summary(proc, len(sample))}: {rendered}")
        lines.append(
            "  map the process family (advisory WARN-044): "
            + ", ".join(proc.get("recommended_fields", []))
        )
    mitre = worksheet.get("mitre") or {}
    if mitre.get("detected"):
        sample = mitre.get("signals", [])[:5]
        rendered = ", ".join(f"{s['field']}({s['kind']})" for s in sample)
        lines.append("")
        lines.append("mitre att&ck:")
        lines.append(f"  {_signal_summary(mitre, len(sample))}: {rendered}")
        lines.append("  " + mitre.get("guidance", ""))
    xti = worksheet.get("xti") or {}
    if xti.get("carried") or xti.get("observer") or xti.get("no_xti_home"):
        lines.append("")
        lines.append("xti (party indicators, references/xti-mapping.md):")
        for c in xti.get("carried", []):
            norm = ("  normalise: " + ", ".join(c["normalise"])) if c["normalise"] else ""
            note = ("  " + c["note"]) if c.get("note") else ""
            lines.append(
                f"  {c['field']:<40} {c['family']:<7} {c['party']:<12} -> "
                f"{' | '.join(c['xti_fields'])}  ({c['records']} record(s)){norm}{note}")
        for o in xti.get("observer", []):
            lines.append(f"  {o['field']:<40} observer: {o['why']}")
        for n in xti.get("no_xti_home", []):
            lines.append(f"  {n['field']:<40} no XTI field: {n['why']}")
        ft = (xti.get("free_text") or {}).get("records_with_addresses", 0)
        if ft:
            lines.append(f"  _message: {ft} record(s) carry an address in free text "
                         "(listed, never demanded)")
        if xti.get("guidance"):
            lines.append("  " + xti["guidance"])
    relay = worksheet.get("syslog_relay") or {}
    if relay.get("detected"):
        lines.append("")
        lines.append("syslog relay / prepend:")
        lines.append(
            f"  detected -- {relay.get('signal_count', 0)} line(s) show a "
            "prepended header"
        )
        lines.append("  " + relay.get("guidance", ""))
    clf = worksheet.get("classification") or {}
    if clf:
        lines.append("")
        lines.append("classification (per record):")
        fam = clf.get("families_detected") or []
        lines.append(
            "  detected kind(s): "
            + (", ".join(fam) if fam else "none recognised")
            + ("  [MULTI-KIND: classify per record]" if clf.get("multi_kind") else "")
        )
        lines.append("  " + clf.get("guidance", ""))
    if worksheet["object_arrays"]:
        lines.append("")
        lines.append("object_arrays:")
        for oa in worksheet["object_arrays"]:
            disc = (
                f"discriminator={oa['discriminator']} values={oa['values']}"
                if oa["discriminator"]
                else "no discriminator"
            )
            lines.append(f"  {oa['path']:<32} elements={oa['element_count']} {disc}")
    return "\n".join(lines)


class _ArgvErrorParser(argparse.ArgumentParser):
    """Make argparse exit with status 1 on argument errors, matching
    the script's documented exit-code contract (1 = argument error,
    2 = I/O / parse failure on the sample file)."""

    def error(self, message: str) -> None:
        self.print_usage(sys.stderr)
        sys.stderr.write(f"{self.prog}: error: {message}\n")
        sys.exit(1)


def main(argv: List[str]) -> int:
    ap = _ArgvErrorParser(
        prog="profile_log.py",
        description="Static profiler for raw vendor log samples. "
        "Emits a JSON worksheet describing format, fields, types, "
        "null rates, object-array discriminators, and ranked XDM "
        "candidate suggestions.",
    )
    ap.add_argument("sample", help="path to a raw log sample file")
    ap.add_argument(
        "--format",
        choices=("json", "text"),
        default="json",
        help="output format (default: json)",
    )
    args = ap.parse_args(argv[1:])

    path = Path(args.sample)
    if not path.is_file():
        sys.stderr.write(f"error: {path} not found or not a file\n")
        return 2
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        sys.stderr.write(f"error: cannot read {path}: {exc}\n")
        return 2

    try:
        worksheet = profile(str(path), text)
    except ValueError as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 2

    if args.format == "json":
        sys.stdout.write(json.dumps(worksheet, indent=2, default=_json_default) + "\n")
    else:
        sys.stdout.write(_format_text(worksheet) + "\n")
    return 0


def _json_default(obj: object) -> object:
    # Object arrays carry the raw list-of-dicts so discriminator
    # detection can read it; the JSON serialiser handles those
    # natively. Anything else unexpected becomes a string.
    return str(obj)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
