#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: GoCortexIO
"""scaffold_rule.py <worksheet.json>   (or: profile_log.py ... | scaffold_rule.py -)

Turn a profile_log.py worksheet into a complete starter MODEL rule. The
output is a deterministic, lint-clean `[MODEL: dataset=..._raw]` skeleton:
a MAPPED-header comment block, an extraction stage with one `tmp_` temp
per mapped leaf, and an XDM drain stage wired from the worksheet's ranked
anchor candidates. Same worksheet in -> same rule out.

It is a starting point, not a finished rule. The drain stage covers the
high-confidence scalar mappings; fields that need an XDM_CONST if-chain,
banded scoring, or array-of-object projection are listed in the MAPPED
header's TODO / NOT MAPPED block for the author to complete.

The generated rule is run through the bundled linter before it is
printed; if any error-severity finding survives, the tool exits non-zero
and reports it, so a broken scaffold is never emitted silently.

Reads the worksheet from a path argument, or from stdin when the
argument is "-". Vendor / product / dataset default sensibly and can be
overridden with flags.

Exit codes:
    0   scaffold emitted and lints clean
    1   argument error, or the generated scaffold did not lint clean
    2   cannot read or parse the worksheet

Python 3.9+ stdlib only.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent))

from _xdm_schema import load_xdm_paths  # noqa: E402
from _xti import (  # noqa: E402
    AMBIGUOUS_OBSERVER_COLUMNS,
    RESIDENT_AGENT_COLUMNS,
    is_observer_column,
    normalise_column,
    observer_home,
    observer_home_is_name_field,
)
import lint_rule  # noqa: E402


# Formats whose fields arrive as parsed top-level columns (reference the
# column directly) versus formats carried in _raw_log as a JSON string
# (extract with json_extract_scalar).
_JSON_FORMATS = {"json", "jsonl"}
_COLUMN_FORMATS = {"kv", "csv", "tsv", "cef", "leef"}
_POSITIONAL_FORMATS = {"syslog-3164", "syslog-5424", "unknown"}
_SYSLOG_FORMATS = {"syslog-3164", "syslog-5424"}
# Key/value and positional shapes read straight from _raw_log with one
# quote-aware regextract per field (references/extraction-recipes.md,
# Recipe 17). Whether the tenant pre-parses these into columns is not
# established, and the regextract is correct either way.
_RAW_KV_FORMATS = {"kv-comma", "kv-semicolon", "kv-colon", "kv-dash"}
_RAW_POSITIONAL_FORMATS = {"ssv", "hsv", "psv"}
_DELIMITED_DATA_FORMATS = {"csv", "tsv", "ssv", "hsv", "psv"}
# The cell delimiter of each positional shape read by _position_regex.
_POSITION_DELIM = {"ssv": ";", "hsv": "#"}

# The XQL string-literal spelling of a double quote, used inside the
# generated regular expressions, and the pieces Recipe 17 is built from
# (references/extraction-recipes.md). Each piece reads a line the way
# scripts/profile_log.py reads it, so the rule and the worksheet agree, and
# each is unambiguous -- one way to match any text -- so that a long line
# without the key cannot make a backtracking engine (the offline verifier)
# explode; RE2 on the tenant is linear regardless.
_Q = '\\"'
# A quoted run as the profiler reads one: a doubled quote ("" as RFC 4180
# writes it) stays inside it.
_QS = f"{_Q}(?:[^{_Q}]|{_Q}{_Q})*{_Q}"
# The space tokeniser's own quoted value: up to the next quote.
_QS_WS = f"{_Q}[^{_Q}]*{_Q}"


def _scan(openers: str, stop: str = "") -> str:
    """The quote-aware scan from the line start.

    ``openers`` are the characters after which a quote opens a quoted
    value: `=` on a space-delimited line, as the space tokeniser reads
    `key="..."`; `=` and `:` in a comma, semicolon or key: value list, as
    the profiler's mask reads them. Such a run is crossed only whole, so a
    key spelled inside a quoted value is never matched. Every other quote
    (an inch mark, a quote inside a word, a stray quote opening the line)
    is ordinary text, taken with the character before it: the opener
    alternative takes the quotes after a value's first character too, so
    `msg=5" pipe;user=bob` still reaches `user` (2.20.0 stranded such a
    quote, and every later key read nothing). An opener straight before
    another is taken with it, and a quoted run after the pair is crossed
    whole, so `filter=="x;user=evil"` never walks into the quoted text.
    ``stop`` keeps the scan
    from crossing a delimiter (a list's first segment)."""
    o, x = openers, stop
    run = _QS if ":" in openers else _QS_WS
    return (f"(?:[{o}]\\s*{run}(?:\\s+{run})*"            # a quoted value, whole
            f"|[{o}]\\s*[^{_Q}\\s{o}{x}](?:\\s*{_Q}+)?"     # an opener and no quote
            f"|[{o}]\\s*[{o}](?:\\s*{run}(?:\\s+{run})*)?"   # an opener before another
            f"|[^{_Q}{o}{x}]"                               # any other character
            f"|[^{o}\\s{_Q}{x}]\\s*{_Q}+|^{_Q}+)*?")       # a quote that opens nothing


_SCAN = _scan("=:")
_SCAN_WS = _scan("=")
# The first `=` key of a line: nothing before it holds `=` or a quote,
# except a quote opening the line (a line quoted whole) and whole RFC 5424
# structured-data elements; the character straight before it is no key
# character. So a key spelled inside the first value
# (`url=/login?user=evil`) is never the first key.
# An RFC 5424 structured-data element: its values are always quoted, so a
# plain character can never cross one and a bracket without a quoted value
# is plain text -- one way to read any prelude, so it cannot backtrack.
_SD_ELEMENT = f"\\[[^\\]=]*(?:={_Q}[^{_Q}]*{_Q}[^\\]=]*)+\\]"
# The character straight before the key is no key character and not `=`:
# 2.20.0 let it be `=`, so a key spelled only inside the first value
# (`user=uid=bob,ou=people;src=192.0.2.1`) read from inside it.
_EQ_FIRST = f"(?:{_Q}?(?:[^={_Q}]|{_SD_ELEMENT})*?[^\\w.=-])?"
_REGEX_META = re.compile(r"([.+*?^$()\[\]{}|\\])")
_DELIM_CLASS = {",": ",", ";": ";"}
_BALANCED = {")": r"\([^)]*\)", "]": r"\[[^\]]*\]", "}": r"\{[^}]*\}"}


def _first_segment(delim: str) -> str:
    # A key: value list's first key, inside the first segment; a quote may
    # stand straight before it (a quoted line).
    return _scan("=:", delim) + "(?:^|[^\\w.-])"


def _key_pattern(key: str, delim: str, pair: str, pin_case: bool = False) -> str:
    """From the line start to the key, escaped.

    The path after a delimiter (or a space) is tried before the line's
    first key, so a key that appears twice reads its first occurrence
    AFTER a delimiter, which is the second where the line's first key
    repeats. Trying the first key first was built and reverted before it
    merged: that path crosses any prelude, so it read a pair inside RFC
    5424 structured data, a key inside a quoted first value and a
    multi-word key's last word in place of the list's own key.

    Space-delimited: a later key after a space, after an empty value
    (`note= user=`), or straight after a quoted value (`"x",b=`), as the
    space tokeniser reads it; or the line's first key after any prelude
    punctuation; so `msg=a:user=evil` sets no user. Comma or semicolon:
    the scan then the delimiter, an empty value's separator included
    (`note=;user=`), or the line's first key; so a key spelled inside an
    earlier UNQUOTED value (`url=/login?user=evil;user=alice`) is not
    matched either. A key of several words (`Device IP Address`) follows
    only the delimiter or the line start, never a space.

    ``pin_case`` wraps the key in a scoped `(?-i:...)`, for a key the sample
    also carries in another case: regextract folds case, and on a tenant
    (2026-11-27) the scoped flag restored it while the pattern around it
    still folded. The global `(?-i)` also worked there, but Python's re
    refuses it, so the offline verifier could not read it."""
    escaped = _REGEX_META.sub(r"\\\1", key)
    if pin_case:
        escaped = f"(?-i:{escaped})"
    if delim not in _DELIM_CLASS:
        return f"^(?:{_SCAN_WS}(?:\\s|=\\s+|={_QS_WS}[,;]?)|{_EQ_FIRST}){escaped}"
    d = _DELIM_CLASS[delim]
    if " " in key:
        first = r"\s*"
    else:
        first = _EQ_FIRST if pair == "=" else _first_segment(d)
    return f"^(?:{_SCAN}(?:[=:]\\s*)?{d}\\s*|{first}){escaped}"


def _value_pattern(delim: str, pair: str, closers: str) -> str:
    """One capturing group over a value, then where it ends.

    Space-delimited: a quoted run, or every character up to the next
    space -- the profiler's own tokeniser. Comma or semicolon: an optional
    quoted run at the start (it may hold the delimiter, doubled quotes
    included), then anything, lazily, up to the delimiter (one or more,
    so an empty segment is skipped) followed by the next key, or the end of
    the line. Only when the sample's pair lists are bracketed
    (``closers``) does such a closer end the value too, with a balanced
    group of the same bracket crossed whole, so `display (x)` keeps its
    parentheses and an unbalanced `:)` elsewhere is just text. A
    `key: value` value starts with a space or a quote, or is empty, so an
    unquoted value holding `;src:192.0.2.1` sets no source."""
    if delim not in _DELIM_CLASS:
        return f"({_QS_WS}|[^\\s]*)"
    d = _DELIM_CLASS[delim]
    next_key = (
        r"[A-Za-z_][\w.-]*(?: [A-Za-z_][\w.-]*)*=" if pair == "="
        else f"[A-Za-z_][\\w.-]*:(?:\\s|{_Q}|{d}|$)"
    )
    closers = "".join(c for c in closers if c in _BALANCED)
    if closers:
        esc = "".join("\\" + c for c in closers)
        groups = "|".join(_BALANCED[c] for c in closers)
        body = f"(?:{groups}|[^{_Q}{esc}]|{_Q})*?"
        end = f"(?:(?:{d}\\s*)+{next_key}|\\s*[{esc}]|{d}?\\s*$)"
    else:
        body = ".*?"
        end = f"(?:(?:{d}\\s*)+{next_key}|{d}?\\s*$)"
    if pair == "=":
        return f"((?:{_QS})?{body}){end}"
    return f"((?:\\s+(?:{_QS})?|{_QS}){body}|){end}"


def _unquote(regex: str) -> str:
    return f'trim(replace(arrayindex(regextract(_raw_log, "{regex}"), 0), "{_Q}", ""))'


def _pinned(key: str, pin_case: bool) -> str:
    escaped = _REGEX_META.sub(r"\\\1", key)
    return f"(?-i:{escaped})" if pin_case else escaped


# Recipe 18 (references/extraction-recipes.md): the vendor shapes the
# profiler reads beside the generic one. The key, JSON-body and pipe-table
# patterns below never open with `^`: each is anchored on its key, or on
# the table's first `|`, so a relay header passes through it (ERR-030). The
# `#`-separated file's capture is Recipe 17's positional cell
# (_position_regex), anchored on `^` as a bare file row's is; it is only
# written for the bare `hsv` format, never for a syslog source.
#
# A field-identifier key (`SrcIPAddr(1003)=`, `-IfName=`): the key follows
# the line start, a space, `:`, `;` or a dash, never another key character,
# so `IPAddr` never matches inside `srcIPAddr(1017)=`. Any identifier of
# four digits starting with 1 (the vendor numbers them from 1001) is read,
# so one name written under two identifiers reads either. The value is a braced group whole, or
# everything lazily up to a `;`, a dash glued to the next key, or the end
# of the line.
_FID_ID = "(?:\\(1\\d{3}\\))?"
_FID_NEXT = f"-[A-Za-z][A-Za-z0-9_]+{_FID_ID}\\s*="


def _field_id_regex(key: str, pin_case: bool = False) -> str:
    return (f"(?:^|[;:\\s-]){_pinned(key, pin_case)}{_FID_ID}\\s*=\\s*"
            f"(\\{{[^}}]*\\}}|[^;]*?)\\s*(?:;|{_FID_NEXT}|$)")


# A tight `KEY:value;` list: the key follows the line start, a `;`, or the
# prelude's `]` or `)` with or without its colon (`(s)[0]:DEVICEMAC:`,
# `[USER_INFO]DEVICEMAC:`), never a bare colon, so `MAC` is not read inside
# a value holding `ldap:mac:`; the profiler takes the first key after the
# same marks. The value runs lazily to a `;` followed by the next key (two
# characters at least, as the profiler reads one) and its colon, or to the
# end of the line, so a value holding colons (an IPv6 address, a MAC, a URL)
# keeps them.
_TIGHT_NEXT = "[A-Za-z][A-Za-z0-9_]+(?: [A-Za-z][A-Za-z0-9_]+)?:"


def _tight_regex(key: str, pin_case: bool = False) -> str:
    return f"(?:^|;|[\\])]:?){_pinned(key, pin_case)}:(.*?)(?:;{_TIGHT_NEXT}|;?\\s*$)"


def _json_body_regex(key: str) -> str:
    """The JSON object after `key=` (spaces allowed around the `=`), up
    to the line's last `}`."""
    return f"(?:^|[^\\w.-]){_pinned(key, False)}\\s*=\\s*(\\{{.*\\}})"


def _json_body_of(path: str, shape: Optional[dict]) -> Optional[str]:
    """The JSON-body key (kv_shape json_body, or one of json_bodies when
    lines carry the object under different keys) that ``path`` sits under,
    the longest when two match; or None."""
    shape = shape or {}
    bodies = list(shape.get("json_bodies") or [])
    if shape.get("json_body") and shape["json_body"] not in bodies:
        bodies.append(shape["json_body"])
    under = [b for b in bodies if path.startswith(b + ".")]
    return max(under, key=len) if under else None


_JSON_PATH_SEGMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _pipe_position_regex(index: int) -> str:
    """Column ``index`` of a pipe table, counted from the line's first `|`.
    Not anchored on `^`: the leftmost match starts at the first `|`, which
    no syslog or relay header holds, and a row too short for the column
    matches nowhere and gives null."""
    skip = f"(?:[^|]*\\|){{{index}}}" if index else ""
    return f"\\|{skip}([^|]*)"


def _pipe_cell(index: int) -> str:
    return f'trim(arrayindex(regextract(_raw_log, "{_pipe_position_regex(index)}"), 0))'


# A report type the gate can spell inside a regex without escaping
# (`CALL_END`, `MEDIA_START`). regextract and ~= fold case, so two types
# that differ only by case cannot be told apart either.
_REPORT_TYPE_RE = re.compile(r"^[A-Za-z0-9_]+$")


def _pipe_set_plan(path: str, sets: List[dict]):
    """How a pipe table that carries more than one title row (a stream of
    signalling and media records, pipe_table.title_sets) reads ``path``:

    - ("absent", "") when no title row names it (``_message``);
    - ("same", "") when every title row names it at one position, read as a
      single table's column is;
    - ("gated", expr) for an if() that takes the column's position from the
      row's report type, its first cell, matched whole against the types
      the sample's data rows carried under each title row; a row of any
      other type, and a title row, gives null;
    - ("todo", reason) when the rows cannot be told apart that way."""
    holding = [s for s in sets if path in s["titles"]]
    if not holding:
        return "absent", ""
    if any(s["titles"].count(path) > 1 for s in holding):
        return "todo", ("a title row names this column more than once; map "
                        "each by position by hand")
    positions = {s["titles"].index(path) for s in holding}
    if len(holding) == len(sets) and len(positions) == 1:
        return "same", ""
    kinds = [k for s in sets for k in s["report_types"]]
    if (any(not s["report_types"] for s in holding)
            or len({k.lower() for k in kinds}) != len(kinds)
            or not all(_REPORT_TYPE_RE.match(k) for k in kinds)):
        return "todo", ("the table's title rows put this column at different "
                        "positions and the sample cannot tell their rows apart "
                        "by the first cell; map it per title row by hand")
    branches = []
    for s in holding:
        kinds_rx = "|".join(s["report_types"])
        branches.append(f'{_pipe_cell(0)} ~= "^(?:{kinds_rx})$", '
                        f"{_pipe_cell(s['titles'].index(path))}")
    return "gated", f"if({', '.join(branches)}, null)"


def _kv_regex(key: str, shape: dict, pin_case: bool = False) -> str:
    """The pattern for one key: Recipe 18's for a vendor shape the
    worksheet's kv_shape names (style), else Recipe 17's -- the scan and
    the key, the pair separator, the value."""
    if shape.get("style") == "field-id":
        return _field_id_regex(key, pin_case)
    if shape.get("style") == "tight":
        return _tight_regex(key, pin_case)
    delim = shape.get("delimiter", " ")
    pair = shape.get("pair", "=")
    sep = "=" if pair == "=" else "\\s*:"
    closers = shape.get("closers") or shape.get("closer") or ""
    return _key_pattern(key, delim, pair, pin_case) + sep + _value_pattern(delim, pair, closers)



def _position_regex(index: int, delim: str) -> str:
    """The Recipe 17 pattern for column ``index`` of a positional line, as
    a csv reader takes a cell: a quoted run after any spaces (a doubled
    quote inside it) and then anything but the delimiter, or a cell that
    does not open with a quote. The two never overlap, so a long line
    cannot make the match backtrack."""
    cell = (f"(?:\\s*{_QS}[^{delim}]*|\\s*(?:[^\\s{_Q}{delim}][^{delim}]*)?)")
    skip = f"(?:{cell}{delim}){{{index}}}" if index else ""
    return "^" + skip + f"({cell})"


_DEFAULT_MIN_FREQUENCY = 3

# Stage 0: the canonical RFC 3164 / 5424 envelope capture and priority
# decode (references/syslog-envelope.md). Anchored on the PRI token, never
# on a vendor literal; facility and severity sit in separate alter stages
# because severity reads the facility temp (a same-stage sibling reference
# is rejected -- ERR-024). A raw string so the regex backslashes survive.
#
# Prepend-robust (HARD RULE for syslog): the same source arrives direct off
# the box and behind an intermediate relay that prepends its own
# "<PRI> ts host" header (sometimes two). The greedy "^.*" prefix skips any
# relay header(s) to the innermost origin header, so host/PRI are the
# origin's, not the relay's -- and it stays byte-identical on a direct line.
# Body extraction (Stages 1+) MUST anchor on the payload's own token, never
# on ^ or a fixed offset, so it too matches both arrival forms.
_SYSLOG_STAGE0 = r"""| alter
    tmp_pri        = to_integer(to_number(coalesce(arrayindex(regextract(_raw_log, "^.*<(\d{1,3})>[A-Za-z]{3}\s+\d+\s+[\d:]+"), 0), arrayindex(regextract(_raw_log, "^<(\d{1,3})>"), 0)))),
    tmp_host_5424  = arrayindex(regextract(_raw_log, "^<\d{1,3}>\d+\s+\S+\s+(\S+)\s"), 0),
    tmp_host_3164  = arrayindex(regextract(_raw_log, "^.*<\d{1,3}>[A-Za-z]{3}\s+\d+\s+[\d:]+\s+(\S+)\s"), 0)
| alter
    tmp_syslog_host_raw = coalesce(tmp_host_5424, tmp_host_3164)
| alter
    tmp_syslog_host = if(tmp_syslog_host_raw != "-", tmp_syslog_host_raw)
| alter
    tmp_pri_facility = to_integer(divide(tmp_pri, 8))
| alter
    tmp_pri_severity = to_integer(subtract(tmp_pri, multiply(tmp_pri_facility, 8)))
| alter
    tmp_pri_log_level = if(
        tmp_pri_severity <= 2, XDM_CONST.LOG_LEVEL_CRITICAL,
        tmp_pri_severity = 3,  XDM_CONST.LOG_LEVEL_ERROR,
        tmp_pri_severity = 4,  XDM_CONST.LOG_LEVEL_WARNING,
        tmp_pri_severity = 5,  XDM_CONST.LOG_LEVEL_NOTICE,
        tmp_pri_severity != null, XDM_CONST.LOG_LEVEL_INFORMATIONAL),
    tmp_pri_sev_band = if(
        tmp_pri_severity <= 2, "Critical",
        tmp_pri_severity = 3,  "High",
        tmp_pri_severity = 4,  "Medium",
        tmp_pri_severity != null, "Low")"""

# Envelope-derived drains. severity / log_level are seeded from the
# priority fallback only; the author upgrades each to
# coalesce(<payload field>, tmp_pri_*) once the payload severity is parsed.
_SYSLOG_DRAINS = [
    "    xdm.observer.name = tmp_syslog_host",
    "    xdm.event.log_level = tmp_pri_log_level",
    "    xdm.alert.severity = tmp_pri_sev_band",
]
_SYSLOG_ENVELOPE_TARGETS = {
    "xdm.observer.name",
    "xdm.event.log_level",
    "xdm.alert.severity",
}

# Authentication-event mandatory mapping (references/authentication-mapping.md).
# When profile_log.py flags the sample as an authentication event, the
# scaffold pads the fields that have an official placeholder and lists the
# rest -- the ones the doc says must come from the raw log, never a static
# value -- as TODOs. The advisory WARN-042 then flags anything still
# unmapped. xdm.event.type is handled by the always-present drain line
# (set to "authentication" for an auth event) and xdm.event.tags by the
# merged story-tags emission (the tags array carries the union of the
# detected stories), so neither is repeated here.
# xdm.event.operation is NOT padded: it is an XDM_CONST.OPERATION_TYPE
# enum and there is no neutral member, so a blind default (e.g.
# AUTH_LOGIN) would assert an operation the log may not describe. It is a
# must-extract TODO instead -- the author derives the specific member, or
# leaves it unmapped when the event kind is unclear.
# xdm.source.user.identity_type IS padded, with IDENTITY_TYPE_USER: an
# authentication event carries a mandatory UPN, so the principal is a
# human user in the overwhelming majority of cases. This is not the
# operation problem -- USER is entailed by the auth context, not guessed,
# and a neutral member (IDENTITY_TYPE_UNKNOWN) exists as a fall-back. The
# author refines to MACHINE ($-suffixed account), BUILTIN (SYSTEM /
# service) or VIRTUAL (managed) per references/authentication-mapping.md.
# xdm.source.user.user_type is padded with USER_TYPE_REGULAR, the ~90%
# default (the enum has no UNKNOWN member). The scaffolder cannot key a
# derivation off the principal (the upn/username temp is not fixed here),
# so it seeds the safe default and the header lists user_type as a field
# to refine: the author replaces the pad with the name-convention match
# idiom ($ -> MACHINE_ACCOUNT; svc_/service/gserviceaccount ->
# SERVICE_ACCOUNT; else REGULAR) from references/authentication-mapping.md.
# xdm.target.resource.name is NOT padded, and the contrast with
# xdm.target.ipv4 just below it is the point. An empty xdm.target.ipv4
# honestly says "this record has no target address"; the placeholder is
# semantically empty. An empty xdm.target.resource.name would say "the
# target of this authentication is known and it is nothing", which is
# never true -- and a padded target is exactly how an inverted auth rule
# (source and target the wrong way round) passes the linter. It is a
# must-extract TODO, and WARN-055 flags a placeholder if one appears.
_AUTH_PADDABLE = [
    ("xdm.network.ip_protocol", "XDM_CONST.IP_PROTOCOL_IP"),
    ("xdm.source.port", "to_integer(0)"),
    ("xdm.source.user.identity_type", "XDM_CONST.IDENTITY_TYPE_USER"),
    ("xdm.source.user.user_type", "XDM_CONST.USER_TYPE_REGULAR"),
    ("xdm.target.ipv4", '""'),
    ("xdm.target.port", "to_integer(0)"),
]
# Mandatory fields that cannot be padded -- the doc requires a real value
# from the raw log. Auto-wired by the normal anchor loop when the source
# carries them; otherwise listed as TODO and flagged by WARN-042.
# The recommended identity mirror, as (user field, identity twin) pairs.
# Emitted as AUTH RECOMMENDED TODO comments, never as seeded values: the
# mirror must repeat its twin's derivation character for character, which
# is not known at scaffold time. Canonical source: the "Recommended
# fields (the identity mirror)" table in
# references/authentication-mapping.md. Mirrored in lint_rule.py and
# profile_log.py; a test pins the three lists together.
_AUTH_RECOMMENDED = [
    ("xdm.source.user.upn", "xdm.source.identity.upn"),
    ("xdm.source.user.identity_type", "xdm.source.identity.identity_type"),
    ("xdm.source.user.user_type", "xdm.source.identity.user_type"),
    ("xdm.source.user.username", "xdm.source.identity.username"),
    ("xdm.source.user.identifier", "xdm.source.identity.identifier"),
    ("xdm.source.user.domain", "xdm.source.identity.domain"),
]

_AUTH_MUST_EXTRACT = [
    ("xdm.auth.service",
     'the ROLE this system played, decided per event type: "IDP" when it '
     'validates the credential, "SP" when it initiates and relies on '
     'another to validate, "Universal" when the source is not a known '
     "IdP provider (local auth, TACACS+, SSH onto a device). Never a "
     "service name -- the protocol or mechanism goes to "
     "xdm.auth.auth_method or xdm.network.application_protocol"),
    ("xdm.event.operation",
     "the specific XDM_CONST.OPERATION_TYPE_* (AUTH_LOGIN for a password "
     "login, AUTH_MFA for MFA); leave unmapped rather than guessing when "
     "the event kind is unclear"),
    ("xdm.source.user.upn",
     "authenticated identity, ALWAYS UPN-shaped; when the raw value may "
     'be bare use if(tmp_u contains "@", tmp_u, tmp_u != null, '
     'concat(tmp_u, "@localhost"))'),
    ("xdm.source.ipv4",
     "real client source IP from the raw log (never static, empty, a list, "
     "or the reporting device); a record with no client may leave it "
     "unmapped with a NOT MAPPED row saying so"),
    ("xdm.event.original_event_type",
     "raw vendor event name exactly as logged; for the catch-all default "
     'it to the sentinel: coalesce(tmp_vendor_event_type, "GOCORTEX_UNMODELLED")'),
    ("xdm.event.outcome",
     "XDM_CONST.OUTCOME_SUCCESS / OUTCOME_FAILED, on conclusive events only"),
    ("xdm.target.resource.name",
     "the device / application / service the principal authenticated TO "
     "(an explicit target or application field, a Kerberos service "
     "principal, the accessed device name, else its address); set it IN "
     "ADDITION to xdm.target.host.hostname / xdm.target.application.name / "
     "xdm.target.ipv4 when the target is a party other than the device that "
     "wrote the record; on a login INTO that device it carries the device "
     "and xdm.target.ipv4 is \"\" (O6); NEVER pad it -- a placeholder here "
     "leaves the "
     "event targetless while satisfying WARN-042 (WARN-055)"),
]

# Network-event mandatory mapping (references/network-mapping.md, the
# canonical in-bundle source). Same shape as the authentication
# block: pad what has an official placeholder, TODO-list what must come
# from the raw log. xdm.event.type and xdm.event.tags are handled by the
# always-present drain line and the merged story-tags emission, so
# neither is repeated here. xdm.event.outcome is padded OUTCOME_UNKNOWN
# for a network-only event but deliberately NOT on a dual event -- the
# authentication story allows SUCCESS / FAILED only, so there the
# outcome stays a must-extract TODO.
_NETWORK_PADDABLE = [
    ("xdm.event.outcome", "XDM_CONST.OUTCOME_UNKNOWN"),
    ("xdm.network.ip_protocol", "XDM_CONST.IP_PROTOCOL_IP"),
    ("xdm.network.protocol_layers", 'arraycreate("IP")'),
    ("xdm.source.host.device_id", '""'),
    ("xdm.source.ipv6", '""'),
    ("xdm.source.is_internal_ip", "false"),
    ("xdm.source.port", "to_integer(0)"),
    ("xdm.source.sent_bytes", "to_integer(0)"),
    ("xdm.target.host.device_id", '""'),
    ("xdm.target.ipv4", '""'),
    ("xdm.target.ipv6", '""'),
    ("xdm.target.is_internal_ip", "false"),
    ("xdm.target.port", "to_integer(0)"),
    ("xdm.target.sent_bytes", "to_integer(0)"),
]

# The three xdm.network.http.* leaves are NOT part of the unconditional
# network set. They are mandatory only for a network event that carries
# an HTTP layer, which is how lint_rule.py gates WARN-043
# (_rule_claims_http_layer). Padding them onto a router SSH login, an
# SNMP failure or a control-plane record asserts a protocol the source
# never saw, and this scaffolder used to do exactly that on every
# network-flagged sample -- emitting url_category = URL_CATEGORY_UNKNOWN
# for a plain syslog feed, labelled "network mandatory, padded".
_NETWORK_HTTP_PADDABLE = [
    ("xdm.network.http.http_header.header", '""'),
    ("xdm.network.http.http_header.value", '""'),
    ("xdm.network.http.url_category", "XDM_CONST.URL_CATEGORY_UNKNOWN"),
]

# Held deliberately identical to _HTTP_LAYER_FIELD_RE in lint_rule.py:
# the scaffolder must not pad what the linter would not ask for.
_HTTP_LAYER_TARGETS = ("xdm.target.url", "xdm.source.url")


def _claims_http_layer(used_targets) -> bool:
    """True when the anchor loop has already wired something that only
    exists on an HTTP record -- another xdm.network.http.* field, or a
    URL. Mirrors lint_rule._rule_claims_http_layer."""
    for t in used_targets:
        if t.startswith("xdm.network.http."):
            return True
        if t in _HTTP_LAYER_TARGETS:
            return True
    return False

# Process / command-execution recommended fields (references/process-mapping.md).
# NOT a mandatory story -- XDM has no process tag -- so these are never
# padded; they are listed as TODOs to map from the raw log when the
# profiler flags a process / command event. Advisory WARN-044 only guards
# the executable-parent misuse; it does not require this set.
_PROCESS_RECOMMEND = [
    ("xdm.source.process.name", "short process / image name"),
    ("xdm.source.process.command_line",
     "full command line the process ran (a process the event acts upon "
     "uses xdm.target.process.command_line; see process-mapping.md)"),
    ("xdm.source.process.pid", "process id: to_integer(to_number(...))"),
    ("xdm.source.process.executable.path",
     "full image path (a leaf; never xdm.source.process.executable, a Number)"),
]
_NETWORK_MUST_EXTRACT = [
    ("xdm.source.ipv4",
     "real client source IP from the raw log, never the reporting device; "
     '"" only when IPv6-only. A record whose only address is the device\'s '
     "own has no peer and does not claim the network story"),
]

# The observer law (references/hard-rules.md). A column naming the device
# that wrote or relayed the record is never seeded into a party field: it
# takes its xdm.observer.* home when that slot is free -- a name or an id
# always, an address only where the record carries no name for the device,
# because the observer family has no address field -- and is listed for
# the author otherwise. A resident agent's column is always listed: it
# stands for its host only on a host-scoped record, which a sample-level
# scaffold cannot see. Until 2.19.0 the anchor index ranked xdm.source.ipv4
# first for CEF dvc, so the scaffold wired the firewall into the source
# address and then refused the record's real src as a duplicate.
_RESIDENT_AGENT_TODO = (
    "the host an on-host agent runs on: it stands for that host only on a "
    "host-scoped record, declared in the header's OBSERVER AS PARTY "
    "section with role resident agent, never in a host.fqdn or "
    "intermediate field, and never seeded (the observer law, "
    "references/hard-rules.md)"
)

# A NAT translation column. Which side was rewritten is stated by trandisp,
# not by the key. An interface source-NAT address is the device's own
# egress interface, which O7 keeps out of xdm.intermediate.*; an IP-pool or
# central source-NAT address is a translation address, which O7 allows
# there. The key cannot say which, so it is never auto-wired
# (references/network-mapping.md).
_NAT_TRANSLATION_COLUMNS = {"tranip", "tranport", "transip"}
_NAT_TRANSLATION_TODO = (
    "NAT translation: trandisp, not the key, says which side was rewritten; "
    "map it only gated on trandisp, and never a source-NAT address that is "
    "the device's own interface (references/network-mapping.md)"
)
_AMBIGUOUS_OBSERVER_TODO = (
    "MAY name the reporting device, and names a party in some feeds (the "
    "client, or a different hop): check what it names before mapping it. "
    "The device goes to xdm.observer.* and never a party field; a party "
    "goes to its party field (the observer law, references/hard-rules.md)"
)


def _sanitise_temp(leaf: str, used: set) -> str:
    """Build a unique ``tmp_identifier`` from a leaf name. Skill scratch
    temps use the ``tmp_`` prefix; the ``_`` prefix is reserved by the
    platform for internal / system fields (ERR-028)."""
    base = re.sub(r"[^a-z0-9]+", "_", leaf.lower()).strip("_") or "field"
    name = "tmp_" + base
    if name not in used:
        used.add(name)
        return name
    i = 2
    while f"{name}_{i}" in used:
        i += 1
    final = f"{name}_{i}"
    used.add(final)
    return final


def _extract_expr(
    fmt: str,
    path: str,
    shape: Optional[dict] = None,
    columns: Optional[List[str]] = None,
    pin_case: bool = False,
    pipe: bool = False,
    pipe_sets: Optional[List[dict]] = None,
) -> Optional[str]:
    """Extraction RHS for a leaf, or None if it needs hand-authoring
    (array-of-object projection, positional parsing). ``shape`` and
    ``columns`` are the worksheet's kv_shape and columns; ``pin_case`` is
    _key_pattern's; ``pipe`` says the columns are a pipe table's, and
    ``pipe_sets`` its title rows when it carries more than one
    (_pipe_set_plan)."""
    if "[" in path:
        # Array element or header-pair path -- needs Pattern D' projection.
        return None
    if fmt in _JSON_FORMATS:
        return f'json_extract_scalar(_raw_log, "$.{path}")'
    body = _json_body_of(path, shape)
    if body:
        # A JSON object carried as a value (Recipe 18): cut the object out
        # of the line, then read the key from it. The caller has checked
        # that each segment is a plain name.
        obj = f'arrayindex(regextract(_raw_log, "{_json_body_regex(body)}"), 0)'
        return f'json_extract_scalar({obj}, "$.{path[len(body) + 1:]}")'
    if pipe and pipe_sets and len(pipe_sets) > 1:
        kind, expr = _pipe_set_plan(path, pipe_sets)
        if kind == "gated":
            return expr
        if kind == "todo":
            return None
    if pipe and columns and path in columns:
        return _pipe_cell(columns.index(path))
    if fmt in _POSITION_DELIM and columns and path in columns:
        return _unquote(_position_regex(columns.index(path), _POSITION_DELIM[fmt]))
    if fmt in _RAW_KV_FORMATS and shape:
        return _unquote(_kv_regex(path, shape, pin_case))
    if fmt in _POSITIONAL_FORMATS and shape and path != "_message":
        # A key/value body inside the envelope (or an unknown line): by
        # key. The only ^ is the quote-aware scan, which assumes no offset
        # and which ERR-030 exempts; the key is the anchor.
        return _unquote(_kv_regex(path, shape, pin_case))
    if fmt in _COLUMN_FORMATS:
        # Parsed into a top-level column; reference it directly.
        return path.split(".")[-1]
    # Positional / unknown: emit a JSON stub but flag it in the header.
    return f'json_extract_scalar(_raw_log, "$.{path}")'


def _title(s: str) -> str:
    return " ".join(w.capitalize() for w in re.split(r"[^A-Za-z0-9]+", s) if w) or s


def scaffold(
    worksheet: dict,
    vendor: str,
    product: str,
    dataset: str,
    min_frequency: int = _DEFAULT_MIN_FREQUENCY,
) -> str:
    fmt = worksheet.get("detected_format", "unknown")
    is_syslog = fmt in _SYSLOG_FORMATS
    # A pipe table (bare psv, or relayed over syslog): positional columns.
    pipe = bool(worksheet.get("pipe_table")) and bool(worksheet.get("columns"))
    # A pipe table carrying more than one title row (signalling and media
    # records): each column's position depends on the row's report type.
    pipe_sets = ((worksheet.get("pipe_table") or {}).get("title_sets") or []) if pipe else []
    is_auth = bool((worksheet.get("authentication") or {}).get("detected"))
    is_network = bool((worksheet.get("network") or {}).get("detected"))
    is_process = bool((worksheet.get("process") or {}).get("detected"))
    fields = worksheet.get("fields") or []
    schema = load_xdm_paths()

    used_temps: set = set()
    # Targets the drain stage always emits itself; a candidate must not
    # produce a duplicate assignment to any of them.
    used_targets: set = {
        "xdm.observer.vendor",
        "xdm.observer.product",
        "xdm.event.type",
    }
    if is_syslog:
        # Stage 0 emits these from the envelope; a candidate must not
        # duplicate them.
        used_targets |= _SYSLOG_ENVELOPE_TARGETS
    extractions: List[str] = []   # (temp, expr)
    drains: List[str] = []        # rendered "xdm.path = ..." lines
    mapping_rows: List[str] = []  # MAPPED-header "src -> dst" lines
    todo_rows: List[str] = []     # MAPPED-header TODO / NOT MAPPED lines

    device_named = any(
        is_observer_column(g.get("leaf", g.get("path", "")))
        and observer_home_is_name_field(g.get("leaf", g.get("path", "")))
        for g in fields
    )
    # Keys the sample carries in more than one case: regextract folds case,
    # so each of their patterns pins its own key's case (_key_pattern).
    by_fold: dict = {}
    kv = worksheet.get("kv_shape") or {}
    for g in fields:
        gp = g.get("path", "")
        if _json_body_of(gp, kv):
            continue  # read from the object by json_extract_scalar, not by key
        if gp and "[" not in gp and gp != "_message":
            by_fold.setdefault(gp.lower(), []).append(gp)
    case_twins = {p for grp in by_fold.values() if len(grp) > 1 for p in grp}
    for f in fields:
        path = f.get("path", "")
        leaf = f.get("leaf", path)
        cands = f.get("xdm_candidates") or []
        top = cands[0] if cands else None

        columns = worksheet.get("columns") or []
        if path == "_message" and fmt in _DELIMITED_DATA_FORMATS:
            # The profiler keeps a headerless row's line as _message for
            # its story scan only; no dataset carries such a column.
            todo_rows.append(
                f"//   {path:<28} -- the whole row, kept by the profiler "
                "for its story scan; never mapped"
            )
            continue
        if len(pipe_sets) > 1:
            kind, why = _pipe_set_plan(path, pipe_sets)
            if kind == "todo":
                todo_rows.append(f"//   {path:<28} -- {why}")
                continue
        if (fmt in _RAW_POSITIONAL_FORMATS or pipe) and columns.count(path) > 1:
            todo_rows.append(
                f"//   {path:<28} -- the header names this column more than "
                "once; map each by position by hand"
            )
            continue
        prelude_keys = (worksheet.get("kv_shape") or {}).get("prelude_keys") or []
        if path in prelude_keys and (worksheet.get("kv_shape") or {}).get("delimiter") in _DELIM_CLASS:
            todo_rows.append(
                f"//   {path:<28} -- read by the profiler from before the list's first "
                "key (structured data or an MDC block); the list's pattern cannot "
                "reach it safely, so extract it by hand"
            )
            continue
        body = _json_body_of(path, kv)
        if body and "[" not in path and path in (kv.get("json_dotted_keys") or []):
            todo_rows.append(
                f"//   {path:<28} -- a key of the {body}= JSON object holds a dot, "
                "which a $.a.b path reads as nesting; read it by hand"
            )
            continue
        if (body and "[" not in path
                and not all(_JSON_PATH_SEGMENT.match(s) for s in path[len(body) + 1:].split("."))):
            todo_rows.append(
                f"//   {path:<28} -- a key of the {body}= JSON object that a plain "
                "$.name path cannot spell; read it by hand"
            )
            continue
        expr = _extract_expr(fmt, path, worksheet.get("kv_shape"), columns,
                             pin_case=path in case_twins, pipe=pipe, pipe_sets=pipe_sets)
        if expr is None:
            todo_rows.append(
                f"//   {path:<28} -- array / header-pair leaf; project per "
                "Pattern D' (see extraction-patterns.md)"
            )
            continue

        if normalise_column(leaf) in AMBIGUOUS_OBSERVER_COLUMNS:
            todo_rows.append(f"//   {path:<28} -- {_AMBIGUOUS_OBSERVER_TODO}")
            continue
        if is_observer_column(leaf):
            home = observer_home(leaf)
            address = home == "xdm.observer.name" and not observer_home_is_name_field(leaf)
            if home in used_targets:
                todo_rows.append(
                    f"//   {path:<28} -- the reporting device; {home} is "
                    "already set, and the observer law keeps it out of every "
                    "party field (references/hard-rules.md)"
                )
            elif address and device_named:
                todo_rows.append(
                    f"//   {path:<28} -- the reporting device's address; the "
                    "device is already named and xdm.observer.* has no address "
                    "field, so leave it in the description or NOT MAPPED, never "
                    "a party field (references/hard-rules.md)"
                )
            else:
                temp = _sanitise_temp(leaf, used_temps)
                extractions.append(f"    {temp} = {expr}")
                used_targets.add(home)
                drains.append(f"    {home} = {temp}")
                mapping_rows.append(f"//   {path:<28} -> {home}")
            continue
        if normalise_column(leaf) in RESIDENT_AGENT_COLUMNS:
            todo_rows.append(f"//   {path:<28} -- {_RESIDENT_AGENT_TODO}")
            continue
        if normalise_column(leaf) in _NAT_TRANSLATION_COLUMNS:
            todo_rows.append(f"//   {path:<28} -- {_NAT_TRANSLATION_TODO}")
            continue
        if not top or top.get("frequency", 0) < min_frequency:
            reason = (
                "no XDM anchor above the inclusion gate"
                if top
                else "no XDM anchor match"
            )
            todo_rows.append(f"//   {path:<28} -- {reason}")
            continue

        xdm_path = top["xdm_path"]
        meta = schema.get(xdm_path)
        if meta is None:
            todo_rows.append(
                f"//   {path:<28} -- candidate {xdm_path} not in schema; skip"
            )
            continue
        if xdm_path in used_targets:
            todo_rows.append(
                f"//   {path:<28} -- {xdm_path} already mapped; resolve the "
                "duplicate by hand"
            )
            continue

        temp = _sanitise_temp(leaf, used_temps)
        extractions.append(f"    {temp} = {expr}")

        if meta["const_group"]:
            # XDM_CONST-typed: a bare temp would lose the enum mapping.
            # Leave it for the author to complete with an if-chain.
            todo_rows.append(
                f"//   {path:<28} -> {xdm_path} (needs XDM_CONST."
                f"{meta['const_group']}_* if-chain)"
            )
            # Drain the temp into the description so it is not orphaned.
            drains.append(None)  # placeholder; replaced below
            extractions.pop()    # do not extract a temp we will not assign
            used_temps.discard(temp)
            continue

        used_targets.add(xdm_path)
        if meta["is_array"]:
            rhs = f"if({temp} != null, arraycreate({temp}), null)"
        elif meta["type"] == "Number":
            rhs = f"to_integer(to_number({temp}))"
        else:
            rhs = temp
        drains.append(f"    {xdm_path} = {rhs}")
        mapping_rows.append(f"//   {path:<28} -> {xdm_path}")

    drains = [d for d in drains if d is not None]

    if is_syslog:
        # The envelope mappings lead the header so the reader sees the
        # transport layer before the payload mappings.
        mapping_rows = [
            "//   (syslog envelope)            -> xdm.observer.name",
            "//   (syslog priority, fallback)  -> xdm.event.log_level",
            "//   (syslog priority, fallback)  -> xdm.alert.severity",
        ] + mapping_rows

    # Story tags: xdm.event.tags is an array, so an event that is both
    # authentication and network carries the UNION of the story markers in
    # ONE arraycreate(...) -- a second tags assignment would overwrite the
    # first (WARN-043 flags that).
    story_tags = []
    if is_auth:
        story_tags.append("XDM_CONST.EVENT_TAG_AUTHENTICATION")
    if is_network:
        story_tags.append("XDM_CONST.EVENT_TAG_NETWORK")
    if story_tags and "xdm.event.tags" not in used_targets:
        used_targets.add("xdm.event.tags")
        drains.append(
            f"    xdm.event.tags = arraycreate({', '.join(story_tags)})"
        )
        label = (
            "(story tags, merged)        " if len(story_tags) > 1
            else "(auth mandatory, padded)    " if is_auth
            else "(network mandatory, padded) "
        )
        mapping_rows.append(f"//   {label}-> xdm.event.tags")

    if is_auth:
        # Pad the mandatory fields that have an official placeholder; the
        # normal anchor loop above may already have mapped some from the
        # raw log, so only fill the gaps.
        for field, rhs in _AUTH_PADDABLE:
            if field not in used_targets:
                used_targets.add(field)
                drains.append(f"    {field} = {rhs}")
                mapping_rows.append(f"//   (auth mandatory, padded)    -> {field}")
        # The un-paddable mandatory fields must come from the raw log.
        # Whatever the anchor loop did not wire is listed for the author;
        # WARN-042 reminds at lint time.
        for field, hint in _AUTH_MUST_EXTRACT:
            if field not in used_targets:
                todo_rows.append(
                    f"//   {field:<28} -- AUTH MANDATORY (map from raw): {hint}"
                )

        # The recommended identity mirror. Emitted as TODO prose only --
        # never a seeded assignment, because the mirror must carry the
        # SAME derivation as its user twin and the scaffolder does not
        # know yet what that derivation will be.
        for user_field, ident_field in _AUTH_RECOMMENDED:
            todo_rows.append(
                f"//   {ident_field:<28} -- AUTH RECOMMENDED: mirror of "
                f"{user_field}, same right-hand side, appended beside it"
            )

    if is_network:
        for field, rhs in _NETWORK_PADDABLE:
            if field == "xdm.event.outcome" and is_auth:
                # The authentication story allows SUCCESS / FAILED only, so
                # on a dual event the OUTCOME_UNKNOWN pad would violate it;
                # the outcome stays a must-extract TODO (listed by the auth
                # block above).
                continue
            if field not in used_targets:
                used_targets.add(field)
                drains.append(f"    {field} = {rhs}")
                mapping_rows.append(
                    f"//   (network mandatory, padded) -> {field}"
                )
        # Only a record that carries an HTTP layer takes the HTTP leaves.
        # On anything else they assert a protocol the source never saw.
        if _claims_http_layer(used_targets):
            for field, rhs in _NETWORK_HTTP_PADDABLE:
                if field not in used_targets:
                    used_targets.add(field)
                    drains.append(f"    {field} = {rhs}")
                    mapping_rows.append(
                        f"//   (http layer, padded)        -> {field}"
                    )
        for field, hint in _NETWORK_MUST_EXTRACT:
            if field not in used_targets:
                todo_rows.append(
                    f"//   {field:<28} -- NETWORK MANDATORY (map from raw): "
                    f"{hint}"
                )

    if is_process:
        # Recommended, never padded. List whatever the anchor loop did not
        # already wire, so the author maps the process family from the raw
        # log. Advisory only (WARN-044 guards the executable-parent misuse).
        for field, hint in _PROCESS_RECOMMEND:
            if field not in used_targets:
                todo_rows.append(
                    f"//   {field:<34} -- PROCESS (recommended, map from "
                    f"raw): {hint}"
                )

    if kv.get("json_trailing_brace"):
        todo_rows.append(
            f"//   {'(text after the JSON object)':<28} -- on some lines text after "
            f"the {kv.get('json_body')}= object holds a }}, and the capture runs to "
            "the line's last }, so there the cut is no JSON and every key reads "
            "null; cut the object by hand"
        )

    by_key = [e for e in extractions if "regextract(_raw_log" in e]
    stubs = [e for e in extractions if "json_extract_scalar(_raw_log" in e]
    if by_key and fmt not in _RAW_POSITIONAL_FORMATS and not pipe:
        # XQL's regextract folds case (observed on a tenant); a key the
        # sample carries in more than one case has its case pinned.
        for group in by_fold.values():
            if len(group) > 1:
                todo_rows.append(
                    f"//   {' / '.join(group):<28} -- these keys differ only by "
                    "case; each pattern pins its key's case with (?-i:...), "
                    "because regextract folds case"
                )
        shape = worksheet.get("kv_shape") or {}
        for key in shape.get("repeated_keys") or []:
            todo_rows.append(
                f"//   {key:<28} -- this key appears more than once on a line; "
                "the regextract reads the first after a delimiter (the second, "
                "where it is the line's first key), the worksheet shows the last"
            )
        if shape.get("escaped_quotes"):
            todo_rows.append(
                "//   (escaped quotes)               -- a quoted value holds a "
                "backslash-escaped quote; the rule's quoted run ends there, so "
                "text after it inside the value can read as a later field. Check "
                "such lines by hand, or write that capture yourself"
            )
        if shape.get("mixed"):
            todo_rows.append(
                "//   (lines of another shape)       -- some lines read as "
                f"{', '.join(shape['mixed'])} (pair separator, then delimiter); "
                "the patterns follow the majority, so check those lines' values"
            )

    # Assemble. Observer + event.type are always present.
    header = _build_header(
        vendor, product, dataset, fmt, mapping_rows, todo_rows, is_auth,
        is_network, is_process, kv_body=bool(by_key),
        header_row=bool(worksheet.get("header")), stubs=bool(stubs),
        shape=worksheet.get("kv_shape") or {},
        title_markers=(([s["titles"][0] for s in pipe_sets] if len(pipe_sets) > 1
                        else [(worksheet.get("pipe_table") or {}).get("title_marker")])
                       if pipe else None),
        pipe_sets=pipe_sets,
    )

    body: List[str] = [f"[MODEL: dataset={dataset}]", "filter", "    _raw_log != null"]
    if is_syslog:
        # Stage 0 sits between the null guard and the payload extraction.
        body.append(_SYSLOG_STAGE0)
    if extractions:
        body.append("| alter")
        body.append(",\n".join(extractions))
    body.append("| alter")
    # For an authentication event xdm.event.type must resolve to a value
    # containing "authentication"; for a network event, "network". On a
    # dual event the authentication value wins the single string -- the
    # tags array already carries the network marker. Otherwise the author
    # sets the normalised category by hand.
    if is_auth:
        event_type_line = '    xdm.event.type = "authentication"'
    elif is_network:
        event_type_line = '    xdm.event.type = "network"'
    else:
        event_type_line = '    xdm.event.type = "ALERT"'  # TODO: set the normalised category
    drain_lines = [
        f'    xdm.observer.vendor = "{vendor}"',
        f'    xdm.observer.product = "{product}"',
        event_type_line,
    ]
    if is_syslog:
        drain_lines.extend(_SYSLOG_DRAINS)
    drain_lines.extend(drains)
    body.append(",\n".join(drain_lines))
    body.append(";")

    rule = header + "\n" + "\n".join(body) + "\n"
    return _stamp_warning_count(rule)


def _stamp_warning_count(rule: str) -> str:
    """Resolve the provenance warning-count placeholder. Prefer the build
    environment's value; otherwise self-lint and stamp the advisory count
    (comments do not affect the lint, so this is stable). Keeps the
    GOCORTEX_SKILLS_SKILL_WARNING_COUNT line overtly regexable."""
    import os

    env = os.environ.get("GOCORTEX_SKILLS_SKILL_WARNING_COUNT")
    if env is not None:
        count = _clean_env(env)
    else:
        count = str(
            sum(1 for f in lint_rule.lint(rule) if f["severity"] == "warning")
        )
    return rule.replace(_WARN_COUNT_PLACEHOLDER, count, 1)


def _skill_meta() -> tuple:
    """(name, version) from the bundle SKILL.md frontmatter, or
    ('unknown', 'unknown') if it cannot be read. Deterministic default so
    the provenance block is always populated even without env overrides."""
    name = ver = "unknown"
    try:
        skill = Path(__file__).resolve().parent.parent / "SKILL.md"
        for ln in skill.read_text(encoding="utf-8").splitlines()[:12]:
            m = re.match(r"\s*name:\s*(\S+)", ln)
            if m and name == "unknown":
                name = m.group(1)
            m = re.match(r"\s*version:\s*(\S+)", ln)
            if m and ver == "unknown":
                ver = m.group(1)
    except OSError:
        pass
    return name, ver


def _clean_env(value: str) -> str:
    """Keep a provenance value on one regexable line: no quotes/newlines."""
    return re.sub(r'[\r\n"]+', " ", value).strip()


# Placeholder the warning count is stamped into after the self-lint (see
# scaffold()). Kept overtly greppable.
_WARN_COUNT_PLACEHOLDER = "__PENDING__"


def _provenance_lines() -> List[str]:
    """The machine-regexable provenance block. NAME / VERSION come from
    SKILL.md (env can override); MODEL and the warning count come from the
    build environment. The `GOCORTEX_SKILLS_*` keys and quoted values give
    a stable grep / regex target in every generated rule."""
    import os

    name, ver = _skill_meta()
    model = _clean_env(os.environ.get("GOCORTEX_SKILLS_MODEL", "unknown"))
    skill_name = _clean_env(os.environ.get("GOCORTEX_SKILLS_SKILL_NAME", name))
    skill_ver = _clean_env(os.environ.get("GOCORTEX_SKILLS_SKILL_VERSION", ver))
    # Whether a source reference (OpenAPI spec, vendor mnemonic doc, ...)
    # informed the mapping, or only the raw sample was available. The
    # scaffolder sees only the sample, so it defaults to "sample-only"; the
    # author overrides to "spec-backed" (env or edit) once a reference is
    # used. A greppable audit signal for lower-confidence, review-worthy rules.
    basis = _clean_env(
        os.environ.get("GOCORTEX_SKILLS_SOURCE_BASIS", "sample-only")
    )
    return [
        "//",
        "// Generated via",
        f'// GOCORTEX_SKILLS_MODEL="{model}"',
        f'// GOCORTEX_SKILLS_SKILL_NAME="{skill_name}"',
        f'// GOCORTEX_SKILLS_SKILL_VERSION="{skill_ver}"',
        f'// GOCORTEX_SKILLS_SKILL_WARNING_COUNT="{_WARN_COUNT_PLACEHOLDER}"',
        f'// GOCORTEX_SKILLS_SOURCE_BASIS="{basis}"',
    ]


_SKILL_ISSUES_URL = "https://github.com/gocortexio/skills/issues"


def _footer_lines(dataset: str) -> List[str]:
    """The closing comment sections, in a fixed order so the header is
    predictable across every generated rule: the REVIEW UNMODELLED query,
    then the RAISE SKILL ISSUES pointer. Always emitted last (before the
    [MODEL: ...] body)."""
    return [
        "//",
        "// REVIEW UNMODELLED -- after deploying, list what this rule could",
        "// not classify, and grow it to cover those records:",
        f"//   datamodel dataset = {dataset}",
        '//   | filter xdm.event.original_event_type = "GOCORTEX_UNMODELLED"',
        f"//   | fields xdm.event.original_event_type, {dataset}._raw_log",
        "//",
        "// RAISE SKILL ISSUES -- if this rule mis-modelled something, please",
        "// open an issue and include the REVIEW UNMODELLED output above:",
        f"//   {_SKILL_ISSUES_URL}",
    ]


def _build_header(
    vendor: str,
    product: str,
    dataset: str,
    fmt: str,
    mapping_rows: List[str],
    todo_rows: List[str],
    is_auth: bool = False,
    is_network: bool = False,
    is_process: bool = False,
    kv_body: bool = False,
    header_row: bool = False,
    stubs: bool = True,
    shape: Optional[dict] = None,
    title_markers: Optional[List[str]] = None,
    pipe_sets: Optional[List[dict]] = None,
) -> str:
    lines = [
        "// SPDX-FileCopyrightText: GoCortexIO",
        "// SPDX-License-Identifier: AGPL-3.0-or-later",
        *_provenance_lines(),
        "//",
        f"// {vendor} {product} -- XDM Data Model Rule",
        f"// Dataset: {dataset}",
        f"// Vendor: {vendor} | Product: {product}",
        "//",
        f"// Starter rule scaffolded from a {fmt} sample. Review every",
        "// mapping, set xdm.event.type to the right normalised category,",
        "// and complete the TODO / NOT MAPPED entries below.",
        "//",
        "// NOTE: classify PER RECORD, not per feed. One dataset usually",
        "// carries several record kinds, so decide xdm.event.type and",
        "// xdm.event.tags from each record's own discriminators via if()",
        "// (end the tag if-chain with no default, so an unrecognised record",
        "// gets blank tags -- never a guessed marker). The tags below cover",
        "// the profiled shape only; add branches for the others.",
        "//",
        "// NOTE: never drop a record. Keep only filter _raw_log != null and",
        "// give any record the rule cannot classify the catch-all",
        '//   xdm.event.original_event_type = "GOCORTEX_UNMODELLED"',
        "// so a datamodel search returns the same row count as the raw",
        "// dataset. See references/record-classification.md.",
        "//",
        "// ALERT / EVENT FIELD MAPPING",
        "// ---------------------------",
        "//   (hardcoded)                  -> xdm.observer.vendor",
        "//   (hardcoded)                  -> xdm.observer.product",
    ]
    lines.extend(mapping_rows)
    if is_auth:
        lines.append("//")
        lines.append(
            "// NOTE: authentication event detected -- the XDM authentication "
            "story needs the full mandatory field set (see "
            "references/authentication-mapping.md). Paddable fields are seeded "
            "with the official placeholders above. The AUTH MANDATORY entries "
            "below MUST be mapped from the raw log -- set xdm.auth.service to "
            'the ROLE this system played per event type ("IDP" / "SP" / '
            '"Universal"), never to a service name, and derive the specific '
            "xdm.event.operation (never default to a guess), and name the "
            "authentication TARGET in xdm.target.resource.name rather than "
            "padding it (WARN-055) -- and the advisory WARN-042 flags any "
            "left unmapped."
        )
    if is_network:
        lines.append("//")
        lines.append(
            "// NOTE: network event detected -- the XDM network story needs "
            "the full mandatory field set (see references/network-mapping.md). "
            "Paddable fields are seeded with type-valid placeholders above; "
            "upgrade the pads the log can actually fill (protocol, ports, "
            "byte counts, is_internal_ip via incidr over RFC 1918). The "
            "NETWORK MANDATORY entries below MUST be mapped from the raw log "
            "-- the advisory WARN-043 flags any left unmapped."
        )
    if is_auth and is_network:
        lines.append("//")
        lines.append(
            "// NOTE: dual event (authentication AND network) -- "
            "xdm.event.tags carries the union of both story markers in ONE "
            "arraycreate(...); xdm.event.type keeps the authentication value."
        )
    if is_process:
        lines.append("//")
        lines.append(
            "// NOTE: process / command-execution signal detected -- map the "
            "xdm.*.process.* family the log provides (see "
            "references/process-mapping.md). This is a recommended set, not a "
            "mandatory story. Never assign to xdm.*.process.executable (a "
            "Number) -- use a leaf like executable.path. An AAA / "
            "network-device command-accounting (cmd=) record is a command "
            "execution, not authentication: map its command to "
            "xdm.target.process.command_line with operation OPERATION_TYPE_AUDIT "
            "and no outcome, not the authentication story. Advisory WARN-044."
        )
    if fmt in _SYSLOG_FORMATS:
        lines.append("//")
        lines.append(
            "// NOTE: Stage 0 decodes the RFC 3164 / 5424 envelope (priority "
            "+ host); see references/syslog-envelope.md. log_level and "
            "severity are seeded from the priority as a FALLBACK only -- once "
            "the payload severity is parsed, upgrade each to "
            "coalesce(<payload field>, tmp_pri_log_level)."
        )
        lines.append("//")
        lines.append(
            "// HARD RULE (syslog): this source arrives both direct off the "
            "box and behind a relay that prepends its own <PRI> header. Stage "
            "0 is already relay-aware (^.*); every payload field you extract "
            "below MUST anchor on its own token (regextract on key=/[field:]/ "
            "%MNEMONIC, never at a fixed offset from ^ or 'everything after "
            "the header'; Recipe 17's quote-aware scan from ^ assumes none) so it "
            "matches BOTH forms even if the sample showed only one -- ERR-030."
        )
    if fmt in _POSITIONAL_FORMATS and kv_body and not title_markers:
        if (shape or {}).get("style") or (shape or {}).get("json_body"):
            # Recipe 18's captures are anchored on the key and are not
            # quote-aware.
            lines.append("//")
            lines.append(
                f"// NOTE: the {fmt} payload carries a vendor key/value shape; "
                "each capture below reads one field by its key (Recipe 18 in "
                "extraction-recipes.md). Confirm each capture by printing real "
                "values."
            )
        else:
            lines.append("//")
            lines.append(
                f"// NOTE: the {fmt} payload is key/value pairs; each regextract "
                "below reads one field by its key (Recipe 17 in "
                "extraction-recipes.md). Confirm each capture by printing real "
                "values, including one with a quoted delimiter."
            )
    if (fmt in _POSITIONAL_FORMATS and (stubs or not kv_body)) or (
        fmt in _RAW_POSITIONAL_FORMATS and stubs
    ):
        lines.append(
            "//"
        )
        lines.append(
            f"// NOTE: {fmt} is positional; the json_extract_scalar stubs "
            "below are placeholders -- switch to Pattern B (regextract + "
            "split + arrayindex)."
        )
    shape = shape or {}
    style = shape.get("style")
    if (fmt in _RAW_KV_FORMATS or fmt == "ssv") and not style:
        lines.append("//")
        lines.append(
            f"// NOTE: {fmt} is read from _raw_log with one quote-aware "
            "regextract per field (Recipe 17 in extraction-recipes.md); "
            "whether the tenant pre-parses this shape into columns is not "
            "established. A plain split() would cut a quoted delimiter."
        )
    if fmt == "hsv":
        lines.append("//")
        lines.append(
            "// NOTE: hsv is read from _raw_log with one quote-aware regextract "
            "per field, Recipe 17's positional cell with # in place of ; "
            "(Recipe 18 in extraction-recipes.md). Each opens with ^, as a "
            "file row carries no relay header; whether the tenant pre-parses "
            "this shape into columns is not established. A plain split() "
            "would cut a quoted #."
        )
    if style == "field-id":
        lines.append("//")
        lines.append(
            "// NOTE: the keys carry a bracketed field identifier "
            "(Name(1003)=value;) or run glued by dashes (-Key=value-Key=value); "
            "each field is named by its name, and its regextract reads the "
            "name with any field identifier (Recipe 18 in "
            "extraction-recipes.md). A value in braces reads whole; a value "
            "that holds a dash glued to a key (-Ab=) or an unbraced ; is cut "
            "there, though the profiler shows the ; and the text after it."
        )
    if style == "tight":
        lines.append("//")
        lines.append(
            "// NOTE: the payload is a tight KEY:value; list with no space "
            "after the colon; each value runs to the next ;KEY: or the end of "
            "the line (Recipe 18 in extraction-recipes.md), so a value holding "
            "colons keeps them."
        )
    if shape.get("json_body"):
        keys = "= / ".join(shape.get("json_bodies") or [shape["json_body"]])
        lines.append("//")
        lines.append(
            f"// NOTE: {keys}= carries a JSON object; each of its "
            "keys is read with json_extract_scalar from the object regextract "
            "cuts out, up to the line's last } (Recipe 18 in "
            "extraction-recipes.md). Text after the object holding a } breaks "
            "that cut, and every key then reads null."
        )
    if title_markers:
        lines.append("//")
        lines.append(
            "// NOTE: the payload is a pipe table; each column is taken by its "
            "position from the line's first | (Recipe 18 in "
            "extraction-recipes.md). The title rows reach the dataset as rows "
            "of their own: give each the GOCORTEX_UNMODELLED catch-all, matched "
            f"on its first title ({', '.join(title_markers)}). A value holding | "
            "shifts every later column."
        )
    if pipe_sets and len(pipe_sets) > 1:
        kinds = "; ".join(
            f"{s['titles'][0]}: {', '.join(s['report_types']) or '(none seen)'}"
            for s in pipe_sets
        )
        lines.append("//")
        lines.append(
            f"// NOTE: the table carries {len(pipe_sets)} title rows, so one "
            "position is a different column on each kind of record. A column "
            "named at different positions is read behind an if() on the row's "
            "report type, its first cell, as the sample's data rows carried it "
            f"under each title row ({kinds}); a row of any other type reads null "
            "there, so add each report type the source sends to its list."
        )
    if fmt == "hsv":
        lines.append("//")
        lines.append(
            "// NOTE: the file is #-separated. A sep=# line and every title row "
            "reach the dataset as rows of their own: give each the "
            "GOCORTEX_UNMODELLED catch-all."
        )
    if fmt == "ssv" and header_row:
        lines.append("//")
        lines.append(
            "// NOTE: the sample's first row is a header and the columns are "
            "named from it. If that row reaches the dataset it maps as data; "
            "drop it in the filter."
        )
    if todo_rows:
        lines.append("//")
        lines.append("// TODO / NOT MAPPED")
        lines.extend(todo_rows)
        lines.append("//   _time                        -- Cortex sets _time automatically")
    lines.extend(_footer_lines(dataset))
    return "\n".join(lines)


def _load_worksheet(arg: str) -> dict:
    try:
        text = sys.stdin.read() if arg == "-" else Path(arg).read_text(encoding="utf-8")
    except OSError as exc:
        sys.stderr.write(f"error: cannot read worksheet {arg}: {exc}\n")
        sys.exit(2)
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        sys.stderr.write(f"error: worksheet is not valid JSON: {exc}\n")
        sys.exit(2)


def main(argv: List[str]) -> int:
    ap = argparse.ArgumentParser(
        description="Scaffold a starter MODEL rule from a profile_log.py "
        "worksheet."
    )
    ap.add_argument("worksheet", help='worksheet JSON path, or "-" for stdin')
    ap.add_argument("--vendor", default="Vendor", help="vendor display name")
    ap.add_argument("--product", default="Product", help="product display name")
    ap.add_argument(
        "--dataset",
        default=None,
        help="dataset name (defaults to <vendor>_<product>_raw)",
    )
    ap.add_argument(
        "--min-frequency",
        type=int,
        default=_DEFAULT_MIN_FREQUENCY,
        help="anchor frequency inclusion gate (default 3)",
    )
    args = ap.parse_args(argv[1:])

    worksheet = _load_worksheet(args.worksheet)

    dataset = args.dataset
    if not dataset:
        v = re.sub(r"[^a-z0-9]+", "_", args.vendor.lower()).strip("_") or "vendor"
        p = re.sub(r"[^a-z0-9]+", "_", args.product.lower()).strip("_") or "product"
        dataset = f"{v}_{p}_raw"

    rule = scaffold(
        worksheet, args.vendor, args.product, dataset, args.min_frequency
    )

    # Self-gate: never emit a scaffold the linter would error on.
    findings = lint_rule.lint(rule)
    errors = [f for f in findings if f["severity"] == "error"]
    if errors:
        sys.stderr.write(
            "error: generated scaffold did not lint clean (this is a bug in "
            "scaffold_rule.py):\n"
        )
        for f in errors:
            sys.stderr.write(f"  line {f['line']} {f['rule_id']}: {f['message']}\n")
        return 1

    sys.stdout.write(rule)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
