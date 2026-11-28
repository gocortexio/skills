<!--
SPDX-FileCopyrightText: GoCortexIO
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# XQL language reference

Covers the XQL language as used in data model rules (`[MODEL: dataset=..._raw]`). Data-model-specific structure lives in [modeling-rules.md](modeling-rules.md). Parsing rules (`[INGEST: ...]`) are out of scope for this skill -- see [../SKILL.md](../SKILL.md).

## Rule structure (shared rules)

- First stage after the header has NO leading pipe. Write `filter` or `alter`, not `| filter` or `| alter`. All subsequent stages DO use a leading pipe.
- The entire rule MUST end with a semicolon (`;`). The last field assignment before the semicolon must NOT have a trailing comma.
- Every stage has a body. `| alter` followed directly by the next `|` or by `;`, with only comments between, is not a no-op: the pack-building session reported a rule carrying one that installed without error and was never applied (ERR-035, see [install-blockers.md](install-blockers.md)).
- Dataset names in the header are NOT quoted. Write `dataset=name_raw` not `dataset="name_raw"`.
- Intermediary (temporary) variables are prefixed with underscore, e.g. `tmp_client_ip`, `tmp_sender_addr`. Every intermediary variable MUST be consumed in a subsequent assignment or passed to another intermediary that is itself consumed. Unused intermediaries cause a BLOCKING validation error: "Data Model Rules contains unused fields".

See [parser-idioms.md](parser-idioms.md) for the twelve non-negotiable parser idioms.

## Extraction functions (used in alter stages)

### `json_extract_scalar(json_string, "$.path.to.field")`

Extracts a scalar value from a JSON string by JSON path. The first argument must be a string. If the column might not be a string, wrap with `to_string()`.

```
json_extract_scalar(to_string(imperva), "$.risk_reason")
```

For one element of a JSON array, index it in the path. The result is the
DECODED string (OBSERVED in read-only queries, reported by the
pack-building session on 2026-10-31), which is what an XDM field wants:

```
json_extract_scalar(_raw_log, "$.urls[0]")              // http://a.example/x
json_extract_scalar(_raw_log, "$.target[0].displayName")
```

### `regextract(string, "regex_with_capture_group")`

Returns an ARRAY of capture group matches. Always wrap with `arrayindex(..., 0)` to get the first match.

```
tmp_host = arrayindex(regextract(_raw_log, ">\w+\s+\d+\s+[\d:]+\s+(\S+)\s+accesslogs"), 0)
```

### `split(string, "delimiter")`

Splits a string into an array by delimiter.

```
tmp_parts = split(tmp_stripped_log, " ")
```

`split()` ignores double quotes. On a tenant (observed 2026-11-27),
`split("a;\"b;c\";d", ";")` gave four parts, `a`, `"b`, `c"` and `d`, and
the offline verifier splits the same way. Where a field may be quoted, take it with the
quote-aware regextract of Recipe 17 in
[extraction-recipes.md](extraction-recipes.md) instead.

### `arrayindex(array, index)`

Returns the element at the given 0-based index from an array.

```
tmp_client_ip = arrayindex(tmp_parts, 2)
```

Over a `json_extract_array` result the element is JSON TEXT, so a string
element KEEPS its quotes: `arrayindex(json_extract_array(j, "$.urls"), 0)`
returns `"http://a.example/x"`, quotes included (OBSERVED, reported
2026-10-31). For a scalar at a known position use
`json_extract_scalar(j, "$.urls[0]")` instead, which returns it decoded.

### `arraycreate(value1, value2, ...)`

Creates an array from scalar values. REQUIRED for Array-type XDM fields.

```
xdm.email.recipients = arraycreate(tmp_recipient)
```

### `arraymap(array, expression)`

Applies an expression to each array element. Use `"@element"` to reference the current item.

```
arraymap(detection_filters, json_extract_scalar("@element", "$.name"))
```

`arrayconcat`, `arraydistinct` and `lowercase()` work inside the
expression (OBSERVED in read-only queries, reported 2026-10-31).

### `arrayfilter(array, condition)`

Filters array elements by condition. Use `"@element"` in the condition.

```
arrayfilter(ip_array, "@element" ~= "^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")
```

Two forms are refused with an error that names `"@element"`'s TYPE rather
than the cause, which sends the reader looking in the wrong place (OBSERVED
in an XQL query on a lab tenant, 2026-11-06, each found by bisection; not
tried in a MODEL rule):

- `json_extract_scalar("@element", ...)` inside an `arrayfilter` CONDITION:
  "Value @element for function json_extract_scalar is invalid. Expected
  (json,string,array) but received number". The same call works inside
  `arraymap`. Test the element's text with a `~=` regex instead. Projecting
  with `arraymap` first and filtering the projection should also avoid it
  (REASONED, not run).
- `arrayfilter(arr, "@element" ~= ...)` nested inside `if(..., 1, 0)` in
  the same `alter`: "Value @element for operator ~= is invalid. Expected
  (array,string) but received number", although the same `arrayfilter`
  compiles on its own. Compute the `arrayfilter` in one `alter` stage and
  test it in the next; split that way, the same logic compiled.

### `arraystring(array, delimiter)`

Joins array elements into a single string with delimiter. It works on a
string array (OBSERVED, reported 2026-10-31).

```
arraystring(arraycreate("a", "b"), ", ")
```

`arraystring()` of an ABSENT list returned null, and that null emptied the
`concat()` it fed (OBSERVED in a lab query, 2026-11-06; see `concat`
below). What it returns for an EMPTY list is not known.

Use a printable delimiter such as `"|"` when the joined string is later
tested with `contains` for membership: a `"\n"` delimiter did not act as a
separator in that test (OBSERVED in a lab query, 2026-11-06).

### `arraydistinct(array)`

Removes duplicate values from an array.

### `arrayconcat(array1, array2)`

Merges two arrays into one.

### `array_length(array)`

Returns the number of elements in the array.

### `json_extract_array(json_string, "$.path.to.array")`

Extracts an array from a JSON string, each element as its JSON TEXT. Use it for a JSON array of OBJECTS, projecting one scalar per element:

```
tmp_iface_ips = arraymap(json_extract_array(_raw_log, "$.network.interfaces"),
    json_extract_scalar("@element", "$.ip"))
```

The elements are not decoded: a string element keeps its quotes
(OBSERVED, reported 2026-10-31). That is harmless for an array of objects
read as above, and wrong for an array of strings compared as they are --
`"@element" = "T1078"` never matches `"T1078"` with its quotes. That the
quotes also reach an Array field the elements are mapped into is REASONED
from the same observation; what such a field stores is not established,
and some upstream rules do assign `json_extract_array` straight into one.
For a JSON array of STRINGS, upstream modelling rules use
`json_extract_scalar_array(j, "$.path")` or
`arraymap(json_extract_array(j, "$.path"), trim("@element", "\""))`
(public content; neither run by this bundle on a tenant).

## Transformation functions

### `coalesce(val1, val2, ...)`

Returns the first non-null value.

```
tmp_sender_ip = coalesce(senderIp, SourceIP)
```

### `concat(str1, str2, ...)`

Concatenates strings. If ANY argument is null the whole result is null
(OBSERVED in a lab query, 2026-11-06), so coalesce each part that can be
missing:

```
xdm.event.description = concat("Event: ", coalesce(tmp_type, "unknown"),
    " from ", coalesce(tmp_sender, "unknown"))
```

Written without the `coalesce()` wraps, the description is null on every
record where either temp is null.

### `to_string(value)`

Converts to string. REQUIRED before passing `arrayindex()` output to `split()` or `regextract()`.

```
tmp_sub_a = arrayindex(split(to_string(tmp_result_status), "/"), 0)
```

### `to_number(string)` / `to_integer(string)` / `to_float(value)` / `to_boolean(value)`

Type conversions. `to_number()` returns a float -- integer XDM fields (duration, port, bytes, packets, pid) MUST be wrapped in `to_integer()`. See [parser-idioms.md](parser-idioms.md) idiom (iv) / ERR-015.

```
xdm.event.duration = to_integer(to_number(tmp_ms))
```

### `to_json_string(value)`

Converts a value to a JSON string representation.

### `uppercase(string)` / `lowercase(string)`

Case conversion.

```
tmp_normalised_action = lowercase(tmp_action_type)
```

### `incidr(ip_string, "cidr_range")`

Returns true if the IP address falls within the specified CIDR range. Use for filtering private/public IPs or matching known subnets. `incidr6()` is the IPv6 equivalent.

```
xdm.source.is_internal_ip = if(
    incidr(tmp_src_ip, "10.0.0.0/8") or
    incidr(tmp_src_ip, "172.16.0.0/12") or
    incidr(tmp_src_ip, "192.168.0.0/16"),
    true, false)
```

### `trim(string)` / `replace(string, "old", "new")`

Trim and string replacement. `trim(x)` strips spaces (OBSERVED, reported
2026-10-31); it was not seen to strip tabs or line breaks, so do not rely
on it for those. Upstream rules also call it with a second argument naming
the characters to strip, as in `trim("@element", "\"")`.

### `if(condition1, value1, condition2, value2, ..., default_value)`

Multi-branch conditional. All conditions and values are positional arguments in a flat list. This is NOT if/else syntax -- it is a flat function call.

```
xdm.event.outcome = if(
    Action = "Acc",   XDM_CONST.OUTCOME_SUCCESS,
    Action = "Block", XDM_CONST.OUTCOME_FAILED,
    Action = "Hld",   XDM_CONST.OUTCOME_PARTIAL,
    XDM_CONST.OUTCOME_UNKNOWN)
```

FIRST MATCH WINS. Conditions are tested left to right and the value of the first TRUE one is returned; the rest are never reached. Two branches may therefore overlap, and when they do the ORDER is what decides the answer -- which several idioms in this bundle depend on rather than merely tolerate. The banded severity chain is the plainest case, since its last branch is true for every record the earlier ones already caught:

```
    tmp_pri_log_level = if(
        tmp_pri_severity <= 2,    XDM_CONST.LOG_LEVEL_CRITICAL,
        tmp_pri_severity = 3,     XDM_CONST.LOG_LEVEL_ERROR,
        tmp_pri_severity != null, XDM_CONST.LOG_LEVEL_INFORMATIONAL)
```

A severity of 2 satisfies branch one and branch three; it is CRITICAL because branch one is FIRST. Move that branch last and every record becomes INFORMATIONAL while the rule still lints, verifies and installs. `scripts/verify_rule.py` evaluates `if()` the same way, so `--coverage` reproduces the live ordering offline. See [record-classification.md](record-classification.md) for what this means when the branches are event classifiers rather than bands.

### `parse_epoch(string_value, "MILLIS" or "SECS")`

Parses epoch timestamp string to Timestamp type. `from_epoch` does NOT exist in XQL -- always use `parse_epoch`.

### `timestamp_diff(a, b, unit)`

`a` minus `b`, in `unit`. It does not count unit boundaries: 2 h 28 min
in `"HOUR"` gave 2, not 3 (OBSERVED on one lab tenant on 2026-11-08). It
was also reported not to round, which makes it a truncation; the reading
shown here does not separate truncating from rounding, and the reading
that does is not reproduced on this page. Read as truncated, `< N` is
exact, `>= N` is true from exactly N units, and `<= N` admits anything
under N+1 units. Use `"MILLISECOND"` wherever a boundary matters. It is valid in a MODEL rule
`alter`: upstream modelling rules derive `xdm.event.duration` with it, in
`"MILLISECOND"`.

```
xdm.event.duration = to_integer(timestamp_diff(tmp_end_ts, tmp_start_ts, "MILLISECOND"))
```

### Arithmetic: `add(a, b)` / `subtract(a, b)` / `multiply(a, b)` / `divide(a, b)`

Infix arithmetic inside `alter` is BANNED -- Cortex parser rejects it with a cascade of generic "parse error" lines. See [parser-idioms.md](parser-idioms.md) idiom (i) / ERR-012.

```
xdm.event.duration = to_integer(subtract(to_number(tmp_end_ms), to_number(tmp_start_ms)))
```

## Arrow operator (`->`)

Used for accessing fields in parsed JSON objects (not strings).

- One level: `column -> FieldName`
- Nested with dot notation: `column -> Parent.Child.Field`
- Array access: `column -> ArrayField[]`
- Inside `arraymap` / `arrayfilter`: use `"@element"` for per-element access. Two forms inside `arrayfilter` fail with a misleading type error; see the `arrayfilter` entry above.

Chained arrows (`a -> b -> c`) are INVALID. Use dot notation (`a -> b.c`) or `json_extract_scalar`.

JSON-string columns MUST be cast with `-> []` before any array function (`arraymap`, `arrayfilter`, `arraystring`, `arraydistinct`, `array_length`). See [parser-idioms.md](parser-idioms.md) idiom (vii) / ERR-018.

```
arraymap(participants -> [], ...)     // correct
arraymap(participants, ...)           // BLOCKED -- needs -> []
```

## Comparison operators

| Operator | Meaning |
| --- | --- |
| `=` | Equality (NOT `==`) |
| `!=` | Inequality |
| `~=` | Regex match |
| `!~=` | Negated regex match |
| `contains` | Substring check |
| `in` | Set membership |
| `or` / `and` | Combine conditions inside `if()` branches |

### Matching is case-insensitive by default, and case cannot be tested

XQL folds case by default: `=`, `contains`, and regex via `~=`,
`regextract` and `replex`. OBSERVED for those five operators in one ad
hoc query of constants on the owner's tenant, 2026-11-11: over
`"Local-IP:192.0.2.1"`, the all-lowercase `regextract(s, "local-ip:(\S+)")`
captured the address, `s ~= "local-ip:"`, `s = "local-ip:192.0.2.1"` and
`s contains "local-ip"` were all true, and `replex(s, "local-ip", "X")`
returned `"X:192.0.2.1"`. The vendor's command-reference pages say the
opposite for the two regex functions -- "Regular expression matching is
case-sensitive by default" (regextract,
https://cortex-docs.paloaltonetworks.com/xql-command-reference-guide/readme/functions/regextract)
and "By default, regex patterns are case-sensitive" (replex,
https://cortex-docs.paloaltonetworks.com/xql-command-reference-guide/readme/functions/replex)
-- and this observation contradicts them. `!=` and `!~=` are not part of
it: they are REASONED from `=` and `~=`, not seen. What `in` does with
case is not established. The one way to ask otherwise is a
`config case_sensitive = true` line. Upstream modelling rules write it at
the head of EACH `;`-terminated pipeline in a MODEL block, with a leading
`|` on the stage after it, so its scope is not established: if you need
it, repeat it at the head of every pipeline (REASONED). This bundle has
not run it on a tenant. Everything below is about the default. The
consequences are worth stating plainly, because one of them is a silent
trap:

- `"value" = "VALUE"` is true.
- `subject ~= "SHOW CONFIGURATION"` matches a lowercase subject.
- `regextract(x, "([A-Z][A-Z0-9_]+)")` captures lowercase text. An
  uppercase character class does NOT restrict a capture to uppercase.
- `(?i)` is therefore redundant. It is harmless and reasonable to keep as
  a statement of intent, but it changes nothing, and no rule may depend
  on case-sensitivity without requesting it with `config case_sensitive =
  true`, whose reach is not established beyond the pipeline it heads.
- `uppercase(x) = x` is always true under the default, so there is no
  in-query way to TEST for case either. Auditing a field for case means
  pulling the distinct values out and testing them outside the query.

`scripts/verify_rule.py` folds `=`, `~=`, `contains`, `regextract` and
`replex` the same way, as observed, and folds `!=` and `!~=` too, which is
REASONED from `=` and `~=`, not seen. It does not fold `in`, and what the
engine does there is not established. It honours a `config case_sensitive = true` at
the head of the rule as switching off every fold for the whole rule, which
is REASONED and not run on a tenant, and it refuses any other `config`
option, and a second pipeline's `config`, rather than ignore them.

The trap follows from the third point. An uppercase class is the obvious
way to express "this token is an identifier, not prose", and it does not
work -- see the hard rule below.

### Case can never qualify a capture; structure must

A capture is safe when the surrounding STRUCTURE identifies the token:

```
%FACILITY-SEVERITY-MNEMONIC:     anchored by the % sigil and the severity digit
key="value"                       anchored by the key name
AdminName=<value>                 anchored by the key name
```

A capture is NOT safe when it lifts an identifier out of free text and
relies on a character class to qualify it:

```
// WRONG -- the intent is "an uppercase vendor tag", but [A-Z] folds, so
// this captures whatever token sits in that position: a C function name,
// a word, anything
"%[A-Z]+-\d:\s+\S+\s+([A-Z][A-Z0-9_]{3,}):"
```

Where the position genuinely is free text, enumerate the documented
vendor tags and let anything else fall back to a structural identity:

```
// RIGHT -- the alternation IS the qualifier
"\s(PFE_FW_SYSLOG_ETH_IP|DDOS_PROTOCOL_VIOLATION_SET|DDOS_PROTOCOL_VIOLATION_CLEAR):"
```

That is not the sample-derived hardcoding WARN-049 forbids. These are
documented vendor message tags, the same class of value as
`UI_LOGIN_EVENT`, not literals observed in one customer's data. Lint
WARN-052 flags a case-qualified capture that has no literal anchor.

### The regex engine is RE2, so `$` is the end of the text

The vendor documents it: "Cortex Query Language (XQL) uses RE2 for its
regular expression implementation" (the regextract page,
https://cortex-docs.paloaltonetworks.com/cortex-xdr-3.x/cortex-xdr-3.x-documentation/cortex-xdr-xql/functions/regextract),
and "XQL uses the RE2 regular expression implementation" (the replex
page, https://cortex-docs.paloaltonetworks.com/xql-command-reference-guide/readme/functions/replex).
RE2 reads `$` as the end of the text only, never before a final newline,
unless the pattern sets the `m` flag: "at end of text (like \z not \Z) or
line (m=true)" (https://github.com/google/re2/wiki/Syntax). Since 2.18.1
`scripts/verify_rule.py` compiles an unescaped `$` outside a character
class that way for `~=`, `!~=`, `regextract` and `replex`; Python's own
`$` also matched before a final newline, so a value ending in one matched
offline where RE2 as documented does not. Not run on a tenant.

RE2's Perl classes are ASCII: `\d` is `[0-9]`, `\s` is `[\t\n\f\r ]` and
`\w` is `[0-9A-Za-z_]`, on the same syntax page. Python's are Unicode, so
since 2.18.1 the verifier gives `\d`, `\s` and `\w` those ASCII sets
everywhere, and their negations `\D`, `\S` and `\W` outside a class only;
it reads a `-` straight after a Perl class inside a class as a literal,
as RE2 does, and refuses a Perl class as the END of a range (`[+-\d]`),
as RE2 refuses it. Only a `-` after a single character opens a range: a
`-` after a completed range or after a Perl class is a literal, so
`[a-z-\d]` and `[\w-\d]` are read, not refused. Two readings are still Python's offline: a NEGATED Perl
class inside brackets (`[^\S]`, `[\W\s]`, `[\S]`) and `\b` / `\B`, so on
a non-breaking space, a non-ASCII digit or a non-ASCII letter those can
still match offline where RE2's ASCII classes would not, or the reverse.

The same vendor documentation says the regex functions are case-sensitive
by default: "By default, regex patterns are case-sensitive" (the
command-reference replex page,
https://cortex-docs.paloaltonetworks.com/xql-command-reference-guide/readme/functions/replex),
and the Cortex XDR 3.x regextract page
(https://cortex-docs.paloaltonetworks.com/cortex-xdr-3.x/cortex-xdr-3.x-documentation/cortex-xdr-xql/functions/regextract)
offers `(?i)` for case-insensitive mode. The tenant query recorded under
"Matching is case-insensitive by default" above (OBSERVED, 2026-11-11)
contradicts them: `regextract` and `replex` folded case, as `~=`, `=` and
`contains` did.

### Escape a metacharacter once, not twice

A double-escaped metacharacter returns HTTP 500 from the API with no
indication that escaping is the cause -- the failure reads as an
unsupported construct rather than a quoting error, which sends you
looking in the wrong place:

```
\\$\\{      rejected, 500 Internal Server Error
\$\{        works
```

When a compound pattern fails this way, test it ONE TOKEN AT A TIME
rather than trying to repair the whole expression. A single failing
token is obvious; the same token inside an alternation is not.

The 500 is the LUCKY version of this mistake. Double-escaping a
character CLASS does not fail loudly -- it silently asks a different
question:

```
\\s     a literal backslash followed by the letter s   -- matches nothing
\s      whitespace                                     -- what was meant
```

That pattern returns a clean zero. A clean zero is indistinguishable
from a true negative, so it reads as "the condition does not occur here"
and closes the investigation, while the noisy 500 version at least
announces that something is wrong.

`scripts/verify_rule.py` reads a doubled backslash the same way: since
2.18.1 it passes `\\` to the regex as two characters, as the tenant does,
where it used to collapse it to one and so matched offline what the
tenant would not. To match one literal backslash, write `\\` in the
string, as upstream rules do (`"^([^\\]+)\\"` splits `DOMAIN\user`).

The same holds in EVERY double-quoted string, not only a regex: `\\` is
two characters to `concat`, `split`, `contains`, `=` and `replace` alike,
so `concat(a, "\\", b)` puts two backslashes between its parts and
`s contains "\\"` looks for two. DOCUMENTED: the vendor's "Understanding
string manipulation in XQL" page says a single double-quoted string is
taken literally and processes no escape sequences. OBSERVED on a tenant
for a regex only (the record above); NOT ESTABLISHED for the other
functions. One backslash outside a regex is written triple-quoted, as
upstream rules do (`split(user, """\\""")`, `contains """\\"""`): the same
page documents that triple double quotes DO process escape sequences, so
`"""\\"""` is one backslash. That reading is DOCUMENTED and NOT
ESTABLISHED on a tenant by this bundle, and `scripts/verify_rule.py` does
not read a triple-quoted literal at all: it refuses the rule rather than
guess.

So a zero result from a pattern you have not read is not evidence of
absence. Before acting on one, PRINT THE PATTERN AS THE PLATFORM
RECEIVES IT and read it. This bites hardest when the query is built by a
tool or a script, because the language building the string escapes it
once before the platform sees it at all -- a non-raw Python string is
the usual culprit. Where a mapped field comes back populated on no
record, `verify_rule.py --coverage` reports it, but it cannot tell you
whether the samples lack the event or the pattern was never capable of
matching. Only reading the emitted pattern separates those.

The negated regex operator is `!~=`: upstream modelling rules use it (136
lines across 52 rules at demisto/content 0e5f21b0b6), and
`scripts/verify_rule.py` evaluates it. `not ~=` is NOT an operator and is
rejected by the server with a 500; write `!~=`, or negate the whole
comparison:

```
// REJECTED -- `not ~=` is not an operator
filter tmp_msg not ~= "^debug"

// CORRECT -- the negated operator, or a negated expression
filter tmp_msg !~= "^debug"
filter not (tmp_msg ~= "^debug")
```

Do NOT combine null-comparisons with `and` / `or` inside `if()` predicates. Drop the guard (Cortex propagates null) or nest `if()` calls. ONE null test per condition is fine: `if(a = null, x, b = null, y, z)` works (OBSERVED in read-only queries, reported 2026-10-31). The linter (ERR-013) refuses the compound form in any branch's condition and with function-call operands. Weigh it as a house rule: no refusal of the shape is recorded, the reach to later branches and function calls extends that unverified premise (REASONED), and upstream modelling rules ship such conditions, the BANNED form below among them. See [parser-idioms.md](parser-idioms.md) idiom (ii) / ERR-013.

```
// BANNED
if(tmp_a != null and tmp_b != null, subtract(tmp_b, tmp_a), null)

// allowed
subtract(tmp_b, tmp_a)

// allowed (nested guards)
if(tmp_a != null, if(tmp_b != null, subtract(tmp_b, tmp_a), null), null)
```
