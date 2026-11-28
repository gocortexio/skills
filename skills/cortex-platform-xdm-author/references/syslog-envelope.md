<!--
SPDX-FileCopyrightText: GoCortexIO
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Syslog envelope parsing -- the transport layer beneath Pattern B

## The requirement, stated once

Syslog reaches Cortex in two arrival forms: direct off the device, and
behind one or more intermediate relays, each of which prepends its own
`<PRI> timestamp host tag:` header. The same source produces both, often
in the same feed, and a sample almost always shows only one.

Every syslog rule this skill produces must model BOTH forms in ONE rule,
always. Not the form the sample happened to show. Not two rules with a
dataset split. One rule whose output is identical either way.

Two mechanisms make that true, and both are required:

1. The envelope is captured relay-aware, with a greedy `^.*` that skips
   any number of prepended headers to reach the ORIGIN priority and host.
   Anchoring on `^<` alone reads the outermost relay's values instead of
   the device's.
2. Every payload field is anchored on its OWN token, never on `^` and
   never on a positional offset from the start of the line. A positional
   capture shifts the moment a header is added or removed. Lint blocks
   this as ERR-030, an error rather than an advisory.

Static lint cannot prove the property on its own -- a pattern can look
like a sanctioned envelope capture and still be position-dependent -- so
prove it mechanically before emitting:

```sh
python3 scripts/verify_rule.py <rule.xql> <sample> --prepend-check --dataset <dataset>
```

That evaluates every record as supplied and behind an RFC 3164 (BSD)
relay header, and exits 1 naming any field whose value differs, or when
no record is modelled -- every one dropped by the filter or carrying the
`GOCORTEX_UNMODELLED` sentinel -- direct or behind that header. That BSD
comparison is MANDATORY, as in 2.18.0. A difference is a defect in the
anchor; fix the anchor rather than special-casing the second form.

It also evaluates every record behind an RFC 5424 relay header and
reports that comparison under `prepend_check_advisory`, ADVISORY in
2.18.1: it never changes the exit code. Stage 0 below is 2.18.0's design
with the `Z?` fix, and it reads the host of a Z- or offset-stamped
RFC 5424 relay (see the limits after the block), so every rule built on
it differs there; on an RFC 5424 origin its priority is the relay's too,
and every field a rule derives from that host or priority moves with
them. An anchored Stage 0 redesign is deferred to 2.18.2, pending a
tenant probe. Read an advisory difference in a field the rule does not
derive from Stage 0 as you would a mandatory one. A field null in every form still
passes; `--coverage` reports it. Name `--dataset` for a multi-block rule
file: without it a block the sample is not for is noted rather than
failed, and the run exits 1 when no block models any record.

Every syslog source carries two independent layers. The envelope is the
RFC 3164 or RFC 5424 transport wrapper (priority, timestamp, host, tag).
The payload is the vendor body that Pattern B parses. Today rules parse
the payload and hand-roll a one-off header regex anchored on a vendor
literal (for example the trailing tag word). That anchor breaks on the
next source and discards the priority value entirely.

Parse the envelope first, with the one canonical idiom below, then parse
the payload. The envelope idiom is identical across every syslog source,
so it is written once and reused. See [extraction-patterns.md](extraction-patterns.md)
for the payload patterns (A, B, C, D) that run after Stage 0.

## When this applies

Apply this whenever `_raw_log` begins with a syslog priority token
`<NNN>` (RFC 3164 or RFC 5424). `profile_log.py` reports a
`detected_format` of `syslog-3164` or `syslog-5424` for these sources.
If there is no `<NNN>` priority (a relay stripped it), skip the priority
decode; the host then has no fixed position either, so read it from a
payload field instead of the envelope (see "When the priority is
stripped" below).

## The two-layer model

```
Stage 0  envelope   priority, host, app/tag      <- this file, identical everywhere
Stage 1+ payload    vendor key=value / JSON      <- extraction-patterns.md
```

Keep Stage 0 as the first `alter` after the MODEL header (after the
mandatory `filter _raw_log != null` guard). Never assign `_time` in a
MODEL rule (Cortex sets it at INGEST -- see WARN-018); the envelope
timestamp is therefore NOT MAPPED.

## HARD RULE: support both direct and relay-prepended syslog

Syslog rarely arrives byte-for-byte as the device emits it. A source
reaches Cortex both direct (the device's own bytes) and behind an
intermediate relay that prepends its own header to the payload. The
build-time sample usually shows only one of these, but the rule must
handle both -- so for every syslog source this is non-negotiable, not a
per-vendor nicety. Two arrival shapes to design for:

1. Double `<PRI>` -- the relay wraps the whole original line:
   `<190>Jun 30 12:00:10 relay01 <134>Jun 30 12:00:04 originhost app: msg`
2. Transport wrap of a device message -- a `<PRI> ts host tag:` header in
   front of a device body that may restate its own timestamp/task:
   `<134>Jul 14 15:41:24 relay.example.net wlc01: *taskName: Jul 14 15:41:24.640: %APF-6-USER_NAME_CREATED: ... for mobile 3e:a8:8d:20:d1:1e`
   Direct off the box the same event is just
   `*taskName: Jul 14 15:41:24.640: %APF-6-USER_NAME_CREATED: ...` -- no
   `<PRI>`, no relay host.

A rule that anchors on a fixed prefix silently drops every record whose
arrival form differs from the sample. Make it robust in two places:

- Envelope (host / PRI / tag): use the relay-aware Stage 0 below. Its
  greedy `^.*` prefix absorbs any relay header(s) and captures the origin
  host + origin PRI. A single, direct line matches identically, unless
  its message carries a header of its own (see the limits after the
  block).
- Body (every payload field): anchor on the field's own token with a
  position-independent `regextract` -- `key=([^\s]+)`, `[field: (...)]`,
  the `%FAC-SEV-MNEMONIC` token, `for mobile (<mac>)` -- so it matches
  whether or not a prefix is present. Never anchor a body field on `^`,
  never extract "everything after the header" (`^...(.*)`), and never rely
  on a fixed column offset from the header.

The bundled linter enforces the body half: a `^`-anchored / positional
body capture in a syslog rule is flagged ERR-030. The relay-aware
envelope captures are exempt (they are the sanctioned transport layer).
So are Recipe 17's key captures, in exactly the shapes the scaffold writes
and those 2.20.0's scaffold wrote (WARN-065 reports the older ones):
a quote-aware scan from the line start, then a key boundary or the
delimiter, then a literal key token and its capture. The scan steps over
whole quoted values and assumes no offset, so the key, not the `^`, is the
anchor ([extraction-recipes.md](extraction-recipes.md)). Any other
`^`-anchored body capture still fires.

## Stage 0 -- canonical envelope capture (RFC 3164 and RFC 5424)

Anchor on the priority token, never on a vendor literal. The host sits
in a different position in each RFC, so capture both and coalesce; the
two patterns are mutually exclusive (5424 has a numeric version after
the priority, 3164 has a month name), so the coalesce is unambiguous.

The capture is relay-aware: the RFC 3164 host and priority are read
through a greedy `^.*` prefix so that an intermediate relay which prepends
its own `<PRI> ts host` header (see the HARD RULE section above) is
skipped, and the innermost origin host/PRI are captured -- not the
relay's. On a direct line the greedy prefix matches nothing extra, so the
result is byte-identical -- unless the message carries a BSD header of its
own, which the greedy prefix prefers because it is the LAST one (see the
limits after the block).

The RFC 5424 fields are anchored on the ISO TIMESTAMP that follows the
version digit, not on `^` and not on a count of `\S+` from the start of
the line. A compliant 5424 relay records itself in structured data rather
than prepending a header, but a BSD relay in a mixed estate will happily
prepend one onto a 5424 line, and a `^`-anchored 5424 capture then reads
the relay's fields instead of the origin's. The `<PRI>VERSION ISO-8601`
sequence is unambiguous and, behind a BSD relay, occurs once, so
anchoring there is correct for both of those arrival forms at no cost.
Behind a relay that prepends an RFC 5424 header of its own it occurs
twice and the first is the relay's; see the limits after the block.

```
filter
    _raw_log != null
| alter
    tmp_pri        = to_integer(to_number(coalesce(arrayindex(regextract(_raw_log, "^.*<(\d{1,3})>[A-Za-z]{3}\s+\d+\s+[\d:]+"), 0), arrayindex(regextract(_raw_log, "<(\d{1,3})>\d\s+\d{4}-\d{2}-\d{2}T"), 0)))),
    tmp_host_5424  = arrayindex(regextract(_raw_log, "<\d{1,3}>\d\s+\d{4}-\d{2}-\d{2}T[\d:.+\-]+Z?\s+(\S+)"), 0),
    tmp_host_3164  = arrayindex(regextract(_raw_log, "^.*<\d{1,3}>[A-Za-z]{3}\s+\d+\s+[\d:]+\s+(\S+)\s"), 0)
| alter
    tmp_syslog_host_raw = coalesce(tmp_host_5424, tmp_host_3164)
| alter
    tmp_syslog_host = if(tmp_syslog_host_raw != "-", tmp_syslog_host_raw)
```

The `Z?` after the timestamp class is load-bearing. RFC 5424 lets a
timestamp end in `Z`, meaning UTC (`2026-06-18T07:12:09Z`), and a class
of digits, colons, dots and signs stops before it, so the `\s+` after it
cannot match and the capture comes back null on every UTC-stamped record.
The same holds for any field counted past the timestamp. This page taught
the class without the `Z?` until 2.18.1 (reported by the pack-building
session, 2026-11-11). WARN-061 flags a class after the date's `T` that
admits no `Z`.

What this Stage 0 does NOT do, measured offline with `verify_rule.py`
and not run on a tenant. It is 2.18.0's design with the `Z?` added, and
these limits are 2.18.0's:

- The RFC 5424 host capture is not anchored. It takes the FIRST RFC 5424
  header in the line and is tried before the RFC 3164 host. Behind a relay
  that prepends an RFC 5424 header of its own it reads the RELAY's host,
  on a 5424 origin and on a 3164 one alike, and on an origin with no
  header Stage 0 reads: a PRI-only line, such as FortiOS's default format,
  or a Z-stamped RFC 3339 header with no VERSION. 2.18.0 did so behind a
  relay whose timestamp carries an offset; with the `Z?` it does so behind
  a Z-stamped one too. On those origins 2.18.0 read null behind a
  Z-stamped relay. Null is the truth only on an origin with no syslog
  HOSTNAME at all, such as a PRI-only line, so there the relay's host is
  a regression; a Z-stamped RFC 3339 header with no VERSION carries a
  HOSTNAME, so there null was already wrong and the relay's host is wrong
  too. On a hostless BSD origin 2.18.0 read the tag in the host slot. That is why
  `--prepend-check` reports its RFC 5424 relay form as advisory and does
  not fail on it (see the top of this page).
- For the same reason, any line whose text carries an RFC 5424 header
  and has none of its own before it reads that header's host: a BSD
  line's message, a PRI-only key=value or CEF line, a JSON record. A
  field can forge it. 2.18.0 did so for an offset-stamped header; with
  the `Z?` it does so for a Z-stamped one too, where 2.18.0 read the BSD
  origin's host or, on a line with no BSD header, null. Where that
  header's HOSTNAME is the NILVALUE `-`, the host is null.
- regextract folds case (OBSERVED, see xql-language.md), so the `Z?`
  admits a lower-case `z` and the `T` a lower-case `t`. RFC 5424 requires
  upper case and RFC 3339 allows lower; a header stamped with a
  lower-case `z` moves exactly as a `Z`-stamped one does.
- On a 5424 origin behind a 3164 relay, `tmp_pri` takes the RELAY's
  priority, because the coalesce tries the 3164 priority first and the
  only 3164 header in the line is the relay's. Behind a relay that
  prepends an RFC 5424 header, a 5424 origin's `tmp_pri` is the relay's
  too, because the 5424 priority capture is also a first match.
- The greedy RFC 3164 captures take the LAST BSD header in the line, so
  text in a DIRECT line's message can supply the line's values: on a BSD
  line whose message carries a BSD header, that header's host and
  priority; on an RFC 5424 line whose message carries one, its priority,
  because the coalesce tries the 3164 priority first. On a line with no
  header of its own, a PRI-only key=value or CEF line or a JSON record, a
  header-shaped string in the text supplies the priority, and with none
  there the priority is null.
- An RFC 5424 record whose TIMESTAMP is the NILVALUE `-`, which RFC 5424
  permits, reads no host and no priority: both captures need a date.
- The RFC 3164 host is positional: the token after `Mmm dd hh:mm:ss` and
  a space. A header that carries more or less than that reads a wrong
  token or none, and the priority is kept. A year before the time reads
  the time as the host (Huawei VRP), and a year after it reads the year
  (Aruba). A numeric zone or a zone name after the time reads the zone.
  A hostless header reads the next token: the time with its colon when a
  year comes first, and otherwise the tag or the message's first token,
  as on Cisco ASA, pfSense's `filterlog[pid]:` and any `tag[pid]:` with
  no host. Fractional seconds (Juniper SRX) and a header that ends at the
  host, an empty MSG, read no host.
- These headers read no host AND no priority: an RFC 3339 timestamp
  straight after the `<PRI>` with no VERSION, Z- or offset-stamped; a
  VERSION of more than one digit; a space after the `<PRI>`; a Cisco IOS
  message counter after the `<PRI>`; an ISO date with a space before the
  time; and a `<PRI>` followed straight by key=value pairs or a CEF
  header.
- An origin that lacks the token a capture needs leaves the greedy prefix
  to backtrack onto the relay's header; see "Greedy `^.*` is necessary but
  NOT sufficient" and "When the priority is stripped" below.

An anchored Stage 0 redesign is deferred to 2.18.2, pending a tenant
probe.

### The observer has no address field, and the hostname slot often holds one

Two related facts that both bite on the first attempt.

There is no `xdm.observer.ipv4`. The observer family carries `name`,
`type`, `product`, `vendor`, `version`, `sub_type`, `action`,
`content_version` and `unique_identifier` -- and no address at all, so
ERR-020 rejects the natural first mapping. The device's identity still has
a home: `xdm.observer.name` takes its name, or its address when the header
carries only an address, and `xdm.observer.unique_identifier` takes a
stable serial when the record carries one.

Until 2.19.0 this page offered `xdm.target.ipv4` plus
`xdm.target.host.ipv4_addresses` as the workaround for the missing address
field, "accepting that this conflates" the device that reported a record
with the device it happened to. That workaround is RETIRED. Both fields are
read by Extended Threat Intelligence, so it made the reporting device the
target of every record and handed XTI the device to match on all of them,
on exactly the records where the two diverge. The observer law in
[hard-rules.md](hard-rules.md) forbids it and ERR-037 refuses it, including
behind an `if()` whose only condition is a null test of the device's
address, which is a fallback and not a gate. The device is a party only
where the law names a role for it: the target of a login, command or
configuration change INTO it, which takes `xdm.target.resource.name` with
`xdm.target.ipv4 = ""`; the source of a connection it initiates (G2); or its
own interface, named by a payload token, as an endpoint of a flow or tunnel
record (G3) -- each gated on that record class at the assignment. The
envelope host itself is never the G3 value, which comes from the payload.

Separately, the HOSTNAME slot frequently contains an ADDRESS rather than
a name -- on some sources, on every record:

```
<185>Jun 10 13:23:56 192.0.2.47 host-f7444549: 47596 Base CHASSIS-CRITICAL-...
                     ^^^^^^^^^^ ^^^^^^^^^^^^^
                     hostname   tag
                     slot
```

Map that slot to `xdm.observer.name`, and to nothing XTI reads. An address
in a name field is out of reach of an address-based correlation, and that
is the price of the law: no XTI-matched field may carry the device's
address to make it reachable. Behind a relay the slot can be the RELAY's
(see "When the priority is stripped" below), so a party field derived from
it can name a fourth device. Where a record class genuinely needs the
device's address as a party, take it from a payload token naming it, gate
it on that class in the field's own assignment, and declare it in the
header's OBSERVER AS PARTY section. `verify_rule.py --observer` counts the
records where any XTI-matched value equals the observer's name or a header
host.

### The RFC 5424 field layout

Count the fields from the ISO timestamp, and get the offset right: the
fields are all bare tokens, so extracting one and believing it is another
produces plausible-looking output. APP-NAME mistaken for MSGID yields
daemon names, which is exactly why the error survives review.

```
<190>1 2026-06-18T07:12:09.512+00:00 host-a mgd 45962 UI_LOGIN_EVENT [junos@2636 k="v"] MSG
 |    | |                            |      |   |     |              |                  |
 PRI  V TIMESTAMP                    HOST   APP PROCID MSGID         STRUCTURED-DATA    MSG
```

| Field | Offset after the ISO timestamp | Typical use |
| --- | --- | --- |
| HOSTNAME | 1 | `xdm.observer.name` (guard the nil) |
| APP-NAME | 2 | the emitting daemon / process name |
| PROCID | 3 | the PID |
| MSGID | 4 | the event identity, when present |
| STRUCTURED-DATA | 5 | `[id k="v" ...]` or a nil `-` |
| MSG | rest | the free-text body |

Add one `\S+\s+` per field after the timestamp anchor to reach the next.

### A nil field is first-class, not an edge case

RFC 5424 permits the NILVALUE `-` in ANY header field, and vendors use it
heavily -- a nil MSGID is common rather than rare, and a record with
APP-NAME, PROCID, MSGID and SD all nil is the standard
`last message repeated N times` marker.

So every 5424 header field must be tested for the dash explicitly, not
merely for null. A dash is a value: it is not null, it has non-zero
length, and it passes every population check.

```
// WRONG -- yields the identity "JUNOS_DAEMON_-" on every nil-MSGID record,
// a label no daemon has, and puts a dash in the process name
tmp_identity = if(tmp_msgid = null, concat("JUNOS_DAEMON_", tmp_app), tmp_msgid)

// RIGHT -- MSGID, then APP-NAME only if it is not nil, then the catch-all
tmp_identity = coalesce(
    if(tmp_msgid != "-", tmp_msgid),
    if(tmp_app != "-", concat("DAEMON_", tmp_app)),
    "GOCORTEX_UNMODELLED")
```

Guard each field once, at the point of capture, so no downstream stage
has to remember:

```
    tmp_app   = if(tmp_app_raw != "-", tmp_app_raw),
    tmp_procid = if(tmp_procid_raw != "-", tmp_procid_raw),
    tmp_msgid = if(tmp_msgid_raw != "-", tmp_msgid_raw)
```

### Never anchor the body on an optional structural character

The MSG field is easiest to reach by anchoring on the end of the
structured-data element, `"\]\s+(.+)$"`. That breaks silently on every
record whose SD is nil, because there is no `]` anywhere in the line -- an
ordinary daemon line in 5424 clothing has none. The capture returns null,
the field falls back to its default, and if that default is the catch-all
sentinel the result passes both a lint and a population count.

Anchor the body positionally from the timestamp instead (six fields in),
or coalesce the SD-anchored form with a positional fallback. And measure
the two separately: envelope coverage and payload-structure coverage are
different figures. A feed can be almost entirely 5424 by envelope while
only around half of it carries a structured-data element, and the two
drive different parts of the rule -- the envelope drives extraction, the
payload structure drives classification.

`tmp_pri` takes the origin priority through the greedy 3164 capture and
falls back to the first `<NNN>` for RFC 5424 / PRI-only lines. The greedy
`.*` stops at the last `<PRI>` that is followed by a timestamp, so a stray
`<500>`-style token inside the payload never captures.

RFC 5424 permits the NILVALUE `-` for the HOSTNAME field, so the final
guard stage nulls it out: a relay that hides the host can never leak a
literal `-` into `xdm.observer.name` -- the field stays null and the
author sources the observer from a payload field instead.

Optional envelope fields (capture only when you will map them):

```
    tmp_app_5424 = arrayindex(regextract(_raw_log, "^<\d{1,3}>\d+\s+\S+\s+\S+\s+(\S+)\s"), 0),
    tmp_tag_3164 = arrayindex(regextract(_raw_log, "^.*<\d{1,3}>[A-Za-z]{3}\s+\d+\s+[\d:]+\s+\S+\s+([A-Za-z0-9_\-]+)(?:\[|:)"), 0),
    tmp_sd_param = arrayindex(regextract(_raw_log, "\[[^\]]*\bKEYNAME=\"([^\"]+)\""), 0)
```

Standard envelope assignment:

```
    xdm.observer.name = tmp_syslog_host
```

## Priority decode -- facility and severity (function-form, ERR-012 safe)

The priority encodes two values: `facility = PRI div 8` and
`severity = PRI mod 8`. There is no `modulo()` or `floor()` function and
infix arithmetic is banned (see [parser-idioms.md](parser-idioms.md)
ERR-012), so decode with the documented function-form arithmetic. This
works because `to_integer()` truncates toward zero and PRI is never
negative, so `to_integer(divide(...))` is an exact floor.

Facility and severity sit in two separate `alter` stages: severity reads
the facility temp, and Cortex evaluates every target in a single `alter`
in parallel, so referencing a sibling temp in the same stage is rejected
as an unknown field (the bundled linter flags it as ERR-024). Compute the
facility first, then read it in the next stage.

```
| alter
    tmp_pri_facility = to_integer(divide(tmp_pri, 8))
| alter
    tmp_pri_severity = to_integer(subtract(tmp_pri, multiply(tmp_pri_facility, 8)))
```

Worked check: `<134>` -> `divide(134, 8) = 16.75` -> `to_integer = 16`
(facility 16, local0); `subtract(134, multiply(16, 8)) = 6` (severity 6,
Informational). A rounding-sensitive case to keep in the test suite:
`<12>` -> facility 1, severity 4; if `to_integer` ever rounded instead of
truncating, severity would compute as -4 and the test would catch it.

Map the numeric severity (0-7) onto the constants already shipped
(see [xdm-const.md](xdm-const.md)). XDM has no Debug or Emergency/Alert
level, so floor the ends:

```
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
        tmp_pri_severity != null, "Low")
```

## Use the decoded priority as a FALLBACK, never an override

The payload almost always carries a richer severity (for example
`sev=68`). The decoded priority is the floor that keeps the field
populated when the payload omits severity. Always prefer the payload:

```
| alter
    xdm.alert.severity  = coalesce(tmp_payload_sev_band, tmp_pri_sev_band),
    xdm.event.log_level = coalesce(tmp_payload_log_level, tmp_pri_log_level)
```

If the payload has its own severity, the priority decode is dropped by
the coalesce -- that is correct. (Both payload temps must be produced
from raw columns earlier in the rule; a coalesce over an undefined
underscore field is rejected by the linter as ERR-027.)

## Greedy `^.*` is necessary but NOT sufficient

The greedy prefix works by making the regex prefer the LAST place the
pattern can match, which on a relayed line is the origin's copy rather
than the relay's. That reasoning holds only while the origin actually
satisfies the WHOLE pattern. When it does not, the engine does not give
up -- it BACKTRACKS to an earlier position, and the relay's copy has the
same shape by construction, so the relay wins.

So greedy alone is wrong for any field that can be ABSENT from the origin
record. The process tag is the common case, because a tagless record is
ordinary:

```
// WRONG -- a tagless origin leaves the relay's tag as the only match,
// so greedy backtracks to it and the field says "relayd"
tmp_proc = arrayindex(regextract(_raw_log, ".*\s([A-Za-z][\w\-]*)\[\d+\]:"), 0)

// The obvious fix -- asserting that no further <PRI> follows -- needs a
// negative lookahead, and this engine does not support lookaround: the
// query hangs rather than failing (ERR-033). There is no regex answer.
//
// RIGHT -- do not derive the tag from the line at all on a source that
// emits tagless records behind a relay. Leave the field null and say so
// in the MAPPED header.

```

Re-anchoring on a fuller RFC 3164 header instead does NOT fix this, and
is worth knowing because it is the intuitive next move. A pattern like
`.*<\d{1,3}>[A-Za-z]{3}\s+\d+\s+[\d:]+\s+\S+\s+(\S+)\[\d+\]:` looks more
specific, but the relay's own header matches that shape exactly as well
as the origin's, so backtracking still reaches it -- and it now fails on
a relayed line whose origin PRI was stripped, where the looser form
succeeded. Specificity in the anchor does not help when the thing being
excluded has the same shape; only asserting what must NOT follow does.

Verify rather than reason about it. `--prepend-check` evaluates each
record as supplied and behind a BSD relay header and fails on any field
whose value differs, which is what catches this class; its RFC 5424 relay
header is reported as advisory (see the top of this page).

## When the priority is stripped

A relay can forward a record with the `<NNN>` token removed. Then `tmp_pri`
is null and the decode chain yields null all the way through, which the
coalesce above handles: severity and log_level fall to whatever the
payload provides.

On a DIRECT line the Stage 0 host captures also return null, because they
are anchored on the priority token by design (never on a vendor literal).
On a RELAYED line they do not: the relay supplies a `<PRI>` of its own,
the origin no longer has one to be preferred, and the greedy prefix
backtracks onto the relay's header, so `tmp_pri` and the host silently
become the RELAY's. That is the same backtracking failure as above, and
it is the one arrival form Stage 0 as written does not survive. For a
source PROVEN to arrive without a PRI, and only then, extraction-recipes.md
Recipe 5's prepend-tolerant host applies; its optional `<PRI>` lets the
greedy prefix take a timestamp-shaped run from the message body, which an
attacker can type, so it is not for a source that arrives both with and
without the PRI. For that source, read the device's name from a payload
field rather than re-anchoring on a vendor word, and leave the envelope
host where Stage 0 puts it. Whichever way the host is read, it goes to
`xdm.observer.name` only and never feeds a party field (the observer law
in [hard-rules.md](hard-rules.md)).

## What stays NOT MAPPED

```
NOT MAPPED
  syslog timestamp  -- Cortex sets _time at INGEST; MODEL rules must not assign _time (WARN-018)
  raw PRI integer   -- transport detail; only the decoded facility/severity carry meaning
  facility          -- no XDM home; retain only if a downstream rule needs it, else omit
```

## Determinism notes

- Always emit `xdm.observer.name` from `tmp_syslog_host` on a syslog source.
- Priority decode is a coalesce fallback only; it never overrides payload severity.
- Host capture is anchored on the priority token, never on a vendor literal.
  The linter flags a vendor-anchored header regex as WARN-040.
- The capture is relay-aware (greedy `^.*` prefix) for an RFC 3164
  origin: direct and behind a BSD relay it yields the origin host and
  PRI, PROVIDED the origin carries the token at all, its message
  carries no BSD header of its own, and its header is the plain
  `Mmm dd hh:mm:ss host` the capture reads by position. A header with a
  year, a zone, fractional seconds or no host yields a wrong token or
  no host, and some headers no priority either; the limits after the
  Stage 0 block list each, measured. For an RFC 5424 origin behind a BSD
  relay it yields the origin host but the RELAY's PRI, and behind an
  RFC 5424 relay it yields the relay's host, and on an RFC 5424 origin
  the relay's PRI too (see the limits after the Stage 0 block). Where the
  token can be absent, greedy
  backtracks onto the relay's copy, and there is no regex fix -- the
  guard that would express it needs lookaround, which this engine does
  not support (ERR-033). See the section above. Body fields must
  be token-anchored so they too match both forms -- a `^`-anchored /
  positional body capture is flagged ERR-030.
- If you capture the priority, decode it: a PRI captured but never turned
  into log_level or severity is flagged as WARN-041.
- Facility and severity live in separate alter stages (ERR-024).
- See [transformation-patterns.md](transformation-patterns.md) for the
  companion-pair and String-passthrough rules that apply to the payload.

## Checklist

```
[ ] filter _raw_log != null is the first stage
[ ] PRI captured relay-aware: coalesce(^.*<(\d{1,3})> origin, ^<(\d{1,3})> first)
[ ] host captured via the relay-aware RFC 3164 (^.*<) + RFC 5424 coalesce, not a vendor literal
[ ] every payload field token-anchored (no ^-anchored body, no everything-after-header) -- ERR-030
[ ] NILVALUE hostname (-) guarded to null, never mapped literally
[ ] priority decoded with function-form arithmetic (no infix, no modulo)
[ ] facility and severity in separate alter stages (no sibling reference)
[ ] severity/log_level use coalesce(payload, priority) -- payload wins
[ ] no _time assignment (WARN-018)
[ ] proven with verify_rule.py on BOTH a direct and a relay-prepended copy of the sample
[ ] decode proven: <134> -> Informational, <12> -> severity 4
```
