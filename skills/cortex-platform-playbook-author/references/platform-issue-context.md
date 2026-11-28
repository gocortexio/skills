<!--
SPDX-FileCopyrightText: GoCortexIO
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# The issue context, and where a playbook's values actually come from

What a Cortex Platform playbook reads when it starts, and why an input is the wrong
place to put something the trigger already carries.

## The root is `issue`, and its fields are arrays

XSOAR 6.x and 8.x expose the triggering object as `incident` and `alert`. The Cortex
Platform exposes it as `issue`, and its fields are ARRAYS, because one issue groups
many events:

```
issue.user_name.[0]       the actor, on the one issue this was measured against
issue.user_name           the whole array -- rarely what a query wants
```

Every issue field name in this page, that one included, is illustrative. None is
confirmed, and the section at the end of this page says why that distinction was
removed rather than repaired.

Index it. A reference to `issue.user_name` where a scalar is expected puts a list into
the argument, and a list interpolated into an XQL string is not the identifier the
query is comparing against.

That is the mild half of the consequence, and stating only it undersells the rule. A
list does not render as its single element wearing no punctuation: it renders carrying
its own, and inside a quoted literal those characters close the literal early. So the
failure is not always a comparison that comes back empty. It can be a hard parse error
at the integration, citing a position in a query the author never wrote. The mechanism
is the one that makes any context value spliced into an XQL string literal unsafe: the
platform pastes the resolved value into the query text, and a value carrying a quote
ends the literal. [gotchas.md](gotchas.md) has the rule, and the one case in which a
gate in the task graph makes such a value safe to splice.

Both halves have the same remedy, which is why the rule is short: index the reference.

All four roots are known to the linter (`issue`, `issues`, `incident`, `alert`), so a
reference to any of them resolves without an upstream task producing it.

## Prefer the trigger to an input

An input is for something the trigger does not carry, or something an operator should
be able to override. It is NOT the way to read the actor, the host or the time -- the
issue already has those, and routing them through an input adds a step that can be
skipped and a value that can be empty.

Bind the default to the trigger and both problems go away:

```json
{"key": "ActorUsername", "required": true,
 "description": "The actor to build the timeline for.",
 "value": {"ctx": "issue.user_name.[0]"}}
```

The input still exists, so a parent playbook can pass something else, but left alone it
resolves to the actor on the issue rather than to nothing.

Inputs sent with a start from outside did not reach the playbook. Started on an existing issue
through the platform's start endpoint, with inputs in the bulk body as a map, as `{simple}` and as a
list, it ran its default branch every time (OBSERVED, one tenant, reported by the pack-building
session); the path form was not tried with inputs, and no other route has been. To parameterise a
started playbook, write the values where it reads them, on the issue or behind a command that
returns them. See "Starting an adopted playbook on an existing issue from outside" in
[drain-playbooks.md](drain-playbooks.md).

An automation rule that runs a playbook competes with one that runs an Agentic Response prompt:
the platform documents (read 2026-11-22) that an automation rule fires once, at an issue's initial
ingestion, and that only the first matching rule runs, playbook rules included, so a prompt rule
ordered first means the playbook rule never runs for that issue. `cortex-platform-agentic-response`
holds the rule facts.

## An input with no default resolves to a sentinel, not to an error

This is the failure this page exists for, and it is invisible at author time.

An input with no `value` does not stop the playbook, does not raise, and does not log.
It resolves to the empty string. Where the reference sits inside a `${...}`
interpolation, that empty string is spliced into the surrounding text, so the argument
is not merely incomplete -- it is malformed:

That holds for a STRING input. A DATETIME input with no value resolves to the Go zero time
`0001-01-01T00:00:00Z` instead, which is non-empty, parses, and therefore slips past any
emptiness guard -- see "An undefaulted input is an empty string, not an error" in
[gotchas.md](gotchas.md), which carries the silent failure that follows.

```
| filter tmp_offset_minutes <= ${inputs.LookbackMinutes} and tmp_offset_minutes >= -${inputs.LookaheadMinutes}
```

becomes

```
| filter tmp_offset_minutes <=  and tmp_offset_minutes >= -
```

which the query engine rejects with `no viable alternative at input
'tmp_offset_minutes<=and'`, naming a line and column in a query the author never wrote.
The actor comparison degrades more quietly still: `xdm.source.user.username = ""`
parses cleanly and returns nothing, so a playbook whose inputs are all empty can report
an empty timeline as though it had looked.

### The empty string is the STRING case, and it is not the only one

The value the platform substitutes depends on the input's SHAPE. A string resolves to
the empty string, as above. A datetime resolves to the Go zero-time,
`0001-01-01T00:00:00Z`.

That difference decides whether a guard can work at all. The zero-time is not empty, it
parses, and it is a valid instant, so a comparison against it succeeds and a window bound
to it sits at year one and returns everything or nothing depending on the operator.
Nothing is malformed, nothing is rejected, and no line and column is cited. An emptiness
test written around a datetime -- `= ""`, or anything asking whether the value is blank --
is satisfied by neither the resolved case nor the unresolved one, so it never fires, and
the check reads as passing precisely when it is failing.

Guard the SENTINEL the shape actually produces, or keep the value out of the query text
and put it in an argument built for it. For a time bound that argument is `time_frame`.

`required: true` does NOT prevent this. Required is enforced against a caller passing
inputs; a playbook started from an issue has no caller, so the field is simply blank, and a
start call from outside is no caller either, since inputs sent with it did not arrive (above).
Every input wants a `value`: a trigger binding, or a literal.

The linter reports a missing default as WARN-013.

## The same defect, one layer down

`cortex-platform-correlation-author` holds the correlation form of this rule: every
field a rule names outside its query must be emitted by the query, because a `comp`
emits only its aggregate aliases and its `by` keys. Name a `suppression_fields` entry
the query does not return and the rule does not run; name a `user_defined_category` it
does not return and the alert lands with no category and nothing says so.

A playbook input with no default is the same mistake one layer up: a name with nothing
behind it, which the platform resolves to blank rather than refusing. Both fail at run
time, neither announces itself, and in both cases the fix is to point the name at
something that demonstrably produces a value.

## What GoCortexIO content puts on an issue

A rule authored with `cortex-platform-xdm-author` maps a mandatory field set, so a
playbook triggered by GoCortexIO content can rely on those concepts being present. On
an authentication event that set includes:

| XDM field | What it holds |
| --- | --- |
| `xdm.source.user.upn` | The authenticated identity, always UPN-shaped. The central correlation key across identity providers -- prefer it to `username` when joining |
| `xdm.source.user.username` | The account name as logged |
| `xdm.source.user.identity_type` | `IDENTITY_TYPE_*` -- user, machine, builtin, virtual |
| `xdm.source.user.user_type` | `USER_TYPE_*` -- regular, service, machine account |
| `xdm.source.ipv4` | The client address the service observed |
| `xdm.target.resource.name` | What the principal authenticated to |
| `xdm.event.type`, `xdm.event.tags` | Classification, per record |
| `xdm.event.operation` | `OPERATION_TYPE_*` |
| `xdm.event.original_event_type` | The raw vendor event name -- categorise on THIS, never on the operation |
| `xdm.event.outcome` | `OUTCOME_SUCCESS` / `OUTCOME_FAILED`, on conclusive events only |
| `xdm.auth.service` | The ROLE in the auth flow: `SP` / `IDP` / `Universal`. Never a service name |

Correlations authored with `cortex-platform-correlation-author` carry the actor, the
source address and the account on every row, which is what lets smart grouping bind a
row to a case. That holds at Medium severity and above, where the platform documents
that a correlation issue opens a case automatically. Below Medium, do not count on it.
The platform documents that a Low correlation issue is not grouped into a case, and leaves
informational issues off the Issues page and out of the `issues` dataset; that an
informational issue joins no case is inferred from those, not documented. Linking an issue
to a case by hand is documented either way.

The Low rule is about CREATION. Lowering an issue's severity after it has joined a case leaves
it in the case: on one pack, 29 of 29 issues raised at Medium so that they would group, then
reset to Low by a short-interval Job 10 to 14 minutes after creation, stayed in their cases
(OBSERVED on one tenant, 2026-10-31). That can make a writer which lowers to Low a CLOSER. An
all-Low case left by such a writer was seen closed by a housekeeping Job for quiet Low cases
(OBSERVED by the owner, 2026-11-06; the generalisation is REASONED). So before shipping a
writer that lowers to Low, find what in the estate closes all-Low cases. If anything does, the
writer is a closer, and the bar its evidence must meet is the owner's decision for that pack,
recorded with the pack.

On one pack, an issue a correlation raised carried no key back to the alert it reports: its
`external_id` was neither the source alert's id nor the vendor's own alert id (OBSERVED for those
two ids; no other field was searched), and the only link back was the source alert's URL, which the
rule had written into the description. A playbook that has to join an issue to its source joins
through what the raising rule WROTE onto the issue, guards that value like any other whose presence
is a tenant question (next section), and treats the join as unconfirmed for any pack whose rules do
not write it. Which alert keys reach the issue at all has its own subsection below.

### Three severity columns, and which one a write changes

Reported by the pack-building session from one pack on one tenant, 2026-10-30 to 2026-11-08,
and OBSERVED unless marked. The `issues` dataset keeps three severities:

| Column | What it holds |
| --- | --- |
| `xdm.issue.platform_severity` | what the raising rule set; a playbook's write leaves it alone |
| `severity` | the current severity |
| `xdm.issue.user_allocated.severity` | `UNKNOWN` until a person or a playbook sets the severity |

A `core-update-issue` that writes a severity sets both `severity` and
`xdm.issue.user_allocated.severity`, and leaves `platform_severity` alone. So
`user_allocated.severity = UNKNOWN` selects the issues whose severity nobody has set, which is
the safe population for an automated rewrite.

A write that names only `id` and `description` sets none of them. On all 29 description-only
writes one pack's review made, the user-allocated severity stayed `UNKNOWN`, and a field-by-field
diff of 26 of those issues against a snapshot taken before the run found severity, the platform
severity, status and star unchanged (2026-11-07/08). The assignee was not in the snapshot, so
"unchanged" for it is inferred from a selection that required it empty. Two gaps stay with the
proof: the payload sent was not observed, and the installed playbook was assumed to equal the
pack's file. A playbook can therefore mark an issue as reviewed without making it look
person-touched to a selector on the user-allocated severity.

`core-update-issue` writes only `low` to `critical`, so Informational cannot be written back; see
[gotchas.md](gotchas.md).

A selector on the issue's `DS:<vendor>/<product>` tag must match EVERY collection path that feeds
the dataset. A lab HTTP collector and the native collector tagged the same dataset differently
(OBSERVED across two environments fed by different collection paths, not on the one tenant above),
and a selector naming one tag misses the other's issues.

On the `issues` dataset `_time` follows the issue's last change, not its creation, so select by
creation with `timestamp_diff(current_time(), _insert_time, "MINUTE")` (both OBSERVED on one
pack's tenant).

## The name is derived from XDM. The presence is still a tenant question

Measured on a tenant on 2026-09-01, against a playbook this bundle authored and a real
issue it ran on: an issue carries the XDM field name with its dots and underscores
removed and lower-cased.

    xdm.source.host.ipv4_addresses   ->   issue.xdmsourcehostipv4addresses.[0]

GoCortexIO content always models to XDM, so for content authored here the issue-side
name is DERIVED rather than guessed. Take the XDM field the modelling rule emits, strip
the dots and underscores, lower-case it, and index it because issue fields are arrays.
For an address that gives a name but not the side it was filed under; see "An address
lands on the issue under its alert column's side" below before binding one.

This corrects the section that follows, which was written before the rule was known and
said flatly that no issue-side name is confirmable offline. That was too strong. What
survives it is the second half, and it is the half that still matters:

- The NAME is derivable and mechanically checkable. WARN-017 reports an XDM path left
  unflattened, which names nothing on any issue and can never resolve.
- Whether that field is POPULATED on any given issue is a property of the tenant and of
  the correlation rule's mapping, and no offline check can reach it. WARN-014 says so
  and does not go away by being right about the name.

So the guard on the value is still required, and the two absences still want different
end tasks. A derived name that resolves to nothing looks exactly like a guessed one.

A name that does NOT begin with `xdm` is not wrong by itself -- `_time` is the anchor
time and does not -- but it is worth checking, because content authored here normally
produces the XDM form.

### One data point: a flattened field resolved although the query never output it

Reported by the pack-building session, from the run history of a response playbook on
the tenant it was built against. The playbook binds its account input to
`issue.xdmsourceuserusername.[0]`, and a guard in front of the first action stops the run
when that input is empty. Its runs reached that action on issues raised by the pack's own
correlations, so `issue.xdmsourceuserusername.[0]` resolved on those issues (OBSERVED by
the session, from the run history). Those correlations do not output
`xdm.source.user.username`: each computes an account column of its own and maps it to the
alert's user in `alert_fields`, as `actor_effective_username: <that column>`, as the
rules' YAML shows (read for this section, not on a tenant). The session also found the
account on the alert record, as `events.user_name`, and reads `issue.user_name.[0]` as
resolving on those issues too. That half is its reading of the alert record, not
run-history evidence: no run is reported that read `user_name`.

What it settles is narrow. A query that does not emit an XDM path is not evidence that the
issue's flattened field for that path is empty: here it was not. Which route filled it is
not established. The user mapping in `alert_fields` is the session's reading, because the
query emitted no column by that name, but the alert's own event record, which carried the
account too, is another candidate, and this observation cannot tell them apart (REASONED).

It is one data point for this section's "the presence is still a tenant question", not a
general rule: one pack's rules, one tenant, one user mapping. It does not say that every
flattened field fills this way, that a rule mapping no user fills it, or that an address
or a host behaves as the account did. Nor does it cover a rule that never reads the path:
each of these rules reads `xdm.source.user.username` and groups by it in a `comp` before a
later stage drops it, so the path was present in the rows each rule matched. The guard on
the value and the two end tasks stand as written above.

### An address lands on the issue under its alert column's side, not the query's

The derivation above gives a field its name. For an address it does not tell you which
party the field holds. The pack-building session OBSERVED nine issues raised by one pack's
correlations on one tenant, five from IPv4 sources and four from IPv6 sources. On them the
caller, which those queries emit only as `xdm.source.ipv4` and `xdm.source.ipv6`, appeared
under the issue's TARGET fields, a side no query emitted, and no `xdmsourceipv6` appeared,
so the query's XDM path did not decide where the address was filed. Each of those rules
maps the caller under all four address keys of its `alert_fields`, so the Local pair and
the Remote pair carry the same address and which key filled which field could not be seen.
That the side is the alert column's, the Remote pair filling target, is REASONED: from the
key names, and from the alert record, where the platform's auto-map fills Remote IP from
the XDM target fields and Local IP from the source fields, as
cortex-platform-correlation-author documents.

| Alert key | Issue field | Seen |
| --- | --- | --- |
| `action_remote_ip` | `xdmtargetipv4` | filled, with the caller (OBSERVED). That this key filled it, and not `action_local_ip` carrying the same address, is REASONED |
| `action_remote_ip_v6` | `xdmtargetipv6` | filled, with the caller (OBSERVED). That this key filled it, and not `action_local_ip_v6` carrying the same address, is REASONED |
| `action_local_ip` | `xdmsourceipv4` | filled. Not established whether this key filled it or the query's own `xdm.source.ipv4`, because those rules emit both |
| `action_local_ip_v6` | not established | no `xdmsourceipv6` appeared, although the query emitted `xdm.source.ipv6` and this key mapped it. The address was present under `xdmtargetipv6`, which either v6 key could have filled |

`issue.action_remote_ip.[0]` did not resolve on the issue root on that pack's IPv4 issues,
and a release that bound it stopped every IPv4 run at the guard. The name is real
elsewhere, which is what makes it tempting: this bundle's index lists `action_local_ip`
and `action_remote_ip` among the arguments of `core-get-issues`, and
`Core.CaseExtraData.issues.data.action_local_ip` and `...action_remote_ip` among the
outputs of `core-get-case-extra-data`. An argument is a name a command accepts, and an
output is in context only after the command runs. On the `issue` root a playbook is
triggered with, the one that was bound did not resolve.

So on those issues the derivation named a field, `xdmsourceipv6`, that was not there, and
the target fields held the caller. A playbook serving rules mapped this way that needs the
caller for both families binds the target pair, `xdmtargetipv4.[0]` and then
`xdmtargetipv6.[0]`. Read the rule's `alert_fields` to learn which party the rule put on
which side, never as a list of issue field names. On a rule that declares the caller as
Remote IP alone, which is how cortex-platform-correlation-author reads the far party, that
the target fields hold the caller follows from the reasoning above and has not been
observed.

A separate record comes from an issue no correlation raised. The war-room record of a live
Agentic Response run, which reads the flattened fields of the issue it is given, showed an
issue raised by the XDR Agent with `xdmsourceipv4` holding the caller, the address that
sent the request (OBSERVED, from that run's record as the owner pasted it; that no
correlation raised the issue is the owner's account and is not checked here). It records
`xdmsourceipv4` as a populated issue field holding the source party where no
`alert_fields` mapping stood between the detection and the issue. It neither supports nor
tests the side rule above, which is about the way a correlation's keys file an address,
and it is why that rule is not stated for every issue.

This is one pack, one tenant and one mapping shape. Four things have not been observed:
which of two keys carrying the same address filled each target field, which only a rule
mapping the caller under the Remote keys alone, or under the Local keys alone, would
settle; whether a rule that maps the caller under the Remote keys alone still fills
`xdmsourceipv4`; whether an array under an address key fills the issue field, since every
address those rules mapped was a single value; and whether `issue.action_remote_ip_v6.[0]`
resolved on the IPv6 issues during the releases that bound it. The run-history rule below
still governs any change to a binding that has already run.

WARN-018 reads the file for the names this table speaks to: one of the four address keys
written as an issue field, and `xdmsourceipv6`. Before it, WARN-014 called `xdmsourceipv6`
very likely right, and told an author holding `action_remote_ip` to check it against the
rule's `alert_fields`, which is where the name came from; WARN-014 no longer offers
`alert_fields` as a way to confirm any name. WARN-017, which reports an unflattened
`issue.xdm.source.ipv6`, says that its flattened form is the name WARN-018 reports.
Replayed over that pack's response playbook as it stood in five successive versions,
WARN-018 fires on the four that bound one of these names and not on the current one, and
it fires on none of the upstream playbooks in the checkout measured for 0.22.0. It is a warning and
leaves the exit code alone: it records an observation on one tenant, not a property of the
platform. Only `action_remote_ip` was seen not to resolve and only `xdmsourceipv6` was
seen absent; the other three keys are in it because they are the same kind of name, not
because each was seen failing. It reads a binding written as context, an input default, a
task argument's value or an operand, and not a name inside a `${...}` interpolation in a
plain string; WARN-014 and WARN-017 have the same limit.

### Which alert keys reach the issue at all

The table above is about the SIDE an address lands on. This one is about whether a value
reaches the issue at all. Reported by the pack-building session from one pack on one tenant,
OBSERVED, 2026-10-30 and 2026-10-31:

| What the correlation wrote | On the issue |
| --- | --- |
| an `xdm.alert.*` column in its final `fields` stage, mapped to no alert key | absent |
| `user_agent`, mapped in `alert_fields` | absent; present on the alert record |
| `actor_process_command_line`, `actor_process_image_path` and `actor_process_image_name`, mapped in `alert_fields` | present among the issue's normalised fields, 13 of 13 |

Only mapped `alert_fields` keys, and a fixed set of keys the platform normalises, were seen to reach
the issue, and a mapped key outside that set, `user_agent`, did not: a playbook binding it reads
nothing whatever the rule says. Whether an emitted standard XDM column, such as `xdm.source.ipv4`,
reaches the issue without a mapping is not established; the address table above leaves the same
question open for `xdmsourceipv4`. The issue-side name each process key lands under is not recorded
here; read it off a real issue before binding it (WARN-014). Whether `actor_process_image_name`
fills the command-line artifact's Initiated By is not confirmed. Which keys a correlation should map
is cortex-platform-correlation-author's subject.

### A binding on a playbook that has run changes only on run-history evidence

Once a playbook has run on the issues it serves, change any of its issue bindings only on
run-history evidence, never on inference. Inference here means reading a rule's YAML,
applying the derivation above, or reading this page. The evidence a change needs is the
history showing the NEW binding resolving on the issues the playbook will run on, and that
holds whatever the history shows about the old one: resolving, empty on every run, or not
visible at all because no guard tests it.

The costliest case is a binding the history already shows resolving -- the guard in front
of its consumer took its resolved branch, on issues raised by the rules the playbook
serves -- because a change made on inference can only lose what the runs proved. The same
session rebound the input above from `xdmsourceuserusername` to `user_name` on inference:
on reading the rules' user mapping, which it took to fill the issue's `user_name` with the
account each alert is about. The binding it replaced was the one the runs had proven, and
the change was reverted in the next release. Whether the rebound version ever ran is not
reported. Had `user_name` not resolved on those issues, every run would have stopped at
the guard before it acted (REASONED).

To get the evidence before a change, ask the question at run time with the probe that
[run-history.md](run-history.md) describes: a condition whose labels name which candidate
binding resolved, every branch routed to the same next task, read back out of
`playbook_tasks`. Where no guard exposes the binding, run that probe first, because the
history cannot show a binding that no branch tests. Change the binding when the history
shows the new one resolving on the issues it will run on. This is P21 applied to an input:
a branch is untested until the history shows it executed, and a binding is proven only by a
run that used it. Like P21, nothing enforces it: WARN-014, WARN-017 and WARN-018 read the
file, and no offline check can read a run.

A playbook with no runs behind it has no evidence to protect. Its bindings are what the
rest of this page says they are: derived names, unverified until read off a real issue
(WARN-014).

## What the older section got wrong, and what it still gets right

Every issue-side name was treated here as a guess until read off a real issue on the
tenant the playbook will run on. That includes `issue.username.[0]`, which this page called
confirmed and which every example in this bundle was built on.

It was measured on 2026-08-08 against a real fired issue carrying 146 fields, 38 of them
populated. The actor field is `user_name`, and `username` does not appear on that issue
at all. The anchor time is `_time`, holding epoch milliseconds, and `occurred` does not
appear either.

The repair is not to swap one name for the other. `user_name` was measured on one issue
type, on one tenant, through one correlation rule's `alert_fields` mapping, so promoting
it would move the false certainty rather than remove it. What has to go is the
distinction: there is no confirmed name and no guess, there are only names that have
been read off a real issue and names that have not.

What this cost, so the rule is not softened later: an author followed the example
exactly and shipped a 32-task playbook that was a silent no-op from the first task to
the last, because a binding to a field that does not exist resolves to blank rather than
refusing.

Nothing offline can catch it. `lint_playbook.py` resolves a reference by its ROOT, and
`issue` is a server root, so `issue.anything_at_all.[0]` resolves and always will --
the accessor names a field that only a tenant can confirm. WARN-014 exists to say so out
loud rather than to check it, because the alternative is that binding to a guessed name
silently removes WARN-013 and leaves the author believing the input is now safe.

Read the name off a real issue in the platform before writing it into a spec. The rule's
`alert_fields` / `mapping_strategy` does not confirm a name: an `alert_fields` key names an
alert column, and the issue field it fills need not share its name, as
`issue.action_remote_ip.[0]` showed above, so the mapping tells you which party a field
holds and not what the issue calls it. Where the name cannot be checked, say so in the
input description and on the case at run time, and give the two absences different end
tasks so the case can tell "nothing resolved" from "something resolved and matched
nothing".
