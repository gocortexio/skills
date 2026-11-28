<!--
SPDX-FileCopyrightText: GoCortexIO
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# What the correlation editor rejects that the engine runs

The query engine is the most permissive thing that looks at a correlation. A rule can pre-flight
clean through `start_xql_query` and install without a 101704 while the correlation editor marks it
as wrong, and may run on schedule too: only its run history says whether it does
(`references/run-history.md`). This page says what each check proves, what the editor is known to
reject and accept, and how a pack can be verified at scale without making the editor a release
step.

Labels, as everywhere in this bundle: OBSERVED means seen, here by the pack-building session's
operator in the correlation editor; REASONED means argued, and is never presented as seen.

## What each check proves

Eight things look at a correlation, and each answers a different question. None stands in for
another.

| Check | Proves | Does not prove |
| --- | --- | --- |
| `scripts/lint_correlation.py` | The rule carries none of the defects it knows, read from the text | Anything it does not know; silence on a construct it was never taught is not acceptance |
| Pre-flight, `start_xql_query` | The engine parses and runs the query, on the AD HOC path | That the correlation editor accepts it, or that the scheduled path runs it |
| Pack install with no 101704 | The file installs: its metadata and the query forms the install checks | That the editor accepts the query |
| The correlation editor shows no marker | The editor accepts the rule: the strictest acceptance check known | That the rule fires, or that its alert text renders |
| The editor's Run button shows rows | The dataset returns rows: Run shows a DATASET PREVIEW | That the rule matches anything. Check its output with an ad hoc run of its own query (the pre-flight row) |
| The rule's latest outcome in `correlations_auditing` is `Completed` | The scheduled path runs the rule (`references/run-history.md`) | That it matched, or that the editor accepts it |
| A row for the rule in the `alerts` dataset | The rule ran and matched at least once | That it still runs, that the editor accepts it, or that its text rendered |
| The production canary (below) | No alert the read covers rendered INVALID_VALUE or NULL in its name | Anything about rules that have not fired |

The Run row is OBSERVED by the pack-building session's operator on one rule, 2026-11-04: Run
showed a dataset preview while the rule's own query, run ad hoc, returned no rows, which was the
correct answer. A preview that shows rows reads as a rule that matches.

**The editor is stricter than the engine, and it is not a release stop.** When a rule is opened
in the editor is the caller's call; the release process this was learned under does not make it
a step of every release, and nor does this bundle. What this bundle does instead is lint every
editor rule that is known, so an author meets it before the tenant does, and say plainly that a
clean pre-flight or a clean install is not editor acceptance. No documented API reproduces the
editor's validation, so opening a rule in it is a person's check.

## What the editor rejects

On a `datamodel` query, by the pack-building session's operator:

| Construct | Editor message | Evidence | Linter |
| --- | --- | --- | --- |
| A `comp` aggregate aliased to an `xdm.*` path: `values(client) as xdm.source.application.name` | Missing alias for computed field. function is missing | OBSERVED, for ARRAY values written under scalar `xdm.*` paths | `ERR-CORR-XDM-WRITE` |
| An `alter` into an `xdm.*` path: `alter xdm.target.user.username = if(...)` | `<field>` is not part of the selected data model | OBSERVED, for an array written into a scalar field | `ERR-CORR-XDM-WRITE` |
| A target reading a field it reassigns, beside other targets in one `alter`: `traffic = arraystring(traffic, " and ")` | Cannot use field that was introduced in this stage | OBSERVED once, CONFOUNDED (below) | `WARN-CORR-SAME-STAGE-READ` |
| `coalesce(xdm.source.ipv4, xdm.source.ipv6)` after a `comp` | `xdm.source.ipv4` is not a valid value, and the same for the IPv6 field | OBSERVED; cleared by `to_string()` on each argument | none yet, guidance only |
| Every name in the final `fields` stage after one of the above | not a valid field | OBSERVED, and a CASCADE: see "Read the FIRST marker" | none |

**`xdm.*` fields are read-only in a `datamodel` correlation.** An `xdm.*` name reaches the output
only unchanged: read as it is, or as a `by` key, which survives the `comp`. Give an aggregate or a
derived value a plain name and declare it in `alert_fields`; the declaration is its XDM alignment.
That much is the observation. The GENERAL rule is REASONED: every write the editor was shown put
an array into a scalar field, and no scalar write into `xdm.*` has been seen either way. The
linter refuses every form that writes an `xdm.*` name in a `datamodel` query, and labels each by
what it rests on: a plain `comp` alias and an `alter` target are OBSERVED; a backticked alias, a
`windowcomp` alias, `fields x as xdm.y` and the same inside a join or union are REASONED, because
they write the name the same way. A raw `dataset = ...` query has no selected data model, and an
`xdm.*` name written there is not checked: that scope was dropped with the check that would have
read it.

**An `alter` target never reads a sibling the same stage introduces.** Read the way the
modelling-rule parser reads an `alter` -- every target evaluated against the row as it stood
before the stage -- a sibling that stage introduces has nothing to read, and that parser rejects
the read (the language fact is cortex-platform-xdm-author's). The linter REFUSES it
(`ERR-CORR-SAME-STAGE-READ`), labelled REASONED: the editor's message fits the form, but the
editor has not been watched marking it.

**Reassigning a column from itself is a WARNING, not a refusal.** The one observation sat below a
`comp` the editor had already rejected, where a plain alias with no defect of its own was marked
too, so it may be the cascade; modelling rules accept the same form widely. The linter warns on a
self-read in any `alter`, alone or beside other targets, and on a target reading a sibling that
the same stage reassigns (`WARN-CORR-SAME-STAGE-READ`). Either way the advice is the same and
costs nothing: write a derived value to a NEW name, in its own `alter` stage, and read it only in
a later one.

**Mixed-type `coalesce`.** Two arguments of different XDM types (IPv4 and IPv6) were marked, and
`coalesce(to_string(xdm.source.ipv4), to_string(xdm.source.ipv6))` was accepted. The peer reads
that as a real type error; the same revision also removed the `xdm.*` writes and the in-place
reassignments, so a change of one variable has not isolated it. Wrap each argument in
`to_string()` when combining fields of different types. No lint checks it yet, because judging it
needs each field's schema type, which is cortex-platform-xdm-author's to supply. The accepted form
is not the recommended one for the address pair: a model may pad an address with `""`, which
`coalesce` does not skip, so the pages recommend the guarded
`coalesce(if(to_string(a) != "", to_string(a), null), if(to_string(b) != "", to_string(b), null))`.
That form installed and pre-flighted for the pack-building session, and the editor accepted it
over the IPv4 and IPv6 fields themselves: the owner pasted rules carrying it and the editor
marked nothing (OBSERVED, 2026-11-05; "What the editor accepts", below). Until then its verdict
had not been reported (`references/alert-text.md`).

## Read the FIRST marker, then reopen

The editor cascades. Once it rejected a `comp` alias it marked names further down that carried no
defect of their own -- a plain alias, and the `xdm.*` names in the final projection -- and the
next revision projects the same names with no marker. Fix the first marker, reopen the rule, and
only then believe the rest.

## What the editor accepts

The ACCEPTED catalogue, as the pack-building session's operator saw it open with no marker. It is
their observation, on their rules; reuse a construct from it before inventing one.

- Plain-named `comp` aggregates: `values(xdm.source.user.username) as source_usernames`.
- `xdm.*` paths carried through unchanged: `by` keys, and fields read after the `comp`.
- A two-stage `comp`: first per (address, account), then per address.
- `arrayexpand`.
- A raw column read as `<dataset>.<column>` inside `datamodel dataset = <dataset>`.
- `if(array_length(x) > 0, a, b)`, and `arraydistinct(split(arraystring(...)))`.
- `coalesce(to_string(xdm.source.ipv4), to_string(xdm.source.ipv6))`. Kept here as the record of
  what the editor accepted; where a model may pad an address with `""`, the pages recommend the
  guarded form above, which the editor has since accepted too.
- `arraymap(x, to_string("@element"))` in its own `alter` stage, before `arraystring()` of an
  integer array: `arraystring()` on integers fails type validation with "Expected string but
  received number".
- A display column under a new name in its own `alter` stage: `tool_list = arraystring(tools, ", ")`.
- `replace()`, `join` with `dedup`, `regextract`, `divide`, `multiply`, `to_float`, `uppercase`,
  and the call forms `and(...)` and `not(...)`.
- From the owner's paste of all twelve PaloAltoNGFW 1.0.6 queries, 2026-11-05, every one accepted:
  `regextract` with a `{N}` repetition over a `|`-packed record, after `arrayexpand` and on a
  `comp` output; `earliest()` and `values()` of derived text inside a `join` subquery, then `max()`
  of the joined columns; a multi-branch `if()` using `~=` on a derived column; `coalesce()` of two
  derived strings; the guarded pair
  `coalesce(if(to_string(a) != "", to_string(a), null), if(to_string(b) != "", to_string(b), null))`;
  and `concat()` inside an `alter`, which eight of the twelve use, such as
  `| alter logon_key = concat(...)` (the paste OBSERVED by the owner; that those queries carry
  `concat()` is read off the rule text at the tag).
- `| filter xdm.event.operation = "AUTH_LOGIN"`, the bare stored word, in a query that also
  carried `values()` in a first `comp`, `arraystring`, `split` and `arraydistinct` through a second,
  and `arrayexpand` (OBSERVED, 2026-11-01). Ad hoc, the bare word and
  `XDM_CONST.OPERATION_TYPE_AUTH_LOGIN` match the same rows; the `XDM_CONST` form was not tried in
  the editor. The bare word costs the linter's vocabulary check: it cannot judge a string against
  the model's constant, so with the model's constants supplied a misspelt bare word passes
  silently, where a wrong `XDM_CONST` is refused (`ERR-CORR-FILTER-OUTSIDE-MODEL`). Extending the
  check to the operation family's rendered words is an option for the owner, REASONED from one
  value, and not taken.

## Not settled, so avoid them

- Reassigning a column in place, `alter x = arraystring(x, ", ")`, even alone in its own stage.
  The vendor's own documentation shows the form; the editor has not been watched accepting it.
- One `comp` carrying the same aggregate expression twice under two names. The only rules the
  editor was seen to reject with "Missing alias for computed field" also did this on the marked
  lines, so it is a confound of that observation, untested on its own.
- An alias onto an `xdm.*` path the dataset's model does not assign. The alias quoted with that
  marker named such a path, while the rule's other `xdm.*` aliases named paths the model does
  assign, and whether those were marked too was not reported. So the marker may cover only an
  alias to an unassigned path; the `alter` observation, on a path the model does assign, does
  not depend on it.
- Any of the rejected forms in a raw `dataset = ...` query, which has no selected data model.
- `trim()` inside an `alter`. A rule using it, with `concat()`, installed and was validated live
  (MicrosoftGraphSecurityAlerts 1.0.28, OBSERVED by the pack-building session), so the engine and
  the install take it; the editor's verdict on `trim()` has not been seen, and none of the twelve
  queries above uses it. `concat()` is in the catalogue above.

What a modelling rule accepts is not evidence here: the modelling-rule validator accepts in-place
reassignment in a great many shipped upstream rules.

## Verifying a pack at scale: the method

This is METHOD, for whoever wants more than a clean lint, and explicitly not a release stop. It is
the recipe the pack-building session used across every correlation in its estate, and each step
caught something the others could not.

1. **A static scan, calibrated.** Run a scanner for the constructs the editor is known to reject
   and the alert-text faults, and calibrate it on a version known to be bad (one the editor marked)
   and one known to be good (one it accepted). The calibration is what makes its silence worth
   something. This bundle's linter is that scanner for the forms it knows.
2. **Run every rule's own query over a week of real data** and check each `$field` its alert text
   substitutes, on real rows, for a list or an empty value. This finds the field that is null on
   some records, which no static read can prove absent (`references/alert-text.md`).
3. **Read that every rule RUNS**, after a release and before reading its alerts: each rule's
   outcomes in `correlations_auditing` (`references/run-history.md`). The canary below reads only
   rules that fired, and a rule failing every scheduled run never does. This step joined the
   recipe later, after a platform upgrade left rules failing every scheduled run where no other
   step could see them.
4. **The production canary**, after a release: read the tenant's alerts for names showing
   INVALID_VALUE or NULL.

   ```
   dataset = alerts
   | filter alert_source = "CORRELATION"
   | filter alert_name contains "INVALID_VALUE" or alert_name contains "NULL"
   | comp count() as alerts, max(_time) as latest by alert_name
   | sort desc alerts
   ```

   Read the names rather than counting them: string comparison is case-insensitive, so a name
   that legitimately contains the word "null" comes back too.
5. **An editor paste-check of ONE rule per distinct construct**, not of every rule. Choose the
   rules so that every construct the pack uses appears at least once.

Two behaviours of the query API make a healthy query look broken -- one `ERR_000_GENERAL_ERROR`
that clears on a rerun, and a tenant cap on queries running at once -- and both belong to
whatever runs the pre-flights, not to the rule. Rerun once
before calling a query broken, and serialise pre-flights.

## When acceptance is slow

Three habits, from a release cycle where acceptance was slow (reported by the pack-building
session; moved here from the card at 0.11.0):

- **Change one thing per release when the acceptance check is slow** -- the editor, or half an
  hour waiting for an alert. One release that combined two untested changes got both wrong, and
  neither could be blamed on its own.
- **A claim that something "works" names its oracle**: it parsed, it installed, it opened in the
  editor without a marker, it ran on schedule, or it raised an alert. Two claims that rested on
  pre-flight alone had to be retracted.
- **Judge a rule's output shape across data volumes, never on one sample.** Two rules with
  identical code put one account in an alert or several, purely from how much data each saw.

## Adding a rule to this page

Only from a marker on a rule whose earlier stages show none: change one thing in a rule the
editor accepts, reopen it, and record the construct, the exact message and what was held
constant.
