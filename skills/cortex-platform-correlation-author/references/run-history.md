<!--
SPDX-FileCopyrightText: GoCortexIO
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Whether a rule RUNS, and how to read its run history

An alert proves a rule RAN AND MATCHED at least once. It says nothing about whether the rule still
runs: a rule that fired last month keeps its rows in `alerts` after it starts failing, and a rule
that fails on every run raises nothing, which reads exactly like a quiet estate. The platform
records the runs of every scheduled correlation in `dataset = correlations_auditing`, and that
record is the run-liveness instrument: the only reading that tells "runs and has not matched"
from "does not run". Whether it records a real-time rule is not known (below).

Labels, as everywhere in this bundle: OBSERVED means seen, here by the pack-building session on
its tenant; REASONED means argued, and is never presented as seen. This bundle has not read the
dataset itself.

## RUNS, then FIRED

Read whether a rule RUNS first, and whether it has FIRED only for a rule that runs. A FIRED read
over a rule that does not run is a zero from a path that could not have produced anything else.

| Reading | Proves | Does not prove |
| --- | --- | --- |
| The rule's latest outcome is `Completed` | The scheduled path ran its query to the end | That it matched anything, that the editor accepts it, or that its text renders |
| The rule's latest outcome is `Error` | The scheduled path failed; `failure_reason` says how, in the platform's words | Which part of the rule is at fault, or that the rule is at fault at all (below) |
| No outcome row for the rule, in a window that holds one of its scheduled runs | Nothing: it is off, not installed, or nothing is being scheduled | Anything. Absence is not a status |
| A row for the rule in `alerts` | The rule ran and matched at least once | That it runs now |
| No row for the rule in `alerts` | Nothing | That it runs, or that it is broken |
| A clean pre-flight, `start_xql_query` | The AD HOC path runs the query | That the SCHEDULED path does (below) |

Both halves are needed. `Completed` with no alert is a rule waiting for its condition; an alert
with no recent `Completed` is a rule that used to work.

**Informational output never reaches `alerts`.** OBSERVED by the pack-building session:
Informational correlations recorded `Completed` runs on schedule while not one Informational row
appeared in `alerts` anywhere on its tenant. The XQL documentation's list of datasets ("Datasets
and presets") says the same of the `alerts` dataset: INFO alerts are not included. So for an
Informational rule FIRED cannot be read at all, and the run read is the only liveness read there
is. What severity decides about cases is in `references/alert-field-mapping.md`.

## What the dataset records, as observed

OBSERVED by the pack-building session: the columns `name`, `rule_id`, `status`, `failure_reason`,
`severity`, `action`, `xql_search` and `_time`; in an export of the dataset also `query_start_time`,
`query_end_time`, `retry_attempts`, `rule_creation_time` and `rule_modification_time`. The
statuses `Initiated`, `Completed` and `Error`. `failure_reason` empty on a `Completed` run.

Read since on another pack, 2026-11-05 (OBSERVED): `schedule`, the rule's cron as text
(`Cron: 4,14,24,34,44,54 * * * *`); `time_frame`, its window (`2 hours`); `suppression_duration`;
`suppression_status`, which is the rule's SETTING -- `Enabled` on every row of every rule over seven
days -- and not a flag saying a run was muted; and `timezone`. Reading notes:

- `query_start_time` and `query_end_time` are DATE columns: filter them through `to_epoch()`.
- A run's window ends at its scheduled minute, and `query_end_time` sits on it; the `_time` of the
  `Initiated` and `Completed` rows trails it by minutes. Read a rule's cadence from
  `query_end_time`, never from `_time`.
- `timezone` is a reserved word in XQL: mind it in any query that names that column.
- A pack upgrade CARRIES a changed `crontab` and `search_window` onto the live rule: after an
  upgrade that changed only those, every rule's rows held its new `schedule` and `time_frame`, and
  its query slots fell exactly 10 minutes apart on its own minute (PaloAltoNGFW 1.0.1 to 1.0.2).
  Audit a schedule change there, not in the pack.
- A run applies the definition in force at its SCHEDULED minute: runs that started after an
  install still applied the old suppression duration, and `suppression_duration` changed at the
  first run scheduled after the modification.

Whether an upgrade also carries `is_enabled` is not established: in one observation, a release
that shipped it false did not switch off a rule already live, and whether a release or an operator
had enabled that rule is not recorded (the card, "A rule that ships disabled says so").

The read, built from the two reads the pack-building session ran:

```
dataset = correlations_auditing
| comp count() as runs, max(_time) as latest by name, status
| sort asc name
```

Group by `status` rather than filtering on it until you have seen what it stores: whether the
column stores the label a `comp` displays is not known, and a `filter status = "Error"` that
matches nothing would read as a clean estate. Compare a filter's count with the grouped count
before trusting the filter.

Read over a CLOSED window (`references/provenance.md`) wide enough to hold at least one scheduled
run of the slowest rule read. A weekly rule has no row in a one-day window, and no row is not a
pass.

NOT KNOWN, so do not build on any of it until it is read off a row:

- whether `Initiated` and the outcome are two rows of one run, and what joins them. Read outcomes
  only, `Completed` and `Error`, until this is known;
- which moment `_time` records, beyond trailing the scheduled minute (above): the start or the
  finish;
- whether `name` is the rule's `name:` verbatim, any suffix included. Check one row before joining
  a list of rule names to it: a wrong join key reads exactly like a rule that never ran;
- whether `rule_id`, the tenant's own number for the rule, survives a pack upgrade. It is not
  `global_rule_id` and cannot be derived from it;
- whether `correlations_auditing` records a `REAL_TIME` rule's runs at all. Every reading on this
  page is of scheduled runs, and a real-time rule has no schedule to read against: until a row
  for one is seen, its liveness is not read here (`references/archetypes.md`, "A mirror re-raises
  each vendor alert, and runs in REAL TIME").

## An `Error` row is a retry, not a run

OBSERVED in an export of the dataset by the pack-building session: an erroring rule's rows carried
one query window, the same `query_start_time` and `query_end_time` on every row (two windows at
most), while `retry_attempts` climbed, and every stuck window ended in the hours around the
platform change described below. Every erroring rule logged rows at the same rate whatever its
cron. REASONED from that export: an `Error` row is a RETRY of one window the scheduler cannot get
past, not a fresh scheduled run. What follows from it:

- A count of `Error` rows counts retries. It is not a count of failed runs, and it arrives at the
  retry rate whatever the rule's schedule.
- `retry_attempts`, and whether the window moves from row to row, say whether a rule is stuck on
  one window or failing fresh ones.
- To prove a failing query runs AD HOC, run it over the stuck window itself, from the row's
  `query_start_time` to its `query_end_time`. A run over a current window does not test the window
  the scheduler is retrying.
- What the scheduler does with the windows after a stuck one, once it clears, is not known.

## The two reasons observed, and the two causes of the first

OBSERVED by the pack-building session, in `failure_reason`:

- **A reason ending "references at least one field that no longer exists".** It has two known
  causes, and they call for opposite responses:
  - A rule naming a field its query does not emit, in `suppression_fields`,
    `user_defined_category` or `alert_fields` (`references/suppression.md`, "A
    suppression field the query does not emit stops the rule dead"). One rule, failing from its
    first run, and the linter names it.
  - A platform change. After a platform upgrade the scheduled `datamodel` rules on one tenant
    began recording it together, rules unchanged for weeks included, while the rules reading a
    raw `dataset =` kept completing, and a failing query copied out of its row ran clean ad hoc.
    The window that ad hoc run covered was not recorded, so it is not shown to have been the
    window the scheduler was retrying. Nor does that population say which of two things the
    change broke -- the scheduled `datamodel` path, or configuration keys that name an `xdm.*`
    path -- because every failing rule did both and no completing rule did either (REASONED,
    from the pack-building session's rule files).
- **"A server error occurred while generating the alert".** On a few rules, which alternated
  between it and the first reason over the same windows. Its cause is not established. It fails
  after the query, at alert generation, which reads `alert_fields` (REASONED).

Tell the causes apart before editing any rule: did this rule ever record `Completed`, did other
rules start failing in the same hour, and does the linter pass it. A rule that completed before,
failing in the same hour as rules nobody changed, is the platform's until shown otherwise.
Rewriting suppression keys across an estate for a platform fault is the mistake this section
exists to prevent, and a content workaround for a platform regression is wrong on the day the
platform is fixed.

## Watching the run history with a correlation

Whether to build one, and in which pack, is the pack's decision, and this bundle ships none. If one
is built, the readings above shape it. None of this has been pre-flighted, installed or opened in
the editor:

- **Read `dataset = correlations_auditing` raw.** A watch going through `datamodel` would share the
  failure it watches, and a raw dataset is permitted (the card, "Writing the rule").
- **Low or above.** Informational output never reaches `alerts`, so an Informational watch raises
  nothing anyone reads. Name the reader: the person who acts on it runs the platform, and is not
  the queue.
- **The finding is categorical: a rule whose latest outcome is `Error`.** A floor of consecutive
  failures is a number on a sliding scale (`references/thresholds-and-numbers.md`), a daily or
  weekly rule cannot show two runs inside the windows the ceilings allow, and a count of `Error`
  rows counts retries.
- **Key on the monitored rule and the window it is stuck on**, its `rule_id` with
  `query_start_time`, so one stuck window raises one alert rather than one per retry. Never group
  or key on `failure_reason`: a `Completed` row carries none, and a null is a group
  (`references/suppression.md`, "Null is a group, not a skip"). Carry it with `values()`.
- **The mapping law's declaration still applies**: the rule maps something, although this dataset fills no
  grouping artifact this bundle knows (`references/alert-field-mapping.md`).
- **It is a canary, never the liveness control.** It cannot report its own failure, a scheduler
  that runs nothing (no rows, so no group), or a rule with no rows at all; and its alert goes
  through the alert generation one of the observed reasons is a failure of. The run read above
  stays the control.

## Who reads it, and when

This page says what proves a rule runs. When to read it -- after an upload, after a platform
upgrade -- and what an `Error` does to a release belong to the caller's release process, as every
verification after a rule ships does.
