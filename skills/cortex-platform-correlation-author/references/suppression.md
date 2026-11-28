<!--
SPDX-FileCopyrightText: GoCortexIO
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# How a suppression key is chosen, and how it goes wrong

The single largest body of correlation knowledge in this project, and the one with the most ways to be quietly wrong. A key that is too coarse mutes a whole class; one narrower than its own group merges findings that are not duplicates; one the query never emits stops the rule running at all.

## A suppression key names the ENTITY, and arity is not the safety property

Whether the field EXISTS in the output is a separate rule ("A suppression field the query does not
emit stops the rule dead", below). This is about whether it is the RIGHT field,
and it is a separate defect with a separate failure.

The fields are a TUPLE. Rows sharing that tuple of VALUES are suppressed for the duration, so
**fewer fields is a COARSER key and mutes MORE.** The instinct is to suppress on the noisy field.
That is exactly backwards: the noisy field is the one guaranteeing collapse.

The worked case. An IDS rule keyed on the signature name alone, for six hours: the FIRST alert for
a signature mutes that signature from EVERY source against EVERY destination. A second, unrelated
source exploiting the same weakness against a different target in that window produces no alert at
all. The rule reads as working and is blind.

**The entity law: the key must name the ENTITY the alert is about, at the granularity a responder would
want a second alert for.** Not "more than one field". A tuple of four classes (event type,
protocol, port, severity) is a class mute wearing four hats, and a single per-event id is a correct
de-duplicator. Counting fields cannot tell those apart; asking what the key NAMES can.

### The tuple, per archetype

Substitute the field the pack's own model actually populates. Use ONE member of an identity family
(`username` or `upn` or `identifier`), never all three: they are 1:1 and add no specificity.

| Archetype | Tuple | What each field stops collapsing |
| --- | --- | --- |
| Authentication and access | actor, source address, target host, outcome | Without the actor, a second ACCOUNT from a shared jump host or NAT egress is muted. Without the source, the same account from a NEW address is muted, and that is the alert you actually want. Without the target, the same actor reaching a SECOND device is muted, so lateral movement presents as one alert. Without the outcome, a failure and the success that follows share the key, so the failure alerts and the success is silent. |
| Network flow and firewall policy | source, target, and the VERDICT | Never the whole five-tuple: a per-connection key suppresses nothing, because the ephemeral port makes every row unique. Port and protocol are classes; they belong in the key only where the rule is ABOUT the service. |
| IDS/IPS and signature | signature, source, target, disposition | The disposition BELONGS in the key. A blocked and an allowed instance of the same signature are different findings, and collapsing them hides the one that got through. |
| Device and control-plane | appliance, event identity | The appliance alone reports one problem per device: an appliance failing a signature update and then a firmware update is two findings, one alert. |
| Configuration and administrative change | object changed, actor | Two independent dimensions. Key on the object alone and a second person changing it is silent; key on the actor alone and everything else they touch is silent. |
| Informational and timeline | the per-event id; on a polled snapshot, the object id with its version or modification time where the model emits one; where the source has no per-event id, the tuple of the archetype the event belongs to, with the provenance naming what that tuple collapses | Each event is its own finding, so all the key has to stop is the same event arriving twice: on a scheduled rule the search window re-reads it on every run it overlaps, and on any rule a collector can send it again. A per-event id removes exactly those copies, for the duration, and nothing else; a copy arriving after the mute lapses alerts again, which is what the duration floor below is for. Keying on the PERSON lets their first event mute every later one for the whole duration: one person's session on appliance A mutes their session on appliance B, and a rule that says every event is reported reports one per person per duration. That is what suppression does to the rows, so it holds wherever the alert goes afterwards. On an event stream a key on the object alone fails the same way for a second person. Without a per-event id "every event" cannot be promised, because a tuple reports one per tuple per duration. An informational rule that aggregates follows the Aggregate row. |
| Aggregate (`comp`) | a SUBSET of the `by` list, entity first, plus an entity the rule expands after the comp | The tuple cannot name anything the query does not emit: after a `comp` that is its `by` list and whatever is computed after it, such as one entity of concern expanded out of an aggregate, which is a key, and the right one once alerts are per entity. If the rule COUNTS a dimension, the count is inside the aggregate and cannot also be a key: a rule counting targets keys on actor and source, one counting sources keys on actor and target. The ITEM of concern is not the count: put it in the key, as a column that is empty or a fixed value when there is none, never as one that falls back to the full set. A rollup that counts EVERY entity it reads -- "47 devices affected" rather than "device X" -- has none left, and that case is below under "A rollup with no entity to key on". |

No row here rests on case grouping. A Low correlation issue is not grouped into a case, as
documented and as a live test observed, and an Informational one is inferred not to be
(`references/alert-field-mapping.md`, "Severity decides whether there is a case to group into"),
so a key chosen for what grouping would do with the alert may be chosen for nothing. Each row is
argued from what suppression removes, which holds at every severity.

**Which row, when a rule fits two.** The row follows what the rule PROMISES to report, never its
severity and never the kind of event alone. A rule whose provenance promises every event -- a
timeline rule at any severity, one raised to Low so its alert is seen included -- takes the
Informational and timeline row and its per-event id, even when its events are sign-ins or
changes. The event's own archetype supplies the tuple only where the source carries no per-event
id, as that row says. The Authentication row, like every event row, is for a rule where a repeat
of the same tuple IS the same finding. A rule that promises one report per entity reaches it with
a `comp`, and the Aggregate row then governs. Keying a per-record rule on its event archetype's
tuple while a per-event id exists is neither: it aggregates through the mute rather than the
query, over the suppression duration rather than the search window, and silently drops whatever
the tuple leaves out -- a second sign-in from the same address, the same person into a second
account. Volume is not a reason to move: a per-record rule that is too loud aggregates, under the
Aggregate row, or stops being a correlation, and it never gets a person key. A rule that moves
from one promise to the other changes its key and its provenance in the same edit. Whether a rule
should promise every event at all is answered in `references/archetypes.md`, "Per record, or
aggregated": a selection that names only a kind (`INFO-CORR-CLASS-ONLY`), whose records need no
follow-up of their own, fails that test, and the remedy is aggregation, not a coarser key.

Two consequences of the alert's own shape belong to every row:

- **Once alerts are per entity, the key carries the entity.** A rule that raises one alert per
  account of concern and keys on the address alone mutes the second account from that address
  behind the first (REASONED; not yet watched happen). See `references/archetypes.md`, "Shape
  the alert for the automation that consumes it".
- **An address in the key is BOTH families**, where the dataset's model can fill the IPv6 field.
  A key on `xdm.source.ipv4` alone gives every IPv6 source the same empty value, so the first
  IPv6 alert mutes every other IPv6 source for the duration (REASONED;
  `INFO-CORR-BOTH-IP-FAMILIES`). Key on both fields, or on one text column built from both.

### The single-field exception, stated so it cannot be copied wrong

A single field is legitimate ONLY where it identifies the SUBJECT of the finding uniquely.

**The test is not "is it a UUID". It is "does this value name one thing, and does the same value
come back".** The same field name does not mean the same thing on every source, and this is where
it gets copied wrong:

- **A per-event id.** Unique per record, so suppression acts as a de-duplicator, and that is all
  it does: it mutes copies of one record -- the re-scans a search window longer than the cron
  period produces on a scheduled rule, and a copy the collector sends again on any rule. Correct
  where the rule is MEANT to alert once per record. Where repeats of one finding arrive as NEW
  records -- an attack that keeps going -- a per-record key mutes none of them. Whether that is
  wrong is the entity law's question, whether those records are one finding or several; where they are one,
  the fix is a `comp` that groups to the thing a responder answers once.
- **An OBJECT id on a polled snapshot.** Here suppression on the single id is not merely safe, it
  is REQUIRED: the collector re-emits the same object every interval, so without it the rule
  alerts once per poll forever. Know what it then reports: a posture rule keyed on the object's id
  for 24 hours raises the same object again on the first run after each lapse, for as long as the
  condition holds. That is a standing-condition report, which can be the intent -- a reminder of a
  misconfiguration nobody has fixed -- or a report nobody reads. Declare the intent with the
  provenance field `Shape: POSTURE`, or gate the rule on the object's age or on a transition
  (`references/archetypes.md`, "A snapshot rule with no gate is a standing-condition report";
  `INFO-CORR-STANDING-CONDITION`).
- **An id unique only WITHIN a parent.** A secret name inside a context, a key name inside a
  workspace, a file name inside a directory. The value names one thing in its parent and comes
  back from a DIFFERENT object in the next one, so a single-field key mutes the second object as a
  duplicate of the first. This shipped once: a modelling rule built `xdm.event.id` from a
  `coalesce()` of a secret's name and its id, the rule keyed on it alone, and a second context
  holding a secret of the same name was silent for the duration. Key on the parent and the name
  together.
- **A log TYPE id.** The same field NAME, shared by every record of that kind. Catastrophic.

**A `coalesce()` is only as unique as its weakest operand.** It returns the first operand that is
set, so the field holds each operand's value on some records: a name first and an id second is a
name wherever a name is present. It also names ONE object by TWO values when its records differ
in which operand is set, which splits one finding into two groups. The linter reads this in the
QUERY: an alias built by `coalesce()` with any operand that is not identifier-shaped, a literal
default included, is not a unique identifier, and the narrower-key exemption no longer accepts
it. It cannot see a `coalesce()` inside the MODELLING rule, which is the next paragraph's reason.

So `xdm.event.id` is correct on one source and ruinous on another. **Read the modelling rule to see
what the field is assigned FROM before trusting it**, and write in a comment on the query which of
these it is, what it is assigned from, and across what it is unique: the whole tenant, or only
inside a parent. A comment that names the assignment and stops there is not the check; the shipped
instance above carried one that quoted the assignment correctly and still called the value the
object's identity. The audit asks for that comment rather than guessing, because no shape test on
a field name can settle it.

### Null is a group, not a skip

In a `comp`, a null by-key VALUE is a valid group. Adding an unguarded field to the tuple therefore
creates one estate-wide NULL bucket, which reintroduces the coarse-key failure the fix was for: put
the source address in the key and the first console login, which has none, mutes every other record
missing that field for the whole duration.

Guard it, and choose the guard by intent. Filter when a null entity is not a finding:

```
| filter xdm.source.user.username != null and xdm.source.user.username != ""
```

Coalesce when the null rows ARE the finding and must not be dropped:

```
| alter actor = coalesce(xdm.source.user.username, "UNATTRIBUTED")
```

### A key that cannot match twice

A key can fail the other way from the entity law. A field whose value changes while the finding does not
makes every run present a new key, so suppression never engages and the rule alerts on every run
while reading as throttled. Volatile means: the value for one ongoing finding can change between
runs with no new evidence.

- **A window aggregate** -- `count()`, `count_distinct()`, `sum()`, `avg()`, `min()`, `values()`,
  and `max()` over anything but time. It changes when a record LEAVES the search window as well as
  when one arrives, so a key on a `values()` array re-alerts on departure too: a set that loses its
  oldest member is a new key, with no new evidence behind it.
- **The clock** -- anything built on `current_time()`.
- **Free text** -- a description, message or summary the model writes. It is as stable as what
  the model puts in it, so read the modelling rule: a per-class signature string IS the
  signature and belongs in a key, and text carrying a rolling count never matches twice. A raw
  evidence blob carried through the rule is never a key at all (`references/alert-field-mapping.md`,
  "The entity of concern").

**What advances only on new evidence is not volatile.** `max(_time)` over a sliding window, and
`latest()` or `last()` of a field set on every record: the newest record leaves the window last, so
the value moves only when something new arrives. That is the right tool when a NEW occurrence must
alert although the entity already has. Where a field is null on some records, an aggregate need not
describe the record you think: `earliest(x)` returns the earliest NON-NULL `x` (OBSERVED by the
pack-building session on a lab dataset, where a derived column set only on the newer records came
back from `earliest()` set), so two `earliest()` calls in one `comp` can describe two different
records. That `latest()` skips nulls the same way is REASONED and untested. An entity expanded out
of an aggregate with `arrayexpand` is not volatile either: each row holds one member, and a member
leaving the window removes its row rather than changing its key.

**A banded measure is a window aggregate, coarsened.** It is the right key when a level matters: a
worsening that crosses a band alerts, and jitter inside one does not. It still moves when records
leave the window, so a band can drop as well as rise with no new evidence, and the linter notes it
like any window aggregate until the one statement below says it moves on purpose.

The linter notes a volatile key (`INFO-CORR-VOLATILE-KEY`). It stays silent where the mute cannot
span runs, a duration shorter than the gap between firings, and for free text where the caller's
facts show the model only ever writes constants into it. One statement clears it: a comment line,
or one labelled provenance field, that is about suppression, names the field or a name it is built
from, and, for a window or clock key, says the key moves. If a window aggregate is in the key ON
PURPOSE -- a new country or a wider scope set must raise again -- say so, and say what happens
when a member leaves the window, because the same key re-alerts then too.

### Duration follows the key's specificity

A number here is CHOSEN, not measured, so the rule must say so, and it goes in the PROVENANCE block.

- **Full tuple, nothing else in the estate shares it**: 24 hours. A daily re-alert on an unresolved
  finding is the intended reminder.
- **Tuple short one dimension because the rule COUNTS it**: never longer than `search_window`.
- **Tuple short one dimension because the feed does not carry it**: 6 hours, and name the missing
  dimension in the rule.
- **Unique subject id**: any duration; the key is maximally specific.

**A duration is chosen FOR a key, so a changed key re-opens it.** Re-pick the row above whenever
the key changes, and never carry the old number across. A per-event id tolerates any duration
because every event has its own key, so the mute only ever removes copies of one record. Re-key
the same rule into a rollup of an entity and the old duration now mutes every later, separate
finding for that entity. The case, reported by the pack-building session: a timeline rule keyed
on `xdm.event.id` for 24 hours was turned into a per-actor rollup. Left at 24 hours, it would have
reported an actor's first run of changes and muted every later run by that actor for a day. The
rollup counts what it folds, so it takes the counting row: never longer than `search_window`.
What caps it is that row, not the floor below. The floor is a lower bound, and 24 hours clears it.

**A release that narrows a rule can re-raise recently muted keys, once.** OBSERVED by the
pack-building session, 2026-11-01: a version change kept the `global_rule_id` and a 24 hour key,
and narrowed the query with an added filter. Keys whose alert time -- their last matched record --
the new query moved 8 to 31 minutes EARLIER alerted again, 44 to 49 minutes after their previous
alert; keys whose alert time did not move, or moved by under a minute, stayed muted, and the next
round raised no repeat. Expect that burst at a release that narrows a rule: it is not a suppression
defect, and re-keying to suppress it is not the remedy. REASONED: suppression compares alert
times, so a key whose new alert time falls before its muting alert's is outside the mute. One
model that fits both this and the creation-time reading below is a mute running from the muting
alert's time to its creation plus the duration (INFERRED); whether the two are one mechanism is
NOT KNOWN, and nothing here or in the linter rests on that model.

**On a scheduled rule the floor is `max(cron period, search_window)`, not the cron alone.** A
duration shorter than the search window re-alerts off events still inside the window. A duration
equal to the cron period puts the next run exactly on the edge of its own mute as the linter models
it, from the cron firing; by the observed run timings below it usually starts inside the mute. On
either reading, go to the next clean multiple above. That edge is a hazard for a run whose window
still holds the records behind the mute; a counting rollup at a duration EQUAL to `search_window`
is a different case, read below.

**A real-time rule has neither operand.** It has no cron and no search window, so this floor does
not apply and `INFO-CORR-REALERT` does not run. On a real-time mirror keyed on a per-event id, the
mute de-duplicates copies of one record that the collector sends again (REASONED). The duration is
how long such a copy stays muted, up to the documented maximum of one day. See
`references/archetypes.md`, "A mirror re-raises each vendor alert, and runs in REAL TIME".

The floor is a statement about overlap. Every run whose window still holds a finding's records
raises it again once the mute has lapsed, so with a 2 hour window on a 10 minute schedule a 1 hour
mute lets the same record alert twice. The linter computes this from `search_window`, the exact
firing times of the `crontab` and `suppression_duration` (`INFO-CORR-REALERT`), and stays quiet in
two cases: the inert rollup below, whose re-report is the intent, and a rule whose age filter
retires the subject before the mute lapses, such as a first-seen age under three hours against a
24 hour mute. Overlap itself is never the defect: it is what turns a threshold into a sliding
window, and a window matched to the schedule misses a burst that straddles a run boundary.

An age filter written `<=` in a coarse unit retires its subject one unit later than it reads.
`timestamp_diff` TRUNCATES -- 2 hours 28 minutes in `"HOUR"` is 2 (OBSERVED by the pack-building
session, 2026-11-08) -- so `timestamp_diff(current_time(), t, "HOUR") <= 6` keeps a subject until
just under 7 hours, and the linter reads it so. The `subtract(to_epoch(...), to_epoch(...))` form
is exact to its own unit.

**The age gate is also the one exception to a mute equal to the window**, the owner's ruling
below. A rule whose window must exceed a day keeps a 24 hour mute, the most a mute can be relied on
to reach (next paragraph), when an age gate retires each subject inside that mute: each subject is
then one finding, and the rule alerts once per later subject. The owner kept that shape on
2026-11-06, for a 48 hour second-host rule with a 6 hour age gate.

**Above a day, the mute is not the lever.** A `suppression_duration` of 24 hours installs; 168
hours was refused with 101704 on the pack-building session's own tenants and is reported to
install elsewhere; nothing between has been tried. Treat 24 hours as the most a mute can be
relied on to reach. For a window longer than a day the remedy is the window or the schedule: a
window of at most 24 hours on a sub-daily schedule, with the mute at least the window. A daily
question on a daily schedule collides by construction: the window must exceed the cron period,
which puts it above 24 hours, and the floor then asks for a mute above that. Ask a daily question
on a sub-daily schedule.

**THAT FLOOR AND THE COUNTING CEILING MEET AT ONE VALUE, and for a counting rollup that value is
the rule.** For a tuple short one dimension because the rule counts it, the ceiling above is
`search_window`; where the window exceeds the cron the floor is also `search_window`, so the one
value both allow is exactly the window. A duration EQUAL to `search_window` is compliant for a
rollup that counts what it folds, when the cron period divides the window evenly: the edge clause
above does not reach it, because no run reports the same evidence twice. **The owner ruled on
2026-11-06 that a counting rule's mute equals its search window**, because repeat counts are what
drive attention; until then this page offered it as a reading that had not been ruled on. The one
exception is the age-gated rule above. `INFO-CORR-REALERT` asks for a duration of at least
`search_window` and is silent at equal, and `INFO-CORR-MUTE-OVER-WINDOW` notes a counting rollup
whose duration is LONGER than its window, and is silent at equal too.

**What the ruling costs: about one cron period of evidence, on half to most repeats.** This page
used to say a run then lands exactly where the mute lapses, so it cannot report that evidence
twice. The second half holds and the first does not (CORRECTED from the pack-building session's
reading of one lab tenant's run history and issues, 2026-11-05). A run's window ends at its cron
minute, but the runs started 4.4 to 16.2 minutes late, and each issue landed 1 to 10 seconds after
its run completed, so an alert was created 9 to 12 minutes after its window ended (OBSERVED). The
mute counts from that creation (REASONED: counted from the record's event time, two keys would have
re-alerted, and did not; the producing run's start, a few minutes earlier, is not excluded). So
with the mute equal to the window, the run one window later usually starts inside the mute, the
next unmuted run's window begins one cron period later, and the stretch just after the alerted
window falls in no alert: on half to most repeats, depending on whether the mute is tested at a
run's completion or its start, about one cron period of evidence is lost, and nothing is counted
twice (REASONED from a replay of the observed delays; each qualifying record was counted once,
OBSERVED). Whether a record stamped on the boundary instant falls in both windows is not recorded.
The linter models the mute from the cron firing, and that model is unchanged: what to do about the
lost stretch is the owner's, and is deferred.

None of this reaches a rollup with NO entity left to key on, where the resolution is a different
one: such a rollup does not want suppression at all, and its duration is chosen to NEUTRALISE the
key rather than to pace it. See below.

### A rollup with no entity to key on

A summary rule counts entities instead of naming them. "47 devices affected" is the finding; which
device is a drilldown. So a rollup that counts every entity dimension it reads has nothing left
that names a thing, and the Aggregate rule above -- key on what you do not count -- leaves it with
a key of pure classes. That is the shape the entity law refuses, and the refusal was correct in general
and wrong for this shape.

THE KEY IS INERT WHEN BOTH OF THESE HOLD, and only when both do:

- **The key equals the FINAL comp's `by` list**, field for field. Every group the rule emits is
  therefore distinguishable in the key, so a collapse can only remove a true duplicate of a group
  already reported. A key NARROWER than its group merges two different groups -- the same finding
  on two platforms -- and reports whichever the run emitted first.
- **`suppression_duration` is strictly SHORTER than the cron period.** The mute has then always
  lapsed before the next run begins, so it cannot silence a scheduled alert; all it can do is
  collapse duplicates inside one run, which is what is wanted. One hour against a six-hourly
  schedule is the shape that has been verified on a tenant.

Either alone leaves the hazard intact, which is why the check tests them together. A short duration
does not save a key narrower than its group, because the merge happens inside a single run. A
matching key does not save a long duration, because the class mute then spans runs.

Say both facts in a comment on the query, including that changing the cron without revisiting the
duration is what would make the key start suppressing real findings. The lint exempts this shape
automatically, but the next author reading the rule has no way to re-derive the reasoning from the
fields alone.

### When suppression should be OFF

Sort the key. If ZERO fields are entities and every one is a class, method, protocol, port, severity
or event type, no tuple is defensible at any arity: fix the query, or -- IF THE PLATFORM WILL
TAKE IT -- set `suppression_enabled: false` with `suppression_fields: []`. A consuming pack
reports that `suppression_enabled: false` FAILS the whole pack install with an opaque 101704,
bisected one variable at a time: disabled with empty fields failed, disabled with populated fields
failed, enabled with populated fields succeeded, so the boolean is the variable and the empty list
is not the cause. Neither `spellbook validate` nor a release gate sees it. Three merged upstream
correlations ship `suppression_enabled: false` with null fields, a form the bisect is not recorded
as trying; that is a datum beside the report, not a tenant reading. Treat this remedy as
unavailable until you have confirmed otherwise on your own tenant, and read the rollup section
below first, which is the case that usually sends an author here. Do NOT turn suppression off on a rule whose key has real
cardinality, which converts a suppression problem into a flood. And never use `is_enabled: false`
as a substitute for either: **disabling is not a REPAIR.** A rule turned off to dodge a suppression
problem still has the suppression problem, and now nothing is measuring it. That is a different
thing from a DECLARED ship state, which the card's law "a rule that ships disabled says so in two
places" governs and which is legitimate; the line is whether the rule is off because somebody
decided it should be, or because something was wrong with it and got hidden instead of fixed.

### The key's form: the list the tenant exports, or one `|`-joined string

A tenant export writes `suppression_fields` as a list, and a rule carries it in that form. The
merged upstream correlations write ONE string joined with `|`
(`xdm.source.user.username|xdm.source.host.hostname`). The linter reads the two forms alike and
refuses neither. Two STRING shapes are warned, because a string is where the two readings can
part, and so is a value that is neither form:

- `WARN-CORR-SUPPRESSION-COMMA`: a string that separates its fields with commas. Whether the
  platform splits on a comma is not established, and if it does not, the key is one field name the
  query never emits. This linter splits on both, so without the warning every other check would
  read the form as clean. The fix is the `|` form or the list.
- `WARN-CORR-SUPPRESSION-OFF-FIELDS`: a string, an empty one included, beside a
  `suppression_enabled` that is false or absent. A key on a rule that does not suppress reads as
  one that does. The fix is the empty list above, or `suppression_enabled: true` if the key was
  meant to apply. A list beside suppression that is off is the export's own form and is not
  warned.
- `WARN-CORR-SUPPRESSION-NOT-A-KEY`: a number, a boolean or a mapping, with suppression on or
  off. It names no field, so every other check reads the rule as having no key and would say
  nothing; what the platform does with it is not established. The fix is the list of fields the
  key should hold, or the empty list with suppression off.

### The check

`scripts/lint_correlation.py` refuses a key that names no entity at all, refuses a single field
that is not an identifier, and asks for a justifying comment on a single field that is. It resolves
a `comp` alias back through its `alter` before judging it, so `actor` built from a username reads as
the entity it is, and refuses a key the query does not emit in its FINAL row, a key a later `comp`
drops included. Beside those refusals it notes a key that cannot match twice, a mute that lapses
while a finding's records are still in the window, a counting rollup's mute that outlasts the
window, and an address keyed on one family. It cannot see CARDINALITY: a field that is
entity-shaped but holds one value on this estate still collapses, and only reading the data finds
that.

Its vocabulary is `xdm.*` names, so where nothing models a dataset the rule reads RAW, the entity law
cannot be evaluated and says so in a notice, never a pass. A `datamodel` read of a dataset the
caller's map lacks is a different case: the platform models it, so the `xdm.*` names are real, and
the entity law judges the key by entity shape as on any modelled dataset (0.11.0; before it, every such rule
drew a notice saying its `xdm.*` name could only have come from an `| alter`, which was false).
What the platform's model fills is not in any repository, so a key on a path it never fills is
not caught there, and nor is a `datamodel` read of a dataset nothing models at all.

### The same fact wearing a different hat: `user_defined_category`

`alert_category: User Defined` means the category is taken from the field named in
`user_defined_category`, so that field carries a suppression field's requirement exactly: **the query must
RETURN it.** If it does not, the platform reports the field as invalid and the alert has no
category at all.

Two ways it goes missing, and the second is the one that hid:

- **A projection that omits it.** Same fact as suppression. A `comp` emits only its aggregate
  aliases and its `by` keys, so a field the rule merely FILTERS on is not there.
- **An `xdm.*` path no modelling rule ever assigns for the dataset being queried.** A bare
  `xdm.*` in a `| fields` clause returns what the data model set. It does not conjure a field
  the data model never set, and `xdm.alert.category` is not a field the platform populates for
  you. This is where nearly all of them sat.

**The feedback loop is what made this expensive, not the defect.** `spellbook validate` passed,
the audit passed, the release gate passed, the pack installed, and the correlation ran and
FIRED. The only evidence was a missing category on the alert record after deployment, where a
person had to notice it. It reached a live tenant, and a repository-wide sweep then found the
same defect in most of the shipped rules, several of them added the same afternoon by copying
the house pattern from a neighbouring rule. **A rule that runs and fires is not a rule that
works**, and reading a neighbour does not tell you which neighbour is right.

The audit now decides it mechanically, which is the only reason it will stay decided.

`severity: User Defined` reads its field the same way, from `user_defined_severity`, so that field
owes the same: the query must return it, and the linter refuses one it does not, as it refuses a
category field. What the platform does with a severity field it cannot read is not recorded.

**Returning the field is half of it: its VALUE must name a category the platform has.** A
correlation's category is a CLOSED enum. The platform API spec (correlations insert,
`alert_category`, as relayed by the pack-building session) lists exactly sixteen values:

```
OTHER, PERSISTENCE, EVASION, TAMPERING, FILE_TYPE_OBFUSCATION, PRIVILEGE_ESCALATION,
CREDENTIAL_ACCESS, LATERAL_MOVEMENT, EXECUTION, COLLECTION, EXFILTRATION, INFILTRATION, DROPPER,
FILE_PRIVILEGE_MANIPULATION, RECONNAISSANCE, DISCOVERY
```

A `user_defined_category` value renders as the category only when it names a member. The words
with spaces work ("Credential Access"); anything else renders "Other". CamelCase joined values --
`InitialAccess`, `CredentialAccess`, `CommandAndControl` -- render Other. The mapping below is
OBSERVED by the pack-building session on MicrosoftGraphSecurityAlerts 1.0.13 on its tenant:

| Vendor value | Mapped to | Rendered as |
| --- | --- | --- |
| `InitialAccess` | "Infiltration" | Infiltration |
| `DefenseEvasion` | "Evasion" | Evasion |
| `CredentialAccess` | "Credential Access" | Credential Access |
| `PrivilegeEscalation` | "Privilege Escalation" | Privilege Escalation (observed on 1.0.12) |
| `LateralMovement` | "Lateral Movement" | Lateral Movement |
| `Exfiltration`, `Execution`, `Persistence` | passed through | themselves |
| `CommandAndControl` | passed through | Other |

"Initial Access", "Command and Control", "Defense Evasion", "Malware", "Impact" and
"ResourceDevelopment" have no member, and render Other (OBSERVED for the first four, written with
spaces, on the same pack's 1.0.12; the last two by the same rule).

**The method: map in an `alter` before the projection.** Assign the member's words for each
vendor value that has a member under another name, and let every other value pass through: a
value with no member renders Other, and saying so in the provenance is the honest answer. The
tenant does show issues categorised "Command and Control", "Initial Access" and "Malware", but
they come from OTHER detection sources, not correlations, so the tenant is no proof the enum is
wider.

The linter can judge the value only where the file fixes it. Where an `alter` assigns the
category column a LITERAL that names no member, compared upper-cased with spaces as underscores,
it warns (`WARN-CORR-CATEGORY-OUTSIDE-ENUM`); only the spaced Title form is OBSERVED to render,
which the warning says. A value passed through from a vendor field cannot be judged from the file
and is silent, and a fixed `alert_category` is not checked: every shipped rule uses
`User Defined`.

### The third field the query owes something to: `alert_fields`

`suppression_fields` and `user_defined_category` are two of the keys that name a field from
outside the query. `alert_fields` is the third, and it is the one nothing has ever checked.

It maps the platform's own alert columns onto fields the query emits, and `mapping_strategy`
decides whether it is read at all. Under `AUTO` it is not: a block written there is inert, and
no stage anywhere says so.

When this was first written almost every shipped correlation was `AUTO` with an empty map, which
is why the mapping law began as a NOTICE: a gate that refuses every pack is a gate nobody runs. The
linter now refuses the DECLARATION half -- `AUTO`, or `CUSTOM` with an empty map --
which the file alone decides, and keeps what a declared map leaves out as a notice.

**`AUTO` is not merely undeclared. For several artifacts it is incapable.** Case grouping runs on
artifacts, and the auto-map reaches only some of them. It is IPv4-only throughout, and it carries
no DNS, causality or agent-id entry, so the Domain, Causality, AGENT_ID and IPv6 artifacts cannot
populate without a declaration. A rule that declares no IPv6 key fills no IP column for an IPv6
address, which the both-families notice now reports.

**Ask only for what the source carries.** Most of these sources are network appliances, APIs and
cloud services that will never emit a process SHA256 or an agent id, and a rule demanding one
would be unsatisfiable on the estate it governs. So the obligation is conditional: where the
dataset's own modelling rule can FILL a grouping-artifact path, emit it and map it; where it
assigns nothing there, or only pads the path with the empty string or null, there is nothing to
do. That conditionality is also what makes this a gate check rather than a paragraph: a
caller that builds packs supplies, per dataset, the paths its modelling rules assign and what each
can carry, and this bundle judges from those facts which paths can fill. Without the per-path
facts every assigned path is read as fillable.

**The Cmd artifact is all-or-nothing**, and its third column is not confirmed, so it is never
demanded and a partial map is flagged instead. `actor_process_image_name` is the likely third: it
landed on the issue beside the other two on one pack, so the key is recognised, and whether it
fills Initiated By has not been observed (`references/alert-field-mapping.md`, "The Cmd
artifact").

**And it claims nothing about grouping.** The platform's documentation is explicit that field
mapping does not guarantee grouping and that platform logic makes the final call. A rule that maps
every artefact it can and still does not group is not a defect.

The table, the full auto-map and the artifacts that cannot be reached are in
`references/alert-field-mapping.md`. The linter refuses the mapping law's declaration half
and reports the rest as notices.

### A suppression failure is usually not about suppression. Check the query MODE first.

Two rules were bisected to their suppression fields and the diagnosis was wrong. Both queried
`dataset = <x>_raw` in SEARCH mode AND suppressed on a raw column; removing them fixed the
install, and the conclusion drawn was "a suppression field must be an `xdm.*` field". It is not.
**Both variables changed in the same step**, so that step could not tell you which one mattered.

For a while this page named the other variable as the culprit, on the strength of a documented law
saying a correlation reading a raw dataset installs with 101704 whatever it suppresses on. **That
law has since been RETIRED** -- rules reading a raw dataset install and run on the tenant
-- so the acquittal it granted is withdrawn with it. **What caused those
two installs to fail is not established**, and the honest statement is that nobody knows: one
variable is unexplained and the other was never isolated. If it matters again, isolate them, and
read the lesson below first.

The corpus settles the part that matters, and it settles it WITHOUT the retired law. Of the
shipped correlations carrying suppression, one suppresses on `actor`, which is not an `xdm.*`
field at all but an alias the query creates with
`alter actor = coalesce(xdm.source.user.username, "UNATTRIBUTED")`. It installs and it runs. That
single rule refutes "a suppression field must be an `xdm.*` field" on its own, whatever was wrong
with the two CircleCIAPI rules. So the rule stands exactly as written, and no more: **the
field must be one the query EMITS**, an alias being as good as a path.

**The general lesson is about the bisect, not about suppression.** A step
that changes two things cannot tell you which one mattered, and it is most tempting to skip the
discipline precisely when both changes look related. If a bisect step alters the query mode AND a
field, split it. The wider half of the same lesson is what this section had to be rewritten for: a
bisect clears only the dimension it VARIES, so say which dimensions were held constant and are
therefore untested -- including the ones a probe inherited by being copied from the thing under
test.

## A suppression field the query does not emit stops the rule dead

The tenant reports it as "references field that no longer exists", which reads like a schema
change and is almost never one. The real cause is nearly always a `comp` with no `by` clause:
an aggregate collapses everything to one row and emits ONLY the aggregate aliases, so a field
consumed into `values()` is not in the output even though it is named right there in the query.
The reason is recorded in the rule's run history, and the same reason on many rules at once,
unchanged rules included, is a platform cause and not this one: tell the two apart there before
editing any rule (`references/run-history.md`).

Two rules shipped with this, both aggregating without grouping while suppressing on hostname.
Neither ran. Nothing failed at validate, at upload or at any audit; the rule simply never fired,
which is the worst way for a detection to be wrong because silence is what a working detection
looks like most of the time.

The fix is usually to add the `by` clause rather than to drop the suppression, because a
suppression field is a statement about what the alert is ABOUT. If the author keyed suppression
on the device, they meant one alert per device, and the missing `by` is the actual bug. Grouping
also tends to produce the better alert: it can name the device in the title instead of a count,
and it can be tracked and closed per device.

Where an aggregate really is intended, drop the suppression field instead: a single global row
has nothing to suppress on.

**Add the field to the EXISTING `by` list, and decide the risk by asking whether the rule filters
AFTER its comp.** Adding a key can only SPLIT groups, never merge them, so the question is never
"will the grouping change" in the abstract:

- **No filter after the comp**: adding the key is benign even if it does split. The worst case is
  more granular alerts, which is arguably more correct.
- **A filter on a count the comp produced**: a split can drop a group below that threshold and the
  rule stops firing while still looking healthy. Prove the field is constant FIRST, under the rule's
  OWN filter chain, not a rebuilt approximation of it. A constancy test proves only the population
  the window holds: for a key the actor controls, also run the synthetic replay in
  `references/thresholds-and-numbers.md`.

**This rule used to say "where the rule's own filter already pins the field to one value".** That
precondition was tested against twenty-eight real cases across seven packs and held in ZERO of them:
not one of those queries pinned the field with a filter. So the advice was unusable on the entire
population it addressed, and an author following it literally either gave up or applied it anyway
without the precondition. Of those twenty-eight, exactly one carried a post-comp threshold, which is
what turns an undecidable problem into a single careful check.

To test constancy under the rule's own conditions, take the rule's real query text, strip the
comment lines, cut at `| comp`, and append your own aggregation. Do not regex out the filters and
rebuild them: that silently truncated a value list spanning two lines at `in (` and answered for a
different population than the rule selects.

Note the bound, because the section above states the mirror image: adding a constant to a `by` list
that already has keys is safe, and grouping SOLELY on a constant still produces one useless row.

`scripts/lint_correlation.py` checks a rule for both fields, and a release gate importing it can
check a whole pack. Run one of them before every release.
