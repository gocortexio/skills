<!--
SPDX-FileCopyrightText: GoCortexIO
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Drain playbooks, and what one has to get right first time

A DRAIN is any playbook that repeatedly reads a slice of a population, judges each item and marks
it, on a schedule, until the population is empty. Triage, re-review, sweep, backfill: one shape.

Everything here was paid for on a live tenant. It is written as rules with the failure that earned
each one, because a drain that is wrong is wrong silently and reports success while it does nothing.

## The drain invariant

Every item a run reads must be marked before the run ends, on every branch: LAW P23. There are two
exceptions, the read itself was refused or its verdict has not yet SETTLED: a source it reads is
still behind, or the event is younger than the age its settle rule waits for, the time-based form
of a lag that a source's latest timestamp cannot show. The table below names both. Nothing else is
one.

A drain reads with an ordering and a ceiling -- oldest first, N per run, or newest first with a
per-run limit. The ordering is what makes successive runs walk forward instead of re-reading the
same items. It only walks forward if every item read LEAVES the population, and an item leaves only
by being marked, because the mark is what changes the field the read filters on: the status, the
assignee, or a marker line the selection excludes.

Every filter of the selection runs BEFORE its `sort | limit`, a title or product filter included.
A filter applied after the limit makes the per-run places count the wrong population: items of
other kinds take them, and the kind the filter keeps gets whatever is left. A review found exactly
that in one pack's selection query, a kind filter after the limit, and its next release moved the
filter ahead of the sort. With the filter in place, a run restricted to ONE kind gives that kind its
own N places, which reaches its older items with no code change. Two limits on that. It is
legitimate only where the kind is a detection name the vendor fixes, never a title the customer
writes: the standing rule against keying model, correlation or triage logic on customer-authored
content applies to a selection for the same reason, since a title the customer writes differs per
tenant. And it reaches older items only while that kind's stuck set is smaller than N; once its
kept items fill the N places it stalls as before, and the fix is the settle-then-mark rule below,
within the capacity that rule states.

An item read and not marked is read again next run, and the run after, for ever. Oldest first, it
sits at the front of the ordering by construction, so the stuck set is served FIRST every time and
grows until the slice is entirely stuck items. Newest first, it holds one of the newest N places
every run, and the items behind it age out of the lookback without ever being reviewed. Either way
the drain stops moving while every run still reports success.

Observed: a condition routed its unjudgeable items to their own marking task and then jumped past
the stage that marked items held by an override. Both kinds occurred in one slice. Twenty of a
hundred and fifty were read, judged and never marked.

Observed, newest first: a review that wrote nothing on a KEEP verdict re-selected the same newest
issues on every run while older issues aged out unreviewed, which refuted its authors' expectation
that new issues would rotate through. A DRY run is the same case by construction: it writes
nothing, so on a drain it pins the selection to the same N items for ever (REASONED).

For every terminal path, ask what marks the items on it. If the answer is nothing, the path is a
leak. `lint_playbook.py` cannot see this: it is a dataflow property, not a graph property, and the
graph was perfectly connected.

Two records make a drain that alters issues answerable afterwards, and both are REASONED rather
than observed. The marker it writes must be SEARCHABLE, a fixed token in the text, because it is
the only undo path: without it nobody can find what to revert. And every run records a line of its
own when nothing qualified, so "the backlog has drained" is something a reader can see rather than
infer from silence. LAW P20's configuration record is the third, and the one that is a law.

### A verdict that changes nothing still marks, once it has settled

A review that writes only when it CHANGES an item -- "no marker unless changed" -- breaks the
invariant on every KEEP: the kept item is read, left unmarked and selected again. The two rules are
reconciled like this. Once an item's decision has SETTLED (the next subsection says when), write
one line that changes nothing else, "reviewed and left at <severity>", which takes it out of the
selection. An item whose decision has NOT settled stays selectable and unmarked, or, where the
owner accepts the gap, is decided at once with the gap recorded (the next subsection). On one pack
the release that did this marked every settled item on its first live run, and the next selection
was empty (OBSERVED on one lab tenant, 2026-11-08). A description-only write left the issue's
severities, status and star alone there; see [platform-issue-context.md](platform-issue-context.md).

### The invariant has two cases, and they need opposite handling

"Every item read is marked" needs two exceptions, and getting either one backwards is how a drain
blocks for ever or freezes a wrong answer:

| why the run cannot judge | persists? | correct handling |
|---|---|---|
| the read came back EMPTY -- no record exists -- and its verdict has SETTLED | yes | mark as unassessable and pass to a person |
| the read hit its CEILING | yes | same |
| a brake fired on the unjudgeable share | yes | same, or the brake blocks the queue |
| the read was REFUSED -- an error | probably not | stopping and retrying next run is correct |
| its verdict has not yet SETTLED: a source it reads is still behind, or the event is younger than the age its settle rule waits for, the time-based form of a lag that a source's latest timestamp cannot show -- data in transit | no, once it settles | do not mark and leave the item selectable, or decide at once and record in its marker what could not yet be seen |

A persistent condition read as "try again later" is a permanent block. Reported from one pack where
the first three all looped for ever before they were fixed. Only a genuinely transient failure
should stop without marking -- and even then, ask whether a refusal could be PERSISTENT for
particular items, a malformed identifier say. If it could, those items loop exactly like the rest.

The last row is the converse mistake: a transient condition read as persistent. Marked as final, an
item whose match is still on its way is frozen as NOT FOUND and leaves the selection for good. So a
verdict SETTLES only when the data it rests on can no longer change it, and that has two halves,
an age and the sources. The age is the population's choice, made per verdict; the values below are
the choices of the one pack this was observed on, not a rule:
- a KEEP settles only once the event is old enough (that pack chose six hours past the alert's
  activity) AND every source with data in the last 24 hours holds data at least the check window
  past the event (one hour past the alert, there);
- a NOT FOUND settles only once the event is older still (that pack chose a day) AND no live
  source is behind.

The age half is the time-based form of a lag: it covers evidence a source has not delivered yet,
which the source's latest timestamp cannot show. The halves carry different weight. The age half
is OBSERVED once: two cases crossed their age boundaries on age alone, a KEEP at six hours and a NOT
FOUND at a day, with every source caught up, and each was left unmarked by every run before its
boundary and marked by the first run after it (one window on one lab tenant, 2026-11-07/08). The
source-behind half is REASONED: no item has yet been seen held, or released, by a lagging source
alone. Late arrival itself has been observed, a source landing hours after its events.

An age hold has a capacity, REASONED and not observed: under newest-first reading with a per-run
limit, an item held by age still takes one of the N places, so the drain advances only while fewer
than N items qualify within the longest settle age, and beyond that the newest N are always
unsettled and the settled items behind them age out unreviewed; keep N above that count, or order
the read so that items able to settle are reached first.

A lookback follows from the same rule, and it is REASONED: a scoring Job's lookback must exceed its
slowest source's arrival lag, not merely equal the run interval, or an item whose evidence arrives
late is never read together with it. It is the reasoning a correlation's search window applies to
ingest lag, and here it is a design rule, not a law.

An ABSENCE is where this bites hardest. A blocker that reads clean before its slowest source can
have arrived -- "no other detection for this user", against a vendor whose offline detections are
documented to arrive up to about two days later -- is an absence checked too early. Two answers are
legitimate and this page mandates neither: hold the decision until that source's lag has passed,
or decide at once and record in the run's marker that the check could not yet see the late source
(the "not run" list in [context-and-dataflow.md](context-and-dataflow.md)). One pack's owner chose
the second and accepted the gap explicitly. Which one fits is the owner's call for each population.

### When you fix one leaking terminal, audit its siblings

One playbook had THREE terminals that stopped without marking. The capped read had already been
routed into marking; the empty read, one condition away, had not; a brake was the third. Each was
found only when a live run happened to take it.

The rule above says to ask of every terminal what marks its items. The fix for one is the moment to
actually do it for the rest, because a leak found by a live run is rarely the only one in the
playbook that produced it.

## Independent marking stages CONVERGE, they do not alternate

The defect above was one edge:

```
13 "anything unjudgeable to mark?"   residue --> 14 (mark them) --> 95
                                   #default# --> 75 (mark override-held)
```

Task 75 was reachable only when there was nothing unjudgeable. The two conditions are INDEPENDENT --
a slice can hold both -- so wiring them as alternatives on one condition loses one whenever both
occur. The fix was one edge: 14 to 75, so the paths converge.

When a playbook has several "mark this subset" stages they are a PIPELINE, not a choice. Chain them.
Only a condition on the SAME predicate may branch between them.

The smell: a condition whose two branches both end in marking, but different marking.

## Clear the context before the first read

`DeleteContext` with `all=yes` and `subplaybook=auto` as the first task, before the configuration
line and before any read. The `subplaybook` argument is not optional in practice: see the end of this
section for what `all=yes` alone deletes when the playbook runs as a sub-playbook.

A selector that works out what could not be judged by subtracting the candidates from what is in
context computes "everything present minus everything judged", not "everything this run read minus
everything judged". Those differ the moment context starts non-empty, and a read command APPENDS
rather than replaces.

So a playbook started by hand, or run twice in one investigation, begins holding records it never
read. No detail is fetched for them, so they cannot become candidates, so the subtraction catches
them and they are marked unassessable. The note is TRUE about the record and WRONG about its
provenance, which is the combination nobody traces: the run is green, the gate is clear, and the
note reads as an ordinary finding. On one stack a triage marked the very issue it had been launched
from.

A selector matching on the SHAPE of a record cannot see where the record came from. Either start
from a known empty state, or carry the run's own identifiers and subtract against those.

This is the one case where WARN-008 does not apply, and the code knows it: the warning exists
because `all=yes` discards every PRIOR task's output, and a first task has no output from its own
call to discard. Whatever it does find was left by an earlier run or, in a sub-playbook, by an
earlier call in the same run, and removing that is the point. 18 of the 36 corpus uses of
`DeleteContext all=yes` are in first position, so the shape is attested rather than invented.

`DeleteContext all=yes` does NOT clear playbook inputs. Observed on a live tenant: a run that
cleared context went on to mark its full slice, and had inputs been cleared the service-identity
guard would have held every write and the run would have marked nothing. That observation proves the
inputs survived. It does not prove anything was cleared, because a clear that does nothing also keeps
inputs.

The same task is the remedy one level down, and there the argument decides where it deletes. A
sub-playbook's context is not fresh per call: it persists for the whole run, so a sub-playbook called
once per item starts every call holding what the earlier calls read. Read from the upstream
`DeleteContext` source:
- `all=yes` deletes the names of the keys the task can see.
- It prefixes them with the sub-playbook's own context path only when `subplaybook` is `yes`, or is
  `auto` and the task is running inside a sub-playbook.
- The argument has no default. With `all=yes` alone, a sub-playbook deletes those names from the
  GLOBAL context and leaves its own untouched: the residue it meant to clear stays, and the caller's
  keys of the same name go.

`auto` also does the right thing in a top-level playbook, where it deletes from the global context,
which is then the playbook's own. Upstream uses `subplaybook=auto` itself on the `append=false` path
of `SetAndHandleEmpty`.

So write `all=yes` with `subplaybook=auto`, and then PROVE the clear. Straight after it, add a
condition on the key the next read writes -- is it empty -- that refuses if it is not. That branch
shows in the run history (see [run-history.md](run-history.md)), and it is the only way to observe
the clear on a tenant. It has now been observed: on a live batch of 200 iterations, guards on
`Core.Issue` and on the key the child's own script writes both took the clean branch every time. A
count proving the read returned this item exactly once also took the right branch every time, which
needs the item's input after the clear. See [context-and-dataflow.md](context-and-dataflow.md).

## A job's entry-point playbook closes its investigation; a sub-playbook never does

A scheduled job does not fire again while the investigation its last run opened is still open.
- A drain or housekeeping job whose ENTRY-POINT playbook ends without closing that investigation
  completes its first run and then never runs again, with no error anywhere. Reported from a live
  tenant: it fired again only once the investigation was closed by hand.
- The entry-point playbook's last task therefore closes the investigation: a command task running
  `Builtin|||closeInvestigation`, the form 308 upstream playbook files use. With that task added, the job fires on schedule, and its runs end
  on the close.

The opposite holds one level down. A sub-playbook must never close: it would end its caller's
investigation mid-run. So the rule has two directions, and a playbook that is both, run as a job AND
called from elsewhere, needs its close moved into a thin entry-point of its own. Nothing in this
bundle checks either direction.

There is a third case: the same entry point STARTED BY HAND on an issue. A run started on an issue
is that issue's investigation, so the closing task closes the ISSUE it ran on (reported from a live
tenant). Put `Builtin|||closeInvestigation` behind an input switch, on by default for the job and
off for a hand start, and say in the input's description which is which. A hand start carries a
second hazard of the same kind: `DeleteContext all=yes` at its top level clears that issue's own
context rather than a fresh one (REASONED, not observed).

Closing a NAMED issue is a different act. `closeInvestigation` with `id=` an issue's internal id
closed that issue, wrote its closing notes and let the calling run carry on (OBSERVED on one tenant,
2026-10-21); without an id it closes the calling run. So a sub-playbook that closes the issue it is
handling passes the id from an input and guards that input with `isNotEmpty` first, because an
empty id closes its caller's run instead.

### Name the two roles apart

The list an operator picks a job's playbook from shows names and nothing else (reported from a live
tenant). A sub-playbook scheduled as a job never closes its investigation, so by the rule above it
would run once and never fire again. That consequence is reasoned, not seen. The name is the only
place the operator can be told which playbook a job may start.

Mark the ENTRY POINT. Upstream marks it far more often than the callee. Among upstream playbooks
that are not deprecated, 16 carry the job role in their name -- a `JOB - ` prefix 9 times, a ` Job`
suffix 3, ` - Job - ` 2, `Cron Job` once and `(Job)` once -- and 13 of those 16 close their
investigation. Apart from one test fixture that nothing calls, `MockSubplaybook`, not one
non-deprecated upstream playbook marks itself as a callee in any spelling, although more than 800
are called by another playbook. A forgotten marker also fails safe this way round: an unmarked
new playbook reads as "not a job", so the job is simply not created, where under the opposite
convention it reads as one.

A consistent callee marker is equivalent. A pack has shipped `(Sub Playbook)` on its sub-playbooks
and reported each one uploading, resolving by that name and running, with `id` equal to
`name`. Upstream carries 18 playbook ids with parentheses, every one equal to its name, and 11 of
them are called by that name. A pack already marking its callees need not rename them. What matters
is ONE side, marked on every playbook on that side, never on some of them.

The marker names the ROLE, never the family. Upstream `JOB - Integrations and Incidents Health
Check - Lists handling` is a callee: its job calls it, and it does not close. It carries the `JOB - `
prefix because it belongs to that job's family, so an operator picking from names sees two
`JOB - ` entries and can schedule the wrong one.

A playbook that is both scheduled and called is the case the rule above splits. Its close moves into
a thin entry point of its own, the entry point carries the marker, and the playbook it calls is a
callee.

Choose the name before the first upload. Callers bind by name, so a rename changes every caller in
the same release, and a new `id` is a playbook the tenant has not seen: expect to adopt it (below).
That is reasoned from the adoption rule, not observed for a rename.

`hidden: true` is not a role marker. Every one of the 112 upstream playbooks carrying it is
deprecated.

## One writer, and prove the gate rather than trusting it

Put every write in ONE sub-playbook and give it the dry-run gate. The gate is then worth something,
because there is nowhere else a write can come from.

That writer is called once per item, and a wrapper round it isolates nothing: its context persists
for the run, so every read it makes accumulates. Select each item's record by its key or clear the
writer's context first. Reported from a live tenant: a writer whose description prefix came from an
unfiltered `${Core.Issue.issue_description}` wrote every earlier issue's description into each
issue's own, on nearly every issue it wrote, while its notes -- built from an input -- stayed
correct. See [context-and-dataflow.md](context-and-dataflow.md).

Verify that claim rather than asserting it. In the pack this came from, the assessment sub-playbook
contains ZERO command tasks: every task is a context write or the call to the writer. That is what
makes "sole writer" true, and it takes one pass over the spec to confirm.

The evidence that settles a dry run is a side-by-side control, not a conditional path. Two runs of
the same playbook executing concurrently, one live and one dry: the live one ran the task named
"write the verdict" a hundred and fifty times, the dry one ran it zero times and ran "record what a
live run would have done" a hundred and fifty times instead. Same code, different flag, same window.
A path count alone does not rule out a write from somewhere else.

A dry run is a faithful rehearsal, and that is what makes shipping closed a method rather than a
ritual. One re-review predicted 122 closes and 6 holds; its first live run on the same slice gave
exactly 122 and 6. The same dry run caught a defect before any live write: it marked 130 of a
150-item slice, which exposed 20 silently dropped items. Read a dry run's COUNTS against the slice
size, not only its verdicts. A dry run that marks 130 of 150 is telling you something.

And a write command may report nothing. `core-update-issue` declares no outputs at all, so a green
task is not proof that anything changed. Confirm against the population -- the pool count, the
status count -- not against the run record.

The rule on the writer's context has been proven at batch scale. The pack's writer:
- clears its own context first, with `subplaybook=auto`;
- guards that it is clean;
- selects each issue's record by its key.

On its first live batch every guard took the clean branch and every read returned exactly one
record. Checked independently against the issues themselves, every description written equalled,
character for character, the text computed offline for that issue from a snapshot taken just
before. Status and assignee were unchanged, and nothing any other iteration read reached any
issue's text.

Two further steps were found by reviewing a later writer's code rather than by a failure on a
tenant, so the harm each one prevents is REASONED:
- Before it writes, the writer RE-READS the item and re-checks EVERY condition the selection used,
  including that the severity is still the one that was scored, and on any mismatch it does not
  write. A selection is a snapshot; in a long loop an analyst can change an item between the query
  and that item's turn, and a writer without the re-check overwrites the analyst.
- Between the write and the read-back it clears its read key AGAIN, `DeleteContext` on that key
  with `subplaybook=auto`, and asserts the key is empty, the same proof as the first clear.
  `core-get-issues` declares `internal_id` as the key of `Core.Issue` (read from the integration's
  source), so a read-back that returns the issue most likely replaces the pre-write record
  (INFERRED). One that returns NOTHING for that id leaves the pre-write record standing, and the
  comparison then passes on it: a stale read-back confirms a write that did not happen.

A writer with both steps was then checked after its first live write, across 35 issues on one lab
tenant: the nine it wrote changed as intended and the other twenty-six were untouched (2026-11-07).

A read-back that asserts what changed must wait for the platform to catch up. The same writer
re-read each issue about three seconds after `core-update-issue` and compared it exactly with what
it wrote. Two of the twelve immediate read-backs returned the text from BEFORE the write, and both
held the new text when read again later. Read-after-write lags.
- A guard that reports a mismatch on its first read therefore records false failures against
  correct writes, and every run's record fills with false alarms.
- Pause, re-read once, and record a failure only on the second mismatch.
- This guard failed in the safe direction, which is why it was investigated rather than trusted. It
  is the same rule as a guard asserting what changed (P22), applied after the write has settled.

## Two gates, shipped closed, each alone sufficient

The dry-run flag and the service identity. Either one empty holds every write. That is why a blank
input fails SAFE: an empty assignee trips the identity guard and the run marks nothing rather than
marking wrongly. Design so the degenerate case is inaction.

A READ filter does not degrade that way. In `core-get-issues` an EMPTY value of a list-valued filter
argument adds no filter for that argument, and none at all if every one is empty, and a comma
inside one value splits it into separate matches, CONTAINS for a name. So a blank filter, or a comma
inside one name, WIDENS the read instead of emptying it, while an unknown status narrows it, usually
to nothing (read from the integration's source; see [gotchas.md](gotchas.md)). Gate the filter
values before the read, not only the write after it.

One asymmetry worth shipping: a playbook that re-reads a population another playbook has already
marked should ship its dry gate CLOSED even when the playbook it forwards to ships open. A gate that
holds on a first run costs one run; a first run that writes cannot be taken back.

See LAW P20 for the shipped-closed rule and why it is one law with the configuration record.

## A scoring drain reads each source ONCE per run

A drain that scores items against several data sources has two shapes, and only one scales. Per
item, the child runs its own queries, so every run makes the item count times the source count of
queries, and each one costs query compute and adds its latency; that a playbook's queries draw on
the tenant's daily XQL allowance is REASONED (see the schedule entry in [gotchas.md](gotchas.md)).
ONE PASS reads each dataset once per run -- the selection, the alerts, each sign-in log, threat
intelligence and one summary -- whatever the item count, and returns ONE ROW PER ITEM. It can be
about six queries, one per dataset, which is how the design was first written, or one query that
joins them all, which is what shipped. The per-item child then runs no scoring query of its own: it
reads the values it is handed. A child that WRITES still re-reads its item before the write and
reads it back after, as "One writer" above says. The design is REASONED; its single joined query was
proven on one lab tenant against 38 of 38 fictional scenarios and shipped in
MicrosoftGraphSecurityAlerts 1.1.0.

One pass puts no runtime value into any query text: each read joins against the selection inside
the query (next subsection). So no character gate is needed -- the fail-closed gate in the task
graph that a context value spliced into an XQL string literal must pass, described in
[gotchas.md](gotchas.md). That is not because the rule forbids passing a list; it permits one
behind a fail-closed graph gate. Nothing is passed.

The child receives each item PACKED, one string per row such as `id~severity~marker`, through a
`forEach` loop. One packed value cannot fall out of alignment with itself, which several parallel
lists can (see [context-and-dataflow.md](context-and-dataflow.md)). The child:
- gates the packed string with an anchored `match`, the shape of that character gate, and sends
  anything else to a refusal end of its own;
- splits it with `replaceMatch`;
- validates each part again before it uses it.

The split pattern must be a literal. A `${}` reference is not substituted inside a transformer
argument, which was observed for `RegexReplace`; that `replaceMatch` behaves the same is REASONED
by analogy.

A one-row-per-item query meets two limits in `xdr-xql-generic-query` before it meets any in the
data: the command appends `| limit 100` to a query whose text has no `limit`, and above 1000 rows
it returns a file instead of context unless `parse_result_file_to_context` is set. Both are in
[gotchas.md](gotchas.md).

### Scope a history read by joining against the selection

A history subquery read whole on every run, thirty days of a sign-in log say, costs in proportion
to the tenant and not to the backlog, and a frequent Job spends its daily allowance on it. Scope it
to the items under review by joining against the selection inside the same query, so that no
runtime value reaches the query text and no character gate is needed. That is a design
preference, not the rule's demand: the rule permits a gated value. REASONED, and the cost effect
is not measured, since a scan may be charged the same either way. Measure it: read the command's
`query_cost` before and after the change.

### One clock for every window in a review

Anchor every window in one review to the same time base. A cap counted from the issue's creation,
while the checks counted from the alert's activity, let old activity through, because an alert can
be created more than an hour after the activity it reports. That was found by review: the lag is
OBSERVED in an export, its effect REASONED. Which column of the issues dataset holds an issue's
creation time, and the selector for a window that means "created in the last N minutes", are in
[platform-issue-context.md](platform-issue-context.md).

### Evidence that LOWERS an item must come from records that can vouch for it

When an alert's sign-in is matched by user and address, restrict the candidates to SUCCESSFUL
sign-ins. A "closest row" pick that falls back to failed rows was seen matching alerts to failed
sign-ins, and then the user-agent and MFA points can come from an attacker's failed attempts
(REASONED). The prompt-side form of the same rule is cortex-platform-agentic-response's: every
constraint on forged evidence that applies to a close applies to a downgrade.

### An offered option, not a rule: score a repeated key once

Where items repeat on a key -- the same user, address and day -- one option is to score that key
once per window and apply the result to every issue on it. The argument for it is REASONED and
nothing has built it: scored separately, each repeat is another draw, and a small false-match rate
taken over many repeats becomes a near-certain false match. It is offered here as an option only,
not as a rule or a recommendation. The owner's recorded default is per-issue judgement: each issue
is judged on its own.

## What a review compares against

Three rules for a score built from comparisons. Each is general, written from one identity review's
design and its attacker review, and each is REASONED.

A HISTORY BASELINE excludes what it is a baseline for. "Seen in the last N days" and "the same
device as before" must exclude the alerted event and its day, count only successful events, and fit
the lookback plus the history span inside the dataset's retention. Otherwise the baseline contains
the alert, the alert matches itself, and every item earns the point. Why a point that every item
earns lowers the bar for every item is the triage method's question, which
cortex-platform-agentic-response carries.

A FAILURE IS CLEARED ONLY BY ITS OWN FLOW. In a multi-step sign-in, a failure is cleared only by a
success carrying the SAME flow identifier, never by any later success: a later success is exactly
what an attacker who keeps prompting the user until they approve produces. A "failure near the
alert" check excludes the alerted flow's own intermediate rows, and records which key matched.
Which vendor codes mean what belongs to the population's own methodology, not to this page.

AN IDENTIFIER MATCHES ONLY WHEN BOTH SIDES HAVE ONE. An equality test or join between identifiers
from two records requires both to be non-empty and not a known placeholder, such as an all-zero
GUID, on both sides. Otherwise "empty equals empty" hands the strongest point to whoever has no
identifier, which includes an attacker on an unregistered device. The placeholder guard is
defensive: no all-zero identifier was seen in the rows it was written for. How many distinct earlier
days make an identifier "known" is the population's choice; the method requires only that the
choice is stated.

## A new sub-playbook has to be ADOPTED before anything can call it

A playbook added to a pack uploads, validates and passes a release gate. The first caller to reach
it then fails at RUN time:

```
Playbook <name> is not adopted in Task N - stopping playbook <caller> execution
```

The error names the CALLER, not the new playbook, so it reads as a fault in code that did not change:
the names match, the file is in the pack, and nothing in the content is wrong. Adoption is a person
acting in the console. No upload performs it.

This is a different failure from the one WARN-011 names. WARN-011 is about a sub-playbook being
ABSENT from the tenant, and nothing in a file can tell whether one that is present has been adopted.
WARN-011 also fires on every call to a sub-playbook this bundle's catalogue does not hold, which in a
custom pack is every call, so the one that matters here is buried among routine ones.

When a release ADDS a playbook that an existing playbook calls, the handover says "adopt X before the
next run of Y", and the first run after that release is treated as a deployment check rather than a
test of the change. Reported from a live pack where it took a running playbook offline.

Adoption is not only a new playbook's problem. A RE-UPLOAD can un-adopt a playbook that was already
adopted: after several re-uploads of one probe pack, the console asked for its adopted playbook to
be adopted again (OBSERVED; which upload reverted it is not known). So after ANY upload of a pack
whose playbook is started by id or name, check adoption before reading a non-run as evidence about
routes, keys, identity or permissions.

An unadopted START, as opposed to an unadopted call from a caller, looked like this. On one issue,
the first start the key's role allowed answered 200 `{}` and no playbook ran ("No Playbook was
triggered"); every later start answered 200 with a body of this form:

```
{"<id>": "Skipping execution of playbook <name> for alert <id>, failed creating investigation playbook"}
```

Re-adopted, the same playbook ran to Done at once. That adoption was the cause is REASONED from that
sequence. "failed creating investigation playbook" is a general message, and access to the
playbook object is another candidate: the platform documents custom playbooks as restricted per
object by default (documentation only, not tested).

## Starting an adopted playbook on an existing issue from outside

Reported by the pack-building session from probe runs on the owner's tenant in October 2026.
Starting a playbook on a real issue is the operator's act, and nothing in this bundle's method does
it. Read every line here as what one tenant did.

One endpoint starts an ADOPTED playbook on an issue that already exists:
`POST {API URL}/xsoar/inv-playbook/new`. Upstream content uses it two ways, read from source:
the Cortex Platform core integration's hidden `core-run-playbook` posts the bulk body
`{alertIds, playbookId}`, and the Troubleshoot pack's `TroubleshootExecutePlaybookByAlertQuery`
posts that body with `version: -1` when its alert query selects pending or idle runs, and the
per-issue path `/inv-playbook/new/<playbook id>/<issue id>` otherwise. Both forms ran an adopted
playbook.

Who may call it:
- The Troubleshoot script's README says it needs an API key with Instance Administrator. An
  Instance Administrator key ran it. A standard key on a custom role was refused with 403 "The
  request requires the right permissions": the role was refused, not the route (OBSERVED).
- A start from an integration's own identity, from its fetch timer, was refused with 403 as well
  (OBSERVED).
- The documented least-privilege role, which needs the Run Playbooks sub-permission that is off by
  default, is unproven: it comes from documentation only.

The reply says nothing about whether anything ran. The bulk form replied 200 `{}` whether or not
the playbook ran; the path form replied 200 with a non-empty body, and the playbook ran anyway. The
hidden `core-run-playbook` reports an empty reply as success on every issue (read from its source),
so its result line is no better. Judge every start by the target's rows in `playbook_tasks`, where
`entity_id` is the issue, and where the issue has run that playbook before, by its rows after the
start time: the six starts below ran on one issue and were told apart by time. See
[run-history.md](run-history.md).

Inputs did not arrive. Sent in the bulk body as a map, as `{simple}` and as a list, none reached the
playbook: all six keyed starts on one issue took the target's default branch (OBSERVED). The path
form was not tried with inputs. To parameterise a started playbook, write the values where it reads
them, on the issue or behind a command that returns them; see
[platform-issue-context.md](platform-issue-context.md).

The started playbook acts on that issue. An entry point ending in `closeInvestigation` closes it
(seen on a hand start; that a start through this endpoint does the same is REASONED), and a
top-level `DeleteContext all=yes` would clear its context (REASONED): see the third case under "A
job's entry-point playbook closes its investigation" above. And before any of it, the target must be
adopted: unadopted, it was seen to give the 200 `{}` and "Skipping execution" replies of the
previous section instead of a run.

NOT ESTABLISHED: whether a `playbookId` set on an issue an integration fetches starts anything. Set
on a fetched Medium issue, it ASSIGNED the playbook, which the issue search showed, and no run
appeared in `playbook_tasks` over the next twenty minutes. The test was CONFOUNDED, because the
target was unadopted at the time. Do not rely on it to start anything until it is tested again
against an adopted playbook.

## How to know a fix worked

Reproduce the failing case rather than observing a clean run. The convergence fix was proven by a
run that took the SAME branch under the SAME two conditions and marked its whole slice, not by the
next run that happened to be clean. A clean run proves nothing when the defect needed two things to
coincide.

The converse holds for a proof. A case that two conditions could each have held proves NEITHER of
them. For each proof case, name the condition that ALONE held it, and report the proof as proven
with gaps, naming everything inferred rather than read: a payload not seen, a case not opened, an
issue mapped to the run that wrote it by timestamps alone, since `playbook_tasks` carries no issue
id (see [run-history.md](run-history.md)). Observed 2026-11-08: a scenario first cited as the proof
of a six-hour age rule was also held by a "source logs behind" condition, and it stayed unmarked
throughout the watch; the proof of the age rule is a different case, one held by the age rule alone.

Count what did NOT change. Errors going to zero is compatible with having muted the checker.
Warnings unchanged is what separates a fix from a silenced check: twenty-eight before, twenty-eight
after, with every new warning accounted for individually.

For a live WRITE, count across everything the write could have touched. Before the run, snapshot the
mutable fields of EVERY issue the pack owns -- severity, the user-allocated severity, status,
assignee, star and description -- and diff them after it. The proof has three conditions: only the
expected issues changed, each description is the old text plus exactly one line, and nothing was
written twice. Checking only the targets misses a write that landed on the wrong issue, or landed
twice. One such proof on a lab tenant (2026-11-07/08) found no difference on the issues the run was
not meant to touch and exactly one line per write, and its own gap shows why the snapshot takes
every field: it had no assignee column, so "assignee unchanged" there is inferred. A snapshot of
real issues holds their text, so it stays on the operator's machine and is never committed.

A TIME-BASED rule, a settle period or an age gate, is proven only by FICTIONAL cases timed to cross
the boundary during a watched or unattended window. Expect no write before the boundary, exactly
one on the first run after it, and none after that. Forcing a branch through an input
([run-history.md](run-history.md)) cannot prove it, because forcing moves the threshold instead of
letting time cross it. Observed once, in one watched window on a lab tenant (2026-11-07/08): two
cases crossed their age boundaries on age alone, a KEEP at six hours and a NOT FOUND at a day, with
every source caught up. Each was left unmarked by every run before its boundary and marked by the
first run after it, and nothing was written to either again. A third case, the one first cited as
the six-hour proof, was also held by a lagging source and stayed unmarked throughout: it is the
confounded case above, and proves neither rule. The cases are fictional, per the owner's decision
that test records are fictional only.

A path that has never executed is untested whatever the run count. See LAW P21 and the query in
[run-history.md](run-history.md) that names the branches never taken.
