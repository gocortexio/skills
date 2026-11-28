<!--
SPDX-FileCopyrightText: GoCortexIO
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Context and dataflow

Context is the shared store a playbook passes values through. A task writes to it by running a command that declares outputs; a later task reads from it by path. Nothing enforces that the path a task reads was ever written -- which is why this is the part worth checking.

## Why an unresolved reference is the dangerous case

A reference to a path nothing produces does not fail at author time. It does not fail loudly at run time either: the value resolves empty, the command runs with a missing argument, and the playbook carries on to close the incident. Compare that with a misspelt command, which errors visibly the first time anybody runs it.

That asymmetry is the reason `lint_playbook.py` treats an unresolvable reference as an error (ERR-015) rather than a warning.

## Running one command per item: bind an array to a scalar argument

An integration declares, per argument, whether it takes an array. Bind an array-valued context
path to an argument that is NOT array-declared and the platform runs the command once per element.
Bind it to one that IS array-declared and the whole array goes in as a single call.

That is the whole mechanism. There is no loop, no marker and no per-task setting: 4,376 command
tasks across 77 per cent of shipped playbooks rely on it, and not one of them uses a loop to
iterate a list. `forEach` on a sub-playbook task exists for the case where each item needs SEVERAL
tasks. 62 of its 67 corpus uses carry `max: 100`, and this bundle reads that as a cap that would
silently truncate a larger job. That reading is not an observation: five corpus forEach loops carry
`max: 0`, four of them described as looping through a list, so either 0 means no cap or `max` does
not bound a forEach at all. Choose the value in the spec rather than inherit it,
`"loop": {"forEach": true, "max": N}`, and gate the loop against an empty list; both are in the
loop section below.

Nothing in the playbook YAML distinguishes a scalar binding from an array one -- they are
byte-identical. The discriminator lives in the command's own declaration, which
`lookup_command.py` reports. The only in-file hint is a `uniq` transformer on the binding, which
805 command-task arguments carry and which is meaningless on a scalar; the corpus uses it to say
"this is a list and I mean it". The negative signal is equally useful: `join`, `FirstArrayElement`
and an `accessor` of `[0]` are how authors SUPPRESS fan-out when they do not want it.

### Two arguments, opposite semantics, measured

Confirmed on a tenant on 2026-09-01, and worth writing down because a census of all 1,636 corpus
playbooks found NO precedent for it: a command may take a scalar-declared argument and an
array-declared argument at the same time, bound to an array and a single value respectively.

    core-update-issue    id -> Core.Issue.internal_id   (scalar-declared, array-bound)
                 link_cases -> inputs.CaseId            (array-declared, single value)

The scalar argument fans out and the array argument BROADCASTS: every fanned-out call receives the
same value. It does not zip positionally against the fanned-out list. That was the open question
when the playbook shipped, and the run answered it.

Set `continueonerror` on a task that fans out over a large list. One bad element should not cost
the rest, and 869 regular tasks in shipped content set it. Measured: one refused element stopped a
100-issue run at 33 tasks; the same run with error paths reached 295 and recorded 29 refusals.

Continuing is usually all you need, and it is what the corpus does -- of the 949 tasks that set
`continueonerror`, 885 declare no error path at all. If you want the failure RECORDED rather than
passed over, that is a second decision: set `continueonerrortype: errorPath` and give the task an
`#error#` branch to a task that writes the refusal down. Declaring the first without the second is
ERR-025, because the route is named and never built. Do that on a REGULAR task: a condition's error
route was seen not to be taken at all (WARN-019, and LAW P24 for where the comparison goes instead,
in [task-types.md](task-types.md)).

## A sub-playbook keeps ONE context for the whole run, looped or nested

A sub-playbook called with `separatecontext: true` runs in a context of its own, separate from its
caller. That context is not made fresh for each call. It is created once and PERSISTS for the whole
run: every invocation of the sub-playbook in that run -- each iteration of a loop over it, and each
call a wrapper makes to it -- runs in the same one. Every command it calls writes to the same paths,
so the Nth item sees what items 1 to N-1 read. It is not the caller's context either: the caller's
reads do not land in it, and nothing in it reaches the caller unless it is declared.

This page said something else from 0.18.0, and 0.19.0 released it: that the separation was per
INVOCATION, and that a NESTED sub-playbook gets a fresh context per call, so the same read-then-write
one level deeper was correct. That was wrong. 0.20.0 as first written built a remedy on it -- loop a
wrapper rather than the writer -- and live-tenant evidence disproved both before 0.20.0 was released.
The record is kept below, under the wrapper, rather than quietly replaced.

The consequence: inside any sub-playbook that runs once per item, looped or nested, a bare
`${Command.Output.field}` is a bug. Select the record the item owns by its key, or thread one
identifier and let the child read the rest BY that identifier.

This is a property of CONTEXT, not of loops. Repeated writes to one path accumulate inside any
single context, and a sub-playbook has one for the run however it is reached: a loop re-runs its
tasks in it, and so does a wrapper calling it once per item. It bites wherever the same command runs
once per item with nothing between the runs that clears it.

Reported from a live tenant, and worth the detail because the first diagnosis was wrong. A child
looping over 20 issues wrote a note interpolating `${Core.Issue.issue_name}`, and the notes came out
cumulative -- one name, then eight, then fourteen, then sixteen -- each naming issues that were not
its own. The first fix was to set `append: false` on the note-writing Set tasks, which is a real and
separate defect and was already in force on all three of them in the version that wrote the bad
notes. It did nothing for this, because `append` governs the Set task's OWN key and has no bearing
on a command's output path. `Core.Issue` was being rewritten by a `core-get-issues` running once per
iteration. Two mechanisms, one symptom, and only one of them is reachable by the obvious fix.

The trap is that it is invisible on the first item, so every one-item test passes.

The remedy has a shape, and it carries BOTH fixes because there were two defects. Take the field out
of the read with a filter selecting the record this iteration owns, and set the key with `append`
false so it replaces rather than grows:

```yaml
key:
  simple: ThisIssueName
append:
  simple: 'false'
value:
  complex:
    root: Core.Issue
    accessor: issue_name
    filters:
    - - operator: isEqualString
        left:
          value:
            simple: Core.Issue.internal_id
          iscontext: true
        right:
          value:
            simple: inputs.IssueId
          iscontext: true
```

The filter is what makes the read select one record out of an accumulating root; `append: false` is
what stops the key it writes from accumulating in turn. Either alone leaves half the defect. Then
every later reference in the child reads the local key rather than the command output, and one
threaded identifier is all the child needed from its caller.

Shipped and running: this is the form a pack arrived at after the symptom reached production.

### A wrapper does not isolate a writer's context

0.20.0 as first written said: never loop a playbook that reads and then writes; loop a thin wrapper
that calls it once, because a nested sub-playbook gets a fresh context per call. The central claim is
FALSE. Its diagram is kept here as it was written, with what was measured beneath it, so that the
error stays readable:

```
AS FIRST WRITTEN, AND WRONG:
looped DIRECTLY:  parent --forEach--> Writer
                  iteration 2 reads issue B; Core.Issue now holds A and B;
                  the description is assembled from the wrong record

NESTED:           parent --forEach--> Wrapper --single call--> Writer
                  each Wrapper invocation calls the Writer once, and a
                  nested sub-playbook gets a fresh context per call

AS MEASURED:
either shape:     the Writer has ONE context for the run; every issue it
                  reads is added to it, and an unfiltered
                  ${Core.Issue.<field>} resolves to every issue read so far
```

The evidence is a live-tenant run in the pack session that consumes this bundle. Every sub-playbook
call in that pack carries `separatecontext: true`, the writer nested behind its wrapper included,
and the writer's reads still accumulated across the whole run:

- One batch wrote twelve attack-surface issues in order. The number of entries in each issue's
  description grew by exactly one per issue -- 1, 2, 3 and on to 12 -- and each description held
  every earlier issue's description, then its own.
- It is not the caller's context. The enricher reads each issue too, so a context shared with the
  caller would grow by two per issue and the first issue would already hold two entries. It holds
  one.
- Across the pack, almost every issue it wrote carries an accumulated description, in both of its
  families and on the nested paths as well as the looped ones. Some are damaged in layers: a second
  pass read a description that was already damaged and accumulated onto it again.

Why the wrapper looked like a fix. It was written for the NOTE, which appeared to be missing on the
directly looped paths while status and assignee landed. The note was never missing. A later
check of every description the pack had written found every note present. Each one was appended
AFTER the accumulated description -- a list of every earlier issue's text -- so it sat behind tens
of kilobytes of other issues' text, and a console showing the start of a description showed no note.
That last step is reasoned, not proven, but the note's presence is observed.

The nested writer's notes were right, and stayed right, because the note was built from an INPUT, and
inputs are passed fresh on every call. The description prefix was built from
`${Core.Issue.issue_description}`, an unfiltered reference into the writer's own context, which
resolves to every issue read so far in the run. The field that came out right was built one way and
the field that went wrong was built another, so the fix appeared to hold. The wrapper changed which
path the write took, and that is all it did.

The same run showed the failure is not confined to descriptions. Two older generations of the pack's
notes were built from unfiltered reads as well:
- An enricher's notes carried list-valued name, severity, source and asset fields.
- Posture notes held the whole list of every earlier issue's close block.

Repairing either means reducing each to the issue's own entry by MATCHING it, not by position: an
asset list is keyed by asset, and the issue's own entry is not always the last.

The damage was to text. A check of every closed issue against its own verdict found none closed
where the verdict said to leave it open.

The rule that survives the evidence:

1. A sub-playbook's context persists for the whole run. Never read a per-item value from it by an
   unfiltered reference. Select the item's own record by its key -- `Core.Issue` filtered to
   `internal_id` equal to `inputs.IssueId`, the shape given above -- or clear the context at the
   sub-playbook's first task.
2. To clear it, make the sub-playbook's first task `DeleteContext` with `all=yes` AND
   `subplaybook=auto`, then guard: a condition that the key the next read writes is empty, refusing
   if it is not.
   - OBSERVED on a live tenant: with `subplaybook=auto`, the child's own context was empty at the
     start of every iteration after the first. That included the keys the previous iteration's read
     and script wrote. The evidence is a batch of 200 iterations of a `separatecontext` child, whose
     "is it empty" guards took the clean branch on all 200, and whose per-item run time stayed flat.
   - Without `subplaybook`, the upstream script deletes those key names from the GLOBAL context and
     leaves the sub-playbook's own untouched. That is read from its source and consistent with the
     earlier run, whose per-item time rose through the batch; no guard observed it directly. See
     [drain-playbooks.md](drain-playbooks.md).
   - Inputs survive the clear. That is observed on a tenant. But it proves nothing about the clear,
     because a clear that does nothing also keeps inputs; the guard's branch is what proves it.
   - WARN-008 is silent in first position.
3. Test for it at batch scale, never on one item. A single-item run cannot show accumulation. The
   signature is a per-item field that grows monotonically in write order across a batch: one entry,
   then two, then three. A looped child whose run time per item rises through the run is a hint of
   the same thing, visible before any field is read.

A persistent context also defeats "set it again". `SetAndHandleEmpty` skips null, missing and ""
values -- it sets 0 and false -- unless `force` is true. So in a context that persists across calls,
an empty selection leaves the PREVIOUS call's value in place, and the next task reads another item's
data as its own. Set a per-call key with `force: true`.

Keep the instinct against looping a read-then-write only as far as the evidence supports it. The
fault is an unfiltered context reference, not looping as such, and wrapping a writer does not make
one safe. Nothing in this bundle checks for an unfiltered reference inside a sub-playbook.

`separatecontext` is not the key that betrays you here, and setting it differently does not help:
`true` separates a sub-playbook from its CALLER, never one of its calls from the next. Of the 67
tasks in the corpus carrying `loop.forEach`, 44 set `separatecontext: true` and 23 set it false. If
true bought per-iteration isolation, a third of shipped forEach content would be visibly broken.

## Arguments on a task that LOOPS are a different problem

Everything above is about one task binding one array. A task carrying `loop.forEach` is the other
case, and the rule inverts.

A spec asks for the loop on the task itself, `"loop": {"forEach": true, "max": N}`, and the
scaffolder refuses `forEach` without `max`, so N is a decision. If `max` caps a forEach, as this
bundle reads the corpus default, size it above the longest list the task can be handed, which is
its LONGEST argument (below), not the slice size. The format and the corpus census are under
`playbook` in [task-types.md](task-types.md).

An array argument on a looping task is consumed ONE ELEMENT PER ITERATION. So a list that is one
value for the WHOLE RUN does not arrive as that list; it arrives as a single element, and which
element depends on the iteration. Two rules follow, and nothing in this bundle checks either of
them -- not the scaffolder, not the linter, not a release gate.

Every array argument on a looping task must be built with the IDENTICAL filter as its siblings, so
that the nth element of each is the nth row of one population. Reported from a live tenant: a
fan-out task carried 22 arguments, nine of them row-aligned by a shared filter and two built over a
different population with no such clause. The loop length is set by the LONGEST argument, so the
loop inflated to roughly seven iterations per item, each pairing an item with a different item's
answer and each writing its own mark. About 42 per cent of the population took the wrong branch, and
the notes it wrote asserted a comparison the task was not making.

Anything run-scoped must therefore be a SCALAR, not a list.

Threading ONE value -- the identifier -- and letting the child read the rest of its own record is
the safe default, because one list cannot be misaligned with itself. In the case above the child
already held the value it needed, row-aligned and validated, so the comparison moved into the child
and both list arguments and both declared inputs went away with it.

It is the default and not the only legal shape. Several lists are correct when two conditions hold
TOGETHER: every list is an accessor over ONE root with a byte-identical filter, and a precondition
gate guarantees every threaded field is PRESENT on every surviving record. The second is not
optional, and it is where the operator choice above becomes load-bearing: an accessor over an array
returns one entry per record that CARRIES the field, so a single record missing a single field
shortens that one array, and from that record onward every value pairs with the wrong record. The
gate must therefore be `isExists`, because the healthy value of a threaded field is often falsy and
`isNotEmpty` would drop those records and reintroduce the mismatch it was added to prevent.

A nine-list fan-out built this way is shipped and correct. Four corpus forEach tasks build sibling
arguments from one root with the same filter, so the shape is attested upstream as well.

A third shape PACKS the item. Each row of the reading query carries ONE string holding every part
the child needs, `id~severity~marker` say, and the loop threads that one list. It cannot fall out of
alignment, for the same reason one identifier cannot, and the child needs no scoring read of its
own; a child that writes still re-reads the item before the write and reads it back after ("One
writer" in [drain-playbooks.md](drain-playbooks.md)). The child gates the string with an anchored
`match` before using any part, splits it with `replaceMatch` on a literal pattern, and validates
each part again. The shape ships in one pack, as part of the one-pass scoring in
[drain-playbooks.md](drain-playbooks.md), which carries its evidence.

There is a second trap behind the first, which bites after the alignment is fixed. An accessor over
a SCALAR field yields one entry per record; an accessor over a LIST-VALUED field does not, and
filtering to records where the field is non-empty does not rescue it. Thread scalar fields only.

An EMPTY list is the third trap. Reported from a live tenant: a looping task whose list arguments
all resolved empty, calling a sub-playbook that declared those inputs `required`, failed with
`Missing required input(s)` and stopped its caller. That does not show that an empty loop runs zero
times, nor that it always fails: the same task carried scalar arguments with defaults, and by the
longest-argument rule above the likelier reading is one iteration with the list inputs blank. Where
the inputs are not required, the same shape most likely runs the child once on a blank item, which
is worse. Either way, gate the loop: a condition in front of it testing the value the loop ITERATES,
after every filter in its arguments, with `isNotEmpty`, and the empty case wired to its own end
task. That is a different gate from the `isExists` precondition above. One asks whether the list
holds anything, and `isExists` is true for `[]`; the other asks whether every record carries a
threaded field, and `isNotEmpty` would drop the records whose healthy value is falsy. A loop over
threaded fields needs both. The evidence, and what it does not show, is under `playbook` in
[task-types.md](task-types.md).

## A path that resolves can still arrive empty

ERR-015 asks whether a path is PRODUCIBLE -- whether some upstream task declares
it. It cannot ask whether the task actually returned anything, and a command that
declares an output still returns nothing on a search that matches nothing, an
identifier that no longer exists, or a lookup with no record behind it.

The failure is the same asymmetry as above, one step further on. The reference
resolves, the linter is satisfied, the value is empty, the next command runs with
a blank argument, and the playbook reaches its end task having done nothing. Judges
scoring playbooks authored with this bundle found exactly this on seven of eight.

### What the corpus does

601 of the 1,635 shipped playbooks (36.8 per cent) gate at least one command output
on emptiness, and 588 of those gates sit directly downstream of the command that
produced the value, across 362 playbooks. The idiom is consistent:

- The gate is its OWN condition task, immediately after the command. It is not a
  filter inside the consuming task.
- The labelled branch is the only path that reaches anything consuming the output.
- The empty branch is wired, not left to fall through: 97.8 per cent of those gates
  route `#default#` somewhere explicit, most often a terminal `Done`.
- 17.2 per cent send the empty branch through one task that RECORDS the negative --
  "no results found" written to the case -- before ending. That is what makes "we
  looked and found nothing" distinguishable afterwards from "we never looked".

Three further things the corpus is clear about:

Availability is not emptiness. A `modules` test or `IsIntegrationAvailable`
answers whether the product is wired up. An available integration still returns
zero rows. Competent playbooks carry both gates; 305 condition tasks across 198
playbooks run `IsIntegrationAvailable`, and the ones that also gate the output do
it in a separate task afterwards.

Know what your command writes on a zero-result run. 73.4 per cent of gates name
a specific field rather than the bare root, and where a command populates several
sub-paths each gets its own gate. A bare root is not wrong in itself -- often the
root IS the result -- but some commands write the whole raw response to the root
even when they matched nothing, and a gate on that root can never fire.

`SetAndHandleEmpty` is not a substitute for the branch. It appears in 667 tasks
across 166 playbooks, and in the reference content it always sits INSIDE the guarded
branch, never in place of it.

### A third empty: the source that is not answering (a design, not yet proven)

THIS SUBSECTION IS A DESIGN. Reported by the pack-building session, it has shipped once, on a path
that ships switched off and has never executed, so by LAW P21 it is untested. It is here because
the problem is observed, not because the remedy is.

Recording the negative separates "looked and found nothing" from "never looked". It cannot separate
either from "looked somewhere that is not answering", because a broken read can also return success
and no rows. A filter written in the wrong vocabulary matched nothing and read as an empty
population, and a re-review filtering on a stale copy of an address read an empty pool and reported
a clean finish for ever (both in [gotchas.md](gotchas.md)). Per item, the three look the same.

Not every broken read is silent, and which kind it is decides the branch that catches it. A query
naming a field its dataset does not have is refused outright, on the command's `#error#` branch,
rather than answered with zero rows. That was REASONED here and is now OBSERVED: a playbook's query
was refused at validation with `unknown field <name>`, and its error route recorded the failure and
changed nothing (2026-11-07); an ad hoc query refused the same way was charged a query cost of 0
(2026-11-06). A playbook cannot see that cost, because the command raises on a `FAIL` before any
output reaches context (read from the integration's source, not observed). So a renamed top-level
field is the loud case. The silent cases are the reads that still parse: a changed VALUE vocabulary,
a stale literal, a renamed key inside a JSON column, a column that EXISTS BUT IS NULL, and, by the
pack-building session's reasoning, a permission that hides rows rather than refusing the call.

The null column fails the other way, and that makes it the dangerous one. A comparison on a NULL
never holds, so a BLOCKER reading that column never fires and the item it should have held goes
through: it fails OPEN (REASONED). The protection that covers the absent column, an error that
changes nothing, does not reach it. It has a context-side twin: `xdr-xql-generic-query` drops NULL,
`""` and 0 from every result row when the query text has no `fields`, so an accessor on the dropped
key reads nothing (see [gotchas.md](gotchas.md)).

So before wiring a query-scoring playbook into an environment it was not built on, run counts-only
checks that copy the playbook's own expressions, one count per column read: on how many rows the
expression is non-null, against how many rows there are. Stop on any shortfall. The canary below
vouches that a source answers; these vouch for each column the decision reads.

The design is a CANARY: one fixed query per run, asking whether the source holds ANY of the thing at
all. The per-item empties are trusted to mean "this item has none" only when the canary finds
something. Six constraints, each a way a canary can look right and not be:

- It shares everything with the per-item read except the item: the same command, source and time
  window, and the field the decision reads. It vouches for nothing it does not share. The one
  shipped example shares the dataset, the type filter and the decision field, but not the key the
  per-item query matches on, so a renamed key would pass it.
- It interpolates nothing: no `${...}` in the query text, so no item value can make it malformed or
  make it match. Binding its time window to the same input as the per-item read is not
  interpolation, and the first constraint requires it.
- Its gate reads its OWN result. `xdr-xql-generic-query` requires a `query_name` and writes it into
  every result entry under `PaloAltoNetworksXQL.GenericQuery`, keyed by execution id, so a second
  query in the same context adds a second entry beside the canary's (read from the upstream
  integration's source, not observed). Select the canary's row count, and the per-item rows, by
  `query_name`. A bare `number_of_results` read after any other query is a list.
- Its `#error#` branch goes to the same conservative outcome as a negative answer. That is where a
  refused query lands, and a canary that was refused has told you nothing.
- A negative canary sends every item to the CONSERVATIVE outcome. It never stops the run: a stop
  that marks nothing leaves the next run reading the same slice (LAW P23). The shipped example
  stopped at first, and was changed for exactly that reason. A canary that is negative because a
  source it reads is still behind is the exception: those items' verdicts have not yet settled,
  P23's second exception, and are handled as [drain-playbooks.md](drain-playbooks.md) says.
- It can be forced. A broken source is rare, so waiting will not exercise the negative branch, and
  a query that interpolates nothing cannot be forced through an input either. On a dry run, edit the
  canary's filter once so that it cannot match, watch the conservative branch appear in the run
  history, then restore it. That is the method in [run-history.md](run-history.md) for branches you
  cannot wait for.

What it does not catch: a per-item predicate that is wrong for one item and right for the canary.
That stays with the reviewer (LAW P18) and the run history (LAW P21).

### The gate has to actually gate

Writing a condition is not the same as guarding. A condition that tests
`isNotEmpty` on the right path and then routes BOTH branches onward to the consumer
changes nothing at run time: the command still runs with an empty argument. It reads
as a guard, satisfies a reviewer skimming for one, and defends nothing.

This is why LAW P19 is enforced by no check. One was designed and measured against
the corpus, and the reason it was not shipped is precisely this: the remediation its
message asked for could be satisfied by an edit that changed no runtime behaviour.
A check whose fix can be faked is worse than no check, because it manufactures the
confidence it was meant to earn.

### A guard asserts what CHANGED, not that nothing was destroyed

For every guard, ask what a NO-OP would do. If a no-op passes it, the guard is testing the wrong
thing.

Reported from a live tenant, and the most reusable item on this page. A guard reading "is the
repaired text non-empty?" sat in front of a write that REPLACES a description. It passed. It was
worthless: a transformer that stripped nothing returns non-empty exactly as happily as one that
worked. The guard caught the destructive failure and was blind to the useless one -- and the useless
one was the more expensive, because it would have written the text back unchanged, burned that
record's one chance at repair, and reported success.

The correct guard asserted the thing that should have changed: is the token actually GONE.

This is the same defect as a condition that tests the right path and routes both branches onward. In
both, the check exists, runs, and cannot fail.

The shape that works is two conditions, and the order matters because it is the order they were
written in: the second was added after the first had already passed on a run that did nothing.

```yaml
# stage 1 -- did the write destroy something?
- label: safe
  op: isNotEmpty
  left: CleanDescription          # -> stage 2 on "safe", to a refusal terminal otherwise

# stage 2 -- did the write actually DO anything?
- label: gone
  op: notContainsString
  left: CleanDescription
  rightctx: inputs.Token          # -> the write on "gone", to a refusal terminal otherwise
```

Stage 1 guards against the write being DESTRUCTIVE, which is the failure an author designs for: the
write replaces a description rather than appending, so a pattern matching more than intended would
empty a real finding. Stage 2 guards against the write being POINTLESS, which is the failure that
actually happens and the more expensive of the two, because writing the text back unchanged burns
the record's one chance at repair -- a downstream token guard then reads it as handled -- and reports
success.

Note what stage 2 tests. Not the pattern, not the transformer, not whether the transform ran: the
TOKEN, which is the thing that was supposed to be removed. Its absence is the only available proof
that the removal happened. A guard phrased against the mechanism rather than against the intended
outcome passes whenever the mechanism is silently inert.

The measurement that settles it, from three runs of the same playbook:

```
run 1, replacement empty     stage 1: safe     stage 2: not gone
run 2, replacement a space   stage 1: safe     stage 2: not gone
run 3, pattern corrected     stage 1: safe     stage 2: gone      -> the write landed
```

Stage 1 answered "safe" all three times. It was CORRECT all three times and useless twice. That is
the whole argument: a guard can be right on every run it has ever seen and still be watching the
wrong thing.

### A branch that stops must still let the queue advance

Where a playbook drains a queue, any branch meaning "this slice cannot be trusted" must still MARK
the items it saw, or route to something that does, except under LAW P23's two exceptions, a refused
read and a verdict that has not yet settled ([drain-playbooks.md](drain-playbooks.md)). A stop that
marks nothing leaves the next run reading the same slice, and the run after that.

Reported from a live tenant: a row-count ceiling ended the run without marking, the condition was a
property of the data rather than of the run, and it never recovered. Every run reported a clean
finish. It was reachable from the shipped defaults.

Ask of every stop: what marks the items on this path. If the answer is nothing, the playbook has a
state it cannot leave.

### A note states only what its branch KNOWS

Text a playbook writes onto a record is read later as evidence, so a sentence asserting more than
its branch tested makes a real defect unreadable.

Reported from a live tenant: a leave-open branch wrote "scored 0.00344, not below 0.9" while sitting
on a MEMBERSHIP test that never compared the two numbers. The sentence is false on its face -- 0.00344
IS below 0.9 -- so it was read for two releases as evidence about a comparison, and the comparison it
described was not happening. Four diagnoses were reasoned from it, all wrong, each costing a release.

Write what the branch established, in the branch's own terms. A membership branch says the identifier
was not in the list; it does not say the score was too high.

A scoring marker therefore lists the checks that did NOT run, because their data was missing or had
not arrived yet, separately from the checks that ran clean. A source that is behind returns no rows,
and no rows read as a clean negative unless the marker says the check did not run. A review found
one pack's marker reporting late or missing checks as having run (OBSERVED as a review finding; the
effect of lag on a verdict is REASONED). It is the per-item form of the canary above, and the record
that the late-data choice in [drain-playbooks.md](drain-playbooks.md) relies on.

The same principle holds from the other side: decide from the record the decision is about, not
from the prose around it. Reported from a live tenant: an issue's description named two CVEs, while
its vulnerability record held one -- the second belonged to a sibling issue on the same package and
asset. Reasoning from the description suggested the playbook had judged half an issue. It had not.

### The shape to copy

A playbook authored with this bundle got it right once out of eight, and it is the
clearest worked example available because it is in house style:

1. Gate the enrichment output on the field about to be consumed, in its own
   condition task, and let only the non-empty branch reach the consumer.
2. Give the command an `#error#` branch. The command failing is a different case
   from the command returning nothing, and it wants a different end.
3. Where the playbook acts, re-read afterwards and gate on whether the action took,
   rather than assuming the action task succeeding means the estate changed.
4. Give each outcome its own end task. That one has five, and a case can be read
   afterwards to see which happened.

## Where outputs come from

An integration declares, per command, the context paths it writes:

```yaml
outputs:
- contextPath: Ticket.Id
  type: String
- contextPath: Ticket.Key
  type: String
```

A playbook task calling that command may then be followed by a task reading `Ticket.Id`. The shipped catalogue holds 82,123 such output paths across its 13,749 commands, as `scripts/_index.py` loads them, which is what makes the check possible offline. A `thin` record carries none; see [command-index.md](command-index.md). Query it with:

```sh
python3 scripts/lookup_command.py --produces Endpoint.ID
```

### A sub-playbook returns only what it DECLARES

A sub-playbook runs with a separate context, so nothing it writes reaches its caller unless the
sub-playbook declares it in `outputs`. A caller reading a path the child produced but never declared
reads nothing, silently, and this bundle cannot see it: WARN-015 is the converse case, a playbook
declaring an output no task in it produces, and nothing checks the direction that actually loses
data.

This is also why the run-level gathering in a fan-out still works while an accumulating key inside
a sub-playbook called per item does not: the gathering happens in the CALLER, through the declared
output.

## The two reference forms

Structured, as a `complex` mapping:

```yaml
scriptarguments:
  endpoint_id:
    complex:
      root: Endpoint
      accessor: ID
```

Interpolated, inside a plain string:

```yaml
scriptarguments:
  query:
    simple: hostname:${inputs.EndpointHostname}
```

Both read context. A checker that only understands the structured form concludes that a large share of declared inputs are unused, because arguments carry `${inputs.Name}` at least as often as they carry a `complex` block. `lint_playbook.py` reads both.

## What makes a reference resolvable

In descending order of how often it applies, a reference resolves when its root is:

1. A declared playbook input, addressed as `inputs.<key>`.
2. An output of an upstream task -- a command, an automation, or a sub-playbook.
3. A server-provided root that no task writes: `issue`, `issues`, `incident`, `alert`, `inputs`, `modules`, `playbookQuery`, `demistourls`, `lists`, `ExtraData`, `parentPlaybook`, `incidents`. `issue` and `issues` are the Cortex Platform trigger roots and the ones most content here reads; they are listed first for that reason, and their FIELD names are a separate problem that no offline check can settle -- see [platform-issue-context.md](platform-issue-context.md) and WARN-014.
4. The standard indicator model -- `DBotScore`, `File`, `IP`, `Domain`, `URL`, `Account`, `Endpoint` and friends -- written by any reputation-producing command through the generic output convention.

Further producers write paths that appear in no declaration anywhere, and all are common enough that a checker blind to them is unusable:

- A `Set` automation writes whatever its `key` argument names. The path exists only as an argument value. `SetMultipleValues` has no `key`; it writes each comma-separated name in `keys`, under `parent` when one is given.
- A task carrying a form writes its answers under the FORM's title, so the path is `<form title>.Answers`. Measured over the upstream checkout used for 0.21.0: of the 277 form tasks whose title differs from the task name, the playbook reads `<form title>.Answers` for 227 and `<task name>.Answers` for 5, and the linter accepts both. This page said the task name until 0.21.0.
- `extend-context` on a command task copies part of the raw response into context as `Key=path`, several joined by `::`, and writes keys no output declares. 394 corpus tasks carry it.
- A sub-playbook writes what it declares. A call named by `playbookId` alone, which 271 corpus tasks use, is a sub-playbook all the same.

Until 0.21.0 the linter modelled `Set` and the collection task, the latter by its task name only, and treated a `playbookId` call as no producer at all, so a correct read of any of the others raised ERR-015.

## Transformers and filters

A `complex` reference can carry `transformers` (reshape the value) and `filters` (drop elements). The corpus uses 77 transformers and 37 filter operators above the noise floor; `assets/operators.json` carries them with frequencies.

```yaml
complex:
  root: Endpoint
  accessor: Hostname
  transformers:
  - operator: uniq
  - operator: join
    args:
      separator:
        value:
          simple: ', '
```

The filter clause tree has the same doubly-nested shape as a condition, and its LEFT operand is read
against each item of the root. The corpus writes it as the item's full path with the root as prefix
(4,951 of the 6,501 corpus filter left operands), as the root itself for the item as a whole (1,181),
or as a bare field of the item (188, such as `brand` under root `modules`). None of the 6,501 is
`.`, which is what this page showed here until 0.21.0:

```yaml
complex:
  root: Endpoint
  filters:
  - - operator: isEqualString
      left:
        value:
          simple: Endpoint.OS
        iscontext: true
      right:
        value:
          simple: Windows
```

An operand with `iscontext: true` names a context path; without it the value is a literal. Where the
path is read from depends on where the operand sits. No upstream document describes `iscontext`, so
the rule below is REASONED from the corpus's shape, and the linter follows it:

- The LEFT operand of a FILTER is read against the item being filtered. Nothing offline knows an
  item's fields, so the linter resolves nothing there; resolving left operands as roots raised 108
  false ERR-015 across the corpus. One exception: `inputs.X` on the left still reads the input X. It
  only ever appears under a root that is itself an input, and it counts for ERR-016 and ERR-017.
- The RIGHT operand of a filter is an absolute context read. None of the 694 corpus right operands
  is written with the root as prefix; they are inputs, Set keys and other roots.
- A condition clause, a loop's exit condition and a transformer argument have no item, so their
  operands are absolute reads as well.
- A field under an input is not part of its key: `inputs.File.EntryID` reads the input `File`. A DT
  selector is not part of the path: `File(val.Malicious).SHA256` reads `File`.

What that leaves unchecked, stated so nobody relies on it:

- A typo in a filter's LEFT operand. More than half of the corpus's context operands sit there.
- An operand written `${...}`. Like any `${...}` inside a string, it marks the inputs it names as
  used and resolves nothing, so ERR-015 and ERR-017 do not see it. Checking it newly failed upstream
  playbooks nobody has classified, so it stays out.
- In a playbook that calls any sub-playbook, an operand naming nothing is WARN-010 rather than
  ERR-015, because the linter reads one file and cannot prove the sub-playbook does not write it. A
  warning does not change the exit code, so a build gated on the exit code passes it.

Concentration is heavy. Across the corpus `uniq` (3,129), `concat` (953) and `append` (647) dominate the transformers, and `isEqualString` (3,198) dominates the filters. An operator outside the vocabulary is reported as WARN-005 or WARN-006 -- a warning, not an error, because the platform gains operators faster than a snapshot can track.

A frequency table is not a semantics table, and one pair has to be stated in full because half of
it is worse than none. These two are OPPOSITES, and each has produced a total, silent failure on a
live tenant:

- `isExists` asks whether the KEY IS PRESENT. It is TRUE for `[]`, `false`, `0` and `""`.
- `isNotEmpty` asks whether the VALUE IS TRUTHY. It is FALSE for `[]`, `false`, `0` and `""`.

Reaching for `isNotEmpty` as the safer one is the mistake. The question is never which operator is
safer. It is: ARE FALSY VALUES LEGITIMATE DATA HERE?

Threading a row-aligned argument where a `false`, a `0` or an empty string is real data -- use
`isExists`. Splitting on whether a list-valued field holds anything, where empty MEANS nothing --
use `isNotEmpty`.

Both failures are reported from the same pack. With `isExists` where `isNotEmpty` was needed: an
issue naming no asset still CARRIES the `asset_ids` key holding nothing, so it stayed on the
has-an-asset path and contributed no asset beside itself, which is how a parallel-list fan-out
acquires a length mismatch. With `isNotEmpty` where `isExists` was needed: an alignment precondition
in front of a nine-list fan-out threaded fields whose healthy value is boolean `false` -- not in the
catalogue, not exploitable, package not loaded. It discarded exactly the population the playbook
existed to act on. The selection emptied, every downstream branch reported that nothing qualified,
and the run finished green.

The same field, tested two ways, differing only on the records that are about to break everything
downstream. Choosing by corpus frequency picks the wrong one about half the time -- and for the
record the two tables do not even agree with each other: among filters `isNotEmpty` runs 982 against
`isExists` 108, among conditions 2,391 against 1,280. Neither number says what either operator
means.

The scaffolder will not make this choice for you. A condition clause in a spec must carry its `op`,
and one without is refused rather than defaulted: any default is one of these two operators, and so
wrong on exactly the records this section is about. Up to 0.20.0 an omitted `op` became
`isNotEmpty` without a word, and the playbook linted clean. The refusal message branches: a clause
with a `right` or `rightctx` is asked for a comparison, and one without is given the choice between
these two. The refusal covers spec condition clauses only. An operator inside a `filters` block
written into a `complex` argument is passed through as written, so it is always the author's own,
and both failures above were operators written into filters.

Two cautions on the vocabulary. The corpus contains namespaced aliases for the same operator (`isExists` 1,280 alongside `general.isExists` 88), so both forms are legal and the plain one is conventional. It also contains literal UUIDs sitting in the `operator` field of shipped content -- broken items that were published anyway. `assets/operators.json` excludes UUID-shaped entries and anything seen only once.

## Practical rule

Before writing a task that reads a path, run the lookup for the command that is supposed to write it. If nothing writes it, one of three things is true: the wrong command was chosen, a task is missing, or the value should have been a playbook input. All three are cheaper to find now than after deployment.
