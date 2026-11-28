<!--
SPDX-FileCopyrightText: GoCortexIO
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Run history, and how to build a playbook that can be debugged

In this format, failure is silent. Nothing errors. Design every playbook so the run history can tell
you which branch it took, and treat any branch you have not SEEN execute as untested.

That sentence is the whole page. What follows is why it is true and what to do about it.

Everything here was measured on a live tenant across roughly thirty releases of one pack in a day,
by the session that built it. It is reported knowledge rather than corpus knowledge: this bundle
cannot check any of it, because every check here is offline and static.

## Why "did it error?" is the wrong question

Of the defects that pack hit in twenty-four hours, not one raised an error, not one was caught by
the linter, and not one was caught by a release gate. Several read as SUCCESS in the run history:

- a source filter matching nothing returns a clean finish, identical to a drained queue (a canary
  query, a design in [context-and-dataflow.md](context-and-dataflow.md), is one way to tell them
  apart)
- a guard that stops without marking reports success on every run, forever
- a transformer that does nothing returns its input, so every non-empty check passes
- an accessor that resolves to nothing leaves an empty slot in an otherwise correct note
- a sub-playbook called per item, looped or nested, whose context accumulates writes text that is
  wrong only from the second item onward

So "did it error" is the wrong question and "did the operator notice" is worse. The only question
that works is: which branch did each task take, and is that the branch I expected. That question can
be answered from the dataset every few minutes without a human, which is what makes unattended
iteration possible at all.

## Why a selection is empty or stuck: the funnel

When a selection returns nothing, or returns the same items every run, one counts-only query shows
which filter is responsible. Turn each selection filter, in the playbook's own order, into a
cumulative 0/1 flag, and sum the flags:

```
dataset = <the selection's dataset>
| alter f1 = if(<first filter>, 1, 0)
| alter f2 = if(f1 = 1 and <second filter>, 1, 0)
| alter f3 = if(f2 = 1 and <third filter>, 1, 0)
| comp sum(f1) as after_f1, sum(f2) as after_f2, sum(f3) as after_f3
```

Each column counts the items that survive up to that filter, so the drop between two columns is what
that filter removes. Copy each filter's text from the playbook rather than retyping it. The last
column must equal the playbook's own count BEFORE its per-run cap, or carry the cap as the final
flag; if it does not, the funnel is not the playbook's selection and says nothing about it. Every
label in it is a literal written in the query, never a value read from the data. Being counts-only,
it is safe to hand to someone to run where the data is not yours. Used once, on 2026-11-07, where it
reproduced a playbook's selection filter by filter.

## A command in the War Room can look cut at 200 characters

A long XQL query in a task can look truncated in the War Room when it is not. One display stopped
at exactly 200 characters (reported by the pack-building session); that the War Room shows only the
first 200 characters of a command is inferred from that one display. Before hunting a truncation,
count the visible length, and if it is exactly 200, read the full query from the task itself.

## The run history is the test suite

`dataset = playbook_tasks` records `task_name`, `conditional_path`, `task_status`, `duration` and
`entity_id`. It NEVER records context values. Design for that from the first task, because
observability cannot be added after a defect.

For a playbook started from an issue, `entity_id` is that issue. The dataset has NO `issue_id`
column, and a query that filters or groups on one is refused with `unknown field issue_id`
(reported by the pack-building session). To read the runs behind an issue, filter on `entity_id`.

That is also how to judge whether a START from outside ran, because the start call's reply is not
evidence. The bulk form of `/xsoar/inv-playbook/new` replied 200 `{}` whether or not the playbook
ran, and the path form replied 200 with a body and the playbook ran (reported by the pack-building
session, one tenant). Judge every start by the target's rows here, on the issue's `entity_id`, and
where the issue has run that playbook before, by its rows after the start time; see "Starting an
adopted playbook on an existing issue from outside" in [drain-playbooks.md](drain-playbooks.md).

Three consequences, each of which produced a wrong conclusion before it was understood:

- `entity_id` is PER RUN, not per job. Group by it, or every aggregate silently mixes runs,
  families, and both sides of a deploy. Grouping by it separates runs only where each run has an
  `entity_id` of its own, as a job's runs do: each opens its own investigation (see
  [drain-playbooks.md](drain-playbooks.md)). A playbook started from an issue records the issue,
  so several runs on ONE issue share its `entity_id`, and grouping by it does not separate them.
  That case has now been seen: six starts of one playbook on one issue, on one tenant, were read
  from that issue's rows and told apart by time, one run per start (reported by the pack-building
  session). Separate such runs by time.
- Task names are SHARED between playbooks built from the same shape. If two families both carry a
  task called "Record the configuration this run used", a count of it is both families added
  together.
- A task logs when it COMPLETES. Reading during a run shows a partial picture that looks like a
  stall. Two runs were declared stalled that had finished seconds after they were looked at.

Two more to plan for, neither of which has yet produced a wrong conclusion here:

- A JOB's run records its own investigation as `entity_id`, not the issues it wrote, so which run
  wrote which issue can be read only by TIME: on one lab tenant an issue's last-modified time fell
  within about a second of the write task that changed it. That is an inference, not a join, and
  a claim built on it says so (see "How to know a fix worked" in
  [drain-playbooks.md](drain-playbooks.md)).
- Once a run has closed, some of its parent's tasks can appear TWICE, two rows in the same second:
  on the run observed, the tasks before scoring, while its scoring, closing and final tasks each
  appeared once (OBSERVED on one lab tenant; that they record one execution and not two is
  REASONED). Count distinct tasks per run, or count runs, never raw rows.

## Every branch is untested until the dataset shows it executed

Not "the linter passed". Not "it is obviously fine". Diff what the SPEC declares against what the
dataset shows ran:

```
dataset = playbook_tasks
| filter task_playbook_id contains "<pack prefix>"
| comp count() as n by task_playbook_id, task_name, conditional_path, task_status
```

over a long window -- a year -- and compare it against every task name and every condition's `next`
labels in each spec. Count a regular task's `#error#` as taken when the task ever had status
`Error`. Do not count a condition's that way: the probed condition showed Task Error and the run
stopped there with its `#error#` route unused, one run ([task-types.md](task-types.md), "A
condition does not take its error route"). Whether `playbook_tasks` records such a condition, and
with which `task_status`, was not read; if it appears as `Error`, count the run as stopped, not as
a fault path walked.

EXCLUDE TITLE TASKS FROM THE MATCH. They are recorded with an EMPTY `task_name`, so a match by name
reports every signpost as never executed. That lands hardest on the terminals: a playbook usually
ends on a title, so the "finished" node an author most needs to see run is the one a by-name match
hides. On one pack that was 24,559 unmatchable executions.

An earlier version of this page gave a query grouped only by `task_name` and `conditional_path`,
and said anything absent had never executed. That was wrong for exactly this reason, and it shipped.

Whatever remains after the exclusion has genuinely never run. On one pack with hundreds of green
runs behind it that was 37 tasks and 17 branches: every fault path, the residue sweep, the brake,
the drained-queue exit and the dry-run hold. The residue sweep's FIRST execution failed instantly
and stopped the playbook. On another it was a whole feature -- threat intelligence, 10 tasks -- that
had never run once across roughly 190,000 task executions, because its switch ships off. Nothing
else would have surfaced that.

This is the same argument as LAW P19 and the same argument as ERR-025. A path the graph declares and
never walks is a promise nobody has tested.

## Force the branches you cannot wait for

A branch that fires only on a rare condition will not fire during development. Make the condition
happen, deliberately, one input at a time, then restore it:

- to prove a threshold discriminates, move it to the floor so everything fails it
- to prove a ceiling fires, set it to 1
- to prove a brake fires, set its threshold to 1; then separately set it to a value where the two
  plausible readings DISAGREE, to learn which one the platform uses
- to prove a write gate holds, close it

Each is one input, one deploy, one observation, one restore, and each takes minutes. The threshold
test is the one worth making routine: six issues closing proves nothing, because a comparison that
can only return true also closes six. Floor the bar, watch the holds appear, restore it, and only
then is the comparison proven.

Forcing cannot prove a rule about TIME, a settle period or an age gate, because it moves the
threshold instead of letting time cross it. That needs fictional cases timed to cross the boundary
while a run is watched; see "How to know a fix worked" in [drain-playbooks.md](drain-playbooks.md).

## Make an unobservable value observable by turning it into a branch name

Since the history keeps branch names and never values: write a condition whose LABELS are the
candidate answers, route every branch to the same next task, and read the answer out of the history.
It decides nothing and costs one condition.

Used four times in a day, each time decisively: it recovered a platform string nothing documents (a
source sent in as one name comes back reported as another, both accepted silently); it established
WHICH WAY a count comparison failed when the failure was the same branch either way; it proved a
transformer was a no-op rather than merely non-destructive; and it proved a comparison was numeric
rather than lexicographic, by choosing a threshold where the two readings disagree.

This is the one exception to step 9, never put a probe inside a deliverable. That rule exists
because a large playbook carrying an open question FAILS AS A UNIT: the probe that prompted it was
an unresolved sub-playbook reference, and it took the whole upload down twice. A condition whose
labels are candidate answers cannot fail an import, resolves nothing, and asks its question at RUN
time rather than at import time. The rule is about import risk, and this carries none.

## Ship a new playbook with its write gate closed, and record what the run was configured with

Mint the dry-run input true as the SHIPPED DEFAULT for anything new. Not "remember to set it" --
shipped closed. Route every write in the pack through one sub-playbook, and hold there on two
conditions: a service identity that is not the placeholder, and the dry-run input being the exact
string "false".

A first run that cannot write is a free test of everything except the write. The family that shipped
closed was wrong four times and cost nothing; the family that did not wrote wrong data to twenty
real issues on its first live run.

A gate is only a gate if it holds when its value never arrives. Test the HOLDING branch before
trusting it. Comparing against the exact string "false" is what makes an input that resolves to
empty hold rather than write.

Then the half that is easy to miss, because it is the same gate failing the other way. A deploy has
been observed resetting an input to its shipped default, and observed leaving it alone, on one
tenant in one morning, with no rule separating the two. With the gate shipped closed, that means any
deploy can silently RE-CLOSE it on a working pack, which then reports a clean finish on every run
while writing nothing. That is the failure this page opened with, caused by the control meant to
prevent it.

The answer is not to ship it open. It is that shipping closed is only half a law: the run must also
RECORD the configuration it used, in one task, before the first command, so an aborted run still
says what it was configured to do. Without it, a run that wrote nothing because the gate was closed
and a run that wrote nothing because the queue was empty are the same green investigation.

## Verify on a deliberately small slice before widening

When you cannot test without writing -- and note content is exactly that -- set the per-run limit to
1 or 3 first. A defect then costs three records instead of twenty.

A small slice limits what a defect costs. It is not evidence that a defect is absent, and there is
one kind a slice of ONE cannot show at all: context accumulating, because a sub-playbook's context
persists for the run and the first item is the only one that finds it empty. Test for
accumulation at batch scale and read the result across the batch. The signature is a per-item field
that grows monotonically in write order -- one entry, then two, then three. Reported from a live
tenant, where almost every issue one pack had written carried it. See
[context-and-dataflow.md](context-and-dataflow.md).

## Never upload while a run is in flight

A run whose playbook is replaced mid-execution stops between its loop finishing and its closing
tasks, logs no terminal, and the job then waits for a completion that never comes. One sat wedged
for fifteen minutes. Check first, every time:

```
dataset = playbook_tasks | fields _time, task_name | sort desc _time | limit 3
```

If the newest row is seconds old, wait.

And the half nothing warns you about: a playbook open in the console EDITOR is a second writer to
the same object. Saving it writes that snapshot back and silently discards your upload. Neither side
reports a conflict.

After the upload, check ADOPTION before reading a non-run as evidence about anything else. A
re-upload has been seen to un-adopt a playbook that was already adopted, and starts made while a
playbook was unadopted were seen not to run (that adoption was the cause is REASONED); the
signatures are in [drain-playbooks.md](drain-playbooks.md).

## What proof looks like here

A count either side of a timestamp, taken from the dataset, not an argument:

```
before: 144 wrong holds, newest one timestamped T-21min
fix tagged:                                    T
after:  zero wrong holds
```

Every wrong hold predated the fix. That is the shape to reach for, and it is worth more than any
amount of reasoning from the diff -- four successive diagnoses reasoned from the diff were all
wrong, each costing a release, before the dataset settled it in one query.
