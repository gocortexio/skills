<!--
SPDX-FileCopyrightText: GoCortexIO
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Task types

The schema declares eight; six appear in the reference corpus. Counts are over 25,620 corpus tasks in 1,635 playbooks, as `assets/operators.json` records them (`task_types`, and `corpus_tasks` in its `_meta`).

| Type | Count | Share | What it is |
| --- | --- | --- | --- |
| `regular` | 10,560 | 41.2% | Runs a command, an automation, or nothing (a manual task). |
| `condition` | 5,905 | 23.0% | Branches. |
| `title` | 5,029 | 19.6% | A labelled divider. No behaviour. |
| `playbook` | 2,159 | 8.4% | Runs a sub-playbook. |
| `start` | 1,635 | 6.4% | Entry point. Exactly one per playbook. |
| `collection` | 332 | 1.3% | Asks a human, through a survey form. |

`section` and `standard` are legal per the schema and absent from the corpus. Do not emit them without a reason.

## Boilerplate

Every task carries a block of housekeeping keys that hold the same value almost everywhere. These are not decisions; they are the defaults the editor writes. `assets/task_defaults.json` holds them and `scaffold_playbook.py` applies them.

```yaml
separatecontext: false
note: false
timertriggers: []
ignoreworker: false
skipunavailable: false
quietmode: 0
isoversize: false
isautoswitchedtoquietmode: false
continueonerrortype: ''
```

One value differs by type, and it is the one worth remembering: a `playbook` task sets `separatecontext: true` (87 per cent of corpus sub-playbook tasks), because a sub-playbook runs in its own context by default. Every other type sets it false. That own context is ONE context for the whole run, not a fresh one per call, so a sub-playbook called per item accumulates what every earlier call read; see [context-and-dataflow.md](context-and-dataflow.md).

## start

One per playbook, conventionally id `"0"`, named with an empty string. It carries `nexttasks` and nothing else of substance.

```yaml
'0':
  id: '0'
  taskid: <uuid>
  type: start
  task: {id: <uuid>, version: -1, name: '', description: '', type: start,
         iscommand: false, brand: ''}
  nexttasks:
    '#none#': ['1']
```

## title

A divider. It has a name, no script, and usually a single `#none#` branch. 31 per cent of corpus title tasks have no `nexttasks` at all, which is how a terminal node is written -- a playbook ends on a title with nowhere to go.

Titles are worth using. They are the only structure a reader gets in a long playbook.

## regular

Runs one of:

- An integration command: `task.script: '|||xdr-get-endpoints'` with `iscommand: true`. The empty brand before `|||` lets any enabled integration providing the command serve it.
- A server Builtin: `task.script: 'Builtin|||setIncident'`.
- An automation: `task.scriptName: 'IsIntegrationAvailable'`, or the bare `task.script: 'Set'` form.
- Nothing. A task with no script is a manual task: the playbook pauses until an analyst completes it. This is how an approval gate is written without a data-collection form.

Arguments go in `scriptarguments`, keyed by the command's own argument names. Resolve those names with `lookup_command.py`; a wrong one is accepted silently and ignored.

```yaml
scriptarguments:
  hash_list:
    complex:
      root: inputs.FileSHA256
  comment:
    simple: Blocked by the Malware Response playbook
```

## condition

Branches on either a conditions block or a script's result.

The conditions form declares labels, each with a clause tree. The nesting is two levels deep and
the OUTER list is AND, the INNER list is OR -- a list of AND groups, each holding a list of OR
clauses. So `[[A, B], [C]]` means `(A OR B) AND C`.

THIS PAGE STATED IT BACKWARDS UNTIL 0.6.1, and an inverted safety condition fails open. The
correction rests on a measurement over all 1,636 shipped playbooks rather than on a reading.
Classifying every condition label as MULTI-OUTER (more than one outer group, after discarding
groups that are byte-identical duplicates) or SINGLE-GROUP-MULTI-CLAUSE, then asking whether the
task NAME contains "and" or "or" -- authors name a condition after what it means:

| Shape | name says "and" | name says "or" |
| --- | --- | --- |
| clauses split across outer groups (604 labels) | 141 | 15 |
| clauses in one group (406 labels) | 2 | 33 |

A double dissociation across 1,010 labels. Both arms are predicted by outer-AND/inner-OR and both
are contradicted by the reverse, and the second is the sharper: only 2 of 406 single-group
multi-clause conditions are named "and". Reported by the pack-building session, 2026-09-17.

THE EXAMPLE BELOW CANNOT TEST EITHER READING -- one outer group holding one clause -- which is
how the wrong sentence survived seven versions beside it. Nothing else in the bundle constrains
it: `lint_playbook.py` checks that every label has a branch and never inspects boolean structure.
A two-group example is worth adding the next time somebody has a verified specimen to hand.

```yaml
conditions:
- label: yes
  condition:
  - - operator: greaterThanOrEqual
      left:
        value:
          complex:
            root: DBotScore
            accessor: Score
        iscontext: true
      right:
        value:
          simple: '3'
nexttasks:
  'yes': ['9']
  '#default#': ['18']
```

Every declared label needs a branch of the same name (ERR-008). Quote `yes` and `no`: unquoted, YAML 1.1 resolves them to booleans and they stop matching the label beside them. See [gotchas.md](gotchas.md).

`scaffold_playbook.py` writes only the shape of the example above: each spec `conditions` entry becomes its own label holding exactly one clause. It cannot write a label whose clause tree holds more than one clause, so neither the AND nor the OR form can come from a spec. Write either as condition tasks in sequence, one clause each: for A AND B, A's `yes` leads to the task testing B; for A OR B, A's `#default#` does, and both `yes` branches lead to the same next task.

The script form delegates the decision. `IsIntegrationAvailable` is the common case, returning `yes` or `no`:

```yaml
task:
  scriptName: IsIntegrationAvailable
  type: condition
scriptarguments:
  brandname:
    simple: Cortex XDR - IR
results:
- brandInstances
nexttasks:
  'yes': ['3']
  'no': ['21']
```

In the corpus measured for 0.1.0, before the rebuild the table above comes from, 4,842 condition tasks use a conditions block, 543 a `scriptName`, 96 a `script`, and 446 carry neither -- those branch on nothing and are defects.

### A condition does not take its error route

OBSERVED on the owner's tenant on 2026-10-31, in one run of a pack session's probe. A condition
carrying `continueonerror: true`, `continueonerrortype: errorPath` and `nexttasks` holding its
label, `#default#` and `#error#`, whose `isAfter` operand was text that is not a date, showed Task
Error and the run stopped there. Neither `#error#` nor `#default#` was taken. What else ran:

- The same `isAfter` as a filter in a REGULAR task (`SetAndHandleEmpty`) carrying
  `continueonerror` and `errorPath`: "Failed to parse argument", and the `#error#` route was taken.
- `match` against the invalid pattern `(` did not fault: the condition evaluated to None and took
  `#default#`. So an invalid pattern can send a run down the default branch with no error at all
  (one pattern, one run), which is the silent wrong branch, not a harmless one.
- The upload accepted the `#error#` branch on the condition; it simply was not taken.

Not probed: other operators, a numeric test on text (not reached, the session reports, because the
run had stopped), a scripted condition, and `continueonerror` alone on a condition with no
`errorPath`. The pack session traced a 36.7-hour stall of a time-triggered Job on 2026-10-19 to
the same mechanism; that the Job then waits for the stopped run to close is the rule in
[drain-playbooks.md](drain-playbooks.md), reasoned rather than observed here.

So keep a comparison that can fault out of a condition (LAW P24):

1. Run it in a REGULAR task carrying `continueonerror: true`, `continueonerrortype: errorPath`
   and an `#error#` branch, the keys the probed task carried. That covers parsing a date, which
   faulted; parsing a number or a duration from an input or a returned value is the same shape and
   is REASONED, not probed.
2. Have that task write a key only when the comparison held.
3. Clear the key, or force-set it, before that task, so no earlier value can stand in for it.
4. Let the condition that consumes it test only `isNotEmpty` or `isEmpty` on the key.

Only step 1 was observed. Steps 2 to 4 are the design that follows from it, and no run has walked
them end to end; until one has, LAW P21 holds them untested. The condition example above compares
a returned `DBotScore.Score` to a number. Whether a non-numeric value there would fault was not
probed; the score is numeric when the reputation command returns one, and P24 applies wherever the
value may not be.

The linter cannot see which operand will fault, because that depends on the value at run time. It
reports a condition that declares an error route (WARN-019), the shape an author writes when
believing the condition is protected, and keeps refusing one that declares `errorPath` with no
branch (ERR-025), with advice not to build it. Over the top-level corpus glob of the checkout
measured for 0.23.0, 1,636 playbooks, there are 5,907 condition tasks, a different measurement
from the 0.1.0 one above; none names `errorPath` or carries `#error#`, and neither do the five
nested playbooks the larger count includes.

## playbook

Runs a sub-playbook named by `task.playbookName`. Sets `separatecontext: true`, and in 1,881 of the 2,160 corpus sub-playbook tasks carries a `loop` block, 1,169 of them exactly this one:

```yaml
loop:
  iscommand: false
  exitCondition: ''
  wait: 1
  max: 100
```

That block calls the sub-playbook ONCE, and it is what the scaffolder emits on every `playbook` task. To run the sub-playbook once per element of its list arguments, say so on that task in the spec:

    "loop": {"forEach": true, "max": 250}

The spec's keys are merged over the block above, and `forEach` is written last, which is where 59 of the 67 corpus forEach blocks put it. The scaffolder never infers a loop from the task type. Which call fans out is the author's decision, and only the spec keeps it across a re-scaffold: a `forEach` added to the YAML by hand is gone after the next one, and the file lints clean either way. Reported by the pack-building session: restoring the key by task type across a pack set it on calls that must not loop, and that linted clean too.

`max` is required beside `forEach: true`, so the cap is chosen rather than inherited. This departs from the simplest form, `{"forEach": true}`, on evidence: in the pack-building session's shipped playbooks a chosen cap gave way to the default without anyone choosing it, and a restore step written to keep the chosen value could not, because the scaffolder had already written `max: 100`. That `max` stops a forEach at that many elements is this bundle's reading of the corpus default, not an observation, and what `max: 0` means is not established: five corpus forEach loops carry it, and four of their task descriptions say they loop through a list. See [context-and-dataflow.md](context-and-dataflow.md) for sizing it.

A spec may set `forEach`, `max` (a whole number, 0 or more) and `wait` (a whole number, 1 or more). Any other loop key is refused, and so is a `loop` on any other task type. Measured over the 1,881 corpus loop blocks, every one on a `playbook` task: 67 carry `forEach`, always true; `max` is 100 on 1,293 and 0 on 393; `wait` is 1 on 1,863; `exitCondition` is empty and `iscommand` false on every block that carries them, so neither is a decision. `builtincondition` (22 blocks) is the exit condition of the loop-until form, which the scaffolder does not build. `scriptArguments` (54) sits only on single calls, never beside `forEach` or `builtincondition`, and what the platform does with it is not established.

### A loop over an empty list

A `playbook` task is a CALLER, so a `required` input on the sub-playbook is enforced against it, and against what the argument RESOLVES to at run time rather than whether it is bound. Reported from a live tenant: a looping task whose list arguments were all bound, but resolved empty after the filters inside them, failed and stopped its caller with

    Missing required input(s) [...] - stopping playbook execution

naming the required inputs in the brackets.

What that shows is narrower than "an empty loop fails". The same task also carried scalar arguments bound to inputs with defaults, and the loop length is set by the LONGEST argument, so the likelier reading is ONE iteration with the list inputs blank, refused because they were required. Not observed, either way: whether a loop whose every argument is empty runs zero times; what happens when the child's inputs are NOT required, where the likely result is one call on a blank item, which is worse, because nothing stops; and whether `continueonerror` would carry the caller past the failure, since the task that failed did not set it.

So gate every loop over a list that can be empty, and a scheduled run often has nothing to select (LAW P19):

- The condition tests the value the loop ITERATES, after every filter in the loop's arguments. A condition on the READ is not enough. The pack that found this already had one, on the read, and the filters inside the loop task's own arguments emptied the read after the condition had passed it. Its fix selected once into one key, tested that key, and bound the loop to it.
- The operator is `isNotEmpty`, which is false both for an absent key and for `[]`. `isExists` is true for `[]`, so it passes the case the gate exists for.
- The empty case goes to its own end task, so a run that had nothing to do reads differently from one that did it.

In a job, a run stopped here never reaches its close, so by the rule in [drain-playbooks.md](drain-playbooks.md) the job would not fire again. That step is reasoned, not observed. Nothing in the message is specific to loops, so expect the same refusal from a single call whose required argument resolves empty; that is reasoned too.

### Inputs and outputs

Inputs are passed through `scriptarguments`, keyed by the sub-playbook's input names. A sub-playbook's outputs cannot be resolved from the parent file alone, so the linter reports WARN-011 rather than guessing what it writes. That holds for every call, including one to a playbook in the same pack: the linter reads one file. A task that names its child by `task.playbookId` alone, which 271 corpus tasks do, is treated the same way.

## collection

Asks a human. Carries `message` and `form` blocks and writes the answers into context under the FORM's title, so a downstream task reads `<form title>.Answers`. Measured over the upstream checkout used for 0.21.0: of the 277 form tasks whose title differs from the task name, 227 are read as `<form title>.Answers` and 5 as `<task name>.Answers`. This page said the task name until 0.21.0. The scaffolder writes the spec's form title when one is given and the task name otherwise, and the linter accepts both. It builds a form on a `collection` task only, and refuses a spec `form` on any other task type rather than dropping it. That path appears in no output declaration anywhere, which is why a naive dataflow check reports it as unresolvable.

Use one when the playbook needs a decision with structure. For a plain approval gate, a manual `regular` task is lighter.
