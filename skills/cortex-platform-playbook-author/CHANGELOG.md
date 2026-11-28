<!--
SPDX-FileCopyrightText: GoCortexIO
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Changelog

Per-version change history for the `cortex-platform-playbook-author` bundle. The current version is declared in the `SKILL.md` frontmatter; this file is not loaded at runtime and exists for provenance.

## 0.24.3

THE STATED FIGURES MATCH THE SHIPPED ASSETS, THE CATALOGUE SAYS WHICH SNAPSHOT IT IS, AND THE
TEST COMMAND RUNS THE WHOLE SUITE. Four things a reader could check and find wrong are
corrected, with four smaller ones beside them. Patch: wording only, in the card, the README, the
tests page, nine reference pages, the comments, docstrings or help text of four scripts and the
build tool's docstring; no asset changes, and no check, code, law or behaviour changes.

- The command count. `SKILL.md`, `README.md`, `references/validation-codes.md`,
  `references/context-and-dataflow.md` and a comment in `scripts/lint_playbook.py` said the
  catalogue holds 13,807 commands, the count before the 0.10.0 rebuild. The shipped asset holds
  13,749, as the card's Assets section and `references/command-index.md` already said. The
  dataflow page's "139,658 such declarations" is now the 82,123 output paths the loader yields
  across those commands, with a pointer to why a `thin` record carries none.
- The corpus figures. `SKILL.md` and `README.md` said the assets were derived from 1,156 packs,
  1,641 playbooks, 25,699 tasks, 1,335 integration definitions and 1,440 automation definitions,
  and `references/layout-geometry.md` measured its grid over 32,828 parent-to-child edges. The
  0.10.0 rebuild rewrote the vocabularies and the layout geometry as well as the catalogue, and
  the shipped assets record 1,635 playbooks, 25,620 tasks, 32,729 edges, 13,749 commands from
  1,311 brands and 1,438 automations, and no count of packs or of integration definitions. Both
  pages now give those figures and the asset field each is read from; `references/task-types.md`
  restates its table, and `references/layout-geometry.md` its counts, from the same fields; and
  `references/playbook-structure.md` says its frequencies come from the 0.1.0 measurement, which
  no asset records. The live-brand split in `SKILL.md`, `references/command-index.md` and the
  build tool's docstring said 549 of 1,310 brands, with the other 761 carrying existence only.
  The index names 1,311 brands, and `thin` is set per command, not per brand: a command that is
  not deprecated and that no live brand provides is thin, 5,705 of them (`thin_commands`), so a
  brand that is not live keeps full detail on a command it shares with a live one. All three now
  state the rule per command and give that count. A figure measured over a different checkout --
  the linter's calibration for 0.21.0 and 0.22.0, the form-title count, and, for 0.1.0, the YAML
  reader's round trip, the absence of anchors and the build tool's agreement with PyYAML -- keeps
  its result and names the release it was measured for, without a corpus size no asset records.
  `assets/builtin_commands.json`, hand-curated and not rewritten by the rebuild, still records
  the 1,641 playbooks it was mined from, and the README and the card now say so, and that it was
  mined for 0.1.0 from a different checkout from the one the rebuild read.
- Where the catalogue comes from. `README.md` called it derived from the public
  `demisto/content` repository and gave no date. It is a snapshot, and the asset records no date
  of its own: it was rebuilt for 0.10.0, on 2026-09-01, from master as it stood on 2026-07-24,
  and it also carries six `portkey-*` commands from demisto/content pull request 45228 (Portkey
  API), an open public contribution not yet merged. `README.md`, a new section of
  `references/command-index.md` and two sentences in the card now say so, and what follows from
  it: a command added upstream after that date is reported as unknown, and a tenant has the six
  only once that contribution's pack is installed. The same rebuild dropped 64 command names
  that 0.1.0 to 0.9.x carried, none of them on master at that date. The 0.10.0 entry below says
  all 13,749 commands are still present by name, which is true of that release's compaction, as
  it kept every name the rebuild read; it does not say that the rebuild itself took the count
  from 13,807 to 13,749. That entry is left as written.
- Running the tests. `SKILL.md`, `README.md` and `tests/README.md` gave
  `python3 -m unittest discover` and called the suite standard-library only. The shared standard
  suite and the banner test are written for pytest, so without pytest that command failed to
  import one file, and with it installed it skipped 20 of the 173 tests without saying so. All
  three now give `PYTHONDONTWRITEBYTECODE=1 python3 -m pytest tests -q -p no:cacheprovider`,
  say that the variable and the flag keep `__pycache__` and `.pytest_cache` out of the bundle,
  and say that pytest is needed for the suite, not for the scripts. The README and the build
  tool's docstring called that tool the one file that uses a third-party package, and
  `scripts/_pbyaml.py` said the bundle depends on the standard library alone; the first two now
  say it is the one outside `tests/`, and the third that the bundle's scripts do.
  `tests/README.md` also describes those two files now, and no longer says the corpus round-trip
  of the YAML reader runs at build time: it was measured, and no shipped tool repeats it.
- `lookup_command.py --brand` lists the commands of every brand whose recorded name contains the
  text. `SKILL.md` and the script's help now say so, with the case that misleads: CrowdStrike's
  main integration is recorded as `CrowdstrikeFalcon`, so `--brand "CrowdStrike Falcon"` lists
  only the other CrowdStrike integrations. The matching itself is unchanged.
- The scaffolder writes one clause per condition label. `references/task-types.md` and the spec
  format in `scripts/scaffold_playbook.py` now say so, and how to write an AND or an OR as
  condition tasks in sequence.
- `scripts/_pbyaml.py` pointed at a test file that never existed; it now names
  `tests/test_pbyaml.py`.
- Three phrases that pointed at the project's own process, two in the card's decisions table
  and one in `references/drain-playbooks.md`, are reworded without changing what they say: the
  declined anchor-guard wrapper keeps its verdict and its date, Trigger authoring is paused by a
  project decision of 2026-08-08, and the drain page's rule is the standing rule.

## 0.24.2

AN AUTOMATION RULE THAT RUNS A PLAYBOOK COMPETES WITH ONE THAT RUNS A PROMPT.
`references/platform-issue-context.md` gains one paragraph in "Prefer the trigger to an input",
beside the start from outside: the platform documents (read 2026-11-22) that an automation rule
fires once, at an issue's initial ingestion, and that only the first matching rule runs, playbook
rules included, so an Agentic Response prompt rule ordered ahead of a playbook rule means the
playbook rule never runs for that issue. The paragraph states the two documented facts it relies
on, dated as `cortex-platform-agentic-response` dates them, and names that bundle as their holder.
Patch: wording only, in one reference page; no check, code, law or count changes.

## 0.24.1

THE BUNDLE SHIPS, AND WORKS, WITHOUT THE PACK-BUILDING HARNESS. The owner ruled on 2026-11-22 that
an instrument may name another instrument but not the harness, while the harness names the
instruments it dispatches to, so every instrument ships on its own. This bundle named the harness
in three places, and elsewhere pointed at it through its laws, a phase, its gate and a version
number. Each sentence is reworded to keep its meaning, and where this bundle relied on a fact
only the harness stated, the fact is restated here. Patch: wording only, in five reference pages,
the card, the linter's comment and three test docstrings, plus the two shared console files and
the standard suite every bundle carries (below); no check, code, law or count changes, and the
shared standard suite now passes here, its new test included. Older entries
below are left as they were written.

- `SKILL.md`: the declined anchor-guard wrapper keeps its verdict and its date, DECLINED,
  2026-08-31, now "in reply to a routing note". The Trigger row says authoring is paused "by the
  owner's decision of 2026-08-08" rather than "upstream".
- `references/platform-issue-context.md` restates the mechanism instead of citing another
  bundle's law for it: the platform pastes the resolved value into the query text, and a value
  carrying a quote ends the literal, with a pointer to `gotchas.md` for the rule and its one gated
  case. The correlation form of the emit rule, and the actor, source address and account carried
  on every row, are attributed to `cortex-platform-correlation-author`, which states both.
- `references/gotchas.md`, the context value spliced into an XQL string literal: the page says
  this bundle's linter checks neither the shape nor the six clauses of the character gate, and
  that a release gate walking the task graph can; the rule's history is told without another
  bundle's version number; and "correctness of the value" now names the run that checks it, the
  same query on the same closed window with every issue-bound input replaced by what the platform
  sends when it does not resolve, rather than a phase of the harness. The capped-input section
  points at the "character gate below".
- `references/drain-playbooks.md`: one-pass scoring, the packed item and the scoped history read
  call it the character gate and "the rule", and a newly added playbook passes "a release gate".
  `references/run-history.md` and `references/context-and-dataflow.md` likewise say "a release
  gate".
- The linter's law-register comment, the law-register test, the source-file helper and the
  WARN-013 depth test state their principle or their provenance without naming the harness; the
  helper now points at the standard suite's `_text_files`, which uses the same idiom.

The two shared files are reworded once for all five instruments. `references/console-output.md` set
this skill's STAGE beside another bundle's PHASE; it now says STAGE is what this skill announces,
and that a workflow calling it may announce its own steps in the same art.
`tests/test_console_output.py` no longer cites another bundle's test file or law codes, and states
each fact in place. Both files are byte-identical across the five instruments, so the one edit was
copied to every copy together, and the drift test that holds the page's copies equal still passes.

THE STANDARD SUITE'S NEW TEST NOW READS EVERY FILE. A review of this round found that
`test_no_instrument_names_the_harness` read seven extensions while its docstring said it read
every format an author writes, and that it skipped a CHANGELOG's preamble, the lines above the
newest entry. The copy this release carries walks every file whatever its extension, LICENSE and
generated output excluded, and reads the preamble with the newest entry. It was copied byte for
byte into every bundle, and passes here.

## 0.24.0

LAW P23 WIDENS: AN ITEM WHOSE VERDICT HAS NOT YET SETTLED IS DATA IN TRANSIT, AND NEED NOT BE
MARKED. Taken from the pack-building session's routing notes of 2026-10-31 and 2026-11-08, as
accepted in the replies to them. A review that wrote nothing on a KEEP verdict, reading newest first
with a per-run limit, re-selected the same newest issues on every run while older ones aged out
unreviewed. Its fix marks a SETTLED keep with a description-only line, and on one lab tenant on
2026-11-08 the next selection was empty. Marked as final before its evidence can have arrived, an
item is frozen as not found, so the law needs a second exception (K30, K31, 2026-11-08 note). The
K30/K31 reply worded it "or a source it reads is still behind"; a review decision of 2026-11-08, on
review findings F1 and F11, widened that phrase to take in the age hold, which the reply's wording
left out although the settle rule it accepted holds items on age. The owner accepted the widened
wording on 2026-11-11.

- LAW P23's statement in SKILL.md and in the linter's register now ends "unless the read itself was
  refused or its verdict has not yet SETTLED: a source it reads is still behind, or the event is
  younger than the age its settle rule waits for, the time-based form of a lag that a source's
  latest timestamp cannot show", and its reason no longer gives oldest-first as the only ordering:
  newest first, a stuck item holds one of the newest places while older ones age out. An unsettled
  item may stay selectable or be decided at once with the gap recorded; neither is mandated. The
  age half is OBSERVED once, two cases crossing their age boundaries on age alone; the
  source-behind half is REASONED, since no item has yet been seen held by a lagging source alone.
  SKILL.md's row gains "on every path" so the two statements match word for word. A new test pins
  the second exception's wording in all six places that state it (SKILL.md's row, the linter's
  statement and reason, the drain page's invariant paragraph, its EMPTY row and its
  data-in-transit row), the refused-read exception in the four places that state it, the cells of
  the EMPTY, REFUSED and data-in-transit rows, the reason's permissive handling, and both weights
  in the reason and on the page. The register still counts twenty-four laws, eight unenforced.
- `references/drain-playbooks.md`, the invariant: the newest-first variant, the dry-run corollary
  (REASONED), settle-then-mark, a data-in-transit row with the EMPTY row qualified, the two settle
  halves with their weights (the age half OBSERVED once, the source-behind half REASONED), with the
  six-hour and one-day ages given as the observed pack's choices, not as a rule, the capacity
  condition an age hold puts on a newest-first drain (REASONED), and the lookback rule (REASONED)
  (K30, K31); every selection filter before `sort | limit`, and the single-kind corollary limited
  to vendor-fixed detection names (K33); the searchable undo marker and the empty-run line,
  REASONED (K42); and a late absence, where holding the decision and recording the gap are both
  offered and neither mandated (K85).
- The same page gains one-pass scoring and the packed item, the proof and the release attached to
  the single joined query that shipped (K32); history reads scoped by a join against the
  selection, a design preference that is not attributed to LAW N22, with the cost effect
  unmeasured (K44); one clock for every window (K43); lowering evidence taken only from successful
  records (K45); and scoring a repeated key once per window, offered as an option only beside the
  owner's recorded default that each issue is judged on its own (K86, owner decision 2026-11-08).
  A new section, "What a review compares against", carries the history baseline, the same-flow
  clearing rule and the two-sided identifier guard, all REASONED (K72, K76, K79).
- The single writer re-checks every selection condition before it writes and clears its read key
  again before the read-back (K34). An entry point started by hand closes the issue it runs on, so
  its close sits behind an input switch, and `closeInvestigation` with an id closes that issue and
  lets the run go on (L07). A blank read filter, or a comma inside one name, widens the read
  rather than emptying it, while an unknown status narrows it (L08).
- Adoption: a re-upload can un-adopt a playbook, and an unadopted start answers 200 `{}` and then
  "Skipping execution ... failed creating investigation playbook", the cause REASONED (L02). A new
  section, "Starting an adopted playbook on an existing issue from outside", records the endpoint,
  the Instance Administrator key and the docs-only least-privilege role (L03), that no input shape
  sent in the bulk body reached a started playbook on one tenant (L04), that the reply is not
  evidence of a run (L05), the hand-start close (L07), and `playbookId` on a fetched issue as NOT
  ESTABLISHED and confounded (L32).
- "How to know a fix worked": a case two conditions held proves neither (K19); a live write is
  proven by a snapshot of every mutable field of every issue, kept local (K39); a time rule is
  proven by fictional cases crossing the boundary while watched (K40).
- `references/gotchas.md`: what `xdr-xql-generic-query` does to a result without saying so, read
  from upstream source (K26); how `core-get-issues` parses its filters and where the silent drop
  really is, CORRECTED as the reply states: an unknown status narrows the read, and it is
  `core-update-issue` that drops an unknown status or severity (L08); a knob as a capped input,
  its refusal path untested under LAW P21 (K38); a Job's query cost and quota, with only the
  refusal of an API query OBSERVED and its reach to a Job and to every caller REASONED (K04), the
  Run-now overlap, input timing and per-item cost (K37); and `playbook_tasks` rows arriving per
  task, which corrects "a running parent has no rows at all" (K36).
- `references/run-history.md`: the funnel query for an empty or stuck selection (K28); the War
  Room's 200-character display, the cap inferred from one display (K41); start replies (L05); a Job
  run mapped to its issues only by time, and duplicate parent rows (K36); and pointers for time
  rules (K40) and adoption after an upload (L02).
- `references/platform-issue-context.md`: start-call inputs (L04); the three severity columns, the
  user-allocated selector and the dataset tag (L06), with the description-only write (K29); a
  lowered issue stays in its case (L10), and the closer check before a writer lowers to Low, its
  bar the owner's decision for that pack (K70); `external_id` is no link back (K53); and which
  alert keys reach the issue (L11).
- `references/context-and-dataflow.md`: the unknown-field refusal is now OBSERVED, a NULL column
  fails open (REASONED), and fill checks come before wiring a scoring playbook into a new
  environment (K27); the packed item as a third threading shape (K32); the not-run list in a
  scoring marker (K35).
- Before release, an adversarial review of this build found 32 points, confirmed by a second
  verifier, and all were fixed in this version: the P23 and settle-rule contradiction above, a
  read-filter line that brought back a premise the L08 reply had corrected, mandates where the drain
  page offers a choice, weights dropped or raised (the quota's reach, the start-call close, the
  unknown-field cost, the alert keys that reach an issue), scopes widened past one pack or one
  route, the K19 confound placed on the wrong case, two pointers to another bundle's text that is
  not yet released (the fact is now stated here with its weight), and a test that pinned less
  than its docstring claimed.

## 0.23.0

A CONDITION WAS SEEN NOT TO TAKE ITS ERROR ROUTE. Taken from the pack-building session's report of
2026-10-31, sent with the owner's go-ahead. Its probe on the owner's tenant ran one failing
comparison, `isAfter` against text that is not a date, twice in one run. As a REGULAR task, the
comparison as a filter in `SetAndHandleEmpty` with `continueonerror` and `errorPath`, it failed
with "Failed to parse argument" and took its `#error#` route. As a CONDITION, carrying
`continueonerror: true`, `continueonerrortype: errorPath` and an `#error#` branch beside its label
and `#default#`, it showed Task Error and the run stopped; neither `#error#` nor `#default#` was
taken. The upload accepted the branch. `match` against the invalid pattern `(` did not fault; it
evaluated to None and took `#default#`, silently. Not probed: other operators, a numeric test,
a scripted condition, and `continueonerror` alone on a condition. One tenant, one run.

- New WARN-019: a condition that sets `continueonerrortype: errorPath` or carries an `#error#`
  branch, scripted conditions included as the cautious reading. It belongs to LAW P10, every
  outcome lands somewhere. Over the 1,636-playbook top-level corpus glob it fires on nothing: none
  of its 5,907 condition tasks does either. A warning, not an error, because it rests on one
  observation. `continueonerror` alone, 72 corpus conditions, is not flagged.
- ERR-025 still fires on a condition that declares `errorPath` with no branch, at the same
  severity, so the scaffolder still refuses that shape. Only its advice changes there: do not build
  the branch, remove `errorPath` and follow P24. WARN-019 fires beside it. Over the corpus ERR-025
  fires on the same 7 tasks as before.
- On a condition `#error#` no longer counts as a branch the condition can take, so
  `{#default#, #error#}` is ERR-010 and `#error#` alone is ERR-009. Before, adding the branch
  silenced both. It fires on nothing in the corpus, since no condition carries `#error#`.
- New LAW P24, with no check: a comparison that can fault runs in a regular task carrying
  `continueonerror`, `errorPath` and an `#error#` branch, which writes a key only when it held after
  clearing or force-setting it, and the condition that consumes it tests only `isNotEmpty` or
  `isEmpty`. Only the first step was observed; the rest is reasoned and no run has walked it (P21).
  No check, because what faults is the value at run time, not the file. SKILL.md's register now
  counts twenty-four laws, eight unenforced.
- `references/task-types.md` records what ran and what did not under "A condition does not take
  its error route". `references/playbook-structure.md` said `#error#` is "taken when the task
  errors"; it now says a regular task declaring `errorPath`, observed once.
  `references/context-and-dataflow.md` sends the error route to a regular task.
  `references/run-history.md` counted `#error#` as taken whenever a task had status `Error`; it no
  longer counts a condition's that way. `references/validation-codes.md` carries WARN-019 and the
  condition advice on ERR-025.
- Tests pin WARN-019's severity, its place in the code list, a padded branch key, the scripted
  case, ERR-025 and the scaffolder refusal on a condition, and the two branch checks.

## 0.22.0

AN ADDRESS LANDS ON THE ISSUE UNDER ITS ALERT COLUMN'S SIDE, NOT THE QUERY'S. Taken from the
pack-building session's report of 2026-10-18, item 2. On nine issues raised by one pack's
correlations on one tenant, the caller, which those queries emit only under `xdm.source`, appeared
under `xdmtargetipv4` and `xdmtargetipv6`, `xdmsourceipv4` filled, and no `xdmsourceipv6` appeared
although the query emitted `xdm.source.ipv6`. A release that bound `issue.action_remote_ip.[0]`
stopped every IPv4 run at its guard. platform-issue-context.md carries the table in a new
subsection between "One data point" and the run-history rule. Each of those rules maps one address
under both the Local and the Remote keys, so which key filled which field was not seen: that the
Remote pair filled the target fields is marked REASONED, from the key names and the alert-side
auto-map, and the `action_local_ip_v6` row says only that no `xdmsourceipv6` appeared and that
either v6 key could have filled `xdmtargetipv6`. The page lists four things not observed: which of
two keys carrying one address filled each target field, a Remote-only rule, an array under an
address key, and whether `issue.action_remote_ip_v6.[0]` resolved while it was bound. The
derivation paragraph now points at it, because for `xdm.source.ipv6` the derivation names a field
that was not there. SKILL.md P7 carries one clause, scoped to one pack's correlation issues on one
tenant. An Agentic Response run's record of an issue the XDR Agent raised, with no `alert_fields`
mapping in between, is recorded as a separate record: `xdmsourceipv4` held the caller there. It
neither supports nor tests the side rule, and that no correlation raised the issue is the owner's
account.

WARN-014 NO LONGER SENDS AN AUTHOR TO `alert_fields` TO CONFIRM A NAME. Its note for a name that is
not XDM-derived said to check it "against a real issue or the rule's alert_fields mapping", and that
is how `action_remote_ip` came to be bound. It now says to check against a real issue, and that an
`alert_fields` key names an alert column whose issue field need not share its name.
platform-issue-context.md, in the section on what the older page got wrong, gave the same advice and
is rewritten the same way.

WARN-018, a sibling of WARN-017, decided from the file alone. It fires on an issue binding to one of
the four address keys -- `action_local_ip`, `action_remote_ip`, `action_local_ip_v6`,
`action_remote_ip_v6` -- or to `xdmsourceipv6`. Before it, WARN-014 called `xdmsourceipv6` "very
likely right" and gave an alert key its generic note. Only `action_remote_ip` was seen not to
resolve and only `xdmsourceipv6` was seen absent; the other three keys are in it as the same kind of
name, and the page says so. Its messages name one pack's issues on one tenant. It is a warning
because it records one tenant. It is not widened to `action_`, because nothing observed rules out an
`action_` field on another issue: this bundle's index lists `core-get-issues` taking
`action_local_port` and `action_remote_port` as arguments and returning
`Core.Issue.action_file_macro_sha256`. WARN-017 on an unflattened `issue.xdm.source.ipv6` now says
that its flattened form is `xdmsourceipv6` and points at WARN-018, so the remedy it gives no longer
leads to the name WARN-018 reports without saying so. Like WARN-014 and WARN-017, WARN-018 reads a
binding written as context and not a `${...}` interpolation inside a plain string; validation-codes.md
states that limit.

Measured. Over the 1,641 upstream playbooks in the checkout used, every per-code count is identical
before and after, and WARN-018 fires on none. Over the pack's response playbook as it stood in five
successive versions, it fires on the four that bound one of these names -- `xdmsourceipv6` twice,
then both Remote keys, then `action_remote_ip_v6` -- and not on the current one, and it fires on
none of the eleven playbooks in the pack repository at the time of measurement.

THE LAW REGISTER'S PARAGRAPH HAD DRIFTED. SKILL.md said nineteen laws, two unenforced, and 39
codes; the register held 23 laws, 7 of them unenforced, and 42 codes before this release added one.
The law counts are corrected and pinned by a test, the seven read "have no check" because P19's
check was built and then refused, and the code count, in SKILL.md and in P18's reason, now reads
"every code", so it cannot drift again. "P19 is the newest" is gone, since P20 to P23 follow it.
validation-codes.md's WARN-014 corpus figure is restated as measured: 10 of the 1,641 upstream
playbooks, 23 findings, where an earlier measurement recorded 1 of 1,635.

No registry needed a declaration for this release: this bundle keeps no field-impact register,
and the judgement eval scores lint errors and WARN-013 only, recording other warnings without
scoring them, so WARN-018 changes no score.

Tests: 153 to 161. Three provoke WARN-018 (each address key, `xdmsourceipv6`, and a task argument
as well as an input default, each in a file that raises no error), three bound it (the target pair
and `xdmsourceipv4` staying on WARN-014, `action_` not matched by prefix, and an unflattened
`xdm.source.ipv6` staying WARN-017 with a note naming WARN-018 that an IPv4 path's note lacks), one
pins that WARN-014 no longer offers `alert_fields` to confirm a name, and one pins the register
counts.

## 0.21.0

EIGHT ITEMS FROM THE PACK-BUILDING SESSION, ALL TAKEN, AND TWO THINGS THIS BUNDLE SAID ABOUT ITSELF
THAT WERE FALSE: that the scaffolder gated before it wrote, and that ERR-016's findings were genuine.

AN OPERAND IS A REFERENCE. A filter, condition, loop-exit or transformer operand written
`{value: {simple: <path>}, iscontext: true}` was invisible to ERR-015, ERR-016 and ERR-017: an input
read only by one was reported unused, and one naming nothing or an undeclared input was silent.
Reported by the pack-building session with three one-line edits to a shipped playbook, all three
reproduced. The operand is now walked. A filter's LEFT operand is read against the item being
filtered and resolves nothing, except `inputs.X`, which still reads the input: none of the 6,501
corpus filter left operands is `.`, the form this bundle's own example showed, and resolving them as
roots raised 108 false ERR-015. A field under an input names the input (`inputs.File.EntryID` reads
`File`), and a DT selector reads the path before it (`File(val.Malicious).SHA256` reads `File`). The
rule is read from the corpus's shape; no upstream document describes `iscontext`.

What it still does not catch is written on the context page rather than left to be discovered: a
typo in a filter's left operand; an operand written `${...}`, which marks inputs used and resolves
nothing, because checking it newly failed upstream playbooks nobody has classified; and, in any
playbook that calls a sub-playbook, an operand naming nothing, which is WARN-010 rather than ERR-015
because the linter reads one file. That last is the case the report called dangerous. On a pack
playbook that calls the pack's own sub-playbooks it stays a warning, which does not stop a build
gated on the exit code. Resolving the playbooks beside a file would close it, and newly fails
between 22 and 100 upstream playbooks depending on the variant, so it is not done here.

ERR-016 WAS MOSTLY FALSE, AND THIS BUNDLE CALLED IT GENUINE. Over the 1,641 corpus playbooks it fell
from 644 to 232. Of the 412 that went, 408 were inputs read only by an operand and 4 were read only
through one of their fields. Of the 232 left, 222 are genuine and 10 are false positives from input
keys containing `?`, which a separate gap cuts short; that is not fixed here. validation-codes.md and
SKILL.md had called the whole figure genuine on a spot check.

FOUR PRODUCERS THE LINTER COULD NOT SEE ship in the same release, so the operand walk newly fails no
working upstream playbook through a producer gap. A form's answers live under its TITLE: of the 277
corpus form tasks whose title differs from the task name, 227 are read by title and 5 by name, and
the context and task-type pages said the name. `extend-context` keys. A sub-playbook named by
`playbookId` alone, which was not a producer at all. And `SetMultipleValues`, which writes `keys`
under `parent` and has no `key`, the argument this linter read. Alone they take ERR-015 from 472 to
112 and newly fail nothing.

Measured over the 1,641 upstream playbooks against 0.20.0: ERR-015 472 to 136, ERR-016 644 to 232,
ERR-017 188 to 303 (126 new, 11 gone), error-free 59.8 to 72.4 per cent, 211 playbooks cleared, no
crash. Four newly fail, each on a read that resolves to nothing in the playbook's own context:
- Carbon_Black_Enterprise_Live_Response, Get_File_Sample_From_Path: ERR-017 `Hostname`, which it
  does not declare.
- IdentityRecordedFuture, Recorded_Future_Identity_Identity_Found_incident: ERR-015 `True
  Positive?.Answers.0`, answers no task collects.
- FeedLOLBAS, Compare_Process_Execution_Arguments_To_LOLBAS_Patterns: ERR-015 on a transformer
  argument nothing in the corpus writes; benign at run time, since it appends nothing.
- CloudIncidentResponse, XCloud_Cryptomining_-_Set_Verdict: ERR-015 on two `Core.OriginalAlert`
  condition operands. Its only caller calls it with `separatecontext: true`, and under the context
  model this bundle has observed those reads find nothing. Whether a separate context falls back to
  its caller's on a read is not established, so this one is REASONED.
Over every playbook the pack-building session ships, re-measured at its current head: no new finding
of any code.

THE SCAFFOLDER GATES BEFORE IT WRITES. It wrote the file, linted it and exited 1, while
validation-codes.md and worked-example.md said it gated first; both sentences dated from the first
commit. Reported by the pack-building session, correcting its own earlier note. It now lints a
temporary copy and writes only a clean playbook. A failing spec leaves an existing `-o` file as it
was, and `--print` prints nothing, so a file stdout is redirected into is left empty. `--no-lint`
still writes. The exit code is unchanged, so a build that stops on it stops exactly as before.
SKILL.md's workflow now says to read the scaffold's last line, because a lint run after a failed
scaffold reads the previous file and can print `[OK]`.

A SPEC CAN ASK FOR loop.forEach, AND MUST CHOOSE ITS CAP. A `loop` key on a `playbook` task is
merged over the block every sub-playbook task carries; before, that block was written by type with
a fixed body, so a `forEach` added by hand was gone after the next re-scaffold and the file linted
clean either way. 0.6.1 had recorded the gap and left it open. The spec takes `forEach`, `max` and
`wait`. `forEach: true` REQUIRES `max`, which departs from the report's example `{"forEach": true}`
on evidence from the reporter's own history: in its shipped playbooks a chosen cap gave way to the
default without anyone choosing it, and a restore step written to keep the chosen value could not,
because the scaffolder had already written `max: 100`. `exitCondition` and `iscommand` never vary
across 1,880 corpus blocks, `builtincondition` belongs to the loop-until form, and
`scriptArguments` sits only on single calls with an effect not established, so each is refused
rather than copied through, as is a `loop` on any other task type. That `max` caps a forEach is now
labelled this bundle's reading, not an observation: five corpus forEach loops carry `max: 0`, four
of them described as looping through a list. With the key on its looped calls, the pack-building
session's specs reproduce its committed looped playbooks byte for byte.

A SPEC KEY THE SCAFFOLDER DOES NOT READ IS REFUSED, not dropped. That is how a `loop` written into a
spec vanished without a word. A `form` is read on a `collection` task only, as a `loop` is read on
a `playbook` task only, so a `form` on any other task type is refused for the same reason: it built
without a word and emitted no form.

A CONDITION CLAUSE WITHOUT AN OPERATOR IS REFUSED, NOT DEFAULTED. The scaffolder emitted a clause
with no `op` as `isNotEmpty` and the playbook linted clean, so the one choice on a condition that
needs the author was made without them: `isExists` and `isNotEmpty` disagree on `[]`, `false`, `0`
and `""`. The refusal names the clause, asks a clause with a right operand for a comparison and
gives one without the choice between the two, and is the migration note: write `"op":
"isNotEmpty"` to keep the old output. The same check refuses a blank or non-string `label`, `op` or
`left`, an `operator` key typed for `op`, any other unknown clause key, and `right` beside
`rightctx`. It also refuses a `right` that is not a literal string or number (a null was emitted as
the text `None` and linted clean), a `rightctx` that is not a non-blank string (a null became a
reference rooted at `None`), and a `label`, `op`, `left` or `rightctx` with a space at either end,
which was emitted verbatim; a `right` literal keeps its spaces. Its scope is spec condition
clauses: an operator inside a `filters` block is passed through as written, and the context page
says so.

Measured for every new scaffolder refusal: every spec the pack-building session has committed on any
branch, and this bundle's own, builds byte-identically before and after, except four historical
copies of one spec that both versions refuse for the same unrelated reason. None is newly refused.

AN EMPTY LIST TO A LOOPING SUB-PLAYBOOK, with the report's prescription corrected. Reported from a
live tenant: a looping task whose list arguments resolved empty, calling a sub-playbook that
declared them required, failed with `Missing required input(s)` and stopped its caller. The report
asked for a presence condition in front of every loop. The task that failed already had one, on the
READ, and the filters inside its own arguments emptied the read after the condition passed it; the
gate has to test the value the loop ITERATES, after every filter. Nor does the observation show
that an empty loop runs zero times: the same task carried scalar arguments with defaults, and the
loop length is set by the longest argument, so one iteration on blank inputs is the likelier
reading. Written under `playbook` in task-types.md, in the context page's loop section beside the
`isExists` precondition it must not be confused with, and in gotchas.md, which said required is
enforced against a caller and never said a `playbook` task is one.

A CANARY QUERY, OFFERED AS A DESIGN AND LABELLED ONE. One fixed query per run asking whether the
source holds any of the thing at all, so an item's empty answer is trusted only when the source is
answering. Six constraints, among them selecting its result by `query_name`, wiring its `#error#`
branch to the conservative outcome, and forcing its negative branch on a dry run, since waiting will
never exercise it. Corrected in part: a renamed top-level field is most likely refused by XQL rather
than answered with zero rows, so it lands on `#error#`; the silent cases are reads that still parse.

NAME THE TWO ROLES APART. The job picker shows names only, and a sub-playbook scheduled as a job
never closes, so it would run once and stop firing. The drain page now recommends marking the ENTRY
POINT, which upstream does far more often than the callee and which fails safe when a marker is
forgotten, accepts a consistent callee marker such as `(Sub Playbook)` as equivalent, and asks for
one side, marked throughout. The marker names the role, never the family: one upstream callee
carries its job's `JOB - ` prefix and does not close.

A FLATTENED XDM FIELD RESOLVED ON ISSUES WHOSE CORRELATION NEVER OUTPUT IT. Reported by the
pack-building session from a response playbook's run history: its account input, bound to
`issue.xdmsourceuserusername.[0]`, resolved on issues raised by correlations that output no
`xdm.source.user.username` and map an account column of their own to the alert's user. That half
rests on the runs. The session also reads `issue.user_name.[0]` as resolving on the same issues,
from the account it found on the alert record; that half is not run-history evidence.
platform-issue-context.md records it as one data point for "the presence is still a tenant
question", not as a rule: which route filled the field is not established, and each of those rules
reads and groups by the path before a later stage drops it, so a rule that never reads the path is
not covered. The session had rebound that input to `user_name` on reading the rules' user mapping,
and reverted it a release later, so the page now carries the rule that goes with it: once a
playbook has run, any of its issue bindings changes only on run-history evidence, never on
inference; the evidence is the history showing the new binding resolving, gathered with the
branch-name probe, which a binding no guard exposes needs first. One sentence on SKILL.md's P6/P7
line says so, and says that nothing enforces it, as nothing enforces P21.

`playbook_tasks` HAS NO `issue_id`. run-history.md now says that a playbook started from an issue
records that issue as `entity_id`, that the dataset has no `issue_id` column and refuses a query
naming one with `unknown field issue_id`, and that grouping by `entity_id` separates runs only where
each run has one of its own, as a job's runs do: two runs on one issue would share it, which is
reasoned rather than observed. Reported by the pack-building session. No query in this bundle named
`issue_id` against the dataset, so none changed; a test now fails on any `playbook_tasks` query
printed in a page that names it.

Also: platform-issue-context.md said smart grouping binds a correlation's row to a case. That holds
at Medium severity and above, which the platform documents; below Medium it does not group
automatically, and the page now says so.

## 0.20.0

TWO CORRECTIONS TO WHAT 0.19.0 RELEASED, AND MORE LESSONS FROM A LIVE DRAIN.

THE NEVER-EXECUTED QUERY WAS WRONG, AND IT SHIPPED. references/run-history.md gave
`comp count() as n by task_name, conditional_path` and said anything absent had never executed.
Title tasks are recorded with an EMPTY task_name, so a by-name match reports every signpost as never
run -- and it lands hardest on the terminals, because a playbook usually ends on a title. The node an
author most needs to see executed was the one the query hid. Replaced with a spec-versus-dataset
diff grouped by playbook, task, path and status, with title tasks excluded and `#error#` counted as
taken when a task ever errored. The page now says the earlier version was wrong rather than quietly
changing. Its example is a 10-task feature that never ran once in about 190,000 executions.

A SUB-PLAYBOOK'S CONTEXT PERSISTS FOR THE RUN, AND A WRAPPER ISOLATES NOTHING. Corrected before
release, on live-tenant evidence. 0.20.0 as first written said: never loop a playbook that reads then
writes, loop a wrapper that calls it once, because a nested sub-playbook gets a fresh context per
call. That premise had been on the context page since 0.18.0 and 0.19.0 released it. It is false. A
sub-playbook with `separatecontext: true` gets ONE context of its own that persists across every call
in the run: not fresh per call, and not shared with the caller. The pack session measured it with
every call carrying `separatecontext: true` -- one batch of twelve issues whose description entries
grow 1 to 12 in write order, and almost every issue the pack had written carrying an accumulated
description, nested paths included, some of them damaged in layers. The notes stayed right because they came from
an INPUT; the description came from an unfiltered `${Core.Issue.issue_description}`. The rule now
written into references/context-and-dataflow.md: never read a per-item value from a sub-playbook's
context by an unfiltered reference -- select the record by its key, or make `DeleteContext all=yes
subplaybook=auto` its first task and guard that the next key is empty (without `subplaybook` the
upstream script deletes from the GLOBAL context instead) -- and test at batch scale, because
one item cannot show accumulation. The wrapper changed which path the write took and nothing else;
the fault is the unfiltered reference, not looping. The page keeps the wrong text, marked as wrong,
and the drain, run-history and task-types pages and WARN-008's code comment now say the same.

ADOPTION IS A DIFFERENT FAILURE FROM ABSENCE. A new sub-playbook uploads, validates and passes the
gate, then its first caller fails at run time with an error that names the CALLER, so it reads as a
fault in code that did not change. Adoption is a person acting in the console. WARN-011 cannot see it:
that code is about a sub-playbook being ABSENT, and it fires on every call to one this catalogue does
not hold -- which in a custom pack is every call, burying the one that matters. The handover rule for
a release that adds a playbook an existing one calls is written into the drain page.

ONE IDENTIFIER AND A LIST ARE DIFFERENT ARGUMENTS, and the reason is in the shipped integration.
`issue_id` on core-get-issues and core-get-vulnerabilities is `isArray: True` and flows through
argToList into a CONTAINS filter, so a list passes raw and a bare integer is not iterable.
core-update-issue's `id` is a scalar, which is why a writer's write never needs the workaround and
only its read does. Audit identifier arguments by one value versus many, not by command.

P23 GAINS ITS EXCEPTION. Every item a drain reads is marked -- unless the read itself was REFUSED,
which is probably transient and is right to stop and retry. An empty read, a capped read and a brake
are persistent, and treating any of them as try-again-later is a permanent block. The law text and
the register both carry it now, because a law that contradicts its own reference page is the drift
the register exists to prevent.

Also landed: when one leaking terminal is fixed, that is the moment to audit its siblings; a dry run
is a faithful rehearsal (122 closes and 6 holds predicted, 122 and 6 live) and its COUNTS against the
slice size catch what its verdicts miss; and an issue's description is not the authoritative list of
what it is about. The wrapper lesson that first stood in this list is the correction above.

## 0.19.0

THE DRAIN, AND THE ONE LAW A CONNECTED GRAPH CANNOT ENFORCE.
A drain is any playbook that reads a slice of a population on a schedule, judges each item and marks
it, until the population is empty -- triage, re-review, sweep, backfill are one shape. New page,
references/drain-playbooks.md, reported from a live tenant.

LAW P23: every item a drain READS is marked before the run ends, on every path. Enforced by nothing,
and the reason is the interesting part. It is a DATAFLOW property, not a graph property: the
playbook that lost 20 of 150 items was perfectly connected and every terminal reachable. What was
missing is that one terminal path carried nothing that MARKED, and marking is what removes an item
from the population the next run reads. An unmarked item is read again, and because a drain reads
oldest-first it is served FIRST every run, so the stuck set grows until the slice is entirely stuck
while every run still reports success.

The defect was one edge. Two independent "mark this subset" stages were wired as alternatives on one
condition, so whichever the condition did not pick was lost whenever a slice held both. Independent
marking stages are a PIPELINE, not a choice; only a condition on the SAME predicate may branch
between them. The smell is a condition whose branches both end in marking, but different marking.

WARN-008 GAINS A POSITION EXCEPTION, AND THE CORPUS CHOSE IT. The warning says `all=yes` discards
every PRIOR task's output; a first task has none, so firing there reports a consequence that cannot
happen. It also blocked the shape a drain needs, because a selector that subtracts judged items from
what is in context computes "everything present minus everything judged" rather than "everything
this run read minus everything judged" -- and a read appends, so a hand-started run marks records it
never read, with a note that is true about the record and wrong about its provenance. Measured
before shipping: 36 corpus uses of `DeleteContext all=yes`, 18 of them first-position. Attested, not
invented. Tested both directions -- first position clean, the same shape later still warned.

Also landed: the single writer and its two gates, each alone sufficient, with the side-by-side
control that settles a dry run (same code, same window, one flag: 150 writes against 0); and how to
know a fix worked -- reproduce the failing case rather than observe a clean run, and count what did
NOT change, because errors falling to zero is compatible with having muted the checker.

FOUR PLATFORM FACTS, two of them checkable here and checked. The scheduler waits its interval AFTER
a run finishes, so the cycle is run plus interval and sizing a slice down to fit the interval solves
a problem that does not exist. `playbook_tasks` holds a playbook's rows only once that RUN
completes, so a running parent reads as never started and its sub-playbooks are the live signal.
`core-update-issue` declares ZERO outputs, so a green write task is not evidence anything changed.
And one field has three vocabularies -- rendered `IN_PROGRESS`, stored `UNDER_INVESTIGATION`, passed
as `In Progress` -- which is worse than three: `core-get-issues` filters on `Resolved` while
`core-update-issue` refuses it and requires one of eleven `Resolved - <reason>` forms, so the value
you filter on is not a value you can write, inside one integration.

Nothing here restates 0.18.0. The loop, transformer and guard facts in the source material were
already landed and were checked against the bundle rather than re-added.

## 0.18.0

TWELVE FINDINGS FROM A LIVE TENANT, AND THE METHOD THAT FOUND THEM.
A pack session built two triage families against a real tenant across roughly thirty releases in a
day and reported what it cost. Every defect it hit was SILENT: none raised an error, none was caught
by a linter or a release gate, and several read as success in the run history. This bundle could
check none of them, which is why they arrive as knowledge rather than as codes.

New page, references/run-history.md, because the method is a subject and not a note. Why "did it
error" is the wrong question here; what `playbook_tasks` records and what it never records; the
query that names branches which have never executed; how to force a branch you cannot wait for; why
to verify on a slice of three before twenty; why never to upload while a run is in flight, and that
a playbook open in the console editor is a second writer that silently discards your upload.

Three laws, P20 to P22, all enforced by nothing and all declared as such. P20 ships a new playbook
with its write gate closed AND records the configuration each run was given -- one law, not two,
because the gate fails in both directions and a silently re-closed gate is indistinguishable from an
empty queue without the record. P21 says a branch is untested until the run history shows it
executed; one playbook with hundreds of green runs behind it had 37 tasks and 17 branches that had
never once run. P22 says a guard asserts what CHANGED rather than that nothing was destroyed: ask
what a no-op would do, and if a no-op passes, the guard tests the wrong thing.

The loop section in references/context-and-dataflow.md is new and is the expensive part. A looped
sub-playbook runs every iteration in ONE context, because `separatecontext` separates a child from
its CALLER and not an iteration from its siblings. An array argument on a looping task is consumed
one element per iteration, so a run-scoped list arrives as a single element and the loop length is
set by the longest argument. Both were diagnosed wrongly first, and the record says so: the
appending-Set fix was real, was already in force on all three writes in the version that produced
the bad notes, and did nothing for this, because `append` governs a Set task's own key and not a
command's output path.

P22 ships with the two-stage guard that proves it, recovered from a playbook that has since been
deleted. Stage one asks whether the write destroyed anything and stage two asks whether it did
anything, and the second was added after the first had already passed on a run that did nothing.
Stage two tests the TOKEN rather than the pattern or the transformer, because the token is what was
supposed to go and its absence is the only available proof. Across three runs the weak guard answered
"safe" every time: correct on all three and useless on two.

Also landed: a guard that stops must still let the queue advance, or the next run reads the same
slice forever; a note states only what its branch KNOWS, because a sentence asserting more makes a
real defect unreadable; a sub-playbook returns only what it DECLARES; an unreachable input default
rots unseen, so ship a placeholder; two inputs that must agree will drift, so search by value as
well as by key.

Three corrections to the report, kept because the traps are real and worse than reported. A dotted
context path can be flat: the integration strips only the leading prefix, so `Core.Asset.type.class`
is never written and the key is `Core.Asset.type__class` -- the discriminator is whether any double
underscore survives the strip, which is why `tags` worked and `type` did not. A `${}` reference is
NOT substituted inside a transformer ARGUMENT, isolated by changing one thing and nothing else. And
an empty `output_format` does not make a transformer a no-op, it deletes every match; what returns
the input untouched is a regex that matched nothing, with `multi_line` and `period_matches_newline`
defaulting to false.

Step 9 gains its exception. "Never put a probe inside a deliverable" is about IMPORT risk -- the
probe that prompted it was an unresolved reference that took an upload down twice. A condition whose
labels are candidate answers cannot fail an import and asks its question at run time, and it is the
only way to see a value in a format that records branch names and never values.

`isExists` and `isNotEmpty` are OPPOSITES and the page states both directions, because half of this
rule is worse than none. `isExists` asks whether the key is present and is TRUE for `[]`, `false`,
`0` and `""`; `isNotEmpty` asks whether the value is truthy and is FALSE for all four. The question
is never which is safer but whether falsy values are legitimate data here. Both failures are
reported from one pack: `isExists` where `isNotEmpty` was needed kept issues naming no asset on the
has-an-asset path, and `isNotEmpty` where `isExists` was needed discarded every record whose healthy
value was boolean false, emptying the selection while every branch reported that nothing qualified
and the run finished green. The frequency tables say nothing about meaning and do not agree with
each other: among filters `isNotEmpty` runs 982 to 108, among conditions 2,391 to 1,280.

Threading one list is the safe DEFAULT and not the only legal shape. Several are correct when two
conditions hold together -- every list an accessor over one root with a byte-identical filter, and a
precondition gate guaranteeing every threaded field is present on every surviving record. That gate
has to be `isExists` for the reason above, and it is load-bearing: an accessor over an array returns
one entry per record that CARRIES the field, so one record missing one field shortens one array and
every later value pairs with the wrong record. A nine-list fan-out built this way ships and is
correct; four corpus forEach tasks attest the shape upstream.

Paging: `core-get-issues` uses `page` and `page_size`, with `limit` and `offset` both deprecated;
`core-get-vulnerabilities` has `limit` and no paging at all, so a truncated read cannot be completed.
The command index carries argument names with no deprecation marker, so it cannot say which two are
dead -- recorded, not fixed.

The comment above LAWS_UNENFORCED said "those two" while listing three. Fixed, and worth naming: that
register exists to stop a law drifting out of sight, and it had drifted itself.

## 0.17.0

A DECLARED ERROR PATH THAT WAS NEVER BUILT, AND THE SCAFFOLDER WAS GENERATING IT.
`continueonerrortype: errorPath` means "on failure, take the `#error#` branch". A task that sets
it with no `#error#` branch declares an outcome that lands nowhere. That is ERR-008's defect one
key over: ERR-008 reads condition labels, and nothing read this key, so the shape emitted, linted
clean and installed.

This bundle was producing it. `scaffold_playbook.py` defaulted `continueonerrortype` to
`errorPath` whenever a spec set `continueonerror`, so an author doing exactly and only what
`references/context-and-dataflow.md` says to do for a fan-out task -- set `continueonerror` --
received a task declaring an error path with no branch. Reproduced end to end from a three-task
spec before anything was changed.

Two fixes, because the check alone would have left the bundle generating its own error. ERR-025
reports the shape, under LAW P10. The scaffolder now defaults `continueonerrortype` to the empty
string, which is what `assets/task_defaults.json` already carried for every other task and what
the platform serialises on 12,219 corpus tasks. An author who wants an error path asks for it and
builds the branch.

The corpus chose the severity. 25,627 tasks across the 1,636 declared playbooks: 949 set
`continueonerror`, and 885 of those declare no path at all (483 omit the key, 402 set it empty).
Only 64 name `errorPath`, 57 of them carry the branch, and 7 do not. So this fires on 7 tasks in
25,627 -- 0.027 per cent -- and leaves the common shape alone. A check aimed at the 885 instead
would have cried wolf 126 times for every real finding. The 7 were named before the code shipped.

Found by a pack session reporting a production halt, not by review: one refused issue stopped a
100-issue run dead at 33 tasks, and the same run with error paths reached 295 tasks and recorded
29 refusals. The same report is the reason the guidance now separates the two decisions --
continue, and record -- rather than implying the first gives the second.

## 0.16.0

How to run one command per item, and the half of it no shipped playbook contains.

The bulk-link playbook ran on a tenant and did what it was built to do. Two facts came out of it
that the bundle had nowhere to put, and `references/context-and-dataflow.md` now carries both.

The first is the mechanism, which the corpus establishes on its own: bind an array-valued path to
an argument the command does NOT declare as an array, and the platform runs the command once per
element. 4,376 command tasks across 77 per cent of shipped playbooks work this way and not one
uses a loop to iterate a list. `forEach` is for items needing several tasks each, and caps at 100
by default in 62 of its 67 uses, so it truncates a larger job silently. Nothing in the YAML marks
a binding as array or scalar -- the discriminator is the command's own declaration, and the only
in-file hint is a `uniq` transformer, which 805 arguments carry and which means nothing on a
scalar.

The second could not be established from the corpus at all. A census of all 1,636 playbooks found
NO instance of one command taking a scalar-declared argument and an array-declared argument
together, so there was no precedent for what happens when both are bound -- whether the
array-declared one broadcasts to every fanned-out call or zips positionally against the list. It
broadcasts. Measured on a tenant, not inferred, and now written down because the next author will
hit the same blank.

This is the first thing this bundle has learnt from a tenant run that SUCCEEDED. The previous two
tenant findings were an upload refused and an upload that panicked the server, and a check came out
of each. This one produced no check, because there is nothing to refuse -- it is knowledge the
bundle simply did not have.

## 0.15.0

A spec could not say "keep going when one of these fails".

Authoring a bulk-link playbook -- one command fanned out over several hundred issue ids -- turned
up a scaffolder gap. `continueonerror` is set by 869 regular tasks in shipped content and there was
no way to express it in a spec. The emitted default stops the branch on the first failure, which is
the wrong behaviour for exactly the shape that most needs it: a fan-out where one bad element
should not cost the other several hundred.

- A task spec now accepts `continueonerror` and `continueonerrortype`, defaulting the type to
  `errorPath` when only the flag is set.
- The spec-format note lists them, since the last release established that supported-and-
  undocumented is the worst combination.

The assignment has to run AFTER the common defaults are merged, because those carry
`continueonerrortype: ""` and blank it otherwise. The first version set it and watched the defaults
overwrite it one loop later, which the emitted file showed immediately.

Nothing else changed. The fan-out shape itself needed no bundle support: a scalar-declared argument
bound to an array path is how 4,376 command tasks across 77 per cent of shipped playbooks run one
command per element, and not one of them uses a loop to do it. `forEach` exists but caps at 100 by
default in 62 of its 67 uses, so it would have silently truncated the job.

## 0.14.0

The second import failure of the day, and what both of them have in common.

The playbook that 0.13.0 fixed was uploaded again and panicked the tenant: a nil pointer
dereference in `playbook.go`, no validation message, just a Go stack trace. Bisected by replacing
one task and uploading the identical file again, which succeeded. The task was a sub-playbook
naming `Account Enrichment - Generic v2.1`, which is not on that tenant.

The linter had already flagged it as WARN-011. What the code said was that the sub-playbook's
outputs could not be verified, which reads as a coverage gap and is why it was shipped anyway. What
it actually means, at least once on one tenant, is that the file cannot be uploaded at all and the
attempt takes the server with it.

- WARN-011's message now names that consequence and tells the author to confirm the sub-playbook
  exists on the target tenant. It stays a WARNING rather than becoming an error, for the reason it
  was a warning to begin with: a sub-playbook this bundle cannot see may still be present there,
  and refusing every unresolvable reference would block correct content. One controlled observation
  on one tenant does not justify a refusal; it does justify saying what happened.
- The authoring workflow gains two steps. Step 8: treat the first import as part of authoring,
  because every check here is offline and the platform has acceptance rules this bundle does not
  know -- two found in one day, both on files that linted clean, and a third should be expected.
  Step 9: never put a probe inside a deliverable.

Step 9 is the one worth having. The sub-playbook reference was shipped deliberately, inside a
52-task playbook, to find out whether it resolved on the tenant. It took the whole upload down
twice. The same question was answered afterwards by a four-task file that risked nothing and
isolated the variable completely. A large playbook carrying an open question fails as a unit, and
the answer comes back as an error about the file rather than about the question.

## 0.13.0

A tenant refused an upload, and the file had linted clean.

A 52-task playbook authored with 0.12.0 was rejected on import with "does not have form defined
(100302)", naming a task by its UUID. The task was the data-collection task. `collection` is one of
the six task types this bundle declares in scope, the scaffolder happily emitted one, and the
linter had nothing to say -- but every collection task in shipped content carries a `form` and a
`message`, and the platform will not accept one without.

So the bundle knew the type existed and nothing else about it. An author reaching for a manual
step got a file that passed every check here and could not be uploaded.

- The scaffolder emits a complete form and message from a compact spec: a title, a description, and
  a list of questions with label, type, options and required. The question shape has thirteen keys
  and is taken from shipped content; asking an author to discover that from a rejected upload is
  not reasonable. A spec asking for a collection task with no questions is refused at scaffold time.
- ERR-024 reports a collection task with no form. An error, not a warning, because the file cannot
  be imported at all -- the same class as a schema violation rather than a quality concern.
- It fires on 0 of the 1,635 corpus playbooks. Every collection task in shipped content has a form,
  which is exactly the shape a check should have when its whole content is "the platform will
  refuse this". The corpus error-free rate is unchanged at 60.1 per cent.

The check was verified against the file that actually failed rather than a synthetic one: ERR-024
fires on the exact build the tenant rejected, and is silent on the rebuild.

This is the fifth check in six releases whose absence was found by something outside the bundle,
and the second found by a tenant rather than by the eval. The eval cannot find this class at all:
it scores playbooks that were never uploaded anywhere.

## 0.12.0

LAW P19, and a check that was built, measured, and refused.

Three judges scored each of sixteen playbooks this bundle authored. One failure class dominated:
`unhandled_empty_enrichment` carried a majority of judges on SEVEN of the eight complete items. The
playbook enriches, the enrichment can return nothing, and it consumes the output anyway. Every one
of those playbooks resolved every reference and linted clean, which is the point -- ERR-015 asks
whether a path is PRODUCIBLE, and no static check can ask whether the task returned anything.

So P19 is a law and nothing enforces it. That was not the intended outcome. A check was designed,
prototyped against the corpus, measured at 2.9 per cent, and shown to fire on a known-bad control
while staying silent on a known-good one. Three independent reviews refused it anyway, and both of
their reasons were sufficient on their own.

The first is that the measured rate was not the rate of the stated rule. Two reviewers
reimplemented the rule from its own prose and got 8.1 and 10.4 per cent. The prototype carried
three narrowings its description never mentioned -- a verb regex over producer commands, a blanket
same-brand skip, a blanket handle skip -- so the rule that would have shipped was three to four
times broader than the one that was measured.

The second is fatal and is the more useful lesson. The check could verify that a condition EXISTED
and never that it GATED. A reviewer built a control identical to the passing one except that the
condition's `#default#` branch also continued to the consumer: it tests exactly the path the
message demands, the command still runs with an empty argument, and the check is silent. The
remediation the message asked for was reachable by an edit that changed no runtime behaviour. That
is the same shape as binding an input to a guessed issue field to silence WARN-013, which this
bundle removed in 0.8.0 for the same reason. A check whose fix can be faked is worse than no check,
because it manufactures the confidence it was supposed to earn.

What ships instead is the idiom, measured rather than asserted. 601 of the 1,635 corpus playbooks
gate at least one command output on emptiness; 588 of those gates sit directly downstream of the
command that produced the value. 97.8 per cent of them wire the empty branch somewhere explicit,
usually a terminal end task, and 17.2 per cent route it through a task that records the negative
result first -- which is what makes "we looked and found nothing" distinguishable afterwards from
"we never looked".

Three points the corpus settles, all of them mistakes the judges caught in our own output.
Availability is not emptiness: an enabled integration still returns zero rows, so an
`IsIntegrationAvailable` gate does not discharge this. A gate must name what the next task reads,
and some commands write their whole raw response to the root even on a zero-hit search, so a gate
on that root can never fire. And `SetAndHandleEmpty` is belt and braces inside the guarded branch,
never a replacement for the branch.

- `references/context-and-dataflow.md` gains the section, immediately after the one arguing why an
  unresolved reference is the dangerous case. This is the same asymmetry one step further on.
- `SKILL.md` carries P19 in the register and in the reasoned rules, and says what the refused check
  taught: a gate has to actually gate.
- The worked example is one of our own. Of the eight playbooks judged in the first run, the single
  one not flagged gates on the specific accessor, carries an `#error#` branch, re-reads to confirm
  the block took effect rather than assuming it, and gives each outcome its own end task.

## 0.11.0

The issue field name is derived from XDM, and this bundle said it was unknowable.

A playbook authored with 0.10.0 was imported to a tenant and run. It loaded and its graph was
correct; one thing was wrong, and it was the input binding this bundle had marked as a guess.
`issue.source_ip` does not exist. The field is `issue.xdmsourcehostipv4addresses`.

That is not a different guess. It is the XDM field `xdm.source.host.ipv4_addresses` with its dots
and underscores removed and lower-cased, and GoCortexIO content always models to XDM, so the
issue-side name is DERIVED rather than guessed. The transform was checked against the schema guide:
the XDM field is real and the flattening reproduces the measured name exactly.

0.8.0 deleted this bundle's claim that one issue field was confirmed, and replaced it with the
claim that none is knowable offline. The first was wrong and the second was too strong. What was
missing both times is that the NAME and the PRESENCE are different questions:

- The name is derivable and mechanically checkable.
- Whether the field is populated on any given issue is a property of the tenant and of the
  correlation rule's mapping, and no offline check reaches it.

So the guard on the value survives unchanged, and so does the rule that the two absences want
different end tasks. A derived name that resolves to nothing looks exactly like a guessed one.

- WARN-017 reports an XDM path left unflattened. `issue.xdm.source.host.ipv4_addresses` names
  nothing on any issue and resolves empty, silently. Mechanically decidable, so it is its own code
  rather than a note on WARN-014.
- WARN-014 now says which case it is looking at: an XDM-derived name whose presence is still a
  tenant question, or a name that is not XDM-derived at all and is worth checking because content
  authored here normally produces the XDM form. A name outside the XDM form is not wrong by itself
  -- `_time` is the anchor time and is not one.
- P7 is restated. It said an issue-side field name is a claim about the tenant. It now says the
  name is the XDM name flattened, the derivation is reliable, and the presence is not.
- `references/platform-issue-context.md` leads with the derivation and keeps the older section
  underneath it, marked as what it got wrong and what it still gets right.

The first implementation of WARN-017 could not fire. Both call sites took the accessor's FIRST
segment as the field name, which reduces `xdm.source.host.ipv4_addresses` to `xdm` and reports it
as well formed -- the exact case the code exists for. Fixed by passing the whole accessor, and
proved by linting a playbook that carries both an unflattened and a flattened binding. That is the
fourth check in four releases whose first implementation was silently inert, and the pattern is now
specific enough to name: a check added beside an existing extraction inherits that extraction's
assumptions, which were written for a different question.

WARN-017 fires on 0 of the 1,635 corpus playbooks, which is correct rather than inert: upstream
content is `incident` rooted. The corpus error-free rate is 60.1 per cent, unchanged.

## 0.10.0

Eighteen laws, and an index that halved without losing the property it exists for.

### The laws

The bundle had ten hard rules in prose and 39 lint codes, and nothing connecting them. So a rule
could exist that no code enforced, a code could exist that no rule had asked for, and neither was
visible. They are now a numbered register, P1 to P18, declared in `scripts/lint_playbook.py`,
printed by `--laws`, and tabulated in `SKILL.md`. Every one of the 39 codes maps to exactly one
law, no law names a code that does not exist, and a bundle test fails if the register and the table
drift apart.

P17 and P18 are enforced by nothing, and they are in the register saying so. P17, British English,
because spelling is not decidable from a word list without flagging vendor strings, command names
and context paths, all American by origin and all of which must stay verbatim. P18, read the
finished playbook as a reviewer, because every check here is structural: a playbook can satisfy all
39 codes, resolve every reference, and still be the wrong response to the alert. Listing only the
enforceable laws would have quietly redefined the rules as whatever the linter happens to do, which
is the failure this register exists to prevent. It is the maestro's A24 pointed the other way.

### The index

956 KB to 492 KB, a 48 per cent cut, with the one load-bearing property untouched: all 13,749
commands and 1,438 automations are still present by NAME, so a name still cannot be invented.

What varies now is detail. A brand is live when any corpus playbook calls any of its commands; 549
of 1,310 are, and they keep full arguments and outputs. The other 761 keep existence only.

The obvious rule -- keep the commands playbooks actually called -- was built first, measured, and
thrown away. It cut 70 per cent and left 81 to 95 per cent of the commands thin for CrowdStrike,
Sophos, QRadar and Cortex XDR, every one a vendor this content targets, because a playbook uses a
handful of a vendor's commands and an author needs the rest. It optimised for what playbooks had
done rather than what an author needs. Per-brand selection cuts less and leaves those vendors with
zero thin commands.

A thin record never reads as "takes nothing, returns nothing". `lookup_command.py` says the detail
is not shipped and names the way to get it, and WARN-016 raises it before the linter treats the
command as an unresolvable producer, the same treatment an undocumented Builtin already gets.

Three lossless transforms and one lossy one. Deprecated commands drop arguments and outputs;
arguments become a name list with required and array names held separately, since 27 per cent are
required and 9 per cent are arrays and a flag pair on each spent most of its bytes saying no twice;
outputs are factored under their common parent, which is where the bytes were. `scripts/_index.py`
undoes all three on load, so every reader outside that function sees the record shape it always
saw, including a `d` that is present and false rather than absent.

The lossy one is a six-segment cap on output paths. Real playbooks put 99.82 per cent of their
declared outputs and 99.68 per cent of their references within six, while the index stored 1.85 per
cent deeper -- detail nothing has ever read. Four segments would have saved more and cost 12.4 per
cent of real declared outputs, a false WARN-015 on one output in eight, so it was not taken.

### What the measurement caught

Dropping detail for deprecated commands made the missing arguments read as undocumented ones, and
WARN-001 rose by 2,266 across the corpus -- noise stacked on calls that ERR-012 already condemns.
ERR-012 now suppresses the argument and output checks for the call it condemns, and WARN-001 fell
to 340, below where it started. WARN-010 rose by 364 in exchange, which is honest: a deprecated
command's outputs are no longer carried, so references to them are unresolved rather than falsely
resolved, and WARN-010's message was widened because it no longer only means "a Builtin".

The corpus error-free rate is 60.1 per cent, unchanged, and no playbook that linted clean before
carries an error now.

WARN-016 reports zero findings against the whole corpus, and that is correct rather than inert:
live brands are derived from corpus usage, so no corpus playbook can call a thin command by
construction. It was proved to fire by synthesising a call to one.

## 0.9.0

A second authoring run, against 0.8.0, on the same eight briefs.

The change 0.8.0 made held, and held on the dimension it was aimed at: inputs carrying a default
that resolves went from 2 of 8 to 7 of 8. WARN-013 fell from six findings to one and WARN-014 rose
from two to seven, which is exactly the trade it was built for -- an author binding the input and
recording that the name is unverified, instead of choosing between a guess that silences the
warning and a violation that does not. One session quoted the new rule back while explaining its
choice. Nothing else moved: command recall, precision and house conformance were identical to three
decimals across all eight, and all eight playbooks were different files.

Then the same run found four things wrong with the release that produced it, three of them made
worse by 0.8.0 rather than by anything older.

- `scripts/scaffold_playbook.py` still recommended `{"ctx": "issue.username.[0]"}` in two places,
  and `scripts/lint_playbook.py` and `assets/builtin_commands.json` in one each. 0.8.0 corrected
  `SKILL.md` and the reference pages and left the scripts alone. That is the worse half to leave:
  the scaffolder docstring is where `SKILL.md` sends an author for the spec format, so the stale
  copy is the one actually read while writing a spec.
- The minimal example printed by `--example` had an input with no `value`, so it emitted WARN-013.
  The bundle's own starting point broke the bundle's own hardest input rule, and `SKILL.md` names
  that example as step three. It now binds to the trigger and emits WARN-014, which is the honest
  state rather than a defect.
- A playbook's declared `outputs` were never checked against a producer. ERR-015 covers a path a
  task reads; nothing covered a path the playbook promises. WARN-015 covers it now.
- `lookup_command.py --brand` matches by substring, so `--brand "CrowdStrike Falcon"` -- the
  spelling in the pack name and the playbook title -- returns 31 commands from three unrelated
  integrations and none from the one wanted, which is `CrowdstrikeFalcon`. Recorded, not fixed:
  it wants a near-miss note rather than a one-line change, and it is in the morning brief.

WARN-015 was written twice. The first version reported nothing at all, because it tested the
output's HEAD against the produced prefixes as well as the whole path, and one task producing
`CrowdStrike.Detection.ID` then let every output under `CrowdStrike` pass. The promise is the whole
path, so the whole path is the test. This is the second check in two releases whose first
implementation was silently inert, which is an argument for always confirming a new code fires on
the case that motivated it before believing the sweep.

It fires on 100 of the 1,635 corpus playbooks and adds no errors. Spot-checking shows both genuine
findings and incomplete vendor declarations, so it is a warning and says so.

## 0.8.0

The one issue field this bundle called confirmed does not exist.

Measured on 2026-08-08 against a real fired issue carrying 146 fields, 38 populated: the actor
field is `user_name` and `username` does not appear on that issue at all. The anchor time is
`_time`, in epoch milliseconds, and `occurred` does not appear either. `references/platform-issue-context.md`
asserted `issue.username.[0]` was confirmed, and every example in this bundle was built on it.

The repair is not to swap the name. `user_name` was measured on one issue type, on one tenant,
through one correlation rule's `alert_fields` mapping, so promoting it would move the false
certainty rather than remove it. What had to go is the distinction: there is no confirmed name and
no guess, only names that have been read off a real issue and names that have not.

An evaluation harness rediscovered the consequence from the other end, and that is what made the
shape of the fix obvious. Eight sessions authored a playbook each from a brief, blind, and seven of
the eight wrote up the same dead end unprompted: the hard rule says never leave an input
undefaulted, the reference page says no issue-side name can be confirmed offline, and between them
there is no compliant move. Bind to a guessed name and WARN-013 disappears while the silent failure
stays; leave it undefaulted and break a hard rule. Six of the eight chose the hard-rule violation
and said why.

So the missing piece was never a check. It was a way to bind an input and keep the uncertainty
visible.

- `references/platform-issue-context.md` no longer calls any issue field confirmed, and says what
  the false one cost: a 32-task playbook that was a silent no-op from its first task to its last.
- WARN-014 reports an issue-side field name as unverifiable, on task references and on input
  defaults both. The input-default half is the one that matters, because binding a default to the
  trigger is the pattern `SKILL.md` prescribes, and a first implementation that walked only tasks
  fired on none of eight playbooks that had two such bindings between them.
- It fires on 1 of 1,635 corpus playbooks and adds no errors; the corpus error-free rate is
  unchanged at 60.1 per cent.
- `SKILL.md`'s hard rule now names the third route: bind it, and let WARN-014 stand as the record
  that the name is unverified.
- Illustrative examples move off `username`, a name measured to be absent. Nothing is relabelled
  confirmed, because nothing is.
- `tests/test_lint_and_scaffold.py` asserts the worked example carries exactly three WARN-014, one
  per issue-bound input. It previously asserted no warnings at all, which encoded the assumption
  this release removes.

Four smaller findings from the same eight sessions, each verified before it was acted on:

- `references/context-and-dataflow.md` listed ten server roots and omitted `issue` and `issues`.
  The page an author reads for dataflow did not list the trigger root of the platform this bundle
  targets, which is the gap that caused the 0.2.0 incident still described in this file.
- `assets/example_spec.json` read `brandInstances` from `IsIntegrationAvailable`, whose only
  recorded output is `True`. The bundle's own worked example taught a context path the catalogue
  does not have.
- `scaffold_playbook.py` supported `results`, `starttaskid`, `tests`, `fromversion`, `outputs`,
  `marketplaces`, `supportedModules` and `tags` and documented none of them. Supported and
  undocumented is the worst combination: an author working from the documented format alone cannot
  write a condition task that delegates to a script.
- Nothing said which `marketplaces` value Cortex XSIAM takes, while `platform` and `xsiam` both
  exist in the schema. A coin flip on a field that decides where the item ships is now stated.

## 0.7.0

Three items reported on 2026-08-08 that never received a verdict, answered together.

The report came from `cortex-content-pack-go-again`, was recorded against this bundle at 0.3.0, and
the branch carrying it is no longer on disk. Under their own return contract silence is not a
decline: an unanswered item stays open and stays on loan. All three are answered here, in verdict
shape, one reply rather than a trickle.

### Item 1, the indexing rule. CORRECTED, and the correction is ours to make.

`references/platform-issue-context.md` said an unindexed array reference puts a list where a scalar
was expected, and left the consequence at a comparison that does not match. That is the mild half. A
list renders carrying its own punctuation, and inside a quoted literal those characters end the
literal, so the same mistake can be a hard parse error at the integration rather than a query that
quietly returns nothing. It is the mechanism their LAW N22 exists for. Stating only the mild half
made the rule look like a matter of tidiness.

### Item 2, the empty-string premise. CORRECTED.

The empty string was stated as the rule and it is only the string case.

Four prose passages and three code sites said an input with no default "resolves to the empty
string", without qualification. That is true of a string and false of a datetime, which resolves to
the Go zero-time `0001-01-01T00:00:00Z`. The difference is not cosmetic. The zero-time is
non-empty, it parses, and it is a valid instant, so the datetime case produces none of the symptoms
the pages describe: no malformed argument, no parse error, no line and column in a query nobody
wrote. A window bound to it simply sits at year one and the playbook reports what it finds there.

The consequence is a guard that cannot work. Anyone reading "it resolves to the empty string" and
writing a check against emptiness has written a test that is never satisfied on a datetime, and it
reads as passing at precisely the moment it is failing. WARN-013's own reasoning inherited the
premise, and its message asserted the empty string to the author as fact.

This was reported to this bundle by `cortex-content-pack-go-again` on 2026-08-08 as one of three
items, and no verdict was ever returned; the branch carrying the report is no longer on disk. The
fact itself is theirs and is recorded at their `phases/08-cortex-playbook-build.md:249`, where the
two-pass tenant pre-flight substitutes the sentinel the shape actually produces, and warns that
substituting empty where the platform sends a sentinel tests a case that cannot happen.

The verdict is CORRECTED, and it is our premise that was wrong rather than theirs.

- `SKILL.md`, `references/gotchas.md`, `references/platform-issue-context.md` and
  `references/validation-codes.md` now state that the substituted value depends on the input's
  SHAPE, name the zero-time for a datetime, and say plainly that an emptiness test around one
  cannot fire.
- `references/platform-issue-context.md` gains a section for it, and its heading no longer says the
  value resolves to empty.
- WARN-013's message names the sentinel rather than asserting the empty string, and the comment
  beside the check explains why the code is raised on the DEFAULT being absent: there is no single
  absent value that a downstream test could look for.
- The remedy is unchanged and now has a second half: guard the sentinel the shape produces, or keep
  a time bound out of the query text and put it in `time_frame`, the argument built to carry it.

### Item 3, ownership of a safe anchor-guard wrapper. DECLINED.

The idiom never worked, and a wrapper for it would make it look supported. The honest form of "do
not use this" is an absence, not a documented helper with a warning attached. Where a value
genuinely cannot be kept out of a query text, the fail-closed character gate belongs to whoever can
walk the task graph and prove it holds, and this bundle reads one playbook file and cannot.

### And a register to put the decline in

The reason a verdict was lost is that there was nowhere here for one to live. `SKILL.md` gains a
short table of decisions taken and not to be revisited, carrying this decline and the standing fact
that this bundle does not author Triggers. A decision recorded only in the session that made it is
one the next session makes again, possibly differently.

## 0.6.1

THE CONDITION NESTING WAS DOCUMENTED BACKWARDS, AND AN INVERTED SAFETY CONDITION FAILS OPEN.
references/task-types.md said "a list of OR groups, each a list of AND clauses". The outer list is
AND and the inner list is OR: `[[A, B], [C]]` means `(A OR B) AND C`.

REPORTED BY THE PACK-BUILDING SESSION AND CARRIED BY MEASUREMENT, NOT BY A READING. Over all 1,636
shipped playbooks, classifying every condition label by shape and asking whether its task NAME
contains "and" or "or": clauses split across outer groups skew 141 to 15 toward "and", clauses in
one group skew 2 to 33 toward "or". A double dissociation across 1,010 labels, both arms predicted
by outer-AND/inner-OR and both contradicted by the reverse.

THE REPORTER'S FIRST WITNESS WAS WITHDRAWN BY THE REPORTER. It had two outer groups whose clauses
were byte-identical, and A AND A is equivalent to A OR A, so it discriminated nothing. The
measurement that replaced it discards degenerate groups for that reason.

HOW IT SURVIVED SEVEN VERSIONS, which is the more useful half. The page's own example is one outer
group holding one clause, so it cannot distinguish the two readings, and nothing else in the
bundle constrains them -- lint_playbook.py checks that every declared label has a branch and never
inspects boolean structure. An assertion with an example that cannot test it, and no other
witness, is the same shape as a check that runs and matches nothing.

Landed from an unrelated session on a report it did not own. Two findings from the same report are
NOT actioned here: the scaffolder's missing loop.forEach spec key, which is real at both 0.6.0 and
0.13.0, and the Job-cannot-override-inputs law. Both belong with the branch that has those files
open.

## 0.6.0

The README had no Licence section; three of the five bundles did not. Added, matching the canonical
form. A banner pin of this bundle's own is added -- the only pins lived in the harness and skip
when siblings are absent, which is the install a public reader gets.

## 0.5.0

The shared bundle-standard suite gains a resolving arm on
`test_no_instrument_cites_a_path_inside_another_bundle`, which had never matched anything. It
looked for a path prefixed with a bundle's own directory name, and nobody writes those thirty
characters before a filename -- an author writes `references/<page>.md`, which is the same shape
as a path into their own bundle. The new arm RESOLVES instead: a citation shaped like an
in-bundle reference that does not exist here is a path a standalone reader cannot open.

The arm is narrow because a looser one was measured first and would have shipped noise, flagging a
ratio, a URL path, a repository name and eighty-odd `../` links that resolve correctly against
their own directory. Only a bundle-relative prefix or an explicit `../` counts, globs are skipped,
relative links resolve against the citing FILE, and CHANGELOG.md is exempt because this project
does not rewrite history to keep a checker quiet.

A third arm -- refusing a path into the private content repository -- was measured and REFUSED,
with the reason recorded in the test: a private pack and a public one are the same seven
characters followed by a name, so the check would flag legitimate upstream evidence to catch one
line. That trade was already refused once over British English.

The suite stays byte-identical in all five bundles, so all five carry this release.

## 0.4.0

The XQL string-literal splice material arrives, and it CORRECTS a claim this bundle was making in
two places.

`references/gotchas.md` gains 825 words on interpolating a context value into an XQL string
literal: why `"${inputs.X}"` is text substitution rather than a parameter, the two ways it fails,
the escape-exists axis that decides between moving a value out and gating it, and the six-clause
fail-closed graph gate. The pack-building harness was carrying all of it because this bundle was
not. Its LAW N22 and the gate check stay there, since the enforcement is theirs; the knowledge is
now here.

THE CORRECTION. This bundle said, in `references/gotchas.md` and again in
`references/platform-issue-context.md`, that an undefaulted input resolves to the empty string.
That is true of a STRING input and false of a DATETIME one, which arrives as the Go zero time
`0001-01-01T00:00:00Z` -- non-empty, parses, and therefore slips past `= ""` and `isNotEmpty`
alike. The query then runs with its window anchored in year 1 and returns nothing, which is
indistinguishable from a real empty result. The string case is loud; this one is silent. Both pages
now carve out the datetime case and say to guard it in the task graph rather than in the query
text.

## 0.3.3

Banners.

This bundle had no banner art. It announces STAGES now, and stops loudly, the same way every other bundle in the project does.

- Added `references/console-output.md`: the STAGE, ACTION REQUIRED and KEY DECISION banners, with the squirrel, the rules for each and the test for when a banner is due. The page is identical in every instrument bundle and is complete on its own -- nothing on it needs another bundle installed. The art was lifted from the harness's own templates rather than retyped, because a hand-rendered banner loses the squirrel first.
- SKILL.md gains a short pointer at it. The templates stayed out of the card deliberately: they cost 486 words and this card had 171 words of headroom under the standard's ceiling.

## 0.3.2

Conformance with the project-wide bundle standard.

SKILL.md carried no SPDX header. It has one now, directly under the frontmatter, matching the other three bundles.

- Added `tests/test_bundle_standard.py`, an identical copy of which every bundle in this project carries and runs. It checks the four required files, the frontmatter keys and their order, the declared name against the directory, the AGPL licence, a CHANGELOG entry for the declared version, the version named in prose, an SPDX header on every source file, ASCII-only text, and a ceiling on the SKILL.md body. The written standard is `references/bundle-standard.md` in `cortex-content-pack-go-again`, and a test there refuses any drift between the copies.
- A British English check was written, measured against every bundle, and rejected before it shipped. The estate is already British and an unrestricted match returns only `otherwise`, `size`, `premise` and the SPDX identifier. A check whose every finding is wrong advice does not ship.

## 0.3.1

The bundle-integrity suite passed on a clean checkout and failed on every second consecutive run.

`iter_source_files` globbed every `.md` and `.py` under the bundle and excluded only `tests/`, so it picked up `.pytest_cache/README.md` once pytest had written one. That file carries no SPDX header and uses markdown emphasis, so two guards reported a defect in a file no author wrote. A first run created the cache after the walk had finished; every run after that failed. Red for a reason with nothing to do with the change under test, in the one suite whose whole job is to be trusted about the bundle's contents.

- `iter_source_files` now skips `.git`, `.pytest_cache`, `__pycache__`, `.ruff_cache` and `.mypy_cache`, matched on path parts rather than a string prefix so a directory nested anywhere is caught. The maestro's `_bundle_text_files` uses the same idiom.
- Added `.gitignore`. This was the only one of the four bundles without one, and the other three all ignore exactly these paths.
- Two tests: one asserting the walk excludes generated directories while a cache directory actually exists, so it is not vacuous, and one asserting the walk still reaches real sources, because a walk that excluded everything would satisfy the first and check nothing.

Found while verifying a merge across all four bundles, by running the suites twice.

## 0.3.0

WARN-013 was reading the wrapper and reporting on the payload.

0.2.0 added the check and stated the rule correctly; the test beside it was `if isinstance(value, dict) and value: continue`, which asks whether the wrapper has anything in it rather than whether the default resolves to anything. `{}` and `{"simple": ""}` are the same empty string to the platform, and only the first looks empty to a truth test, so `{simple: ''}`, `{complex: {}}` and `{complex: {root: ''}}` all passed as defaults. The defect that prompted the check happened to serialise as `{}`, the one shape a truth test does catch, which is what made the shallow version look sufficient.

It was found by the `cortex-content-pack-go-again` bundle comparing its release gate against this linter -- two implementations of one rule with nothing comparing them, which is the state that lets them drift apart quietly. They now agree on all 26 shapes tested, and the table proving it is the point of the new test rather than decoration: the divergence survived a release precisely because the assertion beside it was prose.

A falsy literal is the opposite failure and matters as much. `0` and `false` are real defaults -- a lookahead of zero minutes is a legitimate window -- and a truth test refuses them, which blocks correct content and leaves the author no way to comply. The payload is stringified before it is judged, so they read as the literals they are.

The route that reached the gap was in the scaffolder, not in an unfinished binding: an input left undefaulted emits `{}` and has always been caught. A spec giving `{"ctx": ""}` scaffolded to `{"complex": {"root": ""}}`, a reference to nothing wearing the shape of a real one, and nothing objected at either end.

- WARN-013 is judged on the payload. `{simple: ''}`, `{simple: '   '}`, `{complex: {}}`, `{complex: {root: ''}}` and a `complex` node carrying an accessor but no root now all report. A literal `0` or `false`, a root-only reference and a bare scalar all pass.
- `scaffold_playbook.py` raises `SpecError` on a blank context path instead of emitting a rooted reference to nothing.
- WARN-013's text no longer says an input "declares no default", which is untrue of every shape this release adds. It says the default resolves to nothing.
- New table-driven test over the shape matrix in both directions, so a future shallowing fails a test rather than a tenant.

## 0.2.0

Learnt from a playbook that lint-checked clean and failed on the tenant.

The bundle knew the XSOAR context roots and not the Cortex Platform one, so a reference to `issue.username.[0]` raised ERR-015 and the scaffolder refused to write the file. That leaves one way out, and it is the wrong one: declare a playbook input for a value the trigger already carries. `issue` and `issues` are now server roots alongside `incident` and `alert`.

The detour then met the second gap. The spec has always accepted a `value` on an input, but the docstring documented only `key`, `description` and `required`, so the defaults went unwritten and the descriptions carried the fiction instead ("defaults to 120"). An input with no default resolves to the empty string rather than raising, and where the reference sits inside a `${...}` interpolation that empty string is spliced into the surrounding text: `filter x <= ${inputs.N}` reached the query engine as `filter x <=` and came back `no viable alternative at input`, citing a line and column nobody wrote. The identity comparison in the same query failed silently instead, because `username = ""` parses cleanly and returns nothing, so the playbook could have reported an empty result as though it had searched. `required: true` does not help: required is enforced against a caller passing inputs, and a playbook started from an issue has no caller.

- `issue` and `issues` added to the server context roots.
- Input defaults may now be a context reference (`{"ctx": "issue.username.[0]"}`) as well as a literal, and the scaffolder docstring documents the `value` key it always supported.
- WARN-013 reports an input used without a default.
- New reference, `references/platform-issue-context.md`: the trigger root and its array fields, the empty-string failure, and the XDM field set GoCortexIO content puts on an issue.
- The worked example binds its three required inputs to the trigger rather than leaving them undefaulted, so the canonical spec stops teaching the defect.

## 0.1.0

First release. Playbook authoring as files, checked against the content corpus rather than against memory.

- Added the command catalogue: 13,807 integration commands and 1,438 automations, with argument names, output context paths, deprecation status, and a derived replacement for 251 of the 1,340 deprecated commands. Derived from 1,335 integration and 1,440 automation definitions in the public content repository. Ships gzipped at 956 KB and is read with the standard library.
- Added `lookup_command.py`, `scaffold_playbook.py` and `lint_playbook.py`, covering the resolve, build and check loop offline.
- Deprecated commands are refused rather than warned about. A deprecated command still resolves and still runs, so no test catches it and the cost lands later on somebody debugging odd behaviour. The trap is that vendors rename rather than delete: `xdr-isolate-endpoint` against `xdr-endpoint-isolate`, `xdr-run-script` against `xdr-script-run`, the same words reordered, which recall picks between at close to chance. `lookup_command.py` reports one as a failure naming the replacement, `lint_playbook.py` raises ERR-012, and `scaffold_playbook.py` writes no file at all. Shipped content is not a guide here: the corpus contains 537 uses of deprecated commands.
- Added `_pbyaml.py`, a reader and writer for the playbook YAML subset, so the bundle needs no third-party package. Verified against the whole corpus in both directions: all 1,641 playbooks parse to results identical to the reference implementation, and all 1,641 re-emit so that implementation reads them back unchanged. Getting there needed four fixes that a smaller sample would not have surfaced -- double-quoted multi-line folding with backslash continuations (the `view` payloads rely on it), nested sequences for condition filters, plain keys containing colons (the schema's marketplace variants, `description:xsoar`), and stripping only space and tab rather than Python's Unicode whitespace, which silently ate the non-breaking space two playbooks carry inside a value.
- Emission suppresses YAML anchors. Not one corpus playbook uses them, and a general-purpose dumper produces them by default the moment two tasks share a value -- every task shares `timertriggers: []`, so the first draft of this bundle emitted `&id001` and `*id001` throughout. Valid YAML that nothing else in the ecosystem looks like.
- Layout is computed rather than imitated. Measured over 32,828 corpus edges, 99.9 per cent point downward, the vertical step clusters on 175 pixels and the horizontal on 0 or plus/minus 215. A longest-path layering with columns forking only where a task branches reproduces that shape. Longest-path and not shortest-path: only the former guarantees a join sits below every branch feeding it. Columns are compacted before emitting, without which a column vacated by a join leaves a visible gap -- an early draft placed tasks at x = 50, 480, 695, 910, jumping 430 pixels at the first fork.
- Two tasks may not be drawn at the same point. The join-centring pass pulls a task with several predecessors back to its leftmost parent's column, and where a sibling already sits at that depth and column the two land on exactly the same coordinates. The second is then invisible rather than merely untidy: the graph is correct, the file lints clean, and a task is missing from the drawn playbook. Found by reading a generated file back rather than by any check, which is why WARN-012 now exists and why the scaffolder resolves the collision by pushing the later task into the first free column at that depth.
- Task identifiers are UUIDv5 over the playbook id and task id, so a spec re-emits byte-identically and an edit yields a reviewable diff. `taskid` and `task.id` are set together, which the platform requires as a system requirement and does not usefully report on when violated.
- Added the 42 server-side Builtin commands as a hand-curated asset. No integration definition declares them, so they cannot be derived from the corpus the way integration commands can; names and arguments are mined from 1,512 uses across the corpus. Entries carrying `outputs_unknown` may write context the asset does not list, so an unresolved reference is never reported as an error on their account. `setIncident` and friends take incident field names as arguments, which are tenant-extensible, so their argument set is marked open and never flagged.
- Calibrated the linter against shipped content: 60 per cent of the 1,641 corpus playbooks lint error-free with zero crashes. Reaching that figure meant fixing four classes of false positive rather than tuning thresholds -- a bare `script` field naming an automation instead of an integration command (which reported every `Set` task in the estate as unknown), `${...}` references inside plain strings counting as context reads (without which half the declared inputs looked unused), `Set` automations writing a key named by an argument and `collection` tasks writing under their own name (neither appears in any output declaration), and YAML 1.1 booleans as branch keys. The residue is dominated by genuine findings: 537 deprecated commands and 645 declared-but-unused inputs, the latter validated by demisto-sdk as PB118 too.
- Recorded the open question rather than papering over it. Whether the editor rewrites `view` on first save has not been tested against a live tenant; if it does, expect cosmetic diff churn on the first graphical edit of a generated playbook. Every check in this bundle is static, and no static check can tell whether the branches are the right way round.
