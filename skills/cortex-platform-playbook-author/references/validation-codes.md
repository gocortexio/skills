<!--
SPDX-FileCopyrightText: GoCortexIO
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Validation codes

Every check `scripts/lint_playbook.py` performs. The linter is the source of truth; `python3 scripts/lint_playbook.py --list-codes` prints the current list.

An ERROR sets the exit code to 1. A WARN never does.

Where a check corresponds to a demisto-sdk validator the identifier is given, so a finding here can be cross-referenced against the official tool. Those validators are pure graph reasoning, which is why they can be reimplemented offline with no third-party package.

## Errors

| Code | Meaning | demisto-sdk |
| --- | --- | --- |
| ERR-001 | Required top-level key missing, or the file will not parse | schema |
| ERR-002 | Required task key missing | schema |
| ERR-003 | `taskid` does not equal `task.id` | PB109 |
| ERR-004 | Task `id` field does not equal its map key | PB108 |
| ERR-005 | Task has no previous task | PB103 |
| ERR-006 | Branch points at a task that does not exist | |
| ERR-007 | Task unreachable from `starttaskid` | PB101 |
| ERR-008 | Condition label declared with no matching branch | PB122 |
| ERR-009 | Condition task has no branches at all | |
| ERR-010 | `#default#` is the only branch, so the condition decides nothing | PB126 |
| ERR-011 | Command is not in the index | |
| ERR-012 | Command is deprecated | |
| ERR-013 | Automation is not in the index | |
| ERR-014 | Required argument not supplied | |
| ERR-015 | Context reference resolves to nothing upstream | |
| ERR-016 | Declared input is never used by any task | PB118 / PB119 |
| ERR-017 | Reference to an input the playbook does not declare | |
| ERR-018 | File uses YAML anchors or aliases | |
| ERR-019 | Task `view` is not parseable position JSON | |
| ERR-020 | `starttaskid` names a task that does not exist | |
| ERR-021 | Duplicate `taskid` across tasks | |
| ERR-022 | Task type is not in the schema enum | |
| ERR-023 | Automation is deprecated | |

## Warnings

| Code | Meaning | demisto-sdk |
| --- | --- | --- |
| WARN-001 | Argument is not documented for this command | |
| WARN-002 | Branch key has no matching condition label | |
| WARN-003 | Hardcoded integration instance name | PB106 |
| WARN-004 | Edge does not point downward in the layout | |
| WARN-005 | Condition or filter operator outside the corpus vocabulary | |
| WARN-006 | Transformer outside the corpus vocabulary | |
| WARN-007 | Context resolves only via the standard indicator model | |
| WARN-008 | `DeleteContext` with `all=yes` discards the whole context | PB105 |
| WARN-009 | No test playbook declared | PB133 |
| WARN-010 | Context may come from a Builtin or sub-playbook with undocumented outputs | |
| WARN-011 | Sub-playbook is not resolvable, so its outputs cannot be checked | |
| WARN-012 | Two or more tasks are drawn at the same position | |
| WARN-013 | Input has no default that resolves to anything, so it is empty unless a caller supplies it | |
| WARN-014 | Issue-side field name cannot be verified offline | |
| WARN-015 | Playbook declares an output that no task in it produces | |
| WARN-017 | Issue field name carries an XDM path that has not been flattened | |
| WARN-018 | Issue field name is an `alert_fields` address key or `xdmsourceipv6`, the kind of name seen not to resolve on one pack's issues | |
| WARN-019 | Condition task declares an error route; a condition's error route was seen not to be taken (one tenant, one run) | |
| ERR-024 | Data-collection task has no form, which the platform refuses at upload | |
| ERR-025 | Task declares an errorPath and has no `#error#` branch, so the error route lands nowhere | |

## Notes on the ones that need judgement

WARN-013, input with no default. A warning rather than an error because a parent playbook genuinely can supply an input at call time, and the linter cannot see the caller. It is nonetheless the finding most worth acting on, because the failure it predicts is silent: an input with no default resolves to the empty string rather than raising, so a `${inputs.X}` interpolated into a query argument splices nothing into the text and the query reaches the integration malformed -- `filter x <= ${inputs.N}` arrives as `filter x <=` and is rejected at a line and column the author never wrote. A comparison degrades more quietly still, since `username = ""` parses and returns nothing, so a playbook with empty inputs reports an empty result as though it had looked. And the empty string is only the STRING case: a datetime resolves to the Go zero-time `0001-01-01T00:00:00Z`, which is non-empty and parses, so the datetime case produces neither a parse error nor an emptiness a guard could catch. That is why this code is raised on the DEFAULT being absent rather than on any downstream test of the value: there is no single absent value to test for. `required: true` does not prevent any of it: required is enforced against a caller passing inputs, and a playbook started from an issue has no caller. Bind the default to the trigger (`{"ctx": "issue.user_name.[0]"}`) or give it a literal. See [platform-issue-context.md](platform-issue-context.md).

The check reads the PAYLOAD, not the wrapper. `{}`, `{"simple": ""}`, `{"complex": {}}` and `{"complex": {"root": ""}}` are all the same empty string to the platform, and only the first looks empty to a truth test, so a wrapper with a key in it is not evidence of a default. A falsy literal is the opposite case and must pass: `0` and `false` are real defaults, a lookahead of zero minutes is a legitimate window, and a check that refuses them leaves the author no way to comply. The scaffolder refuses a blank `ctx` path outright rather than emitting `{"complex": {"root": ""}}`, which is the only route that put the shape into a playbook in the first place.

WARN-011, an unresolvable sub-playbook. The check has not changed; what it means has. It used to read as a coverage gap -- the outputs cannot be verified, so downstream references are not errors. Measured on a tenant on 2026-09-01: a 52-task playbook carrying exactly this warning panicked the server on upload with a nil pointer dereference in `playbook.go`, and the identical file with that one task replaced uploaded cleanly. One task changed between the two attempts, so the reference is the cause.

It stays a warning rather than becoming an error, for the reason it was a warning in the first place: a sub-playbook this bundle cannot see may still be present on the tenant, and refusing every unresolvable reference would block correct content. What changed is the message, which now names the consequence instead of leaving it at "cannot be verified".

Two lessons sit behind this one. A playbook that lints clean can still be un-importable, and this bundle has now been surprised by that twice in one day -- ERR-024 was the other. And a probe does not belong inside a deliverable: the reference was shipped deliberately, inside a 52-task file, to find out whether the sub-playbook existed. It took the whole upload down with it, twice, and the same question was answered afterwards by a four-task file that risked nothing.

ERR-024, a collection task with no form. An error rather than a warning because the file cannot be imported at all: a real tenant refused the upload on 2026-09-01 with "does not have form defined (100302)", naming the task by its UUID. The playbook had linted clean, which is how it reached the tenant.

The scaffolder now emits a complete form and message for every collection task from a compact spec -- title, description, and a list of questions with label, type, options and required -- because the shape has thirteen keys per question and discovering that from a rejected upload is not a reasonable thing to ask of an author. A spec asking for a collection task with no questions is refused at scaffold time rather than emitted.

It fires on 0 of the 1,635 corpus playbooks: every collection task in shipped content carries a form. That is the right shape for a check whose entire content is "the platform will refuse this".

ERR-025, an error path that was declared and never built. On a regular task `continueonerrortype: errorPath` means "on failure, take the `#error#` branch"; on a condition the branch was seen not to be taken (WARN-019). A task that sets it and carries no `#error#` branch has declared an outcome that lands nowhere, which is ERR-008's defect one key over -- ERR-008 reads condition LABELS, and until this code nothing read this key, so the shape emitted, validated and installed.

An error rather than a warning, and the corpus is why. Across the 1,636 declared playbooks there are 25,627 tasks. 949 set `continueonerror`, and of those 885 declare no path at all -- 483 omit the key and 402 set it empty -- while only 64 name `errorPath`. Of those 64, 57 carry the branch and 7 do not. So the check fires on 7 tasks in 25,627, or 0.027 per cent, and the common shape of continuing on error without naming a path is untouched by it. A check that flagged those 885 instead would have cried wolf 126 times for every real finding.

This bundle was generating the defect. The scaffolder used to default `continueonerrortype` to `errorPath` whenever a spec set `continueonerror`, so an author following the guidance in [context-and-dataflow.md](context-and-dataflow.md) -- set `continueonerror` on a task that fans out -- received a task declaring an error path with no branch, and it linted clean because nothing read the key. The default is now the empty string, which is what the platform itself serialises on 12,219 corpus tasks and what `assets/task_defaults.json` already carried for every other task. An author who wants an error path still gets one by asking for it, and now has to build the branch.

It was found by a pack session reporting a production halt, not by review: one refused issue stopped a 100-issue run at 33 tasks, and the same run with real error paths reached 295 tasks and recorded 29 refusals.

On a condition ERR-025 still fires, with the same severity, so the scaffolder still refuses a condition declaring `errorPath` with no branch. Its advice there is the opposite of building the branch, which would wire a route a condition was seen not to take: remove `errorPath` and follow LAW P24. WARN-019 fires beside it.

WARN-019, a condition's error route. A pack session's probe on the owner's tenant on 2026-10-31 ran the same failing comparison twice, in one run: `isAfter` against text that is not a date. As a REGULAR task, the comparison as a filter in `SetAndHandleEmpty` with `continueonerror` and `errorPath`, it failed with "Failed to parse argument" and took its `#error#` route. As a CONDITION, carrying `continueonerror: true`, `continueonerrortype: errorPath` and `#error#` beside its label and `#default#`, it showed Task Error and the run STOPPED; neither `#error#` nor `#default#` was taken. The upload accepted the branch. It fires when a condition sets `continueonerrortype: errorPath` or carries an `#error#` branch, scripted conditions included as the cautious reading, and on nothing in the corpus: none of the 5,907 condition tasks in the 1,636-playbook top-level glob does either. A warning rather than an error because it rests on one tenant and one run. `continueonerror` alone on a condition, set by 72 corpus tasks, was not probed and is not flagged. On a condition `#error#` no longer counts as a branch the condition can take, so `{#default#, #error#}` is ERR-010 and `#error#` alone is ERR-009, as the same branch set without it always was. The fix is LAW P24, not a branch: see [task-types.md](task-types.md), "A condition does not take its error route".

WARN-017, an unflattened XDM name. An issue carries the XDM field name with its dots and underscores removed and lower-cased, measured on a tenant on 2026-09-01: `xdm.source.host.ipv4_addresses` arrives as `xdmsourcehostipv4addresses`. Writing the XDM path as-is names nothing on any issue and resolves empty, silently, which is the failure mode this whole family of codes exists for. Mechanically decidable, so it is a separate code from WARN-014 rather than a note attached to it.

It fires on 0 of the 1,635 corpus playbooks, which is right: upstream content is `incident` rooted and this is a Cortex Platform concern.

WARN-018, an address name the issue did not carry. Added in 0.22.0, beside WARN-017 because it is decided from the file alone. It fires on an issue binding to one of the four address keys a correlation writes in `alert_fields` -- `action_local_ip`, `action_remote_ip`, `action_local_ip_v6`, `action_remote_ip_v6` -- or to `xdmsourceipv6`. Reported by the pack-building session from nine issues raised by one pack's correlations on one tenant: `issue.action_remote_ip.[0]` did not resolve on the issue root, and a release binding it stopped every IPv4 run at its guard; and no `xdmsourceipv6` appeared on the four IPv6 issues, although the query emitted `xdm.source.ipv6` and the rule mapped it to Local IPv6. Those two are observations; the other three keys are listed because they are the same kind of name. Which address key filled which issue field was not seen, because those rules map one address under both the Local and the Remote keys. The table, and what it does not establish, is in [platform-issue-context.md](platform-issue-context.md).

Without it both names drew WARN-014, whose text called `xdmsourceipv6` very likely right and sent an author holding an alert key back to the rule's `alert_fields`, which is where the key came from. WARN-014's note for a name that is not XDM-derived no longer offers `alert_fields` as a way to confirm a name: an `alert_fields` key names an alert column, and the issue field it fills need not share its name. Replayed over that pack's response playbook as it stood in five successive versions, WARN-018 fires on the four that bound one of these names and not on the current one. It fires on none of the upstream playbooks in the checkout measured for 0.22.0, and the per-code counts over that checkout are otherwise unchanged.

A warning, not an error, because it records one tenant's behaviour rather than a property of the platform. It is not widened to every `action_` name, because nothing observed here rules out an `action_` field on another issue: this bundle's index lists `core-get-issues` taking `action_local_port` and `action_remote_port` among its arguments and returning `Core.Issue.action_file_macro_sha256`. An unflattened `issue.xdm.source.ipv6` is still WARN-017, which comes first, and its note says that the flattened form is `xdmsourceipv6`, the name this code reports.

Like WARN-014 and WARN-017, it reads a binding written as context: an input default, a task argument's value, or an operand read as context. A name inside a `${...}` interpolation in a plain string is not read, so a task argument `ip=${issue.action_remote_ip.[0]}` draws none of the three.

WARN-015, an output with no producer. A playbook's declared `outputs` are a promise to whatever calls it, and nothing checked them until now: ERR-015 covers a path a task READS, and there was no check at all on a path the playbook says it WRITES. So a playbook could promise three context paths, deliver one, and lint clean. Two independent authoring runs hit it, one declaring a path that nothing among the 13,749 catalogued commands and 1,438 automations produces. For a retrieval playbook, whose entire purpose is its outputs, it is the check most worth having.

A warning rather than an error, and for the same reason as WARN-001: an integration may document its outputs incompletely, so a flagged path is not proof of a defect. Spot-checking the corpus findings shows both kinds. `Armis_Device_Enrichment.yml` declares `Device ID`, with a space, which is not a context path at all and is unambiguously genuine; the same playbook is flagged for `Armis.Device.ipAddress`, which the command may simply not declare. Read the finding, do not obey it blindly.

It is skipped entirely where an unresolvable sub-playbook or an undocumented Builtin is upstream, because absence cannot be proved there -- the same reasoning that downgrades ERR-015 to WARN-010. It fires on 100 of the 1,635 corpus playbooks, 6.1 per cent, and adds no errors.

The first implementation of this check was inert and reported nothing, because it tested the output's HEAD against the produced prefixes as well as the whole path. One task producing `CrowdStrike.Detection.ID` puts `CrowdStrike` in that set, and every output under that root then passed. The whole path is the promise, so the whole path is the test.

WARN-014, unverifiable issue field. This one does not check anything, and that is deliberate. A reference resolves on its ROOT, and `issue` is a server root, so `issue.anything_at_all.[0]` resolves and always will; the accessor names a field only a tenant can confirm. What made it worth a code is the incentive without it: binding an input to a guessed issue field SILENCES WARN-013, so the tooling rewarded the guess and told the author the input was now safe. One playbook built that way shipped as a 32-task silent no-op, because a binding to a field that does not exist resolves to blank rather than refusing.

It fires on 10 upstream playbooks in the checkout measured for 0.22.0, 23 findings in all (an earlier measurement, over a checkout of 1,635 playbooks, the count the shipped vocabularies record, found 1), which is the right shape: upstream content is mostly `incident` rooted and this is a Cortex Platform concern. Against content authored here it fires on every issue binding that WARN-017 or WARN-018 does not claim, which is the point -- it is a standing note that the name is a claim about the tenant, not a finding about the file. Clear it by reading the name off a real issue, not by removing the binding.

The bundle's own worked example carries three of them, and `tests/test_lint_and_scaffold.py` asserts exactly that. The test used to assert the example produced no warnings at all, which quietly encoded the assumption this code exists to break.

ERR-012, deprecated command. This is an error and not a warning by deliberate choice. A deprecated command resolves and runs, so nothing downstream complains and no test catches it. Vendors rename rather than delete, which puts the live command a word-order away from the dead one, and the index carries a derived replacement for 251 of the 1,340 deprecated commands. `scaffold_playbook.py` refuses to emit a file containing one at all.

ERR-014, required argument. Only checked where a single brand provides the command. Across brands the union of required arguments is meaningless: the generic `file` reputation command is provided by 85 integrations, and one of them marking an argument required does not make it required of the command. In that case the linter says nothing rather than something misleading.

ERR-015, unresolved context. The linter models the non-obvious producers: a `Set` automation writing the key its argument names, `SetMultipleValues` writing each of its `keys` under its `parent`, the keys an `extend-context` argument names, and a task with a form writing its answers under the form's title (and, read far less often, its task name). Since 0.21.0 a filter, condition, loop-exit or transformer operand written `{value: {simple: <path>}, iscontext: true}` is a reference like any other. A filter's LEFT operand is the exception: it is read against the item being filtered and is never resolved, except `inputs.X`, which reads the input. An operand written `${...}` only marks the inputs it names as used. See [context-and-dataflow.md](context-and-dataflow.md).

When the playbook calls a sub-playbook, an undocumented Builtin, or a command the index proves exists but carries no outputs for (WARN-016), ERR-015 downgrades to WARN-010, because it cannot prove absence. The linter reads one file and resolves no sub-playbook, not even one beside it in the same pack, so in any playbook that calls a sub-playbook every unresolved read is a warning and leaves the exit code alone. A call that names its child by `playbookId` alone counts as a sub-playbook.

ERR-016, unused input. demisto-sdk validates this too. Over the upstream checkout measured for 0.21.0 it fired 644 times before that release and fires 232 times now. The 412 that went were false: 408 were inputs read only by a filter or condition operand, a form the check could not see, and 4 were inputs read only through one of their fields, as `${inputs.URL.Data}` reads `URL`, which the check took for an input named `URL.Data`. Until 0.21.0 this page called every finding genuine on the strength of a spot check. Of the 232 left, 222 are genuine: 214 never name the input as `inputs.<key>`, 3 match only a longer input name, and 5 are upstream slips, such as a value written as the literal text `inputs.threshold` with no `${}`. The other 10 are false: an input key containing `?` is cut short at the `?` when it is read through `${inputs.<key>}`, so the input never counts as used. Legacy content predates the validator.

WARN-001, undocumented argument. A warning rather than an error because the server accepts a set of generic arguments on any command (`using`, `extend-context`, `retry-count` and others) that per-command definitions do not declare. Those are whitelisted; anything else is reported but not fatal, since an integration may document its arguments incompletely.

WARN-009, no test. Content validation expects a test playbook or an explicit opt-out. `tests: ["No test"]` is the opt-out and is what the scaffolder emits.

## Expectations against shipped content

Run over the upstream checkout measured for 0.21.0, the linter reports 72 per cent of its playbooks error-free (1,188) with zero crashes. It was 60 per cent before 0.21.0, which walked operands and modelled four more producers. The largest error codes are ERR-012 (537 uses of a deprecated command, all genuine), ERR-017 (303 reads of an input the playbook does not declare, counted per read, so one misspelt key read by several operands of one task counts several times), ERR-016 (232, above), ERR-015 (136), ERR-013 (97) and ERR-023 (65). This figure is a calibration aid, not a target: the meaningful measure is that a playbook this bundle authors lints clean, which `scaffold_playbook.py` enforces by linting a temporary copy before it writes anything. A spec that is refused or fails the lint exits 1 and writes nothing: an existing `-o` destination keeps the last good playbook, and `--print` prints nothing, so a file stdout is redirected into is left empty. Until 0.21.0 this sentence said the same while the code wrote the file first and linted it afterwards.
