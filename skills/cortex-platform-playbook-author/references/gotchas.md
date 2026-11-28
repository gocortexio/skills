<!--
SPDX-FileCopyrightText: GoCortexIO
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Gotchas

Traps found by measuring the corpus rather than by reading documentation. Each one is silent: the file parses, the playbook installs, and the defect surfaces later or not at all.

## A bare yes is not the string yes

YAML 1.1 resolves `yes`, `no`, `on` and `off` to booleans, and the platform and its tooling are on 1.1. So this:

```yaml
nexttasks:
  yes:
  - '3'
conditions:
- label: Yes
```

produces a branch key that is the boolean true and a label that is the string `Yes`. They do not match. The corpus carries 294 branch keys that are boolean `True` for exactly this reason, alongside 4,556 spelt `yes`, 318 `Yes` and 37 `YES`.

Two consequences. When authoring, quote the key: `'yes':`. When reading somebody else's playbook, do not treat the boolean as a defect to correct -- it is what the platform itself sees, and a reader that silently disagreed would mis-describe real content. `scripts/_pbyaml.py` reproduces the 1.1 behaviour deliberately, and the linter normalises booleans and case before comparing a branch key with a label.

## Deprecated commands are renames, not deletions

A vendor deprecates a command and ships the replacement under a rearrangement of the same words:

| Deprecated | Live replacement |
| --- | --- |
| `xdr-isolate-endpoint` | `xdr-endpoint-isolate` |
| `xdr-run-script` | `xdr-script-run` |
| `xdr-restore-file` | `xdr-file-restore` |
| `xdr-endpoint-scan` | `xdr-endpoint-scan-execute` |
| `xdr-iocs-set-sync-time` | `xdr-iocs-sync` |

Recall picks between two orderings of the same words at close to chance. The deprecated one resolves, runs, and produces no error anybody will see. The index marks all 1,340 deprecated commands and derives a replacement for 251; `lookup_command.py` names it, and `scaffold_playbook.py` refuses to emit the file.

Shipped content is not a guide here: the corpus contains 537 uses of deprecated commands.

## A YAML writer will invent anchors

Not one playbook in the upstream checkout measured for 0.1.0 uses a YAML anchor. A general-purpose dumper produces them by default the moment two tasks share a value -- and every task shares `timertriggers: []`:

```yaml
timertriggers: &id001 []
...
timertriggers: *id001
```

That is valid YAML that no other playbook in the ecosystem looks like. Suppress aliases when emitting. `scripts/_pbyaml.py` does; a third-party dumper does not unless told.

## A block scalar cannot start with a space

A string whose first line begins with a space cannot go out as a literal block scalar without an explicit indentation indicator, because the reader takes the extra space as indentation and returns a subtly different value. The same applies to trailing whitespace and to control characters. The honest fallback is the double-quoted form with escapes, which is also what the editor writes for the `view` payloads.

## Double-quoted scalars fold with escapes

An editor-written `view` wraps across source lines using the double-quoted continuation form:

```yaml
view: "{\n  \"linkLabelsPosition\": {},\n  \"paper\": {\n \
  \    \"dimensions\": {\n ... }\n}"
```

A trailing backslash suppresses the folded line break entirely; a leading `\ ` preserves a literal space. Joining the lines with a space, which is the obvious reading, corrupts the JSON inside. Any reader aimed at real playbooks has to implement the folding rules rather than approximate them.

## Bare strip eats more than YAML does

Python's `str.strip()` removes Unicode whitespace, including U+00A0. YAML strips space and tab only. Two corpus playbooks carry a non-breaking space inside a value -- one at the end of a `contextPath`, one inside a task description -- and a parser using bare `strip()` silently returns a different string. Strip `" \t"` explicitly.

## Some keys contain colons

The schema supports marketplace variants by suffixing a key: `description:xsoar`, `simple:marketplacev2`. The separator is the first colon FOLLOWED BY WHITESPACE, not the first colon. Splitting on the first colon turns one key into nonsense and drops the value.

## Builtin commands take field names as arguments

`setIncident`, `setAlert`, `setIndicator` and `createNewIncident` take incident or indicator FIELD names as their arguments, which are tenant-extensible. Their argument set is open and an unrecognised argument on one of them is not a defect. `assets/builtin_commands.json` marks these with `open_args`.

The 42 Builtin commands have no integration definition at all, so their arguments and outputs cannot be derived from the corpus the way integration commands can. What ships is mined from usage and hand-curated, and entries carrying `outputs_unknown` may write context the asset does not list -- so the linter never reports an unresolved reference as an error on their account.

## A bare script field is an automation

Both forms occur:

```yaml
task:
  script: '|||xdr-get-endpoints'   # integration command
task:
  script: 'Set'                    # automation, no ||| separator
```

Resolving the second against the command catalogue reports every `Set` task in the estate as an unknown command. The separator drives the lookup.

## Arguments have snake and camel aliases

Jira V3 declares `project_key` and `projectKey`, `issue_json` and `issueJson`, as separate arguments on the same command. Both are accepted. Do not assume one convention holds across a vendor, and take argument names from the index rather than from a pattern.

## An undefaulted input is a sentinel, not an error, and the sentinel depends on the shape

The trap that survives a clean lint and a careful read, because the file is correct and the value is not.

An input with no `value` resolves to the empty string at run time. It does not raise, does not warn, and does not stop the playbook. Where the reference sits inside a `${...}` interpolation, the empty string is spliced into the surrounding text, so the argument is not incomplete -- it is malformed:

```
| filter tmp_offset_minutes <= ${inputs.LookbackMinutes} and tmp_offset_minutes >= -${inputs.LookaheadMinutes}
```

reaches the integration as

```
| filter tmp_offset_minutes <=  and tmp_offset_minutes >= -
```

and comes back as `no viable alternative at input 'tmp_offset_minutes<=and'`, citing a line and column in a query nobody wrote. The identity comparison in the same query degrades far more quietly: `xdm.source.user.username = ""` is valid, returns nothing, and lets a playbook report an empty result as though it had searched.

NOT EVERY UNSET INPUT IS THE EMPTY STRING, and the exception is the dangerous one. A DATETIME
input with no value does not arrive empty -- it arrives as the Go zero time,
`0001-01-01T00:00:00Z`, which is non-empty and parses. So a guard written as `if(x = "", ...)`
around a datetime can NEVER fire, `isNotEmpty` returns true, and the query runs with its window
anchored in year 1: it returns nothing, and nothing is indistinguishable from a real empty
result. The string case above is loud; this one is silent. Guard a datetime in the task GRAPH,
never by testing the value for emptiness in the query text.

Writing "Defaults to 120" in the description does not create a default. Only `value` does.

The empty string is what a STRING resolves to, and it is not the only sentinel. A datetime resolves to the Go zero-time `0001-01-01T00:00:00Z`, which is non-empty, parses, and is a valid instant. So the datetime case never produces the parse error above and never trips an emptiness check: the query runs, the window sits at year one, and the failure is completely silent. A guard written as `= ""` around a datetime cannot fire in the case it exists for. Guard the sentinel the shape produces, or move a time bound into `time_frame`, which is the argument built to carry it.

`required: true` does not create one either. Required is enforced against a caller passing inputs; a playbook started from an issue has no caller, so a required input with no default is simply blank. Bind it to the trigger -- `{"ctx": "issue.user_name.[0]"}` -- or give it a literal. WARN-013 flags a missing one. See [platform-issue-context.md](platform-issue-context.md).

The converse holds as well. A `playbook` task IS a caller, and required is checked against what its argument resolves to, not whether it is bound. Reported from a live tenant: a looping task whose list arguments resolved empty failed with `Missing required input(s)` and stopped the run. That does not show what an empty loop does in general, only that a gate belongs in front of it; see `playbook` in [task-types.md](task-types.md).

## An input default that is never reached goes stale

A default on an input every caller overrides is unreachable, so nothing tests it and nothing notices
when it rots. Two shared playbooks were found carrying a rule token three generations old; it was
invisible precisely because it could never be used.

Ship an obvious placeholder rather than a real-looking value. A real-looking stale value is
indistinguishable from a current one at a glance, and if it ever does become reachable it will be
used. A placeholder fails loudly and is the thing a write gate can test for.

## Two inputs that must agree, with nothing reconciling them, will drift

Reported from a live tenant: a re-review playbook filtered on its own copy of a service address
while the triage that fed it wrote a different one. The re-review then read an empty pool and
reported a clean finish, forever.

When minting a default, search the estate by VALUE as well as by key. A duplicated literal in two
playbooks is a defect waiting for one of them to be edited.

## A knob belongs in a capped input, because an edited pack playbook stops receiving fixes

A customer who edits a pack playbook to change a limit, raising a hard cap say, holds a copy the
pack's next release no longer updates (REASONED). So expose such a knob as an input, and validate
it in the task GRAPH before anything is read: a condition with an anchored `match` on the input,
the shape of the character gate below, whose one labelled branch continues and whose `#default#`
goes to an explicit refusal end. For a cap of 200, `^([1-9]|[1-9][0-9]|1[0-9][0-9]|200)$`.
State the cap in the input's description, so the operator learns the bound before meeting the
refusal.

One pack ships this shape. Its refusal path was read from the task graph in review and has not yet
been seen to run on a tenant, so by LAW P21 it is untested.

## Paging differs between two commands that look alike

Measured against the shipped integration, not inferred:

- `core-get-issues` pages with `page` and `page_size`. Its `limit` AND its `offset` are both marked
  deprecated, and the command index carries all four argument names with nothing to say that two of
  them are dead.
- `core-get-vulnerabilities` has `limit` and NO paging at all -- no `page`, no `page_size`, no
  `offset`, no cursor. A truncated read cannot be completed by a second call, so the limit is the
  whole contract and a run that hits it is silently partial.

## A context path can be flat where the declaration says it is nested

The integration declares `Core.Asset.type.id`, `.category`, `.class` and `.name` as four dotted
paths. None of them is ever written. The integration flattens its API columns with a double
underscore and strips only the leading prefix, so `xdm__asset__type__class` arrives as the context
key `type__class` and the path written is `Core.Asset.type__class`. There is no `Core.Asset.type`
either.

This is silent both ways: the accessor resolves to nothing and leaves an empty slot in an otherwise
correct note, and the declared path is what the index carries, so nothing here can flag it.

The discriminator is whether any `__` survives the prefix strip. `Core.Asset.tags` and
`Core.Asset.issues_breakdown` are single segments and work; anything under `type` is not and does
not. Where a nested path matters, verify it resolves on a real record before shipping it, or take
the parent object whole.

## A ${} reference is not substituted inside a transformer ARGUMENT

This one was isolated by changing exactly one thing and nothing else, on a live tenant.

A `RegexReplace` whose pattern contained `${inputs.Token}` matched nothing and returned the
input untouched. The same transformer, the same `output_format`, the same flags, with the token
written out as a literal character class instead, matched and stripped. The reference was never
substituted: the pattern went looking for the literal characters of `${inputs.Token}`.

A `${}` reference IS substituted in a simple string value, which is why it works in note text and
misleads by analogy. Build a transformer argument from literals, or thread the value some other way.

Two adjacent traps sit behind it, both of which produce the same silence.

An empty `output_format` does not make the transformer a no-op. It DELETES every match; empty and
absent collapse to the same value and the upstream test vectors assert it. What returns the input
completely unchanged is a regex that matches NOTHING, which the script's own documentation states.

And `ignore_case`, `multi_line` and `period_matches_newline` all default to false. A pattern
developed in another language against a multi-line blob under a dotall or multiline flag matches
nothing here. The pattern is right and the environment is not the one it was tested in.

All three end the same way: the value comes back untouched and a guard reading "is the result
non-empty?" passes. See the guard rule in [context-and-dataflow.md](context-and-dataflow.md).

## The schedule waits its interval AFTER a run finishes

Measured end-to-start across consecutive cycles: thirty minutes exactly, against runs of fifty
items. So the cycle is run plus interval, two SCHEDULED firings cannot overlap, and the interval is
idle time rather than a deadline.

This inverts the usual instinct. Sizing a slice DOWN so it "fits inside the interval" is solving a
problem that does not exist. Guidance that says otherwise pushes an operator to a slice a fraction
of what a run already handles.

A short interval is nearly free of overlap and idle time. It may not be free of query cost. What was
OBSERVED, on one lab tenant on 2026-11-07, is an API query refused with `QUOTA_EXCEEDED`, "query
usage exceeded max daily quota", once the day's XQL compute allowance was spent. Two parts are
REASONED and were not seen: that a Job's playbook queries spend that same allowance, inferred from
the day's query count, and that a spent allowance refuses every playbook and integration on the
tenant, not only the caller. The same refusal body reported a second, separate pool,
`agentix_remaining_quota`, with credit left, so whether playbook XQL draws on the first pool at all
is open. Before choosing an interval, read one run's `PaloAltoNetworksXQL.GenericQuery.query_cost`
and `.remaining_quota`, both declared outputs of `xdr-xql-generic-query`.

Three more things about a Job's timing:
- Two runs CAN overlap: a manual "Run now" while a run is still open starts a second (REASONED).
- A Job reads its inputs when a run starts, so change them only after a run has closed; a change
  made mid-run does not reach that run (REASONED). A deploy can reset them as well, see
  [run-history.md](run-history.md).
- Per-item cost sets the run length, and the next run waits for it. A sub-playbook call that writes
  and reads back cost about 28 seconds on one lab tenant, where a run with 9 writes took about six
  minutes (OBSERVED, 2026-11-07). At that rate 200 writes take about 93 minutes (arithmetic,
  REASONED), so a large per-run limit makes a long run, and the cycle is that run plus the interval.

## playbook_tasks rows arrive per task, and no one reading says a run has finished

Rows appear as each task COMPLETES. A running Job parent showed its first seven tasks forty seconds
in, while its query task was still running, and the rest arrived as each task completed
(2026-11-06). An earlier parent read mid-run had no rows at all (2026-09-20), which reads as "never
started". So neither "no rows" nor "some rows" means finished: only the row of the run's LAST task
does. Sub-playbook invocations appear as each completes, so they are a live signal while a parent
is still going.

The consequence is that a count taken from a running job is a snapshot and not a total. Before
treating any count as final, confirm that the run's last task has a row, or that both the row count
and `max(_time)` have stopped moving.

## One field, three vocabularies, and the read and write ones differ

A status rendered `IN_PROGRESS` in a group-by is stored `UNDER_INVESTIGATION` and passed to the API
as `In Progress`. A filter written from group-by output matches zero rows and reads as an empty
population rather than as a mistake.

It is worse than three, and the extra one is visible in the shipped integration rather than only on
a tenant. `core-get-issues` accepts `status` from `New`, `In Progress`, `Resolved`;
`core-update-issue` will not take `Resolved` at all and requires one of eleven specific forms --
`Resolved - True Positive`, `Resolved - Duplicate Issue` and so on. So the value you FILTER on is
not a value you can WRITE, inside one integration.

Never carry a string from one vocabulary to another. Resolve each end against the command's own
argument list.

## One identifier and a list of identifiers are different arguments

`core-get-issues` refuses a bare integer with `argument of type int is not iterable`. The reason is
in the shipped integration, not in the value: its `issue_id` is declared `isArray: True` and flows
through `argToList` into a CONTAINS filter, so the argument expects something it can iterate. A list
is iterable and passes raw. A single number is not. `core-get-vulnerabilities` declares its
`issue_id` the same way; `core-update-issue`'s `id` is `isArray: False`, a scalar, which is why a
writer's WRITE never needs the workaround and only its READ does.

So a per-item read passing ONE identifier needs it turned into text first -- an empty `concat` in a
`complex` argument does that without the `toString` epoch trap -- while a bulk read passing a LIST is
safe as it stands. Reported from a live tenant: an enricher passing one identifier raw was refused on
an issue that a writer, passing the same identifier through `concat`, read seconds later.

Audit identifier arguments by whether they carry ONE value or MANY, not by which command they feed.
The same command takes both, and only one of them breaks.

## A bad filter WIDENS a core-get-issues read, and a bad value vanishes from a core-update-issue write

Read from the shipped integration's source, not observed on a tenant. How `core-get-issues` turns
its filter arguments into a query:
- `assignee` is split on commas (`argToList`) and each part becomes a CONTAINS test. A value written
  as `[...]` is read as a JSON list, and each element becomes a CONTAINS test.
- The `assignee` value `unassigned` tests `assigned_to_pretty`, the display name, for emptiness.
  The field follows the FIRST value: an email-shaped first value switches every value, `unassigned`
  included, to `assigned_to`.
- An EMPTY value of a list-valued filter argument adds no filter for that argument, and when every
  filter argument is empty the read carries no filter at all: it returns the whole issue table, up
  to `page_size`. `starred` is the exception: an empty value is refused, loudly.
- An unknown `status` is NOT dropped. It passes through raw into an equality test, so it NARROWS
  the read, usually to nothing.

So on the READ an empty filter widens, and a comma inside one name widens through CONTAINS on its
fragments. Neither fails. A drain whose filter value arrived blank reads everything, which is the
opposite of the gates' rule that the degenerate case is inaction; see
[drain-playbooks.md](drain-playbooks.md).

The silent drop is on the WRITE. `core-update-issue` removes a `status` or `severity` it does not
recognise from the write: silently when another field is written in the same call, and refused when
it was the only one. Its severities are `low`, `medium`, `high` and `critical`, matched exactly, so
`Low` is removed like any other unknown value and Informational cannot be written at all.

## A write command may report nothing at all

`core-update-issue` declares ZERO outputs. A green task is therefore not evidence that anything
changed, and there is no context path to gate on afterwards either.

Confirm a write against the POPULATION -- the pool count, the status count, the item leaving the
slice -- and never against the run record. This is the same rule as the guard that asserts what
changed rather than that nothing was destroyed, applied where the command gives you nothing to
assert on.

A write naming only `id` and `description` left the issue's severities, status and star unchanged
(the assignee inferred), the user-allocated severity still `UNKNOWN`, which is what lets a playbook
mark an issue without making it look person-touched; see
[platform-issue-context.md](platform-issue-context.md).

## The trigger root is issue, not incident

On the Cortex Platform the triggering object is `issue`, and its fields are arrays: `issue.user_name.[0]`, not `issue.username`. `incident` and `alert` are the XSOAR 6.x / 8.x spellings and all four resolve, but reaching for the XSOAR name on a platform playbook finds nothing.

Read the actor, the host and the time from the trigger rather than declaring inputs for them. An input is for what the trigger does not carry, or what an operator should be able to override -- not for values the issue already holds.

## The check that no static analysis performs

A playbook can satisfy the schema, resolve every context path, carry no deprecated command and lint entirely clean, and still be wrong: the condition tests the wrong field, the branches are inverted, containment is missing, or an incident is closed that should have been escalated. Nothing in this bundle can see that. Read the finished playbook as a reviewer before shipping it.

## A context value spliced into an XQL string literal, and the two ways it fails

`"${inputs.X}"` in a playbook query is not a parameter. It is TEXT SUBSTITUTION: the
platform pastes the RESOLVED value in, quotes and all, and the engine lexes the result.
A release gate that walks the task graph can refuse the shape. This bundle's linter does not
check it, so here it is a rule a reviewer applies; the knowledge is here wherever it is enforced.

- `""` is a complete empty-string literal to the lexer, and a third string form
  `"""..."""` exists, so quote counts are load-bearing and a doubled quote is not a
  typo the parser forgives. A value that arrived carrying its own quotes produced
  `""0001-01-01T00:00:00Z""`, which reads as *empty string, then `0001`*, and the tenant
  refused it: `no viable alternative at input 'timestamp_diff(if(""0001'`.
- The error names text that is in no source file. It quotes the SUBSTITUTED value, so
  grepping the pack for the string in the message finds nothing. Search for the
  interpolation instead, and read the emitted query rather than the template.
- An unset DATETIME is not the empty string. It arrives as the zero-time
  `0001-01-01T00:00:00Z`, which is non-empty and parses, so `if(x = "", ...)` around one
  can never fire. That failure is SILENT: the window anchors in year 1 and the query
  returns nothing, which is indistinguishable from a real empty result. Guard the
  sentinel in the task GRAPH, not in the query text; note that a condition testing
  `isNotEmpty` does not catch it either, for the same reason.
- An issue field can rewrite the query. A username containing a quote closes the
  literal and everything after it is parsed as query. The parse error is the loud half of
  the same defect, and it is the half that happened to be found first.
- Interpolate a bare NUMERIC, or move the value out of the query.
  `<= ${inputs.LookbackMinutes}` unquoted is safe and needs no guard.
  `core-xql-generic-query-platform` takes `timeframe` as a separate API field that is
  never lexed as XQL and accepts `between <A> and <B>`, so an anchor window expressed
  there cannot break the query whatever the value turns out to be.

### There is no argument for a STRING predicate, and that is why the rule has an exception

The command's full argument list, read off `XQLQueryingEngine.yml` in `demisto-content`
(`xdr-xql-generic-query`): `query`, `time_frame`, `tenant_id`, `interval_in_seconds`,
`timeout_in_seconds`, `max_fields`, `query_name`, `parse_result_file_to_context`. Only
`time_frame` carries a value, and it carries time. Nothing carries a value predicate, so
`filter username = <actor>` cannot be expressed with the actor outside the query text. What the
same command does to its RESULT without saying so -- a default limit, a file in place of context,
stripped empty values -- is the last section of this page.

The rule's first form named "move it into a command ARGUMENT" as the remedy for every context
value. For an actor name that remedy does not exist, and the only compliant alternative was
to drop the predicate and filter client-side -- which moves a cheap server-side filter to an
expensive one and pulls other people's activity into a case scoped to one actor. Worse on
cost and worse on data minimisation. The rule now distinguishes by whether an escape EXISTS:

| Value | Escape | What to do |
| --- | --- | --- |
| A time bound | `time_frame`, never lexed as XQL | Move it out. No graph gate rescues it. |
| A number | the bare unquoted form | Interpolate bare. A quoted numeric is still a defect. |
| Anything else | none | Gate it fail-closed in the task GRAPH, ahead of the query. |

The gate is six clauses, and each one is a way a guard looks right and is not. It must
DOMINATE the query task (no second path in); exactly one labelled branch may reach the query;
that label must test the same context path with an anchored `match`; the pattern must reject
`"` and `\`; the pattern must not match the EMPTY string; and `#default#` must be written and
lead elsewhere. A gate that walks the graph can verify all six, on both the emitted YAML and
the spec; this bundle's linter verifies none of them, so read each one off the graph before
shipping.

- Anchor explicitly. A Go regular expression is a SUBSTRING match by default, so an
  unanchored allow-list passes any value that merely CONTAINS something safe. `^[^"\r\n\\]+$`
  is the working shape; the `+` is load-bearing, because `*` admits the empty string and an
  empty actor parses cleanly and matches nothing.
- REJECT, never sanitise. An actor with its quote stripped is a DIFFERENT IDENTITY, so a
  cleaned value queries somebody who does not exist and reports their empty timeline as this
  one's. Send the unsafe value to its own end task, separate from "no actor at all", so the
  two absences are distinguishable on the case.
- A character gate does not close the SILENT half. A value that is present, safe to lex
  and simply WRONG passes every clause and returns nothing, which is indistinguishable from
  an actor who did nothing. The gate is about the lexer. Correctness of the value is the
  graph's problem, and a second run's: the same query on the same closed window with every
  issue-bound input replaced by what the platform sends when it does not resolve. A canary
  query, offered as a design in [context-and-dataflow.md](context-and-dataflow.md), tells a
  source that has stopped answering apart from an item with nothing to find. It does not
  close this case: a wrong value for one item passes it.

## What xdr-xql-generic-query does to a result without saying so

Read from the upstream `CoreXQLApiModule` source in `demisto/content`, which the Cortex XDR and
the Cortex Core XQL query engine integrations both import, and reproduced on a copy with a fake
client. `core-xql-generic-query-platform` is a separate implementation and was not read. Each of
these hands a playbook a result it cannot tell from a real one:

- A DEFAULT LIMIT. When the query text does not contain `limit` anywhere, the command appends
  `| limit 100`. The test is a case-sensitive substring match on the whole text, so `| LIMIT 5000`
  still gets `| limit 100` appended, and a column or literal that merely contains the word, such as
  `rate_limit_hit` or `"limit"`, stops the default being added.
- MORE THAN 1000 ROWS. The rows come back as a gzipped file, `results.gz`, and not into context,
  unless `parse_result_file_to_context` is set. `PaloAltoNetworksXQL.GenericQuery.results` then
  holds a `stream_id` and no rows, so every field accessor on it reads nothing.
- ONLY `FAIL` RAISES. `PARTIAL_SUCCESS`, `CANCELED` and an unknown status all pass as success,
  with whatever rows came back.
- EMPTY VALUES ARE STRIPPED. When the query text contains no `fields`, every row loses its empty
  values: integer 0, `""` and NULL go, `false` stays. So `comp count() as n` with a count of 0
  leaves no `n` key in context at all. With `fields` in the text the values are kept.
- A START refused with "autonomous playbook slot reservation not enabled or missing" returns
  readable text only, with no outputs and no error.

Two more matter for a slow or a wide query. The results poll runs every 30 seconds with a
600-second timeout by default, and a start retried because the parallel-query cap was reached waits
20 seconds, within 600; the integration's description says every 10 seconds, and the code wins.
And `max_fields` defaults to 20, above which the command refuses LOUDLY, but it counts the FIRST
row only and after the empty values are stripped, so whether a query is refused can depend on the
day's data.

The remedy is the same for each silent one: write the `limit` and the `fields` stage yourself, set
`parse_result_file_to_context` where more than 1000 rows can come back, and gate on `status` and on
the count you expected rather than on a result being present.
