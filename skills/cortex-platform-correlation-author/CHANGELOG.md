<!--
SPDX-FileCopyrightText: GoCortexIO
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Changelog

Per-version change history for the `cortex-platform-correlation-author` bundle. The current
version is declared in the `SKILL.md` frontmatter; this file is not loaded at runtime and exists
for provenance.

## 0.12.2

A READER OF THE PUBLISHED BUNDLE IS SENT WHERE A STRANGER CAN GO. Ahead of the bundle's first
public release, the places below that pointed a reader at something only its maintainers have, or
stated this method's choice as a fact about the platform, now say what a stranger can act on.
Some older sentences, in `references/archetypes.md` among others, still name a decision or work
that rests with the owner or the pack-building session. Patch: wording, two new README sections,
the narrow-key notice's text, four tests added and three changed; no check, verdict or exit
status changes.

- SPELLBOOK RUNS FROM THE PUBLIC IMAGE, AFTER STEP ZERO. By the owner's ruling of 2026-11-28, the
  image is the public Docker Hub one, `gocortexio/spellbook:latest`. A new README section, "What
  it works with", says what spellbook is, names that image and no other (not another tag, not an
  image built locally), says which of the card's steps use it and that writing and linting a rule
  need only this bundle, and carries step zero: `docker pull gocortexio/spellbook:latest`, then
  read its version with `--version`. It must be 1.25.11 or later; an older one means the image has
  not been updated yet, and the reader stops and reports it on the spellbook project's issue
  tracker, https://github.com/gocortexio/spellbook/issues. The runs after the pull may keep
  `--pull never`. The card names the image where it introduces spellbook and points at that step.
- THE FORMAT GOES TO THE SPELLBOOK PROJECT. The card told a reader to report a correlation format
  surprise to "the spellbook session", which a reader of the published bundle does not have. It
  now says the spellbook project, names spellbook there as GoCortexIO's public packaging tool, and
  the README gives the project's issue tracker.
- THE UPLOAD IS THIS METHOD'S ROUTE. 0.12.1 called `spellbook upload` "the only route to a
  tenant", which read as a fact about the platform. The card now reads "this method's only route
  to a tenant", and the README states the route: `spellbook upload`, run from that image, never
  the platform's install endpoint, never `demisto-sdk upload`, never another image. The step is
  unchanged: this method still uploads only with `spellbook upload`.
- THE README LISTS EVERY PAGE. Its file list omitted `references/console-output.md` and now lists
  it, and `test_every_reference_page_is_on_the_card_and_in_the_readme` no longer exempts that
  page. The card said the page is identical in every bundle in this project; it is identical in
  every instrument bundle, as the page itself says, and the card now says so.
- CONVENTIONS ARE DEFINED. A new README section, "Conventions", defines once the words a stranger
  met undefined: OBSERVED and REASONED, the owner (this bundle's maintainer), the pack-building
  session (the workflow whose lab-tenant readings are most of the OBSERVED evidence), the caller,
  and `FUTURE_PLANS.md`, a pack's own file of deferred work, which `references/provenance.md` and
  `references/thresholds-and-numbers.md` named bare and now describe where they name it. The
  README's linter entry says the script labels four of its checks A22, A41, A47 and N21, that
  some findings carry A41 or A47, and that the script's docstring says what each label names.
- THE NARROW-KEY NOTICE AND ITS COMMENTS CARRY NO CORPUS COUNT. The narrow-key notice told an
  author the odds as a count from one estate's audit; it now says that, across one estate, most
  findings of its kind were false positives, and keeps the rest of its advice word for word. The
  comments beside it in `scripts/lint_correlation.py`, on the notice and on the container fields, a
  test comment and three test docstrings keep each lesson without the pack-corpus counts and the
  release number they carried. Two sentences on the card pointed at a pack corpus as their evidence
  and no longer do: an aggregating rule that lists its fields is OBSERVED to install and run, and
  the `SHIPPED DISABLED` marker is to be written word for word so a search finds it. Other corpus
  counts remain, on the card and in the bundle's comments, docstrings and reference pages such as
  `references/provenance.md` and `references/suppression.md`, as one pack estate's evidence.
- SMALLER CLARIFICATIONS. The two audits in `references/provenance.md` are of "one pack
  repository" where they said "this repository", which in the published bundle reads as this
  one. `references/alert-field-mapping.md` says a grouping test's public IPv4 addresses are the
  tester's to choose where it said the owner's, and keeps what "the owner's" had guarded: never
  addresses taken from a real export. The sentence its test pins moves with it.
- THE HISTORY KEEPS EVERY ENTRY. By the owner's ruling of 2026-11-28, the 0.10.5 and 0.10.6
  entries no longer cite a spellbook commit or a docker image ID that resolves nowhere a reader can
  look, say that builds a reader could not see were unpushed or untagged, or say which build a
  local `latest` tag named; each sentence is reworded only as far as it needs to still read, and
  no entry or heading is removed.
- TESTS. `test_a_reader_is_sent_only_where_a_stranger_can_go` refuses "spellbook session", "the
  only route to a tenant" and "the platform has others" on the card, the README and every
  reference page, and pins the new wording and each defined term.
  `test_spellbook_runs_from_the_public_image_after_step_zero` pins the image, step zero, the
  version floor, the issue tracker and the upload route, and refuses on every page and script a
  bare `spellbook:` tag, `spellbook-test`, a `ghcr.io` spellbook image, "local build", "never
  pulled" and "report it to the owner".
  `test_the_narrow_key_notice_keeps_its_advice_and_carries_no_corpus_count` and
  `test_a_grouping_test_takes_chosen_addresses_never_a_real_export` pin the two rewordings.
  `test_no_page_names_a_1_25_9_spellbook_rule_without_its_scope` takes a version from 1.25.9 on
  as a rule's scope, and no longer the old pin's "local build".

## 0.12.1

THE RELEASE SEQUENCE NAMES ITS UPLOAD. The sequence's last tenant step read a bare `upload`, while
the steps before it are spellbook's, so a reader could put the pack on a tenant by any route, the
platform's install endpoint included. It now reads `spellbook upload`, the only route to a tenant.
The release gate's parenthesis no longer repeats where the gate sits, which the sequence already
shows, and keeps that nothing it refuses may be uploaded; that holds the card inside its word
ceiling. Patch: one step reworded; no check, verdict or exit status changes.

## 0.12.0

A PROMPT READS THE DESCRIPTION, SO THE DESCRIPTION CARRIES A CONTRACT. An Agentic Response prompt
reads the issue a rule raises, and an issue may carry the rule's values only in its name and
description, so for a prompt the description is a field. The pack-building session reported, on
2026-11-22, a key phrase a rule wrote once in prose and again among its values, which broke a
prompt's exactly-once guard; on 2026-11-23 the owner's session agreed that the rule-prompt
contract is this bundle's to define, with cortex-platform-agentic-response building the reader.
This release defines the Decision values block, v1, once, in `references/alert-field-mapping.md`,
which is its home, and lints it. Minor: a new section, two constants and five new warnings; no
existing check, verdict or exit status changes.

- THE FIFTH READER. "Emit it" listed the readers of a rule's output, an exclusion, a playbook, a
  drill-down and case grouping, and said none reads prose. A fifth does: an Agentic Response
  prompt, named with its instrument, cortex-platform-agentic-response, which reads the issue, so
  for it the description is a field. The emit rule is unchanged, and the page says the block
  repeats emitted fields for that reader and never replaces them.
- THE CONTRACT, in a new section, "The Decision values block, a prompt's contract". The label
  `Decision values:`, case included, at most once, starting the description's last sentence, with
  nothing after it but its closing full stop. Entries separated by `; `, each key words and one
  value token, a `$field` or a literal such as `none`. Keys unique, case aside. A value never
  contains the delimiter at run time, stated as a requirement on the author because no linter sees
  a run-time value. The reader rule: a value is read only inside the block that starts at the
  literal `Decision values:`, the first entry's after `Decision values: <key> `, every later one's
  after `; <key> `, each up to the next `; ` or the closing full stop, and a reader never matches
  a bare key phrase, with the defect it exists for. The label as the version: any change takes
  `Decision values v2:`, so a prompt keyed on v1 never finds its label, reads nothing and reports
  its indicator UNEVALUABLE rather than misreading. The `alert_name` stem and the keys as an
  interface, every prompt that reads them re-read on a rename, and on a change to which key comes
  first, since the first entry is read after `: ` and every later one after `; `. A key's words
  each begin with a letter or digit, which the page, the comment and the ENTRY warning say. A
  fictional example, quoted because the label carries a colon.
- ONE CONSEQUENCE, MADE EXPLICIT. Keys are unique as a reader sees them, so no key is the leading
  words of another: a reader looking for `; token ` also finds `; token state `. It follows from
  the reader rule, constrains only the writer, and is reported under the duplicate-key code.
- THE CONSTANTS. `DECISION_VALUES_LABEL = "Decision values:"` and
  `DECISION_VALUES_DELIMITER = "; "`, in `scripts/lint_correlation.py`.
  cortex-platform-agentic-response carries the same two names with the same values for its reader;
  the two bundles ship apart, so a calling workflow's test compares them.
- THE LINTER. `decision_values_warnings`, routed through `correlation_warnings`, runs only when
  `alert_description` contains the label exactly, and reports at WARNING because rules in use
  carry blocks written before the form was: `WARN-CORR-DECISION-VALUES-LABEL`, the label more than
  once, the last taken as the block; `WARN-CORR-DECISION-VALUES-NOT-LAST`, a label not starting a
  sentence, text after the closing full stop, or no full stop; `WARN-CORR-DECISION-VALUES-ENTRY`,
  an entry that is empty, not single-spaced, carries a mark or a substitution in its key, or ends
  on a value that is neither a `$name` alone nor a literal free of `;`, or no space after the
  label; `WARN-CORR-DECISION-VALUES-DUPLICATE-KEY`, a key twice case aside or the leading words of
  another; and `WARN-CORR-DECISION-VALUES-KEY-IN-PROSE`, a key in either delimited form in the
  prose before the block, which a reader that does not anchor on the label would take for an
  entry. A bare key phrase in prose is not reported, and a label in another case
  or of another version is not read. The page's table lists the five.
- THE CARD. One line in "Writing the rule" says a prompt triaging the issue reads the
  description's `Decision values:` block and that its keys and the `alert_name` stem are an
  interface, pointing at the page, and the codes table gains a row. Five sentences are tightened
  to pay for them, each keeping its meaning: the reference pages are read "never from memory";
  hosts "need excluding eventually"; "the platform's native exclusion capability" is the place
  for every exclusion; "a rule failing any one makes the queue worse"; and "matching only the
  phrasing in front of you is overfitting". The body is 4,999 words. The README's line for the
  mapping page names the block.
- TESTS. Fictional rules over an ExamplePack dataset: a conforming block, alone, with a dotted
  `$name` and on a line of its own; no block, a v2 label, a lower-case label and a description
  that is not text, none read; the label twice; three blocks that are not last; a duplicate key
  case aside and a key that begins another; ten malformed entries and a missing space after the
  label; delimited keys in prose, case aside, beside a bare phrase that is not reported; the
  command line reporting a finding as a warning without changing the exit status; and the
  constants' values. The page's pins hold the fifth reader, every part of the contract, the
  constants equal to the linter's, its example linting clean, its table naming all five codes,
  and the card's line.

## 0.11.3

EVERY INSTRUMENT SHIPS, AND WORKS, WITHOUT THE PACK-BUILDING HARNESS. The owner ruled on 2026-11-22
that a skill may name another skill but not the harness that conducts them: the harness names the
instruments it dispatches to, and each instrument ships without it. This release sweeps the bundle
to that rule. It names the harness nowhere outside this file's history, which stays as it was
released, by the owner's ruling of the same day; it no longer points the reader at the harness's
phases, law numbers, gate or pages; and where a sentence relied on a fact only the harness stated,
the fact is now stated here. Patch: every sentence keeps its meaning and every date it carried;
the bundle's four interface labels stay, the harness's other law and phase numbers are replaced by
what each stood for, no check's verdict changes, and three finding texts lose a law reference
(below).

- THE NAME, on six lines outside this file. The README says the bundle was split out of a
  pack-building method, which kept the SEQUENCE, and that it ships and works without that method.
  On the card, which release gate checks a disabled rule's two halves is the caller's to say. In
  `references/archetypes.md` a playbook is opt-in and no playbook is the standing first choice. In
  `references/editor-rules.md` the query API's rerun error and its cap on concurrent queries belong
  to whatever runs the pre-flights, not to the rule. In `references/run-history.md` when to read a
  run, and what an `Error` does to a release, belong to the caller's release process. The comment
  over the 0.11.2 ingest-lag pins says where the measure came from without naming it.
- WHAT THE HARNESS DID, DESCRIBED AS A PROCESS. "Under the pack-building harness", "the harness's
  gate", "the calling harness" and their kind now read "a caller that builds packs", "a release
  gate" or "the caller", on the card, the README and seven reference pages. The card's release step
  says "a release gate, if the caller runs one" where it named the harness's script, gives no
  owner for it, since a pack repository need not have such a gate, and says where it belongs,
  after the bump and before the upload, and that nothing it refuses may be uploaded, which is a
  requirement on the caller rather than a property of any gate; the ship-state paragraph's two
  phase numbers become an upload during authoring and the review before release. The procedure's
  heading is "The proven procedure". Three sentences that said the harness refuses the
  alert-field declaration half now say the linter does, which
  `test_the_cli_refuses_a47s_declaration_half_as_the_gate_does` already holds.
- FACTS RESTATED. The lookaround trap is cortex-platform-xdm-author's, and the sentence says what it
  is: a regex lookahead or lookbehind that HANGS the query. A window above 168 hours and
  `Threshold: MEASURED` in shipped content are each refused by a release gate, the 168-hour reading
  unchanged. The absolute figures a rolling window poisons are named as the denominator printed
  beside every count, and a query helper that refuses a call with no window is named as the
  control. Every bisect citation says in words that a reading clears only what it varies, and the
  raw-dataset law's retirement keeps its statement and drops its citation.
- LAW NUMBERS BECOME NAMES. The pages called the bundle's own laws by the harness's numbers. They
  now say "the entity law" (a suppression key names the entity the alert is about, defined in
  `references/suppression.md`) and "the mapping law" (declare an alert-field map, and everything the
  source can fill, defined in `references/alert-field-mapping.md`), and state the rest in words: a
  field named outside the query must be one it emits, a number says where it came from, and the
  required provenance wins over brevity. The card's linter table names the alert-field declaration
  and the alert-field coverage.
- THE LINTER. Its module docstring describes a caller rather than the harness, and a new paragraph,
  FOUR LABELS ARE AN INTERFACE, AND STAY, says what A22, A41, A47 and N21 name and why they stay:
  some finding text carries A41 and A47, and three docstrings open with `LAW` and A41, N21 or A47,
  because an importing caller matches on them, so they change only with that caller. In finding
  text, "(LAW A47)" is "(A47)" in twelve messages; "(LAW A22)" twice and "(LAW A18)" once are
  dropped, each sentence already stating its requirement; and the A41 not-evaluable notice says
  "the entity test has no vocabulary", keeping "A41 not evaluable". Comments drop the harness's
  phase and law numbers for what each says.
- TESTS. `HARNESS_IMPORTS` is `CALLER_IMPORTS`, and its test is
  `test_every_name_a_caller_imports_is_still_here`; the law-census guard describes an importing
  caller; the severity test asserts the emitted-fields sentence where it asserted "LAW A22"; the
  pins on `references/alert-field-mapping.md` follow the reworded bisect sentences. The suite is
  green, the standard suite's `test_no_instrument_names_the_harness` included, and the harness's
  own suite, run beside this release, passed unchanged (771 passed, 4 skipped).
- THE TWO SHARED FILES, REWORDED ONCE FOR ALL FIVE. `references/console-output.md` set this
  skill's STAGE beside another bundle's PHASE; it now says STAGE is what this skill announces, and
  that a workflow calling it may announce its own steps in the same art.
  `tests/test_console_output.py` no longer cites another bundle's test file or law codes, and states
  each fact in place. Both files are byte-identical across the five instruments, so the one edit was
  copied to every copy together, and the drift test that holds the page's copies equal still passes.
- THE STANDARD SUITE'S NEW TEST NOW READS EVERY FILE. A review of this round found that
  `test_no_instrument_names_the_harness` read seven extensions while its docstring said it read
  every format an author writes, and that it skipped a CHANGELOG's preamble, the lines above the
  newest entry. The copy this release carries walks every file whatever its extension, LICENSE
  and generated output excluded, and reads the preamble with the newest entry. It was copied byte
  for byte into every bundle, and passes here.
- KEPT, AND WHY. "The pack-building session" stays wherever it is the source of an observation,
  as an actor. The linter's four labels stay, above. The card's body is 4,985 words.

## 0.11.2

THE INGEST LAG IS MEASURED HERE. The owner ruled on 2026-11-21 that cortex-content-pack-go-again is
the conductor: it owns process, not knowledge, and where a step needs a fact, a recipe or a
measured lesson, it states the step and names the instrument that owns the subject. Its
correlation phase carried the method for measuring the worst-case ingest lag, the figure this
bundle's window rule and the owner's cadence rule both take, so the method moves here, beside
them. Patch: `references/thresholds-and-numbers.md`, the card's window answer, the README's page
line and pins in the suite; no linter code, check or rule changes.

- `references/thresholds-and-numbers.md` has a new subsection, "Measure the ingest lag", directly
  after "The schedule and the window: the owner's rule". It carries, each claim with its label
  and its date unchanged in meaning: the worst-case ingest lag as the p99 of
  `timestamp_diff(_insert_time, _time, "SECOND")`, MEASURED and never estimated; the recipe,
  OBSERVED, which the owner ran on a tenant on 2026-11-19 and which returned one row, reading the
  p99 at index 99 of `approx_quantiles(lag_s, 100)` with `arrayindex`, and `max_s` beside it,
  never in its place (the max alias is printed as `max_s`, renamed from `worst` in the form the
  owner ran, which changes nothing observed); that XQL has no `percentile()`,
  by the vendor's XQL function reference, with the pack-building session's generic error
  (2026-11-19) second, because a generic error does not show that a function is unknown; the
  vendor's `<number>` + 1 approximate boundaries, `arrayindex` 0-based and `max()` exact; the
  equal-stamps filter and the first-backfill exclusion, a period after the backfill named with
  `config timeframe between "<from>" and "<to>"`; the snapshot feed's first-arrival method, its
  query UNRUN, and the pack-building session's observed miss at a 1-hour window on a 10-minute
  schedule, caught at 2 hours; and the backlog burst, OBSERVED on one tenant reading, which the move dates (2026-11-19, the
  owner's reading; go-again carried it undated). No claim was re-run or re-weighed in the move.
- WHAT THE MOVE CHANGED, AND WHY. go-again's cross-reference to its own parsing phase, which takes
  the same difference to other ends and computes no percentile, is internal to that bundle and is
  dropped. Its two citations of its own XQL cookbook could not travel as paths: the generic-error
  one is dropped, and the sentence stands without it; the `between` form's is replaced by the fact
  it pointed at, that the pack-building session OBSERVED the form overriding the query API's own
  window (2026-11-05). An opening sentence says the owner's rule takes the lag as well as the
  card's inequality, and the operand sentence names both. `max_s` is "the true maximum over the
  period measured", where the source said the window's, because here the window is the rule's.
  The ceiling a snapshot p99 overruns is "the ceiling above", the 168 hours on the same page.
- The owner's rule now sends its "ingest lag measured for the dataset" to the subsection, and the
  card's "How wide should the window be?" cites it beside the worst-case ingest lag, saying the
  owner's rule is on that page rather than citing the page twice. Two phrases on the card are
  tightened to pay for it, each keeping its meaning ("events near the boundary" to "boundary
  events", "are consistent" to "agree"), so the body stays under its ceiling at 4,999 words. The
  README's line for the page names the measure.
- TESTS. Six pins hold the moved claims: the recipe's `approx_quantiles`, `arrayindex` and `max_s`
  lines and the block whole, its OBSERVED label and date, and the p99 as the operand with `max_s`
  beside it; the vendor's function list as the evidence, the generic error second, the
  approximate boundaries and the exact max, with no page offering a `percentile()` call; the
  equal-stamps filter and the first-backfill exclusion with its OBSERVED form; the snapshot feed's
  first arrival, its query, its UNRUN label and the observed miss; the burst; and the owner's rule
  and the card citing the heading whole. Thirty removals or plants, each on a copy of the bundle,
  each turned its pin red.

## 0.11.1

EXTERNAL GROUPING IS THE PER-HOST KEY, STATED OUTRIGHT. The owner ruled on 2026-11-13 that the
lesson ships now, and as a lead rather than as the last paragraph of the mirror's section, where
0.11.0 put it. `references/alert-field-mapping.md` has a new section, "External Grouping is the
per-host key", whose first paragraph is the lesson: the IP artifact reads Remote IP only, and
Remote IP is kept for one threat address, so an alert's internal host holds no IP artifact, and
putting that host's address in the External Grouping pair is how a rule groups a host's alerts into
one case. It rests on what the mirror OBSERVED, that the artifact groups on its own: alerts from
three vendor products sharing only the parent id landed in one case. Keying it on a host's address
is the per-host use of that property, REASONED from it, and of the artifacts the page leaves free
for a host known only by its address (Remote IP is kept for the threat address) it is the one
OBSERVED to group on its own, which is why the bundle recommends it. Local IP is worded as the
owner accepted it: the IP artifact reads Remote IP only; whether a declared Local IP reaches the
HOST artifact is not established. The vendor's grouping page names a local IP as the HOST artifact
of a firewall alert with no host name, so no page goes further than that.

The section carries:

- the owner's observation of 2026-11-13, weighted as an owner observation and not as a controlled
  read, and CONFOUNDED. PaloAltoNGFW took the key at 1.0.6, and its eight network rules declared
  `action_local_ip` before that release and after it; before it a host's alerts each opened a case
  of their own, and after it they grouped. The same release also added, on those eight rules,
  `agent_ip_addresses` on all eight, External Host Name on six and Url on five, took Remote IP off
  three that had mapped a shared server and narrowed it on a fourth, and added Url to one
  management-plane rule; and whether the alerts shared a host name is not known, so the reading
  does not separate the key from those changes (LAW A65). It is consistent with the mirror's
  property and does not establish it for a host's address; the lab reading carried the same release
  and is confounded the same way. Of the pack's four management-plane rules, three declare no Local
  IP, and the PAN-OS exploit rule maps it to the addresses its signatures were aimed at, before
  1.0.6 and after;
- NOT ESTABLISHED: whether `agent_ip_addresses`, or the declared Local IP, feeds the HOST artifact,
  given the vendor's "a local IP address (for firewall alerts without hostname)". The probe that
  separates them is named: three arms over one host's traffic, the key alone, `agent_ip_addresses`
  alone and `action_local_ip` alone, with nothing else shared within a pair (no host name, user,
  Remote IP, External Host Name or Url) and everything else held across the arms, each at Medium or
  above under the page's calibration. For IPv4 that calibration takes public addresses the owner
  chooses, and a public-address result does not carry over to a private host until an RFC 1918 pair
  is calibrated;
- the shape, by reference to the mirror's two-stage pattern rather than a second copy of it: the Id
  the internal host's address, IPv4 else IPv6, null when absent; the Name a constant set only with
  the Id, in the next stage; both null together, never a placeholder, and an empty string absent;
- the Name, the owner's decision of 2026-11-13: ONE Name shared across sources for a per-host key,
  `"Local IP"`, which this bundle recommends. Whether the Name takes part in matching is not
  documented, and if it does, a Name per source would keep two vendors' alerts about one host from
  sharing a case through the key. The mirror's vendor parent id keeps a Name per source.
  PaloAltoNGFW writes a Name of its own at 1.0.6 and 1.0.7 and moves to the shared Name in a
  release after 1.0.7;
- the constraints, each with its weight: one External Grouping pair per alert (REASONED from the
  key shape), so a mirror passing the vendor's parent id cannot also key per host, and the choice
  is recorded in the provenance; never the reporting device's own address or identity as the key on
  a rule about the traffic it sees, since every alert of that device would merge into one case
  (REASONED), with the device's serial keying only a rule about the device, which is the observer
  principle; the pair set only for a private host where the host can be external, because an
  external host's address is the far party's and a key on it groups per attacker (REASONED); sites
  reusing one private address sharing one key (REASONED, and the owner accepted it); a host's
  IPv4 and IPv6 alerts taking different Ids (REASONED);
- the three caveats of the lab reading, moved with it and unchanged in weight; and the OPEN
  question, whether matching reads the Id alone or the Id and the Name, with the cross-pack
  consequence that is why the Name is shared, and the condition a reading needs: equal Ids under
  DIFFERENT Names, possible only while a pack still writes its own Name, as PaloAltoNGFW 1.0.7 does
  while Fortinet writes `"Local IP"`, and with no other artifact shared. Across those two the
  alerts share Local IP, so if they group the reading is confounded. On a pair sharing Local IP
  alone, a reading where they stay APART is informative beside a same-run control that groups. A
  command-and-control pair also shares the Remote IP server, so staying apart there would show that
  artifact failing too, and it separates nothing; a reading under one shared Name settles nothing
  either (LAW A65).

Every fact and weight of the 0.11.0 paragraph moved whole. The mirror section keeps a pointer, with
the one-pair limit, and its Name bullet points at the shared Name. The new section is cited from
the Remote IP row of the confirmed table, the shared-infrastructure line of "Which address a
declared Remote IP carries" (which serves as that section's citation too), the Local IP paragraph,
which keeps the reading's weight, the `action_local_ip` row of the full auto-map, the mirror
section, `references/archetypes.md` and the card. Two headings now start "External Grouping", so
the three bare "External Grouping" citations of 0.11.0 each name theirs.

`references/archetypes.md`: a new archetype, a network rule with one threat far end, such as a C2
or beaconing rule. Remote IP is the threat address, declared in both families where the model fills
IPv6, External Grouping the internal host, and Local IP may be declared, allowed and not required.
The mirror archetype's grouping paragraph states the one-pair limit.

`SKILL.md`: the `alert_fields` bullet says, with its scope, that on a rule that is not a mirror and
whose host is only an address the internal host's address goes in External Grouping, one pair per
alert, which a mirror keeps for the vendor's parent id. Six phrases elsewhere on the card are
tightened to pay for it, each keeping its meaning, so the body stays under its ceiling, a word
shorter than 0.11.0's. The README's page lines name the per-host key and the new archetype.

Tests: the section leads with its lesson and says what it rests on, in the owner's Local IP
wording, with the floor as its cited section states it; the owner's observation as confounded, with
its outcome and its weight wherever it is restated, and none of the listed single-variable
phrasings the first build carried, on a page or in this entry; the management-plane count;
`agent_ip_addresses` NOT ESTABLISHED and its probe with its controls; the shape by reference, with
no query stage in the section; the shared-Name decision, the Name-matching question not documented,
and the condition a reading needs; the constraints with their weights; the moved facts present
once, and the mirror's pointer with the one-pair limit; every quoted citation of either new section
naming one heading whole or up to a comma, so a truncation fails; the card's instruction, not only
its citation; the archetype's restated constraints; and a list of banned phrasings, each naming
Local IP, refused case-insensitively on the reference pages, the card and the README, with the
bundle's own floor sentences shown to pass it.

A review before release found the first build crediting the grouping to the key alone, as if the
release that brought it had varied nothing else, and miscounting the management-plane rules that
declare Local IP; both are corrected above. It also found the general pattern written to refuse a
Local IP denial missing most phrasings it was not written from while refusing true sentences, so it
is replaced by the listed phrasings and the owner's sentence pinned as the positive control. The
card's line had dropped its scope, a citation could be truncated and still resolve, and the
archetype's IPv6 line read as one key or the other; each is fixed. A second review found the
recommendation's scope wider than the page allows, since the IP artifact also grouped on an address
alone, the open question's reading missing its no-other-shared-artifact condition, the probe
holding Local IP in both arms, several rewritten weights and the probe's controls unpinned, four
banned phrasings naming no Local IP, and the card's line missing which host; each is fixed, and the
card's different-tenant test, trimmed in the first round, is restored.

Provenance: the per-host lesson, the owner's observation and the open question come from the
pack-building session's routing note of 2026-11-13 and the owner's ruling of the same day. C1 to C3
of that note (the MD5 and SHA-256 keys, and the sentence on the nulls an editor export carries)
are held for 0.11.2.

## 0.11.0

THE ACCEPTED LESSONS OF FOUR ROUTING NOTES ARE BUILT IN: a new linter notice, an A41 that judges
a dataset the platform models, an emit check a wildcard no longer switches off, and the pages the
pack-building session's evidence corrected. Every item below was answered TAKING IT (or CORRECTED)
in the replies to the notes of 2026-10-31 (L), 2026-11-05 (P), 2026-11-06 (L1 to L7) and
2026-11-08 (K); each keeps the weight its evidence carries.

The linter:

- `INFO-CORR-MUTE-OVER-WINDOW`, new: a counting rollup whose `suppression_duration` is LONGER
  than its `search_window`. `realert_notices` returned before reading anything once the mute
  reached the window, so suppression.md's counting ceiling had no check behind it. Silent at
  equal (the owner's ruling, L5), on an inert rollup, and on a key made only of unique
  identifiers; for a window above a day it names the window and the schedule as the lever, as
  `INFO-CORR-REALERT` does. It travels through `shape_notices` (L3, 2026-11-06 note). It is NOT
  silent under an age filter, which departs from the reply's L3 wording: with the mute longer
  than the window, an age taken from `first_seen` is bounded by the window, so the subject is new
  again once its rows leave it and the gate cannot make it one finding (REASONED). The owner's
  48 hour window with a 24 hour mute has its mute under its window and never reaches this notice.
  Over the content repository it notes 19 rules in 8 packs, and none of the 7 age-gated rules.
- LAW A41 judges a `datamodel` read of a dataset the caller's map lacks: the platform models it,
  so its `xdm.*` names are real. Such rules drew "A41 not evaluable ... can only have been
  introduced by an `| alter`", which was false; a raw read of a dataset nothing models keeps the
  notice, which now says the rule reads it raw. A class-only key on such a dataset is now refused,
  as on any modelled one (P1, 2026-11-05 note).
- The `alert_fields` emit check judges each value on its own. Any `*` in the final `| fields`
  switched it off, so the card's own prescribed shape, a list ending `xdm.*`, was never read: a
  value renamed to a column the query never emits linted clean with the wildcard and drew the
  notice without it. A plain name is now reported under an `xdm.*` wildcard (a bare `*` still takes
  any name as returned), and so is a path a `comp` dropped. An `xdm.*` name under a wildcard still
  open over the source is judged against the caller's map, the existence fact `category_problems`
  reads, though only where the map covers every dataset read, so a read mixing in a dataset the map
  lacks stays unknown; with no map it is taken as returned, and that is where the check stops. Each
  missing value says why, and the Fix follows the reason: a path the map rules out is to be
  replaced by one the model assigns, since naming it in `| fields` fills nothing. The corrected
  `bounded` reaches the USER and IP lineage readers, which a wildcard had also switched off, and
  their remedies name the paths an open wildcard returns (L13, 2026-10-31 note).
- An age gate written `<= N` in `timestamp_diff` is read as N + 1 units: `timestamp_diff`
  truncates, so `<= 6` in "HOUR" keeps a subject until just under 7 hours, and reading it as 6
  silenced `INFO-CORR-REALERT` on a 6 hour mute the subject outlives. The `to_epoch`
  subtraction is exact and unchanged (K58, 2026-11-08 note).
- The Cmd message no longer calls Initiated By's column NOT PINNED: `actor_process_image_name`
  landed on the issue beside the other two (OBSERVED), so the key is recognised (REASONED) and
  named as the likely third, and whether it fills Initiated By stays NOT CONFIRMED (L11).
- The `WARN-CORR-NULL-ALTERNATIVE` remedy says the editor accepted the guarded pair (L7), and the
  IP artifact's array note gives the probe's IPv6 results, OBSERVED in one probe, and says nothing
  is established for IPv4 lists, instead of "not established" throughout (K47).
- The `latest()` comment holds "the newest record's" value only for a field set on every record
  (L6, 2026-11-06 note). The mute model behind `INFO-CORR-REALERT` is deliberately unchanged:
  the owner deferred it (L4).

The pages:

- `alert-field-mapping.md`: lowering an issue to Low after it joined a case keeps it there, the
  floor being read at creation (L10); the floor's scope beside a fetched issue's (L31); the issue
  carries only mapped keys and a fixed set of normalised ones, `user_agent` never reaches it, and
  the Cmd triple does (L11); the stale advice not to map `actor_process_image_name` withdrawn
  (L11); a link back to the source alert goes in the description (K53); `event_type` mapped to a
  literal never lands (L14); the auto-map table keyed by `alert_fields` key with each key's
  `alerts` column, and IPv6 held there as a decimal integer (L2, K47); what a one-rule probe showed
  about the IP artifact, under the note's wording rule (K47); Remote IP left unmapped where the far
  end is shared infrastructure (L1); a title-read address only under the owner's conditions (K51);
  External Grouping as a per-host key on a rule that is not a mirror, with its three caveats (L1);
  a raw evidence blob never mapped or keyed, nulled above a CHOSEN bound (K89).
- `archetypes.md`: what a firewall's records can see, in the corrected form (K52); route by product
  and evidence, never by title, name or id, with the owner's one narrow exception and its open
  question (L43, K22); the owner's raw-first-filter belief as a candidate, not a cause, in the open
  failure (K49); a mirror of alerts a SIEM raised (K50); a fourth severity choice, raise to Medium
  and reset to Low after grouping, the first mirror's state brought from 1.0.23 to 1.0.28, and the
  reset only as right as the vendor's rating (L10, K84); the per-host key in one line (L1); a
  dataset the platform models, measured field by field on its native firewall model (K46).
- `suppression.md`: the owner's ruling that a counting rule's mute equals its window, with its one
  exception (L5); the sentence saying a run "lands exactly where the mute lapses" CORRECTED: the
  mute counts from the alert's creation (REASONED, the producing run's start not excluded), so on
  half to most repeats about one cron period of evidence is lost (L4), and the cron-period edge is
  qualified the same way; a narrowing release re-raises recently muted keys once (K55); a
  truncating `<=` age lives a unit longer (K58); `earliest()` skips nulls (L6); the A41 reading of
  a `datamodel` read (P1); the raw evidence blob in the free-text bullet (K89).
- `thresholds-and-numbers.md`: the owner's schedule rule, every 10 minutes staggered, window the
  detection's span plus the measured ingest lag, in `hours` (P5); a feed that gains new kinds of
  event (L15); a count after a `join` counts pairs (K01); documentation IPv4 cannot test case
  grouping (K47).
- `run-history.md`: the `schedule`, `time_frame`, `suppression_duration`, `suppression_status` and
  `timezone` columns, the DATE columns, cadence read from `query_end_time`, and an upgrade carrying
  `crontab` and `search_window` onto the live rule (P4, L4); a run applies the definition in force
  at its scheduled minute (L4); whether an upgrade carries `is_enabled` stays not established, with
  its one observation (P4).
- `editor-rules.md`: the editor's Run is a dataset preview, an eighth check (K48); the twelve
  PaloAltoNGFW 1.0.6 queries the editor accepted, including the guarded address pair, whose status
  moves from not reported to accepted on every page that stated it (L7); the bare `AUTH_LOGIN` word
  and the vocabulary check it costs (K54); `concat()` inside an `alter` accepted in the same paste,
  and `trim()` not yet seen in the editor (L12, L7); the three acceptance habits, moved here from
  the card.
- `alert-text.md`: text that must render on every issue (L12); one aggregate call describes one
  record only for a field set on every record (L6).
- `SKILL.md`: the emit check's reach (L13), the routing rule (L43, K22), the owner's schedule rule
  (P5) and the upgrade that did not disable a live rule, scoped to its one observation (P4). The
  three habits moved to `editor-rules.md` and two duplicated bullets were folded, to stay under the
  card's ceiling.

Tests: mutant pairs for the emit check, with and without the wildcard; A41 on a
platform-modelled dataset; the new notice; the truncating age, with the case at
`test_an_age_filter_that_retires_the_subject_before_the_mute_lapses_is_silent` re-pinned from
`<= 60` to the 60 minute life it meant; four severity choices; the owner's counting ruling in
place of "not a ruling"; the guarded pair accepted, on the pages and in the linter's remedy; Cmd
NOT CONFIRMED. After the release's adversarial review: an `xdm.*` typo under an open wildcard,
with and without the map; the reason a value is missing after a `comp`; USER and IP remedies
under an open wildcard; the new notice under an age filter, re-pinned from silent to noted; and
its caveat for a window above a day.

## 0.10.6

SPELLBOOK 1.25.9 IS TAGGED. The spellbook session reported on 2026-10-29, after 0.10.5 merged, that
its owner had tagged 1.25.9. Measured on 2026-10-30: its public image is the prerelease
`ghcr.io/gocortexio/spellbook:1.25.9-beta.2`, and every file that image is built from is
byte-identical to the pin's; there is no public `:1.25.9`, and the public `latest` is still
`1.23.0`. The reference-page test's comment said "the published image and CI lack" 1.25.9's
four release-note and licence rules, and it required "local build" beside a page naming one, or
naming 1.25.9 at all. 1.25.9 is tagged and a public prerelease carries the rules, but the public
`latest` and the content-packs CI, `1.25.4-beta.1` on GitHub and `1.23.0` on GitLab, do not. So a
page naming one of the four still needs a version scope beside it, now 1.25.9 itself or the pin's
"local build", and a bare mention of 1.25.9, a tagged release, needs none. The constant and the
test are renamed to say 1.25.9 rather than local. No page names any of them today, so no page
changes.

The same docstring said "tagged spellbook releases" refuse two correlation shapes. Only those from
1.25.0 do: `1.23.0`, which the GitLab job and the public `latest` run, refuses
`invalid_simple_schedule` and not `correlation_drilldown_needs_stages`. It now says from 1.25.0.

## 0.10.5

THE SPELLBOOK RULES THIS BUNDLE GUARDS ARE IN A LOCAL BUILD, NOT PLANNED. The spellbook session
reported on 2026-10-29 that its owner has ruled spellbook releases stay inside 1.25.x: the local
builds numbered 1.26.0 to 1.26.2 are withdrawn and superseded by 1.25.9, which carries all their
work. The owner then retagged the pinned test image to it, so 1.25.9 is the pin.

The reference-page test said its four release-note and licence rules were "planned in 1.26.0 and
in no image yet" and required a page naming one to say "not in any image yet". 0.9.0 wrote that on
2026-10-20, about an hour after spellbook's code first carried the four rules, in the first of the
withdrawn builds. A spellbook image carried them by 2026-10-22 at the latest, and the
previous pin, from 2026-10-23, so 0.9.0 to 0.10.4 shipped a requirement that was stale for most
of that time. No page named any of the rules, so it never made a page say something false, but
it would have. The retag changes which build carries them, not whether one
does.

- A page naming one of the four, or 1.25.9 itself, now needs "local build" beside it: that scope
  says the published image and CI lack them. The test is renamed
  `test_no_page_names_a_local_spellbook_rule_without_its_scope` to say what it now allows.
- The two rules spellbook removed are named on no page and, now, in no script. They were carried
  by the first withdrawn build and removed by its successor, not only planned, and the comment
  says so.
- A new test refuses a withdrawn spellbook number on any page or in any script, in the forms one
  is cited: `1.26.1`, `v1.26.1`, `1.26.x` and a bare `1.26`. go-again 2.53.2 enforces the same
  convention the same way.
- The docstring no longer says the bundle's nameable spellbook rules are all local: tagged
  releases refuse two correlation shapes, `correlation_drilldown_needs_stages` and
  `invalid_simple_schedule`. It says the phrase "`spellbook validate` refuses" is refused outright,
  broader than the one false claim it pins against, so a page naming one of those two rules does so
  without the phrase.

No page names any of these rules or numbers today, so no page changes. Entries below keep the
numbers they were written against, as history; this entry names the withdrawn numbers once so that
those entries can be read across to 1.25.9.

## 0.10.4

THE CATEGORY TABLE NO LONGER CARRIES THE TENANT'S ISSUE COUNTS. `references/suppression.md`'s table
of vendor categories and how each rendered printed how many issues of each the pack-building
session counted on the owner's tenant. The owner decided on 2026-10-28 to drop them: a count of
issues on one tenant on one day is a fact about that estate, not about the platform, and the
observation the table records, which vendor value renders as which category, stands without it.
Each row keeps what rendered and, for `PrivilegeEscalation`, that it was observed on 1.0.12 rather
than 1.0.13.

## 0.10.3

`WARN-CORR-ADDRESS-BOTH-SIDES` IS NARROWED TO THE SHAPE SEEN, BY THE OWNER'S DECISION. One shape
was observed: Local IP `xdm.source.ipv4` and Remote IP a `coalesce()` of the target falling back
to the source, which put the caller on both sides of the issue on every sign-in with no target.
0.10.0 also warned on the same column under both keys, whatever its lineage, and on a Remote IP
reaching the source path any other way. That those cost the same on the issue is REASONED, and
the warning they produced was the whole of its output: 72 of the pack repository's 138 rules, all
of them the same column under both keys and none the observed shape. On 2026-10-27 the owner
narrowed it to what was seen. It now fires where Local IP carries an `xdm.*` path whenever it is
set and Remote IP is a `coalesce()` that falls back to that path as a later operand, read through
alters, `to_string()`, a nested `coalesce()` and a `| fields x as y` rename; a later operand
counts when it carries the path the way Local IP is read, so `coalesce(a, to_string(path))` and an
alias that is never projected both count. The source as the FIRST operand is the same value under two keys, not a
fallback, and stays silent, as do an `if()` fallback, an alias and the same column under both
keys. The advice in `references/alert-field-mapping.md`, "One address, one side", is unchanged and
still REASONED; the page now says the linter is silent on the reasoned half, so the advice is the
only control there.

Measured before release, the old and new linter over the same files. At the pack repository's
HEAD it fires on none of the 138 rules, and on none of the 11 upstream ones. On the two pack
commits that carried the observed map, each holding the fourteen MicrosoftGraphSecurityAlerts
mirror rules, it fires on all 14, as 0.10.0 did. A refusal changes nowhere: the code was only ever
a warning.

A review of the first build found the narrowed check reading a later operand only as a bare name:
`to_string(path)`, a nested `coalesce()` and an alias that was not projected fell silent, which the
docstring, the page and this entry each said were read. A `| fields x as y` rename, which 0.10.0
read through the query model, fell silent too. All four are read now. The test fixture read a
column in the alter that introduced it, a query the linter refuses; the alias now has a stage of
its own, and a test says the fixture is accepted. Five single changes to the check passed the whole
suite; each spelling they broke is now a parametrised case, and each change now fails it.
Re-measured after the fixes, the counts above stand.

THE PAGE NAMES WHO ROUTES A FINDING ON A SHIPPED RULE. 0.10.0 routed its 72 findings to the
pack-building harness only in this file. `references/alert-field-mapping.md` now says a finding on
a rule that already ships is the harness's to route; with the narrowing, the pack repository holds
none.

## 0.10.2

THE LOW FLOOR IS OBSERVED. A LOW CORRELATION ISSUE JOINS NO CASE, EVEN ONE ALREADY OPEN. 0.10.1
held the floor UNSETTLED: the documentation says a Low correlation issue is not grouped into a
case, and the owner's position was that a Low issue opens no case but joins an existing one. The
pack-building session ran the deciding test on 2026-10-27, in the order the owner proposed, and
relayed it the same day. With every earlier case closed, it posted High, then Medium, then Low,
each step only once the step before sat in cases, and sent each deciding Low in the same request as
a Medium control identical but for severity, title and id. Ordered by the platform's clock, the Low
issues came about eight minutes after the base issue, which was by then in a case. A Low sharing
the base's entities and External Grouping id, one sharing only the id, and one sharing only the
entities under a different id each stayed in no case, while every Medium control joined the base's
case; no Low issue in the run was in a case 25 or 38 minutes after the Low step. Scope: one tenant,
one run, correlation-rule issues, mirror rules at user-defined severity. "Severity decides whether
there is a case to group into" now records the test and its scope beside the owner's position, in
place of the username-pair evidence, and its rule -- no rule, README or provenance comment says a
Low or Informational correlation is pulled into a case -- is OBSERVED for Low and still inferred
for Informational.

THE TEST ALSO OBSERVED A LATER ISSUE JOINING AN OPEN CASE THROUGH ONE ARTIFACT ALONE. A Medium
control sharing only the parent id, its entities salted and shared with nothing else, joined the
base issue's case, and one sharing only the entities under a different parent id joined it too.
The External Grouping section's Low-floor paragraph now says the floor reaches that artifact and
the README rule is OBSERVED, records the Medium joins, and keeps the lesson that issues are
ordered by the platform's clock, never by a time the source or a generator wrote.

THAT PARAGRAPH WAS NEVER OUTSIDE THE OBSERVED LIST. 0.10.1 moved it out of the list but left no
blank line before it, so Markdown folded it into the last bullet. It now stands on its own, and
the test asserts the blank line.

A MIRROR CAN BUY GROUPING WITH ITS SEVERITY, AND THE FIRST ONE DOES. With the Low floor observed, a
mirror copying the vendor's severity loses its Informational alerts (they never reach `alerts`) and
the grouping of its Low ones. The owner's answer, relayed by the pack-building session the same
day: MicrosoftGraphSecurityAlerts 1.0.23 raises every alert at Medium unless the vendor rates it
High, keeping the vendor's rating in the alert description, which replaces the Low floor chosen on
2026-10-23. `references/archetypes.md`'s mirror severity paragraph, which offered a Low floor as
the way out, now sets out the three choices -- copy, floor at Low, floor at Medium -- as the
owner's per pack, records the first mirror's choice and its expression, says that expression is the
first mirror's and not the general form -- that vendor rates nothing above High, and on a model
assigning Critical it demotes every Critical alert to Medium, so read every value the model assigns
and keep each level above Medium -- and states the cost as REASONED: every alert below High opens
or joins a case, and anything ranking by severity reads Medium where the vendor said less.
`references/alert-field-mapping.md` points to it from the per-issue severity sentence. The old
paragraph called a computed severity one of the untested real-time dimensions, which the page's own
bisect contradicts: 1.0.9 varied it and ruled it out only as the sole cause. It now says no
computed severity is recorded as installing under `REAL_TIME`.

`references/suppression.md` no longer calls the floor disputed or pending, and keeps its labels
apart -- documented and OBSERVED for Low, inferred for Informational -- where a first draft of this
release gave everything below Medium both, SKILL.md says the floor is documented and OBSERVED, and
`references/archetypes.md`'s Grouping paragraph says a mirror issue raised at Low joins no case
whatever it maps, so External Grouping groups only what a mirror raises at Medium or above.

## 0.10.1

0.10.0 RECORDED A LOW-FLOOR PROOF THAT READ THE WRONG CLOCK. The External Grouping section said a
Low issue sharing a parent id with a Medium one stayed out of the Medium's case "though it was
raised after that case opened, so ordering is not the cause". The pack-building session, correcting
its own evidence on 2026-10-27, had ordered the issues by a timestamp its replay generator wrote.
By the platform's own order (`_insert_time`, and the issue id, which it observed to be sequential)
the Low was raised first, when no case existed, so the observation says nothing about a Low issue
joining a case that already exists. The sentence is struck.

THE OWNER DISPUTES THE LOW FLOOR, AND NO TEST HAS SETTLED IT. The owner's position, relayed the
same day, is that severity has no bearing on case grouping: a Low issue opens no case, but joins an
existing one through the normal grouping. The documentation says a Low correlation issue is not
grouped into a case. "Severity decides whether there is a case to group into" now records both,
calls the floor UNSETTLED, and holds its rule -- no rule, README or provenance comment says a Low
or Informational correlation is pulled into a case -- at REASONED from the documentation alone,
until the live test the pack-building session has written runs. The evidence that survives is
recorded there with its caveats: ordered by the platform, Low issues raised at least five minutes
after an issue sharing their username was already in a case did not join it, where Medium and
High issues in the same position mostly did; a username is not a sure grouping key, and the pairs
are not independent. `references/suppression.md` now calls the floor it leans on documented and
disputed. SKILL.md's sentence on it already says documented and is unchanged.

The External Grouping section's Low-floor item leaves the list of what was observed, since it is
no longer an observation, and becomes a paragraph of its own: the floor's reach for that artifact
is UNSETTLED, the artifact has never been tested with the Low raised after the case exists, and
the rule that no README says a Low alert is grouped by its vendor's incident is REASONED. The page
also says to order issues by the platform's clock, never by a time the source or a generator
wrote.

## 0.10.0

A MIRROR RUNS IN REAL TIME, AND THE BUNDLE KNEW NOTHING OF REAL TIME. The owner decided on
2026-10-23, relayed by the pack-building session, that an alert mirror -- a rule re-raising each
upstream vendor alert as one platform alert, with no `comp`, threshold or aggregation -- runs
`execution_mode: REAL_TIME`, and only a mirror. Before this release the only real-time text in the
bundle was one test fixture. `references/archetypes.md` gains "A mirror re-raises each vendor
alert, and runs in REAL TIME", after "Per record, or aggregated": the owner's reasoning; the scope,
mirrors only, never an aggregating, threshold or snapshot rule; the shape, `crontab: null` and
`search_window: null` kept as keys because the harness's gate refuses their absence; upstream
GoogleChrome's four real-time rules, `datamodel | filter | fields`, as the only known-good shape,
and a rule built in the tenant's editor as proof of the runtime path and not the pack-install
path; the documented real-time limits as relayed, with the function list called NOT KNOWN to be
exhaustive; the two all-rule limits on the same page, a suppression duration of at most 1 day and
automatic disabling at 5000 hits in 24 hours; what a per-event mute does in real time, REASONED;
and that no lint tells a mirror from any other per-record rule. The card points at it from the
archetypes row and the window answer, and nowhere restates it.

THE OPEN 101704 GOES IN AS OBSERVED, AND ITS CAUSE AS NOT KNOWN. The MicrosoftGraphSecurityAlerts
mirrors fail the pack install with 101704 as `REAL_TIME` (1.0.6 to 1.0.9) and install as
`SCHEDULED`; the control pair 1.0.9 (`REAL_TIME`, failed) and 1.0.10 (identical but `SCHEDULED`,
`*/10`, 1 hours, installed) makes `REAL_TIME` the variable. The section lists what the failing
rule carries beyond upstream's shape, what each release ruled out only as the sole cause (LAW A65),
and that nothing in it breaks the documented limits, and leaves a marked place, "CAUSE WITHIN REAL
TIME: NOT KNOWN", for the bisect's answer. No suspect is recorded as the cause. What ships while
the only mirror cannot install in real time is the owner's open question and is said to be.

THE SCHEDULED-ONLY SENTENCES SAY SO NOW, each by the smallest edit. The card: a rule is "a query,
usually a schedule, and a suppression key", and the window answer opens "On a scheduled rule".
`references/suppression.md`: the per-event row and the per-event id bullet name the copy a
collector re-sends as well as the window's re-scan; the floor is "On a scheduled rule", and a new
paragraph says a real-time rule has neither operand. `references/run-history.md`: the instrument
records the runs of every SCHEDULED correlation, and a NOT KNOWN bullet says whether it records a
`REAL_TIME` rule's runs at all is not known.

`WARN-CORR-REALTIME-SHAPE` IS NEW, A WARNING FOR GOOD. On `execution_mode: REAL_TIME` it reports a
stage outside the documented list (`config` only as `config case_sensitive`), no `filter` stage,
`json_extract_scalar_array`, `parse_epoch` or `time_frame_end`, and a `crontab` or
`search_window` that is not null. Never a refusal: the list is relayed documentation, not known to
be exhaustive, and no real-time rule of this estate has installed, so the message says it is the
documented list and not a tested one. It reads comment-stripped text, so a stage word in a comment
and a function name in a literal are left alone.

LAW A22 REACHES `user_defined_severity`, AND REFUSES FROM ITS FIRST RELEASE. Under `severity: User
Defined` the field it names must be one the query returns, judged exactly as the category field
is, projection first and then, with the caller's map, whether any modelling rule assigns an
`xdm.*` path: `severity_problems`, called from `correlation_problems`, so the harness's gate
refuses it as it refuses the category check. Uncoded, as the category and suppression A22
sentences are. What the platform does with a severity field it cannot read is not recorded, and
the message says so. MEASURED before release on all 138 correlations under the pack repository's
`Packs/*/CorrelationRules/`, with and without the harness's modelled map: it refuses NONE. Fifteen
rules use `User Defined` severity -- the fourteen MicrosoftGraphSecurityAlerts mirrors on
`mirror_severity` and CloudflareAPI_Security_Posture_Finding on `xdm.alert.severity` -- and every
one emits its field. A projection wildcard covers a field only under its own prefix: all fifteen
end their projection with `xdm.*`, which returns `xdm.` paths and never a computed column, so a
misspelt `mirror_severity` behind it is refused as it would be with no wildcard. The category
check had the same gap, where any wildcard read as unbounded output, and is closed with it;
re-measured, it still refuses none of the 138.

A CORRELATION'S CATEGORY IS A CLOSED ENUM, CORRECTED BEFORE IT SHIPPED. `references/suppression.md`
records the sixteen values from the platform API spec (correlations insert, `alert_category`);
that a value renders as the category only when it names a member, the spaced words included, and
renders "Other" otherwise, CamelCase joined values among them; the mapping OBSERVED on
MicrosoftGraphSecurityAlerts 1.0.13, each row with its count; the method, an `alter` before the
projection with every other value passed through; and that the tenant's "Command and Control",
"Initial Access" and "Malware" issues come from other detection sources, so the tenant is no proof
the enum is wider. An earlier REASONED line calling the spaced forms the likely targets never
ships, and a test keeps it out. The card's `user_defined_category` bullet gains one clause, and
names `user_defined_severity` beside it.

`WARN-CORR-CATEGORY-OUTSIDE-ENUM` IS NEW. It warns where an `alter` gives the category column a
LITERAL -- a bare string, a value or default of an `if()`, an operand of a `coalesce()` -- that
names no member, compared upper-cased with spaces as underscores, and says only the spaced Title
form is OBSERVED to render. A literal the column is only compared with, and a value passed through
from a vendor field, are silent; a fixed `alert_category` is not checked, being `User Defined` on
every shipped rule. MEASURED on the same 138: it fires on 7, every CortexManagementAuditing rule,
whose `audit_category` is the literal "Cortex Platform management auditing" and so renders Other:
API_Key_Created_Or_Edited, Authentication_Settings_Changed,
Console_Sign_In_Followed_By_A_Privileged_Change, Console_Sign_In_Outside_Single_Sign_On,
Detection_Content_Or_Dataset_Deleted, Identity_Enumeration_Through_The_Public_API and
Privileged_Role_Or_Scope_Changed. The mirrors' mapping names members throughout and is silent.

ONE ADDRESS, ONE SIDE, CORRECTED. `references/alert-field-mapping.md` said a Local IP beside the
caller's Remote IP had a cost not established. It is now OBSERVED: with `action_local_ip:
xdm.source.ipv4` and `action_remote_ip` a `coalesce()` of the target falling back to the source,
every record with no target -- every Entra sign-in -- put the caller in the issue's source and
target fields alike. Only that combined map is OBSERVED. That the Local IP declaration is what
filled the issue's source side, and that the same value under both keys does the same, are
REASONED: those rules also emit `xdm.source.ipv4` itself, and no reading varied Local IP alone.
Whether leaving Local IP undeclared clears the issue's source field is NOT KNOWN until such a rule
is read on a tenant, and the page and the warning both say so. A new subsection, "One address, one side": never let one address reach both
sides; for a sign-in or API record map the caller once, under Remote IP, and leave Local IP
undeclared; for a feed that sometimes has a target, map the target to Remote IP only when present
and accept the A47 notice when it is not. The "Map both" and per-family-array bullets no longer
put the Local pair beside the same address.

`WARN-CORR-ADDRESS-BOTH-SIDES` IS NEW, A WARNING. It reads the IPv4 pair and warns where both
keys can carry one address: the same column under both keys, whatever its lineage -- a bare path,
a comp aggregate such as `values(xdm.source.ipv4) as source_ipv4s`, or a column an alter builds --
or a Remote IP value that can evaluate to the `xdm.*` path Local IP always carries, such as a
fallback from a target path to it. A Local IP set by an `if()` only when there is a far end is
silent. Its text carries the OBSERVED, REASONED and NOT KNOWN labels above. MEASURED on the same
138: it fires on 72. Forty-seven map `xdm.source.ipv4` under both keys, 19 the comp aggregate
`source_ipv4s` and 6 the alter-built `remote_ipv4`, in BrokenBank (3), CheckPointHarmonyEmail
(5), CiscoIOS (2), CiscoIOSXR (1), CloudflareAPI (17), CortexManagementAuditing (7), Fortinet
(4), GitHubEnterprise (9), Huawei (6), JuniperJunosOS (8), NokiaSROS (2), PortkeyAPI (4) and
TacacsPlus (4). None is the `coalesce()` fallback: the mirrors now set Local IP by an `if()`. A
warning blocks nothing; routing the 72 is the pack-building harness's, and whether leaving Local
IP undeclared clears the issue's source field is NOT KNOWN, so the owner hears that before they
are routed.

INFO-CORR-STANDING-CONDITION SPEAKS OF RECORDS ON A RULE THAT IS NOT SCHEDULED. It printed "the
first run after each suppression lapse (..., crontab None)" on a real-time rule; it now says "each
time a record is ingested after a suppression lapse", and with suppression off "each time a record
is ingested".

New tests pin each new code, the A22 severity check, the standing-condition wording, and that a
`REAL_TIME` rule with `crontab` and `search_window` None returns nothing from `INFO-CORR-REALERT`
and `INFO-CORR-VOLATILE-KEY` without error. Reference-page tests pin the archetype heading the
harness points at, the closed enum, the corrected address text and the scheduled-only wording.
`references/console-output.md` is unchanged: it is the banner page, identical in every bundle, and
carries no codes; the codes are registered in the card's table.

A MIRROR PASSES THE VENDOR'S PARENT INCIDENT TO EXTERNAL GROUPING. The owner's decision, relayed by
the pack-building session on 2026-10-27: where a source groups its alerts under a parent incident or
case of its own, the mirror reads that id from the RAW column and maps it, with a constant Name, to
the External Grouping artifact, both guarded to non-empty. No XDM field is overloaded for it, and
the page names the near misses and why each is wrong. The `alert_fields` keys were OPEN when this
was first recorded and are now CONFIRMED from the owner's console export:
`xdm_case_grouping_external_artifact_id` and `xdm_case_grouping_external_artifact_name`. The page
records the shipped two-stage guard (both null together, never a placeholder), the Name held
constant for a source, and, as REASONED, that a parent id unique only within one source tenant
must be scoped deliberately where several source tenants feed one Cortex tenant. It records what
the pack-building session observed live: the values land on the issue's normalized fields and not
on the `alerts` record, so a check must read the `issues` dataset; the artifact groups alerts with
no entity in common; it adds to entity grouping rather than replacing it; and the Low floor holds
against it. The raw read has run only on `SCHEDULED` rules.

## 0.9.1

0.9.0 ENFORCED A STORE REQUIREMENT THE OWNER HAS RULED OUT, AND THE SCOPE ERROR WAS OURS. The
decision relayed to this bundle was about rules bound for the marketplace; 0.9.0 applied it to
every correlation, including the rules that run on a tenant, where they were working. The owner
ruled on 2026-10-22 that tenant behaviour wins: a correlation carries the fields the tenant exports
and uses, and the store's requirements are ignored for it. demisto/content CI's ST110 rejects
`action`, `alert_domain`, `alert_type`, `is_enabled`, `timezone`, `lookup_mapping` and a list
`suppression_fields`; that is KNOWN AND ACCEPTED, recorded in one sentence among the card's laws
where 0.9.0's law stood, and not to be re-raised.

`ERR-CORR-STORE-FIELD` AND `ERR-CORR-SUPPRESSION-LIST` ARE REMOVED, with the closed-schema law,
its card section and their tests. `store_shape_problems` and `STORE_REJECTED_KEYS` go with them,
and `store_shape_warnings` is renamed `suppression_form_warnings`, so a caller that looked any of
them up by name finds it absent. The six keys are accepted at any value and a list-form
`suppression_fields` is valid again; the one `|`-joined string stays valid too, and the linter
reads both forms alike. New tests pin that: carrying any of the six keys, at any value, moves no
problem, warning or notice; a whole tenant-export skeleton lints, through the command line,
exactly as the same rule without its keys; and a list and a `|` string naming the same fields
produce the same problems and notices. The fixtures 0.9.0 rewrote from lists to `|` strings to
clear the list refusal are lists again, the form the tenant exports, as they were at 0.8.1; the
tests that exist to pin the string form keep it.

THE 0.8.1 MEANING IS BACK on the card and its pages: the law "a rule that ships disabled says so
in two places" and its section, with the `// SHIPPED DISABLED, DELIBERATELY` block and the README
line; `is_enabled` is `true` while a rule is authored and measured, and is never absent; posture
findings go in the POSTURE domain; the release sequence settles the ship state as its last content
edit; `references/suppression.md` turns suppression off with `suppression_enabled: false` and
`suppression_fields: []`, and keeps the line between a DECLARED ship state and disabling as a
repair; `references/archetypes.md` says declaring a held rule's state removes the silence and not
the burst. The skeleton paragraph no longer says to strip what an export carries, and the skill's
description trades clearing a rule the store refuses back for deciding whether a rule ships
enabled. Reworded from 0.8.1 in five ways, so that nothing claims a control or a platform fact
this commit does not have: the sentence saying `is_enabled` is never absent no longer says a rule
without it installs disabled, which was never measured and is the question the owner closed on
2026-10-20, and says only that nothing in the file then states the ship state, which the card pins
alongside a check that no page states an install default; the restored text points to this card's own law rather than to the pack-building harness's
law number; the sentence saying that harness's release gate refuses a disabled rule missing either
half now says which gate checks the halves is cortex-content-pack-go-again's to say; the sentence
saying the gate reports the enabled count as a notice now says a human clears the enabled state at
release; and the pointer to the release sequence says above, where it is.

`WARN-CORR-SUPPRESSION-COMMA` AND `WARN-CORR-SUPPRESSION-OFF-FIELDS` STAY, explained now in a
section of `references/suppression.md` on the key's form, because the card section that explained
them is gone. The comma warning's fix also offers the list. The off-fields warning asks for the
empty list rather than null, matching the restored suppression-off form, and rests on its own
reason alone: a key on a rule that does not suppress reads as one that does. Both still judge a
STRING only; a list beside suppression that is off is the export's own form and is not warned.
That three merged upstream correlations ship suppression off with null fields stays, as a datum
beside the 101704 bisect.

A KEY OF THE WRONG FORM IS STILL NEVER CRASHED ON, AND NO LONGER PASSES IN SILENCE. 0.9.0's
normaliser stays, so every reader of the key keeps string field names only. With the list refusal
gone, a number, a boolean or a mapping `suppression_fields` is read as naming no field, as an
absent key always was, and nothing else reported it, with suppression on or off. The new
`WARN-CORR-SUPPRESSION-NOT-A-KEY` warns it, explained in the key-form section of
`references/suppression.md` and named on the card: a warning and never a refusal, because what the
platform does with one is not established. A list holding a null is judged on its string items and
is not warned.

Everything else 0.9.0 added is kept unchanged: run liveness and `references/run-history.md`, the
row precedence in "The tuple, per archetype", the changed-key duration, the reading of a duration
equal to the window, the `by`-list replay, the IPv6 pointer and the first-arrival lag. The
reference-page tests that pinned 0.9.0's reversals are replaced by tests pinning the restoration,
and the spellbook pin now lets no page name either of the two correlation rules 0.9.0 called
planned: neither is in any spellbook image, and nothing here waits on either. The test comments
beside that pin no longer say which spellbook release removes them, since none has landed.

## 0.9.0

THE STORE'S CORRELATION SCHEMA IS CLOSED, AND THIS BUNDLE TAUGHT THE OPPOSITE. demisto-sdk's
`StrictCorrelationRule` (read at 1.39.5) forbids every key it does not declare and types
`suppression_fields` as one optional string; demisto/content CI runs it as ST110 at error level.
None of the ten correlations merged upstream carries `action`, `alert_domain`, `alert_type`,
`is_enabled`, `timezone` or `lookup_mapping`, every multi-field key among them is joined with `|`,
and the three that turn suppression off write null. A tenant export carries the first five keys and
writes the key as a list, and this bundle took its skeletons from tenant exports. A new law: a rule
carries none of the six and writes `suppression_fields` as ONE `|`-joined string, null where
suppression is off. `ERR-CORR-STORE-FIELD` refuses any of the six when present, at any value, null
included. `ERR-CORR-SUPPRESSION-LIST` refuses a `suppression_fields` that is present, not null and
not a string, and prints the `|`-joined string to write, or null for an empty list or beside
suppression that is off. Both travel through `correlation_problems`, so a caller importing it
receives them with every other problem. The same two refusals are planned in spellbook 1.26.0, not
in any image yet, and the card says so and names these two codes as the only control. A list key is
still READ, so the rest of the rule is judged on the fields it names. Measured before release over
the pack repository's HEAD and the ten upstream correlations: both refusals fire on all 124
correlations in the pack repository, every one of which carries `action`, `alert_domain` and
`is_enabled` and a list key, and on none upstream; no other finding on either set changes. That
sweep is the pack-building harness's to route, not this bundle's. The skeleton paragraph now says to
strip what the store refuses before the first commit, and the skill's description trades "deciding
whether a rule ships enabled" for clearing a rule the store's schema refuses. Every list-form
`suppression_fields` fixture in the suite is now a `|` string; one test keeps a list on purpose, to
pin that a list is still read.

A COMMA-SEPARATED KEY GETS ITS OWN CODE, AT WARNING SEVERITY. `WARN-CORR-SUPPRESSION-COMMA` fires
on a `suppression_fields` string holding a comma and prints the `|` form. Not a refusal: the
schema accepts any string, and what the platform does with a comma has not been observed, so
refusing would claim a defect nobody established. Not silent: this linter splits on a comma as
well as on `|`, so without the code every other check would read a comma key as clean, while
upstream writes `|` and nothing else. Not folded into `ERR-CORR-SUPPRESSION-LIST`, whose evidence
is the schema and whose severity is a refusal. A warning rather than a notice, because a notice
asks a question only the author can answer, and this one has a known fix that costs a character.
It fires on no rule in either measured set: the pack repository writes lists and upstream
writes `|`. The test docstring that said two string serialisations ship was wrong and now says one.

A RULE CLAIMS NO INSTALLED STATE. With `is_enabled` refused, the file cannot set whether a rule is
on after install, and this bundle does not say what the platform does with a rule that carries no
`is_enabled`. The law "a rule that ships disabled says so in two places" and its section are
replaced: a rule now carries no `SHIPPED DISABLED` block and its pack README no "ships disabled"
line, because a note describing a state the file cannot set is a claim about a control nobody
exercises. The release sequence's "settle the ship state and write its note" step is gone; the
measuring bullet now says to confirm the rule is enabled on the tenant while it is measured, as an
act on the tenant rather than a property of the rule. `references/suppression.md` stops offering
`is_enabled: false` and a DECLARED ship state, and `references/archetypes.md` stops relying on a
declared state for a snapshot rule's first-run burst: the file cannot ship such a rule switched
off, and how a held rule is kept back from a release is not decided in this bundle. The
posture-domain clause is dropped from the card, because `alert_domain` is refused
and the file cannot place a finding in a domain; `Shape: POSTURE` is unaffected.

SUPPRESSION OFF IS NULL, NOT `[]`. `references/suppression.md` now writes `suppression_fields`
null beside `suppression_enabled: false`, and records that three merged upstream correlations ship
exactly that, a form the reported 101704 bisect is not recorded as trying. The remedy stays
unavailable until confirmed on the author's own tenant. `WARN-CORR-SUPPRESSION-OFF-FIELDS` is the
control: it fires on a `suppression_fields` string, an empty one included, beside a
`suppression_enabled` that is false or absent, and prints null. A warning, not a refusal: the
schema accepts the string, and neither measured set has the shape (none of the 124 pack
correlations, none of the ten upstream). `WARN-CORR-SUPPRESSION-COMMA` stands down where it fires,
because its fix would print a key to keep.

A KEY OF THE WRONG FORM IS REFUSED, NEVER CRASHED ON. A scalar `suppression_fields` (`5`, `true`)
or a list holding a null crashed `correlation_problems` with suppression on, before
`ERR-CORR-SUPPRESSION-LIST` could report the form, and a caller importing that function received
the crash. Every reader of the key now goes through one normaliser that keeps string field names
only. The refusal names the type as YAML does (a number, a boolean, a mapping), a list's null is
left out of the printed fix and said so, and a blank list item is no longer reported as a field
the query does not emit.

WHICH ROW, WHEN A RULE FITS TWO. A Low rule whose events were sign-ins was re-keyed from its
per-event id onto the Authentication row's tuple while its provenance still promised every
sign-in, and nothing in `references/suppression.md` said which row wins. A precedence paragraph
now sits in "The tuple, per archetype": the row follows what the rule PROMISES to report, never
its severity and never the kind of event alone. A rule promising every event keeps the
Informational and timeline row and its per-event id at any severity; a rule promising one report
per entity reaches it with a `comp` under the Aggregate row; and a per-record rule keyed on its
event archetype's tuple while a per-event id exists aggregates through the mute, over the
duration rather than the window, and drops whatever the tuple leaves out. Volume is not a reason
to move. Pinned beside the test that keeps the Informational row argued from suppression.

A CHANGED KEY RE-OPENS THE DURATION, AND THE COUNTING ROW CAPS A ROLLUP'S. A rule re-keyed from a
per-event id into a per-actor rollup had nothing telling its author to re-pick the duration, and
its 24 hours would have muted every later run by that actor for a day. The floor does not choose
the value: it is a lower bound, and 24 hours clears it. The row for a tuple short the dimension
the rule counts does: never longer than `search_window`. "Duration follows the key's specificity"
now says so.

THE FLOOR AND THE COUNTING CEILING NO LONGER READ AS JOINTLY UNSATISFIABLE. That passage read the
floor's edge clause as covering a duration equal to the window, which left a per-entity rollup
muted for exactly its window, on a cron dividing the window, neither inert nor compliant. The page
now gives the RECOMMENDED reading, labelled as not ruled on and open to being overruled: a
duration EQUAL to `search_window` is compliant for a rollup that counts what it folds, when the
cron period divides the window evenly, because the run landing on the mute's edge reads a window
that begins where the window of the alert that armed the mute ended. The edge clause is scoped to
a run whose window still holds the records behind the mute. `INFO-CORR-REALERT` already read it
so, being silent once the duration reaches the window, and a new test pins that for a per-actor
rollup muted for its 1 hour window on `*/15`. The linter is unchanged.

A CHANGE TO THE `by` LIST AHEAD OF A COUNT THRESHOLD IS PROVED BY REPLAYING BOTH QUERIES. A new
section in `references/thresholds-and-numbers.md`: the old and the new query from the rule's own
text, binned at `search_window` with `_time` in both `by` lists, over one closed window, reporting
which groups cross before and after. Tumbling bins under-count the sliding scheduler, so the two
numbers are compared and never quoted as an alert volume. For a key the actor controls, a
synthetic column under a NEW name, never an `alter` into the `xdm.*` path. The case is kept as a
shape, without its counts. The constancy-test bullet in `references/suppression.md` points to it,
because a constancy test proves only the population the window holds.

"CONFIRMED" ON THE IPv6 KEYS MEANS THE ALERT RECORD. A sentence closes that section of
`references/alert-field-mapping.md`: on the issue a playbook reads, the Remote pair is filed under
the target fields and Local IPv6 lands on no field (OBSERVED by the pack-building session on one
pack's issues), and cortex-platform-playbook-author holds that table. Named in prose, no path.

INGEST LAG IS MEASURED TO THE FIRST ARRIVAL. The card's window inequality now says the worst-case
lag runs from the timestamp `_time` carries to its FIRST arrival, never a re-sent copy's. On a
snapshot that re-sends an object every poll, every copy carries the same `_time`, and a lag read
off all of them measures how long objects stay open rather than how late they arrive.

WHETHER A RULE RUNS IS A DIFFERENT READING FROM WHETHER IT FIRED, AND THIS BUNDLE HAD ONLY THE
SECOND. After a platform upgrade, scheduled `datamodel` correlations on the pack-building
session's tenant recorded `Error` instead of completing, while every check this bundle named --
the linter, a pre-flight, an install, an `alerts` read -- read them as a quiet estate. A new page,
`references/run-history.md`: `dataset = correlations_auditing` is the run-liveness instrument;
its statuses `Initiated`, `Completed` and `Error`; the read, grouped by `name` and `status`, over
a closed window wide enough for the slowest rule; what is not known about the dataset; an `Error`
row read as a RETRY of one stuck window (`retry_attempts`), so a count of them counts retries;
the two failure reasons observed, and the two causes of the first, told apart before any rule is
edited; an alert proving that a rule ran and matched, its absence proving nothing, and
Informational output never reaching `alerts`; RUNS read before FIRED; and design notes for a
correlation watching the run history, which is pack content and which this bundle does not ship.
It has a row in the card's reference table and an entry in the README's file list, and names
cortex-content-pack-go-again in prose as owning when it is read. Beside it: the card's opening
and the README now say none of those failures raises an ALERT (they said an error, and a failing
run records one); the card's oracle list gains "it ran on schedule"; "The rule returns nothing"
starts by establishing that the rule runs; the table in `references/editor-rules.md` gains the
run read and says an `alerts` row proves a rule ran and matched, not that it is live, and its
scale method reads runs before the canary; and the "references field that no longer exists"
paragraph in `references/suppression.md` points to the run history for telling a rule's own
defect from a platform cause. No count or tenant figure from the incident is carried. The two
sentences saying a rule can run on schedule while the editor rejects it, on the card and in
`references/editor-rules.md`, now say it MAY and that its run history says whether it does, and
`references/provenance.md` reads whether a shipped rule RUNS before declaring it dead.

THE REVERSALS ARE PINNED. Reference-page tests now fail if any page an author copies from
instructs a `SHIPPED DISABLED` block or a "ships disabled" line, says `is_enabled` is never
absent or states an install default, places a finding in the posture domain from the rule, names
a spellbook rule as enforcing anything, writes a hold as a release policy, or claims a rule runs
on schedule without its run history.

Eleven new tests pin the new text and the linter's agreement with the duration reading.

## 0.8.1

A PREFIX CAPTURE WAS SEEN BETWEEN DOTTED PATHS, AND A PLAIN NAME WAS SEEN TAKING THE LONGER
COLUMN. 0.8.0 taught that substitution matches by prefix and warned on every `$name` that a
shorter emitted column prefixes. The one capture behind that was between dotted paths:
`$xdm.event.operation_sub_type` rendered as the value of `xdm.event.operation` followed by the
text `_sub_type`. The pack-building session has since reported the opposite for plain names: with
`<name>` earlier in the row than `<name>_display`, a description substituting `$<name>_display`
rendered the longer column's full value. The shorter column was earlier both times, so row order
does not separate them. `WARN-CORR-TEMPLATE-PREFIX` is narrowed to the shape seen captured: a
dotted name the final row holds while a shorter dotted column it also holds is a prefix of it,
ending at a `.` or a `_`. A plain-name pair no longer warns. The message and
`references/alert-text.md` state both observations, that neither was seen in `alert_name`, and
that which rule decides in general is not established. A display name with its qualifier first,
`text_<name>`, stays the linter's suggestion and is no longer a requirement: the
`ERR-CORR-ARRAY-IN-NAME` and `WARN-CORR-ARRAY-IN-DESCRIPTION` remedies stop saying a suffixed name
can be captured. Measured before release over the pack repository's HEAD and the upstream
correlations: the narrowed warning fires only on a dotted pair of the observed shape, and no
refusal changes.

THE IPV6 ALERT-FIELD KEYS ARE CONFIRMED, AND `user_agent` JOINS THEM. Reported by the
pack-building session: an alert from an IPv6 source carried `action_local_ip_v6` and
`action_remote_ip_v6` both filled with the source's address, from `xdm.source.ipv6` mapped under
each. 0.8.0 called them candidates; `references/alert-field-mapping.md`, the
`INFO-CORR-BOTH-IP-FAMILIES` and `INFO-CORR-IPV6-IN-REMOTE-IP` notices and A47's populate remedy
now call them confirmed. Whether the IPv6 grouping artifact groups on them stays not observed.
The same alert carried `user_agent` filled from an ARRAY column, a `values()` of the user agents,
so the page adds it as a confirmed key that takes an array; how a list of several reads on the
alert has not been reported. Upstream GoogleChrome correlations map it as well. It feeds no
grouping artifact, and A47 asks nothing of it.

## 0.8.0

THE CORRELATION EDITOR IS STRICTER THAN THE ENGINE, AND THE BUNDLE NOW SAYS SO. A rule can
pre-flight clean through `start_xql_query`, install without a 101704 and run on schedule while the
correlation editor marks it as wrong. The card's pre-flight bullet now says what a clean pre-flight
proves -- the engine runs the query -- and what it does not, and the new
`references/editor-rules.md` sets out what each check proves (lint, pre-flight, install, the editor,
the alerts dataset, a production canary), what the editor is known to reject and accept, and the
verification method that scaled across a whole estate. The editor is named as the strictest
acceptance check and is NOT made a release step: the rules that are known are linted instead.
`ERR-CORR-XDM-WRITE` refuses an `xdm.*` name written in a `datamodel` query, as a `comp` or
`windowcomp` alias, an `alter` target or a `fields` rename; the plain alias and the `alter` are
labelled OBSERVED and every other form REASONED, and the general read-only rule is itself
REASONED, because every write the editor was shown put an array into a scalar field.
`ERR-CORR-SAME-STAGE-READ` refuses an `alter` target reading a sibling the same stage introduces,
labelled REASONED. A self-read stays `WARN-CORR-SAME-STAGE-READ`, because its one observation sat
below a `comp` the editor had already rejected and may be the cascade. ERR-CORR-NAME-LINEAGE,
proposed earlier in this round, is WITHDRAWN: in a `datamodel` query it is subsumed by
`ERR-CORR-XDM-WRITE`, and its raw-query scope is dropped rather than carried.

ONE READING OF THE QUERY SERVES EVERY CHECK THAT NEEDS ITS STRUCTURE. The readers of a query's
columns, groups, datasets and pinned filters each found stages with their own pattern, and a
`comp` inside a join subquery was read as the rule's own group, with the `by` capture running past
the closing bracket. They now read one column-flow model, which splits stages only at the top
level, reads join and union subqueries as pipelines of their own, and knows after every stage
which columns exist, which hold arrays and which source fields each value comes from. Where the
walk fails, or the text reads two ways (a backslash before a quote, an unclosed literal), the model
abstains and each reader answers as 0.7.0 did, save the `coalesce()` reading below, which holds
either way. It abstains on names as well as on text: a function whose result over an array is not
documented (`to_string()`, `lowercase()`, `first()`) leaves its column's kind unknown, and after
a join or a union a bare name nobody has named may exist. Measured over the pack repository's
HEAD, its history and the upstream correlations: no refusal added or removed by the model itself;
a filter beside a bracketed `or` now pins its field, so an A41 notice can name fewer fields. The
modelling-rule identity twins (`xdm.*.identity.username`, `.upn`, `.identifier`) are entities
now, as their `user` counterparts always were; cortex-platform-xdm-author mirrors one family
into the other.

WHAT A RULE EMITS IS JUDGED ON THE ROW IT ACTUALLY BUILDS. `ERR-CORR-PROJECT-UNPRODUCED` refuses a
`| fields` after a `comp` naming a column the comp never produced, the shape that failed a whole
pack install with an unnamed 101704 and took a bisect to find. A suppression field is judged
against the FINAL row, so a key a later `comp` drops is refused too. `ERR-CORR-TEMPLATE-UNRESOLVED`
refuses a `$name` in `alert_name` or `alert_description` that the final row lacks, where the name
is an `xdm.*` path or one the query uses; any other `$WORD`, and a missing name in
`investigation_query_link`, warn (`WARN-CORR-TEMPLATE-UNRESOLVED`). System fields follow the
documentation: a raw `dataset = ...` row no `comp` has closed holds every one, named or not, so
none is refused there, as a suppression field or in the text; a `datamodel` query adds `_time`
alone, and a `comp` drops them all. Substitution matches by prefix, so
`WARN-CORR-TEMPLATE-PREFIX` names a column that a shorter one can capture.

ALERT TEXT MUST RENDER. An array substituted into an alert name renders as INVALID_VALUE on every
alert, and in a description as a bracketed list; an empty value renders as NULL, alone or beside
another field. `ERR-CORR-ARRAY-IN-NAME` refuses the first by the KIND of the column at the end of
the query, and its fix is the shape the editor accepted: a NEW display column in its own `alter`
stage, added to the final fields and substituted, with an integer array converted by
`arraymap(x, to_string("@element"))` in a stage of its own first. The display column's qualifier
goes FIRST (`text_tools`, never `tools_text`), because the suffix form is exactly what a prefix
substitution can capture. `WARN-CORR-ARRAY-IN-DESCRIPTION` and `WARN-CORR-NULL-ALTERNATIVE` (any
member of a declared IPv4/IPv6 pair in the text) warn. The new `references/alert-text.md` says
what each value renders as, labelled by what was seen, how to join an array, how to give a
nullable value words, and what is not established. The description states the value and never
points the reader at a field: "where account_signed_in is true" sends the analyst to the fields
for the one fact the sentence is about, so the card's 3am-reader rule and the text page now say
to build a text column in its own `alter` stage and substitute it, as the pack-building session
did. `WARN-CORR-TEXT-POINTS-AT-FIELD` warns on that shape and on nothing wider: a column the query
makes, with an underscore, not substituted, followed by a condition word and no substitution.
Over the pack repository's history it finds the release that shipped the shape and nothing else;
a sentence pointing at an evidence list is not reported.

A FILTER LITERAL MUST BE A VALUE THE MODEL CAN PRODUCE. `vocabulary_problems` reads each filter
term of a `datamodel` query against the caller's modelled map: a field no modelling rule assigns on
the dataset read, or a literal outside a field whose every branch is a constant, is
`ERR-CORR-FILTER-OUTSIDE-MODEL`, and a stage that can therefore never be true is
`ERR-CORR-FILTER-NEVER-MATCHES`. A positive comparison against the only value the model assigns
is a correct scope and is not reported. The value half reads a new, optional part of the modelled
map -- per path, the constants every branch can assign -- through four readers, and a map without
it reads exactly as before. The same facts let A47 tell a path the model only pads from one it
fills: a padded path creates no obligation, is never offered as a remedy, and a mapping onto one
is noted.

A47 JUDGES USER AND IP BY WHAT THE MAPPED COLUMN CARRIES. A computed column now satisfies the USER
artifact when its value lineage reaches a user identity, and the notice names the state a rule is
in -- the column carries no user, the output carries the accounts under another name, it only
counts or joins them, or it reaches none -- with no remedy pointing at the `by` clause. The IP
artifact is satisfied by any column under `action_remote_ip` whose value derives from an
IPv4-typed field the model fills. `references/alert-field-mapping.md` publishes the reading behind
that: a declared Remote IP carries the FAR PARTY relative to what the rule protects, with the
grounds and the evidence against them, and the IP half of A47 stays a notice for good. Remote IPv6
and Local IPv6 have candidate keys, `action_remote_ip_v6` and `action_local_ip_v6`: an alert
record carries them and a pack installs with them mapped, and whether the alert's IPv6 columns fill
from them is not yet seen. `INFO-CORR-IPV6-IN-REMOTE-IP` notes an IPv6-capable value under Remote
IP. A47 is now two callable halves, the declaration and the coverage, and returns both exactly as
before. The declaration half counts `CUSTOM` whose every value is empty as mapping nothing, as an
empty block always was. Both of its remedies now POPULATE the map and name, when the caller's
map is given, the alert columns the source can fill; the `CUSTOM` one used to end "or say AUTO
and mean it", which sent the author straight into the same check's other refusal. The caller's
map shapes the remedy only, never whether the half fires.

A RULE CARRYING AN ADDRESS CARRIES BOTH FAMILIES, WHEREVER THE MODEL CAN FILL THE IPV6 FIELD. The
new law, with its consequences: output, group, key and map IPv4 and IPv6, never filter on IPv4
presence alone, and in a raw rule split a computed address column by family before mapping.
`INFO-CORR-BOTH-IP-FAMILIES` notes each gap -- an IPv4 address mapped with no IPv6 twin, a
suppression key or a final group carrying the IPv4 field without its sibling, a filter testing IPv4
presence with no IPv6 alternative, a `comp` that lists or counts addresses from the IPv4 field alone
while grouped on something else, and a threshold after the comp that reads the IPv4 count alone
although the comp also counts the IPv6 field -- wherever a dataset read has a model that fills the
IPv6 field. It is a notice, never a refusal, and its key and group halves are labelled REASONED,
because nobody has watched them happen. A rule that aggregates addresses builds one text column from
both families in its own `alter` stage before the `comp`, points its lists, counts and thresholds at
it, and maps each family from a per-family array; the pack-building session installed and
pre-flighted that pattern with the arrays taken from the bare fields. Any combination of the two
families ignores empty strings, because a model may pad an address with `""` and `coalesce` stops at
it: the guarded `coalesce(if(to_string(a) != "", to_string(a), null), ...)` is the recommended form,
its editor status not reported, and the unguarded `coalesce(to_string(a), to_string(b))` stays on
record as the form the editor accepted. `WARN-CORR-NULL-ALTERNATIVE`'s fix offers the guarded form.
The presence filter and the per-family arrays are exposed to the same pad and are guarded the same
way, both halves of the filter tested for the empty string and each array built from a guarded
column; those two forms are REASONED, neither installed nor opened in the editor. The condition is
stated with the law, because applied to a model that only pads the IPv6 field the law produces
exactly the mapping the mirror notice calls empty; a mirror notice on an IPv6 twin now says so, and
the reference page says that without the per-path facts the notice asks for a twin such a model
cannot fill.

THE ENTITY OF CONCERN IS EMITTED, MAPPED, AND NEVER REACHED BY SPLITTING THE GROUP. A new law: every
value an analyst decides on is a field of its own; the account of concern reaches the alert's user
through a computed column in `alert_fields`, not through the `by` clause; a comparison names its
item of concern apart from the full set, computed at the grain that defines it. Where there is no
item of concern the alert's user carries the full set, as a list, which an array fills (observed by
the pack-building session). Only the entities of concern are expanded into one alert each; when
there are none the rule raises ONE alert, and the full set is never expanded. The card's
aggregation advice and its exclusion bullet are rewritten to match, and `references/archetypes.md`
gains the comparison archetype and "Shape the alert for the automation that consumes it": one
entity per alert, the same field names across sibling rules, the decision as a boolean, the address
as text, a name that names the entity, and suppression that follows the entity.

FOUR NOTICES ABOUT THE SHAPE OF THE ALERTS A RULE RAISES, through a new `shape_notices` entry
point and never a refusal. `INFO-CORR-REALERT`: a mute shorter than the window lets later runs
raise the same finding again, computed from the exact cron firings. `INFO-CORR-VOLATILE-KEY`: a key
built from a window aggregate, the clock or free text cannot match twice; one statement about
suppression naming the field clears it. `INFO-CORR-CLASS-ONLY`: a rule with no `comp` whose whole
selection is a kind of record. `INFO-CORR-STANDING-CONDITION`: a rule over a snapshot with no gate,
from snapshot facts the caller supplies, cleared by the provenance field `Shape: POSTURE`.
`references/suppression.md` no longer calls one alert per object per day on a posture rule the
intended behaviour without saying it is a standing-condition report, and gains "A key that cannot
match twice", the re-alert arithmetic and the suppression ceiling. A `coalesce()` alias is only as
unique as its weakest operand, so the A41 narrower-key exemption no longer counts one as a unique
identifier when any operand, a literal default included, is not identifier-shaped.

THE INFORMATIONAL ROW ARGUED ITS KEY FROM A CASE THAT NEVER OPENS. The row said informational and
timeline rules exist to be pulled into a case by smart grouping. The platform's documentation says
a correlation issue of Medium or above opens a case, Low issues are not grouped into cases, and
informational issues are left off the Issues page and out of the `issues` dataset. The key advice
survives on a ground that never needed grouping, what suppression removes, and
`references/alert-field-mapping.md` gains "Severity decides whether there is a case to group
into", with the pages it was read from. The card's Smart Grouping sentence is qualified by severity.

MEASURED IS NO LONGER A SHIPPED THRESHOLD CLASS. The template offered `Threshold: MEASURED on
<what>`, which the pack-building harness refuses, and an author who dropped the preposition then
described the distribution instead, which is the laundering the page already forbade. A shipped
threshold is REFERENCED, CHOSEN with the property it is set on and why a value there separates the
behaviour, or none; the measurement record lives outside the pack. The template gains an `Alert
fields:` line. The timeframe advice is corrected: a relative window rolls as the default does, and
a count to quote needs a closed window.

THE WINDOW CEILING IS A WEEK, AS FAR AS IT WAS TRIED. `references/thresholds-and-numbers.md`
called 24 hours the ceiling; on the pack-building session's tenant 168 hours installed and 192 was
refused, and nothing between was tried, so the harness refuses above 168. A suppression duration
above a day is not relied on, which makes a daily question on a daily schedule a collision by
construction.

XDM FACTS ARE CORTEX-PLATFORM-XDM-AUTHOR'S. The card names that bundle as the owner of what a field
means, holds and holds when empty, gains an input row for what the model writes when the vendor
sent nothing, and says to read the dataset's modelling rule unconditionally. What a correlation
may do with an `xdm.*` field stays here, as lints. The card also gains three habits for a slow
acceptance cycle: change one thing per release, name the oracle behind every "works", and judge
output shape across data volumes. The corroboration section moved to `references/provenance.md`
to keep the card under its ceiling.

THE CLI GIVES A47 THE GATE'S SEVERITIES. `main()` refuses A47's declaration half, as the
pack-building harness's gate does, and withholds the coverage half for a rule it refuses; otherwise
it runs the coverage half and the shape notices as notices, outside the exit status, and prints
warnings at warning severity. It takes `--modelled <map.json>`, and reads per-path constants only
from a map given that way. It has no snapshot facts, so `INFO-CORR-STANDING-CONDITION` runs only
under a caller that supplies them, as the harness does.

Measured over the pack repository's HEAD: no new refusal. The new refusals fire only on
historical versions since fixed, and on one upstream vendor rule by reading, AlibabaActionTrail's,
which filters on an outcome its modelling rules never assign. Held for a later round: a check for
an identifier built in the modelling rule from a scoped name, and a mixed-type `coalesce` lint;
both need facts from the caller this release does not ask for.

Reported by the pack-building session across one review and its follow-ups, which supplied the
editor observations, the rendering observations and the alert that showed an array filling the
user, and swept its own rules for each.

## 0.7.0

AN OPAQUE WHOLE-PACK INSTALL FAILURE IS NOW A NAMED FINDING. A correlation comparing
`xdm.event.outcome` to an `XDM_CONST` symbol fails the ENTIRE pack install with error 101704, which
names no file and no field -- so nothing points at the correlation, let alone at the clause. Two
packs sat un-installable for it with no established cause and were formally deferred; a bisect
found it, and substituting the rendered string fixed all three affected rules outright.

READING FOUND NOTHING, WHICH IS THE ARGUMENT FOR A PREDICATE. Every offline check passed while
those packs were broken: the modelling rule linted clean, all four correlations returned zero
findings from THIS linter, the structure checks passed, and the release gate reported clear to
upload. `ERR-CORR-OUTCOME-CONST` closes that.

THE GENERAL FORM DOES NOT HOLD AND THE CHECK IS NARROW BECAUSE OF IT.
`xdm.event.operation = XDM_CONST.OPERATION_TYPE_DELETE` and `..._CREATE` ship in two packs that
install and run today, so "any XDM_CONST in a correlation" would refuse working content, which LAW
A54 forbids. The boundary is either the `OUTCOME_*` constant group or comparisons against
`xdm.event.outcome` specifically, and settling it would mean breaking a working pack on a live
tenant. The predicate fires on the UNION of the two candidates, so whichever is real it is
contained, and neither working rule is inside it. Measured over all 117 shipped correlations: 0
findings. The three rules that carried the defect would each have been named.

The card carries the rule beside the `ENUM.*` one it resembles, and says why an author who has read
that card still writes this: the symbol is CORRECT in a modelling rule, and they reach for the same
vocabulary one file over.

Reported by the pack-building session, which found it, fixed its own three rules, and asked for
nothing else to change.

## 0.6.0

`--format json` COULD NEVER WORK. `main()` stripped tokens beginning with `--` and left the VALUE
behind, so `json` survived as a positional, was opened as a file, and every documented invocation
died with "json: does not parse (FileNotFoundError)" and returned 2 before the JSON branch could
execute. A documented flag that cannot reach its own code path is worse than an undocumented one,
because the caller reads the failure as a problem with their file. Both `--format json` and
`--format=json` now work.

A banner pin of this bundle's own is added. The only pins lived in the harness and skip when
siblings are absent, which is the install a public reader gets.

## 0.5.1

THE PyYAML GUARD COULD NEVER FIRE. `_load()` carries a guarded import that prints "PyYAML is
required to read a correlation file" and returns None -- and a BARE `import yaml` at module level
executed first, so the module died with `ModuleNotFoundError` before any of its own error handling
was reached. A check that cannot report its own missing dependency is the same shape as a check
that cannot run, which is the defect the harness found in its correlation audit on the same day.

The bare import is removed. The module now imports without PyYAML present, and `_load()` reports.

## 0.5.0

THIS BUNDLE PRESCRIBED A SHAPE ITS OWN CHECK REFUSED. `references/suppression.md`'s Aggregate
archetype tells an author to key on the dimensions a rule does NOT count. A rollup that counts
every entity dimension it reads -- "47 devices affected" rather than "device X", which is the
whole point of a summary -- has nothing `ENTITY_SHAPED` accepts left, so LAW A41 refused the exact
key the page asked for. Four tenant-verified correlations sat in that contradiction, and the page's
suggested way out, `suppression_enabled: false`, is reported to FAIL the whole pack install with an
opaque 101704.

THE EXEMPTION TAKES BOTH CONDITIONS, AND NEITHER ALONE. A41 now passes a class-only key when the
key equals the FINAL comp's `by` list field for field, AND `suppression_duration` is strictly
shorter than the cron period. Together the hazard is arithmetically impossible: the mute has always
lapsed before the next run, so it cannot silence a scheduled alert, and every group the rule emits
is distinguishable in the key, so a collapse inside one run can only remove a true duplicate.

Three narrower fixes were proposed and each checks one condition only. Exempting on duration alone
admits a key NARROWER than its group, which merges two different groups -- the same finding on two
platforms -- and reports whichever the run emitted first. Exempting on the rollup shape alone
admits a class key with a 24-hour duration spanning four runs. Adding `application.name` to
`ENTITY_SHAPED` would admit a genuinely hazardous long-duration class key everywhere. The
conjunction is the only form that holds, and it is taken from the rules' own header rather than
from the proposals.

FAILS CLOSED. A cron the parser cannot read has an unknown period, and an unknown period is not a
safe one, so anything but the `*/N` hourly form with bare day fields refuses. The FINAL comp group
is read, not the first: a two-stage rollup groups by the device to count its failure kinds and then
rolls qualifying devices up to the application a responder owns, and reading the first stage makes
a correct key look like it names a field the comp does not emit.

NOT A GENERAL RELAXATION. The defect A41 was written for -- a single-field device key that would
have muted every other finding on that handset -- is not a rollup, its key is not its group, and
nothing here reaches it. That case is pinned by its own test.

THE PAGE IS FIXED IN THREE PLACES, because the check passing is not the same as the guidance being
right. The Aggregate row now names the corner it did not cover. The OFF section records that its
own remedy is reported to break the install, with the bisect that establishes the boolean is the
variable, and sends the reader to the rollup case first. And the duration clauses are reconciled:
the floor of `max(cron, search_window)` and the counting tuple's ceiling of `search_window` collide
where the window exceeds the cron, leaving exactly one compliant value before the text says to go
higher -- individually sensible, jointly unsatisfiable. A rollup resolves it by not wanting
suppression at all and choosing a duration that neutralises the key rather than paces it.

Eight tests, every safety property watched failing first (LAW N23): dropping either condition,
failing open on an unreadable cron, and reading the first comp group instead of the last.

## 0.4.0

CORRELATION-AUTHOR COULD NOT SHIP ALONE, and this is the release that fixes it. Twelve
citations in live guidance pointed at files in other bundles -- the harness's `gotchas.md`,
`audit_correlations.py`, `preflight_release.py` and `bundle-standard.md`, and xdm-author's anchor
index and XQL language reference -- none of which a reader installing this skill on its own has.
The worst of them told that reader to copy a correlation's structure from a directory inside the
estate's PRIVATE content repository.

Each is now either prose naming the owning bundle, or a pointer at the file in THIS bundle that
carries the fact. Two were mis-attributed and are corrected rather than merely rewritten: the
suppression-key refusals are implemented HERE, in `scripts/lint_correlation.py`, and were credited
to the harness; `model_assignments()` and the estate-wide A47 notice genuinely are the harness's
and are now described as such instead of cited by path.

The private-repository line is replaced by the rule this bundle already states forty-four lines
further down -- take the skeleton from a correlation already installed on the tenant -- so the two
halves of the card agree with each other. Every path in this bundle now resolves inside it.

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

## 0.3.0

The linter arrives: `scripts/lint_correlation.py`, and 61 tests with it.

Every predicate that judges one correlation from its own text now lives here -- the suppression
key, thresholds, provenance claims, the alert-field map, the prose checks. They were written in the
pack-building harness beside the gate that calls them, because this bundle did not exist. The
subject moved here at 0.1.0 and the lessons at 0.2.0; this is the code.

IT READS A DOCUMENT, NEVER A REPOSITORY. What did not come with it is the half that opens files:
building the modelled-field map from every `.xif`, and walking a pack directory. Those are
statements about that repository's layout, and this bundle has no opinion about it. A caller with
repository context passes the map in; a caller without one gets the answers that do not need it.

THE TESTS CAME TOO, and that was not tidiness. With this bundle uninstalled, 104 tests in the
harness failed -- 61 of them were exercising these predicates rather than anything of the
harness's. A suite that cannot run without a sibling installed is a bundle that does not ship
alone, which is the standard both bundles are held to.

`lint_correlation.py <file.yml>` reports readably; `--format json` for a caller. The harness
imports the predicates instead, supplies its own modelled map, and applies its own severity
policy: this bundle decides what is TRUE of a rule, the gate decides what to do about it.
## 0.2.0

Two lessons arrive from the pack-building harness's gotchas catalogue, which was carrying
correlation knowledge because this bundle did not exist when they were written.

- `references/archetypes.md` gains the epoch-ms typed-DATE column: `to_integer()` and
  `to_timestamp()` fail on one with "Expected (string,boolean,number) but received date", and the
  comparison is `timestamp_diff(_time, <col>, "MILLISECOND")`. It pairs with the datetime-arithmetic
  hang already there, both being the same underlying fact.
- `references/thresholds-and-numbers.md` gains the case-insensitivity consequence: a filter literal
  cannot discriminate on case, `uppercase(x) = x` is always true, and auditing a field for case
  means reading the distinct values outside the query. That is why reading distinct values is a
  step rather than a formality.

Eight of the ten correlation lessons in that catalogue were already covered here and became a
pointer rather than a move.

## 0.1.1

Banners.

Born without them a day earlier; it announces STAGES now, and stops loudly, the same way every other bundle in the project does.

- Added `references/console-output.md`: the STAGE, ACTION REQUIRED and KEY DECISION banners, with the squirrel, the rules for each and the test for when a banner is due. The page is identical in every instrument bundle and is complete on its own -- nothing on it needs another bundle installed. The art was lifted from the harness's own templates rather than retyped, because a hand-rendered banner loses the squirrel first.
- SKILL.md gains a short pointer at it. The templates stayed out of the card deliberately: they cost 486 words and this card had 171 words of headroom under the standard's ceiling.

## 0.1.0

Split out of `cortex-content-pack-go-again`, where correlation knowledge had grown into a single
phase file of 14,703 words -- larger than three entire skill cards put together, and by a wide
margin the biggest lump of subject knowledge in a bundle whose stated job is to own process and
almost no knowledge.

The split was proposed on 2026-08-22 and deliberately prepared: `alert-field-mapping.md` was
placed as a standalone reference at the time precisely so that the move would cost one file
rename rather than an extraction.

**The line is SUBJECT against SEQUENCE.** The harness keeps when correlations get designed, what
must be measured on the tenant before designing them, how a rule is pre-flighted, and how the
result is verified after it ships. This bundle takes the rule's format, its fields, its query, its
suppression key and its numbers.

Twenty-one sections stayed with the harness and twelve moved. Nothing was rewritten in the move:
the prose, the worked examples and the recorded failures came across as they were, because a
lesson loses its evidence when it is paraphrased.

Born conformant to the project's written bundle standard, which the harness bundle holds: the four required files, the standard
frontmatter, SPDX headers, ASCII only, and a card at 3,102 words against the 5,000-word ceiling.
That ceiling is why this bundle exists.
