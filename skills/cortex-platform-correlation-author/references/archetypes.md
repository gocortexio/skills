<!--
SPDX-FileCopyrightText: GoCortexIO
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Shapes of correlation, and what each one has to prove

A rule over an aggregating source is not the same artefact as one over a snapshot, and neither is the same as one detecting a foreign grammar. Each shape has its own way of returning nothing for ever.

## Aggregating and snapshot sources

- Count the THING, not the events: `count_distinct(<id>)`, where `<id>` is the identifier of the
  object the finding is about -- the record deleted, the key changed, the device -- never a
  per-record event or request id. Repeat events about one object inflate `count()` badly.
- Carry the evidence: `values(<id>)`, `min(_time)`, `max(_time)`. A `comp` that emits only a
  number gives an analyst nothing to act on. LIST what the analyst acts on and what an inventory
  a person manages bounds: the records deleted from one zone are a worklist. COUNT what grows
  with traffic or with the size of the estate, such as the devices behind a fleet-wide rule, and
  let the drilldown return the members. `values()` returns every distinct value with no documented
  cap, so an unbounded list is as long as the group; never `values()` an event or request id,
  which says nothing the drilldown does not. A `values()` column is an ARRAY: before it reaches
  `alert_name`, join it into a new display column (`references/alert-text.md`).
- Include the affected OBJECT in the `by` clause, not just the actor, where the finding is about
  ONE object. Where it spans many -- a spray across accounts, a sweep across hosts -- the objects
  are an aggregate of their own and the group stays as it is: see "Comparison findings" below.
- Never group solely on fields that can be null, or every distinct actor collapses into one row.
- For a snapshot dataset, take only the newest snapshot per object with
  `sort desc _time | dedup <object id>`, or one finding produces one alert per collection cycle.
- Exclude machine and system actors on impact rules unless the intent is to watch automation.

## Per record, or aggregated

A rule with no `comp` raises one alert per matching record, so its alert volume is the matched
population's volume. That is right when all three hold: the selection is rare by construction (a
vocabulary that should match nothing on a healthy estate, or an act a person decides to take),
the population is bounded by human decisions rather than by traffic, and each record needs its
own follow-up, one that does not transfer to the next. Where any of them fails, aggregate to the
thing that receives one answer: the actor, the owner, the asset someone has to touch, the
counterparty.

The linter cannot see selectivity. It can see a selection that names only a KIND -- an event
type, a tag, an operation, an object type, an observer action, a device category -- with nothing
narrowing it to a condition, or a rule with no filter at all, and it says so
(`INFO-CORR-CLASS-ONLY`). A verb and an object type together are an event, not a kind, and are
left alone. Whether `xdm.event.type` names a kind depends on the model: one that copies the
vendor's own event name into it makes it an event name, and the notice can then be wrong.

## What a firewall's own records can see

Three detections were reported as beyond firewall data alone, from a lab run of a test tool
against one firewall (2026-11-05). The pack-building session's own evidence contradicts two of
them, so this is the corrected rule (2026-11-08):

- **Per-query DNS tunnelling IS in the firewall's records.** A tool sending one query per UDP
  session logs each query as a one-packet session: 62 queries were 62 sessions (OBSERVED). What
  could not see them was a per-SESSION packet threshold. Aggregate instead: count short DNS
  sessions per (host, external address that is not its resolver) (REASONED; not built).
- **An App-ID labels the traffic's shape, not who owns the far address.** Uploads to a server
  Microsoft does not own carried the App-IDs `sharepoint-online` and `ms-onedrive-business`
  (OBSERVED). A rule pairing a Microsoft 365 App-ID with an address Microsoft does not own, still
  over firewall data, is REASONED and unbuilt.
- **Only the third is a real limit, and it is configuration, not "a firewall".** Without a
  decryption policy, HTTPS gives host-only URLs and no file record, so a file- or path-level
  detection over that traffic belongs to endpoint or native detections. The fresh DGA-style names
  that fell into ordinary URL categories were plain HTTP, which is a categorisation limit and not a
  decryption one. A DNS session that ended "threat" with no threat record is put down, by the
  session's own reconciliation, to the log-forwarding profile (REASONED): a forwarding fix, not a
  blind spot.

## A network rule with one threat far end groups by its internal host

A network detection whose far end is ONE threat address -- a command-and-control or beaconing
rule, an internal host reaching a known-bad server -- has two addresses to place, and each goes to
its own artifact (`references/alert-field-mapping.md`, "External Grouping is the per-host key"):

- **Remote IP is the threat address**, the C2 server, in both families wherever the model fills
  IPv6: `action_remote_ip` and `action_remote_ip_v6` ("Both address families", on the same page).
  It is the far party, kept for one threat address ("Which address a declared Remote IP carries").
  The IPv4 key is the only one the IP artifact reads, and whether the IPv6 artifact groups on its
  twin has not been observed ("The IPv6 keys: confirmed").
- **External Grouping is the internal host**: its address, IPv4 else IPv6, as the Id, and the
  shared Name `"Local IP"`, both null together when the host has no address. Where the host can be
  external, set the pair only for a private host: an external host's address is the far party's,
  so a key on it groups per attacker, not per protected host (REASONED). This is the per-host key
  the bundle recommends, REASONED from the property the mirror OBSERVED, that the artifact groups
  on its own; it applies to an issue raised at Medium or above, and mapping never guarantees it.
- **Local IP may be declared: allowed, and not required.** The IP artifact reads Remote IP only;
  whether a declared Local IP reaches the HOST artifact is not established. Where declared, it
  never carries the address Remote IP carries ("One address, one side", on the same page).

The rule spends its one External Grouping pair on the host, and the reporting firewall's own
address or serial is never that key, because every alert the firewall reports would merge into one
case (REASONED: `references/alert-field-mapping.md`, "External Grouping is the per-host key", its
constraints). Where the far end is SHARED infrastructure instead -- a resolver, a CDN, a
sinkhole -- Remote IP is left unmapped and the per-host key still applies.

## Route by product and evidence, never by a title, a name or an id

The owner's estate rule (relayed 2026-10-31): no correlation logic -- nor model or triage-prompt
logic -- may key on content a customer writes: a detection rule's title, name or id, a policy or
detector id, a `customDetails` key. A pack ships to many tenants, and logic keyed on one
customer's wording works on the sample tenant and fails, or misfires, everywhere else. Route a
rule by the PRODUCT and by EVIDENCE fields: the alert's own columns, evidence types and their
fields. Read customer-authored values into fields, where the analyst sees them, and never filter,
branch or map on them; where the evidence cannot decide, map nothing. Test it by rewriting the
titles and rule names in the sample data and confirming that every other output field is
unchanged.

**The one exception is the owner's, and it is narrow.** On 2026-11-08 the owner allowed, for
Microsoft's threat-indicator-match ("TI Map") alerts only, an IP address and a domain to be read
from the title, with tight whole-token patterns, no wording match, and the evidence first; the
conditions are in `references/alert-field-mapping.md`, "Which address a declared Remote IP
carries". Recognise the family by its template identity, never by the title's wording ("A mirror
of alerts a SIEM raised", below). Whether a vendor-published template id counts as a "detection
rule id" under the rule is the owner's question, not settled here. That the exception reaches
correlations at all is REASONED, from the ruling on that pack; if the owner meant it for the
model alone, it does not apply here. Everything else in the rule stands, and an exception for any
other family needs the owner's own leave.

## A mirror re-raises each vendor alert, and runs in REAL TIME

A MIRROR re-raises each alert an upstream product has already raised as one Cortex Platform
alert. It has no `comp`, no threshold and no aggregation: the vendor has already decided it is an
alert, and the rule's work is the mapping. It passes the per-record test above by construction,
and its alert volume is the vendor's.

**A mirror runs `execution_mode: REAL_TIME`.** The owner's decision of 2026-10-23, relayed by the
pack-building session, with the owner's reasoning: a mirror should appear as the vendor alert
arrives, and a schedule adds up to one cron period of delay to every alert and re-scans its window
on every run for no detection value. The decision covers mirrors ONLY. A rule that aggregates,
counts to a threshold, compares snapshots or gates on an object's age stays `SCHEDULED`: each
needs a window, and a real-time rule has none. A per-record rule that is not a mirror is not
covered; ask before moving one. No lint tells a mirror from any other per-record rule, because
nothing in a rule's text does.

**The shape** (OBSERVED by the pack-building session to pass its release gate):

```yaml
execution_mode: REAL_TIME
crontab: null
search_window: null
```

Keep both keys, set to null: that release gate refuses a correlation missing either.

**The only known-good shape is upstream's.** The four real-time rules Palo Alto ships in the
GoogleChrome pack of demisto/content are `datamodel`, `filter` and `fields` and nothing else
(OBSERVED in the repository): a fixed severity, no `user_defined_severity` or
`user_defined_category`, a 1-hour mute on a `|`-joined key of `xdm.*` fields, `CUSTOM` mapping
`xdm.*` paths only, no `alter` and no `//` lines. Whether they are installed on the pack-building
session's tenant has not been checked. A rule built in the tenant's own editor, such as the
real-time mirror that session reports there, proves the runtime path and not the pack-install
path, which is the one that fails below.

**What real time permits** -- OBSERVED in the vendor documentation, "Create a correlation rule",
read 2026-10-23, as the pack-building session relayed it:

- only the stages `dataset`, `datamodel`, `filter`, `alter`, `fields` and `config case_sensitive`,
  so no `comp`, `dedup`, `join`, `sort` or `arrayexpand`;
- a `filter` stage is mandatory;
- `json_extract_scalar_array`, `parse_epoch` and `time_frame_end` are not supported;
- dataset views are not supported, nor `transaction` across `dataset in (<prefix>_*)`.

Whether that function list is exhaustive is NOT KNOWN: it names three refusals, and `coalesce`,
`if` and `to_string` are neither on it nor shown to install in real time.
`WARN-CORR-REALTIME-SHAPE` reports a real-time rule outside the list, or one whose `crontab` or
`search_window` is not null, as a WARNING for good, because the list is the documented one and not
a tested one.

Two limits on the same page bind every rule, and a mirror meets them first (OBSERVED in the
documentation, same reading): a suppression duration is at most 1 day, and a rule reaching 5000
hits in 24 hours is disabled automatically, which a noisy vendor mirrored one-to-one, or a
catch-all over every product, can reach.

**The open failure** (OBSERVED by the pack-building session). The MicrosoftGraphSecurityAlerts
mirror rules fail the pack install with 101704 as `REAL_TIME`, releases 1.0.6 to 1.0.9, and
install as `SCHEDULED`. The control pair settles the variable: 1.0.9, `REAL_TIME`, failed; 1.0.10,
identical but `SCHEDULED` on `*/10` with a 1 hours window, installed. So `REAL_TIME` is what fails
the install with everything else held constant. The failing rules carry, beyond upstream's shape:

- two `alter` stages (`coalesce`, `if`, `to_string`) and the computed columns they make;
- `User Defined` severity, on a computed column in 1.0.6 to 1.0.8 and on `xdm.alert.severity` in
  1.0.9;
- `user_defined_category` on `xdm.alert.subcategory`;
- `CUSTOM` fields with computed and array values;
- a 24-hour list-form mute on `xdm.event.id`;
- `//` provenance lines;
- and one candidate that is the OWNER'S STATEMENT, 2026-11-04, not yet proven by an install: that
  a real-time rule's first filter under the dataset line must read raw columns, not `xdm.*`.
  Upstream's four real-time rules each open with a filter on `xdm.*` fields, so it cannot hold as
  written if they install, and whether they do here has not been checked (above). The rung that
  tests it, clearing only what it varies: the console message first, then the first filter varied alone, raw
  against `xdm.*`, on the failing real-time artefact beside the installing `SCHEDULED` control.

Ruled out one release each, and only as the SOLE cause (a release clears only what it varies): the `xdm.*` wildcard (1.0.7),
the `datamodel` line below the comments (1.0.8), and a computed severity (1.0.9). Nothing in the
failing rule breaks the documented limits above, so the documented list does not explain it.
Everything else in the list above rode along on every release and is untested in real time.

**CAUSE WITHIN REAL TIME: NOT KNOWN.** The pack-building session is bisecting it from the owner's
real-time examples. When the cause is established it is recorded HERE, with its rung and its
control; until then no suspect above is a cause, and none is a rule.

Until it is, start a mirror from upstream's shape and add one thing per release, keeping the last
installing artefact. What ships meanwhile is not decided here: the estate's only mirror ships
`SCHEDULED`, and whether that is an accepted fallback is the owner's question, open at this
release.

**The key.** A mirror promises every vendor alert, so it takes the per-event id: the
Informational and timeline row of `references/suppression.md`, "Which row, when a rule fits two".
That is the vendor's alert id wherever the dataset's model puts it: read what `xdm.event.id` is
assigned from, as that page requires, and say so in a comment.

**A mirror of alerts a SIEM raised.** A SIEM re-raises detections its customers often wrote, and
its evidence carries less than a product's. Microsoft Sentinel alerts read through Microsoft Graph
carry evidence with no roles and no verdicts (OBSERVED by the pack-building session in export
shapes; for a SIEM in general it is REASONED), so placing a source and a destination by role maps
nothing. Microsoft's own "TI Map IP entity to Network Session Events" template maps TWO IP
entities and declares no event grouping (OBSERVED in the public Azure-Sentinel repository), so
even one alert per event leaves two role-less addresses on a destination match, and its
`ipEvidence` can stop at 100 items without the matched indicator among them.
`additionalData.AnalyticsTemplateId` names the template on every alert raised from one, whatever
its title, and a rule not made from a template carries none. That makes the template id the stable
way to name a family, REASONED: it is vendor-published and constant across tenants, unlike a
customer's title or rule id, and it misses a customer's own copy of the rule. Naming a family at
all falls under "Route by product and evidence", above.

**What the mute does in real time** (REASONED; nothing here has watched it). A real-time rule
evaluates each record once, as it is ingested, so the copies a search window re-reads on a
scheduled rule do not arise. A per-event key then removes only the same vendor alert arriving
again under the same id -- a collector sending it twice, or collecting it again after the vendor
updated it -- and the duration is how long after the first alert such a copy stays muted. It is
not a pacing knob, and the floor `max(cron period, search_window)` has no operands, which is why
`INFO-CORR-REALERT` never runs on a real-time rule. NOT KNOWN: whether the real-time mute is
measured from the first alert or from the record's `_time`, and whether a 24-hour mute installs
on a real-time rule.

**Severity decides what a mirrored alert can reach.** A mirror copying the vendor's severity
meets two floors. Informational output never reaches `alerts` (`references/run-history.md`), so an
Informational vendor alert is raised where nobody reads it. A Low issue joins no case, an open one
included (OBSERVED: `references/alert-field-mapping.md`, "Severity decides whether there is a case
to group into"), so a Low vendor alert is read but never grouped, and External Grouping does
nothing for it. The floor is read at CREATION, though: an issue lowered to Low after it has joined
a case stays in it (OBSERVED: the same page). So the choice is between four things, and it is the
owner's per pack:

- copy the vendor's severity, and lose the Informational alerts and the grouping of the Low ones;
- raise everything below Low to Low, so every alert is read, and the Low ones still never group;
- raise everything below Medium to Medium, so every alert can group, and the issue's severity no
  longer says what the vendor said;
- raise everything below Medium to Medium, then reset each to Low once its issue is in a case, so
  every alert can group and the severity reads Low again after grouping. An Informational alert
  ends at Low, because the write takes only Low to Critical. The reset is a playbook the pack
  ships; the operator adopts it and runs it as a short-interval Job they create.

The first mirror took the third at MicrosoftGraphSecurityAlerts 1.0.23 (installed 2026-10-27,
relayed by the pack-building session) and has since taken the fourth: at 1.0.28 (installed
2026-10-30, validated live 2026-10-31) its rules raise every alert at Medium unless the vendor
rates it High, so its Medium, Low, Informational and unrated alerts are all Medium, and a reset
playbook the pack ships, adopted and run by the operator as a Job every five minutes, lowers each
one the vendor rated below Medium to Low once it is in its case. In that run all 29 such issues
were reset 10 to 14 minutes after creation, and every one stayed in its case (OBSERVED, one tenant,
one run). The alert description keeps the vendor's own rating either way. That replaces the Low
floor the owner chose on 2026-10-23. The rule carries `severity: User Defined` and
`user_defined_severity: mirror_severity`, with:

    | alter mirror_severity = if(xdm.alert.severity = "High", "High", "Medium")

That expression is the first mirror's, not the general form. It keeps High alone because that
vendor rates nothing above High; the bands cortex-platform-xdm-author maps `xdm.alert.severity` to
run to Critical, and on a model that assigns it the expression demotes every Critical alert to
Medium. Read every value the pack's modelling rule assigns to `xdm.alert.severity`, not just the
spelling of one, and keep each level above Medium as it is. What the third choice costs (REASONED):
a Medium issue opens a case or joins one, so every vendor alert below High now does, and anything
ranking issues by severity -- a playbook, an Agentic Response prompt, a person working the queue --
reads Medium where the vendor said Low, Informational or nothing. The fourth choice limits that
reading to the minutes before the reset, at the price of a playbook the pack must ship, run and
keep working; the case the Medium issue opened or joined stays. The vendor's own rating survives
only in the text: after a reset the severity column reads Low, which is the vendor's word only for
a Low alert. Where the description substitutes the rating as a `$<column>`, an unrated alert
renders the word `NULL` there (`references/alert-text.md`). Whichever
floor a mirror takes, its provenance names the choice and the reason. No computed severity is
recorded here as installing under `REAL_TIME`: in "The open failure", above, it is ruled out only
as the sole cause.

**The reset restores the vendor's rating, so it is only as right as that rating.** Where the
vendor documents a detection's risk ABOVE the severity it sends, the reset restores an
under-rating: Microsoft documents a suspicious MFA approval as High risk, yet its alert arrives
at severity Low (the sent severity OBSERVED in the pack-building session's samples; the reading
REASONED from the vendor's documentation). So the fourth choice resets only the
detections whose sent rating the vendor's own documentation does not contradict, and the
provenance names which those are. The Job, and the selector that finds the issues to reset --
those whose user-allocated severity nobody has set -- are cortex-platform-playbook-author's. A
playbook is opt-in, and no playbook is the standing first choice: a mirror that stops at the third
choice is finished, not partial.

**Grouping.** Where the vendor groups its alerts under a parent incident of its own, a mirror passes
that parent id, read from the raw column, to the External Grouping artifact under the confirmed
keys `xdm_case_grouping_external_artifact_id` and `xdm_case_grouping_external_artifact_name`, both
null together when the id is absent: `references/alert-field-mapping.md`, "External Grouping: pass
the vendor's own parent id". The raw read has run only on `SCHEDULED` rules; under `REAL_TIME` it
is one more untested dimension. A mirror issue raised at Low joins no case whatever it maps, an
open one included (OBSERVED: the same page, "Severity decides whether there is a case to group
into"), so the artifact groups only what the mirror raises at Medium or above. An alert carries ONE
External Grouping pair (REASONED from the key shape: one id key, one value), so a mirror that
passes the vendor's parent id cannot also key per host: choose, and record the choice in the
rule's provenance. On a rule that is not a mirror the same artifact can carry a per-HOST key, for
a network rule whose host is only an address (the same page, "External Grouping is the per-host
key"; on this page, "A network rule with one threat far end groups by its internal host", above).

**Whether it RUNS.** Whether `correlations_auditing` records a real-time rule at all is NOT KNOWN
(`references/run-history.md`), so read a mirror's liveness some other way until it is.

## Comparison findings: the item of concern and the full set

A comparison finding counts many things and cares about a few of them. Ten accounts failed from
one address and one of them then signed in; a tool tried five accounts and got into one. An alert
that lists the ten and counts the one has told the analyst everything except the answer.

**Emit both, as two fields.** The FULL SET (every account tried) and the ITEM OF CONCERN (the
accounts that matter) are separate columns, each an array where it can hold several, named by
their ROLE in the finding: `accounts_attempted`, `accounts_of_concern`. Which XDM side the accounts
came from is the dataset's model's (`references/alert-field-mapping.md`, "Naming what a `comp`
emits"); "of concern" is not a side.

**Map the alert's user to the item of concern, and to the full set when there is none.**
`actor_effective_username` takes the accounts of concern where there are any. Where there are
none, it takes the full set, as a list: the finding is then about every account tried, and an
array fills the alert's user (OBSERVED by the pack-building session). How many alerts that is,
and why, is in the next section.

**Compute the item of concern at the grain that defines it.** Two grains, and only one of them
needs a second `comp`.

- An EVENT-grain predicate -- this sign-in succeeded, and came through the tool -- is a
  conditional column inside the one `comp`. `values()` and `count_distinct()` skip nulls, so the
  column holds only what the predicate selected:

  ```
  | alter got_in = if(xdm.event.outcome = "SUCCESS", xdm.source.user.username, null)
  | comp values(xdm.source.user.username) as accounts_attempted,
         values(got_in) as accounts_of_concern by <group>
  ```

- A PAIR-grain predicate -- this account FAILED from this address and THEN signed in from it --
  needs each account's own history, which a `comp` over the address has already aggregated away.
  The first `comp` is per (group, account), the second per group:

  ```
  | alter failed_time = if(xdm.event.outcome = "FAILED", _time, null),
          success_time = if(xdm.event.outcome = "SUCCESS", _time, null)
  | comp min(failed_time) as first_failure, max(success_time) as last_success
      by <group>, xdm.source.user.username
  | alter got_in = if(first_failure != null and last_success > first_failure,
                      xdm.source.user.username, null),
          tried = if(first_failure != null, xdm.source.user.username, null)
  | comp values(tried) as accounts_attempted, values(got_in) as accounts_of_concern,
         count_distinct(tried) as distinct_accounts by <group>
  ```

  Taking "any success from this address" in one stage instead names every account that address
  ever signs in to, which on a shared egress is most of them, and buries the one that matters.
  Both stages, the conditional columns and `values()` and `count_distinct()` over them ran in a
  correlation and opened in the editor without a marker (OBSERVED by the pack-building session).

The group the suppression key is judged against is the LAST `comp`'s `by` list, plus whatever is
computed after it.

**Keep the item of concern visible to suppression.** A key on the group alone -- the address --
mutes the takeover that arrives after the address has already alerted: the first run reports the
attempts with nothing of concern, and the account that gets in an hour later is a new finding
under the same key. Where the duration outlasts the search window it is never reported at all
(REASONED from how a key works; not yet watched happen). Put the item of concern in the key, as the next section's shape does, or a state derived from it.
Never key on a column that FALLS BACK to the full set when there is no item of concern: that
column changes with every newly attempted account and re-alerts on each run during the spray
(`INFO-CORR-VOLATILE-KEY`, `references/suppression.md`).

**Text for the reader is derived from the fields, never instead of them.** An alert name cannot
render an array, so build display text under a new name after the last `comp`, and keep the
fields as arrays (`references/alert-text.md`).

## Shape the alert for the automation that consumes it

A playbook, an agent or an analyst's filter reads an alert's FIELDS. Shape them for that reader.

- **One alert per entity OF CONCERN.** Where a finding has accounts of concern, each becomes its
  own alert carrying one account, so the alert's user always holds one value and an automation
  acting on it acts on exactly that account. The detection still runs at its own grain: apply the
  threshold at the address grain, then expand the accounts of concern into one row each. Several
  such alerts from one address grouped into one case through the mapped address (OBSERVED by the
  pack-building session).
- **ONE alert with the full set when there is no entity of concern.** Never expand the full set:
  a spray across a hundred accounts with no account taken over is one finding, and a hundred
  alerts about it is a flood that says the same thing a hundred times. That one alert's user
  carries the full set as a list.
- **Judge the shape across data volumes.** Two rules with identical code put one account in the
  alert's user or several, purely from how much data each saw. The shape above is what keeps that
  constant, and it is worth checking on data with an account of concern and on data without one.
- **The same field names across sibling rules.** Three rules in one pack that each detect a
  different way in should emit the same columns under the same names -- the account, the address
  as text, the decision -- so one playbook reads all three. Different names for the same role
  across siblings is a defect, not a style.
- **The decision as a BOOLEAN**, `account_signed_in`, not a count in prose. A playbook branches
  on a boolean; it cannot branch on a sentence. The description states what the decision came
  to, through a text column of its own, and never "where account_signed_in is true"
  (`references/alert-text.md`).
- **The address as TEXT** as well as in its XDM fields, one column built from both families
  that ignores empty strings: `source_ip = coalesce(if(to_string(xdm.source.ipv4) != "",
  to_string(xdm.source.ipv4), null), if(to_string(xdm.source.ipv6) != "",
  to_string(xdm.source.ipv6), null))`, because an IPv6 source leaves the IPv4 alert columns empty
  (OBSERVED by the pack-building session) and automation needs one column it can always read. The
  guard is for a model that pads an address with `""`; the unguarded
  `coalesce(to_string(...), to_string(...))` is the form the editor accepted first, and the
  guarded one has been installed and pre-flighted and accepted by the editor since
  (`references/alert-text.md`). Where the rule counts or lists addresses while grouped on the
  account, build that column BEFORE the `comp` and count it
  (`references/alert-field-mapping.md`, "Both address families").
- **The alert name names the entity**: "... from 192.0.2.10, account alice" rather than "...
  from one source".
- **Suppression follows the entity.** Once alerts are per account, the key carries the account,
  or the second account of concern from one address is muted by the first (REASONED; not yet
  watched happen).

A shape that does all of it, REASONED from the pieces above and not yet opened in the editor as
a whole -- the expansion of the accounts of concern is OBSERVED, the branch keeping one alert for
the full set is not:

```
| filter distinct_accounts >= <threshold>
| alter account_signed_in = if(array_length(accounts_of_concern) > 0, true, false)
| alter account_of_concern = if(account_signed_in = true, accounts_of_concern,
                                arraycreate("(none)"))
| arrayexpand account_of_concern
| alter alert_accounts = if(account_signed_in = true, arraycreate(account_of_concern),
                            accounts_attempted)
| alter text_accounts = arraystring(alert_accounts, ", "),
        source_ip = coalesce(if(to_string(xdm.source.ipv4) != "", to_string(xdm.source.ipv4), null),
                             if(to_string(xdm.source.ipv6) != "", to_string(xdm.source.ipv6), null))
```

with `actor_effective_username: alert_accounts`, `alert_name` substituting `$text_accounts` and
`$source_ip`, and suppression keyed on `xdm.source.ipv4`, `xdm.source.ipv6` and
`account_of_concern`. With an account of concern, each alert's user is that one account and its
key is (address, account). With none, the single row's user is the full list and its key is
(address, "(none)"), so a later takeover from the same address is a NEW key and alerts. Each
`alter` reads only what an earlier stage made.

## Detecting a NEW object in a snapshot dataset

An inventory has no creation event, so novelty has to be inferred by comparing successive
snapshots. The pattern that works, and it is worth copying verbatim:

```
| comp min(_time) as first_seen, max(_time) as last_seen, count() as snapshots_seen,
       values(<attribute>) as <attribute_values> by <object id>
| alter first_seen_age_ms = subtract(to_epoch(current_time(), "MILLIS"), to_epoch(first_seen, "MILLIS"))
| filter first_seen_age_ms < <threshold>
```

`<attribute_values>` is a plain name. In a `datamodel` query an `xdm.*` path there is refused by
the correlation editor, although the query runs (`ERR-CORR-XDM-WRITE`), and the column is an
array, so join it into a display column before an alert name substitutes it.

**Both operands are wrapped in `to_epoch(..., "MILLIS")` and that is not decoration.** Subtracting
the datetime values directly, `subtract(snapshot_at, created_at)`, does not error: **the query
HANGS** and never returns. Cortex stores date-like columns as epoch millis and they read back
looking like integers, so the bare form looks obviously safe and is the natural thing to write.
Convert both sides to a number first, every time. This is the same failure shape as the lookaround
trap cortex-platform-xdm-author documents, a regex lookahead or lookbehind that HANGS the
query: the caller sees a timeout, which reads like a crash in whatever
ran the query rather than like a rejected expression.

`first_seen` is the object's earliest appearance WITHIN the search window, so an object that has
existed for years reports the window start and ages out, while one that appeared an hour ago
reports an hour. Prefer this to counting snapshots: it survives a change to the poll interval,
where a count threshold silently breaks.

**The search window must be MUCH LONGER than the age threshold**, or an established object's
`first_seen` is pinned to the window start and trips the filter. A working set is a 24 hour window
with a 3 hour age threshold on a 60 minute poll, which leaves established objects reporting about
24 hours and new ones under 3.

**The first-run burst is unavoidable and must be stated, not engineered around.** On the first
collection every object is new, and NO single query can separate "the collector just started" from
"this object just appeared", because the data is identical. Expect one alert per existing object,
bounded by suppression, then silence. Either accept it as a one-off inventory report and say so
plainly in the handover, or hold the rule until the dataset has more history than the age
threshold. Do not disable the rule and leave it: **a disabled rule reads as coverage.**

The harm there is SELECTIVITY plus SILENCE, and it is worth separating them, because only one is
fixed by declaring the state. A rule sitting off among rules that are on is invisible as a
decision: nothing distinguishes it from one that was never finished. Declaring it, as the card's
law on a rule that ships disabled requires, removes the silence. It does NOT remove the burst,
which is only rescheduled to whichever day the rule is turned on, so the note has to say what to
expect then rather than implying the problem was solved by postponing it.

The same applies after any collection outage longer than the age threshold.

## A snapshot rule with no gate is a standing-condition report

On a snapshot dataset the same object returns on every collection. A rule with no `comp` and
nothing that turns state into an event -- a gate on the object's age, or a transition such as
`count_distinct(<state>) > 1` by object -- reports a STANDING CONDITION: the same object raises
again on the first run after each suppression lapse, for as long as the condition holds, so the
cadence is set by the suppression duration AND the schedule together. That is sometimes exactly
right, a reminder of a misconfiguration nobody has fixed, and sometimes a report an analyst
learns to ignore. Decide which, and say so.

The gate may live in the modelling rule instead: a value assigned only while `created_at` is
recent turns state into an event without the correlation showing it. Which values a model
assigns that way, and which datasets a snapshot collector writes, are facts about the pack's
files, so the caller supplies them; without them the linter says nothing. With them, a rule that
reads only snapshot datasets and has neither gate is noted (`INFO-CORR-STANDING-CONDITION`), and
the provenance field `Shape: POSTURE` declares the standing report as the intent and clears it.

## Detect the FOREIGN GRAMMAR, never the payload, and never "unusual"

When a field is an identifier and something arrives in it that is clearly an attack, there are
three ways to write the rule and only one of them survives.

**Matching the payload ages badly.** A rule keyed on a specific string catches the sample that was
published and nothing else. Encodings, homoglyphs and the next variant all miss, and worse, the
rule LOOKS like coverage of the class while covering one literal.

**Defining what a valid value looks like is unbounded and unshippable.** Account naming
conventions differ per estate, so any allowlist is either wrong somewhere or has to be tuned
everywhere, and it cannot ship in a public pack because it would encode one customer's
conventions.

**Defining what the field can NEVER contain is closed, universal and ships.** An account is an
identifier, so the detectable class is that it carries metacharacters belonging to a grammar other
than the authenticator's:

```
template delimiters   ${   #{   {{
markup                <    >    &#
shell                 $(   backtick   |   ;
traversal             ../
encoding markers      %XX  \x  and control characters including CR and LF
length                beyond any plausible identifier namespace
```

Nobody has to agree on what a valid account looks like, because this describes grammar rather than
an estate.

**The trap that makes this subtle: never match a bare metacharacter.** An Active Directory machine
account legitimately ends in a dollar, so `HOST$` is a real account. Require the PAIRED delimiter
`${`. A bare-character class quietly flags every machine account in the estate and presents as a
tuning problem rather than a design error, which is the expensive kind of wrong.

**Keep the list CLOSED.** The failure mode is a later widening to "values we have not seen
before", which converts a bounded grammar check into an unbounded anomaly rule with a
false-positive rate nobody can predict. A fixed list of foreign grammars stays defensible; a
novelty rule on the same field does not.

**Give it a known resting state and treat a RISE as the finding.** Where the population is
internet-reachable the resting state will not be zero, so measure what normal looks like. If the
rule fires more than rarely, the finding is not the payload at all, it is that the prompt is
reachable from wherever it is arriving from, which is a reachability problem rather than an attack
on any one device.

**A field that preserves attacker input is doing the right thing.** That preservation is what
makes detection possible at all, so do not sanitise it in the model. Do note that the field then
carries attacker-controlled text to every downstream consumer, which matters when the pack ships
publicly and those consumers are not yours.

## "It might be automation" is not a reason to exclude it

The reflex when a detection fires on a service account is to filter service accounts out, on the
grounds that a broken automation credential is not an attack. Resist it, and ask instead whether
the excluded case is genuinely uninteresting.

For a credential rule it usually is not. An automation account failing across thirty devices is
either compromised, being used to spray, or misconfigured in a way that will eventually lock it
out everywhere. All three want a human to look, so excluding by role removes real findings to buy
quiet. That the two are indistinguishable in the telemetry is not a defect in the rule; it is the
rule correctly reporting that something is wrong with an account that reaches the whole estate.

Handle the repeat with SUPPRESSION rather than a filter. A persistently broken account then
produces one alert a day instead of a flood, and that daily reminder is the right behaviour for
something nobody has fixed. A filter makes it silent forever, including on the day it turns into
the other thing.

Where an exclusion IS justified, exclude the specific known-good instance rather than the class:
one named backup destination, one enumerated jump host, one out-of-band access path. A rule that
excludes a class is guessing; a rule that excludes an enumerated member is stating a fact about
the estate that someone can check.

## A dataset the platform models: measure where each value lands

On a dataset the platform models natively there is no modelling rule in the pack to read, so the
card's "read the dataset's modelling rule" has nothing to open, and the model is the platform's to
change with a platform release. Measure instead: before writing a filter, count how often each
candidate field is filled and list its distinct values. A rule written against the obvious field
matches nothing.

The worked case is the platform's own model of Palo Alto Networks firewall logs, the
`panw_ngfw_*` datasets, as the pack-building session read it on a lab tenant on 2026-11-04 and
2026-11-05 (OBSERVED; true of that model on those dates):

- the threat signature name is in `xdm.alert.original_threat_name`, and `xdm.alert.name` is null;
- the firewall's action is in `xdm.observer.action`, and `xdm.event.outcome` is null;
- `xdm.alert.category` mixes upper- and lower-case values. An equality filter folds case
  (`references/thresholds-and-numbers.md`, "Case cannot discriminate"), so the mix bites what a
  rule displays and what `values()` lists rather than an `=`;
- the threat log's URL is in `xdm.network.http.url`, as host and path with no scheme, some of
  them led by an address rather than a name, and `xdm.target.url` is empty;
- traffic-log records are stamped at the session's END, which moves any sequence or window logic
  built on them;
- on the traffic dataset `xdm.source.is_internal_ip` is NULL for an IPv6 source, while it is
  always filled for IPv4, so a test on it drops every IPv6 record
  (`references/alert-field-mapping.md`, "Both address families");
- the stored URL category is the hyphenated `command-and-control`.

Kept apart, because it does not come from the platform's model: the firewall's credential checks
(`auth-success`, `auth-fail`) also serve VPN and portal users, and console checks arrive all the
time, so count administrator log-ons only from the session records `admin-login`, `admin-logout`
and `admin-session-timeout`. That reading is of a pack's own model of the firewall's system log,
a dataset the platform feeds and does not model.

The linter reads a `datamodel` read of a dataset the caller's map lacks as the platform's model:
the entity law judges the key by entity shape there, and what that model fills is not checked
(`references/suppression.md`, "The check").

## Epoch-ms integer columns ingest as typed DATE columns

`to_integer()` and `to_timestamp()` on one of these fail with "Expected
(string,boolean,number) but received date". Compare directly instead:

```
timestamp_diff(_time, <col>, "MILLISECOND")
```

The column must also be declared `"type": "datetime"` in the modelling rule's
`_schema.json`, which is the pack's file rather than the rule's text and therefore the
pack builder's concern rather than this bundle's. This pairs with the datetime-arithmetic hang
above: both are the same underlying fact, that the platform types these columns as dates
and then refuses to treat them as numbers.
