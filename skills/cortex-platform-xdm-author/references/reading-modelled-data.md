<!--
SPDX-FileCopyrightText: GoCortexIO
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Reading a dataset this bundle modelled

This page is for a READER of a modelled dataset -- whoever writes a
correlation, a dashboard, an analytic or a playbook query over it -- rather
than for the author of the rule. It is an INDEX. Every fact a reader needs
already lives on the page that decides it, and this page says where, so it
cannot drift from that page. Where a fact matters to a reader in a way its
home page does not spell out, the consequence is stated here in a line or
two and the fact itself is not repeated.

## The rule is the ground truth, not this page

What a given dataset holds was decided by the modelling rule that wrote it,
at the version of this bundle that rule was written against. The pages
below describe the CURRENT version. A dataset modelled by an earlier version,
or by a rule that departed from the guidance, can differ, and where the rule
and this page disagree the rule is right about its dataset.

So read the rule first: its `GOCORTEX_SKILLS_SKILL_VERSION` provenance line
says which version wrote it, its MAPPED header says what each field is
assigned from, and its NOT MAPPED block says what was left out and why. To
ask whether this bundle changed a field's meaning between that version and
now, run `python3 scripts/field_impact.py --field <xdm.path> --from <that
version> --to <current>`. The registry behind it is
`assets/field_impact.json`, a per-version record that every release must
fill in.

## Index

| A reader asks | Where the answer lives | Look for |
| --- | --- | --- |
| Does this path exist, what type is its column, is it an array? | [xdm-schema.md](xdm-schema.md) | "with `(Array)` suffix for array types" |
| Is it a closed list, and which members exist? | [xdm-const.md](xdm-const.md) | "Every constant group below is a CLOSED LIST" |
| Which values can an optional authentication field hold? | [authentication-mapping.md](authentication-mapping.md) | "Closed lists on optional fields" |
| What fills an authentication field when the vendor sent nothing? | [authentication-mapping.md](authentication-mapping.md) | "Mandatory fields (all 15 must be mapped)" |
| What fills a network field when the vendor sent nothing? | [network-mapping.md](network-mapping.md) | "Placeholder policy for the mandatory set" |
| Which fields are never padded? | [authentication-mapping.md](authentication-mapping.md) | "Pad only where the placeholder is semantically EMPTY" |
| Which process is the actor and which is acted upon? | [process-mapping.md](process-mapping.md) | "Actor vs target" |
| Which fields does Extended Threat Intelligence match, and what reaches them? | [xti-mapping.md](xti-mapping.md) | "Mandatory fields (each required where the record carries its value)" |
| When is one entity written on both sides? | [transformation-patterns.md](transformation-patterns.md) | "One-sided source/target mirroring (single-actor detections)" |
| What does an unclassified record look like? | [record-classification.md](record-classification.md) | "The catch-all: keep the datamodel row count honest" |
| Does `identity.*` carry the same value as `user.*`? | [house-conventions.md](house-conventions.md) | "The identity mirror beside user.* (append, never replace)" |
| What does the target resource name mean on an authentication event? | [house-conventions.md](house-conventions.md) | "xdm.target.resource.name on authentication events" |
| What does `xdm.auth.service` hold? | [authentication-mapping.md](authentication-mapping.md) | "Deriving xdm.auth.service" |
| Is a dataset stitched into the authentication story, and where are its story records? | [authentication-mapping.md](authentication-mapping.md) | "Required is not shown to be sufficient" |
| Whose text is in a field built for matching? | [transformation-patterns.md](transformation-patterns.md) | "Only the party a detection is about may produce its match" |
| Where did a column the rule did not model go, and what can still read it? | [workflow.md](workflow.md) | "What a NOT MAPPED field costs" |
| Which real paths will a MODEL rule never populate? | [banned-fields.md](banned-fields.md) | "Current banned fields" |

## What a reader trips on

A placeholder is not a value. The network and authentication stories have
a rule pad a mandatory field the vendor did not fill, so that the story's
mandatory status is met. Which fields are padded, with what, and which are
never padded is decided on the story pages, not here: the network row of
the Index above ("Placeholder policy for the mandatory set") and the
authentication row ("Pad only where the placeholder is semantically
EMPTY"). On a network record that includes the absent IP family, padded
with an empty string ([network-mapping.md](network-mapping.md)). Padding
is a story practice, which upstream Palo Alto content follows in its own
modelling rules too. It is not a schema rule, and it is not registered in
[house-conventions.md](house-conventions.md). Where a rule did pad a field:

- a null test does not mean present, because `x != null` is true of every
  pad;
- `coalesce(a, b)` returns a pad held in `a` and never reaches `b`, so a
  combination that must skip an empty-string pad tests each argument for
  it first, `if(to_string(a) != "", to_string(a), null)`;
- a distinct count counts the pad as one more value.

Whether an empty string assigned to an `IPv4`-typed column reads back as
`""` or as null has not been measured by this bundle. A reader that depends
on the answer measures it on its own tenant, and reads the rule to see
whether the field can hold a pad at all.

A target process hash can be the source process's. From 2.19.0, on a
process-create record whose subject is the new process (Sysmon 1, say), the
new process is on the source side and its image hash is written to BOTH
`xdm.source.process.executable.*` and `xdm.target.process.executable.*`,
because Extended Threat Intelligence reads process hashes on the target only
([xti-mapping.md](xti-mapping.md)). A reader counting distinct target process
hashes as processes acted upon counts the created process too. From the same
release a rule following this bundle writes hex hashes in lower case and DNS
names and FQDNs without a trailing root dot, so a value from an earlier rule
can differ from a later one by case or by that dot alone.

A target can be a copy of the source. Where a vendor delivers one actor and
no counterparty, this bundle writes that actor into BOTH the source and the
target fields, so a one-sided record is visible from either side. On such a
dataset `xdm.target.user.username` can be the same account as
`xdm.source.user.username`, and a reader that counts target users as the
parties acted upon counts the actor twice. The rule's MAPPED header says
whether it mirrors.

The device that wrote the record is not a party. From 2.19.0 the fields
Extended Threat Intelligence matches -- the source, target and intermediate
addresses and host FQDNs, the DNS question, the target file and process
hashes -- never carry it: the device is in `xdm.observer.name` or
`xdm.observer.unique_identifier`, and on a login INTO it, in
`xdm.target.resource.name` with `xdm.target.ipv4` empty. A client-less
authentication record now leaves `xdm.source.ipv4` null rather than holding
the device. A rule built before 2.19.0 may still put the device's address in
`xdm.target.ipv4` and `xdm.target.host.ipv4_addresses` on every record, the
retired syslog-envelope workaround; read its `GOCORTEX_SKILLS_SKILL_VERSION`
and its MAPPED header before counting targets (the observer law in
[hard-rules.md](hard-rules.md)).

An aggregate keeps the side its argument had. Every value collected from
`xdm.source.user.username` is a source user, whatever the reader goes on to
decide about it. Which account an alert is ABOUT is not an XDM role; it is the reader's
judgement, and it belongs in the reader's own column.

A value can be built by the rule. An unclassified record carries the
sentinel `GOCORTEX_UNMODELLED` in `xdm.event.original_event_type`, and an
authentication record whose account arrived bare carries a synthetic UPN
ending `@localhost`. Neither was sent by the vendor.

A value can be written by the platform. Where a rule leaves
`xdm.source.user.identity_type` null, the platform shows `"unknown"` there
(OBSERVED on one pack's live dataset, reported 2026-10-31). The rule did
not write it, so the rule text does not predict it, and a comparison of
the live dataset against an offline evaluation of the same rule differs on
that field by design. Whether the platform pads other fields the same way
is not established. One further case is an open question, not a fact: on a
few records where a mailbox was the actor, the live dataset showed a value
in `xdm.target.user.upn` where the rule's expression yields null.

A join across two modelled datasets compares two RULES' decisions. What an
xdm field holds is decided per rule, so the same field can carry different
things in two datasets, and a join on it matches nothing, or the wrong
rows, with no error. Two public Entra ID modelling routes, for example,
agree on `xdm.session_context_id` (both write `correlationId`) and differ
on `xdm.event.id`: one takes `originalRequestId` first, the other
`coalesce(id, originalRequestId)`. An alert model can put the alert's own
session id in `xdm.session_context_id`, which no sign-in model's
correlation id will equal. Read both rules before joining on an xdm key,
and join on the raw columns where they disagree.

The schema gives the column type. `xdm.source.ipv4` is typed `IPv4` and
`xdm.source.ipv6` is typed `IPv6`, two distinct types. The story tables
call the same fields `string`; this bundle reads that as the type of the
value a rule assigns, not of the column, which is REASONED and not settled
by any tenant reading here.

## Not here

Whether a consumer's validator accepts a query that reads these fields is
not this bundle's question: its validator knowledge is for MODEL rules.
Correlation acceptance, including which constructs the correlation editor
refuses, belongs to cortex-platform-correlation-author, and proving a rule
on a tenant belongs to whoever builds and installs the pack. A refusal from another
validator is not evidence about a MODEL rule; see the note on evidence in
[banned-fields.md](banned-fields.md).
