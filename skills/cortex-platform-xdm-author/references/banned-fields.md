<!--
SPDX-FileCopyrightText: GoCortexIO
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Banned XDM fields -- real paths a MODEL rule must never assign

A banned field is different from an invented one. An invented path (ERR-020)
does not exist anywhere in Cortex. A banned field is a GENUINE Cortex XDM path
that appears in vendor documentation, but belongs to an internal or non-event
data model, so a `[MODEL: ...]` rule that assigns it fails tenant validation
with:

```
<path> is not part of the selected data model
```

The path looks legitimate in every offline check that only asks "is this a
real field?", which is exactly why the ban list exists: these fields must be
rejected by name, with the reason recorded.

## Machine-readable registry

The authoritative list ships as [../assets/banned_fields.json](../assets/banned_fields.json).
Each entry carries:

- `path` -- the exact `xdm.*` path.
- `reason` -- why the field is off-limits (which data model owns it).
- `alternative` -- what to do instead.

The linter loads the registry and raises ERR-029 (error severity, blocks the
rule) on any assignment to a banned path. The linter and the bundle's
reference-integrity test enforce a new entry automatically from there. Keep
the table below in sync with the JSON (a bundle test asserts the two match).

THE REGISTRY IS MIRRORED. Spellbook, the content-pack tool published as
the Docker Hub image `gocortexio/spellbook:latest`, carries a copy of this
set as `UNMAPPABLE_XDM_FIELDS`. The full set is there from its release
1.25.9 (public prerelease `1.25.9-beta.2`); an earlier image carries only
`xdm.source.cloud.source_type` (from 1.23.0) or no copy at all. The two
copies are kept by hand and neither can see the other, so adding or retiring
an entry changes both: raise the same change on the spellbook project's
issue tracker, https://github.com/gocortexio/spellbook/issues, or spellbook
goes on checking the old set. `tests/test_banned_fields.py` pins the set
here at its current membership, so an edit to the registry cannot pass this
bundle's suite unnoticed.

## Current banned fields

| Path | Why | Instead |
| --- | --- | --- |
| `xdm.source.cloud.source_type` | Internal-only XCloud asset-inventory attribute: the asset type of a cloud asset (example values `t2.micro`, `t3.medium`, `gp2`, `gp3`). Not part of any event/log data model. | Map `xdm.source.cloud.provider` reliably; set `xdm.source.cloud.service` (CLOUD_SERVICE_TYPE) only on a confident known match; otherwise record the raw service name in the NOT MAPPED block, `xdm.event.type` or `xdm.event.description`. |
| `xdm.target.cloud.source_type` | Same XCloud asset attribute on the target entity. | Same as the source-side guidance, on the target fields. |
| `xdm.intermediate.cloud.source_type` | Same XCloud asset attribute on the intermediate entity. | Same as the source-side guidance, on the intermediate fields. |
| `xdm.target.user.group` | Listed upstream as a Boolean beside the `groups` array, but not in the data model a MODEL rule validates against. Refused by the tenant's data model rule editor (reported 2026-10-27); through a pack install it gave a 101704 naming nothing and about an hour of `Installing` (see [install-blockers.md](install-blockers.md)). No upstream modelling rule assigns it. | Put the group's NAME in `xdm.target.user.groups` (String array) when the record names one. A bare "the target is a group" flag has no event-model home: record it in the NOT MAPPED block, or in `xdm.event.description` if an analyst needs it. |

## Suspects, not banned

`xdm.source.user.group` and `xdm.intermediate.user.group` have the same shape as the banned
target field: a Boolean listed beside a `groups` String array. No upstream modelling rule
assigns any of the three (demisto/content at 0e5f21b0b6, read 2026-10-27), and the estate's only
assignment was the target field that was refused. That is REASONED suspicion, not evidence, so
neither is banned and both stay in [xdm-schema.md](xdm-schema.md) under the rule below. The
cheapest test is a one-line MODEL rule assigning the field, pasted into the console's data model
rule editor: it names a field outside the selected data model, where a pack install names
nothing.

## Accepted by the data model rule editor

Fields a MODEL rule assigned for the first time in the estate, and that the tenant's data model
rule editor then saved with no error, are recorded here so nobody re-tests them. OBSERVED on the
owner's tenant on 2026-10-27, by one paste of the corrected MicrosoftGraphSecurityAlerts
modelling rule (the rule that had assigned `xdm.target.user.group`, with that field removed):

- `xdm.logon.logon_guid`, a String;
- `xdm.source.application.name`, a String;
- `xdm.source.process.executable.directory`, a String;
- `xdm.source.user.identity_type`, set to `XDM_CONST.IDENTITY_TYPE_BUILTIN`;
- `xdm.source.user.user_type`, set to `XDM_CONST.USER_TYPE_SERVICE_ACCOUNT`;
- `xdm.target.file.directory`, a String;
- `xdm.target.user.groups`, an `arraycreate()` of the group's name.

A second complete modelling rule was saved by the editor with no error, and its pack then installed
cleanly (OBSERVED, 2026-11-01, reported by the pack-building session). It assigned five fields for
the first time in the estate:

- `xdm.auth.is_mfa_needed`, a Boolean from `if()` literals;
- `xdm.auth.mfa.method`, a String;
- `xdm.source.asn.as_number`, an integer through `to_integer()` (the schema types it Number);
- `xdm.source.asn.as_name`, a String;
- `xdm.source.identity.identifier`, a String.

A list, not a table: the table above is the registry's human view, and a test holds it to exactly
the banned paths.

Acceptance is evidence about one tenant's selected data model. It shows the field is in that data
model; it says nothing about whether a mapping into it is right.

## How a field earns a place here

1. A MODEL rule assigning the field fails tenant validation with "not part
   of the selected data model" (or equivalent), despite the path appearing in
   the upstream schema documentation.
2. The failure is confirmed against a real tenant, not inferred from a
   review alone.
3. The entry lands in `assets/banned_fields.json` with the reason and the
   alternative, and the row is added to the table above.

Only a MODEL rule's validation is evidence for a ban. The same words, or
similar ones, from any other validator -- a query editor, a different kind
of rule -- describe that validator and that query, not whether a MODEL rule
may assign the field, and they do not start step 1. A path that modelling
rules already assign, and that installs, is not a ban candidate however
another validator words a refusal.

The upstream schema documentation flattens several Cortex data models into
one field list, so more internal-only fields may surface over time. When one
does, add it to the registry -- do not re-add it to
[xdm-schema.md](xdm-schema.md), which lists only fields a MODEL rule may
legitimately assign.
