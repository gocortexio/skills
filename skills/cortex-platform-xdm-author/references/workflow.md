<!--
SPDX-FileCopyrightText: GoCortexIO
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Authoring workflow -- full detail

This expands on the workflow in [../SKILL.md](../SKILL.md). Use SKILL.md as the quick reference and this file when you need the rationale or worked detail.

## Step 1 -- Confirm sample present

Without sample log data you will hallucinate field names. The hard rule: if the user has NOT provided sample log data, request it before generating a rule.

Ask for the sample in whatever form the user has -- JSONL, JSON, syslog, CEF. Vendor / product / dataset name can be inferred from the log and confirmed.

If the sample is being pulled from a live dataset rather than handed over as a file, it must be STRATIFIED. A `limit N` pull is not a sample: it returns whichever records the engine reaches first, which is routinely a tiny unrepresentative minority, and a rule authored from it can look perfect on row count while modelling the wrong shape entirely. Identify the discriminator, count by it (`comp count() by <discriminator>`), then take a few records per group so every shape is represented.

Stratify by collection path too: count by `_vendor`, `_product` and `_collector_type` before anything else. One dataset can be reached by more than one vendor / product pair, and a sample from one collection path does not represent another. An HTTP collector was seen writing a native collector's dataset name under a different pair, with the JSON kept in `_raw_log` rather than in columns (OBSERVED, reported by the pack-building session on 2026-10-31), so one dataset held two shapes that need two extraction patterns.

Before modelling a dataset the pack did not create, and that no rule of this pack models yet, run `datamodel dataset = <ds>`: if it already returns rows, the platform models it, and a rule over it must not ship. Rows produced by this pack's own installed model do not count, so a later release of the same pack does not stop itself. The check is needed because nothing else makes it: a pack's MODEL rule was seen to install over a raw dataset that a platform integration feeds and does not model (reported 2026-11-05), so the install does not refuse such a rule, and `Type: RAW` does not tell a dataset the platform models from one it does not.

If a previous version of this rule exists, list the `xdm.*` fields it assigns before starting -- see Step 12.

## Step 2 -- Analyse the raw log structure

The bundled profiler does this step deterministically. Run:

```sh
python3 scripts/profile_log.py "<path/to/sample>"
```

The script auto-detects the format (JSON, JSONL, CEF, LEEF 1.0 and 2.0, syslog 5424, syslog 3164, key=value delimited by a space, comma or semicolon, `key: value;`, and comma-, tab- or semicolon-separated columns with or without a header row), walks every record into leaf paths (with `[]` markers for arrays and named-key entries for `{name, value}` header-pair arrays), infers each field's type, computes a per-field null/absence rate across the sample, and lists each object-array's discriminator key (so a `transactions[]` with a `phase` of request vs response is flagged before mapping starts). Each discovered field carries the top ranked XDM candidate suggestions from the shipped anchor index.

Output is JSON on stdout by default; pass `--format text` for a human-readable table. See the worksheet shape in the script's docstring.

The worksheet also carries a `recommended_pattern` block, which maps the detected format and the object-array discriminators onto the extraction decision tree in Step 4. Treat it as the profiler's proposal: confirm it against [extraction-patterns.md](extraction-patterns.md) rather than accepting it unread.

If `profile_log.py` cannot be run (no Python on the host, or the bundle has been installed into a sandbox without script execution), fall back to manual inspection. Examine the sample and identify:

- Format: JSON, syslog-wrapped positional, delimited columns (comma, tab or semicolon), key-value pairs and their delimiter, or other.
- Top-level columns: fields already parsed by the XSIAM ingest pipeline.
- Nested fields: data inside JSON strings or `_raw_log`.
- `_raw_log` availability: some datasets have an empty `_raw_log` column. The parser extracts fields into top-level columns instead.
- Data types: strings vs numbers vs timestamps vs IPs.
- Event-type discrimination: does a single field split logs into different subtypes?

## Step 3 -- Gather the source reference (optional, skippable)

A sample shows the shape of a log, not the meaning of its fields. Once you
know `detected_format`, ask the user once for the matching reference and
proceed either way:

- JSON / JSONL -> the OpenAPI / JSON Schema spec or API field docs. This is
  the highest-value artefact: it gives field descriptions, authoritative
  datatypes (array vs scalar), enum values (for `XDM_CONST` mapping) and
  which fields carry the identity / auth story. A cryptic JSON key is a
  guess without it. An OData (CSDL) schema, as Microsoft Graph publishes,
  needs two cautions (OBSERVED on one pack, reported 2026-10-31): a
  closure that lists only a type's OWN properties misses the ones it
  inherits, such as `id` from the base entity type; and Graph returns its
  newer enum members only to a caller that sends
  `Prefer: include-unknown-enum-members`, so a collector that does not
  stores `unknownFutureValue` there, and the value has to be derived from
  another field.
- syslog / positional -> the vendor message / mnemonic reference (decodes
  `%FAC-SEV-MNEMONIC`, positional fields, severity), and confirm whether
  the source can arrive relay-prepended (see [syslog-envelope.md](syslog-envelope.md)).
- CEF / LEEF -> the vendor's extension dictionary. CSV / TSV -> the column
  dictionary.

Given a link, fetch and mine it; given pasted text or a file, read it. If
none is available, proceed with the sample alone -- never block. Record the
basis in the provenance block: `GOCORTEX_SKILLS_SOURCE_BASIS = "spec-backed"`
when a reference informed the mapping, `"sample-only"` otherwise. A
sample-only rule is lower-confidence and worth closer review.

## Step 4 -- Choose the extraction strategy

Decision tree:

```
_raw_log contains valid JSON                          -> Pattern A
_raw_log empty, top-level columns are JSON strings    -> Pattern A (wrap with to_string)
_raw_log empty, fields are direct top-level columns   -> Pattern D
_raw_log contains syslog-wrapped positional data      -> Pattern B
data is in label / value array pairs                  -> Pattern C
```

The tree assumes one shape per dataset; the collection-path count in Step 1 says whether that holds. Full pattern definitions and worked examples in [extraction-patterns.md](extraction-patterns.md). Critical: `json_extract_scalar` on a null `_raw_log` returns null for EVERY field. If `_raw_log` is null, use Pattern D.

For a syslog source (`_raw_log` opens with a `<NNN>` priority token, `detected_format` of `syslog-3164` or `syslog-5424`), insert Stage 0 before the payload parse: capture the host with the PRI-anchored RFC 3164 + 5424 coalesce, decode the priority into facility / severity, and seed `xdm.observer.name`, `xdm.event.log_level`, and `xdm.alert.severity` from it as a fallback. The idiom is identical for every syslog vendor -- see [syslog-envelope.md](syslog-envelope.md). Then apply Pattern B to the payload body.

## Step 5 -- Look up XDM targets via the field-anchor index

For each distinct vendor field name, query the shipped field-anchor index:

```sh
python3 scripts/lookup_anchor.py "<vendor_field_name>"
```

Returns a ranked list of `{xdm_path, frequency, exampleVendors[]}`. Treat the frequencies as confidence:

| Frequency | Treatment |
| --- | --- |
| `>= 10` | Strong -- use without further question |
| `3 - 9` | Default -- use unless the user's schema reference contradicts |
| `1 - 2` | Candidate only -- surface to user, do not auto-apply |
| `0` (no match) | No anchor PRECEDENT -- check the schema before declaring no XDM home |

A `0` result is NOT proof the field has no XDM home. The anchor index records what past rules happened to map; the schema is [xdm-schema.md](xdm-schema.md). Before documenting a field in the NOT MAPPED block, grep xdm-schema.md for the concept (`auth`, `mfa`, `host`, `process`, ...) and only declare no home when the schema genuinely lacks a field. Example: `mfa_method` historically returned `0` anchors, yet `xdm.auth.mfa.method` exists in the schema -- burying it in the description on the strength of the `0` was a mis-mapping.

Whether a field has an XDM home is half the question. Before leaving any field unmapped -- listed in the NOT MAPPED block or not, because a field nobody lists is unmapped too -- ask whether a detection spanning sources would need it, since afterwards only a query that names this dataset can read it. See "What a NOT MAPPED field costs" under Step 13.

The script normalises case, whitespace, `.` and `-` punctuation. `Src.IP`, `src-ip`, `tmp_src_ip` all resolve to `src_ip`. If a query returns nothing, try stripping suffixes or prefixes (`srcAddress` -> `src_addr`, drop a leading `client_` or `service_`, drop a trailing `_id` or `tmp_name`).

If `lookup_anchor.py` cannot be run (no Python on the host, or the bundle has been installed into a sandbox without script execution), fall back to grepping `assets/field_anchors.json` directly:

```sh
grep -i '"<vendor_field_name>"' assets/field_anchors.json
```

The JSON is human-readable; each anchor block lists every synonym that has historically mapped to that XDM target along with the per-synonym count. Pick the target whose synonym-count for your input field is highest, breaking ties with the anchor's total frequency.

## Step 6 -- Map source fields to XDM

Assign in this priority order:

1. Observer: `xdm.observer.vendor` and `xdm.observer.product` (hardcoded strings).
2. Event classification: `xdm.event.type` -- normalised category: `"ALERT"`, `"NETWORK"`, `"authentication"`, `"EMAIL"`, `"FILE"`, `"PROCESS"`, `"ENDPOINT_ACTIVITY"`, `"AUDIT"`. Then `xdm.event.id`, `xdm.event.original_event_type`, `xdm.event.description`, `xdm.event.outcome`, and `xdm.event.operation` (`XDM_CONST.OPERATION_TYPE_*` -- e.g. `OPERATION_TYPE_AUTH_MFA` / `OPERATION_TYPE_AUTH_LOGIN` for authentication events, `OPERATION_TYPE_AUDIT` for audit trails; omit only when no constant fits). For login / logon / sign-in / MFA / SSO events, `xdm.event.type` must resolve to a value that contains `authentication` (not `"AUTH"`); this is the discriminator the authentication story keys on.
3. Source and target identities: IPs, hostnames, ports, users.
4. Domain-specific: `xdm.alert.`, `xdm.email.`, `xdm.network.*`, `xdm.auth.*`.
5. Intermediate fields: a hop the record NAMES that is not the device writing it -- an upstream proxy, a NAT translation address that is not the device's own interface. The device that wrote the record is the observer, never the intermediate (the observer law in [hard-rules.md](hard-rules.md)).

Apply transformation patterns from [transformation-patterns.md](transformation-patterns.md):

- Numeric coercion -- wrap strings in `to_number()`; wrap integer fields in `to_integer(to_number(...))`.
- Companion field pairs -- map both halves when you map one.
- Array wrapping -- array-typed XDM fields need `arraycreate()` with null guard.
- Banded scoring -- vendor field names containing `"score"` or numeric severity scales (0-100, 0-10, 1-5) MUST use banded thresholds.
- Categorical enum routing -- vendor `categories[]` arrays MUST first attempt `xdm.alert.category` via THREAT_CATEGORY constants before falling back to `xdm.alert.subcategory`.
- One-sided actor mirroring -- when the vendor delivers ONE actor and no counterparty, mirror into BOTH `xdm.source.` and `xdm.target.`, unless that actor is the device or sensor that wrote the record, which is never mirrored (the observer law in [hard-rules.md](hard-rules.md)).
- Virtualization mapping -- when the record is an administrative action on a thing: a command run on a device, an operation on a VM, an API call against a resource. Recommended rather than mandatory, and mirrored from values the rule already derives, so it costs no new extraction. See [virtualization-mapping.md](virtualization-mapping.md).
- Authentication mandatory mapping -- when `scripts/profile_log.py` flags the sample as an authentication event (or the rule sets the `EVENT_TAG_AUTHENTICATION` tag / an `OPERATION_TYPE_AUTH_*` operation), map the full mandatory 15-field set from [authentication-mapping.md](authentication-mapping.md). The story is only created when every mandatory field is mapped; the linter raises advisory WARN-042 (warning only, exit code stays 0) for each one left unmapped.
- XTI tier -- whatever the story, every party address, domain name or hash the record carries reaches one of the fifteen fields Extended Threat Intelligence matches, never padded and never from the device that wrote the record; the profiler's `xti` block lists them with the field each belongs in, and advisory WARN-063 flags an address left only in a host address array, a process-create image hash left only on the source, or a requested web host left in `xdm.network.http.domain` or a URL with no `xdm.target.host.fqdn`. See [xti-mapping.md](xti-mapping.md).
- Network mandatory mapping -- when the profiler flags a network / traffic event (or the rule sets the `EVENT_TAG_NETWORK` tag / a `network` event type), map the full mandatory 17-field set from [network-mapping.md](network-mapping.md), padding absent values with the type-valid placeholders. Advisory WARN-043 flags each one left unmapped. The two detections are independent: a dual event (a VPN login) takes both sets, with the union of the story tags in ONE `xdm.event.tags = arraycreate(...)`.

## Step 7 -- Write the rule

Structure with clear stages:

```
[MODEL: dataset=<vendor>_<product>_raw]
filter <null_guard_condition>
| alter
    <Stage 1: extract intermediary (tmp_temp) fields from the raw log>
| alter
    <Stage 2 (optional): derive composite fields, banded scores, actor projections>
| alter
    <Stage 3: assign XDM fields using the intermediaries>
;
```

Use the template at [../assets/modeling_header_template.xql](../assets/modeling_header_template.xql) for the MAPPED-header comment block.

Stage discipline (parser idiom (xi)): Cortex evaluates all targets in one `alter` in parallel. A target cannot reference a sibling temp defined in the same stage -- split into multiple alter stages so later stages reference only prior-stage temps.

## Step 8 -- Lint

```sh
python3 scripts/lint_rule.py <rule.xql>
```

The bundled linter runs its whole registry in one pass -- structural, schema-aware and dataflow checks alike -- and exits non-zero when any finding is error severity. `python3 scripts/lint_rule.py --list-codes` prints the authoritative set; do not restate it here. Output is a JSON array of `{rule_id, severity, line, message, recommendation}`.

This replaces the mental pre-flight checklist with deterministic checking. The checklist is preserved in [modeling-rules.md](modeling-rules.md) as a manual fallback if the linter cannot run.

## Step 9 -- Fix earliest-first

INFO-012. When the linter reports multiple violations, the EARLIEST is almost always the root cause; the rest are cascade noise from the parser losing position. Fix the first defect, re-lint. Most common cascade roots (priority order):

1. ERR-012 -- infix arithmetic in `alter`
2. ERR-017 -- `arraymap` struct passthrough
3. ERR-018 -- missing `-> []` cast on a JSON-string column
4. ERR-013 -- compound null-guard predicate inside `if()`
5. ERR-014 -- bareword `true` / `false` on a string column

## Step 10 -- Re-lint until clean

Re-run the linter after each fix. Exit 0 with no error-severity finding is the gate; warnings and info never change the exit code, but read them before accepting them.

## Step 11 -- For a syslog source, prove both arrival forms

Static lint cannot establish prepend-robustness, so run:

```sh
python3 scripts/verify_rule.py <rule.xql> <sample> --prepend-check --dataset <dataset>
```

It evaluates every record as supplied and behind an RFC 3164 (BSD) relay header, and exits 1 naming any field whose value differs, or when no record is modelled -- every one dropped by the filter or carrying the `GOCORTEX_UNMODELLED` sentinel -- direct or behind that header, because equal output then proves nothing. That BSD comparison is MANDATORY, as in 2.18.0. It also evaluates every record behind an RFC 5424 relay header and reports that comparison under the `prepend_check_advisory` key, ADVISORY in 2.18.1: it never changes the exit code, because Stage 0 as this release writes it, 2.18.0's design with the `Z?` fix, reads the host of a Z- or offset-stamped RFC 5424 relay, and on an RFC 5424 origin its priority, so every rule built on it differs there, and so does every field the rule derives from that host or priority; an anchored Stage 0 redesign is deferred to 2.18.2, pending a tenant probe. Read an advisory difference in a field the rule does not derive from Stage 0 as you would a mandatory one. A field null in every form still passes; `--coverage` reports it. Name `--dataset` for a multi-block rule file: without it a block the sample is not for is noted rather than failed, and the run exits 1 when no block models any record. The mandatory findings sit under the `prepend_check` key of the JSON result, so a caller looking for `differences` or `mismatches` gets an empty list that reads as a false pass. A difference means an extraction is anchored on position rather than on the payload's own token; fix the anchor, do not special-case the second form.

This step is mandatory, not optional: a rule that only models the arrival form the sample happened to show is incomplete even when it lints clean. See [syslog-envelope.md](syslog-envelope.md).

## Step 12 -- If this rule REPLACES an existing one, diff the emitted field set

Enumerate the `xdm.*` fields the previous version assigned and set-subtract the new version's. Anything dropped is a potential break in downstream content, because correlations and dashboards bind to FIELDS, not to datasets. A rewrite that stops emitting a field a correlation reads makes that correlation structurally incapable of firing -- not short of data, unable to match -- and nothing detects it: the rule lints clean, the dataset name is unchanged and row parity is perfect.

Mechanical enough to run by hand:

```sh
grep -oE "xdm\.[a-z0-9_.]+" old.xql | sort -u > old.fields
grep -oE "xdm\.[a-z0-9_.]+" new.xql | sort -u > new.fields
comm -23 old.fields new.fields   # fields the new rule no longer emits
```

Either keep the dropped field or update the content that reads it; never drop one silently.

The field set is half the check. A change must not move the VALUES of any field shipped content reads either: a rule's filter, a reason string its alert lists, a count by value. A changed value breaks such content as surely as a dropped field, and the field-set diff does not see it. The pack-building session reverted a change that normalised one failure-reason string because it would have changed the reasons a correlation's alerts listed (OBSERVED, 2026-11-05). So run `scripts/verify_rule.py` with the old rule and with the new one over the same samples, diff each record's values for the fields shipped content reads, and then compare the tenant's totals per value before and after the release.

## Step 13 -- Emit final output

Every rule MUST be prefixed with a MAPPED-header comment block:

- Vendor / product / dataset identification
- One-paragraph description of what the rule does
- Alert / Event Field Mapping -- each source field on the left, target on the right, separated by ` -> `; one mapping per line; grouped with sub-comments where useful
- NOT MAPPED sub-block -- every notable source field or XDM target you deliberately did not map, with a short reason (e.g. "no XDM_CONST exists", "tenant is implicit", "Cortex sets `_time` automatically")
- SPDX licence: `SPDX-License-Identifier: AGPL-3.0-or-later`

See the template at [../assets/modeling_header_template.xql](../assets/modeling_header_template.xql).

### What a NOT MAPPED field costs

A field left out of the data model is not lost. It stays a column of the raw dataset, and the vendor documents three routes to it, each of which names that dataset:

- A raw query, `dataset = <ds>`, reads it by its bare name.
- A data model query scoped to the dataset, `datamodel dataset = <ds>`, reads it by its dataset-qualified name, `<ds>.<column>`, at any stage. The REVIEW UNMODELLED query in every rule header reads `<ds>._raw_log` this way.
- A data model query over any scope can `join` a raw query over the dataset and read the column through the join alias.

What the field loses is everything written over XDM names alone, because such a query has no way to ask for the column. A detection spanning sources reaches it only by naming this dataset, through a join, and what it reads then carries this source's own name, type and values rather than an XDM field's meaning across vendors. Content that reads only `xdm.*` fields never sees it, and neither does anything the platform fills from XDM paths on its own.

So NOT MAPPED is a detection decision as well as a schema one, taken by whoever writes the rule, usually before any detection exists. The question is asked at Step 5, before a field is left unmapped, listed or not: would a detection spanning sources need it? If one would, map it, or a marker derived from it, into an XDM field. If none would, NOT MAPPED with a one-line reason is right; when a detection over this dataset alone is expected to read the column, say so in the reason and name the route.

Evidence status. The qualified read and the join are documented by the vendor. The pack-building session reports a correlation that reads a boolean column as `<ds>.<column>` in an `alter` stage, and that pre-flighted, installed and opened in the correlation editor without a marker. It has not reported that column returning populated values on a scheduled run, and it has separately recorded a data model query that hung after selecting a raw column no modelling rule covers. So the read is known to be accepted, not known to return. The vendor documents the qualified name under a scope of several datasets or a wildcard without restriction, but it has not been observed there; do not depend on it in that scope.

Step 12 covers the other way a field leaves the data model: a rewrite that stops emitting it.
