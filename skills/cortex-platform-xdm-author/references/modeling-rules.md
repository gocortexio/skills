<!--
SPDX-FileCopyrightText: GoCortexIO
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Data model rules (`[MODEL: dataset=..._raw]`)

The data model rule reads from a `_raw` dataset and writes XDM (eXtended Data Model) fields that downstream correlations, searches, and dashboards depend on. This is the only rule type this skill covers.

## Header

```
[MODEL: dataset=acme_firewall_raw]
```

- Unquoted dataset name. WARN-015 fires if you quote it.
- Dataset name must end in `_raw`.
- A parsing rule that feeds the dataset targets the same pack-owned name. The platform's native NGFW dataset names, `panw_ngfw_<type>_raw`, were refused as a parsing rule's `target_dataset`, and WARN-064 flags them; whether other platform-native names are refused is not established. Run `python3 scripts/lint_rule.py` on the pack's ParsingRules `.xif` as well, because the modelling-rule run does not read it, and nor does a release gate that lints only `ModelingRules`. See [install-blockers.md](install-blockers.md).
- No `vendor` or `product` keys in the header. Those are written as XDM fields inside the rule body (`xdm.observer.vendor`, `xdm.observer.product`).
- Vendor / product / dataset cannot be derived from the log body. Infer them from the product or API title and flag them as tenant-adjustable in the MAPPED header, naming the three exact touch-points a reviewer edits: `xdm.observer.vendor`, `xdm.observer.product`, and the `[MODEL: dataset=...]` header. Make the edit trivial -- the reviewer should not have to hunt for them.

## Stage order

```
[MODEL: dataset=acme_firewall_raw]
filter <null_guard_condition>
| alter
    <extract temporary fields from raw log>
| alter
    <derive composite fields, banded scores, etc.>
| alter
    <assign XDM fields using the extracted temps>
;
```

- First stage after the header is `filter` with NO leading pipe (WARN-017 fires on a leading pipe). All subsequent stages use a leading pipe.
- Use multiple `alter` stages: one for extraction, optionally one for derivation, one for XDM assignment. This respects idiom (xi) (no sibling references inside a single `alter` -- see [parser-idioms.md](parser-idioms.md)).
- Rule MUST end with a semicolon (ERR-009). The last assignment before the semicolon must NOT have a trailing comma (ERR-010), and no stage may carry an empty item: two commas with only whitespace or comments between them, a comma straight after the stage keyword, or one straight before the next `|` (WARN-060).
- A stray `,,` in the middle of an alter stage, a comma straight after the stage keyword, and a comma left before the next `|` when a stage's last assignment is deleted are all empty items, and WARN-060. It is a warning, not an error, because that the platform refuses an empty item is REASONED, not observed: no refusal of it, and no editor message for it, has been recorded. This bundle does not add a new error-severity check on an unobserved parser premise; ERR-013, still an error pending the owner's severity decision, is why. Delete the comma anyway: `scripts/verify_rule.py` refuses the rule, naming the line, rather than evaluate it as if the comma were not there, which is what it did until 2.18.1, so a rule carrying one printed the clean rule's map (reported by the pack-building session, 2026-11-11).
- Every stage has a body. A stage keyword followed directly by the next `|` or the `;`, with only comments between, was reported by the pack-building session to install without error and never be applied (ERR-035). Deleting a stage's last assignment means deleting its keyword too. See [install-blockers.md](install-blockers.md).
- The `filter` guards on `_raw_log != null` and nothing more -- not a tautology, and not a predicate that drops records (see "The leading filter is the null guard, and nothing else" in [pitfall-traps.md](pitfall-traps.md)).

## Extraction strategy decision tree

Use this to pick `json_extract_scalar` vs arrow vs `split` / `regextract`:

| Log shape | Use |
| --- | --- |
| `_raw_log` is valid JSON | `json_extract_scalar(_raw_log, "$.path")` |
| `_raw_log` is empty, top-level columns hold JSON strings | `json_extract_scalar(to_string(column_name), "$.path")` |
| `_raw_log` is empty, fields are direct top-level columns | Use column names directly (`senderIp`, `Subject`) |
| `_raw_log` contains syslog-wrapped positional data | `regextract()` to strip the syslog prefix, then `split()` + `arrayindex()` |
| Data is in label/value array pairs | `regextract()` with a pattern targeting the label/value structure |
| Top-level column holds a parsed JSON object (not a string) | Arrow operator: `column -> Path.Field` |

See [extraction-patterns.md](extraction-patterns.md) for the four canonical extraction patterns (A/B/C/D) with full vendor exemplars.

## XDM mapping priority

Assign in this order. Earlier categories first, since later ones often depend on them:

1. Observer identity: `xdm.observer.vendor` and `xdm.observer.product` (hardcoded strings).
2. Event classification: `xdm.event.type` -- a normalised category, decided PER RECORD rather than per feed. `xdm.event.type` is a free String, not a closed list: the values above are the common ones, and a source with its own vocabulary uses it. What the story checks require is a SUBSTRING match, so an authentication record needs a value containing `authentication` and a network record one containing `network` -- `"AUTH"` alone does not satisfy WARN-042, which is why the scaffolder emits `authentication` and `network` in full. See [record-classification.md](record-classification.md). Common values: `alert`, `network`, `authentication`, `email`, `file`, `process`, `endpoint_activity`, `audit`. Then `xdm.event.id`, `xdm.event.original_event_type`, `xdm.event.description`, `xdm.event.outcome`, and `xdm.event.operation` (`XDM_CONST.OPERATION_TYPE_*` -- e.g. `OPERATION_TYPE_AUTH_MFA` / `OPERATION_TYPE_AUTH_LOGIN` for AUTH events, `OPERATION_TYPE_AUDIT` for audit trails; omit only when no constant fits).
3. Source and target identities: IPs, hostnames, ports, users.
4. Domain-specific fields: `xdm.alert.`, `xdm.email.`, `xdm.network.`, `xdm.auth.`.
5. Intermediate fields: a hop the record NAMES that is not the device writing it -- an upstream proxy, a NAT translation address that is not the device's own interface. The device that wrote the record is the observer, never the intermediate (the observer law in [hard-rules.md](hard-rules.md)).

## Mandatory validation checklist

The bundled `scripts/lint_rule.py` covers all three families offline -- structural, schema-aware and dataflow -- so none of the list below needs reviewing by eye first. It reads the XDM schema and the `XDM_CONST` lists from the references and runs a reach and array-typing pass over the rule's temps. Run `python3 scripts/lint_rule.py --list-codes` for the current codes; the codes named below are the ones each item maps to.

- Every `tmp_temp` variable is consumed in an XDM assignment. An unused temp is a BLOCKING error on every dataset (ERR-019; see [parser-idioms.md](parser-idioms.md)).
- `xdm.observer.vendor` and `xdm.observer.product` are set (hardcoded strings).
- `xdm.event.type` is set to a normalised category string.
- `XDM_CONST` values are NOT quoted (WARN-014).
- Dataset name is NOT quoted in the `MODEL` header (WARN-015).
- No leading pipe before the first stage after the `MODEL` header (WARN-017).
- Numeric comparisons use numeric literals (`severity = 4` not `severity = "4"`).
- Array-type XDM fields use `arraycreate()` or another array-producing function (WARN-035).
- `to_string()` wraps any `arrayindex()` output before passing to `split()` or `regextract()`.
- No self-referencing XDM fields (`xdm.x = coalesce(xdm.x, tmp_y)` is INVALID, ERR-011).
- No chained arrow operators (`column -> field -> subfield` is INVALID; use `json_extract_scalar`).
- Rule ends with a semicolon (ERR-009). No trailing comma before the semicolon (ERR-010), and no empty item in any stage (WARN-060).
- Every stage has a body once comments are stripped (ERR-035).
- A null-guard `filter` is present as the first stage (and is NOT a tautology or a record-dropping predicate -- see "The leading filter is the null guard, and nothing else" in [pitfall-traps.md](pitfall-traps.md)).
- Every XDM field path exists in [xdm-schema.md](xdm-schema.md) (ERR-020), and none is a banned internal-only field (ERR-029).
- `_time` is NOT assigned in MODEL rules (WARN-018). Cortex sets it automatically; `_time` belongs to INGEST (parsing) rules.
- All [parser-idioms.md](parser-idioms.md) checks pass (ERR-012 through ERR-019, plus the (xi) / (xii) idioms).

## `_gc_raw` datasets

If the dataset name ends in `_gc_raw` (a GoCortex-specific raw dataset), extra constraints apply. See [compatibility-notes.md](compatibility-notes.md). Most importantly: `xdm.alert.mitre_techniques` and `xdm.session_context_id` are validator-flagged on `_gc_raw` and should not be set unless the vendor data explicitly justifies them.

## MAPPED-header comment block (mandatory)

Every model rule MUST be prefixed with a MAPPED-header comment block. See [../assets/modeling_header_template.xql](../assets/modeling_header_template.xql) for the template.

## A multi-block file is the normal shape, and it lints natively

A file carrying more than one `[MODEL:]` block is what a pack modelling several datasets looks
like, not an edge case. This linter once analysed such a file as ONE unit and broke in both
directions: ERR-019 was SUPPRESSED by a second block, so a block with an unused temp reported it
while the same block duplicated to a second dataset reported nothing -- a multi-block pack could
lint at zero errors while carrying a defect Cortex rejects. The duplicate-tags warning fired
falsely in the other direction, advising a merge of `xdm.event.tags` assignments that must stay
separate. `verify_rule.py` could not tokenise past the second block at all.

Fixed at 1.8.10. Each block is checked independently, every finding carries the dataset it
belongs to, line numbers stay relative to the whole file, and `verify_rule.py` takes
`--dataset <name>` to select one. The false duplicate-tags case became WARN-053 so it can be
filtered apart from the mandatory-set checks. Re-verified against the minimal repro: one block
reports one ERR-019, the same block duplicated reports two, one per labelled dataset.

So lint the SHIPPED file. Splitting blocks into temporary single-block files was a workaround for
the old behaviour and is now obsolete; anyone still writing it is working from a stale note.
