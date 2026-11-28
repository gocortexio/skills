<!--
SPDX-FileCopyrightText: GoCortexIO
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Worked examples -- index

Sixteen walkthroughs, covering every extraction pattern and each mapping story. Each walks a log source through to a `[MODEL: dataset=..._raw]` rule, and every rule lints with no error-severity finding (`tests/test_lint_rule.py` lints them all). Load only the walkthrough whose pattern matches the log in front of you.

Walkthrough 02 prints the structural skeleton of its rule and lists what the complete rule adds; every other walkthrough prints its rule whole. The vendor name in each header is real because the rules target real log formats; you would use the same `xdm.observer.vendor` string when authoring against those products. Every log sample the walkthroughs carry is synthesised with fake addresses (`acme.local`, `10.0.0.1`, `alice@example.com`) so no real customer data is reproduced.

## Walkthroughs

| # | File | Vendor / dataset | Pattern | Notes |
| --- | --- | --- | --- | --- |
| 1 | [01-cisco-wsa-pattern-b.md](worked-examples/01-cisco-wsa-pattern-b.md) | Cisco WSA / `cisco_websecurityappliance_raw` | B (syslog-wrapped positional) | About 150 lines besides the HTTP status chain. Positional splitting of a syslog-wrapped body; a forward proxy's requested host and destination address where XTI reads them (Recipe 16). Its header capture and network set still draw WARN-040 and WARN-043, so it is not a template for those. |
| 2 | [02-aws-guardduty-nested-json.md](worked-examples/02-aws-guardduty-nested-json.md) | AWS GuardDuty / `amazon_aws_guardduty_raw` | D (nested JSON, cloud-native) | PascalCase/camelCase duals, directional-IP resolution, closed-list `XDM_CONST` mapping. Mid-length (~385 LOC). |
| 3 | [03-extrahop-revealx-pattern-d-prime.md](worked-examples/03-extrahop-revealx-pattern-d-prime.md) | ExtraHop RevealX / `extrahop_revealx_raw` | D' (role-filtered array of objects) | Hardest pattern: `participants[]` projected per-scalar, banded scoring, MITRE constant mapping, `-> []` JSON-string cast. |
| 4 | [04-trend-micro-vision-one-pattern-d.md](worked-examples/04-trend-micro-vision-one-pattern-d.md) | Trend Micro Vision One / `trendmicro_visionone_raw` | D (arrow operator on pre-parsed top-level columns; `_raw_log` is null) | `processChainInfo[0]` JSON re-extraction, `filters[]` projection, self-sufficient derivation of `tmp_source` / `tmp_severity_band` from raw. |
| 5 | [05-imperva-audit-trail-pattern-a.md](worked-examples/05-imperva-audit-trail-pattern-a.md) | Imperva Audit Trail / `imperva_audit_trail_raw` | A (`json_extract_scalar` on a top-level JSON-string column) | Smallest rule (~92 LOC). Pure `json_extract_scalar(to_string(<column>), "$.path")` idiom. |
| 6 | [06-okta-authentication-multi-format.md](worked-examples/06-okta-authentication-multi-format.md) | Okta / Identity Cloud | A (JSON) and B (RFC 5424 syslog) | One authentication event in two wire formats. Mandatory 15-field authentication-story mapping (WARN-042); extraction differs, XDM assignment is identical. |
| 7 | [07-fortigate-network-multi-format.md](worked-examples/07-fortigate-network-multi-format.md) | Fortinet / FortiGate | A (JSON) and B (RFC 3164 syslog, Stage 0 envelope) | One network event in two wire formats plus a dual authentication+network SSL-VPN branch. Mandatory 17-field network-story mapping (WARN-043); merged story tags in one arraycreate. |
| 8 | [08-cisco-tacacs-aaa-multi-shape.md](worked-examples/08-cisco-tacacs-aaa-multi-shape.md) | Cisco / Secure ACS TACACS+ | B (RFC 3164 syslog, Stage 0 envelope) | Nine AAA event shapes (structured kv, legacy freeform, chatter) through one rule: discriminator filter, shared coalesce drain, AAA topology, non-UPN identity policy, reason normalisation. |
| 9 | [09-sysmon-endpoint-multi-eventid.md](worked-examples/09-sysmon-endpoint-multi-eventid.md) | Microsoft / Sysmon | A (JSON) | Many EventIDs through one rule on the channel/verb model; endpoint events carry blank tags. |
| 10 | [10-windows-security-4688-process-creation.md](worked-examples/10-windows-security-4688-process-creation.md) | Microsoft / Windows Security | A (JSON) | Process creation; the executable-parent distinction WARN-044 exists to catch. |
| 11 | [11-linux-sudo-command.md](worked-examples/11-linux-sudo-command.md) | Linux / `sudo` | B (RFC 3164 syslog) | Command execution over syslog; the `COMMAND=` capture terminated on content, not end-of-line. |
| 12 | [12-windows-logon-kerberos.md](worked-examples/12-windows-logon-kerberos.md) | Microsoft / Windows Security | A (JSON) | 4624 / 4625 / 4768; the complete LOGON_TYPE list and the Kerberos crosswalk. |
| 13 | [13-aws-cloudtrail-multi-event.md](worked-examples/13-aws-cloudtrail-multi-event.md) | Amazon / AWS CloudTrail | D (nested JSON) | Operation verb DERIVED from `eventName`; many API actions through one rule. |
| 14 | [14-azure-activity-signin.md](worked-examples/14-azure-activity-signin.md) | Microsoft / Azure + Entra ID | D (nested JSON) | Activity and sign-in in one rule; dual CLOUD + AUTHENTICATION tagging. |
| 15 | [15-gcp-cloud-audit.md](worked-examples/15-gcp-cloud-audit.md) | Google / Cloud Audit Logs | D (nested JSON) | Verb from `methodName`, outcome from `status.code`. |
| 16 | [16-nokia-nfmp-management-plane.md](worked-examples/16-nokia-nfmp-management-plane.md) | Nokia / NFM-P (NSP) | B (syslog) + a nested application header | A management plane with NO authentication anywhere. Recipe 14 two-stage parse; `logged in` as a false friend; the audit trail as a command execution; continuation lines to the catch-all. |

## What each walkthrough carries

Every walkthrough frames the vendor, product and dataset and what the rule does, prints the rule, and calls out its key decisions. The rest depends on what the walkthrough teaches, and not every walkthrough carries a raw log sample:

- 01-05, one extraction pattern each, carry the full sequence: a synthesised raw log sample (fake-but-faithful data), a field inventory (what is in the sample, its data type and what it means), the pattern chosen from [extraction-patterns.md](extraction-patterns.md) and why, the field-anchor lookups (what `scripts/lookup_anchor.py` returns for the key vendor fields, and what gets selected), the rule, and the key decisions (banded scoring, companion pairs, NOT MAPPED reasoning, self-sufficient derivation).
- 06 and 07 follow one canonical event through two wire formats: each format carries its sample line and its rule, and the JSON form carries a field inventory. 07 adds a third rule for a dual-story record.
- 08-16 carry no raw log sample. Each describes the records it handles in its introduction, 08 and 16 with a shape census and 16 with a record-shape template, then prints the rule, the fields left NOT MAPPED with reasons, and a checklist. The rules of 13, 14 and 15 are scored field for field against the sample records in `tests/corpus/mapping_matrix.json` (`scripts/score_mappings.py`); to exercise any of the others offline, write a sample from the shapes the walkthrough describes and run `scripts/verify_rule.py` on it.

## A MODEL rule never reads a parser-stamped anchor

Some packs have a parser (`parser.xql`) that stamps underscore anchor
columns (e.g. `tmp_wsa_http_method`, `tmp_action_type`, `tmp_severity_band`) at
ingest. A MODEL rule must NOT read those columns. Cortex validates a
MODEL rule statically against the dataset schema, where parser-only `_`
anchors do not exist, so a bare reference is rejected as "unknown field
`tmp_x`" BEFORE any `coalesce()` fallback can run. Earlier revisions of
these walkthroughs used a `coalesce(tmp_anchor, fallback_from_raw)` shape;
that shape is the bug. The rule must derive every value from the raw
dataset columns (or `_raw_log`) on its own. The linter enforces this as
ERR-027. ExtraHop's `tmp_detection_category` is the model to follow: the
parser stamps it, but the MODEL deliberately does not read it.
