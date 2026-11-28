<!--
SPDX-FileCopyrightText: GoCortexIO
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Hard rules (do not violate)

Every rule that governs an authored rule, with the reasoning and the lint code that enforces it
where one does. Five of these stay on the card because they are cheap to state and expensive to
miss, the fifth being a one-line pointer to the observer law at the end of this page; the rest are here because the card reached its ceiling and the project's standard names two
honest moves at that point -- move prose to a reference, or move the subject to its own skill.

Moving them did not soften them. "Do not violate" means the same thing in a reference.

- Terminate a capture on CONTENT, not on the end of the line, wherever the value will be COMPARED rather than displayed. A capture running to end-of-line inherits any trailing space the device wrote, and the field then reads correctly everywhere except under exact comparison, where a filter returns zero rows rather than an error. Use `(.*\S)`. This matters most for `xdm.target.process.command_line` and `xdm.event.original_event_type`, the two natural correlation keys; a free-text description legitimately wants the tail. A delimiter-closed capture is safe against whitespace OUTSIDE the delimiter but not INSIDE it, so bound the capture on the CONTENT it must contain. WARN-054 covers the end-of-line form only. See [references/process-mapping.md](process-mapping.md).
- Never let letter case qualify a capture; structure must. XQL matches case-insensitively by default (see [references/xql-language.md](xql-language.md) for the `config case_sensitive` exception), so `[A-Z]` also matches lowercase and an uppercase character class does NOT restrict what a group captures. A pattern relying on the class to mean "this is a vendor tag, not prose" takes whatever token occupies that position, and the field ends up holding a plausible but WRONG value -- a fourth failure mode beyond null, empty and the catch-all sentinel, and the only one no count reveals. Anchor every capture on structure that identifies the token. Where the position genuinely is free text, enumerate the documented vendor tags in an alternation and let anything else fall back -- documented vendor tags are not the sample-derived literals WARN-049 forbids. WARN-052 flags a case-qualified capture with no literal anchor. See [references/xql-language.md](xql-language.md).
- Always map a const-typed enum over its COMPLETE set, never just the values the sample showed. `xdm.network.http.response_code` is the canonical case: render the full crosswalk with `python3 scripts/http_status_map.py --render`, because a production source returns codes the sample never contained and a partial chain silently drops them (WARN-048). The same principle holds for any const field whose full membership is known.
- For an endpoint / process / file / registry / image event, classify on three fields, not one label: the raw channel / source label in `xdm.event.type`, the per-record semantic name in `xdm.event.original_event_type`, and the precise verb in `xdm.event.operation` from the 56-member `XDM_CONST.OPERATION_TYPE_*` enum. Do NOT leave the operation blank when a verb fits, and do NOT stuff a semantic string into `xdm.event.type`. Endpoint events carry blank `xdm.event.tags` -- there is no process story tag -- yet are fully modelled, so they do NOT take the `GOCORTEX_UNMODELLED` catch-all. See [references/process-mapping.md](process-mapping.md).
- For a cloud audit source, DERIVE `xdm.event.operation` from the provider's action-naming convention (CloudTrail `eventName` prefix, Azure `operationName` suffix, GCP `methodName` verb) rather than hardcoding the actions the sample showed, and keep the raw action in `xdm.event.original_event_type`. Map `xdm.*.cloud.provider` reliably; set `xdm.*.cloud.service` (`CLOUD_SERVICE_TYPE`) only on a confident known match, otherwise keep the raw service name in `xdm.event.type` / `xdm.event.description` or NOT MAPPED. NEVER assign `xdm.*.cloud.source_type` -- it is banned. See [references/cloud-mapping.md](cloud-mapping.md).
- Never hardcode a value that came from the sample. A tenant URL path, hostname, IP, ID or product-specific token must NOT be baked into a `contains "..."` branch or an `= "..."` assignment -- that leaks customer-internal data into the rule and does not scale beyond what the sample happened to show (WARN-049). Extract it dynamically or keep the raw value in a free-String XDM field. Only hardcode `XDM_CONST` members, the observer vendor / product identity, and well-known vendor-agnostic tokens. Never invent a classification the source does not define -- see [references/transformation-patterns.md](transformation-patterns.md).
- Never key model logic on customer-authored content. A detection source whose rules a customer writes -- a SIEM's analytic rules, a policy engine -- puts the customer's words in its alerts: rule titles, names and ids, policy or detector ids, custom-detail keys. A rule that matches on them works on the tenant whose sample it was built from and silently fails, or misfires, on every other (the owner's rule, 2026-10-26, after one shipped model read an address and its side from a single analytic rule's title). Read such values INTO fields; never branch, classify or pick a side on them; and where the evidence cannot decide, map nothing rather than guess. Test it by rewriting the titles and rule names in the sample and confirming that every other output field is unchanged. The model names no individual alert type of such a source, the vendor's own built-in template names included (owner, 2026-11-03), with ONE exception: the threat-indicator-match family, and only where evidence shape alone cannot do the job, evidence first. The family is recognised by its source's template identity, never by title wording. For that family only, an IP address and a domain may be read from the title (owner, 2026-11-08), by tight whole-token patterns that accept a token only when it is exactly a valid value -- see Recipe 6 in [references/extraction-recipes.md](extraction-recipes.md) -- and any evidence value wins over the title. The one application so far read the title on the correlation side, and that pack's model was left unchanged by the owner's choice, so whether a model should read it is not established. Not linted, because whether a literal was customer-authored is not visible in rule text. See [references/record-classification.md](record-classification.md).
- Never use infix arithmetic inside `alter`. Use `add()`, `subtract()`, `multiply()`, `divide()` -- see [references/parser-idioms.md](parser-idioms.md) (ERR-012).
- Never assign a raw numeric score to `xdm.alert.severity`. Apply banded scoring per [references/transformation-patterns.md](transformation-patterns.md).
- Never echo a log-level word into `xdm.alert.severity`. Words like `warning`, `error`, `notice`, `debug` are syslog levels, not severity bands. Band them to Informational / Low / Medium / High / Critical and map the raw level to `xdm.event.log_level` (WARN-037).
- Always end a categorical if-chain into a free-String XDM field that carries vendor text (`xdm.alert.subcategory`, `xdm.observer.action`, `xdm.alert.original_threat_name`, and similar) with a `tmp_field != null, tmp_field` passthrough, so an unmapped vendor value is preserved rather than silently nulled. This does NOT apply to closed-list `XDM_CONST` targets (omit the default, giving null) nor to band-vocabulary fields like `xdm.alert.severity`.
- No party other than the one a detection is about may be able to produce the match on a field that detection matches free text against; another party's text may share the field only where it cannot satisfy the match. A raw value with several authors where another author's text could satisfy it -- an LLM request holding the operator's system prompt beside user turns and tool output, an email body holding the gateway's banner beside the sender's text -- is split before mapping, each untrusted origin takes its own field, and the MAPPED header names every origin a field carries and the deployment assumption behind the split. `xdm.event.description` is a general search target with several authors by design: a detection matching it anchors on text only its party writes, or matches a structured field instead. A role label is not an author: operator text and tool output can both arrive under the role `user`. Not linted, because authorship is not visible in rule text. See [references/transformation-patterns.md](transformation-patterns.md).
- Always emit the MAPPED header. It is the required prefix for every rule -- see [references/modeling-rules.md](modeling-rules.md) and [assets/modeling_header_template.xql](../assets/modeling_header_template.xql).
- Always use British English in comments (normalise, analyse, behaviour, colour).


## The observer law (ERR-037, WARN-062)

The fifteen XDM fields Extended Threat Intelligence (XTI) matches indicators against carry the
PARTIES to the event, never the device that wrote, relayed or collected the record. XTI tests
every value in them against its indicator feeds, so the device's own address or name there makes
the device the subject of a match on every record the rule writes, and hides the party the record
was about. The owner's ruling (2026-11-11) makes this an error.

The fifteen, from the vendor's "XTI indicator rules" page (its XDM column; the raw "event field"
column is not used), kept in `scripts/_xti.py`, with a second, test-pinned copy in
`scripts/verify_rule.py` so that CLI stays independent:

- addresses: `xdm.source.ipv4`, `xdm.source.ipv6`, `xdm.target.ipv4`, `xdm.target.ipv6`,
  `xdm.intermediate.ipv4`, `xdm.intermediate.ipv6`, `xdm.target.host.ipv4_addresses`;
- domains: `xdm.source.host.fqdn`, `xdm.target.host.fqdn`, `xdm.intermediate.host.fqdn`,
  `xdm.network.dns.dns_question.name`;
- hashes: `xdm.target.file.sha256`, `xdm.target.file.md5`,
  `xdm.target.process.executable.sha256`, `xdm.target.process.executable.md5`.

The page names only four datasets. That XTI sees any dataset modelled into these fields is the
owner's working assumption, not something the page documents.

This law is what a rule must never write into the fifteen. What it must write there -- every party
indicator a record carries, never a pad -- is the XTI tier, in [xti-mapping.md](xti-mapping.md)
(WARN-063), and an observer value never satisfies it.

OBSERVER IDENTITY is any of the following, and every temp derived from it, transitively. Its
TIER is decided by its ROOT, never by whether a temp carries it (owner ruling 2026-11-14, split
by case):

- the ERROR tier: the syslog envelope host and any capture of it -- Stage 0, Recipe 5, a relay's or
  a wrapper's header, and any value the rule takes from `_raw_log` read as text (a `regextract`, a
  `split()`, the column itself) and writes to `xdm.observer.name` or `.unique_identifier`, which
  is the rule's own capture of its header and so "the envelope host and any capture of it"
  whatever its pattern (coordinator ruling 2026-11-14) -- and the platform columns
  `_reporting_device_*`, `_final_reporting_device_*` and `_collector_*`;
- the WARNING tier: the vendor self-columns -- `dvc`, `dvchost`, `devname`, `devid`, `device_ip`,
  `management_ip`, `origin`, `mdevice`, `reporting_device_ip`, `deviceip` and the rest of the list
  in `scripts/_xti.py`, read by name or as an arrow or `json_extract` leaf -- and a dataset
  column, or a field read by an arrow or `json_extract`, that the rule writes to
  `xdm.observer.name` or `.unique_identifier`. Each is the device on most sources and a resident
  agent's host on some. `relay_ip` is not on the list: a relay the record names is a different
  hop, which O7 allows in `xdm.intermediate.*`.

A value with both roots is the error tier.

WHERE EACH TIER MAY GO:

- On EITHER tier, and refused (ERR-037) gated, declared or not: (a) any `*.host.fqdn`; (b) any
  `xdm.intermediate.*` field, XTI-matched or not (O7, below); (c) a mirror of an observer value into
  a source-side and a target-side XTI field; and (d) the DNS question and the four hashes, which
  no host stands in, so no resident agent can either (coordinator ruling 2026-11-14).
- The ERROR tier in any other XTI field: refused unless written inside a record-class gate for
  one of the ALLOWED roles below.
- The WARNING tier in an XTI field where a resident agent could stand for its host -- source and
  target ipv4 and ipv6, and `xdm.target.host.ipv4_addresses`: a question (WARN-062), answered by a
  record-class gate or by declaring the field as a resident agent (THE CARVE-OUT, below).
- Source and target `host.hostname` are not XTI-matched, and neither tier judges them. What
  protects the XTI field beside them, `*.host.fqdn`, is (a) above and the hostname / FQDN mirror,
  which never takes an observer-derived name.

Where the device's identity goes instead: `xdm.observer.name` (its name, or its address when the
record carries only an address, since the observer family has no address field and ERR-020
refuses `xdm.observer.ipv4`); `xdm.observer.unique_identifier` (a stable serial or device id,
never an address, which moves under DHCP, NAT and HA); and `xdm.target.resource.name` when the
record is a login, command or configuration change INTO the device (below). None of the three is
read by XTI.

ALLOWED, each only inside an `if()` in the XTI field's OWN assignment, keyed on a record-class
temp, whose condition is not only a null test of the device's value, and declared in the header's
OBSERVER AS PARTY section. A record-class temp is a temp whose EVERY definition returns only
literals and reads no observer value, its condition included: classify the record first,
`tmp_is_aaa = if(tmp_mnemonic = "RADIUS_REQ", "yes")`, then gate on `tmp_is_aaa`. A condition on
the capture itself, `if(tmp_mnemonic = "RADIUS_REQ", ...)`, or on a dataset column is not a gate,
however plainly it classifies the record. Nor is a temp that tests the device's own value,
`tmp_has_dev = if(tmp_dev_ip != null, "yes")`, or a temp keyed on such a temp: it returns only
literals, but it is a null test of the device in disguise. A temp a called
`[RULE:]` defines that way counts too, wherever in the file that `[RULE:]` sits, since every block
of a file can call it. Such a temp is judged together with the calling statement's own temps, since XQL inlines
the rule there, so a rule temp that tests the caller's device value is no gate either. The innermost `if()` around
the value decides: a gated value branch nested in another `if()`'s default is gated, and a value
that is the default of its own `if()` is a fallback.

- G2, the device as the SOURCE of a connection it initiates: a RADIUS or TACACS+ client, an
  outbound SNMP request, its own file transfer, its end of a gRPC session.
- G3, a payload token naming the device's own interface on a FLOW or tunnel record, such as the
  local gateway of an IKE or tunnel record. The gate sits at the assignment,
  `if(<record-class temp> != null, ...)`, not only inside the temp's derivation.

THE CARVE-OUT IS DECLARED: an agent RESIDENT on the host it reports about may stand for that
host on a host-scoped event, a file, process or command event on that endpoint: walkthrough 04's
endpoint, upstream Deep Security's `dvc` ("the IPv4 address of the agent"), walkthrough 11's sudo
host. It never stands for a remote peer: on a network detection the record's own source and
destination decide. The header declares it, one row per field, under OBSERVER AS PARTY with role
`resident agent`. For a warning-tier value the declaration answers WARN-062 and lets the value
count for the authentication or network story, and so does a record-class gate at the assignment
(the owner ruled the declaration; the coordinator's reading, 2026-11-14, adds the gate). Neither
excuses anything in (a) to (d) above. An error-tier value is not excused by a declaration: it
stands for the host only behind a record-class gate at the assignment, like G2 and G3.

A LOGIN, COMMAND OR CONFIGURATION CHANGE INTO THE DEVICE (O6) names the device in
`xdm.target.resource.name` and sets `xdm.target.ipv4 = ""`. Never the device's address in
`xdm.target.ipv4`, whatever the address's source: a payload token naming the device's own address
on such a record, such as the local end of an ssh-connection token, stays out of every XTI field
too. G3 is for flow and tunnel records only.

A PROXY, NAT OR GATEWAY REPORTING ITS OWN TRAFFIC (O7) never goes into `xdm.intermediate.*`. A
DIFFERENT hop the record names, an upstream proxy or a NAT translation address that is not the
device's own interface, is a party and may.

NEVER:

- ungated;
- as a `coalesce()` argument, an `if()` default, or under an `if()` whose condition only
  null-tests the device's value: each is a fallback that puts the device wherever the party is
  absent, not a gate;
- mirrored into both a `source.*` and a `target.*` XTI field: an observer value on each side of
  one record, whatever temps carry them. One record is decided by the SET of record-class temps
  each side's gates name, never by how the test is spelled: `tmp_is_aaa = "yes"` and
  `tmp_is_aaa != null` are one gate, and an extra `and` term or a nested null test does not make
  another. An ungated side is on every record, so it mirrors with ANY gate on the other side,
  declared or not;
- an observer-derived name in any `*.host.fqdn`, gated or not;
- an observer value of either tier in the DNS question or a hash field, where no resident agent
  can stand;
- a platform reporting or collector column anywhere on an XTI right-hand side, gated or not, and
  through any alias;
- to satisfy the AUTHENTICATION, NETWORK or VIRTUALIZATION story, or the XTI tier. A client-less authentication
  record leaves `xdm.source.ipv4` unmapped with a NOT MAPPED row giving the reason, and a record
  whose only address is the device's own has no peer and does not claim NETWORK (see
  [record-classification.md](record-classification.md)). WARN-042, WARN-043 and WARN-063 do not
  count a value ERR-037 refuses or WARN-062 asks about; a warning-tier value behind a record-class
  gate, or in a field declared as a resident agent, counts.

NAMED PARTIES ARE NOT OBSERVER IDENTITY. The administered device an AAA server names (`dvc_ip`,
`nas-ip`), a managed network element, an HA, cluster or mobility peer, and a collector the body
names as its subject (`SYS-6-LOGGINGHOST_STARTSTOP`'s host) are parties. The administered device
of an AAA record needs no declaration. One the record names only on some record classes -- a
collector or logging host named as the subject, an HA or mobility peer -- is mapped on those
classes, gated, and named in the header's NAMED PARTIES section, so a reader does not take it for
the device. The device's own HA address is observer identity. An address a
configuration change SETS -- a resolver, gateway or NTP server -- is a configuration value, not the
device's address and not a party's host address: it goes to the description or a declared value
field, and is never a fallback for the device (upstream BeyondTrustRemoteSupport.xif falls back
from the appliance's address to its configured gateway in `xdm.target.ipv4`).

What enforces it:

- ERR-037, an error. A taint check over each `;`-terminated statement: the error-tier roots are a
  capture of the syslog header host (a pattern that spells a header and returns the HOSTNAME, a
  name or an address, on fixed synthetic headers), the platform columns, any temp the statement
  writes to `xdm.observer.name` or `.unique_identifier` whose root is the header, a platform
  column or the raw line read as text (followed back through `coalesce()`, both the value
  branches and the default of `if()`, and the case and trim wrappers), and a second capture at
  the same position as one of those. A temp written to the observer whose root is a dataset
  column is the warning tier, below, and keeps that tier through any number of temps. Taint
  flows through every value position, transitively, where a split delimiter, a regex pattern,
  the text `replace()` looks for and an operand only compared are not value positions, and
  `replace()`'s replacement is; the gate is the one above, read in the XTI field's own
  assignment. The full semantics are the
  `ERR-037` entry of `scripts/lint_rule.py --list-codes`, and the test suite pins the verdict on
  a probe set.
- ERR-037 also refuses a value of EITHER tier in (a) to (d), gated, declared or not, and a
  platform column in any XTI field.
- WARN-062, a warning and a question: a warning-tier value in a field a resident agent could stand
  in, under no gate and with no `resident agent` declaration for that field. It is right only for
  a resident agent on a host-scoped record, which only the declaration states.
- `scripts/verify_rule.py --observer`, report-only: per `xdm.event.original_event_type`, the
  records where any XTI value equals `xdm.observer.name` or the envelope host, outside the classes
  the header declares. A declared class is matched EXACTLY, case-folded, against the record's
  `xdm.event.type` or `xdm.event.original_event_type`, so write the value the rule assigns, one row
  per value: `//   xdm.source.ipv4   -- gate tmp_is_aaa; class SYS-5-RADIUS_REQ; role G2`. A
  description of the class (`class RADIUS client requests`) matches nothing, and every gated hit
  is then reported as outside it.
- Review, for everything below.

KNOWN LIMITS, declared before anyone finds them:

- A payload token is not a taint root. A body field naming the device itself (a local-in
  destination, a self-AAA `dvc_ip`, the LOGGINGHOST collector, an appliance's own configured
  address, a source-NAT translation that is the device's own interface) is invisible to the
  static check. It stays a review judgement, and the runtime count sees it only where it equals
  the observer's value.
- Whether the class a gate names is one the law allows, or a declaration is true, is not judged:
  residency, O6 and O7 are review judgements. A login INTO the device gated into
  `xdm.target.ipv4` lints clean and is still wrong.
- A value set in a `[RULE:]` the statement calls is not followed into the caller (a record-class
  temp it defines is, judged with the caller's own temps, wherever in the file the `[RULE:]` sits),
  and a `[RULE:]` that sits before the first of several `[MODEL:]` blocks is not linted itself.
- A header row is read for the block it heads: the comment run immediately above a block's
  `[MODEL:]` line, or one inside the block. The run before the first `[MODEL:]` is the file's
  header, which every block reads, so a declaration for the first block alone goes inside it,
  after its `[MODEL:]` line.
- A header capture whose pattern spells no header, such as a generic token grab that happens to
  land on the host, is recognised only if the rule writes it to `xdm.observer.name` or
  `.unique_identifier` through a temp, or as a regextract; an inline `split()` grab written there
  is not. A header shape the synthetic lines lack is recognised the same way.
- Refused, though it may be a party: on a record that is not syslog but begins with a BSD
  timestamp, a value captured right after the timestamp reads as the header host. Anchor such a
  capture on a payload literal. An ISO date counts as a header only behind a PRI token or a `^`
  anchor, so an application line that begins with one is not affected.
- Refused as a mirror, though it cannot hold on one record: two sides whose gates name one
  record-class temp but test it oppositely (`tmp_is_aaa = "yes"` on one side, `tmp_is_aaa = null`
  on the other). Classify each side with its own temp.
- Refused as no gate, though it may classify the record: a temp whose condition pairs a real
  class test with a test of the device's value, `if(tmp_evt ~= "RADIUS" and tmp_dev_ip != null,
  "yes")`, because it reads the device. Keep the class test in its own temp, and put any null test
  of the device at the assignment, beside the class temp.
- A vendor self-column is asked about where a resident agent could stand, because residency is
  invisible until declared; it is refused where none could.
- Relay substitution and a forged header (Recipe 5) happen at runtime; only `--observer` and
  `--prepend-check` can show them.
- A line whose lexing depends on how a backslash is read is not judged.
