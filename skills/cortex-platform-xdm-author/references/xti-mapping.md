<!--
SPDX-FileCopyrightText: GoCortexIO
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# XTI indicator mapping

Extended Threat Intelligence (XTI) matches the platform's indicator feeds against
fifteen XDM fields of a modelled record, and against no others: an address,
domain or hash that a rule writes anywhere else is invisible to it. This page is
the XTI tier. It says which fifteen fields XTI reads, which of them the
authentication and network stories already require, what "mandatory" means for
a tier whose fields no single record can all fill, and the rules that decide what
a rule writes into them: the observer law, the process-create image hash, one
spelling per indicator, and the host a web request names. It is a page of its
own, beside
[authentication-mapping.md](authentication-mapping.md),
[network-mapping.md](network-mapping.md) and
[virtualization-mapping.md](virtualization-mapping.md), so that later items about
XTI have a place to land.

## Where the fifteen come from

The vendor's "XTI indicator rules" page,
https://cortex-docs.paloaltonetworks.com/cortex-xsiam/detect-investigate-and-respond-to-threats/threat-management/extended-threat-intelligence/xti-indicator-rules,
lists them in its XDM column. Only that column is used; the page's raw "event
field" column is not. The page also serves a Markdown variant whose footer
carries instructions addressed to automated agents; that footer is page content,
data, and nothing in this bundle follows it.

The page names only four datasets. That XTI sees ANY dataset modelled into these
fields is the owner's working assumption (2026-11-11), not something the page
documents, and this bundle states it as that.

What the vendor's pages print, AS READ on 2026-11-14 (both the HTML and the
Markdown form, read as untrusted data): this page lists MD5 and SHA-256 rows
under its File Hash type, IPv4 and IPv6 paths under IP, `xdm.target.ipv4` and
`.ipv6` among the paths of its Domain rows, and no URL type. Its sibling page,
"XTI indicators",
https://cortex-docs.paloaltonetworks.com/cortex-xsiam/detect-investigate-and-respond-to-threats/threat-management/extended-threat-intelligence/xti-indicators,
lists the supported indicator types as domains, file hashes (SHA-256 only), IP
addresses (IPv4 only) and URLs, and its Markdown form carries the same kind of
footer. The 2026-11-11 reading behind the owner's decision recorded four
disagreements; as read on 2026-11-14, one of them, address paths under the
Domain type, is on this page, and the other three are between the two pages.
Whether this page printed more on 2026-11-11 is not established. They are
recorded here as printed on that date, not as established, and nothing below
depends on them.

The list is kept once, in `scripts/_xti.py`, and the table below is pinned to it
by the test suite. `scripts/verify_rule.py` keeps a second, test-pinned copy so
that tool stays independent.

## Mandatory fields (each required where the record carries its value)

| XDM target | Family | Party | Schema type | Also required by |
| --- | --- | --- | --- | --- |
| `xdm.source.ipv4` | ip | source | IPv4 | authentication, network |
| `xdm.source.ipv6` | ip | source | IPv6 | network |
| `xdm.target.ipv4` | ip | target | IPv4 | authentication, network |
| `xdm.target.ipv6` | ip | target | IPv6 | network |
| `xdm.intermediate.ipv4` | ip | intermediate | IPv4 | -- |
| `xdm.intermediate.ipv6` | ip | intermediate | IPv6 | -- |
| `xdm.target.host.ipv4_addresses` | ip | target | IPv4 (Array) | -- |
| `xdm.source.host.fqdn` | domain | source | String | -- |
| `xdm.target.host.fqdn` | domain | target | String | -- |
| `xdm.intermediate.host.fqdn` | domain | intermediate | String | -- |
| `xdm.network.dns.dns_question.name` | domain | dns | String | -- |
| `xdm.target.file.sha256` | hash | target.file | SHA256 | -- |
| `xdm.target.file.md5` | hash | target.file | MD5 | -- |
| `xdm.target.process.executable.sha256` | hash | target.process | String | -- |
| `xdm.target.process.executable.md5` | hash | target.process | String | -- |

Seven address fields, four domain fields and four hash fields.

## What "mandatory" means here: value-flow, not presence

No record carries all fifteen: a flow has no file hash, a file event has no DNS
question. A presence check would demand padding on every rule, which is the
requirement nobody can honestly meet and so everybody learns to mute (the HTTP
lesson in [network-mapping.md](network-mapping.md)). So the tier is about where a
value GOES, decided per record:

- Every party indicator a record carries -- an address, a domain name, a file or
  image hash of a party to the event -- reaches an XTI field of its family on
  that record, where its entity has one (the list of indicators with no XTI home
  is below). XTI matches a family whichever side holds it, so the tier asks
  only that the value reach a field XTI reads; which side it belongs on is still
  decided by the authentication and network topology rules.
- Nothing is padded for XTI. A field the record has no value for stays null. The
  eleven fields only this tier requires are never padded at all.
- A pad never stands for a carried value. `xdm.source.ipv4 = ""` on a record
  that carries its source only in an address array leaves that address
  invisible, however present the field looks.
- An observer value never satisfies the tier (below).

The stories keep their own rules and the three compose. WARN-042 and WARN-043
count a story pad as present; this tier counts it as absent, and asks only where
a value is carried. On an IPv6-only record that is both authentication and
network, write the per-record family split: it satisfies all three, because a
dynamic `if()` is not the static literal the authentication story refuses, both
fields are assigned, and the value reaches its family's field.

```
xdm.source.ipv4 = if(to_string(tmp_ip) ~= ":", null, tmp_ip),
xdm.source.ipv6 = if(to_string(tmp_ip) ~= ":", tmp_ip, null)
```

## Coverage by the existing tiers

Four of the fifteen were already mandatory before this tier: `xdm.source.ipv4`
and `xdm.target.ipv4` under authentication, and those two with `xdm.source.ipv6`
and `xdm.target.ipv6` under network. The other eleven -- the intermediate
addresses, `xdm.target.host.ipv4_addresses`, the three host FQDNs, the DNS
question and the four hashes -- are required by this tier alone. The
virtualization tier, which is recommended rather than mandatory, covers none of
the fifteen. The table's last column says which is which.

`xdm.source.host.hostname` and `xdm.target.host.hostname` are not among the
fifteen, and the tier demands neither. A `*.host.fqdn` takes a dotted name only:
a single-label name is a hostname and never an FQDN (the companion pairs in
[transformation-patterns.md](transformation-patterns.md)).

## Siblings XTI does not read

A party's address written ONLY to one of these fields is invisible to XTI. Write
it to the XTI field as well, from the same value -- append, never instead of the
sibling. WARN-063 reports the shape.

| Sibling | XTI field | Shape |
| --- | --- | --- |
| `xdm.source.host.ipv4_addresses` | `xdm.source.ipv4` | address |
| `xdm.source.host.ipv4_public_addresses` | `xdm.source.ipv4` | address |
| `xdm.source.host.ipv6_addresses` | `xdm.source.ipv6` | address |
| `xdm.source.host.ipv6_public_addresses` | `xdm.source.ipv6` | address |
| `xdm.target.host.ipv4_public_addresses` | `xdm.target.ipv4`, `xdm.target.host.ipv4_addresses` | address |
| `xdm.target.host.ipv6_addresses` | `xdm.target.ipv6` | address |
| `xdm.target.host.ipv6_public_addresses` | `xdm.target.ipv6` | address |
| `xdm.source.process.executable.sha256` | `xdm.target.process.executable.sha256`, `xdm.target.file.sha256` | process create |
| `xdm.source.process.executable.md5` | `xdm.target.process.executable.md5`, `xdm.target.file.md5` | process create |

An address array that holds one party address is a finding. One that holds a
list, or a whole column, may be an inventory of a host's interfaces or a
configured list (a certificate's names, a permitted-address list), which is not
a party; WARN-063 asks about it instead. The source image hash is a sibling only
on a process create (below).

`xdm.target.host.ipv4_addresses` is itself one of the fifteen, so the WARN-038
companion array beside `xdm.target.ipv4` is already read; its source-side twin
`xdm.source.host.ipv4_addresses` is not.

The `xdm.intermediate.host.*` address arrays have an XTI home too, on their own
entity: where one holds a DIFFERENT hop the record names -- an upstream proxy, a
NAT translation address that is not the device's own interface, a mail relay --
that address also goes to `xdm.intermediate.ipv4` or `.ipv6`, beside the array.
The reporting device's own address, or a configured one, goes nowhere in
`xdm.intermediate.*` (O7, the observer law in [hard-rules.md](hard-rules.md)).
WARN-063 does not JUDGE these arrays: measured over the upstream corpus, the
address in one is most often the device's own or a configured one, so asking
for the scalar would usually ask for the wrong thing, and the decision is left
to the author.

These have no XTI home, and a rule never moves a value into another entity's
field to give it one:

- the loaded-module hashes `xdm.target.module.sha256` and `.md5`, the attachment
  hashes `xdm.email.attachment.sha256` and `.md5`, the prior file's
  `xdm.target.file_before.*` and `xdm.intermediate.process.executable.*`;
- a SHA-1, which no XDM hash field takes, and an import hash, which is not the
  file's hash;
- `xdm.network.vpn.allocated_ipv4` and `.allocated_ipv6`, the inner address a
  VPN hands its client;
- the image hash of an acting or creating process, `xdm.source.process.executable.*`,
  on a record that does not create it: an EDR network or file detection, Sysmon 3
  or 11, the creator on a record that names the created process apart. XTI reads
  process hashes on the target side only, and the acting process is not the
  target, so copying its hash to `xdm.target.process.executable.*` or
  `xdm.target.file.*` would attribute the actor to the target. It stays on the
  source side, where XTI does not see it, and WARN-063 does not ask about it (the
  profiler lists it under its no-XTI-home entries). The one exception is the
  process create, below.

## The observer never satisfies the tier

The fifteen carry the PARTIES to the event, never the device that wrote, relayed
or collected the record: the observer law in [hard-rules.md](hard-rules.md),
enforced by ERR-037 and WARN-062. For this tier that means:

- WARN-063 does not count an XTI field whose every assignment ERR-037 refuses or
  WARN-062 asks about, exactly as WARN-042 and WARN-043 do not. A device column
  behind a record-class gate, or declared under OBSERVER AS PARTY as a resident
  agent, counts.
- A sibling that holds the device is not a party indicator, and WARN-063 never
  asks for it to reach an XTI field.
- The observer's own identity goes to `xdm.observer.name` or
  `xdm.observer.unique_identifier`, which XTI does not read.

Upstream Forcepoint's rule is the shape the discount exists for: it writes the
reporting device's CEF `dvchost` to `xdm.source.ipv4` and the record's real
source only to `xdm.source.host.ipv4_addresses`, so XTI matches the device and
never the client. WARN-062 asks about the first assignment and WARN-063 reports the
second.

## Process create: the image hash on both sides

XTI reads process hashes only in `xdm.target.process.executable.sha256` and
`.md5`. On a process-create record whose subject IS the new process (Sysmon 1,
Windows 4688, a Linux `execve`), this bundle maps the new process on the source
side, and so its image hash used to reach no XTI field. The owner's decision
(O8, 2026-11-11) is to write that hash to BOTH sides: keep it on
`xdm.source.process.executable.*`, beside the rest of the source process, where
content already reads it, and ALSO write it to
`xdm.target.process.executable.*`, gated on the process-create record class.
Nothing else of the new process is copied to the target, and a creator's hash
never goes there. Actor vs target in [process-mapping.md](process-mapping.md)
gives the two process-create shapes and the recipe; walkthrough 9 shows it on
Sysmon.

```
tmp_is_create = if(tmp_eid = 1, "yes"),
...
xdm.source.process.executable.sha256 = if(tmp_is_create != null, tmp_sha256),
xdm.target.process.executable.sha256 = if(tmp_is_create != null, tmp_sha256)
```

On Sysmon the source write is gated as well: only EventID 1's `Hashes` is a
process image's, and on 6, 7, 23, 26 and 29 the same field holds a driver's, a
loaded image's or a file's hash, which no process field takes.

WARN-063 asks about a statement that names
`XDM_CONST.OPERATION_TYPE_PROCESS_CREATE` and writes a source image hash that
reaches no target hash field. `xdm.target.file.sha256` counts too, because XTI
reads it; upstream's Microsoft Defender advanced-hunting rule (in its
AzureEventsHub pack) puts the created image's hash there.

## Normalisation: one spelling per indicator

MEASURED, 2026-11-11: until 2.19.0 this bundle said nothing about the letter
case of a hash or the trailing dot of a DNS name, and its own hash recipe kept
whatever case the vendor wrote. Upstream offers little to copy: none of the 44
upstream rules that write a hash changes its case, and 2 of the 50 that write a
DNS name, an FQDN or an HTTP domain strip a trailing dot, both on
`xdm.network.dns.dns_question.name`. Whether XTI's matcher folds case or ignores
a root dot is not established by anything this bundle has seen. The rule is
about writing ONE spelling of each indicator, so the same file or domain reads
the same from every source:

- A DNS name or an FQDN: strip a trailing root dot. A resolver can write the
  fully qualified `www.example.com.`, and every other source writes
  `www.example.com`. Write `if(<value> = ".", <value>, rtrim(<value>, "."))`
  into `xdm.network.dns.dns_question.name`, `xdm.source.host.fqdn`,
  `xdm.target.host.fqdn` and `xdm.intermediate.host.fqdn`. `rtrim()` removes
  every trailing character in its set, so a doubled dot goes too (the vendor's
  ltrim, rtrim and trim function reference), and on the root zone itself, the
  question name `.` of a resolver's priming query, it would leave `""`, a pad
  in an XTI field; the guard keeps the root as `.`. Leave the letter case of a
  name alone: DNS names compare without case, and XQL's `=` already folds it
  ([xql-language.md](xql-language.md)).
- A hex hash: lower-case it. Write `lowercase(<value>)` into every hash field
  the rule writes -- `xdm.target.file.sha256` and `.md5`,
  `xdm.target.process.executable.sha256` and `.md5`, and their source-side twins
  `xdm.source.process.executable.sha256` and `.md5` -- so both sides of a
  process create carry one value. A query cannot test case, because XQL folds
  it; prove it offline with `scripts/verify_rule.py`, or on the tenant by
  pulling the values out.
- Indicator fields only. An IDENTITY field -- a username, a UPN, an account
  domain -- is never normalised: [authentication-mapping.md](authentication-mapping.md)
  says "do NOT sanitise, normalise, trim or reject an odd value at model time",
  and that rule stands, because an account's odd spelling can be the finding.
  Trimming a root dot or folding hex case changes no indicator's identity. Nor
  does this reach free text, a URL, or a value kept for reading.
- A value of the wrong kind is not normalised into the right one. A SHA-1 in a
  SHA-256 field, or an import hash in an MD5 field, is left unmapped. WARN-063's
  hash-length shape reports the capture.

## Web and proxy: the requested host

A forward proxy, a secure web gateway or a firewall's URL filter records the
host a client asked for -- in a host field, as the authority of a CONNECT, or
inside the URL -- and a rule that writes it only to `xdm.network.http.domain` or
a URL field hides it from XTI, which sees a requested host in
`xdm.target.host.fqdn` and nowhere else. MEASURED over the upstream corpus on
2026-11-11: of 87 statements that model an HTTP transaction, 7 put the
destination host in `xdm.target.host.fqdn`, and of the 24 forward-proxy, gateway
and firewall-URL statements among them, 2 did; until 2.19.0 this bundle's own
proxy walkthrough wrote the host to `xdm.network.http.domain` alone. The owner's
decision (O9) is that the web and proxy domains are solved, and they are solved
by writing the host to the field XTI already reads, not by a new one.

THE MIRROR. Derive the requested host ONCE, into one temp, and write that temp
to `xdm.network.http.domain` and, as a dotted name, to `xdm.target.host.fqdn`:
append, never instead. Take it, in this order, from:

1. the vendor's host field (a Host header, `cs_host`, `dhost`, `http_host`,
   `hostname`), less any port;
2. on a CONNECT only, the request's `host:port`;
3. the host of an absolute URL, after any userinfo and before any port, path,
   query or fragment;
4. where the request named no host, the server name the client sent in its TLS
   hello (SNI). Never a certificate's name, which can be a wildcard or a CDN's.

Recipe 16 in [extraction-recipes.md](extraction-recipes.md) is that derivation,
verified on a table of URLs with `scripts/verify_rule.py`.

THE VALUE:

- A name is ASCII letters, digits, `.`, `_` and `-` with a letter among them;
  a percent-encoded or Unicode (U-label) host is not read, rather than written
  in a spelling no other source uses. `xdm.target.host.fqdn` takes a dotted
  name. A single-label name stays in `xdm.network.http.domain` (the hostname
  rule above) and is never padded into the FQDN.
- An address is not a name. An IPv4 literal goes to `xdm.target.ipv4`, a
  bracketed IPv6 literal, brackets removed, to `xdm.target.ipv6`, and neither to
  `xdm.network.http.domain` or the FQDN. A host whose last label is all digits,
  or `0x` and hex digits, is an address form to a browser and is no name; only
  a plain dotted quad is read as an address.
- Normalisation, as above: strip a trailing root dot with the guarded
  `rtrim()`, and keep the letter case as written.
- No host, no value: the FQDN is never padded, and a pad never stands for a
  host the record carries.
- A refused request still names its host. A 403, a 407 or a block is recorded
  in `xdm.event.outcome`; the host it asked for is still the requested host.

EGRESS, AND THE INGRESS ANSWER. The mirror is required where the record is
EGRESS: a client's request leaving through a proxy, a gateway or a firewall. On
INGRESS -- a WAF, a reverse proxy, a load balancer, a web server -- the host is
the site itself, named by the client in a Host header the client controls, and
a client that sends a listed domain would make XTI report the site as the
target. This bundle does not ask for the mirror there. Declare the field under
the header's NOT MAPPED section with the reason, and let the client,
`xdm.source.ipv4`, which the network story already requires, be the indicator:

```
// NOT MAPPED
//   xdm.target.host.fqdn  -- ingress: the Host header names this site, as the client wrote it
```

In a file with several `[MODEL:]` blocks the row answers for the block it heads:
put it in the comment run immediately above that block's `[MODEL:]` line, as the
header template does, or inside the block. The run above the first `[MODEL:]`
is the file's header and answers for every block.

A rule that does mirror an ingress host is not wrong about the field's meaning,
and several upstream web-server and WAF rules do. A source that logs both
directions gates the mirror on its egress class, from the same temp:

```
xdm.network.http.domain = tmp_req_name,
xdm.target.host.fqdn = if(tmp_is_egress != null, if(tmp_req_name ~= "[A-Za-z0-9_-]\.[A-Za-z0-9_-]", tmp_req_name))
```

THE DESTINATION ADDRESS, THE PROXY AND ITS PARENT:

- The address the proxy connected to for the client (`DIRECT/<address>` in a
  Squid-style hierarchy field, a server-address column) is the destination:
  `xdm.target.ipv4` or `.ipv6`, ahead of a URL's literal. The FQDN and this
  address can name different hosts -- under domain fronting the FQDN is the
  hidden name and the address a CDN's edge -- so neither is derived from the
  other.
- The proxy itself is the observer and only the observer. Its name goes to
  `xdm.observer.name`, never to a target field or to `xdm.intermediate.*` on
  its own traffic (O7, the observer law in [hard-rules.md](hard-rules.md)).
  Navigation in the device's own management or user interface is the same
  case: the URL names the device, so never mirror a management-UI URL's host
  into `xdm.target.host.fqdn`, whatever URL category the record carries.
- A parent or upstream proxy the record names (`PARENT_HIT/<address>`,
  `FIRSTUP_PARENT/<address>`) is a different hop. Its address may go to
  `xdm.intermediate.ipv4`, gated on the hierarchy code; never to
  `xdm.target.ipv4`, and its name never to the requested host's fields.

NEVER THE DNS QUESTION. `xdm.network.dns.dns_question.name` is not a home for a
requested host. The record is an HTTP request, not a DNS query: on an explicit
proxy the client never resolved the name -- the proxy did, a parent did, or
nobody did -- so the field would make the client a DNS asker it never was, and
everything that reads the DNS question as one, tunnelling, generated-domain and
first-seen-name detections among them, would take in HTTP records. XTI already
sees the host in `xdm.target.host.fqdn`.

Walkthrough 1 shows all of it on a Cisco WSA access log. WARN-063's web shape
reports a statement that writes `xdm.network.http.domain`, or a URL beside a
URL category it derives, and no `xdm.target.host.fqdn`; it is a question where
it cannot tell egress from ingress (What enforces it, below).

## No XTI event tag

XTI has no story tag and needs none: it reads the fields of every record,
tagged or not. Never invent an `EVENT_TAG` member for it, and never write a
bare-string `"XTI"` tag: an invented constant is a member that does not exist
(ERR-031), and the string, like `"VIRTUALIZATION"`, is a value no check can see
and no story reads ([xdm-const.md](xdm-const.md),
[record-classification.md](record-classification.md)).

## A relayed indicator match is not XTI

Some sources send an alert that says an indicator matched somewhere else:
Microsoft Sentinel's "TI Map" analytic rules are the common one, the
threat-indicator-match family in [hard-rules.md](hard-rules.md). Such a record
relays another product's match. XTI is the platform's own matching, against the
fifteen fields of every modelled record. Keep the two apart: a relayed match is
modelled by that family's rules, and its indicator values reach the fifteen like
any other party value, but the record does not mean XTI matched.

## What enforces it

- WARN-063, a warning that never blocks, from the rule text alone. Three shapes,
  each per `;`-terminated statement together with the `[RULE:]`s it calls: the SIBLING shape above, an address or a
  process-create image hash written where XTI cannot see it, with no XTI field of
  the same party written from a carried, non-observer value; the HASH LENGTH
  shape, an XTI hash field that takes a capture of a fixed length other than its
  own (32 for MD5, 64 for SHA-256), whatever the capture's subject and counting a
  repeated group by what it repeats, or an import hash into an MD5 field; and the
  WEB shape, `xdm.network.http.domain` or a URL field written from a carried
  value with no `xdm.target.host.fqdn` from one beside it: a finding where the
  statement also derives a URL category from the record, a question where it
  writes the host and no category, answered on ingress by a NOT MAPPED row (the
  web and proxy section above). The full
  semantics are the `WARN-063` entry of `scripts/lint_rule.py --list-codes`, and
  the test suite pins its verdict on a probe set.
- `scripts/profile_log.py`, whose worksheet carries an `xti` block: the party
  indicators a sample carries, by field, family and the XTI field each belongs
  in, with the observer's columns set aside, the hashes that have no XTI field,
  and the values that need normalising.
- Review, for everything else.

KNOWN LIMITS, declared before anyone finds them:

- A `[RULE:]` is judged together with the statement that calls it, since XQL
  inlines its alters there, in every block of the file that calls it, wherever
  it sits; one no block calls is judged alone in its own block. A value that a
  `[RULE:]` outside the block writes counts unless it reads an observer value,
  gated or not, because ERR-037 judges such a rule, if at all, in its own block.
- A header row is read for the block it heads: the comment run immediately
  above a block's `[MODEL:]` line, or one inside the block. The run before the
  first `[MODEL:]` is the file's header, which every block reads, so a NOT
  MAPPED answer for the first block alone goes inside it, after its `[MODEL:]`
  line.
- Whether a value reaches an XTI field on a record is a sample question; the
  linter sees the text, and a column the rule leaves unmapped altogether is not
  seen by it. The profiler's `xti` block lists what a sample carries.
- The side is the proxy for the party: a sibling is satisfied by any carried
  value in its own side's XTI field, and never by the other side's.
- The `xdm.intermediate.host.*` arrays are not judged, though a different hop in
  one has an XTI home (above).
- A process create named by a vendor string rather than
  `XDM_CONST.OPERATION_TYPE_PROCESS_CREATE` is not recognised, and a creator's
  hash is not told from the created process's, which is why that shape is a
  question.
- Hash case and a trailing dot are not judged: case cannot be read from the
  rule's text. Nor is a capture whose width varies or cannot be read: a range
  (`{32,64}`), a `?`, `*` or `+`, or alternatives of different widths.
- A pad where nothing is carried is not judged. Measured over both corpora on
  2026-11-14, no rule pads one of the eleven fields only this tier requires.
- The web shape judges no URL field in a statement that derives no URL category
  from the record: measured, most such URLs are a link the record mentions or an
  origin-form path, so a forward proxy that logs no category, Squid's shape, is
  missed. Nor does it judge `xdm.network.tls.server_name` or
  `xdm.target.domain`, which a certificate's name and an account's domain share.
  It reads no URL's value, so whether a URL carries a host is not seen, and nor
  is the record's direction, which is why the host wording is a question.
  Another value in `xdm.target.host.fqdn` satisfies it, and the NOT MAPPED answer
  covers every statement of the block it heads, not one record class.
- Two false positives are declared rather than patched, each reported though no
  client requested the host:
  - a link a message carries, written to `xdm.network.http.domain` or, beside a
    category, to a URL field (upstream Fortimail's categorised link, a finding;
    the AzureEventsHub pack's `EmailUrlInfo` domain, a question). A link in a
    message has no XTI home on a mail record, so leave it;
  - navigation in the reporting device's own management or user interface
    (upstream ClearswiftDLP's User Interface Service log, a finding). Its URL
    names the device, so never mirror a management-UI URL's host (O7).

  Excluding statements that write mail fields would drop one true hit (Menlo
  Security) with two false ones (Fortimail, and Clearswift, which is false for
  its UI, not for its mail fields), and would still miss the AzureEventsHub
  question, whose statement writes none. That signal would match by
  coincidence, so neither case is patched.
