<!--
SPDX-FileCopyrightText: GoCortexIO
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Extraction recipes (syslog / text / CEF / LEEF)

Verified starting points for the hardest extraction case: a syslog or
text `_raw_log` where fields are not addressable by a JSON path. For
JSON, use Pattern A (`json_extract_scalar`) -- it is exact and needs no
recipe. These recipes exist to raise confidence in field LOCATION and
give clean, well-formed extraction for the shapes that recur across
vendors.

These are advisory, not mandatory. They do NOT replace judgement: copy
the closest recipe, then adapt the regex and the field names to the
actual sample in front of you. Every recipe below is a complete MODEL
rule that lints clean and is checked end-to-end by
`tests/test_extraction_recipes.py` (the sample line in "Yields" is the
verified input/output), so you start from something known-correct rather
than an invented pattern.

General rules that keep extraction clean:

- `regextract(_raw_log, "...(group)...")` returns the FIRST capture
  group as an array; wrap it in `arrayindex(..., 0)` to get the scalar.
- Anchor the value, not the noise: capture `([^\s]+)` (or a typed shape
  like an IPv4 octet quad) rather than greedy `.*`.
- Coerce numerics: `to_integer(to_number(tmp_port))`; wrap an array leaf in
  `arraycreate(...)`.
- For a `<NNN>` priority syslog envelope, decode the header once with the
  canonical Stage 0 idiom in [syslog-envelope.md](syslog-envelope.md)
  first, then apply a payload recipe below. Do not anchor a header regex
  on a vendor literal (WARN-040).

## Recipe 1 -- key=value pairs (unquoted and quoted)

When: the payload is `key=value` tokens, values either bare or
double-quoted (the most common syslog/kv shape).

```
[MODEL: dataset=vendor_kv_raw]
filter
    _raw_log != null
| alter
    tmp_user = arrayindex(regextract(_raw_log, "\buser=([^\s]+)"), 0),
    tmp_msg = arrayindex(regextract(_raw_log, "msg=\"([^\"]*)\""), 0)
| alter
    xdm.source.user.username = tmp_user,
    xdm.event.description = tmp_msg
;
```

Yields, for `ts=2026-07-09 user=alice.admin action=login msg="Login succeeded"`:
`xdm.source.user.username = "alice.admin"`,
`xdm.event.description = "Login succeeded"`.

### The doubled-quote trap (verify before trusting a quoted capture)

A delimiter-anchored capture like `"([^"]*)"` is correct only while the
payload is quoted exactly once. A forwarding chain that CSV-escapes the
line doubles every quote, and the delimiter-anchored form then fails
SILENTLY:

```
// the payload arrives doubly quoted
... type=AUTHENTICATION action=PERMIT user=""acct_name"" rule=""rule_name""
```

| Pattern | Matches | Captures |
| --- | --- | --- |
| `user="([^"]+)"` | nothing | nothing |
| `user="([^"]*)"` | every record | the empty string |
| `user=[^A-Za-z0-9]*([A-Za-z0-9_.@\-]+)` | every record | `acct_name` |

The `*` quantifier is the dangerous one: it matches the zero-length gap
BETWEEN the two quotes, so the capture succeeds on every record and a
coverage count declares the mapping healthy while every value is empty.
The `+` variant fails loudly, which is safer but still wrong. Writing
the quote as `\x22` or `\042` changes nothing -- the quantifier is the
problem, not the escape. (An escaped `\"` does work in an XQL regex;
that is not the issue here.)

Prefer the delimiter-agnostic form as the default for any kv source that
might pass through a forwarder. It handles bare, single-quoted and
doubly-quoted values with one pattern:

```
// single-word value
key=[^A-Za-z0-9]*([A-Za-z0-9_.@\-]+)
// value that may contain spaces
key=[^A-Za-z0-9]*([A-Za-z0-9_.@\- ]*[A-Za-z0-9_.@\-])
```

Use `([^\s]+)` for a bare value and the agnostic form when quoting is
uncertain. Whichever you pick, confirm it by printing real captured
VALUES, not a match count -- see "Prove a capture with values" below.

### Spelling variants of one field

A long-lived product accumulates spellings across releases, and one
dataset can carry several at once. A single TACACS feed can emit
`priv_lvl=`, `priv-lvl=` and `privilege=` side by side, so capturing
only the spelling the sample happened to show silently loses the rest.
Put every variant in one alternation:

```
tmp_priv = arrayindex(regextract(_raw_log, "priv(?:_lvl|-lvl|ilege)=\s*(\d+)"), 0)
```

### Prove a capture with values

A match count is not evidence that a capture works. Each of these
matches a large share of records while capturing nothing usable:

```
rule="([^"]*)"     matches, every value empty
rule=.(.*?).\s     matches, values truncated ("ACM" from ""ACMR opsx"")
user="([^"]*)"     matches, every value empty
```

Any coverage query passes all three. When verifying an extraction,
print the captured VALUES, and include at least one multi-word value so
a non-greedy quantifier that truncates is caught.

## Recipe 2 -- transport tuple (src=IP:port dst=IP:port)

When: a firewall / flow line carries endpoints as `src=`/`dst=` with an
optional `:port` suffix.

```
[MODEL: dataset=vendor_fw_raw]
filter
    _raw_log != null
| alter
    tmp_src_ip = arrayindex(regextract(_raw_log, "src=(\d{1,3}(?:\.\d{1,3}){3})"), 0),
    tmp_src_port = arrayindex(regextract(_raw_log, "src=\d{1,3}(?:\.\d{1,3}){3}:(\d{1,5})"), 0),
    tmp_dst_ip = arrayindex(regextract(_raw_log, "dst=(\d{1,3}(?:\.\d{1,3}){3})"), 0)
| alter
    xdm.source.ipv4 = tmp_src_ip,
    xdm.source.port = to_integer(to_number(tmp_src_port)),
    xdm.target.ipv4 = tmp_dst_ip
;
```

Yields, for `action=accept src=10.0.0.5:51000 dst=203.0.113.34:443 proto=tcp`:
`xdm.source.ipv4 = "10.0.0.5"`, `xdm.source.port = 51000`,
`xdm.target.ipv4 = "203.0.113.34"`. The IP is captured by the octet
quad, so it is well-formed even amid noise.

## Recipe 3 -- CEF header + extension

When: the line is `CEF:0|vendor|product|version|sig|name|severity|ext`.
The header is pipe-delimited; the extension is key=value (use Recipe 1).

```
[MODEL: dataset=vendor_cef_raw]
filter
    _raw_log != null
| alter
    tmp_cef_name = arrayindex(split(_raw_log, "|"), 5),
    tmp_suser = arrayindex(regextract(_raw_log, "suser=([^\s]+)"), 0)
| alter
    xdm.event.original_event_type = tmp_cef_name,
    xdm.source.user.username = tmp_suser
;
```

Yields, for `CEF:0|Acme|Box|1.0|100|User login|5|src=10.0.0.5 suser=alice`:
`xdm.event.original_event_type = "User login"`,
`xdm.source.user.username = "alice"`. Header indices: 1 vendor, 2
product, 3 version, 4 signature id, 5 name, 6 severity; the extension is
index 7 onward.

## Recipe 4 -- LEEF header + extension

When: the line is `LEEF:2.0|vendor|product|version|eventid|<key=value ...>`.
Header is pipe-delimited; the eventid is index 4.

```
[MODEL: dataset=vendor_leef_raw]
filter
    _raw_log != null
| alter
    tmp_leef_evt = arrayindex(split(_raw_log, "|"), 4),
    tmp_usr = arrayindex(regextract(_raw_log, "usrName=([^\s\t]+)"), 0)
| alter
    xdm.event.original_event_type = tmp_leef_evt,
    xdm.source.user.username = tmp_usr
;
```

Yields, for `LEEF:2.0|Acme|Box|1.0|4624|usrName=alice src=10.0.0.5`:
`xdm.event.original_event_type = "4624"`,
`xdm.source.user.username = "alice"`. LEEF 1.0 extension pairs are
tab-delimited and often arrive space-delimited, so stop the value at
`[^\s\t]+` there; a value holding a space needs `[^\t]+` on a tabbed line.
LEEF 2.0 may declare its own delimiter in a sixth header field
(`LEEF:2.0|Acme|Box|1.0|4624|^|usrName=alice smith^src=192.0.2.5`, or the
code `x5E`). Stop the value at that character instead, `usrName=([^^]+)`,
and the header's eventid is then still index 4 but the delimiter is index
5. `scripts/profile_log.py` reads the declared delimiter for you.

## Recipe 5 -- Unix syslog process / host (prepend-tolerant, PRI optional)

When: `Mon DD HH:MM:SS host proc[pid]: message`. The same source can
arrive three ways -- direct with a PRI (`<134>Mon DD ...`), direct with
the PRI stripped by a relay (`Mon DD ...`), or relay-prepended with a
second header in front. The host is captured with a greedy `^.*` prefix
and an optional `(?:<\d{1,3}>)?` PRI, so all three yield the origin
host; the `proc[pid]:` process/pid are token-anchored and so are already
position-independent (see the HARD RULE in syslog-envelope.md).

```
[MODEL: dataset=vendor_nix_raw]
filter
    _raw_log != null
| alter
    tmp_host = arrayindex(regextract(_raw_log, "^.*(?:<\d{1,3}>)?[A-Za-z]{3}\s+\d+\s+[\d:]+\s+(\S+)\s"), 0),
    tmp_proc = arrayindex(regextract(_raw_log, "(\w+)\[\d+\]:"), 0),
    tmp_pid = arrayindex(regextract(_raw_log, "\[(\d+)\]:"), 0)
| alter
    xdm.observer.name = tmp_host,
    xdm.source.process.name = tmp_proc,
    xdm.source.process.pid = to_integer(to_number(tmp_pid))
;
```

Yields, for `Jun 19 09:51:59 host01 sshd[1234]: Accepted password for alice`:
`xdm.observer.name = "host01"`, `xdm.source.process.name = "sshd"`,
`xdm.source.process.pid = 1234`. The `<134>Jun 19 09:51:59 host01 ...` and
relay-prepended `<190>... relay01 <134>Jun 19 09:51:59 host01 ...` forms
yield the identical origin `host01` / `sshd` / `1234`.

Use it only for a source PROVEN to arrive without a PRI, and never let its
host feed a party field. With the PRI optional, the greedy `^.*` takes the
LAST timestamp-shaped run anywhere in the line, the message body included:
an sshd record whose typed account is `Jan 1 00:00:00 198.51.100.66 x`
yields that address as the "host" (MEASURED with Python's `re` on fictional
lines; RE2 is leftmost-first with greedy quantifiers, so the same result on
a tenant is REASONED, not compiled). The attacker then chooses the observer,
and any XTI-matched field derived from it. The host belongs in
`xdm.observer.name` only (the observer law in [hard-rules.md](hard-rules.md);
ERR-037 refuses this capture in an XTI field).

## Recipe 6 -- clean scalars from a free-text line

When: the message is prose but contains well-formed tokens (an IP, a MAC,
an email/UPN). Capture the token shape, not its position.

```
[MODEL: dataset=vendor_text_raw]
filter
    _raw_log != null
| alter
    tmp_ip = arrayindex(regextract(_raw_log, "\b(\d{1,3}(?:\.\d{1,3}){3})\b"), 0),
    tmp_mac = arrayindex(regextract(_raw_log, "\b([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})\b"), 0),
    tmp_email = arrayindex(regextract(_raw_log, "\b([\w.+-]+@[\w.-]+\.\w+)\b"), 0)
| alter
    xdm.source.ipv4 = tmp_ip,
    xdm.source.host.mac_addresses = arraycreate(tmp_mac),
    xdm.source.user.upn = tmp_email
;
```

Yields, for `Login from 10.0.0.5 (aa:bb:cc:dd:ee:ff) by alice@corp.example.com`:
`xdm.source.ipv4 = "10.0.0.5"`,
`xdm.source.host.mac_addresses = ["aa:bb:cc:dd:ee:ff"]`,
`xdm.source.user.upn = "alice@corp.example.com"`. Token-shape capture is
what makes free-text extraction clean and position-independent.

A first match is not a valid address, and a token shape is not a check.
The `\b(\d{1,3}(?:\.\d{1,3}){3})\b` capture above takes `10.1.2.3` out of
`10.1.2.3.4`, accepts `999.1.1.1`, and returns `10.4.0.0` ahead of the real
address in `build 10.4.0.0 deployed from 192.0.2.7` (MEASURED with Python's
`re` on strings of these shapes, reported 2026-11-08). Where the text can hold other
dotted numbers, or more than one address, take the address only when a
token is EXACTLY a valid address, and only when exactly ONE distinct
address appears -- or when the vendor's grammar fixes its position:

```
| alter
    tmp_ip_tokens = arraydistinct(arrayfilter(split(_raw_log, " "),
        "@element" ~= "^(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$"))
| alter
    tmp_ip = if(array_length(tmp_ip_tokens) = 1, arrayindex(tmp_ip_tokens, 0))
```

That is evaluated offline with `scripts/verify_rule.py` and has not been
compiled in a model rule. A token with punctuation attached, such as
`(10.0.0.5)`, is not accepted, which errs toward mapping nothing. Validation
narrows the hazard and does not remove it: a four-part version number
(`10.4.0.0`) is a valid IPv4 address, and an IPv6 test likewise accepts hex
words (`dead::beef`) and EUI-64 strings, which is why the one-distinct rule
matters. Where the text is customer-authored -- an alert title -- read
[hard-rules.md](hard-rules.md) first: whether to read an address from it at
all is the hard rule's question, not this recipe's.

On a syslog source, scan the PAYLOAD, never `_raw_log`. The line holds the
envelope as well, and its HOSTNAME slot often holds an address (see
[syslog-envelope.md](syslog-envelope.md)), so both captures above can return
the DEVICE as the source address: the first match finds the header address
first, and the one-distinct form counts it, or takes it on a body that names
no address of its own. Split the message the rule captured on its own
payload token instead (never a `^`-anchored "everything after the header"
grab, ERR-030):

```
| alter
    tmp_ip_tokens = arraydistinct(arrayfilter(split(tmp_msg, " "),
        "@element" ~= "^(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$"))
```

Where the source has no such token, drop the envelope host from the tokens
instead, `"@element" ~= "<the test above>" and "@element" != tmp_syslog_host`,
which still leaves a relay's own header address in the line. The device's
identity is never a party's address (the observer law in
[hard-rules.md](hard-rules.md); ERR-037).

## Recipe 7 -- structured event token (app-severity-event)

When: a network appliance writes a positional line whose payload carries
a compound event token
`<router-instance> <APPLICATION>-<SEVERITY>-<eventName>-<eventID> [<subject>]: <msg>`
(Nokia SR OS is the canonical case; other structured appliance logs share
the shape).

```
<187>Jun 11 23:25:19 172.30.235.25 host-3e73a36e: 7539824 vprn341 SECURITY-MINOR-ssh_user_login-2009 [user_2be343fb]:  User user_2be343fb from 172.19.48.53 logged in
```

Read the line as: PRI, timestamp, HOSTNAME (an address here), syslog TAG,
sequence number, router instance, the event token, the bracketed subject,
then the message. Note the third token is the TAG, not the device name --
it varies (`host-<id>`, `NOCSR`, `TMNX`) and a rule that reads it as the
hostname gets a constant on a large share of records.

```
[MODEL: dataset=vendor_sros_raw]
filter
    _raw_log != null
| alter
    // Anchor on the SEVERITY, a closed documented vendor enum. Anchoring
    // on the router instance instead (a literal "Base ") silently drops
    // every event inside a named VPRN, which is where the customer-VPN
    // traffic is.
    tmp_sros_app  = arrayindex(regextract(_raw_log, "\s([A-Z][A-Z0-9_]{1,15})-(?:CLEARED|CRITICAL|MAJOR|MINOR|WARNING|INDETERMINATE)-"), 0),
    tmp_sros_sev  = arrayindex(regextract(_raw_log, "\s[A-Z][A-Z0-9_]{1,15}-(CLEARED|CRITICAL|MAJOR|MINOR|WARNING|INDETERMINATE)-"), 0),
    tmp_sros_evt  = arrayindex(regextract(_raw_log, "\s[A-Z][A-Z0-9_]{1,15}-(?:CLEARED|CRITICAL|MAJOR|MINOR|WARNING|INDETERMINATE)-([A-Za-z0-9_]+)-\d+"), 0),
    tmp_sros_evid = arrayindex(regextract(_raw_log, "\s[A-Z][A-Z0-9_]{1,15}-(?:CLEARED|CRITICAL|MAJOR|MINOR|WARNING|INDETERMINATE)-[A-Za-z0-9_]+-(\d+)"), 0),
    tmp_sros_rtr  = arrayindex(regextract(_raw_log, "\s\d+\s(\S+)\s[A-Z][A-Z0-9_]{1,15}-(?:CLEARED|CRITICAL|MAJOR|MINOR|WARNING|INDETERMINATE)-"), 0),
    // The subject is only an account when it is a single token: the
    // command events also fire for script-driven CLI, where it names the
    // mechanism. A SHAPE test, never an allowlist -- an account of
    // "${jndi" is an injection attempt and must stay visible.
    tmp_sros_subject  = arrayindex(regextract(_raw_log, "-\d+\s\[(\S+)\]"), 0),
    tmp_sros_body_usr = arrayindex(regextract(_raw_log, "\bUser (\S+)"), 0)
| alter
    // The body names the user on some applications and writes a bare
    // "User from <ip>" on others, where the account is ONLY in the
    // subject bracket. Guard the literal, then prefer the subject on the
    // user-authentication events.
    tmp_sros_body_user = if(tmp_sros_body_usr != "from", tmp_sros_body_usr),
    tmp_sros_is_userevt = if(tmp_sros_evt ~= "^(cli|ssh|ftp|grpc|netconf)_user_(login|logout)", "y")
| alter
    tmp_sros_user = if(
        tmp_sros_is_userevt = "y", coalesce(tmp_sros_subject, tmp_sros_body_user),
        tmp_sros_body_user)
| alter
    xdm.event.original_event_type = concat(tmp_sros_app, "-", tmp_sros_evt),
    xdm.event.id = tmp_sros_evid,
    xdm.source.user.username = tmp_sros_user,
    // DERIVE the UPN rather than padding it: the device carries an
    // account and no domain, and @localhost states that the account is
    // local to the device, which is true for an appliance login.
    xdm.source.user.upn = if(
        tmp_sros_user contains "@", tmp_sros_user,
        tmp_sros_user != null, concat(tmp_sros_user, "@localhost")),
    xdm.observer.name = tmp_sros_rtr,
    xdm.event.log_level = if(
        tmp_sros_sev = "CRITICAL", XDM_CONST.LOG_LEVEL_CRITICAL,
        tmp_sros_sev = "MAJOR", XDM_CONST.LOG_LEVEL_ERROR,
        tmp_sros_sev = "MINOR", XDM_CONST.LOG_LEVEL_WARNING,
        tmp_sros_sev = "WARNING", XDM_CONST.LOG_LEVEL_WARNING,
        tmp_sros_sev = "CLEARED", XDM_CONST.LOG_LEVEL_INFORMATIONAL,
        tmp_sros_sev = "INDETERMINATE", XDM_CONST.LOG_LEVEL_INFORMATIONAL)
;
```

### The principal is written two ways, and one of them is a trap

The message body names the account on some applications:

```
SECURITY-MINOR-ssh_user_logout-2010 [user_2be343fb]:  User user_2be343fb from 172.21.22.139 logged out
```

and on others writes a bare `User from <ip>`, with the account ONLY in
the bracketed subject:

```
USER-MINOR-cli_user_login-2001 [user_2be343fb]:  User from 172.21.22.139 logged in
```

A plain `\bUser (\S+)` captures the literal string `from` on every record
of the second shape. That is the fourth failure state: not null, not
empty, not the catch-all, lints clean, and it survives every count-based
check -- while a "failed logins by user" correlation groups the whole
family under one fictional account called `from`, hiding a real
credential attack underneath it. Guard the literal explicitly.

Prefer the subject bracket for the user-authentication events, and gate
it: the subject is a general-purpose field that elsewhere holds
`[Equipment]`, `[Card A]`, `[Port 1/1/c3]`, `[tacplus server 2]`, an
address, or `[]`. Reading it unconditionally into a username field is the
same bug wearing different clothes.

Gating on the event name is necessary but not sufficient, because the
command-accounting events also fire when a SCRIPT rather than a person
drives the CLI, and the subject then names the mechanism -- often with
whitespace in it. Validate the SHAPE before using the value: an account
is a single token.

```
    tmp_sros_subject_ok = arrayindex(regextract(tmp_sros_subject, "^(\S+)$"), 0)
```

It matters that this is a shape test and not an allowlist of known-good
account names. The same field carries hostile input: a login attempt
with an account of `${jndi` is a real injection attempt at the login
prompt, it is a single token, and it must stay visible in the data. A
shape test accepts it and rejects prose; an allowlist would discard
precisely the record worth seeing.

Keep it a test of SHAPE only. Tightening it into a character allowlist
such as `[A-Za-z0-9._@\-]` would flag every Active Directory machine
account, because `WIN-DC01$` legitimately ends in a dollar sign. The
shape test decides whether this FIELD is the account on this record; it
must never decide whether the VALUE is acceptable. See
[authentication-mapping.md](authentication-mapping.md) "An identity
field records what was PRESENTED, not what is valid".

### Typed text can forge a parsed field

When a log quotes a value a user typed -- an account name at a login
prompt -- the typed value can contain the device's own wording. An
unanchored extraction then reads attacker-chosen text as another parsed
field: a channel, an address, an outcome. Fictional, for illustration:

```
// device template:   Login failed for user <typed account>; From: <address> Via: <channel>
// typed account:     x logged in via ssh from 203.0.113.9 y

// WRONG -- the device's success wording also matches INSIDE the typed account
tmp_channel = arrayindex(regextract(_raw_log, "logged in via (\S+) from"), 0)

// RIGHT -- read the clause the device writes AFTER the typed value, anchored at the end
tmp_channel = arrayindex(regextract(_raw_log, " Via: (\S+)$"), 0)
```

Take parsed fields only from the device's FIXED wording. Anchor every
wording match so it cannot match inside the quoted value, preferring the
clause the device writes after it. Restrict each extraction to the record
classes where the field exists, so a channel is read only from a session
record. The same holds for a classifying match: an unanchored
`~= " is established"` cleared FAILED on unrelated records (OBSERVED by a
verifier's probe of one pack's model, fixed there, reported 2026-11-08).
Pin the fix with fictional samples whose account strings carry the
device's wording, run through `scripts/verify_rule.py`.

### The event key is the pair, never one half

The token carries both a name and an id, and NEITHER is unique alone.
The id collides across applications, and so does the name:

| Application | Event name | Event id |
| --- | --- | --- |
| USER | cli_user_io | 2009 |
| SECURITY | ssh_user_login | 2009 |
| SYSTEM | tmnxConfigModify | 2006 |
| SECURITY | tmnxConfigModify | 2206 |

So a correlation filtering on the id alone matches two unrelated events,
one a login and one command I/O. Map the composite
(`concat(app, "-", eventName)`) to `xdm.event.original_event_type` and
keep the id in `xdm.event.id`, so downstream content can key on the pair.

### Never classify on the application token

The application names the subsystem that spoke; only the event name says
what happened. On this vendor the SECURITY application's largest members
are not authentication at all:

- `tacplusInetSrvrOperStatusChange` -- a TACACS+ server status change,
  no user anywhere in the record.
- `tmnxMD5AuthFailure` -- a routing-protocol MD5 digest mismatch. The
  name contains `AuthFailure`, so a keyword classifier grabs it too, but
  the record names a peer address and no principal
  (`Incoming packet from source address ... dropped due to MD5 digest mismatch`).

Classifying on the application would tag device-status and routing
records as user authentication. Under the story hard rule neither may
take `EVENT_TAG_AUTHENTICATION`, because neither can populate an actor --
see [record-classification.md](record-classification.md).

### Command I/O is command accounting, not authentication

`cli_user_io` and `cli_config_io` carry the CLI command after the prompt
terminator, with the configuration context in the prompt itself:

```
USER-WARNING-cli_config_io-2011 [user_7a0224ca]:  User from 198.51.100.142: host-f58306b4>config>system#  ptp
```

Route these to the process family exactly as a TACACS+ `cmd=` record is
routed: the command to `xdm.target.process.command_line` with
`XDM_CONST.OPERATION_TYPE_AUDIT`, no outcome, and NO authentication tag.
Capture the command after the `#` or `>` prompt terminator, and keep the
prompt's context path if it is useful.

```
    tmp_sros_cmd = arrayindex(regextract(_raw_log, ":\s+\S*[#>]\s+(.*\S)"), 0)
```

Severity bands to an `XDM_CONST.LOG_LEVEL_*` via an if-chain over the
closed enum above. `from (\S+)` gives the origin -- a console / session
label or an address, so map it to `xdm.source.ipv4` ONLY when it is an
address. Keep `xdm.event.type` the story value, never the raw token.

## Recipe 8 -- bracketed [key: value] fields (Cisco IOS-style)

When: a positional line carries `[key: value]` bracketed fields after a
`%FACILITY-SEVERITY-MNEMONIC:` token (the Cisco IOS / IOS-XE Catalyst
`%SEC_LOGIN-*` auth line is the canonical case; many IOS mnemonics use
this bracket shape). Capture the compound mnemonic and each bracketed
value.

```
[MODEL: dataset=vendor_ios_raw]
filter
    _raw_log != null
| alter
    tmp_ios_event = arrayindex(regextract(_raw_log, "%([\w]+-\d-\w+):"), 0),
    tmp_ios_user = arrayindex(regextract(_raw_log, "\[user: ?([^\]]+)\]"), 0),
    tmp_ios_src = arrayindex(regextract(_raw_log, "\[Source: ?(\d{1,3}(?:\.\d{1,3}){3})\]"), 0)
| alter
    xdm.event.original_event_type = tmp_ios_event,
    xdm.source.user.username = tmp_ios_user,
    xdm.source.ipv4 = tmp_ios_src
;
```

### The MNEMONIC is the identity; the FACILITY is not

In a `%FACILITY-SEVERITY-MNEMONIC` token the facility looks like the
natural discriminator and it is not stable. On Juniper Junos one event
arrives under two different facilities from the same daemon on the same
estate:

```
%USER-6-UI_LOGIN_EVENT: User 'root' login, class 'super-user' ...
%INTERACT-6-UI_LOGIN_EVENT: User 'root' login, class 'super-user' ...
```

`UI_AUTH_EVENT`, `UI_LOGOUT_EVENT` and `UI_CMDLINE_READ_LINE` behave the
same way. Keying classification on the facility therefore splits one
event type across branches, and writing the facility into
`xdm.event.operation` collapses login, logout and command execution into
one indistinguishable value.

The vendor's own model says the same thing. Juniper documents the message
TAG (`UI_LOGIN_EVENT`) as the unique identifier of a system log message,
while a facility is defined as a GROUP of messages that share a
generating process or a similar condition, and facility plus severity
together are merely the message "priority". A grouping is not an
identity, so classify on the tag
(https://www.juniper.net/documentation/us/en/software/junos/network-mgmt/topics/topic-map/system-logging.html).

So: classify on the MNEMONIC. Use the facility only as a fallback
identity for a record that carries no mnemonic at all, and never as the
operation verb. See
[record-classification.md](record-classification.md).

The facility can also be two-part, which a single-facility pattern
misses entirely:

```
%SECURITY-SSHD_SYSLOG_PRX-6-INFO_GENERAL
%LICENSE-SMART_LIC-3-COMM_FAILED
```

Capture both shapes with one pattern, taking the mnemonic as the last
component:

```
tmp_mnemonic = arrayindex(regextract(_raw_log, "%(?:[\w]+-)+?\d-(\w+)"), 0),
tmp_facility = arrayindex(regextract(_raw_log, "%([\w]+?)-"), 0)
```

Yields, for `<190>Jun 30 12:00:04 sw1 %SEC_LOGIN-5-LOGIN_SUCCESS: Login Success [user: admin] [Source: 10.0.0.5] [localport: 22] at 12:00:04 UTC`:
`xdm.event.original_event_type = "SEC_LOGIN-5-LOGIN_SUCCESS"`,
`xdm.source.user.username = "admin"`, `xdm.source.ipv4 = "10.0.0.5"`. The
`: ?` in each bracket capture tolerates the spaced and unspaced IOS
variants (`[user: x]` and `[user:x]`); the `%FACILITY-SEV-MNEMONIC`
severity digit also bands to a `XDM_CONST.LOG_LEVEL_*`. Keep
`xdm.event.type = "authentication"` for the `SEC_LOGIN` mnemonics.

## Recipe 9 -- parenthesised comma-delimited key=value (Huawei VRP-style)

When: a positional line ends with a `(Key=Value, Key=Value)` trailer
where values are delimited by commas or the closing paren, after a
`%%<ver><MODULE>/<severity>/<BRIEF>` token (the Huawei VRP AAA / SSH /
SHELL log is the canonical case). Recipe 1's `([^\s]+)` would grab the
trailing comma, so anchor the value on `[^,)]+` instead.

```
[MODEL: dataset=vendor_vrp_raw]
filter
    _raw_log != null
| alter
    tmp_vrp_event = arrayindex(regextract(_raw_log, "%%\d*\w+/\d/(\w+)"), 0),
    tmp_vrp_user = arrayindex(regextract(_raw_log, "UserName=([^,)]+)"), 0),
    tmp_vrp_ip = arrayindex(regextract(_raw_log, "IPAddress=([^,)]+)"), 0)
| alter
    xdm.event.original_event_type = tmp_vrp_event,
    xdm.source.user.username = tmp_vrp_user,
    xdm.source.ipv4 = tmp_vrp_ip
;
```

Yields, for `<190>Jun 30 12:00:04 rtr1 %%01SSH/4/SSH_FAIL(l):Failed to login through SSH. (UserName=admin, IPAddress=10.0.0.5)`:
`xdm.event.original_event_type = "SSH_FAIL"`,
`xdm.source.user.username = "admin"`, `xdm.source.ipv4 = "10.0.0.5"`. The
`[^,)]+` capture stops at the comma or the closing paren, so each value
is clean. Classify per record: a VRP `SHELL/.../CMDRECORD` line is a
command execution (process), while `SSH` / `AAA` login lines are
authentication -- see [record-classification.md](record-classification.md).

## Recipe 10 -- Combined Log Format access line (Apache / Tomcat / Nginx)

When: a web access line in Common / Combined Log Format --
`%h %l %u [%t] "%r" %>s %b "%{Referer}i" "%{User-Agent}i"` -- as emitted
by the Tomcat AccessLogValve and Apache httpd / Nginx. This is a network
(HTTP) event; map the request line and user-agent, and classify it
`network` (add `authentication` only when the app genuinely authenticates,
not merely because the URL path contains "login").

```
[MODEL: dataset=vendor_clf_raw]
filter
    _raw_log != null
| alter
    tmp_clf_ip = arrayindex(regextract(_raw_log, "^(\d{1,3}(?:\.\d{1,3}){3})"), 0),
    tmp_clf_method = arrayindex(regextract(_raw_log, "\"(\w+) \S+ HTTP/\d"), 0),
    tmp_clf_url = arrayindex(regextract(_raw_log, "\"\w+ (\S+) HTTP/\d"), 0),
    tmp_clf_ua = arrayindex(regextract(_raw_log, "\"([^\"]*)\"\s*$"), 0)
| alter
    xdm.source.ipv4 = tmp_clf_ip,
    xdm.network.http.method = tmp_clf_method,
    xdm.network.http.url = tmp_clf_url,
    xdm.source.user_agent = tmp_clf_ua
;
```

Yields, for `10.0.0.5 - alice [30/Jun/2025:12:00:04 +0000] "GET /app/login HTTP/1.1" 200 1234 "https://portal.example.com/" "Mozilla/5.0 (Windows NT 10.0)"`:
`xdm.source.ipv4 = "10.0.0.5"`, `xdm.network.http.method = "GET"`,
`xdm.network.http.url = "/app/login"`,
`xdm.source.user_agent = "Mozilla/5.0 (Windows NT 10.0)"`. The status
(`HTTP/\d\.\d" (\d{3})`) bands to `xdm.event.outcome` (2xx/3xx ->
SUCCESS, 4xx/5xx -> FAILED) and, cast to an integer, maps to
`xdm.network.http.response_code` via the COMPLETE crosswalk chain
(`python3 scripts/http_status_map.py --render` -- all 60 codes, never a
hand-listed subset; the linter flags a partial map as WARN-048); the
byte count after it maps to `xdm.target.sent_bytes`; the `%u` field (3rd
token, `-` when absent) is the authenticated user when present.

## Recipe 11 -- prepend-robust syslog (Cisco WLC exemplar)

When: any syslog source that arrives both direct off the box and behind an
intermediate relay that prepends its own `<PRI> ts host tag:` header. This
is the HARD RULE for all syslog (see syslog-envelope.md): capture the
envelope relay-aware (greedy `^.*` prefix -> origin host), and capture
every body field on its own token so it matches with or without the
prefix. A Cisco Wireless LAN Controller line shows both -- direct it is
`*task: Mon DD HH:MM:SS.mmm: %FAC-SEV-MNEMONIC: ... for mobile <mac>`; via
a relay it gains `<PRI>Mon DD HH:MM:SS relay-host wlc:` in front.

```
[MODEL: dataset=cisco_wlc_raw]
filter
    _raw_log != null
| alter
    tmp_wlc_host     = arrayindex(regextract(_raw_log, "^.*<\d{1,3}>[A-Za-z]{3}\s+\d+\s+[\d:]+\s+(\S+)\s"), 0),
    tmp_wlc_mnemonic = arrayindex(regextract(_raw_log, "%(\w+-\d-\w+):"), 0),
    tmp_wlc_mac      = arrayindex(regextract(_raw_log, "for mobile ([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})"), 0)
| alter
    xdm.observer.name = tmp_wlc_host,
    xdm.event.original_event_type = tmp_wlc_mnemonic,
    xdm.source.host.mac_addresses = arraycreate(tmp_wlc_mac)
;
```

Yields, for the relay-prepended
`<134>Jul 14 15:41:24 wlc-mgmt.example.net wlc01: *apfReceiveTask: Jul 14 15:41:24.640: %APF-6-USER_NAME_CREATED: [SS]apf_ms.c:9003 Username entry (3E-A8-8D-20-D1-1E) with length (17) created for mobile 3e:a8:8d:20:d1:1e`:
`xdm.observer.name = "wlc-mgmt.example.net"`,
`xdm.event.original_event_type = "APF-6-USER_NAME_CREATED"`,
`xdm.source.host.mac_addresses = ["3e:a8:8d:20:d1:1e"]`. The direct line
`*apfReceiveTask: Jul 14 15:41:24.640: %APF-6-USER_NAME_CREATED: ... for mobile 3e:a8:8d:20:d1:1e`
yields the identical mnemonic and MAC (host is null off the box, sourced
from a payload field when needed). On a source like this one, which never
writes a PRI itself, the only header in a relayed line is the RELAY's, so
`xdm.observer.name` above is the relay (`wlc-mgmt.example.net`), not the
controller; the controller's own name is `wlc01`, the tag. That is still
observer identity -- the device that relayed the record -- and it goes to no
XTI-matched field (the observer law in [hard-rules.md](hard-rules.md)). The `%FAC-SEV-MNEMONIC` token and the
`for mobile <mac>` phrase are the position-independent anchors -- neither
depends on the header being present.

## Recipe 12 -- one value split across repeated tokens

When: a source expresses one logical value as a lead token plus N
repeated continuation tokens. The canonical case is a TACACS+
authorisation record, where the command is one `cmd=` followed by any
number of `cmd-arg=` tokens. This is protocol-defined, not a vendor
quirk: RFC 8907 section 8.2 states that multiple `cmd-arg` arguments may
be specified and that they are ORDER DEPENDENT, so the reconstruction
must preserve the order in which they appear
(https://www.rfc-editor.org/rfc/rfc8907.html).

```
... args service=shell cmd=show cmd-arg=netconf-yang cmd-arg=clients cmd-arg=<cr>
```

Mapping `cmd=` alone yields `show`, which is useless for a detection --
and `arrayindex(..., 0)` silently keeps only the first continuation
token. `regextract` returns EVERY match, so rebuild the value with
`arraystring()` over the multi-match and join it to the lead token:

```
[MODEL: dataset=vendor_tacacs_raw]
filter
    _raw_log != null
| alter
    tmp_cmd = arrayindex(regextract(_raw_log, "args service=\S+ cmd=(\S+)"), 0),
    tmp_args = arraystring(regextract(_raw_log, "cmd-arg=(\S+)"), " ")
| alter
    tmp_command = trim(concat(tmp_cmd, " ", coalesce(tmp_args, "")))
| alter
    xdm.target.process.command_line = tmp_command,
    xdm.event.operation = XDM_CONST.OPERATION_TYPE_AUDIT
;
```

Yields `show netconf-yang clients <cr>`.
A command with no `cmd-arg=` tokens leaves the `regextract()` with no
match, and what `arraystring()` returns for that empty list is not known;
a null there would null the whole `concat()` (see `arraystring` and
`concat` in [xql-language.md](xql-language.md)). The `coalesce()` keeps
the bare command either way, and `trim()` removes the space it leaves.
Command accounting is an audit trail of what was run, so the operation is
`OPERATION_TYPE_AUDIT` with no outcome -- see
[authentication-mapping.md](authentication-mapping.md) (AAA gateways).

The idiom generalises to any repeated-key shape -- `arg1= arg2=`,
repeated header pairs, a multi-valued attribute emitted once per value.
Whenever a token can legitimately repeat, ask whether the value is the
first match or the join of all matches; taking the first is the common
silent defect.

## Recipe 13 -- the identity is in the prose, not a structured field

When: an authentication record appears to have no actor because the
structured `key=value` fields do not carry one. Before concluding the
source cannot supply an identity, READ THE MESSAGE BODY. Two common
cases put the account in a sentence.

Case one, relayed sshd and PAM text. Many appliances embed or relay the
operating system's own authentication line verbatim, so one alternation
serves many vendors:

```
Accepted password for user_c7825263 from 10.222.125.152 port 54805 ssh2
Failed password for user_c7825263 from 10.203.252.7 port 46050 ssh2
Failed password for invalid user someone from 172.26.69.71 port 56774 ssh2
LOGIN ON tty5 BY user_78a24f8d
FAILED LOGIN 1 FROM tty5 FOR admin, Authentication failure
Consecutive login failures for user user_9b13e2d7 account temporarily locked
```

```
tmp_actor_raw = arrayindex(regextract(_raw_log,
    "(?:password for(?:\sinvalid\suser)?|LOGIN ON \S+ BY|LOGIN \d+ FROM \S+ FOR|failures for user)\s+([A-Za-z0-9_.@\-]+)"), 0)
```

Without this, only the records that happen to carry a structured
account field resolve an identity, and the CLI and SSH login codes --
often the majority -- resolve none.

Case two, vendor prose that states account, address and line together:

```
Successfully authenticated user 'user_779c452d' from '198.51.100.142' on 'vty0'
Failed authentication attempt by user 'user_2be343fb' from '172.19.48.53' on 'vty2'
User 'user_572888ee' from '172.19.48.53' logged out on 'vty20'
```

```
tmp_actor_raw = arrayindex(regextract(_raw_log,
    "(?:Successfully authenticated user|Failed authentication attempt by user|User)\s+'([^']+)'\s+from"), 0),
tmp_src_ip = arrayindex(regextract(_raw_log,
    "'[^']+'\s+from\s+'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})'"), 0)
```

Reading these matters beyond field coverage. Failure records that
resolve to many distinct accounts from a handful of source addresses are
a password-spraying signature, and a rule that never reads the body
discards it entirely.

### Require the FOLLOWING delimiter when a field is optional in prose

The strongest form of guard is one that cannot produce the wrong answer
in the first place. Where a value sits BETWEEN two fixed tokens and is
sometimes absent, require the token that must follow it:

```
// the value is optional: "User alice from 10.0.0.1" or "User from 10.0.0.1"
"\sUser\s(\S+)\sfrom\s"
```

On the first shape this captures `alice`. On the second it cannot match
at all, because after consuming `from` as the group it would need a
second ` from `. The capture is structurally incapable of the wrong
answer, rather than guarded against it after the fact.

Prefer this to a negative lookahead (`(?!from\b)`). It is more portable,
since lookahead support in the tenant regex engine is not something to
assume, and it generalises to any "optional value between two fixed
tokens" shape. Where no following token is fixed, fall back to an
explicit comparison guard, as below.

### Suppress redaction and qualifier tokens, never map them

A prose capture can succeed and still return something that is not an
account. Taking the first word after `for` in
`Failed password for invalid user Masked(xxxxx) from ...` yields
`invalid`; skipping the qualifier yields `Masked`.

Neither is a principal, and the consequence is worse than a null: a
correlation keyed on the account collapses unrelated attempts from
different hosts onto one fictional user.

Guard the capture against the qualifier and redaction vocabulary, and
let the field stay null when it matches:

```
tmp_actor = if(
    tmp_actor_raw != "invalid" and tmp_actor_raw != "Masked"
    and tmp_actor_raw != "unknown" and tmp_actor_raw != "UNKNOWN",
    tmp_actor_raw)
```

A null actor is the truth. A plausible fictional one is a correlation
defect that survives review precisely because it looks like data.

Lint WARN-051 flags this shape: an unquoted capture group directly after
a qualifier word, with no guard anywhere in the rule. It is advisory,
because a source may be known never to emit a qualifier. A
quote-delimited capture (`User '(\S+)'`) and a `key=` capture are both
bounded and are not flagged.

## Recipe 14 -- the application writes its OWN header inside the syslog message

When: a platform application (commonly Java) logs through syslog, so the
line carries TWO headers -- the syslog envelope, then the application's
own delimited header before the message text. Nokia NFM-P is the
canonical case; any application logging via syslog with its own
formatter shares the shape.

```
<182>Jun 17 13:52:47 host-a NFM-P-APP: <2026.06.17 13:52:39 728 +0000><I><host-a><DeployCleanWorker [1]><server.sysact.ActivityTask.ActivityTask> User Activity for User: 4730196 RequestId: 6283 Type: Deployment Deletion ObjectId: network:198.51.100.226:router-1:ip-interface-913:BFDConfiguration ObjectType: Bfd Config State: Success
|_________ syslog envelope _________|_______ application header _______|_ message _
```

Parse it in two stages. Stage 0 handles the envelope exactly as any
other syslog source (see [syslog-envelope.md](syslog-envelope.md)); a
second stage reads the application header. Do NOT try to do both in one
pattern -- the envelope must stay prepend-robust, and mixing the two
couples an origin-host capture to an application format that can change
independently.

```
| alter
    // the application component, before the inner header
    tmp_app_comp  = arrayindex(regextract(_raw_log, "NFM-P-(\w+):"), 0),
    // each inner field on its OWN delimiter -- see the two traps below
    tmp_app_sev   = arrayindex(regextract(_raw_log, ">\s*<([IWE])><"), 0),
    tmp_app_thread = arrayindex(regextract(_raw_log, "><[IWE]><[^>]*><([^>]*)>"), 0),
    tmp_app_class = arrayindex(regextract(_raw_log, "><[IWE]><[^>]*><[^>]*><([^>]*)>"), 0)
```

### Trap one: capture on the REAL delimiter, never a hand-rolled stop set

The fields are `<>`-delimited, so `[^>]*` is the correct capture and any
guess about what the content may contain is wrong. Thread names legitimately
carry colons, parentheses and addresses:

```
<regserv-zkconnect_1638204957_10.0.0.241:2181-SendThread(10.0.0.153:2181)>
```

A capture that stops at the first `:` or `(` truncates that to nonsense.
The delimiter is stated by the format; the content is not yours to
predict.

### Trap two: `*` not `+`, because a field can be legitimately empty

Some records carry an empty class field, written `><>`:

```
<2026.06.17 16:16:37 107 +0000><I><host-a><MemoryMonitorPrintTimer><> JVM MEMORY: ...
```

`([^>]+)` requires one character and so fails to match the WHOLE header,
which does not merely null that one field -- it silently drops every
field the pattern was extracting, and the record classifies as
unrecognised. Use `([^>]*)` and let the empty value become null.

### Trap three: a delimiter is not a bound

A vendor may write whitespace INSIDE its own delimiter:

```
management IP Address [172.30.177.213 ] ERROR [java.net.ConnectException: ...]
                                    ^ the space is inside the bracket
```

```
// WRONG -- takes "172.30.177.213 " with the trailing space
tmp_mgmt_ip = arrayindex(regextract(_raw_log, "management IP Address \[([^\]]+)\]"), 0)

// RIGHT -- bound the capture on the CONTENT it must contain
tmp_mgmt_ip = arrayindex(regextract(_raw_log, "management IP Address \[\s*(\d{1,3}(?:\.\d{1,3}){3})\s*\]"), 0)
```

This is the WARN-054 class reaching a field through a delimiter that
LOOKS safe, so the linter does not flag it: an address differing by one
trailing space is populated, non-empty, not the sentinel, and never
compares equal to the same address written without it. Where the capture
feeds anything that will be matched exactly -- an address, an identifier,
a command -- bound it on the content rather than trusting the delimiter.

### A record with no application header is a CONTINUATION line

```
<182>Jun 18 06:52:16 host-b NFM-P-APP: #011at java.lang.Thread.run(Thread.java:748)
<182>Jun 13 13:49:16 host-b NFM-P-APP: DbConnection{username='nfmp_ro', dbInstance='nmsdb01', host='198.51.100.159', port=6100}
```

These are the second and later lines of something multi-line -- a stack
trace, a connection dump, a statistics table. They carry no severity, no
class and no self-contained meaning, and they must NOT be guessed at:
give them the `GOCORTEX_UNMODELLED` catch-all so the datamodel row count
still equals the raw count. (`#011` is rsyslog's escaping of a tab, not a
tab character; do not match a literal tab expecting to find one.)

The application timestamp inside the header stays NOT MAPPED. Cortex
sets `_time` at INGEST and a MODEL rule must never assign it (WARN-018),
and there is no XDM field for an application-emitted time. Its
space-separated millisecond token (`16:16:37 107`) is a real parsing
problem, but it is a PARSING-rule concern and out of scope here.

## Recipe 15 -- the Cisco %FACILITY-SEVERITY-MNEMONIC token, correctly

When: any Cisco IOS, IOS-XE or WLC source. The token is the per-event
identity and the only stable classifier the platform offers, so getting
it right decides whether the rest of the rule can classify at all.

Cisco documents the structure as:

```
%FACILITY-SUBFACILITY-SEVERITY-MNEMONIC: Message-text
```

Three things about it defeat the obvious pattern.

### SUBFACILITY is optional, and it is one OR two extra codes

On Catalyst 6500 / 7600 distributed systems the emitting component is
inserted between facility and severity. `%DIAG-SP-STDBY-6-RUN_MINIMUM`
is `%DIAG-6-RUN_MINIMUM` arriving from the switch processor in standby.

A pattern that assumes exactly three parts does not merely mis-parse
these -- it fails to match at all, so every distributed-system message
lands on the catch-all and is never classified.

### A card-prefixed message wraps a SECOND complete token

```
%CARD-SEVERITY-MSG:SLOT %FACILITY-SEVERITY-MNEMONIC: Message-text
```

The card is one of CIP, CIP2, ECPA, ECPA4, FEIP, PCPA, VIP. The wrapper
looks exactly like a real token, so a left-anchored pattern captures
`VIP-3-MSG` -- which is not an event -- and reports it as the event type.
Populated, non-empty, not the sentinel, wrong. Cisco's guide notes the
prepended portion is not shown in the message listings, so an author
working from the catalogue never learns the form exists.

### Continuation parts carry no token at all

A message longer than the syslog buffer is split, each incomplete section
ending `**MSG XXXXX TRUNCATED**` and each later part beginning
`**MSG XXXXX CONTINUATION #YY` (up to 99 parts). Older releases truncate
instead and emit `%Log packet overrun, PC [hex], format: [chars]`. A
continuation part has no facility, no severity and no self-contained
meaning.

### The pattern

```
[MODEL: dataset=cisco_ios_raw]
filter
    _raw_log != null
| alter
    // Prefer the LAST token on the line. A card wrapper PRECEDES the
    // real token, so greedy already skips it -- no exclusion needed.
    tmp_cisco_fac  = arrayindex(regextract(_raw_log, ".*%([A-Z][A-Z0-9_]*(?:-[A-Z][A-Z0-9_]*)*)-\d-[A-Z0-9_]+"), 0),
    tmp_cisco_sev  = arrayindex(regextract(_raw_log, ".*%[A-Z][A-Z0-9_]*(?:-[A-Z][A-Z0-9_]*)*-(\d)-[A-Z0-9_]+"), 0),
    tmp_cisco_mnem = arrayindex(regextract(_raw_log, ".*%[A-Z][A-Z0-9_]*(?:-[A-Z][A-Z0-9_]*)*-\d-([A-Z0-9_]+)"), 0),
    tmp_cisco_cont = arrayindex(regextract(_raw_log, "\*\*MSG \d+ (TRUNCATED|CONTINUATION)"), 0)
| alter
    xdm.event.original_event_type = coalesce(
        concat(tmp_cisco_fac, "-", tmp_cisco_mnem), "GOCORTEX_UNMODELLED"),
    xdm.event.log_level = if(
        tmp_cisco_sev <= "3", XDM_CONST.LOG_LEVEL_ERROR,
        tmp_cisco_sev = "4", XDM_CONST.LOG_LEVEL_WARNING,
        tmp_cisco_sev != null, XDM_CONST.LOG_LEVEL_INFORMATIONAL)
;
```

Verified against every arrival form:

| Input | facility | mnemonic |
| --- | --- | --- |
| `%LINK-3-UPDOWN:` | `LINK` | `UPDOWN` |
| `%DIAG-SP-6-RUN_MINIMUM:` | `DIAG-SP` | `RUN_MINIMUM` |
| `%DIAG-SP-STDBY-6-RUN_MINIMUM:` | `DIAG-SP-STDBY` | `RUN_MINIMUM` |
| `%VIP-3-MSG:SLOT5 %LINK-3-UPDOWN:` | `LINK` | `UPDOWN` |
| relay-prefixed, card-wrapped | `LINK` | `UPDOWN` |
| `%VIP-3-MSG:SLOT5` alone | null | null |
| `**MSG 00042 CONTINUATION #02` | null | null |

The subfacility stays attached to the facility deliberately: `DIAG-SP-STDBY`
names the component that emitted the record, which is information, not
noise. Splitting it into its own field is fine; discarding it is not.

A card wrapper with no inner message is the one case this does not
resolve: greedy has only the wrapper to match, so it returns `VIP-3-MSG`.
That was previously excluded with a negative lookahead, which is REMOVED
-- this engine does not support lookaround and does not say so, it simply
never returns (see below). The residual exposure is small: a wrapper with
no inner message contains no event, so what is lost is a null, not a
correct value.

A continuation part still yields null, because it has no `%` token at
all.

### This engine has NO lookahead or lookbehind

Not "discouraged" -- unsupported, and silently so. A pattern containing
`(?=`, `(?!`, `(?<=` or `(?<!` does not raise: the query HANGS. Measured
back to back on one dataset, same limit: the control returned in about
ten seconds, the lookahead version was still running twelve minutes later
with no result and no error.

That failure mode is worse than a rejection, because a caller sees a
timeout and reads it as a crash in whatever ran the query rather than as
a rejected pattern -- and the stall appears to belong to whatever ran
BEFORE it. Lint ERR-033 blocks it.

Express the constraint positionally instead: capture what IS there and
guard it in a later `alter` stage, or require the delimiter that must
follow the value.

Cisco's severity is 0-7 with LOWER meaning more serious, and level 5 is
`notification` in Cisco's wording rather than the `notice` of RFC 3164.

### Do not match the documentation's placeholders

The guides write variable fields as `[chars]`, `[dec]`, `[int]`, `[hex]`,
`[hec]`, `[enet]` (a MAC), `[node]`, `[address]`, and in places fall back
to printf tokens (`%s`, `%d`, `%u`, `%i`). None of these appear in an
emitted message. Worse, the placeholder syntax collides with the
message's own literal brackets: `SEC_LOGIN-5-LOGIN_SUCCESS` is documented
as `Login Success [user: [chars]] [Source: [chars]] [localport: [node] at
[chars]`, where `[localport: [node]` looks unbalanced only because the
placeholder swallowed the closing bracket. The emitted text is
`[localport: 22]`. Infer bracket structure from a real record, never from
a template.

## Recipe 16 -- the host a web request names (URL, CONNECT, Host, SNI)

When: a forward proxy, a secure web gateway or a firewall's URL log, where
the host the client asked for must reach `xdm.target.host.fqdn`, the one
field in which Extended Threat Intelligence sees it (the web and proxy
section of [xti-mapping.md](xti-mapping.md)). The host arrives in up to four
places: a vendor host field (a Host header, `cs_host`, `dhost`,
`http_host`), the `host:port` of a CONNECT, the authority of an absolute URL,
and the server name a client sent in its TLS hello (SNI). Derive it ONCE,
into one temp, and write that temp to both `xdm.network.http.domain` and
`xdm.target.host.fqdn`.

```
[MODEL: dataset=vendor_proxy_raw]
filter
    _raw_log != null
| alter
    tmp_method = arrayindex(regextract(_raw_log, "\bmethod=(\S+)"), 0),
    tmp_url = arrayindex(regextract(_raw_log, "\burl=(\S+)"), 0),
    tmp_host = arrayindex(regextract(_raw_log, "\bhost=(\S+)"), 0),
    tmp_sni = arrayindex(regextract(_raw_log, "\bsni=(\S+)"), 0)
| alter
    // The host, in precedence: the vendor's host field, less any port and
    // never a placeholder with no letter or digit ("-"); a CONNECT's
    // host:port, on a CONNECT only; the host of an absolute URL, after any
    // userinfo. A name or an IPv4 address ends at a port, a path, a query
    // or a fragment; an IPv6 literal keeps its brackets until the next stage.
    tmp_req_raw = coalesce(
        arrayindex(regextract(tmp_host, "^(\[[0-9A-Fa-f:.]+\]|[^\[\]:/?#@\s]*[A-Za-z0-9][^\[\]:/?#@\s]*)(?::\d*)?$"), 0),
        if(tmp_method = "CONNECT", arrayindex(regextract(tmp_url, "^(\[[0-9A-Fa-f:.]+\]|[^\[\]:/?#@\s]+):\d+$"), 0)),
        arrayindex(regextract(tmp_url, "^[A-Za-z][A-Za-z0-9+.\-]*://(?:[^/?#\s]*@)?(\[[0-9A-Fa-f:.]+\]|[^\[\]:/?#@\s]+)"), 0))
| alter
    tmp_req_bare = ltrim(rtrim(tmp_req_raw, "]"), "[")
| alter
    // One spelling (O10): no trailing root dot, the letter case as written.
    tmp_req_host = if(tmp_req_bare = ".", tmp_req_bare, rtrim(tmp_req_bare, "."))
| alter
    // A name is ASCII letters, digits, '.', '_' and '-' with a letter among
    // them, and never an address form: a last label all digits, or 0x and
    // hex digits, is an address to a browser. The SNI a client sent names
    // the host only where the request named none.
    tmp_req_name = coalesce(
        if(tmp_req_host ~= "^[A-Za-z0-9._-]*[A-Za-z][A-Za-z0-9._-]*$" and tmp_req_host !~= "(?:^|\.)(?:[0-9]+|0[xX][0-9A-Fa-f]*)$", tmp_req_host),
        if(tmp_sni ~= "^[A-Za-z0-9._-]*[A-Za-z][A-Za-z0-9._-]*$" and tmp_sni !~= "(?:^|\.)(?:[0-9]+|0[xX][0-9A-Fa-f]*)$", tmp_sni))
| alter
    xdm.network.http.url = tmp_url,
    xdm.network.http.domain = tmp_req_name,
    xdm.target.host.fqdn = if(tmp_req_name ~= "[A-Za-z0-9_-]\.[A-Za-z0-9_-]", tmp_req_name),
    xdm.target.ipv4 = if(tmp_req_host ~= "^\d{1,3}(?:\.\d{1,3}){3}$", tmp_req_host),
    xdm.target.ipv6 = if(tmp_req_host ~= ":", tmp_req_host)
;
```

Yields, for `proxy: method=GET url=http://user:pass@www.example.com:8443/a?b=1`:
`xdm.network.http.domain = "www.example.com"`,
`xdm.target.host.fqdn = "www.example.com"`, and no address.

Verified with `scripts/verify_rule.py` on every row below, by the test
suite, with the engine's case folding on and with `config case_sensitive =
true` (the classes spell both cases, so the patterns do not depend on the
fold). A bare - in a result column is null.

| method | url | host / sni | http.domain | target.host.fqdn | target.ipv4 / ipv6 |
| --- | --- | --- | --- | --- | --- |
| GET | `http://www.example.com/index.html` | | `www.example.com` | `www.example.com` | - |
| GET | `https://www.example.com:8443/a/b` | | `www.example.com` | `www.example.com` | - |
| GET | `http://user:pass@files.example.org/x` | | `files.example.org` | `files.example.org` | - |
| GET | `http://u:p@ss@files.example.org/` | | `files.example.org` | `files.example.org` | - |
| GET | `http://www.example.com` | | `www.example.com` | `www.example.com` | - |
| GET | `http://evil.example.net?x=1` | | `evil.example.net` | `evil.example.net` | - |
| GET | `http://docs.example.com#top` | | `docs.example.com` | `docs.example.com` | - |
| GET | `HTTP://WWW.Example.COM/Path` | | `WWW.Example.COM` | `WWW.Example.COM` | - |
| GET | `http://www.example.com./` | | `www.example.com` | `www.example.com` | - |
| GET | `http://xn--bcher-kva.example/` | | `xn--bcher-kva.example` | `xn--bcher-kva.example` | - |
| GET | `http://intranet/home` | | `intranet` | - | - |
| GET | `http://example.123/` | | - | - | - |
| GET | `http://www.ex%61mple.com/` | | - | - | - |
| GET | `http://b\u00fccher.example/` (a U-label, escaped here) | | - | - | - |
| GET | `http://0xC0.0xA8.0x01.0x01/` | | - | - | - |
| GET | `http://0x7f000001/` | | - | - | - |
| GET | `http://3232235777/` | | - | - | - |
| GET | `http://017700000001/` | | - | - | - |
| GET | `http://192.0.2.010/` | | - | - | `192.0.2.010` |
| GET | `http://c0.a8.1.ff/` | | `c0.a8.1.ff` | `c0.a8.1.ff` | - |
| GET | `http://203.0.113.5/x` | | - | - | `203.0.113.5` |
| GET | `http://203.0.113.5:8080/` | | - | - | `203.0.113.5` |
| GET | `http://[2001:db8::5]:8080/x` | | - | - | `2001:db8::5` |
| GET | `https://user@[2001:db8::5]/` | | - | - | `2001:db8::5` |
| CONNECT | `www.example.org:443` | | `www.example.org` | `www.example.org` | - |
| CONNECT | `203.0.113.5:443` | | - | - | `203.0.113.5` |
| CONNECT | `[2001:db8::5]:443` | | - | - | `2001:db8::5` |
| CONNECT | `203.0.113.5:443` | sni `www.example.org` | `www.example.org` | `www.example.org` | `203.0.113.5` |
| GET | `www.example.org:443` | | - | - | - |
| GET | `/index.html` | host `www.example.com:8080` | `www.example.com` | `www.example.com` | - |
| GET | `http://other.example.net/` | host `www.example.com` | `www.example.com` | `www.example.com` | - |
| GET | `http://www.example.com/` | host `-` | `www.example.com` | `www.example.com` | - |
| GET | `/index.html`, `index.html` | | - | - | - |
| GET | `/redirect?to=http://evil.example.net/` | | - | - | - |
| GET | `//cdn.example.com/x` | | - | - | - |
| GET | `http://[fe80::1%25eth0]/` | | - | - | - |

What each piece is for:

- The URL pattern is anchored on a scheme, so a URL inside the path or the
  query (`/redirect?to=http://...`), a referrer elsewhere on the line and an
  origin-form path never yield a host. Run it on the request's own URL
  field, never on `_raw_log`.
- Userinfo runs to the LAST `@` before the path, as a browser reads it, so
  `u:p@ss@files.example.org` names `files.example.org`, and an `@` in the
  path or the query is not userinfo.
- An authority with no scheme (`www.example.org:443`) is taken only on a
  CONNECT, which is the one request that sends it.
- An address is not a name. An IPv4 literal goes to `xdm.target.ipv4` and a
  bracketed IPv6 literal, brackets removed, to `xdm.target.ipv6`; neither
  goes to `xdm.network.http.domain` or the FQDN. A host whose last label is
  all digits, or `0x` and hex digits, is an address form to a browser
  (`example.123`, `0xC0.0xA8.0x01.0x01`, `0x7f000001`, `3232235777`,
  `017700000001`): it is no name, and only a plain dotted quad reaches
  `xdm.target.ipv4`, so each of these is left null in every field.
  `c0.a8.1.ff` is a name, because its last label is not a number and a
  browser looks it up as one. A dotted quad with a leading zero
  (`192.0.2.010`) is written to `xdm.target.ipv4` as logged, where a browser
  would read that octet as octal.
- A name is ASCII letters, digits, `.`, `_` and `-` with a letter among
  them. A percent-encoded host (`www.ex%61mple.com`) and a Unicode
  (U-label) host are left null in every field: the recipe neither decodes
  nor converts a host, so it writes no spelling another source would not.
  Proxies normally log the punycode (A-label) form, which is read.
- `xdm.target.host.fqdn` takes a dotted name only: `intranet` is a hostname
  and stays in `xdm.network.http.domain`.
- The vendor's host field wins, because it is the host the client asked for
  even when the URL is origin-form. A placeholder with no letter or digit
  (`-`) is passed over; null a WORD placeholder (`None`) first, or it wins.
- The SNI names the host only where the request named none, as on a CONNECT
  to an address. Never a certificate's name: it can be a wildcard or a CDN's.
- Normalisation (O10): a trailing root dot is stripped with the guarded
  `rtrim()`, and the letter case is kept as written, since DNS names compare
  without case and XQL's `=` folds it.

Not read, and so null in every field: a scheme-relative URL (`//host/path`)
and an IPv6 literal with a zone id, besides the address forms, encoded hosts
and U-labels above. Forward proxies log the absolute URL or the CONNECT
authority, which is what this reads.

On a source that logs both directions, gate the FQDN on the egress class:
`xdm.target.host.fqdn = if(tmp_is_egress != null, if(tmp_req_name ~= "[A-Za-z0-9_-]\.[A-Za-z0-9_-]", tmp_req_name))`.
The address the proxy connected to, where the record names one, is the
destination address and goes to `xdm.target.ipv4` ahead of a URL's literal
(walkthrough 01). Never write the host to `xdm.network.dns.dns_question.name`:
the record is an HTTP request, not a DNS query.

## Recipe 17 -- semicolon-delimited fields (`k=v;`, `key: value;`, positional `a;b;c`)

When: the payload separates its fields with a semicolon. `scripts/profile_log.py`
reports three shapes:

- `kv-semicolon`: `src=192.0.2.1;user=alice`, with or without a space after each `;`
- `kv-colon`: `src: 192.0.2.1; user: alice; act: allow;`, or the bracketed
  `[src:"192.0.2.1"; user:"alice"; act:"allow"]`. It needs three pairs on a
  line, four inside a syslog envelope, so prose with a colon is not taken
  for one.
- `ssv`: positional, `2026-11-27T10:00:00;192.0.2.1;alice;allow`. It needs
  four or more fields, counted outside quotes and parentheses, so a user
  agent such as `(compatible; ExampleBot/2.1)` or a class path is not taken
  for one. A header row is optional.

The same shapes arrive inside a syslog envelope, where the worksheet's
`kv_shape` names the pair separator and the delimiter. The comma shape
(`kv-comma`, `k=v,k=v`) takes the same patterns with `,` in place of `;`.

A comma or semicolon reading replaces the space reading only where it keeps
every key the space reading found. So no space-delimited line loses a pair,
whatever its values hold: an unquoted DN, a list, a URL's matrix parameters,
a cookie. `scripts/scaffold_rule.py` writes the patterns below for you; this
page says what each part is for.

Recipe 1's `([^\s]+)` is wrong for all of these shapes:

- on a tight line it runs on into the next pair;
- on a spaced line it keeps the `;`, so an address is typed as a string.

A key/value capture has three parts. Each reads the line the way the
profiler does, so the rule and the worksheet agree, and each is built to
have one way to match ordinary text. That keeps a long line without the key
cheap for a backtracking engine such as the offline verifier; RE2 on the
tenant is linear either way. One shape is known to defeat it: a long run of
`[` straight before structured-data elements (`[[a="1"]` repeated) makes the
first-key path slow in the verifier when the key is absent. It is not
otherwise seen, and the tenant is unaffected.

Observed on a tenant, 2026-11-27. The complete patterns below, for the
`k=v;` and the bracketed `key: value;` shapes, were run on a tenant against
lines built to fail each part: a stray quote after a value's first
character, an empty value, two openers before a quoted run, structured data
holding the same key, and a key spelled only inside the first value. Every
value was the one the offline verifier prints. An earlier round on a draft
of the patterns confirmed `\"` inside a string literal, `\w` inside a
character class, escaped brackets, a lazy capture ending at its first
terminator and a counted repeat. The same run settled how case works: a
scoped `(?-i:...)` restores case inside a pattern that otherwise folds it.

1. The scan and the key. The scan runs from the line start and crosses
   quoted values whole, so a key spelled inside one
   (`msg="failed for user=evil";user=alice`) is never matched. A quote opens
   a quoted value only at the value's start, straight after `=` or `:`. On a
   space-delimited line only `=` counts, as the space tokeniser reads
   `key="..."`. Any other quote is ordinary text, one straight after a
   value's first character included (`msg=5" pipe;user=bob` still reaches
   `user`; 2.20.0 read nothing after such a quote). Two openers together
   (`filter=="..."`) open their quoted run once, so it is still crossed
   whole.
   - Comma or semicolon line: the key follows the delimiter, an empty
     value's separator included (`note=;user=alice`), or is the line's
     first key. Nothing before a first key holds `=` or a quote, except
     whole RFC 5424 structured data, and the character straight before it
     is not `=`. So a key spelled inside an earlier UNQUOTED value
     (`url=/login?user=evil;user=alice`, `user=uid=bob,ou=people;src=...`)
     is not matched either. A key of several words (`Device IP Address=`)
     follows only the delimiter or the line start.
   - The path after the delimiter is tried before the line's first key, on
     every shape. The first-key path crosses any prelude, so trying it first
     would read a pair inside structured data (`[origin ip="..."]`), a key
     inside a quoted first value, or the last word of a multi-word key.
   - Space-delimited line: the first key may follow prelude punctuation
     (`<189>date=`, `audit:user=`). A later key follows a space, an empty
     value (`note= user=`), or a quoted value straight before it
     (`"bigip1",management_ip_address=`).
   - `src` never matches inside `xsrc`, nor `Name` inside `User-Name`.
   - The scan assumes no offset and no prefix, so a relay header passes
     through it. In the shapes the scaffold writes it is the one `^` that
     ERR-030 allows in a syslog rule.
2. The value, one group.
   - Space-delimited: a quoted run, or everything up to the next space,
     exactly as the space tokeniser reads it.
   - Comma or semicolon: an optional quoted run at the start, which may hold
     the delimiter and doubled quotes (`""` as RFC 4180 writes one), then
     anything, lazily.
   - A `key: value` value starts with a space or a quote, or is empty. So an
     unquoted value holding `;src:203.0.113.66` sets no source.
   - Only where the sample's pair lists are bracketed (`(k=v, ...)`,
     `[k:"v"; ...]`) does the list's closer end the value. A balanced
     bracket group is then crossed whole, so `display (x)` keeps its
     parentheses. Elsewhere a `)` or `]` is just text.
3. The end: the delimiter, once or more, followed by the next key, or the
   end of the line. So a delimiter not followed by a key stays in the value
   (`groups=admins,users`), and an empty segment (`a=1;;b=2`) is skipped.

The quotes come off with `trim(replace(x, "\"", ""))`. That removes every
quote in the value, an inch mark included. An empty value captures the empty
string, which the tenant shows as `""` and not as null (observed 2026-11-27;
a key that is absent gives null). Guard it with `if(tmp != "", tmp)` wherever
the field must stay null.

Limits. The scaffold flags the first four in the rule it writes.

- `regextract` folds case (observed on a tenant), so `src=` also matches
  `Src=`. Where the sample carries one key in two cases, each pattern pins its
  key's case with a scoped `(?-i:Src)`, which a tenant honoured; such keys are
  listed. A key seen in one case only stays folded, so a vendor that varies
  its case still matches.
- A key repeated on one line: the rule reads its first occurrence after a
  delimiter, which is the second where the line's first key repeats
  (`user=a;x=1;user=b` reads `b`), and the worksheet shows the last. Such
  keys are listed.
- A sample mixing shapes, such as most lines `;` and one line space: the
  patterns follow the majority. The lines of another shape are named.
- Pairs before a list's first key (structured data, an MDC block such as
  `[requestId=7f3a traceId=91bc]`) are read by the profiler. The list's
  pattern cannot reach them safely, so they are left to you.
- A two-pair line (`a=x; b=y`) is too little evidence and stays as the
  space tokeniser reads it.
- An unquoted value holding the delimiter and then `word=` ends there:
  `url=/a?x=1;y=2;k=v` reads `url` as `/a?x=1`. That text cannot be told
  from a new pair, and the profiler reads the line the same way.
- The last value of a comma or semicolon list runs to the end of the line,
  trailing text included. Postfix's `status=sent (250 2.0.0 Ok)` reads
  whole; compare on a prefix where that matters.
- A quoted value that never closes hides every later field, in the profiler
  and the rule alike.
- A value that itself opens with a second opener and a quoted run
  (`flt=="x;y"`) is cut inside the run; the keys after it still read.
- A backslash-escaped quote inside a quoted value (`msg="say \"hi\""`) ends
  the rule's quoted run early. A sample holding one is flagged, because text
  after it inside the value could read as a field.
- A `key: value` list whose prose prelude runs past the first `;`, a
  first key straight after a syslog tag's colon (`ExampleGW: rule: 9;`), or
  a first key after a prelude holding a quote: the profiler may read that
  first key, the rule does not.
- The list's first key straight after an MDC or structured-data block that
  holds unquoted pairs (`[requestId=7f3a traceId=91bc] src=...`) is not
  read either; the keys after it are.

key=value:

```
[MODEL: dataset=vendor_semicolon_kv_raw]
filter
    _raw_log != null
| alter
    tmp_src = trim(replace(arrayindex(regextract(_raw_log, "^(?:(?:[=:]\s*\"(?:[^\"]|\"\")*\"(?:\s+\"(?:[^\"]|\"\")*\")*|[=:]\s*[^\"\s=:](?:\s*\"+)?|[=:]\s*[=:](?:\s*\"(?:[^\"]|\"\")*\"(?:\s+\"(?:[^\"]|\"\")*\")*)?|[^\"=:]|[^=:\s\"]\s*\"+|^\"+)*?(?:[=:]\s*)?;\s*|(?:\"?(?:[^=\"]|\[[^\]=]*(?:=\"[^\"]*\"[^\]=]*)+\])*?[^\w.=-])?)src=((?:\"(?:[^\"]|\"\")*\")?.*?)(?:(?:;\s*)+[A-Za-z_][\w.-]*(?: [A-Za-z_][\w.-]*)*=|;?\s*$)"), 0), "\"", "")),
    tmp_user = trim(replace(arrayindex(regextract(_raw_log, "^(?:(?:[=:]\s*\"(?:[^\"]|\"\")*\"(?:\s+\"(?:[^\"]|\"\")*\")*|[=:]\s*[^\"\s=:](?:\s*\"+)?|[=:]\s*[=:](?:\s*\"(?:[^\"]|\"\")*\"(?:\s+\"(?:[^\"]|\"\")*\")*)?|[^\"=:]|[^=:\s\"]\s*\"+|^\"+)*?(?:[=:]\s*)?;\s*|(?:\"?(?:[^=\"]|\[[^\]=]*(?:=\"[^\"]*\"[^\]=]*)+\])*?[^\w.=-])?)user=((?:\"(?:[^\"]|\"\")*\")?.*?)(?:(?:;\s*)+[A-Za-z_][\w.-]*(?: [A-Za-z_][\w.-]*)*=|;?\s*$)"), 0), "\"", "")),
    tmp_msg = trim(replace(arrayindex(regextract(_raw_log, "^(?:(?:[=:]\s*\"(?:[^\"]|\"\")*\"(?:\s+\"(?:[^\"]|\"\")*\")*|[=:]\s*[^\"\s=:](?:\s*\"+)?|[=:]\s*[=:](?:\s*\"(?:[^\"]|\"\")*\"(?:\s+\"(?:[^\"]|\"\")*\")*)?|[^\"=:]|[^=:\s\"]\s*\"+|^\"+)*?(?:[=:]\s*)?;\s*|(?:\"?(?:[^=\"]|\[[^\]=]*(?:=\"[^\"]*\"[^\]=]*)+\])*?[^\w.=-])?)msg=((?:\"(?:[^\"]|\"\")*\")?.*?)(?:(?:;\s*)+[A-Za-z_][\w.-]*(?: [A-Za-z_][\w.-]*)*=|;?\s*$)"), 0), "\"", ""))
| alter
    xdm.source.ipv4 = tmp_src,
    xdm.source.user.username = tmp_user,
    xdm.event.description = tmp_msg
;
```

Yields, for `src=192.0.2.1;user=""alice"";msg="Login; accepted";action=allow`:
`xdm.source.ipv4 = "192.0.2.1"`, `xdm.source.user.username = "alice"`,
`xdm.event.description = "Login; accepted"`.

The same rule handles the harder lines:

- The spaced form `src=192.0.2.1; user=alice; msg=Login accepted;` reads
  unchanged.
- For `msg="failed for user=evil";src=192.0.2.1;user=alice` it maps `alice`.
- For `src=192.0.2.1;url=/login?user=evil&x=1;user=alice` it maps `alice`.

key: value, in a syslog envelope where the sample also carries the
bracketed form:

```
[MODEL: dataset=vendor_colon_kv_raw]
filter
    _raw_log != null
| alter
    tmp_src = trim(replace(arrayindex(regextract(_raw_log, "^(?:(?:[=:]\s*\"(?:[^\"]|\"\")*\"(?:\s+\"(?:[^\"]|\"\")*\")*|[=:]\s*[^\"\s=:](?:\s*\"+)?|[=:]\s*[=:](?:\s*\"(?:[^\"]|\"\")*\"(?:\s+\"(?:[^\"]|\"\")*\")*)?|[^\"=:]|[^=:\s\"]\s*\"+|^\"+)*?(?:[=:]\s*)?;\s*|(?:[=:]\s*\"(?:[^\"]|\"\")*\"(?:\s+\"(?:[^\"]|\"\")*\")*|[=:]\s*[^\"\s=:;](?:\s*\"+)?|[=:]\s*[=:](?:\s*\"(?:[^\"]|\"\")*\"(?:\s+\"(?:[^\"]|\"\")*\")*)?|[^\"=:;]|[^=:\s\";]\s*\"+|^\"+)*?(?:^|[^\w.-]))src\s*:((?:\s+(?:\"(?:[^\"]|\"\")*\")?|\"(?:[^\"]|\"\")*\")(?:\[[^\]]*\]|[^\"\]]|\")*?|)(?:(?:;\s*)+[A-Za-z_][\w.-]*:(?:\s|\"|;|$)|\s*[\]]|;?\s*$)"), 0), "\"", "")),
    tmp_dst = trim(replace(arrayindex(regextract(_raw_log, "^(?:(?:[=:]\s*\"(?:[^\"]|\"\")*\"(?:\s+\"(?:[^\"]|\"\")*\")*|[=:]\s*[^\"\s=:](?:\s*\"+)?|[=:]\s*[=:](?:\s*\"(?:[^\"]|\"\")*\"(?:\s+\"(?:[^\"]|\"\")*\")*)?|[^\"=:]|[^=:\s\"]\s*\"+|^\"+)*?(?:[=:]\s*)?;\s*|(?:[=:]\s*\"(?:[^\"]|\"\")*\"(?:\s+\"(?:[^\"]|\"\")*\")*|[=:]\s*[^\"\s=:;](?:\s*\"+)?|[=:]\s*[=:](?:\s*\"(?:[^\"]|\"\")*\"(?:\s+\"(?:[^\"]|\"\")*\")*)?|[^\"=:;]|[^=:\s\";]\s*\"+|^\"+)*?(?:^|[^\w.-]))dst\s*:((?:\s+(?:\"(?:[^\"]|\"\")*\")?|\"(?:[^\"]|\"\")*\")(?:\[[^\]]*\]|[^\"\]]|\")*?|)(?:(?:;\s*)+[A-Za-z_][\w.-]*:(?:\s|\"|;|$)|\s*[\]]|;?\s*$)"), 0), "\"", "")),
    tmp_rule = trim(replace(arrayindex(regextract(_raw_log, "^(?:(?:[=:]\s*\"(?:[^\"]|\"\")*\"(?:\s+\"(?:[^\"]|\"\")*\")*|[=:]\s*[^\"\s=:](?:\s*\"+)?|[=:]\s*[=:](?:\s*\"(?:[^\"]|\"\")*\"(?:\s+\"(?:[^\"]|\"\")*\")*)?|[^\"=:]|[^=:\s\"]\s*\"+|^\"+)*?(?:[=:]\s*)?;\s*|(?:[=:]\s*\"(?:[^\"]|\"\")*\"(?:\s+\"(?:[^\"]|\"\")*\")*|[=:]\s*[^\"\s=:;](?:\s*\"+)?|[=:]\s*[=:](?:\s*\"(?:[^\"]|\"\")*\"(?:\s+\"(?:[^\"]|\"\")*\")*)?|[^\"=:;]|[^=:\s\";]\s*\"+|^\"+)*?(?:^|[^\w.-]))rule\s*:((?:\s+(?:\"(?:[^\"]|\"\")*\")?|\"(?:[^\"]|\"\")*\")(?:\[[^\]]*\]|[^\"\]]|\")*?|)(?:(?:;\s*)+[A-Za-z_][\w.-]*:(?:\s|\"|;|$)|\s*[\]]|;?\s*$)"), 0), "\"", ""))
| alter
    xdm.source.ipv4 = tmp_src,
    xdm.target.ipv4 = tmp_dst,
    xdm.network.rule = tmp_rule
;
```

Yields, for `<134>Nov 27 10:00:01 gw01 ExampleGW: 27Nov2026 10:00:01 accept gw01 rule: 9; src: 192.0.2.10; dst: 198.51.100.20; proto: tcp;`:
`xdm.source.ipv4 = "192.0.2.10"`, `xdm.target.ipv4 = "198.51.100.20"`,
`xdm.network.rule = "9"`. The rule reads the bracketed form
`[action:"Accept"; rule:"12"; src:"192.0.2.11"; dst:"198.51.100.21"]` the
same way, with no trailing `]`.

Positional. Column N skips N cells from the line start. A cell is a quoted
run after any spaces (a doubled quote inside it) and then anything but the
delimiter, or a cell that does not open with a quote, as a csv reader takes
it:

```
[MODEL: dataset=vendor_semicolon_positional_raw]
filter
    _raw_log != null
| alter
    tmp_src = trim(replace(arrayindex(regextract(_raw_log, "^(?:(?:\s*\"(?:[^\"]|\"\")*\"[^;]*|\s*(?:[^\s\";][^;]*)?);){1}((?:\s*\"(?:[^\"]|\"\")*\"[^;]*|\s*(?:[^\s\";][^;]*)?))"), 0), "\"", "")),
    tmp_user = trim(replace(arrayindex(regextract(_raw_log, "^(?:(?:\s*\"(?:[^\"]|\"\")*\"[^;]*|\s*(?:[^\s\";][^;]*)?);){2}((?:\s*\"(?:[^\"]|\"\")*\"[^;]*|\s*(?:[^\s\";][^;]*)?))"), 0), "\"", "")),
    tmp_msg = trim(replace(arrayindex(regextract(_raw_log, "^(?:(?:\s*\"(?:[^\"]|\"\")*\"[^;]*|\s*(?:[^\s\";][^;]*)?);){3}((?:\s*\"(?:[^\"]|\"\")*\"[^;]*|\s*(?:[^\s\";][^;]*)?))"), 0), "\"", ""))
| alter
    xdm.source.ipv4 = tmp_src,
    xdm.source.user.username = tmp_user,
    xdm.event.description = tmp_msg
;
```

Yields, for `2026-11-27T10:00:00;192.0.2.1;alice;"Login; accepted";allow`:
`xdm.source.ipv4 = "192.0.2.1"`, `xdm.source.user.username = "alice"`,
`xdm.event.description = "Login; accepted"`.

`split(_raw_log, ";")` with `arrayindex` is shorter. It is right only while
no column can hold a quoted `;`:

- The offline verifier splits naively.
- The tenant's `split()` ignores quotes too (observed 2026-11-27):
  `split("a;\"b;c\";d", ";")` gives four parts, `"b` and `c"` among them.

So use the pattern above wherever a column may be quoted. A header row that
reaches the dataset maps as data, so drop it in the filter. A header that
names a column twice is left to you, and the scaffold says so.

## Recipe 18 -- vendor shapes: field identifiers, dash runs, tight colon lists, JSON bodies, pipe and `#` tables

When: `scripts/profile_log.py` names one of these shapes. Each is read behind
its own gate, so a line that only looks like one keeps the reading it had
before 2.23.0, and `scripts/scaffold_rule.py` writes the captures below for
you.

| Shape | Example | Worksheet |
|---|---|---|
| Field-identifier list (H3C Comware) | `Protocol(1001)=TCP;SrcIPAddr(1003)=192.0.2.44;` | `kv_shape.style` `field-id`, `key_ids` |
| Dash-glued run (H3C Comware) | `-IfName=Eth1/0/4-MACAddr=0000-5e00-532a-VLANID=120` | `field-id`, delimiter `-`; `kv-dash` when bare |
| Tight colon list (Huawei) | `DEVICEMAC:0000-5e00-5301;USER:alice;CIB ID:2148;` | `kv_shape.style` `tight` (`kv-colon` when bare) |
| JSON object as a value (AudioCodes ARM) | `jsonCdr={"seq":101,"callId":"..."}` | `kv_shape.json_body` (every key in `json_bodies` when lines differ) |
| Pipe table with title rows (AudioCodes Mediant) | `[S=1201] \|CDRReportType \|EPTyp \|...` | `psv`, or `pipe_table` under a syslog format; `title_sets` for two kinds of record |
| `#`-separated file (Dialogic XMS) | `sep=#`, then `callId#calledUri#...` | `hsv` |

What the profiler reads, and the gate that keeps a near miss out:

- Field-identifier list. A key that carries a field identifier in
  brackets, four digits starting with 1 (the vendor numbers them from
  1001), is named by its name alone; `kv_shape.key_ids` keeps the
  identifiers, all of them where one name appears under two. Two such
  keys on a line, or one dash glued between two pairs, make the list. A
  one-digit `item(1)=` in a URL, `f(x)=` in prose and a year
  (`Budget(2026)=`) are not one, nor is a line with a plain `key=` pair
  before the list. A value in braces reads whole,
  a `;` inside included. A `;` followed by text that is not a key ends the
  list when no key follows (`-User=ops1; Command is save`), and is part of
  the value when one does.
- Dash-glued run. A dash separates two pairs only when it is glued to the
  end of a value and followed by a key of two characters or more, so a MAC
  written `0000-5e00-532b`, `Ten-GigabitEthernet1/0/8` and `Zone-A=guest`
  stay whole. A value with a space before a glued dash is prose quoting a
  run, and the line keeps its old reading. A lone dashed pair is read only
  at the line start or straight after a network device's syslog tag
  (`%%10SHELL/5/SHELL_LOGIN:`), and ended by `;`
  (`%%10SHELL/5/SHELL_LOGIN: -DevIP=192.0.2.1; VTY logged in`); after an
  application's tag (`app[123]: -config=/etc/app.conf;`) it is a
  command-line option, and the line keeps its old reading.
- Tight colon list. Three pairs, no space after any `;` and no spaced
  `key: value` segment, no `key=` segment, most keys in capitals, and the
  first key at the line start or straight after the prelude's `]` or `)`,
  or the colon after one (`(s)[0]:DEVICEMAC:`,
  `[USER_INFO_AUTHENTICATION]DEVICEMAC:`), never after a bare colon, so the
  `db8` of an IPv6 relay host is not a key. A key may be two words
  (`CIB ID`, `ACCESS TYPE`). Lower-case lists, lower-case clock times
  included (`start:10:15:02;end:...`), keep their old reading; so does the
  spaced `KEY: value;` shape, which Recipe 17 reads. A list written in
  capitals is read, clock times included (`START:10:15:02;END:...`).
- JSON object as a value. An object of three keys or more after `key=`
  (spaces allowed around the `=`) becomes `<key>.<name>` fields. The JSON
  decoder reads it, so a `}` or an escaped quote inside a string does not
  end it, and a key spelled inside one of its strings
  (`"path":"Leg=[nodeId=1]"`) is not a field. A two-key object, a
  truncated one and a single-quoted one are not unpacked, and a row whose
  text before the key holds a `,`, `;` or tab and no `key=` pair keeps its
  CSV or SSV reading. Lines that carry the object under different keys
  list them all in `json_bodies`; a key holding a dot is listed in
  `json_dotted_keys`, and text after the object holding a `}` sets
  `json_trailing_brace`.
- Pipe table. Every line is a pipe row, and the text before its first `|`
  is a header: a `[S=1201]` tag, a syslog or relay header, or nothing. A
  `=`, `,`, `;` or tab there, or a CEF or LEEF header, rules the line out,
  so a key/value or delimited line ending in a `|` list keeps its reading.
  When any row's first title ends in `ReportType`, as a call-detail
  record's does, those rows are the title rows: four names or more
  (`IPGroup (description)` included, and a title the operator renamed,
  `Call Length`), none a value. Otherwise the first row of four names or
  more is the title row only where it repeats cell for cell, as files
  joined end to end carry it, and only when every other row is data: no
  other row of names, and no title standing as a value under itself
  (`login` under `login`). So a pipe-delimited log, an event that repeats
  included, a markdown table or prose with pipes is not a table. Each data
  row takes the latest title row before it; title rows are not records.
  A stream that interleaves signalling and media records carries a title
  row for each (`CDRReportType`, `MediaReportType`), and
  `pipe_table.title_sets` lists each with the report types, the first
  cells, its data rows carried.
- `#`-separated file. A `sep=#` line (after any `#` comment lines; a
  byte-order mark allowed), or, undeclared, the first five rows agreeing
  on eight fields or more, with no `=`, `,`, `;` or tab before a row's
  first `#`, fewer than half the first row's cells empty, and three rows
  at least unless the first row's cells hold no space. So a key/value or
  delimited line ending in a `#` list, a banner of `#` and two lines of
  hashtags are not one. A `sep=#` line and a title row repeated further
  down, as joined files carry them, are not records, and a trailing `#` on
  a title row adds no column (a headerless file gains an empty last
  column).

The captures. The key, JSON-body and pipe captures never open with `^`:
each is anchored on its key, or on the table's first `|`, so a relay
header passes through it and ERR-030 does not apply. The `#` capture is
Recipe 17's positional cell and opens with `^`, as a bare file row's does;
the scaffold writes it only for the bare `hsv` format, which carries no
relay header. `regextract` folds case, so a key the sample carries in two
cases is pinned with `(?-i:...)`, as in Recipe 17. These captures are
evaluated offline with `scripts/verify_rule.py` and have not been run on a
tenant; `json_extract_scalar` on a `regextract` result and the
report-type `if()` of a table with two title rows are, in particular,
unobserved.

- Field identifier and dash run: the key after the line start, a space,
  `:`, `;` or a dash, never after another key character (`IPAddr` never
  matches inside `srcIPAddr(1017)=`), then any identifier the vendor
  numbers, escaped (`\(1\d{3}\)`), and `=`. The value is a braced group
  whole, or everything lazily up to a `;`, a dash glued to the next key,
  or the end.

```
[MODEL: dataset=vendor_field_id_raw]
filter
    _raw_log != null
| alter
    tmp_src = trim(replace(arrayindex(regextract(_raw_log, "(?:^|[;:\s-])SrcIPAddr(?:\(1\d{3}\))?\s*=\s*(\{[^}]*\}|[^;]*?)\s*(?:;|-[A-Za-z][A-Za-z0-9_]+(?:\(1\d{3}\))?\s*=|$)"), 0), "\"", "")),
    tmp_dst = trim(replace(arrayindex(regextract(_raw_log, "(?:^|[;:\s-])DstIPAddr(?:\(1\d{3}\))?\s*=\s*(\{[^}]*\}|[^;]*?)\s*(?:;|-[A-Za-z][A-Za-z0-9_]+(?:\(1\d{3}\))?\s*=|$)"), 0), "\"", "")),
    tmp_user = trim(replace(arrayindex(regextract(_raw_log, "(?:^|[;:\s-])UserName(?:\(1\d{3}\))?\s*=\s*(\{[^}]*\}|[^;]*?)\s*(?:;|-[A-Za-z][A-Za-z0-9_]+(?:\(1\d{3}\))?\s*=|$)"), 0), "\"", ""))
| alter
    xdm.source.ipv4 = tmp_src,
    xdm.target.ipv4 = tmp_dst,
    xdm.source.user.username = tmp_user
;
```
Yields, for `<188>Nov 27 10:16:44 2026 fw-edge-01 %%10IPS/4/IPS_IPV4_INTERZONE:-Context=1;Protocol(1001)=TCP;SrcIPAddr(1003)=192.0.2.44;DstIPAddr(1007)=198.51.100.80;UserName(1113)=jbloggs;Action(1053)=Reset;`:
`xdm.source.ipv4 = "192.0.2.44"`, `xdm.target.ipv4 = "198.51.100.80"`,
`xdm.source.user.username = "jbloggs"`.

- Tight colon list: the key after the line start, a `;`, or the
  prelude's `]` or `)` with or without its colon, never a bare colon, so
  `MAC` matches neither inside `DEVICEMAC` nor in a value holding
  `ldap:mac:`; the value runs lazily to a `;` followed by the next key (two
  characters or more, as the profiler reads one) and its colon, or to the
  end, so an IPv6 address, a MAC with colons, a URL or `C:\a;D:\b` keeps
  its colons.

```
[MODEL: dataset=vendor_tight_colon_raw]
filter
    _raw_log != null
| alter
    tmp_user = trim(replace(arrayindex(regextract(_raw_log, "(?:^|;|[\])]:?)USER:(.*?)(?:;[A-Za-z][A-Za-z0-9_]+(?: [A-Za-z][A-Za-z0-9_]+)?:|;?\s*$)"), 0), "\"", "")),
    tmp_ip = trim(replace(arrayindex(regextract(_raw_log, "(?:^|;|[\])]:?)IPADDRESS:(.*?)(?:;[A-Za-z][A-Za-z0-9_]+(?: [A-Za-z][A-Za-z0-9_]+)?:|;?\s*$)"), 0), "\"", "")),
    tmp_result = trim(replace(arrayindex(regextract(_raw_log, "(?:^|;|[\])]:?)RESULT:(.*?)(?:;[A-Za-z][A-Za-z0-9_]+(?: [A-Za-z][A-Za-z0-9_]+)?:|;?\s*$)"), 0), "\"", ""))
| alter
    xdm.source.user.username = tmp_user,
    xdm.source.ipv4 = tmp_ip,
    xdm.event.outcome_reason = tmp_result
;
```
Yields `alice`, `192.0.2.21` and `Authentication success` for
`<190>Nov 27 10:15:02 SW-ACC-01 %%01CM/5/USER_ACCESSRESULT(s)[0]:DEVICEMAC:0000-5e00-5301;DEVICENAME:SW-ACC-01;USER:alice;MAC:0000-5e00-53a1;IPADDRESS:192.0.2.21;RESULT:Authentication success;CIB ID:2148;`.

- JSON object as a value: regextract the object, from `key=` (spaces
  allowed around the `=`) to the line's last `}`, then read each key with
  `json_extract_scalar`. Under `json_bodies`, each field reads from the
  object of its own key.

```
[MODEL: dataset=vendor_json_body_raw]
filter
    _raw_log != null
| alter
    tmp_call_id = json_extract_scalar(arrayindex(regextract(_raw_log, "(?:^|[^\w.-])jsonCdr\s*=\s*(\{.*\})"), 0), "$.callId"),
    tmp_reason = json_extract_scalar(arrayindex(regextract(_raw_log, "(?:^|[^\w.-])jsonCdr\s*=\s*(\{.*\})"), 0), "$.sipTerminationReasonDesc")
| alter
    xdm.network.session_id = tmp_call_id,
    xdm.event.outcome_reason = tmp_reason
;
```
Yields `7-31337@198.51.100.20` and `Normal call clearing` for
`<142>Nov 27 10:15:51 arm-router-01 jsonCdr={"seq":102,"cdrReportType":"CALL_END","callId":"7-31337@198.51.100.20","path":"Leg=[nodeId=1, callId=x]","sipTerminationReasonDesc":"Normal call clearing"}`;
the `callId=` inside the `path` string is not read.

- Pipe table: column N (from 0) is the cell after the line's first `|` and
  N more. The leftmost match starts at the first `|`, which no syslog or
  relay header holds, and a row too short for the column gives null.

```
[MODEL: dataset=vendor_pipe_table_raw]
filter
    _raw_log != null
| alter
    tmp_call_id = trim(arrayindex(regextract(_raw_log, "\|(?:[^|]*\|){2}([^|]*)"), 0)),
    tmp_src = trim(arrayindex(regextract(_raw_log, "\|(?:[^|]*\|){5}([^|]*)"), 0)),
    tmp_dst = trim(arrayindex(regextract(_raw_log, "\|(?:[^|]*\|){7}([^|]*)"), 0))
| alter
    xdm.network.session_id = tmp_call_id,
    xdm.source.ipv4 = tmp_src,
    xdm.target.ipv4 = tmp_dst
;
```
Yields `8c41d2f07a9b3e15@198.51.100.20`, `198.51.100.20` and `203.0.113.7`
for `<134>Nov 27 10:15:51 192.0.2.30 [S=1202] |CALL_END |SBC |8c41d2f07a9b3e15@198.51.100.20 |5521873904|LCL |198.51.100.20 |5060 |203.0.113.7 |5060 |UDP |`.

  With two title rows (`pipe_table.title_sets`), one position is a
  different column on each kind of record, so a column the title rows
  name at different positions is read behind an `if()` on the row's
  report type, its first cell, matched whole against the types the
  sample's data rows carried under each title row:
  `if(trim(arrayindex(regextract(_raw_log, "\|([^|]*)"), 0)) ~= "^(?:CALL_START|CALL_END)$", trim(arrayindex(regextract(_raw_log, "\|(?:[^|]*\|){5}([^|]*)"), 0)), null)`.
  A row of any other type, a title row included, reads null there. Where
  the report types cannot tell the rows apart, the scaffold leaves the
  column to you.

- `#`-separated file: Recipe 17's positional cell with `#` in place of
  `;`, so a quoted cell holding `#` stays whole.

```
[MODEL: dataset=vendor_hash_positional_raw]
filter
    _raw_log != null
| alter
    tmp_call_id = trim(replace(arrayindex(regextract(_raw_log, "^((?:\s*\"(?:[^\"]|\"\")*\"[^#]*|\s*(?:[^\s\"#][^#]*)?))"), 0), "\"", "")),
    tmp_reason = trim(replace(arrayindex(regextract(_raw_log, "^(?:(?:\s*\"(?:[^\"]|\"\")*\"[^#]*|\s*(?:[^\s\"#][^#]*)?)#){10}((?:\s*\"(?:[^\"]|\"\")*\"[^#]*|\s*(?:[^\s\"#][^#]*)?))"), 0), "\"", ""))
| alter
    xdm.network.session_id = tmp_call_id,
    xdm.event.outcome_reason = tmp_reason
;
```
Yields `4b2a9c1e-7d30-4f8a-9e21-0c5d6b7a8f01` and `800 Bye #2` for a row
whose eleventh cell is the quoted `"800 Bye #2"`.

Limits. The rule the scaffold writes names the first five, for each shape
the sample shows.

- Title rows, and a `sep=#` line, reach the dataset as rows of their own.
  Give each the `GOCORTEX_UNMODELLED` catch-all, matched on the table's
  first title (`_raw_log ~= "\|\s*CDRReportType\s*\|"`; each first
  title where there are two title rows); never drop it.
- A pipe table's value holding `|` shifts every later column, in the
  profiler and the rule alike. A row longer than its titles has its extra
  cells dropped.
- Behind the report-type `if()` of a table with two title rows, a row
  whose report type the sample did not show reads null; add each type the
  source sends to its list.
- A JSON body's regextract runs to the line's last `}`, so text after the
  object holding a `}` breaks the cut and every key reads null; the
  worksheet's `json_trailing_brace` says so and the scaffold leaves the
  cut to you. A key holding a dot (`"a.b"`) is spelled by `$.a.b` as
  nesting, so it is left to you too. A key of an array of objects
  (`jsonCdr.path[].Leg`) is left to you, as Pattern D' says.
- A field-identifier value that itself holds a dash glued to a key
  (`url=/a-Bc=1`) is cut there, and so is one holding an unbraced `;`
  that a later key follows (`PolicyName(1079)=ips;default;`): the profiler
  keeps the `;` and the text after it, the capture stops at the `;`. A
  braced value holding a `}` before its end is cut at that `}`.
- A pipe table or a `#` file mixed with lines of another shape is not
  read as one; profile the call records on their own.
- A Local Storage CSV with no title row is positional data with no names;
  it is read as `csv` with `col_1`, `col_2`, ... as before.
- Not read yet, so a worksheet without the shape is not proof the source
  is another one: a tight list with a space after the tag's colon
  (`[0]: DEVICEMAC:`) or behind an RFC 5424 header, or holding an empty
  value (`VPNNAME:;`); a `#` file whose `sep=#` line a `#` comment line
  follows; a field-identifier line whose first key carries no identifier
  (`Schedule=predictor;Protocol(1001)=UDP;`); and a dash run whose
  free-text value another glued key follows.

## Choosing the target

A recipe extracts a value cleanly; the field-anchor index
(`scripts/lookup_anchor.py`) tells you which `xdm.*` path it belongs to.
Use them together: recipe for the extraction, anchor lookup for the
location. When a value has no confident XDM home, document it in the
NOT MAPPED block rather than forcing it.
