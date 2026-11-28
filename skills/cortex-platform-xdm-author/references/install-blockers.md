<!--
SPDX-FileCopyrightText: GoCortexIO
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Install-blocking constructs

Five constructs cause the platform to reject a pack install with an opaque
101704 that names no field and no line. All were isolated by live-tenant
bisection, and all are measured at zero false positives against a corpus of
shipped rules. They are errors, not advisories: a rule carrying one lints
clean everywhere else and still cannot be installed.

A sixth, ERR-035, fails the other way, as the pack-building session reported
it: the pack installed without error and the rule was never applied. A
seventh, ERR-036, installs and then raises a health error at each shared
recompile while the dataset receives data. They are on this page for the
property all seven share -- the tenant is the first place the rule fails,
and nothing there points at the line -- and each has its own section near
the end, followed by a note on the health issue's label, which does not
say which rule failed.

An eighth is in a parsing rule, not a modelling rule: a `target_dataset`
the platform did not permit, a platform-native NGFW dataset name
(WARN-064). It is on this page because the tenant is where it failed. Its
console message was not captured, so whether that message pointed at the
line is not known. Its section follows the note on the label.

A banned field (ERR-029) belongs on the page for the same property. Its
code and its registry live in [banned-fields.md](banned-fields.md); the
last section here records what one costs through a pack install, which is
worse than a refusal, and the console check that names it.

The linter is the single source of truth for the code list; run
`python3 scripts/lint_rule.py --list-codes`. This file explains WHY each
construct is fatal, which the code list cannot.

## ERR-030 -- positional body capture on a syslog source

A payload field anchored on `^` or on a fixed offset rather than on its own
token. It reads correctly on the arrival form the sample happened to show and
silently mis-reads the other, because a relay prepends its own header and
shifts every offset. Blocked as an error rather than an advisory, because
static lint cannot prove the negative and the failure is invisible in the
sample. Recipe 17's key captures are exempt in exactly the shapes the
scaffold writes, and in the shapes 2.20.0's scaffold wrote, because their
scan assumes no offset and a key anchors them; WARN-065 asks for a 2.20.0
capture to be scaffolded again. See [syslog-envelope.md](syslog-envelope.md).

## ERR-031 -- an XDM_CONST member that does not exist

A SECOND SHAPE, and it is not a banding problem. The VIRTUALIZATION story
marker is NOT a constant: there is no `EVENT_TAG_VIRTUALIZATION` member, and a
MODEL rule naming one fails the install the same opaque way. It is not a finer
member of a coarser enumeration, so the usual remedy -- band into the closed
list -- is wrong here and would file the record under a story it does not
belong to. The marker is a bare quoted string,
`xdm.event.tags = arraycreate("VIRTUALIZATION")`, which is what the upstream
VMware ESXi and vCenter rules write. ERR-031 carries this fix per member rather
than giving the generic advice. See
[house-conventions.md](house-conventions.md) and
[virtualization-mapping.md](virtualization-mapping.md).

The closed lists LOOK like well-known external enumerations and are not. The
member that seems obvious by analogy with the outside world is routinely
absent, and assigning it fails the install.

Syslog severity is the clearest case. Syslog defines eight levels; the
`LOG_LEVEL` closed list has only five members:

```
XDM_CONST.LOG_LEVEL_CRITICAL
XDM_CONST.LOG_LEVEL_ERROR
XDM_CONST.LOG_LEVEL_WARNING
XDM_CONST.LOG_LEVEL_NOTICE
XDM_CONST.LOG_LEVEL_INFORMATIONAL
```

There is no EMERGENCY, no ALERT and no DEBUG. Floor syslog 0 and 1 to
CRITICAL, and map 7 to INFORMATIONAL. The same trap recurs in the operation
verbs: there is no logout verb at all, so a logout record takes an honest
`xdm.event.type` and no invented operation.

ERR-031 DOES NOT CHECK EVERY FAMILY. It judges a member against the closed
list only in seven families, the ones whose lists were measured complete
against a corpus of shipped rules -- `LOG_LEVEL`, `EVENT_TAG`, `OUTCOME`,
`USER_TYPE`, `SIGNATURE_STATUS`, `URL_CATEGORY` and `LOGON_TYPE` -- plus the
few absent members it names one by one, such as the VIRTUALIZATION tag and
the logout verb above. An invented member lints clean in three cases: in a
family [xdm-const.md](xdm-const.md) lists in full but outside the seven
(`CLOUD_PROVIDER`, `OS_FAMILY`, `THREAT_CATEGORY`, `AGENT_TYPE` and
`PRIVILEGE_LEVEL` among them, so the speculative members that page's opening
paragraph warns against are not caught); in a family the page lists only in
part (`OPERATION_TYPE`, `IP_PROTOCOL` and `IDENTITY_TYPE` among them); and in
a family the page does not list at all. A gate over a list no corpus has
confirmed complete would report the page's own gaps as the author's errors,
so in all three cases the check is the author's.

Check every constant against [xdm-const.md](xdm-const.md) before assigning it.
If no member matches, omit the field.

## ERR-032 -- a regextract with more than one capturing group

`regextract` returns an array over a single group. A second group does not
give a second output; it changes what the first one means. It is also dead
weight, because `arrayindex()` reads one. Use one capturing group per
`regextract`, and use non-capturing groups `(?:...)` for grouping.

## ERR-033 -- a lookahead or lookbehind

The engine does not support lookaround and does not say so. The query HANGS
rather than failing, so the caller sees a timeout that reads like a crash in
whatever ran it, with nothing pointing at the regex. Rewrite the pattern
without lookaround; the recipes in
[extraction-recipes.md](extraction-recipes.md) are all lookaround-free.

## ERR-034 -- an unquoted read of a reserved raw column

The READ is the fault, not the assignment. A raw column whose NAME is a
query-language construct must be escaped with backticks when it is read:

```
alter tmp_target = `target`
```

The `tmp_` convention is no defence here, because it protects the name a rule
CREATES rather than the name it READS. Renaming the column at source is better
where you control what writes it. The backtick escape is what 328 shipped
upstream rules use, and they never omit it, so the check accepts it.

### Which names qualify, and why the guess is a bad guide

Membership was derived from a corpus, not from how SQL-ish a word looks:

- `timestamp` and `dst` are read bare in shipped rules and are demonstrably
  NOT reserved.
- `contains` and `call` turn out not to be column reads at all -- 1428 of
  `contains`'s 1429 occurrences are the operator -- so they are excluded for
  want of evidence rather than because they were measured safe. That is a
  distinction an earlier statement of this got wrong.
- `in` IS reserved as of 1.9.1. It was held out on the belief that flagging it
  would fire on every `action in (...)`, which measurement refutes: the read
  patterns only match in VALUE position and the operator follows an
  identifier. 570 operator uses in the corpus, zero matched, against 9
  backticked reads.
- `out` is NOT reserved and must not be added on symmetry with `in`. It is
  read bare 8 times in shipped rules, which makes it an ordinary column name
  like `timestamp` and `dst`.
- `config` IS reserved as of 2.1.3, isolated by live-tenant bisection over
  five uploads on a GitHub Enterprise Cloud audit source.

`config` is the one to argue from when a name looks safe because the corpus is
quiet. It is read neither bare nor backticked anywhere in the corpus, yet it
is fatal, and this linter's own `_STAGE_KEYWORDS` table had listed it as a
language construct all along, beside three names already reserved. The
evidence was in the bundle, unread, not merely missing.

Its bisect also needs THREE probes rather than two. Assigning the same value to
the XDM field from a DIFFERENT column is what proves the FIELD innocent, and
without that middle probe the wrong conclusion is that `xdm.target.url` is
gated rather than the column read.

### The set is mirrored

`_ERR034_RESERVED` in `scripts/lint_rule.py` is copied by hand into a
pack-building release gate, which gates the same fault at upload time. A
change to the membership must be raised as an issue at
https://github.com/gocortexio/skills/issues in the same change, so the
gate's copy moves with it -- see the standing commitment in SKILL.md under
"Called as an instrument".

## ERR-035 -- a stage with no body, which installs and is never applied

A stage keyword followed directly by the next `|` or by the terminal `;`,
with only comments or whitespace between, is not a no-op. Reported by the
pack-building session on a Huawei NE modelling rule: the pack uploaded
without error, the platform kept serving the version of the rule installed
before it, and deleting the empty stage, a one-line change, was the fix.

```
| alter
    tmp_user = arrayindex(regextract(_raw_log, "user=(\S+)"), 0)
| alter
| alter
    // this stage's comments follow its keyword, so the bare line above
    // reads as their heading
    xdm.source.user.username = tmp_user
;
```

It is left behind when a stage's only assignment is deleted and its keyword
is not. Two stage keywords on consecutive lines are easy to read past,
especially when the second opens with a block of comments. ERR-035 reads the
rule with comments removed, and reports:

- a stage keyword with an empty body, at the head of a pipeline or after a
  `|` -- any stage, `call` included, not only the ones the linter's own
  stage table lists;
- a `|` with no stage after it;
- an empty stage written on the same line as a `[MODEL: ...]` header.

`scripts/verify_rule.py` refuses the same text, with exit 1, as a malformed
rule naming the empty stage and its line. It refuses before evaluating any
record, so an empty sample, or one whose records the leading filter drops,
does not let the rule through. It used to evaluate an empty `alter` as a
stage that does nothing and to skip an empty `filter`, which is how an
offline check agreed with a rule the platform would not apply.

ERR-035 can stay silent where a backslash sits inside a string literal. What
a backslash means inside an XQL literal is not settled by the shipped rules:
upstream content needs it to pair with the next character in one place, to
escape only a quote in another, and to be a plain character in a third
(`split(x, "\")`). ERR-035 masks the rule under all three readings and makes
no finding on a stage that touches any line they mask differently, wherever
on the line the difference falls. That is wider than the cases where the
readings would really cut the line into different stages, and it is chosen
because a refusal of valid XQL is the expensive direction: an empty stage
written next to such a line is not reported by the linter.

The verifier does not abstain there for an empty `filter` or `alter`. It
reads stages its own way, by the keyword at the start of a line, and refuses
one with nothing in it whatever the next line holds, so next to such a line
the linter can pass a rule the verifier refuses. An empty stage of any other
kind there is not named by either; the verifier stops on it as a construct
it cannot read, once a record reaches it.

Measured before it was made an error, because a release gate that runs
this linter refuses on any error it emits. It finds nothing in
the 329 upstream modelling rules, the 153 upstream parsing rules or the
upstream correlation queries, and nothing in the shipped content-pack
rules and queries, so it blocks no shipped file. Over the history of the
content-pack rules it finds only the Huawei NE rule, inside the window the
defect was live.

## ERR-036 -- `contains "$"`, which installs and then raises a health error

`contains` with a bare one-character dollar literal as its right operand --
the shape this bundle itself taught for a machine account until 2.18.0 --
installed in two packs' modelling rules and then raised a health error
naming the operator at each shared recompile while the dataset received
data (OBSERVED, reported by the pack-building session on 2026-11-08). A
dataset with no fresh data stops raising it, so silence while a feed is
down confirms no fix:

```
unable to resolve operator CONTAINS ... CONTAINS right operator must be
string, field, or function
```

It arrived under either health label (see the next section). Ad hoc XQL
and `datamodel dataset =` queries both ACCEPT the form, so no query
reproduces the fault and an offline or ad hoc check passes it. In one of
the two packs, a release whose only change to the model rewrote those
tests as `~= "\$$"` stopped the error, with the feed unbroken, while
`contains "@"` stayed in the same model and raised nothing, so the
operator itself is not the fault. The other pack changed much more in the
same release, so it confirms nothing on its own. Whether a dataset's rows
are modelled while the error recurs was not measured.

```
// WRONG -- installs, then raises the CONTAINS error at each recompile
tmp_user contains "$", XDM_CONST.USER_TYPE_MACHINE_ACCOUNT,

// RIGHT -- a trailing dollar, the machine-account marker
tmp_user ~= "\$$", XDM_CONST.USER_TYPE_MACHINE_ACCOUNT,
```

`~= "\$$"` matches a TRAILING dollar only. A machine principal in UPN form
writes the dollar before the `@` (`HOST$@REALM`), which the anchor does not
match; a test keyed on a UPN needs the `\$@` case too, and that form has
not been compiled in a model rule (REASONED).

ERR-036 refuses the bare one-character literal, single- or double-quoted,
at error severity. A longer literal containing `$` is not linted, because
it has not been tried. Measured before it was made an error: upstream
modelling rules carry no `contains "$"` and do carry `~= "\$$"` for a
machine account (demisto/content at 0e5f21b0b6), and the shipped
content-pack rules no longer carry it, so it blocks no shipped file.

## A "Parsing Rule Error" can be a modelling-rule fault

A health issue's label does not say which rule failed (OBSERVED, reported
by the pack-building session on 2026-10-31). The same error text was filed
under "Parsing Rule Error" and under "XDM Modeling Rules Error" for one
dataset, and a dataset whose parsing rule had no `contains` at all carried
the CONTAINS error of ERR-036 under the parsing label. The 8.16 platform
upgrade moved one model's runtime error from the XDM label to the parsing
label, on a pack that ships no parsing rule. So read the error TEXT, not
the label, and search BOTH the parsing rule and the modelling rule for the
construct it names. No lint code: the label is the platform's, not the
rule's.

## WARN-064 -- a parsing rule that targets a platform-native dataset

A parsing rule must target a dataset the pack owns. The platform's native
Palo Alto Networks NGFW dataset names, `panw_ngfw_<type>_raw`, are NOT
PERMITTED as a parsing rule's `target_dataset` (OBSERVED by a pack-building
session on another device, relayed by the owner on 2026-11-21). The console
or install message was NOT CAPTURED, so this page cannot quote it, and
cannot say at which step the platform refused the target.

```
// WRONG -- a platform-native NGFW dataset as the parsing rule's target
[INGEST:vendor="acme", product="edge", target_dataset="panw_ngfw_traffic_raw", no_hit=keep]

// RIGHT -- a dataset the pack owns
[INGEST:vendor="acme", product="edge", target_dataset="acme_edge_raw", no_hit=keep]
```

The pack's modelling rule then reads the same name,
`[MODEL: dataset=acme_edge_raw]`. That is the `<vendor>_<product>_raw`
shape the MAPPED-header template gives a pack's dataset, and the shape
upstream uses: MEASURED at demisto/content 0e5f21b0b6, the 153 upstream
parsing rules carry 169 `[INGEST:]` headers, every target ends `_raw`, 143
are `<vendor>_<product>_raw` from the header's own vendor and product
lower-cased (127 case for case), and none is a `panw_ngfw_` name.
Upstream names `panw_ngfw_traffic_raw` only as a dataset a query reads.

WHAT IS NOT ESTABLISHED. Whether every platform-native dataset is refused
as a target, or only this family: the session saw the `panw_ngfw_` names,
and no other native dataset is reported tried. Which `panw_ngfw_` types
were tried was not relayed either; the report names the family. And a
MODEL rule that READS a `panw_ngfw_` dataset is a different statement,
which this report does not cover.

WARN-064 flags an `[INGEST:]` header whose `target_dataset` is
`panw_ngfw_<type>_raw`, quoted or not, outside comments and literals. It
matches the family the report names, narrowed by this bundle's choice to
lower case and a one-word type, so `PANW_NGFW_TRAFFIC_RAW` and
`panw_ngfw_global_protect_raw` are not matched. The narrowing is not an
observation: which types were tried was not relayed. It reads the whole file
once, because an `[INGEST:]` header sits outside every `[MODEL:]` block, and
a MODEL rule that reads such a dataset is not judged. It is a warning, not
an error, as WARN-060 is: no refusal message is recorded. ERR-013, an error
whose refusal message survives nowhere this bundle can read (see
[parser-idioms.md](parser-idioms.md)), is why the bundle does not block on
one. If you meet the refusal, capture its console or install message and
raise it as an issue at https://github.com/gocortexio/skills/issues: the
message, cited, is the evidence that would make WARN-064 an error.

RUN IT ON THE PARSING RULE. A pack's `target_dataset` lives only in its
parsing rule, `ParsingRules/<name>/<name>.xif`, and WARN-064 reads only the
file the linter is handed. The modelling-rule run does not read that file,
and nor does a release gate that lints only a pack's `ModelingRules`, so
neither shows WARN-064. Run
`python3 scripts/lint_rule.py` on the pack's ParsingRules `.xif` as well:

```
python3 scripts/lint_rule.py <pack>/ParsingRules/<name>/<name>.xif
```

The linter's other checks are written for modelling rules. MEASURED at
demisto/content 0e5f21b0b6: 150 of the 153 upstream parsing rules lint with
no finding, and the other 3 draw ERR-012 only.

## ERR-029 -- a field outside the selected data model, which holds the tenant in Installing

A field the upstream schema lists can still be outside the data model a
MODEL rule validates against. `xdm.target.user.group` was the case that put
this here, reported by the pack-building session on 2026-10-27 from one
modelling rule, all of it OBSERVED:

- the upload is accepted, and the uploader reports a polling timeout with
  101704 that names no field and no line;
- the tenant then stays in state `Installing` for about an hour, and every
  upload in that time is refused with "can't aquire cluster lock, state
  must be 'Idle' but it's 'Installing'";
- the installed version never changes.

No error names the field anywhere on that path. It took five installs of
bisection to narrow it, and one paste to name it: the same rule pasted into
the console's data model rule editor answered "xdm.target.user.group is not
part of the selected data model". So when a 101704 cannot be narrowed from
the rule text, paste the MODEL rule into the data model rule editor before
bisecting by install: it names a field outside the data model, and it costs
no install and no hour of lock. For that rule its one error was complete:
the rule also added six other fields new to the estate, and with the
refused field removed the editor saved it with no error (OBSERVED,
2026-10-27; the accepted fields are listed in
[banned-fields.md](banned-fields.md)). That is one case, not proof that
the editor always names every out-of-model field in one pass, so clear
what it names and paste again until it saves.

The linter refuses the field by name (ERR-029) once it is in the registry.
It cannot know a field is outside the data model before a tenant has said
so: neither `lint_rule.py` nor `verify_rule.py` reported this rule, because
the path is genuine and the schema page listed it. A field no upstream modelling
rule assigns deserves that paste before a release depends on it, and so does
an `XDM_CONST` member new to the estate: a release that added several
`THREAT_CATEGORY` members no shipped rule had used had its WHOLE model pasted
first, and it saved clean (OBSERVED, 2026-11-04). Paste the whole model, not
the changed lines, because the model the editor saves is the one the release
depends on.
