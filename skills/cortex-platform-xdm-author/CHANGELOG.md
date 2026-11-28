<!--
SPDX-FileCopyrightText: GoCortexIO
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Changelog

Per-version change history for the `cortex-platform-xdm-author` bundle. The current version is declared in the `SKILL.md` frontmatter; this file is not loaded at runtime and exists for provenance.

## 2.23.1

A READER WITH ONLY THE BUNDLE. Things the bundle told a reader who has nothing else did not
hold: how to run its tests, maintainer steps they could not take, what the worked examples
carry, where some checks stop, the addresses in its test data, and build details in its own
history. Patch: no rule, lint code, check or mapping changed, and `assets/field_impact.json`
declares no field impact.

- Running the tests. `SKILL.md` and `tests/README.md` gave `python3 -m unittest discover`, and
  they and `README.md` called the suite stdlib-only. The scripts need only the standard library,
  but the suite needs pytest: unittest discovery never collects 32 of its 1,232 tests, the shared
  bundle-standard checks among them, and reports success. All three now give
  `python3 -m pytest tests -q -p no:cacheprovider` and say pytest is needed, and
  `tests/README.md` says how to keep `.pytest_cache` and `__pycache__` out of the bundle. A test
  docstring that called unittest the documented runner now says it was until this release, and
  the `tests/README.md` row for the Stage 0 oracle says its git comparison runs only in the
  maintainers' repository, which holds the 2.18.0 release commit, and skips elsewhere.
- The banned-field mirror. `references/banned-fields.md` told the reader to message another
  tool's maintainers and described a local build of that tool. It now names the public image,
  `gocortexio/spellbook:latest`, says spellbook carries the full banned set from its release
  1.25.9 (public prerelease `1.25.9-beta.2`) and an older image carries only one of the four
  paths (none before 1.23.0), and routes a change to the set through the spellbook project's
  issue tracker, https://github.com/gocortexio/spellbook/issues. The pin's failure message in
  `tests/test_banned_fields.py` says the same, and two new tests hold the page to both public
  routes and refuse any other spellbook image name, with or without a registry prefix, in any
  shipped file outside this changelog. Neither the page nor the pin says any longer that
  spellbook pins its copy with a test of its own, which spellbook's public source does not show.
- Reports a public reader can make. Where the bundle told a reader to message the owner of the
  release gate that mirrors ERR-034's reserved set, or to send a WARN-064 or ERR-013 refusal back
  to this bundle, it now says to open an issue at https://github.com/gocortexio/skills/issues:
  `SKILL.md`, `references/install-blockers.md`, `references/parser-idioms.md`, the reserved set's
  comment and WARN-064's recommendation in `scripts/lint_rule.py`, the reserved-set pin's failure
  message in `tests/test_lint_rule.py`, and `tests/README.md`. No check changed.
- The worked-examples index. It said every walkthrough carries a raw log sample, a field
  inventory, pattern selection and field-anchor lookups, and that every rule is reproduced
  verbatim from a content pack. Only 01-05 carry that whole sequence; 06 and 07 carry a sample
  for each wire format; 08-16 carry no raw sample; 02 prints the skeleton of its rule and lists
  what the complete one adds; 13 and 15 are authored from the vendor's own conventions. The
  index now says what each group carries, and how to exercise a rule that comes with no sample,
  and the line in `SKILL.md` that points at it no longer calls every walkthrough end to end.
- Limits stated where a reader looks. `references/install-blockers.md` names the seven
  XDM_CONST families ERR-031 checks and the three cases in which an invented member lints clean
  unless ERR-031 names it one by one: a family the constants page lists in full outside the
  seven, so the speculative members that page warns against are not caught; a family it lists
  only in part; and a family it does not list. `references/authentication-mapping.md` states the
  authentication classifier's scope as the linter applies it. WARN-042 classifies a whole MODEL
  block, counts a mandatory field that any statement in the block assigns, and checks the
  block's last assignment to each, so a statement over another record kind beside an
  authentication one is judged as authentication. WARN-059 classifies each statement. Neither
  sees a marker set inside a called `[RULE:]`, and neither reads
  `XDM_CONST.OPERATION_TYPE_AUTHENTICATION` as a marker. `tests/README.md` states that the
  no-emphasis check misses a span across a line break. None of the checks changed.
- Documentation addresses. Synthetic test data and one recipe used addresses outside the
  documentation ranges: the AcmeShield WAF client, the Azure and GCP callers in the fixtures and
  in the mapping-accuracy corpus with their expected values, the Recipe 2 destination and its
  test, and the sample addresses of five profiler tests and an HTTP status test. Each is now in
  192.0.2.0/24, 198.51.100.0/24 or 203.0.113.0/24, and an example identity in
  `references/authentication-mapping.md` moved from a registrable domain to `example.com`.
  Every test reads the same result from the new values.
- History a reader cannot reach. The 2.17.1, 2.17.3, 2.17.4 and 2.19.3 entries below named a
  commit that is not public, two local image identifiers and two local image names, builds as
  local, unpushed or untagged, and the spellbook project as a session. Those words are gone, and
  the reports they describe are credited to the spellbook project; every entry and its account
  of what changed is kept. The 2.19.3 note in `assets/field_impact.json` no longer names a local
  image.

## 2.23.0

VENDOR LOG SHAPES. The profiler reads five shapes that it used to report as one opaque
message, or as false fields taken from inside a value. Each one has its own gate, so a line that
only looks like one of them is read as it was in 2.22.0. The scaffold writes a capture for each
shape, and Recipe 18 in `references/extraction-recipes.md` describes both sides. The captures
are evaluated offline with `scripts/verify_rule.py` and have not been run on a tenant.

- Field-identifier lists. In `Protocol(1001)=TCP;SrcIPAddr(1003)=192.0.2.44;` each field is
  named by its name alone, and `kv_shape.key_ids` keeps the identifiers. The dash-glued run,
  `-IfName=x-MACAddr=y`, is also read, both as a prelude to such a list and on its own. A bare
  dash run is the new `kv-dash` format.
  - An identifier is four digits starting with 1, as the vendor numbers them. The scaffold's
    capture escapes it and reads any such one, so a name written under two identifiers reads
    either.
  - A braced value is read whole.
  - A one-digit `item(1)=` in a URL, `f(x)=` in prose, a year in brackets (`Budget(2026)=`),
    spaced command-line options and prose quoting a run are not read as a list.
- Tight `KEY:value;` lists, with no space after the colon, such as
  `DEVICEMAC:0000-5e00-5301;USER:alice;CIB ID:2148;`. These carry `kv_shape.style` `tight`
  (`kv-colon` when bare), and a key may be two words. Their own capture keeps any colons in a
  value: an IPv6 address, a MAC, a URL.
  - The first key follows the line start or the prelude's `]` or `)`, never a bare colon, so
    the `db8` of an IPv6 relay host is no key; the capture takes a key after the same marks.
  - Lower-case lists (lower-case clock times included), a line with a `key=` segment and the
    spaced shape keep their old reading. A list in capitals is read, clock times included.
- A JSON object carried as a value, `jsonCdr={...}` (spaces allowed around the `=`), is
  unpacked into `jsonCdr.<name>` fields, and `kv_shape.json_body` names the key.
  - A key spelled inside one of the object's strings is no longer read as a field.
  - A bare file of such lines no longer loses its first record to a header.
  - Lines that carry the object under different keys list them all in `json_bodies`, and
    each field reads from its own key's object.
  - A key holding a dot, and text after the object holding a `}`, are flagged
    (`json_dotted_keys`, `json_trailing_brace`) and left to the author in the rule.
  - An object of two keys, a truncated one and a single-quoted one are left alone, and a CSV
    or SSV row whose last cell is such an object keeps its delimited reading.
- Pipe tables whose titles sit on rows of their own, such as `[S=1201] |CDRReportType |...`.
  A bare file is the new `psv` format; relayed over syslog, it keeps its envelope format and
  carries `pipe_table`. Title rows are not records.
  - The text before a row's first `|` must be a header (a `[S=n]` tag or a syslog or relay
    header), so a key/value, CSV, TSV, SSV or CEF line ending in a `|` list keeps its reading.
  - Title rows are the rows whose first title ends in `ReportType` (a renamed title may hold
    spaces), or, with none, a row of names repeated cell for cell above rows that are all
    data. A pipe-delimited log, a repeated event in one included, a markdown table or prose
    with pipes is not a table.
  - The scaffold takes each column by position from the line's first `|`, so it is not
    anchored on `^` and passes ERR-030, and notes that title rows reach the dataset and take
    the `GOCORTEX_UNMODELLED` catch-all.
  - A stream that interleaves signalling and media records carries a title row for each;
    `pipe_table.title_sets` lists them with their report types, and the scaffold reads a
    column the title rows place differently behind an `if()` on the row's report type.
- `#`-separated files, with a `sep=#` line (a byte-order mark allowed) or eight fields or
  more, are the new `hsv` format.
  - Without a `sep=#` line, a line of another format ending in a `#` list, a banner of `#`
    and two lines of hashtags are not one.
  - A repeated `sep=#` line and title row, which joined files carry, are not records, and a
    trailing `#` on a title row adds no column.
  - Recipe 17's quote-aware positional cell reads each column with `#` in place of `;`; it
    opens with `^`, as a bare file row's does, and is written for no syslog source.

A lone dashed pair straight after a network device's syslog tag and ended by `;`
(`%%10SHELL/5/SHELL_LOGIN: -DevIP=192.0.2.1; VTY logged in`) is read as well; after an
application's tag it is a command-line option and is not.

No fixture, asset or corpus file the bundle carried before profiles differently; only samples in
these shapes do, and nine new fixtures in them carry the tests. Of the 65 carrier field names
that 2.22.0 declined at least partly because of the log's shape, 53 are now produced from a
sample in the vendor's own shape. The other 12 are:

- names found in no vendor-shaped sample;
- names a vendor never emits as keys;
- a three-segment JSON path;
- a word in prose.

The anchor index is unchanged; adding the 53 is a separate review. No field's meaning,
mandatory set or banned entry moved.

## 2.22.0

CARRIER FIELD NAMES. 62 name-and-path pairs come into the anchor index. Each is a vendor's own
field name, confirmed by that vendor's public log, call-record or RADIUS accounting reference, or
by a public modelling rule for the vendor. Four independent reviews accepted each one
unanimously, on four grounds:

- the target path is right for what the field holds, its direction included;
- the profiler produces the name from a log in the vendor's own shape;
- it competes with no name the index already holds;
- the evidence shows the name as the vendor emits it.

They cover:

- session border controller call records: calling and called numbers, call identifiers,
  durations, disconnect causes, signalling addresses, ports, realms and trunk groups;
- RADIUS accounting from carrier routers and SBCs: session identifiers, session time,
  framed addresses, the port identifier and the octet and packet counters. Input is what the
  access server received from the user, so it maps to the source's sent counts, as RFC 2866
  defines it;
- SIP proxy accounting: method, response code, reason, and the user and domain on each side;
- network-device logs: interface, VLAN, event identifier, severity and attack protocol keys.

None of the 62 names was in the index on any path, so no existing suggestion changes. The
profiler now resolves them where it resolved nothing before. A vendor with no Cortex dataset
prefix adds no exampleVendors token.

Not taken, and why:

- Names the profiler cannot read from the vendor's own log shape, because of how the log is
  written: keys that carry a numeric field identifier in brackets (`Name(1003)=value`), call
  records written as pipe tables or `#`-separated files, and JSON carried inside a syslog
  message. Teaching the profiler those shapes would make most of them usable.
- Names whose target, direction or meaning a review disputed, and names too generic to rank
  safely.

## 2.21.1

RECIPE 17, AFTER THE TENANT PROBE. Queries built from Recipe 17's constructs were run on a
tenant, and the follow-up found defects in the captures 2.20.0's scaffold writes. Three are
fixed, each with a regression test:

- A quote straight after a value's first character (`msg=5" pipe;user=bob`) stranded the
  scan, so every later key on the line read nothing. The alternative that takes a value's
  first character now takes any quotes that follow it. Two openers together
  (`filter=="..."`) take their quoted run whole, so the wider scan never walks into quoted
  text.
- An empty value (`note=;user=alice`, `note=, user=alice`, `note:; src: ...`, and
  `note= user=alice` on a space line) swallowed the separator after it, so the next key read
  nothing. The path to a key now steps over an empty value's separator.
- The line's first key could follow `=`, so a key spelled only inside the first value
  (`user=uid=bob,ou=people;src=192.0.2.1`) was read from inside it. The character straight
  before a first key may no longer be `=`.

Keys that differ only by case are now told apart. Where the sample carries one key in two
cases (`Src` and `src`), each pattern pins its own key's case with a scoped `(?-i:...)`. A
tenant run on 2026-11-27 showed the flag restores case inside a pattern that otherwise folds
it. The leading `(?-i)` form also worked there, but Python's re refuses it, so the scaffold
writes only the scoped form, which the offline verifier also reads. A key seen in one case
only stays folded.

A repeated key was NOT changed. The rule reads its first occurrence after a delimiter, the
second where the line's first key repeats. Trying the line's first key first was built and
then reverted before this release, because that path crosses any prelude: it read a pair
inside RFC 5424 structured data, a key inside a quoted first value, and a multi-word key's
last word in place of the list's own key. Recipe 17 and the scaffold's flag now state the
repeated-key reading as it is; the page previously said the rule reads the first.

WARN-065 is new and advisory. It reports a Recipe 17 capture in the shape 2.20.0's scaffold
wrote. That capture assumes no offset either, so ERR-030 still exempts it; WARN-065 asks for
the rule to be scaffolded again.

OBSERVED ON A TENANT (2026-11-27), from two probe rounds. The complete patterns for the `k=v;`
and bracketed `key: value;` shapes printed, on every column, the value the offline verifier
prints. An empty capture is `""` and not null, so Recipe 17's `if(tmp != "", tmp)` guard is
needed wherever a field must stay null. `split()` ignores double quotes, so `a;"b;c";d` splits
into four. `xql-language.md` and Recipe 17 now say so; Recipe 17 already reads a positional
column with a quote-aware regextract and never with `split()`. The first round, run on an
earlier draft of the patterns, also showed that a `\"` inside a string literal, `\w` inside
a character class, escaped brackets, a lazy capture ending at its first terminator and a
counted repeat behave as the offline verifier models them.

Recipe 17 also states five limits it already lived with:

- An unquoted value holding the delimiter and then `word=` ends there, and the profiler reads
  the line the same way.
- On a `key: value` list, a first key straight after a syslog tag's colon is not read.
- A list's first key straight after an MDC block holding unquoted pairs is not read.
- A long run of `[` before structured-data elements is slow in the offline verifier when
  the key is absent.
- A value that itself opens with a second opener and a quoted run is cut inside the run.

No field's meaning, mandatory set or banned entry moved.

## 2.21.0

SOURCE REVIEW OF THE ANCHOR INDEX. Two earlier merges, in 1.6.1 and 1.8.0, added synonyms taken
from third-party parser mapping tables. Every name they added was held to one rule: it stays only
where it is the vendor's own field name, confirmed by a public modelling rule for that vendor or by
the vendor's own documentation.

- 141 name-and-path pairs come out. Some were a parser's internal capture names, which no vendor's
  log carries; the rest could not be confirmed.
- A second, independent check of every removal restored 10 pairs that a public rule or a vendor's
  documentation does confirm.
- No anchor lost its last synonym, and no curated seed was touched.

TWENTY-ONE VENDOR FIELDS. The same rule admits 21 new name-and-path pairs: 20 names the profiler
could not resolve before, and one existing name on a second path. Each is a vendor's own field
name, judged unanimously by four independent reviews:

- whether the target path is right for what the field holds;
- whether the profiler ever looks the name up;
- whether it changes the top suggestion for that name, and rightly;
- the confirming evidence.

48 other candidates were declined:

- names the profiler never looks up: an array marker, an index suffix, a path three segments deep;
- a wrong target;
- a value or a single letter;
- no confirmation.

EXAMPLE VENDORS. Every `exampleVendors` token is now a Cortex dataset prefix.

- A token read from a rule's name, or from a third-party parser's name, is mapped to the prefix of
  the dataset that uses it.
- A token is dropped where its vendor has no Cortex dataset, even where a name it supported stays.
- The class label that stands in for an unnamed source is kept, by design.
- Every list is capped at 12. On a few anchors a mapped token falls past the cap.
- 113 anchors' lists change.

ORDER. Every anchor's synonyms are sorted by count, descending, then in the order the index was
generated in: punctuation, then digits, then letters. `synonyms_simple` follows the same order. New
tests hold:

- the order;
- the cap;
- that no synonym carries an array marker;
- a sample of the new names.

Minor: anchor index changes only. No rule, lint code, check or mapping rule changed.
`assets/field_impact.json` declares no field impact; for some raw names the profiler's suggestions
now rank differently.

## 2.20.0

SEMICOLON SHAPES. A sample whose fields are separated by a semicolon was misread three ways:

- `k=v;k=v` collapsed into one field holding the rest of the line;
- `k=v; k=v` kept the `;` on every value, so an address was typed as a string;
- positional `a;b;c` came out `unknown`.

A `key: value;` body inside a syslog envelope stayed one opaque `_message`.

`scripts/profile_log.py` now reads each line's key/value shape, and reports `kv-semicolon`,
`kv-comma` and `kv-colon` beside `kv`.

- A comma or semicolon reading replaces the space reading only where it KEEPS EVERY KEY the
  space reading found. A key that is the tail of a multi-word key (`Device IP Address`) counts as
  kept only where its other words are free text. So no space-delimited line loses a pair,
  whatever a value holds: an unquoted DN, a list, a URL's matrix parameters, a cookie.
- Even then the delimited reading must also show one of two things. Either most space values
  before the last, two at least, carry the delimiter on their end (`k=v; k=v`, Cisco ISE). Or it
  reads more pairs, while the space reading does not already hold two pairs with at most one of
  them glued by that delimiter to a following pair. None of its values may hide a space-separated
  `key=`.
- A `key: value;` reading needs three pairs. It is considered only where no `=` reading outside
  quoted values finds two, and it never counts a pair inside a quoted CSV cell.
- Every line is read by its own shape. The worksheet's `kv_shape` records:
  - the majority reading;
  - each bracket that closes a pair list, found even when the list opens well before its first
    key;
  - `mixed`, the lines of another shape;
  - `repeated_keys`;
  - `prelude_keys`, the pairs read before a list's first key (RFC 5424 structured data, an MDC
    block);
  - `escaped_quotes`.
- A quote opens a quoted value only at the value's start. A doubled quote inside a quoted run is
  read as RFC 4180 writes it, and a backslash before a quote counts only when it is not itself
  escaped.

Delimited data is read csv-style, so a quoted delimiter stays in its cell and a quoted comma no
longer makes a CSV `unknown`.

- Where more than one delimiter is consistent, the one giving the most fields wins. A headered
  CSV or TSV of plain column names wins before any key/value vote.
- `ssv` needs four or more fields, counted outside quotes and parentheses, with few holding a
  space and a first cell that is not prose. So prose, class paths and user agents
  (`compatible; ExampleBot/2.1`) stay `unknown`. A space before a quoted `ssv` cell is skipped.
- The first row is the header unless it holds a value: a number, an address, a MAC, or a date or
  time in a common shape. So `2xx`, `95th Percentile`, `802.1X User`, `@timestamp` and a repeated
  `FUTURE_USE` stay column names.
- A headerless sample's columns are `col_1`, `col_2`, ...; a headerless CSV used its first record
  as the column names. Each headerless row also keeps its line as `_message` for the story scan,
  and the scaffold never maps it.

LEEF 2.0's declared delimiter (a character, or its code as `x5E`) is always honoured, and a
declared space reads quote-aware. LEEF 1.0 splits on its tab, so a value holding a space
survives, and a URL query (`?a=1&b=2`) no longer sends the extension to the space tokeniser.
Quoted attributes lose their quotes.

The pattern advice sends the new shapes to Pattern B and the new Recipe 17.

COMMA KV, BROKEN SINCE 2.4.0. The whitespace-only tokeniser read `a=1,b=2` as one pair, and left
a trailing comma on every value of `a=1, b=2`. A comma body inside syslog therefore either never
reached the envelope merge, or reached it with every address unreadable. A comma body now merges
clean, Cisco ISE's included. The old guard test used a one-token line and never reached the
merge path; the new tests use five tokens or more.

Readings change as a result:

- The NFM-P and Huawei fixtures' bracketed lists now surface clean addresses. For NFM-P the XTI
  block reports four of them as party indicators, and its pinned measurement is updated.
- A login noun holding an account (`login=alice@example.com`) is user attribution, no longer an
  authentication signal, as the value scan already read it.

RECIPE 17. `references/extraction-recipes.md` gains Recipe 17: one capture per field, each part
reading the line as the profiler does, and each unambiguous so that a long line cannot make the
offline verifier backtrack.

- A quote-aware scan runs from the line start, so a key spelled inside an earlier quoted value
  (`msg="failed for user=evil";user=alice`) is never matched.
- On a comma or semicolon line a key follows the delimiter, or is the line's first key with
  nothing before it holding `=` outside structured data. So a key spelled inside an earlier
  UNQUOTED value (`url=/login?user=evil;user=alice`) is not matched either. On a space-delimited
  line a later key follows a space or a quoted value.
- A `key: value` value starts with a space or a quote, or is empty, so `;src:203.0.113.66` inside
  a value sets nothing.
- A list's closer ends a value only where the sample's lists are bracketed, and an empty segment
  is skipped.

The page names its limits:

- regextract folds case;
- a key repeated on a line reads the first;
- a mixed sample follows the majority;
- pairs before a list's first key are left to the author;
- a two-pair line stays space-read;
- a list's last value runs to the end of the line, so Postfix's `status=sent (250 ...)` reads
  whole;
- a quoted value that never closes hides later fields;
- an escaped quote is flagged.

How the tenant's `split()` treats quotes is not established, so the page and
`references/xql-language.md` prefer the pattern to `split()` wherever a field may be quoted.
Recipe 4 now says how to read LEEF 2.0's declared delimiter. A test holds the page's printed
patterns equal to the scaffold's.

`scripts/scaffold_rule.py` writes this pattern for every field of the new shapes, and for a
key/value body inside a syslog envelope or an unknown line. There it used to write bare column
reads, or `json_extract_scalar` placeholders that read nothing. It lists:

- keys that differ only by case;
- repeated keys;
- lines of another shape;
- prelude keys;
- escaped quotes;
- a header that names a column twice;
- a header row that would map as data.

It keeps the placeholder warning while any stub is left.

ERR-030 EXEMPTS RECIPE 17. ERR-030 blocks a `^`-anchored body capture in a syslog rule, because
it assumes an offset. Recipe 17's key captures assume none, so in exactly the shapes the scaffold
writes they are exempt. Any other `^`-anchored capture still fires: a quote scan followed by a
bare capture, a rest-of-line grab, or a trailing alternation. `references/syslog-envelope.md`
and `references/install-blockers.md` say so.

ONE NEW ANCHOR. The demisto/content re-mine adds `mitre_tactics` as a synonym of
`xdm.alert.mitre_tactics`. Two upstream rules read it as a raw column. Of the 39 other unshipped
convergent pairs, 15 were identity twins, which the identity mirror derives rather than anchors,
and the rest were rule-local names or comment words.

TEST RUNNER. `tests/test_field_anchors.py` called `unittest.main()` before its last two test
classes, so running the file as a script skipped them. The call now ends the file.

Minor:

- new shapes in the profiler and the scaffold;
- a new recipe;
- a narrower ERR-030;
- one anchor synonym;
- six fictional fixtures.

No mapping rule changed. `assets/field_impact.json` classifies the one path named here as
mentioned only.

## 2.19.4

NO OTHER BUNDLE'S PHASE NUMBER. The 2.7.1 entry in `assets/field_impact.json` said its fixture
redaction happened "under the maestro's phase 902", naming another bundle's phase by number, which
an instrument never does and which that bundle's renumbering would also have left stale. The note
now names the work as a bundle-publication sweep. Patch: one note; no rule, lint code, check or
mapping changed, and `assets/field_impact.json` declares no field impact.

## 2.19.3

ONE SPELLBOOK IMAGE. `references/banned-fields.md` named two spellbook images, the one in use and
a test image, as builds of spellbook 1.25.9, the release that mirrors the banned set. The test
image is retired, so the sentence now names the one image alone, as a build of 1.25.9 or
later. Patch: one clause; no rule, lint code, check or mapping changed, and
`assets/field_impact.json` declares no field impact.

## 2.19.2

EVERY INSTRUMENT SHIPS AND WORKS WITHOUT THE PACK-BUILDING HARNESS, by the owner's rule of
2026-11-22: a skill may name another skill, and may not name or lean on the harness that conducts
them. This release brings the bundle into line with it. No rule, lint code, check or mapping
changed. Every sentence reworded keeps its meaning and the facts and dates it carried; another
bundle's law codes are replaced by the fact each stood for (below), and
`assets/field_impact.json` declares no field impact.

WHERE THE BUNDLE NAMED THE HARNESS. Four lines did, and the shared standard suite's new check,
`test_no_instrument_names_the_harness`, refused them: SKILL.md's "Called as an instrument", the
comment on `_ERR034_RESERVED` in `scripts/lint_rule.py`, the docstring of
`tests/test_field_impact.py` and the header comment of `assets/field_impact.json`. The caller is
now described by its role, a caller that owns a pack-building process, and the section still
carries five standing commitments. The mirrored reserved set is copied by hand into "a
pack-building release gate", and a change to it is announced to "that gate's owner"; the pin's
2.1.3 `config` report went to "both copies". The field-impact registry is read by "a pack
migration" as a precondition, and the precondition itself is stated rather than located: a
measurement of a second field against the still-installed old model is valid only if this bundle
did not move that field.

WHERE IT LEANED ON THE HARNESS WITHOUT NAMING IT. The check matches the name only, so the rest was
swept by reading.

- `references/install-blockers.md`: the mirrored-set section, as above; the ERR-035 measurement
  note, now "a release gate that runs this linter refuses on any error it emits"; and WARN-064's
  "run it on the parsing rule", which said the content-pack release gate lints a pack's
  `ModelingRules` only and now says "a release gate that lints only a pack's `ModelingRules`".
  `references/modeling-rules.md` carried the same claim as "the pack gate" in its header list and
  now says the same thing. The generic form is also the safer claim: it stays true whatever a
  particular gate lints.
- `references/reading-modelled-data.md`: proving a rule on a tenant belongs to whoever builds and
  installs the pack.
- `references/record-classification.md`: "a release gate is green".
- `references/house-conventions.md`: the VIRTUALIZATION entry cited another bundle's law code for
  its bisect, twice. It now states the fact the code stood for: a bisect clears only the dimension
  it varies.
- `scripts/lint_rule.py`: WARN-045's comment cited a law code for "a check whose finding is wrong
  advice does not ship". The principle stays; the code goes.
- `scripts/verify_rule.py` and `tests/test_verify_rule.py`: a raw-line corpus is what "a
  pack-building sample collector" writes as `<dataset>.log`, not a named script.
- `tests/test_lint_rule.py`: the reserved-set pin's comment and failure message, which now tell
  the reader to update the hand copy in the release gate that mirrors the set and to message that
  gate's owner; the house-conventions pin's citation of a law code, where the principle stays; and
  the comment on the WARN-064 lint-the-parsing-rule test. `tests/test_doc_consistency.py`: "a
  release gate began running this linter". `tests/README.md`: the two rows that named the other
  bundle's file and phase.

WHAT IS KEPT, AND WHY. A pack-building session named as the source of an observation is an actor,
and stays wherever it appears, as do the coordinator rulings of 2026-11-14. This bundle's own
stages, gates and lint codes are its own. The shipped content-pack rules and repository are a
measured corpus, not the harness, and spellbook is a separate tool. The 2.7.1 entry of
`assets/field_impact.json` keeps its note as written: this suite treats that registry as a
historical record alongside this file, and the owner ruled the same day that old entries are left
as they are.

THE TWO SHARED FILES, REWORDED ONCE FOR ALL FIVE. `references/console-output.md` set this skill's
STAGE beside another bundle's PHASE; it now says STAGE is what this skill announces, and that a
workflow calling it may announce its own steps in the same art. `tests/test_console_output.py` no
longer cites another bundle's test file or law codes, and states each fact in place. Both files are
byte-identical across the five instruments, so the one edit was copied to every copy together, and
the drift test that holds the page's copies equal still passes.

THE STANDARD SUITE'S NEW TEST NOW READS EVERY FILE. A review of this round found that
`test_no_instrument_names_the_harness` read seven extensions while its docstring said it read
every format an author writes, and that it skipped a CHANGELOG's preamble, the lines above the
newest entry. The copy this release carries walks every file whatever its extension, LICENSE and
generated output excluded, and reads the preamble with the newest entry. It was copied byte for
byte into every bundle, and passes here, with this bundle's JSONL, log, KV and CEF fixtures now
among what it reads; none of them names what it refuses.

## 2.19.1

TWO PAGES PRESCRIBED OPERATION CONSTANTS `references/xdm-const.md` DOES NOT LIST, and the test that
reads cited constants did not see them, because both were named without the `XDM_CONST.` prefix.
Both prescriptions date from 1.8.19. One field moves, `xdm.event.operation`, on two record
families; the field-impact entry is complete. Two owner-approved additions follow, and neither
names a field: a parsing-rule target the platform refused, recorded with WARN-064, and the owner's
alter preference.

THE IOS-XE PRIVILEGE RECORDS. `references/authentication-mapping.md`'s "Privilege escalation
(IOS-XE)" section told authors to map `SYS-5-PRIV_AUTH_PASS`, `SYS-5-PRIV_AUTH_FAIL` and
`SYS-5-PRIV_I` with `OPERATION_TYPE_ELEVATE_PRIVILEGE` where the record succeeded. That member is
not in xdm-const.md, and no upstream modelling rule uses it (0 of 328, demisto/content at
0e5f21b0b6). The linter does not gate the OPERATION_TYPE family, on purpose, since this bundle's
list of it is a subset, so a rule written from the page lints exit 0: measured on a fictional probe
rule, the only finding about the member is WARN-042 calling the operation non-authentication and
suggesting AUTH_LOGIN or AUTH_MFA. Whether the platform refuses this member is NOT ESTABLISHED, as
no install was run; `references/install-blockers.md` records that a member missing from a closed
list fails the install with a 101704 naming nothing. The section now names
`XDM_CONST.OPERATION_TYPE_AUTHENTICATION`: xdm-const.md lists it, 6 of the same 328 upstream rules
use it, and WARN-042 accepts it (the same probe with the member swapped draws no operation finding,
and no other finding moves). The section's meaning is kept: authentication to a higher privilege,
not a login and so not `XDM_CONST.OPERATION_TYPE_AUTH_LOGIN`, the level kept as a queryable value,
tagged AUTHENTICATION. Its outcome handling is kept as written and not extended: the constant
applies where the record succeeded, which by their templates is `PRIV_AUTH_PASS` and `PRIV_I`, both
"Privilege level set to N"; for `PRIV_AUTH_FAIL` the section prescribes no operation, only that the
vendor's `Privilage` is matched as written; and it prescribes no `xdm.event.outcome` for any of the
three.

THE LOGGING AND RELOAD RECORDS. `references/process-mapping.md`'s "Session, privilege and logging
state" section told authors to map `LOGGING_STOP`, `LOGGINGHOST_STARTSTOP` and `RELOAD` "to the
process family" with `OPERATION_TYPE_STOP` / `OPERATION_TYPE_START` "where the enum has a member".
Neither member is in xdm-const.md, and no upstream modelling rule uses either (0 of 328). They now
map with `XDM_CONST.OPERATION_TYPE_STATUS_CHANGE`, a generic member, and the hedge is gone. Not the
process members: xdm-const.md lists `PROCESS_START` and `PROCESS_TERMINATE` as a program starting
or stopping and keeps the process, image, file, directory and registry members for endpoint
telemetry (Sysmon, Windows, EDR, Linux auditd), while these records report a network device's
logging being disabled, its logging to a host starting or stopping, and a reload being requested.
DOCUMENTED: the vendor's Data Model Schema Guide for Cortex XSIAM describes
`XDM_CONST.OPERATION_TYPE_STATUS_CHANGE` as "The operation changes the status of a resource."
MEASURED, demisto/content at 0e5f21b0b6: upstream separates a program starting from a resource
changing state. Its VMware ESXi rule, `VMwareESXi_2_9.xif`, writes PROCESS_START at :201 and :228,
each for a process started with a pid and a command line, and STATUS_CHANGE at :828 for a VM powered
on or off, one member for both directions with the direction in its operation sub-type, and at :859
for a guest OS reboot or shutdown. The words "to the process family" go with the verbs, since the
records' templates name no process for that family's fields to hold. One member serves both
directions, so the page says the direction is read from the record, and the reason string is kept,
as before. `LOGGINGHOST_STARTSTOP` carries its direction only in `STATE`, as its template has no
`REASON`, so the page now says to keep `STATE` with the reason string.

THE TEST THAT LET THEM THROUGH. `tests/test_doc_consistency.py` checked every cited constant against
xdm-const.md, but only in its `XDM_CONST.` form, so a bare member name in prose escaped it. It now
also reads every bare token that starts with a group prefix derived from xdm-const.md's own lists
(each fenced block's longest common prefix, cut back to an underscore: 23 prefixes), over the same
files. A template, a lower-case identifier and a family prefix are not read as members. A family
prefix is one only when a trailing `_` or `*` marks it and a listed member completes it, so a whole
name a member merely extends is a non-member, as the `XDM_CONST.` check reads it; a branch that read
such a name as a family, and so passed 356 non-member names, each the head of a longer listed member
cut at an underscore, was removed in review. A deliberate bare non-member is allowed only in the one
file its `ALLOW_KNOWN_BAD_BARE_CONSTS` entry names, with a non-empty reason, and an allowance no
file needs fails. `ALLOW_KNOWN_BAD_XDM_CONSTS` is not consulted, as it has no file scope: before
this review a name on it, such as `XDM_CONST.OS_FAMILY_BSD`, passed bare in any page. There are nine
bare allowances: the three names this entry records, in this file, and six for the four
counter-examples the references and this file already name bare, each in a file it appears in (two
in worked example 02, the VIRTUALIZATION tag constant that does not exist in three files, and its
British spelling in this one).

Run over origin/main's text, the final check reads 76 distinct tokens in 206 mentions: 65 members
(189 mentions), 4 family prefixes (8), the 4 counter-examples (6) and the three names above (3). Of
the counter-examples, 3 (5 mentions) were on an allow-list at origin/main, in their `XDM_CONST.`
form on `ALLOW_KNOWN_BAD_XDM_CONSTS`, and the British spelling (1) was on none. The check fails on
the three names, naming exactly those two pages, and its stale-allowance check fails on the three
allowances this file's new text needs. Over this release's text it reads 78 distinct tokens in 208
mentions: the same 65 members (189), 6 family prefixes (10, the two more being the infix prefixes
the limits below name), the 4 counter-examples (6) and the three names (3), now in this file only;
every non-member is in a file its allowance names, and it passes.

ITS LIMITS ARE DECLARED in the test's docstring: a member named only by its suffix after an
`XDM_CONST.<GROUP>_*` lead-in is not read; a group whose full list is in an
`assets/*_crosswalk.json` is checked against xdm-const.md's subset of it; a derived prefix with an
infix (`KERBEROS_ERROR_CODE_ERR_`, `REGISTRY_VALUE_TYPE_REG_`) misses a name without the infix;
xdm-const.md and xdm-schema.md are not read; and a token in an identifier or a template context is
exempt.

NOT CHANGED: the linter still does not gate the OPERATION_TYPE family, and xdm-const.md is
unchanged.

A REFUSED PARSING TARGET, RECORDED WITH WARN-064 (owner approved 2026-11-21). A pack-building
session on another device found that the platform's native Palo Alto Networks NGFW dataset names,
`panw_ngfw_<type>_raw`, are not permitted as a parsing rule's `target_dataset`. The owner relayed
it; the console or install message was NOT CAPTURED, and no bundle recorded it.
`references/install-blockers.md` now does, in a section of its own: a parsing rule targets a dataset
the pack owns, `<vendor>_<product>_raw`, the name the pack's `[MODEL: dataset=...]` header then
reads. It is labelled OBSERVED, relayed 2026-11-21, and scoped to the family seen: whether every
platform-native dataset is refused is NOT ESTABLISHED. That page, because it is where this bundle
records the platform refusing rule text, each refusal beside the lint code that flags it, for the
property they share, that the tenant is the first place the rule fails; and it already carries the
one section that sends an author to a parsing rule, on the health issue's label. Not
`references/modeling-rules.md`, which by its first line covers modelling rules only, though its
Header section now points at the new section; not `references/house-conventions.md`, a register of
GoCortexIO choices, where a platform refusal would read as a house rule; and not the pages that name
`[INGEST:...]` only to say a check does not reach it (`references/xdm-const.md`,
`references/virtualization-mapping.md` and that register) or to put parsing rules out of scope
(`references/xql-language.md`). SKILL.md's Scope keeps parsing rules out of scope and names this
one recorded refusal. Its older claim that the references mention parsing rules only in ERR-001 /
002 / 003 / 005, codes no reference carries, and in the MAPPED-header instruction is replaced by what
holds: they name them only to put them out of scope or where a modelling-rule check or failure
touches one. The four codes leave the SKILL.md code test's allow-list, which now holds INFO-006
alone.

WARN-064 warns on an `[INGEST:]` header whose `target_dataset` is `panw_ngfw_<type>_raw`, quoted or
not, outside comments and literals, narrowed by this bundle's choice to lower case and a one-word
type; that narrowing is not an observation, as which types were tried was not relayed. It reads the
whole file once, from `lint()`, because an `[INGEST:]` header sits outside every `[MODEL:]` block,
and its findings carry no dataset. It matches a header starting its own line, as a `[MODEL:]` header
is matched; one after a `;` on the same line is not read. A MODEL rule that reads a `panw_ngfw_`
dataset is not judged. It is a warning, not an error: no refusal message is recorded, as for
WARN-060, and ERR-013, an error whose refusal message survives nowhere this bundle can read, is why
the bundle does not block on one. MEASURED at demisto/content 0e5f21b0b6: the 153 upstream parsing
rules carry 169 `[INGEST:]` headers, each starting its own line, the check reads the target of every
one, every target ends `_raw`, 143 are `<vendor>_<product>_raw` from the header's own vendor and
product lower-cased (127 case for case), and none is a `panw_ngfw_` name, so WARN-064 fires on no
upstream parsing or modelling rule; with every upstream target swapped for `panw_ngfw_traffic_raw`
it fires on all 169. Upstream names a `panw_ngfw_` dataset only as one a query reads. The target,
like the header, is read outside comments and literals: in review a native target commented out
beside a pack-owned one, or held in another key's string value, still fired, and a comment between a
native target and its `,` or `]` hid it; the target is now read with the comments blanked, columns
kept, and a match inside a string is skipped. Tests pin it firing on `panw_ngfw_traffic_raw` and
`panw_ngfw_threat_raw` targets, also with a comment after the target, and silent on a pack-owned
target, on a MODEL rule that reads a `panw_ngfw_` dataset, on a header inside a comment and on a
native target in a comment or a string beside a pack-owned one, with its limits (an upper-case name,
a two-word type, a longer name, no type, a header after a `;` on the same line) pinned silent. It is
registered in `--list-codes`, README.md and `tests/README.md`.

WARN-064 reads only the file the linter is handed, and a pack's `target_dataset` lives only in its
`ParsingRules` `.xif`, which neither the modelling-rule run nor the content-pack release gate lints
(the gate lints `ModelingRules` only), so in review it fired through no documented route. The
install-blockers.md section and modeling-rules.md's Header bullet now say to run
`python3 scripts/lint_rule.py` on the pack's ParsingRules `.xif` as well, and a test pins both.
MEASURED at demisto/content 0e5f21b0b6: 150 of the 153 upstream parsing rules lint with no finding,
and the other 3 draw ERR-012 only. Linting the parsing rule in the gate is the content-pack
bundle's change, not this release's.

THE OWNER'S ALTER PREFERENCE, REGISTERED (2026-11-21). `references/house-conventions.md` gains an
entry labelled the owner's preference and enforced by nothing: split an `alter` only where a
dependency requires it, keep independent assignments together in one `alter`, comma-separated, and
do not give each assignment its own `alter`. It cross-references idiom (xi) in
`references/parser-idioms.md`, the dependency that requires a split: the targets of one `alter` are
evaluated in parallel, so a column cannot be read in the `alter` that creates it (ERR-024). Idiom
(xi) gains one sentence pointing back. No existing example was rewritten, and neither was the
canonical syslog Stage 0 and priority decode in `references/syslog-envelope.md`, as
`scripts/scaffold_rule.py` writes them: they predate the preference and split more than their
dependencies require, which the entry now says (MEASURED on the scaffold: six `alter` stages where
four would do, the facility decode reading only the first stage's `tmp_pri`, and the four-stage form
lints with no error). The register's preamble said the linter enforces its entries; it now excepts
the entries that say they are enforced by nothing, this one and the VIRTUALIZATION tag, and its
opening names the preference. A test pins the entry's label, its cross-reference, the pointer back,
the Stage 0 disclosure and the preamble's exception.

## 2.19.0

THE XTI RELEASE. Extended Threat Intelligence (XTI) matches indicators in fifteen XDM fields and no
others. 2.19.0 makes the bundle write every party's address, domain name and hash into those fields,
never padded, and never the device that wrote, relayed or collected the record. It was built in
three stages on one branch, each reviewed before the next, and has one field-impact entry, complete.
Stage 1, the observer law: ERR-037 refuses, and WARN-062 questions, the reporting device's identity
in the fifteen, and every guidance path that put it there is closed. Stage 2, the XTI tier:
`references/xti-mapping.md` and the advisory WARN-063 ask that every party indicator a record
carries reach an XTI field of its family, with a created process's image hash on both sides (O8)
and one spelling per indicator (O10). Stage 3, the web and proxy domains (O9): the host a client
requested reaches `xdm.target.host.fqdn` as well as `xdm.network.http.domain`, from one temp, on
egress, through a hardened URL-host recipe; WARN-063 gains a web shape; and walkthrough 01's host
capture and destination address are fixed. A final review of the whole release followed (below).

THE SHIPPED PROBE SETS, as the suite holds them at the end of the release, counted from the PROBES
tables: WARN-063 is pinned on 92 probes, 45 firing and 47 silent, of which 65 judge the sibling,
inventory, create and length shapes (32 firing, 33 silent, 8 of those limits) and 27 the web shape
(13 firing, 2 of those the declared false positives, and 14 silent, 7 of those limits); the
observer law, ERR-037 and WARN-062, is pinned on 132 probes, 86 firing and 46 silent. The counts
each stage gives below are that stage's own, at the build it describes.

STAGE 1 OF 3: THE OBSERVER LAW, and every path by which the bundle leaked the reporting device's
identity into a field XTI matches.

THE LAW (owner's rulings O5 to O7, 2026-11-11, and the tier ruling of 2026-11-14), in
`references/hard-rules.md`. The fifteen XTI-matched fields, kept in the new `scripts/_xti.py` with
a second, test-pinned copy in `verify_rule.py`, carry the PARTIES to the event, never the device
that wrote, relayed or collected the record. Observer identity is the syslog envelope host and any
capture of it, the platform columns `_reporting_device_*`, `_final_reporting_device_*` and
`_collector_*`, the vendor self-columns (`dvc`, `dvchost`, `devname`, `devid` and the rest of the
list), anything the rule writes to `xdm.observer.name` or `xdm.observer.unique_identifier`, and every
temp derived from these. Its tier is its ROOT's, never whether a temp carries it (owner ruling
2026-11-14, split by case): the envelope, a capture of the raw line written to the observer and a
platform column are the error tier; a vendor self-column, or a dataset column written to the
observer, is the warning tier. On either tier it is refused, gated, declared or not, in any
`*.host.fqdn`, any `xdm.intermediate.*` field (O7), a mirror into both sides, the DNS question and
the four hashes. In a source or target address field the error tier is allowed only inside an
`if()` in the field's own assignment keyed on a record-class temp, as the source of a connection
the device initiates (G2) or a payload token naming its own interface on a flow or tunnel record
(G3), never as a fallback; the warning tier there is a question, since a resident agent could
stand for its host. The resident-agent carve-out is DECLARED, under OBSERVER AS PARTY with
role `resident agent`. A login, command or configuration change INTO the device names it in
`xdm.target.resource.name` with `xdm.target.ipv4` empty (O6). SKILL.md carries it as a fifth hard
rule.

ERR-037, AN ERROR, is a taint check over each `;`-terminated statement, its semantics written first,
in the linter docstring, and its verdict pinned on a probe set. Error-tier roots: a regextract of
`_raw_log` whose pattern spells a syslog header before its capturing group (a PRI token, a BSD
timestamp, or an ISO date behind a PRI token or a `^`) and returns the HOSTNAME, a name, an IPv4 or
an IPv6 address, on fixed synthetic headers; the platform columns; a name the statement defines and
writes to `xdm.observer.name` or `.unique_identifier` whose root is one of those or a capture of the
raw line read as text; a second capture at the same position as one of those, with the same group
body or an anchored context. Warning-tier roots: a vendor self-column read by its own name or as an
arrow or `json_extract` leaf, and a dataset column or structured field written to the observer.
Propagation is through value positions only -- not a comparison, an `if()` condition, `incidr()` in
either form, a split delimiter, a regex pattern or the text `replace()` looks for, and never
`_raw_log` -- and transitive; the object an arrow or `json_extract` reads a field of carries the
error tier only. The gate is the innermost `if()` value branch in the field's own right-hand side,
not under `coalesce()`, whose every or-separated part names a record-class temp, one whose every
definition returns only literals, defined in the statement or in a `[RULE:]` it calls that sits in
the block or before the first `[MODEL:]`. A mirror is one record when the record-class temps the two
sides' gates name intersect, however the test is spelled, or when either side is ungated, declared
or not. It replaces nothing: WARN-038's `observer_temps` stays as it was, and was measured unfit for
this (it missed derived temps, tainted `_raw_log`, and was file-wide). WARN-062, A WARNING, asks
about a warning-tier value in source and target ipv4 and ipv6 and `xdm.target.host.ipv4_addresses`,
silent under a gate or a `resident agent` declaration. Source and target `host.hostname` are not
XTI-matched, and neither tier judges them. WARN-042 and WARN-043 count a field whose every
assignment ERR-037 refuses or WARN-062 asks about as missing, and WARN-042 does not report
`xdm.source.ipv4` left unassigned when the header's NOT MAPPED section, not a TODO row, names it
with a reason.

KNOWN LIMITS, DECLARED. A payload token naming the device is not a taint root; whether a gate's
class or a declaration is true (residency, O6, O7) is not judged; a value set in a called `[RULE:]`
is not followed (its record-class temps are, from the block or before the first `[MODEL:]`), and a
`[RULE:]` before the first of several `[MODEL:]` blocks is not linted itself; a header capture whose
pattern spells no header is recognised only when written to the observer through a temp or as a
regextract; relay substitution and a forged header are runtime; and a line whose lexing depends on
the backslash reading is not judged. Two false positives are declared rather than patched: on a
record that is not syslog but begins with a BSD timestamp, a value captured right after it reads as
the header host; and two sides whose gates test one record-class temp oppositely read as one record.
The new `verify_rule.py --observer` counts the first limit and the runtime cases.

MEASURED over all 350 modelling rules, 328 upstream and 22 in the shipped content packs, after the
review round below. ERR-037 refuses 31 assignments in 15 files, and every one is judged a leak from
the rule text. Five are in the two shipped content-pack rules the pack session was warned of on
2026-11-11, NokiaSROS 1.0.33 (three, the envelope host's address in the target, two of them behind
an `if()` that only null-tests it) and CiscoIOSXR 1.0.33 (two, a second capture at the observer's
position, as a fallback). The upstream 26: AristaSwitch.xif (eight, the device mirrored into both
sides of interface status records tagged NETWORK); CiscoCatalyst_1_3.xif and
SaasSecurityEventCollector_1_3.xif (a platform reporting-device column as a source fallback);
CiscoNexusModelingRules_1_3.xif (the header's address-only host in `xdm.intermediate.ipv4`);
CiscoCatalyst_1_3.xif and HPESwitch.xif (the device's own address, which the same statement writes
to `xdm.observer.unique_identifier`, in `xdm.intermediate.ipv4` and its address array);
CyberArkEPV.xif, F5ASMModelingRules_1_3.xif, ForcepointSWG_1_3.xif and UbiquitiUnifi.xif (the CEF
or vendor device address in `xdm.intermediate.ipv4` and `.ipv6`, O7); ForcepointEmailSecurity.xif
(`dvchost` in `xdm.source.host.fqdn`); and IvantiConnectSecure.xif, RadwareCloudServices.xif and
ZscalerModelingRule_1_3.xif (the name or id the rule writes to the observer in an
`xdm.intermediate.*` leaf). No legitimate rule is refused. WARN-062 asks 18 questions in 9
upstream files and none in the packs, all device columns in address fields, among them
TrendMicroDeepSecurity.xif's resident-agent `dvc`, which a declaration answers, and two upstream
feeds where `origin` or `device_ip` names the client. On stage 1's 125 probes the verdict is the
expected one on every probe; the five declared false negatives and the two declared false
positives are pinned as such. The last fix round below changed no corpus count.

THE REVIEW ROUND (39 findings, 2026-11-14). Fixed in the checker, each pinned: an address in the
HOSTNAME slot (which adds CiscoNexus to the refusals); `incidr()` written as a function; the
innermost `if()` deciding a gate; a delimiter, a pattern or the text `replace()` looks for not
being a value; a record-class temp from a called `[RULE:]`; the field an arrow or `json_extract`
reads being the value, not the object (two false questions gone); a platform column and the mirror
through an alias; wider header spellings and a negative `arrayindex`; root (4) needing the same body
or an anchored context; a scaffold TODO row not being a NOT MAPPED reason; `origin`, `device_ip` and
`relay_ip` asked about rather than routed by the scaffold; and the anchor index no longer offering an
address column `xdm.observer.unique_identifier`. Fixed in the pages: O6 in every copy of the
"IN ADDITION to the type-correct target field" rule and the old target.ipv4 measure; Recipe 5 no
longer recommended for mixed arrival; G3 in every list of the device's roles; interface versus
pool source NAT; the gate, mirror, class-matching and named-party wording; and the template's NAMED
PARTIES slot. The owner ruled the held tier findings: SPLIT BY CASE, as above.

THE LAST FIX ROUND (22 findings, 2026-11-14). In the checker, each pinned: an XTI field no host
stands in, the DNS question and the hashes, is judged before any gate, so a gated header capture
or observer temp there is refused as the ruling says; `relay_ip` leaves the observer column list,
since a relay the record names is a different hop, and stays only in the scaffold's question; a
mirror is decided by the record-class temps the gates name, so a respelt test, an extra `and`
term, a nested null test or an ungated side beside a gated one no longer hides it; one
header-section reader keeps a section open across its prose to the next known heading, and a test
pins `verify_rule.py` and the linter to the same reading of the template's own layout; a NOT
MAPPED reason may contain "mandatory"; `[0-9]` clocks and days and a lower-case month alternation
read as a header; and the categorical refusals say no gate or declaration clears them, and say
O7, not XTI, for an intermediate leaf XTI does not read. In the pages: the error-tier root through
a temp, the fifth hard rule, the `[RULE:]` placement, the story count (gated OR declared), the
spec's arrow leaves and raw-line roots, `xdm.intermediate.port` in the field impact, and the
attribution of the rulings below. On both corpora ERR-037 still refuses 31 assignments in 15 files
and WARN-062 still asks 18 questions in 9; the two upstream rules that carry a relay address
(Fortimail.xif and Kiteworks.xif) derive it into their own temps and were never refused.

THE SYSLOG-ENVELOPE WORKAROUND IS RETIRED. `references/syslog-envelope.md` told authors to put the
observer's address in `xdm.target.ipv4` and `xdm.target.host.ipv4_addresses` because the observer has
no address field, accepting that it conflated the reporter with the target. Both fields are XTI's,
so it made the device the target of every record. The address-only capture that fed it is gone; the
device's name, or its address where it has no name, goes to `xdm.observer.name`. The device-local
login in `references/authentication-mapping.md` put its address in `xdm.target.ipv4` too; it now
names the device in `xdm.target.resource.name` and pads `xdm.target.ipv4`, and the entity-field gate
no longer sends the author to the header for an address. `assets/field_impact.json` declares both
fields meaning_changed.

THE STORIES ARE NOT SATISFIED BY THE DEVICE. A client-less authentication record leaves
`xdm.source.ipv4` unmapped with a NOT MAPPED reason, a peer-less record does not claim NETWORK, and
the hints, the scaffold's TODOs and the story pages say "never the reporting device".

THE SCAFFOLDER AND THE ANCHOR INDEX. Reproduced at 2.18.1 on a CEF sample: the anchor index ranked
`xdm.source.ipv4` first for `dvc`, so the scaffold wired the firewall into `xdm.source.ipv4` and
`dvchost` into `xdm.source.ipv6`, then listed the record's real `src` as a duplicate, and linted
clean. The index now offers no party field for an observer column and no XTI field for a resident
agent's column (the asset is unchanged; the filter runs where the index is built), and `--related`
pairs no address or host across sides. The scaffold routes `dvchost` to `xdm.observer.name`, wires
`src` to `xdm.source.ipv4`, and lists `dvc` with its reason. FortiGate `tranip` is no longer wired to
`xdm.intermediate.ipv4`, nor `tranport` to `xdm.intermediate.port`, until `trandisp` decides the
side, following the Fortinet content pack.

GUIDANCE. Single-entity and one-sided mirroring exclude the observer and the sensor. Recipe 5 is
limited to sources proven to arrive with no PRI, with the typed-account forgery pinned; Recipe 6
splits the payload, never `_raw_log`; Recipe 11 says a relayed PRI-less source's host is the relay.
The `references/pitfall-traps.md` example of the envelope host in `xdm.target.host.hostname` on a
flow record is rewritten as the defect it is, and the hostname / FQDN mirror never takes an
observer-derived name, which keeps it out of `xdm.target.host.fqdn`. `workflow.md`,
`modeling-rules.md` and `extraction-patterns.md` no longer invite the reporting device into
`xdm.intermediate.*`. `SYS-6-LOGGINGHOST_STARTSTOP`'s collector and `MM-6-MEMBER_ADDED`'s peer are
named parties; a configured address is a configuration value; CloudTrail's service DNS name has no
home in `xdm.source.host.fqdn`; the house convention measures its lesson on
`xdm.target.resource.name`; and the virtualization page's local record keeps the device out of the
XTI fields. `references/reading-modelled-data.md` tells a reader what moved.

WALKTHROUGHS. 01 stops mapping the WSA to `xdm.intermediate.host.fqdn` and
`xdm.intermediate.host.hostname` (O7), and is no longer the recommended start for a syslog pack: its
destination address and requested host still reach no XTI field, which stage 3 fixes. 03 maps the
appliance id to `xdm.observer.unique_identifier`, not `xdm.intermediate.host.device_id`. 04 chooses
`xdm.source.ipv4` by detection type, where the endpoint used to outrank a network detection's own
`src`. 11 names the sudo host as the resident-agent carve-out.

THE HEADER TEMPLATE gains an `xdm.observer.name` row, an `xdm.observer.unique_identifier` row, an
OBSERVER AS PARTY section (field, gate, class, role), a NOTES section and a client-less NOT MAPPED
row, and its one-sided mirror heading excludes the device.

`verify_rule.py --observer`, REPORT-ONLY: per `xdm.event.original_event_type`, the records where an
XTI-matched value equals `xdm.observer.name` or a header host, as supplied and behind a relay whose
hostname is an address, split by the classes the header declares. It never changes the exit code.

RULINGS AND DECISIONS. The vendor self-columns first shipped on this branch as a warning everywhere,
where O5 made observer identity an error.

THE OWNER ruled on 2026-11-14, split by case: the tier is the value's ROOT's, never whether a temp
carries it; any observer-rooted value, on either tier, is refused in any `*.host.fqdn`, any
`xdm.intermediate.*` field and a mirror, gated or not; the warning tier is a question where a
resident agent could stand for its host; the resident-agent carve-out is DECLARED, under OBSERVER
AS PARTY; and a warning-tier value satisfies the authentication or network story only where the
field carries that declaration.

THE COORDINATOR ruled the rest, also on 2026-11-14:
- a capture of `_raw_log` written to `xdm.observer.name` or `.unique_identifier` is the error tier:
  it is the rule's own capture of its header, and so O5's "the envelope host and any capture of
  it";
- an observer value of either tier in the DNS question or a hash field is refused, gated or not,
  since no resident agent can stand there;
- source and target `host.hostname` are not XTI-matched, so neither tier judges them, which
  corrects the owner ruling's list of resident-capable fields; the hostname / FQDN mirror
  exclusion and the pitfall-traps defect still protect `*.host.fqdn`;
- the story reading: a gated warning-tier value is silent and counts for the story, as a gated
  error-tier value does, beside the owner's declaration;
- a value `replace()` or `replex()` writes as its replacement carries taint, because it reaches
  the result.

The companion fix, that a split delimiter, a regex pattern and the text `replace()` looks for
carry no taint, is a review-round checker fix (above), not a ruling.

The inventory's call to turn WARN-038's suppression into a finding on the envelope host in
`xdm.target.host.hostname` was prototyped and measured and not built, and the coordinator's
hostname ruling above puts that leaf out of scope. Aligning the scaffold's Stage 0 with the page's
is the parked 2.18.2 Stage 0 work and is not done here. Field impact also covers `xdm.target.ipv6`
and `xdm.intermediate.ipv6`, whose guidance moved with their ipv4 siblings, and
`xdm.intermediate.port`, which moved with `tranport`.

STAGE 2 OF 3: THE XTI TIER. Stage 2 adds `references/xti-mapping.md`, a page of its own beside the
authentication, network and virtualisation pages so later XTI items have a place to land, and the
WARN-063 advisory, both built on stage 1. It changes no stage 1 code or count, apart from the gap
below.

THE PAGE. The fifteen fields and the vendor page they come from (its XDM column only; the page's
Markdown variant carries a footer addressed to automated agents, which is data). The owner's
working assumption that XTI sees any dataset modelled into them, stated as that and not as
documented (O1), and the vendor page's contradictions recorded once, as printed and not
established (O3). MANDATORY, with an advisory like the authentication and network stories (O2), as
VALUE-FLOW, not presence: every party address, domain name or hash a record carries reaches an XTI
field of its family, decided per record, nothing padded for XTI, and a pad never standing for a
carried value. The coverage: four of the fifteen were already story fields (source and target ipv4
under authentication, those and the two ipv6 under network); the other eleven are required by this
tier alone; virtualisation covers none; a hostname leaf is not XTI-read and is not demanded. The
siblings XTI does not read, and the fields with no XTI home at all. The observer never satisfies the
tier. The process-create image hash on both sides (O8), normalisation (O10), no XTI event tag, and a
relayed indicator match, Microsoft Sentinel's "TI Map", kept apart from XTI.

WARN-063, A WARNING, its semantics written first in the linter docstring, judges the rule text per
`;`-terminated statement in two shapes, with ERR-037's parser and taint. SIBLING: a source or target
host address array XTI does not read, or on a statement naming
`XDM_CONST.OPERATION_TYPE_PROCESS_CREATE` the source process image hash, carrying a party value
while the statement writes that sibling's XTI fields only as a pad, only from a value ERR-037
refuses or WARN-062 asks about (as WARN-042 and WARN-043 now do not count one), or not at all. A
sibling holding the device is not a party and is never judged. A one-element `arraycreate()` is a
finding; a list or a column is a question, since an inventory or a configured list is not a party;
the image hash is a question, since only a record whose source process IS the created one takes its
hash on the target. HASH LENGTH: an XTI hash field fed a capture of a fixed length that is not its
own, or an import hash into an MD5 field. KNOWN LIMITS, declared: the sample half (a column the rule
leaves unmapped is not seen), the side as the proxy for the party, the intermediate address arrays
(not judged: measured upstream, the address in one is most often the device's own or a configured
one, O7), a process create named by a vendor string, hash case and a trailing dot, a length range,
a pad where nothing is carried (measured: neither corpus pads one) and the web and proxy domains,
which are stage 3. At this first build a 52-probe set pins the verdict, 25 firing and 27 silent,
eight of them limits, and the fix round below adds 14 more;
the page's tables are pinned to `scripts/_xti.py`, the schema types and the two story sets, and the
prose-count pin now covers the XTI table.

MEASURED over all 350 modelling rules after the narrowing below. WARN-063 fires 40 times in 25
upstream files and never in the 22 content-pack rules, whose ten host address arrays all sit beside
their scalar. Every hit was judged, and the fix round below corrected one judgement. 36 are true:
13 one-address findings in 9 files (among them an attacker's address in Microsoft Defender for
Cloud, the real source beside the device's `dvchost` in Forcepoint, a mail sender's IPv6 address, a
click address in Proofpoint TAP), 20 list or column
questions in 10 files whose answer is yes (sign-in addresses in Microsoft Entra ID, alert evidence
in Microsoft Graph Security and Defender for Cloud Apps, a RADIUS client in Microsoft NPS), and 3
process-create questions in the upstream Sysmon and NVIDIA DOCA Argus rules. 4 are false: 3 list
questions whose answer is no, all configured lists (a certificate's serving addresses in Azure
Kubernetes Services, a permitted-address list in each BeyondTrust pack), and one finding in Cisco
SMA, whose array takes the first dotted quad of a mail log line, which Cisco's documented
connection lines print as the appliance's own interface, so copying it to `xdm.source.ipv4` would
put the device in an XTI field: 4 of 40 hits, and 4 of 328 upstream rules fire where the rule is
right under the tier. The first build also judged the intermediate
arrays and fired 9 more times in 4 files, where it would have asked for the device's own or a
configured address (Symantec ProxySG's appliance, Huawei's virtual gateway) in
`xdm.intermediate.ipv4`; it was narrowed rather than kept, at the cost of one true hit, a Proofpoint
TAP sender address whose right home is the source side anyway. Silent by design: 50 source image
hash assignments on statements that name no process create (37 of them beside no target hash at
all, 13 beside one), and 29 intermediate arrays. ERR-037 and WARN-062 are
unchanged: 31 refusals in 15 files, 18 questions in 9.

THE PROCESS-CREATE IMAGE HASH (owner decision O8). `references/process-mapping.md` said a launched
child is the target while every process-create recipe and walkthroughs 09 and 10 put the new
process on the source, so a created image's hash reached no XTI field. Actor vs target now names
two shapes: where the record's subject IS the new process (Sysmon 1, 4688, `execve`) it stays on
the source, the bundle's convention; where the record names the creator and the created process
separately, the creator is the source. Either way the created process's hash is on the target: on
the first shape it goes to both `xdm.source.process.executable.sha256` and `.md5` and
`xdm.target.process.executable.sha256` and `.md5`, the target gated on the process-create class,
because XTI reads process hashes on the target only, and a creator's hash never goes there. Where
one hash field names a different object per record class, as Sysmon's `Hashes` does, the source
write is gated on the class too. The hash recipe, the Sysmon worked shape and walkthrough 09 write
it both ways on EventID 1 only; walkthrough 10 stops
calling its choice the Sysmon convention, since upstream's own 4688 rule puts the new process on the
target, and says 4688 carries no hash.

NORMALISATION (O10). Measured, the bundle said nothing, its own recipe kept the vendor's hash case,
no upstream hash rule changes case and 2 of the 50 rules writing a DNS name, an FQDN or an HTTP
domain strip a trailing dot. A rule now strips a
trailing root dot from `xdm.network.dns.dns_question.name` and the three host FQDNs,
`if(<value> = ".", <value>, rtrim(<value>, "."))`, which keeps the root zone's own question name,
and lower-cases every hex hash it writes, `lowercase(<value>)`, scoped to
indicator fields so it does not touch the identity rule in `references/authentication-mapping.md`.
Whether XTI's matcher folds case or ignores the dot is not established. `verify_rule.py` now
evaluates `ltrim` and `rtrim` as the vendor's function reference documents them, so a rule following
the guidance can still be verified offline.

`profile_log.py` gains an `xti` worksheet block: each field carrying an address, domain or hash,
its family, the party its name gives and the XTI field it belongs in, with the observer's columns
listed apart, hashes with no XTI field named, and values needing normalisation flagged. It is
name-gated and shaped against the false-positive classes the design measured or reasoned, never
routes an identity or a secret to an XTI field, and stays out of classification.

A STAGE 1 GAP, CLOSED. A record-class temp whose condition reads the device's value,
`tmp_has_dev = if(tmp_dev_ip != null, "yes")`, returned only literals and so counted as a gate,
though it is a null test of the device in disguise. A record-class temp now reads no observer value
of either tier, its condition included, directly or through another temp so excluded, in the
statement and in a called `[RULE:]` alike, the called rule's temp judged with the caller's own
temps beside it. Probe p8 and four siblings are pinned; a temp pairing a
real class test with a test of the device is declared a false positive. No corpus count moved.

WIRING. SKILL.md gains a capability row and a references line; to stay under its ceiling, step 11's
account of the advisory RFC 5424 relay comparison points at `references/workflow.md`, which carries
it in full, and the `verify_rule.py` bullet points at the script's docstring, and the body falls
from 4,937 to 4,932 words. `xdm-const.md` and `record-classification.md` say there is no XTI tag,
`network-mapping.md` marks the four optional rows XTI reads, the observer law points at the tier,
`house-conventions.md` registers it, `reading-modelled-data.md` indexes it and names the hash and
spelling changes, and `workflow.md` and the README name it. The scaffolder is not changed in this
stage.

FIELD IMPACT, added to this version's entry, still complete. meaning_changed gains
`xdm.network.dns.dns_question.name`, for the trailing dot; the stage 1 entries for
`xdm.source.host.fqdn`, `xdm.target.host.fqdn` and `xdm.intermediate.host.fqdn` add the dot, and
those for `xdm.source.ipv4`, `xdm.source.ipv6`, `xdm.target.ipv4` and `xdm.target.ipv6` add the
sibling rule's rising population. mandatory_changed gains `xdm.target.process.executable.sha256`,
`xdm.target.process.executable.md5`, `xdm.target.file.sha256` and `xdm.target.file.md5`, required by
the tier where carried, the first two also written on a process create (O8), all four lower-case.
meaning_changed also gains `xdm.source.process.executable.sha256` and
`xdm.source.process.executable.md5`: kept on a process create and lower-cased, and on Sysmon now
written on EventID 1 only, where a rule following walkthrough 09 or the worked shape used to carry
a driver's, a loaded image's or a file's hash on other records.

THE STAGE 2 FIX ROUND (21 findings, 2026-11-14; 4 major, 2 distinct problems).
- The Sysmon worked shape in `references/process-mapping.md` claimed every record it models is a
  process create and wrote the target hash ungated, so on EventID 6, 7, 23, 26 and 29 a
  driver's, a loaded image's or a file's hash reached an XTI-read target process field,
  on a record labelled Process Create. The shape now classifies per record (EventID 1 a process
  create, every other record the catch-all, with no operation and no hash) and gates both hash
  writes; walkthrough 09, which already takes EventID 7 into its catch-all, gates its source hashes
  too, and the recipe says whose hash Sysmon's `Hashes` is on each EventID. `verify_rule.py` on
  EventID 1, 7 and 23 records: only EventID 1 carries a hash, on both sides.
- WARN-063's hash-length shape saw a capture only when the regextract's subject was a bare name, so
  it was silent on the bundle's own recipe, `regextract(to_string(tmp_hashes), ...)`, on an arrow
  or `json_extract_scalar` subject and through `arraystring()`; it now reads the pattern of any
  regextract a value can be. It also read a group's trailing `{N}` as its length, so
  `((?:[0-9a-f]{2}){32})`, 64 characters, was reported as 32; the group's fixed width is now
  computed, and a width that varies or cannot be read is not judged, which is declared.
- A called `[RULE:]` is judged where XQL inlines it: WARN-063 counts the XTI fields a called rule
  writes, judges a rule its block calls there and not alone, and counts a preamble rule's value
  unless it reads an observer value; the record-class test judges a called rule's temp with the
  caller's temps beside it, so a rule temp that tests the caller's device value is no gate. Both
  directions are pinned.
- `references/xti-mapping.md`: the intermediate address arrays have an XTI home on their own entity
  for a different hop the record names (O7); only WARN-063 does not judge them. The vendor note
  says what each page prints as read on 2026-11-14: the XTI indicator rules page prints address
  paths under its Domain type, and the "SHA-256 only", "IPv4 only" and URL items are on its sibling
  page, XTI indicators; whether the rules page printed more on 2026-11-11 is not established.
- The profiler's `xti` block no longer reports Windows `TargetDomainName`, a Kerberos realm, as a
  party FQDN, nor a password, token or key hash as a file hash, and it reports an IPv4-mapped IPv6
  client as the IPv4 address it carries; a 4768 and a 4769 record are pinned.
- The root-dot recipe keeps the root zone's own question name `.`, which a bare `rtrim()` would
  have turned into an empty-string pad.
- `verify_rule.py`'s `ltrim` and `rtrim` strip spaces and tabs with no set, as the vendor
  reference documents.
- Counts corrected: Cisco SMA's hit is false (36 true, 4 false; 13 one-address findings in 9 files;
  19 rules in the house-conventions register), and the silent source image hashes are 50, not 37.
  Re-measured after the fixes, WARN-063 still fires 40 times in 25 upstream files and never in the
  packs, every hit at the same line; ERR-037 and WARN-062 are unchanged.

STAGE 3 OF 3: THE WEB AND PROXY DOMAINS (owner decision O9, parked for the end and to be solved). A
forward proxy, a secure web gateway or a firewall's URL filter names the host a client asked for,
and XTI sees a requested host only in `xdm.target.host.fqdn`. Measured upstream on 2026-11-11, 7 of
87 HTTP-transaction statements and 2 of the 24 forward-proxy, gateway and firewall-URL statements put
the destination host there; this bundle's own proxy walkthrough wrote it to
`xdm.network.http.domain` alone. Stage 3 follows the design's recommendation: mirror the host,
derive it with a hardened regex where only a URL carries it, and reject the DNS question.

THE MIRROR, in the new web and proxy section of `references/xti-mapping.md`, which replaces "Items
still to come". The requested host is derived ONCE, into one temp, in the design's precedence: the
vendor's host field less any port, a CONNECT's `host:port` on a CONNECT only, the host of an
absolute URL after any userinfo, and the client's SNI where the request named no host, never a
certificate's name. That temp goes to `xdm.network.http.domain` and, as a dotted name whose last
label is not all digits, to `xdm.target.host.fqdn`. An address literal goes to `xdm.target.ipv4` or
`xdm.target.ipv6`, never to either name field. O10 applies as stage 2 wrote it: the trailing root
dot is stripped with the guarded `rtrim()` and the letter case is kept. Nothing is padded, and a
refused request still names its host. The mirror is required on EGRESS; on INGRESS (a WAF, a
reverse proxy, a load balancer, a web server) the Host header is the site itself as the client
wrote it, so the header declares `xdm.target.host.fqdn` under NOT MAPPED with the reason, and a
source logging both directions gates the mirror on its egress class. The address the proxy
connected to is the destination, `xdm.target.ipv4` or `.ipv6`; the proxy itself is only the
observer (O7); a parent proxy the record names is a different hop and may take
`xdm.intermediate.ipv4`. `xdm.network.dns.dns_question.name` is never the host's home: the record is
an HTTP request, not a DNS query. `network-mapping.md` gains an `xdm.network.http.domain` row and a
paragraph pointing there, and the workflow, the README and the house register name the mirror.

RECIPE 16, in `references/extraction-recipes.md`, is that derivation as a complete MODEL rule.
`scripts/verify_rule.py` pins it on 29 URLs, each printed on the page: scheme, path, port, userinfo
to the last `@`, no path, a query and a fragment with no path, upper case, a trailing dot,
punycode, a single label, an all-digit last label, IPv4 and IPv6 literals, a CONNECT to a name and
to each literal, the SNI fallback, a vendor host field with a port, a `-` placeholder, origin-form,
an embedded URL, a scheme-relative URL and an IPv6 zone id. The table runs with the engine's case
folding on and off, since every class spells both cases. Not handled, and declared: a
scheme-relative URL, a zone id, a percent-encoded or Unicode host, and decimal or hexadecimal
address forms.

WARN-063'S WEB SHAPE, its spec written first in the linter docstring. A statement that writes
`xdm.network.http.domain`, or a URL field (`xdm.network.http.url`, `xdm.target.url`), from a
carried, non-observer value and writes no `xdm.target.host.fqdn` from a value that counts (not a
pad, not refused by ERR-037, not asked about by WARN-062). A FINDING where the statement also
derives `xdm.network.http.url_category` from the record, so a URL filter classified the host; a
pad, `URL_CATEGORY_UNKNOWN` gated or not, is not derived. A QUESTION where it writes the host and
no category, because egress and ingress look alike in the rule text. Silent where the header
declares `xdm.target.host.fqdn` under NOT MAPPED and the statement assigns none. KNOWN LIMITS,
declared: a URL in a statement that derives no category is not judged, nor are
`xdm.network.tls.server_name` and `xdm.target.domain`; the URL's value and the record's direction
are not read; another value in the FQDN satisfies the shape; the declaration covers the whole
rule. One false positive is declared rather than patched: a link a message carries, written to
the host field or beside a category to a URL field (the final review adds a second, below). At
this build 26 probes pin the verdict, 12 firing (the declared false positive among them) and 14
silent, 7 of them limits; the stage 2 probe that pinned the web domains silent is replaced by one
that fires.

MEASURED over all 350 modelling rules, every hit judged. The web shape fires 24 times in 21
upstream files and once in the 22 content-pack rules; WARN-063's other shapes still fire 40 times
in 25 upstream files, ERR-037 still refuses 31 assignments in 15 files and WARN-062 still asks 18
questions in 9. Upstream: 15 findings, 13 of them true egress web records (Barracuda CloudGen
Firewall twice, Forcepoint SWG, Google Chrome, Menlo Security, Netskope, Proofpoint Isolation,
Symantec ProxySG, Symantec Cloud SWG, Trend Micro IWSS, Zscaler twice and Cisco Meraki's content
filtering) and 2 false: Fortimail's categorised link inside a message, the declared false
positive, and ClearswiftDLP's hit, which the final review re-judged (below): its statement is the
gateway's own User Interface Service log, navigation in the appliance's UI, not a client's
request. Counting every question as answerable, the upstream web hits judge 22 right and 2 false.
9 questions: 2 whose answer is to mirror (McAfee Web
Gateway, and CybelAngel's reported domain, which the same rule already writes to
`xdm.target.host.fqdn` on its watchlist records); 1 whose answer is no, the AzureEventsHub pack's
Defender `EmailUrlInfo` domain, a link in an email and the declared false positive's second case
(the same statement's `DeviceNetworkEvents` URL is an egress host the URL limit leaves unjudged);
and 6 ingress rules whose answer is the NOT MAPPED declaration (Akamai WAF, Cloudflare WAF, F5 LTM,
Radware twice and Reblaze). The content packs: 1 question, the shipped Fortinet rule's
web-filter host, egress, so its answer is to mirror; the pack session owns that change. Of the 22
upstream forward-proxy, gateway and firewall-URL statements that leave the host where XTI cannot
read it, the shape reaches 12 in 10 packs; the other 10, a URL with no category (Squid, Check
Point twice, Cisco Umbrella, WatchGuard, SonicWall, three Netskope records and Meraki's URL
records), are the declared limit. A broader URL test was measured and not built: 147 statements,
136 of them upstream, write a URL with no host field and no FQDN, most of them a link the record
mentions or an origin-form path. The bundle's own 85 reference blocks, fixtures and templates draw no web hit.

WALKTHROUGH 01. Its host capture, `"://([^:/]+)"` with the fallback `"^([^:/]+)"`, read `user` from a
URL with userinfo, `[2001` from an IPv6 literal and `evil.example.net?x=1` from a query with no path,
took a bare path for a host and put an address literal in `xdm.network.http.domain`; it is
replaced by Recipe 16's, and the port capture is hardened the same way. One temp goes to
`xdm.network.http.domain` and `xdm.target.host.fqdn`. `DIRECT/<address>`, the address the WSA
connected to, goes to `xdm.target.ipv4` or `.ipv6`, ahead of a URL's literal, where it went to
`xdm.target.host.hostname`; a parent proxy's address goes to `xdm.intermediate.ipv4` or `.ipv6`,
gated on the hierarchy code (O7). A fourth sample row shows a parent proxy and an address literal.
Proven with `verify_rule.py` on the four rows and eight of the old capture's defects, with the one
definition it cannot lex, the DOMAIN\user split whose reading depends on the backslash (2.18.1),
set aside; its observer check finds no XTI field equal to the WSA. Before the change WARN-063 asked
its web question of the walkthrough; it is silent now. The worked-examples index says what the
walkthrough shows.

JUDGED DIFFERENTLY FROM THE DESIGN, each a builder's call:
- The design's value guards lower-cased the host. Stage 2's O10 rule, which this stage was told to
  follow, keeps a name's letter case, since DNS names compare without case and XQL's `=` folds it,
  so the mirror keeps it too.
- The design guarded the one temp against single labels before both fields.
  `xdm.network.http.domain` keeps a single-label name (`intranet` is the host the client asked
  for); only the FQDN takes a dotted name, read from the same temp at its assignment.
- The design's warning fired on any rule claiming an HTTP layer with a host. Measured, a URL alone
  was too broad, so the shape keys on the host field, or on a URL beside a category derived from
  the record, and declares the rest.
- `xdm.network.http.domain` is classified meaning_changed rather than mentioned_only, which the
  design offered as the default: the same release recorded the trailing-dot change on the DNS
  question that way, and an address literal no longer goes there.

NOT DONE in this stage, and not claimed: the profiler's `xti` block does not read a URL's host, and
the scaffolder and the anchor index still rank `cs_host` and `dhost` to `xdm.target.host.hostname`
first.

FIELD IMPACT, added to this version's entry, still complete. meaning_changed gains
`xdm.network.http.domain`. The entries for `xdm.target.host.fqdn`, `xdm.target.ipv4`,
`xdm.target.ipv6`, `xdm.target.host.hostname`, `xdm.intermediate.ipv4`, `xdm.intermediate.ipv6` and
`xdm.network.dns.dns_question.name` say what stage 3 moved. mentioned_only gains
`xdm.network.http.url`, `xdm.target.url`, `xdm.network.http.url_category`,
`xdm.network.tls.server_name`, `xdm.target.domain` and `xdm.target.port`.

THE FINAL REVIEW ROUND (18 findings, 2026-11-15; 3 major), over the whole release. Seventeen are
fixed here; F11, go-again's gotchas lesson that reads an empty `xdm.target.ipv4` on a device login
as a fault when O6 makes it correct, belongs to the go-again follow-up list and is not touched.

- F1 (major). ClearswiftDLP's web finding fires in its `uiaudit` statement, the gateway's own User
  Interface Service log: navigation in the appliance's UI, not a client's request, so the hit is
  false and acting on it would mirror the appliance into an XTI field (O7). The web counts above
  are re-judged, a second false positive is declared (navigation in the reporting device's own
  management or user interface; never mirror a management-UI URL's host), the web finding's hint
  says so, and a probe pins it firing. The release's reason for declaring rather than patching
  was wrong: excluding statements that write mail fields would drop one true hit (Menlo Security)
  with two false ones (Fortimail, and Clearswift, false for its UI and not its mail fields) and
  would still miss the AzureEventsHub question. That signal would match by coincidence, so both
  cases stay declared.
- F5 (major). The stage 2 fix to the Sysmon worked shape moved `xdm.event.original_event_type` and
  `xdm.event.operation` from every record to EventID 1 alone, and the field impact said neither
  moved. Both are meaning_changed now, with a migration note.
- F4, F6 (major). Walkthrough 04 sent the detection's dotted `dhost`, a C2 domain, and walkthrough
  03 a participant's DNS name only to a hostname leaf. Each now writes the name to
  `xdm.target.host.fqdn` (03: and `xdm.source.host.fqdn`) as well, from the same temp, under
  Recipe 16's name tests and the O10 guard, proven with `verify_rule.py` and pinned.
- F2. Recipe 16's name test admitted a percent-encoded host, a U-label and a 0x address form. A
  name is now ASCII with a letter, and never an address form (a last label all digits or 0x-hex);
  nine rows are pinned and printed, and the page says what each case does.
- F3. In a multi-block file the comment run immediately above a block's `[MODEL:]` line answered
  for the previous block. It now answers for the block it heads, for every header reader at once,
  and `verify_rule.py --observer` reads the same layout; the run before the first `[MODEL:]` stays
  the file's header, which every block reads, as declared.
- F12. A `[RULE:]` defined after an earlier `[MODEL:]` block was invisible to the blocks calling
  it. Every block is handed the rules the others define and a called rule is judged where it is
  called; a record-class temp it defines gates the caller's ERR-037 value, so hard-rules.md drops
  that limit.
- F8, F14, F9, F16, F17. The profiler's `xti` block never offers the DNS question for a field named
  host, and offers a web host `xdm.target.host.fqdn` with Recipe 16's note; a short version name
  (mpver, fwver, ver, rev) is no address; a column carrying both families lists both; and on an
  image or driver load the keyed Hashes are the loaded module's, with no XTI field.
- F15. xti-mapping.md names an acting or creating process's image hash on a record that does not
  create it among the indicators with no XTI home, and qualifies the value-flow rule.
- F13. network-mapping.md says FortiGate's native `devname` and `devid` are raw-line captures, the
  error tier once written to the observer and invisible otherwise; only the CEF column form is the
  warning tier.
- F10, F18. The README lists the DNS question and the hashes among the fields refused on either
  tier, and SKILL.md names the observer sinks, `xdm.observer.name` and `.unique_identifier`.
- F7. The lead states the shipped probe totals, and each stage's count says which build it is.

MEASURED again over all 350 rules, before the round and after it. ERR-037: 31 assignments in 15
files, both times. WARN-062: 18 questions in 9 files, both times. WARN-063 (a), the sibling,
inventory and create shapes: 40 in 25 upstream files (14 single-address findings, 23 list or
column questions, 3 process-create questions), both times; (b), the hash-length shape: none, both
times; (c), the web shape: 24 upstream hits in 21 files (15 findings, 9 questions), both times,
and in the packs 1 before and 3 after, because F12 carries the Fortinet rule's shared `[RULE:]`
to the fortigate and fortiproxy blocks that call it as well as the forticarrier block; the pack
session's answer, the mirror, covers all three. WARN-042 and WARN-043 did not move: F3 changed no
count on either corpus.

FIELD IMPACT, added to this version's entry, still complete. `xdm.event.original_event_type` moves
from mentioned_only to meaning_changed and `xdm.event.operation` joins it; the entries for
`xdm.target.host.fqdn`, `xdm.source.host.fqdn` and `xdm.network.http.domain` say what the round
moved.

## 2.18.1

THIS RELEASE IS SPLIT (owner's ruling, 2026-11-12). It was first built with an anchored Stage 0
redesign, which four reviews did not settle; that redesign is deferred to 2.18.2, pending a tenant
probe. This release ships everything else from that build. Its Stage 0 is 2.18.0's design with one
change, the T3 fix below, and a permanent test holds it there.

A UTC TIMESTAMP NO LONGER EMPTIES THE RFC 5424 HOST (T3, 2026-11-11 note). RFC 5424 lets a timestamp
end in `Z`, and the class `references/syslog-envelope.md` taught after the date's `T` stopped before
it, so the `\s+` after it could not match and the host came back null on every UTC-stamped record.
The page's RFC 5424 host capture carries `Z?` after the class now. It was the only copy of that
class in the bundle: the scaffold, walkthroughs 07 and 08 and the envelope fixture read the RFC 5424
host positionally with `\S+`, which already admits `Z`, and walkthrough 16, Recipes 5 and 11 and the
Nokia fixture read no RFC 5424 host. A sweep of the references, assets and scripts, with the
spellings of the day and the `T` the WARN-061 paragraph below lists, finds no other class after a
`T`, and a test keeps it so. That moves `xdm.observer.name` for a rule that followed
the page, and with it every field such a rule derives from Stage 0's host:
`xdm.target.host.hostname`, which `references/pitfall-traps.md` maps from it, and `xdm.target.ipv4`
and `xdm.target.host.ipv4_addresses`, which syslog-envelope.md maps from the HOSTNAME slot when it
holds an address. `assets/field_impact.json` declares all four meaning_changed. Only records that
carry a Z-stamped RFC 5424 header move, and "Z-stamped" means a `Z` or a `z`, because regextract
folds case (OBSERVED 2026-11-11), so the `Z?` admits a lower-case `z`; RFC 5424 requires upper case,
RFC 3339 allows lower. These kinds of record move:

- A Z-stamped RFC 5424 host is gained: null on a direct record before, the origin's host now; on a
  Z-stamped RFC 5424 origin behind a BSD relay, the relay's host before and the origin's now; on a
  Z-stamped RFC 5424 origin whose message carries a BSD or offset-stamped RFC 5424 header, that
  header's host before and the origin's now.
- Any line whose text carries a Z-stamped RFC 5424 header and has no RFC 5424 header of its own
  before it now reads that header's host, which a field can forge: on a BSD line's message, where
  2.18.0 read the origin's host, and on a line with no RFC 3164 header at all -- a PRI-only
  key=value or CEF line, a JSON record -- where 2.18.0 read null. 2.18.0 already read an
  offset-stamped header so. Where that header's host is the NILVALUE `-`, the host is null.
- Any origin behind a relay that prepends a Z-stamped RFC 5424 header now reads the RELAY's host,
  where 2.18.0 read whatever Stage 0 read: the origin's host on a BSD origin, by the RFC 3164
  capture, or on an offset-stamped RFC 5424 one, by the RFC 5424 capture past the relay's Z-stamped
  header; an outer BSD relay's host where a BSD relay stands in front of the
  Z-stamped one; a wrong token, the time, a zone, the year or a hostless header's tag, on a hostless
  or year-bearing origin header; and null on a Z-stamped origin and on an origin with no header
  Stage 0 reads: a PRI-only line (FortiOS's default format, Cisco IOS with service timestamps), a
  Z-stamped RFC 3339 header with no VERSION, fractional seconds, a NILVALUE timestamp or a
  multi-digit VERSION. Null is the truth only on an origin with no syslog HOSTNAME at all, such as a
  PRI-only line, so there the relay's host is a REGRESSION, declared here and on the page. The
  other origins in that list carry a HOSTNAME, so their truth is the origin's host, which neither
  release reads: 2.18.0's null was already wrong there, and the relay's host is wrong too. Where the
  relay's host is the NILVALUE `-`, the host is null.

WHAT THIS STAGE 0 STILL DOES NOT DO. These limits are 2.18.0's, measured offline on invented lines
through the page's block and its 2.18.0 text, which read every one alike, and the page lists all but
the last after the block, and qualifies its determinism note by them:

- The RFC 5424 host capture is not anchored. It takes the first RFC 5424 header in the line and is
  tried before the RFC 3164 host, so behind a relay that prepends an RFC 5424 header it reads the
  relay's host, now for a Z-stamped relay as well as an offset-stamped one.
- For the same reason any line whose text carries an RFC 5424 header, Z- or offset-stamped, and has
  none of its own before it, reads that header's host: a BSD line's message, a PRI-only key=value
  or CEF line, a JSON record.
- On a 5424 origin behind a BSD relay the priority is the relay's, because the coalesce tries the
  3164 priority first; behind an RFC 5424 relay a 5424 origin's priority is the relay's too,
  because that capture is also a first match.
- The greedy RFC 3164 captures take the LAST BSD header in the line, so text in a DIRECT line's
  message can supply its values: on a BSD line whose message carries a BSD header, that header's
  host and priority; on an RFC 5424 line whose message carries one, its priority. On a line with
  no header of its own, a header-shaped string in the text supplies the priority, and with none
  the priority is null.
- An RFC 5424 record whose TIMESTAMP is the NILVALUE `-` reads no host and no priority.
- The RFC 3164 host is positional, the token after `Mmm dd hh:mm:ss` and a space, so a header that
  carries more or less reads a wrong token or none, with the priority kept: a year before the time
  reads the time (Huawei VRP), a year after it reads the year (Aruba), a numeric zone or a zone name
  after the time reads the zone; a hostless header reads the next token, the time with its colon
  when a year comes first and otherwise the tag or the message's first token (Cisco ASA, pfSense's
  `filterlog[pid]:`, any `tag[pid]:` with no host); fractional seconds (Juniper SRX) and an empty
  MSG read no host.
- These headers read no host and no priority: an RFC 3339 timestamp straight after the `<PRI>` with
  no VERSION, Z- or offset-stamped; a multi-digit VERSION; a space after the `<PRI>`; a Cisco IOS
  message counter; an ISO date with a space before the time; and a `<PRI>` followed straight by
  key=value pairs or a CEF header.
- An origin that lacks what the greedy `^.*` capture needs, a tag or its own `<PRI>`, leaves it to
  backtrack onto the relay's header. There is no regex fix without lookaround.
- The scaffold and walkthroughs 07 and 08 read the RFC 5424 host from the line's first header, so
  behind an RFC 5424 relay they read the relay's host too. Unchanged.

THE SPLIT STAGE 0 IS HELD TO 2.18.0 BY A PERMANENT CONTROL. `tests/test_stage0_against_2180.py` pins
2.18.0's text of the page's Stage 0 block and of every copy (the scaffold, Recipes 5 and 11,
walkthroughs 07, 08 and 16 and both fixtures) by sha256, and checks it against the 2.18.0 release
commit where git can show it. The digest sits beside the oracle in the same file, so it is not
independent of an edit to it; the git comparison is, and it skips without git history, as in the
release workflow's archive, so a reviewer must run it in a full checkout. The test runs each block
and its own 2.18.0 text over 2,295 distinct lines, 716 of them carrying a Z-stamped RFC 5424 header,
<PRI>VERSION and a timestamp ending in Z, and 278 more a Z-stamped RFC 3339 timestamp with no
VERSION, whose moves are not excused, and a test pins both counts and the header shape on lines
that must and must not match: the 152 shapes of this
release's review grid and 10 more the split review asked for (lower-case `t` and `z`, a BSD HOSTNAME
that ends the line, an RFC 5424 HOSTNAME with a comma, a multi-digit VERSION) in 13 arrival forms,
the 9 distinct upstream Syslogv2 test lines and every raw fixture line. A block's host and priority,
every reading of the priority decode a copy carries (facility, severity under either of its two
temporary names, `tmp_pri_severity` and walkthrough 16's and the Nokia fixture's `tmp_pri_sev`, log
level and severity band), read out under fields no copy maps, and the copy's own
`xdm.event.log_level` and `xdm.alert.severity` wherever its mapping derives them from the priority,
may differ from its 2.18.0 reading only on a line that carries a Z-stamped RFC 5424 header, in either
case, and must equal it on every other line. Which readings move there is pinned too, by
count and digest over the grid and upstream lines: 703 host readings of the page, no priority or
decode reading, and nothing in any copy. The page must read the host of a direct Z-stamped line, so
reverting the fix is red. A Stage 0 signature is a literal fragment of the shipped spellings, or any
`regextract` on `_raw_log` whose literal opens on `^<` or `^.*<`, holds a <PRI> token such as
`<(\d{1,3})>` or `<\d+>`, or carries `<\d` with a date token. Every code line that carries one, in
SKILL.md and README.md, every fenced block of a page under references/ and every line of its other
files, and every file under scripts/, assets/ and tests/fixtures/, must sit in a block the test runs,
read from its own file, or be exempt with its reason; 36 lines carry one now. A copy spelled in none
of those shapes, or put outside those files, is not found. Thirty-five mutations, each run against
the commit it tests, turned at least one of its tests red: of the page; of every copy; of every
copy's priority decode, `tmp_pri_sev` included, and of its own priority-derived log level and alert
severity; of the oracle, an edit alone and an edit with its digest re-pinned, the second run in a
git checkout, since only the git comparison catches it; of the line set, of the control's own case
fold, and of its header anchor, reverted to the bare Z-stamped timestamp or with its VERSION made
optional; and three new copies outside it, one in a listed spelling, one spelled by shape and one
in a new file. The page's Stage 0 lints clean on its own text, with no exemption for any literal.

WARN-061 REPORTS A TIMESTAMP CLASS THAT ADMITS NO Z. A class after the date's `T` that admits
neither `Z` nor `\S` is reported when what follows it cannot take the `Z` either. The day before the
`T` may be written with one or two digit atoms, quantified or not (`\d{2}`, `\d{1,2}`, `\d+`,
`\d\d`, `[0-9][0-9]`), and the `T` as `t`, as a class of `T`, `t` and space that holds a `T`
(`[Tt]`, `[T]`, `[T ]`, `[Tt ]`), because regextract folds case, or as any of those alone in a
group (`(?:T)`, `(T)`), with optional whitespace after it (`\s*`, `\s?`, ` *`, ` ?`). The walk
folds case, steps past the `)` of the class's own group, sees plain, non-capturing and named groups
between the `T` and the class, reads a group that wraps the class alone and carries the quantifier
as the class, and reads `$` as refusing the `Z`. A sibling alternative excuses the class only when
it can stand in for the alternative that holds the class on a Z-stamped timestamp. Where it may
begin is derived from the pattern, tried on four Z-stamped strings: where that alternative's own
text up to the `T` can run to the `T`, so an alternative that opens after the `T` begins just past
it and one that holds the date, or the whitespace before it, begins there; narrowed to where the
text before the group can end, each of the two tried whole and then with its leading tokens
dropped one at a time, so text the strings do not carry, a vendor's literal or a `^`, narrows the
start only where it can match. From there the sibling's own match must run through the `Z`, and
what follows the group must then match. A month-name, `\d+`, `\w+`, `[A-Za-z]+`, `[\w:]+`,
`[A-Za-z0-9:]+`, `[^\s-]+` or `\d+T\S+` sibling does not excuse it; `\S+`, a time with a `Z` after
the `T`, and `\s+\S+` in a group that holds the whitespace before the date do. A sibling or an
alternative that does not compile is not judged, and a class with nothing after it is not
reported. A scoped-flag opener, `(?i:` or `(?i-s:`, is read where a sibling's group
opens, as `(?:` is; read as part of the alternative it did not compile, and the class was excused
unjudged (final check, F5). A warning, because a source that never stamps in UTC loses nothing.

WARN-061 IS AN ADVISORY HEURISTIC, AND THESE ARE ITS KNOWN LIMITS. It does not read these families,
and a test pins its verdict on 150 probe shapes, these among them, so the heuristic cannot move in
either direction unnoticed. It stays SILENT, though the host is lost or misread on a Z-stamped
record, on:
- a sibling that stands in on some Z-stamped timestamps only, such as a whole-second `Z`:
  `(?:\d{4}-\d{2}-\d{2}T[\d:.+\-]+|\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)\s+(\S+)` loses the host on a
  record with milliseconds;
- the `T` spelled `[T\s]`, `(?:T|\s)`, `.`, `[T ]?`, `T{1}` or `\x54`: `\d{2}[T\s][\d:.+\-]+\s+(\S+)`;
- a field that takes the `Z` after skippable whitespace, including behind the class's own group:
  `(?:\d{4}-\d{2}-\d{2}T[\d:.+\-]+)\s*(\S+)` reads "Z" as the host;
- a scoped-flag group opening between the `T` and the class: `\d{2}T(?i:[\d:.+\-]+)\s+(\S+)`;
- an anchored prefix whose sibling lacks the vendor literal the class's alternative carries:
  `^(?:ts=\d{4}-\d{2}-\d{2}T[\d:.+\-]+|\d{4}-\d{2}-\d{2}T\S+)\s+(\S+)`.
It WARNS, though the host is read on every record, on:
- a sibling that carries the same vendor literal or the same counted-token prefix as the class's
  alternative: `(?:id=\w{3}:\d{4}-\d{2}-\d{2}T[\d:.+\-]+|id=\w{3}:\S+)\s+(\S+)`;
- a tail after the group that opens on a literal the Z-stamped test strings lack, such as `\]`:
  `\[(?:\d{4}-\d{2}-\d{2}T[\d:.+\-]+|\S+?)\]\s+(\S+)`.

AN EMPTY ITEM IN A STAGE IS NAMED (T1, 2026-11-11 note). A stray `,,` in an alter stage linted
exit 0 with no code, and `scripts/verify_rule.py` dropped the empty item, so the rule printed a map
byte-identical to the clean rule's. A comma straight after the stage keyword, a pipe-less first
stage's included, and one left straight before the next `|` when a stage's last assignment is
deleted are the same defect. WARN-060 reports all of them, in any stage, on the line of the stray
comma, and abstains beside a line whose lexing depends on what a backslash means, as ERR-035 does.
It is a warning: that the platform refuses an empty item is REASONED, not observed, and this bundle
does not add a new error-severity check on an unobserved premise; ERR-013, still an error pending
the owner's severity decision, is why. A comma before the terminal `;` stays ERR-010. The verifier
refuses an empty item in an alter stage up front, naming its line and WARN-060, and a test pins the
two tools to the same lines.

THE PREPEND CHECK KEEPS ITS BSD FORM MANDATORY AND ADDS THE RFC 5424 FORM AS ADVISORY (T2,
2026-11-11 note). `--prepend-check` prepended a BSD relay header only, so a capture keyed on an RFC
5424 header was never tested against a relay that writes one. The BSD form stays mandatory, as in
2.18.0. Every record is now also evaluated behind an RFC 5424 relay header, and that comparison is
printed under its own key, `prepend_check_advisory`, and its own text section. It never changes the
exit code, and its note says why: this release's Stage 0 reads the host of a Z- or offset-stamped
RFC 5424 relay, and on an RFC 5424 origin the relay's priority, so every rule built on it differs
there, and so does every field the rule derives from that host or priority; an anchored Stage 0
redesign is deferred to 2.18.2, pending a tenant probe. The note asks the author to read a
difference in a field the rule does not derive from Stage 0 as a mandatory one. A test pins exactly
that on the page's own block. The advisory form is evaluated in its own step, after the mandatory
comparison, so a construct that fails only on the RFC 5424-relayed text is recorded under the
advisory key and neither fails the run nor skips that record's BSD comparison.

A SAMPLE NOTHING MODELS IS NOT A PASS (T2). The check exited 0 when every record was dropped or
landed on `GOCORTEX_UNMODELLED`, direct and relayed, although equal output then proves nothing. It
now fails when no record is modelled in the mandatory comparison, direct or behind the BSD header;
a record modelled only behind the advisory header does not count. A field null in every form still
passes, and the output says `--coverage` reports it. In a multi-block file run without `--dataset`,
a block the sample is not for is noted rather than failed, and the run exits 1 when no block models
any record. SKILL.md, `references/workflow.md` and `references/syslog-envelope.md` say this, and
name `--dataset` in the documented invocation.

THE VERIFIER READS `$`, THE PERL CLASSES AND A BRACED HEX ESCAPE AS RE2 DOCUMENTS THEM. DOCUMENTED:
"Cortex Query Language (XQL) uses RE2 for its regular expression implementation"
(https://cortex-docs.paloaltonetworks.com/cortex-xdr-3.x/cortex-xdr-3.x-documentation/cortex-xdr-xql/functions/regextract),
and "XQL uses the RE2 regular expression implementation"
(https://cortex-docs.paloaltonetworks.com/xql-command-reference-guide/readme/functions/replex).
RE2's syntax page (https://github.com/google/re2/wiki/Syntax) gives `$` as the end of the text only,
`\d`, `\s` and `\w` as ASCII, and `\x{10FFFF}` as a hex character code; Python's `re` read all three
differently. For `~=`, `!~=`, `regextract` and `replex` the verifier now compiles an unescaped `$`
outside a class as `\Z`, except under an inline `m` flag; gives `\d`, `\s`, `\w` and, outside a
class, their negations RE2's ASCII sets, keeping a `-` straight after an expanded class inside `[]`
a literal rather than the start of a Python range; and translates a braced hex escape. That last is
the verifier's reading only: no page teaches it, and whether the XQL editor accepts it is not
established. A Perl class as the END of a range inside `[]`, such as `[+-\d]`, is refused, as RE2
refuses it; the scan keeps the state of the class, so only a `-` after a single character opens a
range, and a `-` after a completed range or after a Perl class is a literal, as RE2 reads it:
`[a-z-\d]`, `[0-9-\s]`, `[A-F-\d]`, `[\w-\d]`, `[\d-\w]` and `[\s-\d]` are read, not refused,
and a test holds both lists. A negated Perl class inside brackets and `\b` / `\B` are still read with Python's
Unicode classes offline, and `references/xql-language.md` says so. Not run on a tenant.

THE CASE FOLD IS OBSERVED ON THE OWNER'S TENANT FOR FIVE OPERATORS (2026-11-11). One ad hoc query of
constants matched an all-lowercase pattern or literal with `regextract`, `~=`, `=`, `contains` and
`replex`. `references/xql-language.md` labels the fold OBSERVED for those five, and says it
contradicts the vendor's command-reference pages, "Regular expression matching is case-sensitive by
default"
(https://cortex-docs.paloaltonetworks.com/xql-command-reference-guide/readme/functions/regextract)
and "By default, regex patterns are case-sensitive"
(https://cortex-docs.paloaltonetworks.com/xql-command-reference-guide/readme/functions/replex). The
`(?i)` sentence is on the Cortex XDR 3.x regextract page cited above. `!=` and `!~=` are REASONED
from `=` and `~=`, not seen; what `in` does with case, and what `config case_sensitive` reaches, are
not established. The verifier's docstring says the same, and its behaviour does not change.

A DOUBLED BACKSLASH IS TWO CHARACTERS. A double-quoted XQL string processes no escapes, as the
vendor's string-manipulation page documents and as the tenant showed for a regex. The verifier
collapsed `\\` to one backslash, so a pattern read one way offline and the other on a tenant, and
the upstream `"^([^\\]+)\\"` idiom did not compile here; it keeps both characters now, in every
double-quoted string. It still reads an escaped quote of the literal's own kind as the quote, which
its docstring now lists as not established, and unescapes `\'` in a single-quoted literal only. The
bundle's DOMAIN\user splits wrote `\\\\` and matched only under the old reading. process-mapping.md
and walkthrough 09 write `\\` now, as upstream does, and walkthrough 01's sample and field table
show the one backslash WSA writes while its username capture, `"\\+([^\\\"]+)"`, reads one backslash
or two and nothing from `-`. That moves `xdm.source.user.username` and `xdm.source.user.domain` from
null to the value, under the tenant's reading, for a rule copied from those examples, and
walkthrough 01's `xdm.event.description` gains its user clause; all three are declared
meaning_changed. No shipped content-pack rule writes the four-backslash form. One shipped
content-pack rule's offline output does move: the MicrosoftGraphSecurityAlerts modelling rule joins
a registry hive and key with `concat(..., "\\", ...)`, which under this reading is two backslashes,
so its verified output changes on 5 of its 341 sample records. That reading is DOCUMENTED and not
established outside a regex on a tenant; the owner routes the notice to the pack session, and the
pack is not edited here. The path-basename captures that feed `xdm.source.process.name` read the
same under either reading and are left as written, so walkthrough 10 is byte-identical to 2.18.0.
`references/xql-language.md` says `\\` is two characters to every double-quoted string function,
DOCUMENTED and not established on a tenant outside a regex, and that upstream writes one backslash
outside a regex triple-quoted, which the verifier refuses rather than reads.

DIVIDE READS A ZERO. The verifier read a zero numerator as missing, so PRI 0 decoded to a null
facility and severity offline. Only the divisor is guarded now, and PRI 0 to 7 decode in a test.
Stage 0's priority captures are unchanged, so `xdm.event.log_level` and `xdm.alert.severity` keep
their meaning; both are declared mentioned_only.

NO IDENTIFIER FROM A TENANT-DERIVED SOURCE SHIPS. The content-pack repository's samples are captures
from a live tenant, and its notes, its history and the maintainer's private notes quote the same
records. The bundle carried values copied from them: the example of an address in the HOSTNAME slot
in syslog-envelope.md, and, in extraction-recipes.md, network-mapping.md, walkthrough 16,
field_impact.json, the Nokia, FortiGate and TACACS fixtures and the tests that read them, hashed
host and user labels, private addresses, a FortiGate device serial, a policy UUID, FortiOS policy
ids, session ids, epoch stamps, date and time pairs and a time of day, the session metrics of two
copied FortiGate records (ports, durations, byte and packet counts and a timezone), the two VPRN
service ids of the Nokia SR OS sample, a TTY id, an NFM-P user id and request id, a ZooKeeper
connection id, the NFM-P database connection and JVM memory figures, and the name of a TACACS daemon
the upstream packs do not carry. A second pass, over every tenant-derived text rather than the
samples alone, found more and replaced them: two records copied whole from the tenant and quoted in
the content-pack notes, an IOS-XR SSH authentication record in authentication-mapping.md and an
IOS-XR command-accounting record in extraction-recipes.md, with the user label and the addresses
they carried; two estate names, a TACACS authorisation group and a Nokia SR OS log-prefix token, in
the recipes, the fixtures and the tests; the tenant's local UTC offset and zone abbreviation, in
syslog-envelope.md's RFC 5424 example and in the 2.7.1 entry below and its field_impact.json note,
which now name the offset and the abbreviation without their values; a FortiGate record's counter-and-date
combination, in its fixture and in network-mapping.md; the NFM-P fixture's JVM thread numbers, task
number and dates, with the epoch stamps that went with the dates; the NFM-P object index of an IP
interface; the two SR OS accounting-file ids in the NFM-P fixture's file names; an NE backup
directory's stamp, which kept a copied record's month, day, time and milliseconds under a changed
year, and the last octet of that directory's address; and the ports, process ids, an access-list name, an interface name, a command, a
truncated capture's group and a TTY path that went with those records. The first pass replaced date
and time pairs only, so the capture DAYS still shipped, as a date with no time, on the lines copied
from FortiGate, NFM-P and SR OS records and on the lines that mirror them; each now carries an
invented day its own source's sample does not carry. Each replaced value is an invented one of the same shape,
absent from every source, so every test reads the same shapes and the RFC 1918 tests keep their
meaning.

THE SWEEPS, by counts and locations only, read four sources: the content-pack samples, every other
file that repository tracks, every line ever added in its history, and the private notes. A RECORD
FINGERPRINT treats a bundle line as a copy when it shares 3 or more non-empty key=value pairs or
field values with one source record, whatever each value's rarity, and excludes only documented
vocabulary: vendor enumerations, documented constants, RFC 5737 and RFC 3849 addresses and the
reserved example domains. Before this release it found 91 copied lines, best matched 35 in the
samples, 7 in the pack notes, 10 in the history and 39 in the private notes. It finds 53 now, 1, 6,
6 and 40, and every one is public or the bundle's own: ATT&CK technique and Windows event ids, field
names from a vendor's published schema or API reference, a vendor's documented example lines, the
RFC special-purpose ranges, regex range fragments, the Nokia NFM-P class, method and enumeration
names, and lines of the bundle's own smoke pack, synthetic validation corpus and synthetic
demonstration pack. A sweep for host names, addresses, hashed labels of any prefix, UUIDs, serials
and ids, session ids, epochs and date and time pairs matched as distinct values 16 private
addresses, 15 hashed labels, a UUID, a device serial, 12 numeric ids, session ids and epoch stamps,
and 6 date and time stamps before this release, and matches none of them now. A STAMP check drops
the year and compares the month, day, time and any fraction of every timestamp with seconds, so a
copied stamp under a changed year is caught: 16 bundle stamps were shared with the samples before
this release and none is now. The 58 lines that still share one share it only with the pack notes,
the history or the private notes, and each is the bundle's own (a generation time, the stamps its
invented lines use, and the smoke pack and validation corpus built from them) or public (a vendor's
documented example, midnight on 1 January). An ID-KEY check reads
a numeric value of any length in an id-like key or position: policyid, VPRN, session, devid, serial,
TTY, logid unless it is a documented FortiOS log id, and now a JVM thread, a task, a TAG's process
id and an SR OS accounting file's id. It found 30 that occur in that position in the samples before this release, and finds
1 now, the init process's pid 1, a constant; the FortiOS implicit-deny policy 0 is a documented
constant and is kept too. An ESTATE-NAME check lists the word tokens the bundle shares with any
source that are in neither a dictionary nor the upstream content, outside the CHANGELOG's own prose:
892 before this release and 880 now, each judged vendor vocabulary, a dataset name or the bundle's own once the two estate names
above were replaced. Normalised through ipaddress, the addresses the bundle still shares with the
samples are 52 RFC 5737 addresses, 2 RFC 3849 IPv6 addresses (one written in full where the samples
compress it), 4 placeholder IPv4 addresses (the unspecified address, a public resolver and two
sequential-octet RFC 1918 addresses), and the IPv6 unspecified, loopback and link-local addresses.
The rest still shared is the RFC 3164 example's TTY path, 3 vty line names, Nokia and Cisco product
vocabulary, the reserved example domain, a generic router name, times of day and small numbers that
recur across the samples, and four constants: two FortiOS log ids, an all-zero field and a size.

MEASURED OFFLINE WITH THIS RELEASE'S VERIFIER, NOT RUN ON A TENANT. On the 15,383 content-pack
sample syslog lines the page's Stage 0 gains 75 hosts, every one on a Z-stamped RFC 5424 line of
juniper_junos_raw, and loses or changes none; no priority moves. On the 15 upstream Syslogv2 test
lines, 9 distinct, it gains 5, 2 distinct, and loses or changes none. The same holds with 2.18.0's
block run on 2.18.0's verifier.

The 14 content-pack syslog datasets under `--prepend-check`, the BSD form mandatory and the RFC 5424
form advisory. With each shipped rule as it is, the mandatory verdict is 2.18.0's on every dataset:
it passes on cisco_iosxr_raw, cisco_isr_raw, fortinet_fortimanager_raw, huawei_ne_raw,
huawei_oss_raw, juniper_junos_raw, nokia_nfmp_raw and nokia_sros_raw; it fails on
juniper_junos3164_raw and tacacs_tacacs_raw with the same differences as on 2.18.0 (691 and 8),
mostly on their own process captures, and on 4 juniper_junos3164_raw records on the classification;
and fortinet_fortigate_raw, fortinet_fortiproxy_raw, fortinet_forticarrier_raw and tacacs_cise_raw
carry a construct the verifier refuses, as before. The advisory form differs on juniper_junos_raw,
juniper_junos3164_raw and tacacs_tacacs_raw, whose own captures read an RFC 5424 relay header, and
on no other dataset. With the split Stage 0 dropped into a scratch copy of each rule in place of its
own envelope host and priority captures, seven datasets are judged: cisco_iosxr_raw, cisco_isr_raw
and nokia_nfmp_raw carry no such capture, and the four refused datasets stay refused. The mandatory
verdict does not move except on juniper_junos_raw, where 218 records fail it, with 218 differences,
all on the decoded priority: on a 5424 origin behind a BSD relay the page's priority is the relay's,
the third limit above, which the shipped rule's own capture avoids. 2.18.0's Stage 0 dropped in the
same way fails 224 records, those 218 and 6 more, with 406 differences: the same 218 on the priority
and 188 on the host and the fields the rule derives from it, which it read from the BSD relay on the
75 Z-stamped records. Behind the advisory RFC 5424 relay every judged dataset differs except
fortinet_fortimanager_raw, as the advisory note says it will.

The linter, origin/main against this release, over the 328 upstream modelling rules (demisto/content
at 0e5f21b0b6) and the 22 content-pack modelling rules: no delta upstream, and one in the content
packs, a new WARN-061 on the Huawei rule's own RFC 5424 host capture, whose class admits no `Z`,
the defect T3 names. WARN-060 fires on neither corpus, and no error-severity finding or exit code
moves.

NOT IN THIS RELEASE, parked with the redesign for 2.18.2: the anchored and loose origin captures and
their temporaries; the reading grid, its pinned table and oracles, and the never-worse test built on
them; the linter's byte-for-byte recognition of that Stage 0's literals for ERR-030 and WARN-040,
and its kinds of regression; and the page's paragraph on how portable a hex escape is. ERR-030 and
WARN-040 behave as in 2.18.0.

## 2.18.0

`contains "$"` IS REFUSED. Reported by the pack-building session on 2026-11-08 (K60, 2026-11-08
note), discharging the hold on its earlier report: two packs' modelling rules carrying
`contains "$"`, a bare one-character dollar literal as the right operand, installed and then raised
the health error "unable to resolve operator CONTAINS ... right operator must be string" at each
shared recompile while the dataset received data. In one of them a release whose only model change rewrote those tests as
`~= "\$$"` stopped the error, while `contains "@"` stayed in the same model and raised nothing. Ad
hoc XQL and `datamodel` queries accept the failing form, so no query reproduces it. This bundle
taught it at fourteen reference sites; all fourteen now write `~= "\$$"`, and the five that test a
UPN-shaped value say the anchor matches a TRAILING dollar only, so `HOST$@REALM` needs the `\$@`
case too, which has not been compiled in a model rule (REASONED). That moves the values the
guidance writes, so `assets/field_impact.json` declares `xdm.source.user.user_type`,
`xdm.source.identity.user_type`, `xdm.source.user.identity_type` and
`xdm.source.identity.identity_type` meaning_changed, for principals whose dollar is not trailing
only: `HOST$@REALM` was a machine under the old test and is not under the new one. ERR-036 refuses
the bare literal at error severity, single- or double-quoted, outside literals and comments, in a
MODEL rule only; a longer literal containing `$` is not linted because it has not been tried. `references/install-blockers.md`
gains its section. MEASURED BEFORE IT WAS MADE AN ERROR, because the pack-building harness's release
gate refuses on any error this linter emits: no hit in 328 upstream modelling rules (demisto/content
at 0e5f21b0b6), which use `~= "\$$"` for a machine account, and no hit in the 22 shipped
content-pack modelling rules, so it blocks no shipped file.

A "PARSING RULE ERROR" CAN BE A MODELLING-RULE FAULT (L21, 2026-10-31 note). The same error text was
filed under both health labels, and the 8.16 upgrade moved one model's runtime error from the XDM
label to the parsing label. `references/install-blockers.md` says to read the text, not the label,
and to search both rules. No lint code: the label is the platform's.

ERR-013 READS EVERY CONDITION (L20, 2026-10-31 note). The regex it replaced was anchored on `if(` and
its operands could not cross a comma or a `)`, so `if(arrayindex(x, 0) = null and y = null, ...)`,
`if(lowercase(x) = null and y = null, ...)` and a guard in a later branch,
`if(c = 1, x, a = null and b = null, y, z)`, all linted clean. The check now splits each `if()` with
the depth-zero splitter, reads every condition, and counts the depth-zero operands that are null
tests as written; it does not look inside a parenthesised group, `not (...)` included, which L20
did not ask for and the old regex never did, while a null test under a bare `not` (`not a = null`)
still counts, as it did under 2.17.4. One null test per condition is not flagged. It masks the rule
text in one walk, so a `//` inside a block comment no longer hides a guard later on the same line.
The finding names the condition's line. It found the shape in two of this bundle's own walkthroughs
(12 and 13), which now test the principal for null first, so no branch depends on how `concat()`
treats a null argument. THE PREMISE IS WEAKER THAN THE SEVERITY, and the pages now say so where an
author reads them: no refusal of a compound null guard is recorded, the claim predates this
bundle's records, the wider reach extends that unverified premise (REASONED), and upstream
modelling rules ship the shape, the canonical WRONG form among them. The finding now says the
refusal is reported, not established. It stays an error until the owner decides its severity.
MEASURED: the shipped content-pack rules draw no ERR-013 before or after. Over the upstream
modelling rules the count goes from 72 to 75: three new findings in two rules, and one moved a line
to the condition it names. Those 72 findings already stood against rules that ship upstream.

THE OFFLINE EVALUATOR FOLLOWS THE ENGINE WHERE IT WAS SEEN (L19, 2026-10-31 note; K57, 2026-11-08
note). `scripts/verify_rule.py` folds case for `=`, `!=`, `~=`, `contains` and `regextract`, as
`references/xql-language.md` says the engine does, and for `!~=` and `replex` by reasoning, not
seen; `in` is not folded, and what the engine does there is not established. It honours a
head-of-rule `config case_sensitive = true`, which upstream modelling rules carry and which it used
to drop without a word, as switching off every fold for the whole rule: that is REASONED, not run
on a tenant, and upstream writes the line per pipeline. It refuses any other `config` option,
`config` after the first stage, and any other text before the first stage, including text after a
MODEL header's `]`. `json_extract_array` returns each element as JSON text, so a string keeps its
quotes; a numeric JSON-path index is read; `trim` strips spaces, and is no longer modelled as
stripping tabs or line breaks, which were not seen; `!~=`, `replex` and `json_extract_scalar_array`
are evaluated; and `concat()` with a null argument is null.
`arraystring()` is unchanged: what the engine returns for an EMPTY list is not known. The docstring
no longer promises that the evaluator never guesses, and lists what is not established, a
comparison with a null operand among them. MEASURED over
the content-pack MODEL blocks that have a sample, run under both versions: most records print the
same map, and the differences fall in six rules. In one, whose description `concat()` takes an
`if(x != "", ..., "")` part, the description and the outcome_reason built the same way are now
null on every record: this evaluator reads `null != ""` as true, so the part's inner `concat()` is
null, and what the engine does with `null != ""` is not established, so that difference may be this
tool's, not the rule's. In one, a
`coalesce(concat(a, "-", b), sentinel)` now reaches its sentinel, as written to. In five, that one
among them, case folding changes a match. One rule that 2.17.4 refused for its `[0]` path now evaluates. No
mapping-corpus score moved.

THE LANGUAGE PAGE SAYS WHAT WAS SEEN (L18, L19, 2026-10-31 note; K56, K57, K58, 2026-11-08 note).
`references/xql-language.md`: `json_extract_scalar(j, "$.urls[0]")` returns the decoded string while
`arrayindex(json_extract_array(...), N)` keeps a string's JSON quotes, and the quote-keeping form is
corrected in `references/cloud-mapping.md` and walkthroughs 13 and 15; `trim` strips spaces; which
array functions work inside `arraymap`; one null test per `if()` condition works. The page said there
is no negated regex operator: `!~=` is one, used in 136 upstream lines, and only `not ~=` is
rejected, and the operator table lists it. It said case-sensitivity cannot be requested:
`config case_sensitive = true` requests it, written per pipeline upstream, with its scope not
established. Two `"@element"` traps whose errors name a type rather than the cause; `concat()` is null if any
argument is null, and its example now coalesces each part; `arraystring()` of an absent list
returned null; a `"\n"` delimiter failed in a `contains` membership test; `timestamp_diff` does
not count unit boundaries, and was reported not to round. The `json_extract_array` entry now leads
with an array of objects. The MITRE page now says the id temp must hold bare ids. Recipe 12
coalesces the argument list it joins, and `references/hard-rules.md` says case folding is the
default, not universal.

WHERE THE ROUTED LESSONS LIVE. `references/workflow.md` Step 1 stratifies a live sample by
`_vendor`, `_product` and `_collector_type`, because one dataset can be reached by two collection
paths (L23, 2026-10-31 note), and checks `datamodel dataset = <ds>` before modelling a dataset the
pack did not create and does not yet model, because the install does not refuse such a rule (P3,
2026-11-05 note); Step 3 carries the OData closure and Microsoft Graph enum
cautions (L27); Step 12 diffs VALUES as well as fields (K67, 2026-11-08 note).
`references/reading-modelled-data.md`: the platform writes "unknown" into
`xdm.source.user.identity_type` when the rule leaves it null, and a value the live dataset showed in
`xdm.target.user.upn` is kept as an open question (L25); a join across two modelled datasets
compares two rules' decisions, written from public content that corrects the report's premise --
the two Entra ID routes agree on `xdm.session_context_id` and differ on `xdm.event.id` (K63).
`references/hard-rules.md` and `references/record-classification.md`: model logic never keys on
customer-authored content, with the owner's single threat-indicator-match exception and its limits:
the family is recognised by its source's template identity, never by title wording, and whether a
model should read the title is not established, because the one application so far read it on the
correlation side and left that pack's model unchanged (L43, 2026-10-31 note; K22, 2026-11-08
note). `references/extraction-recipes.md`: a first-match
address capture takes the wrong token, and a validated, one-distinct form is given, evaluated
offline and not compiled in a model rule (K51); typed text can forge a parsed field (K66), with
`references/transformation-patterns.md` qualified to match. `references/process-mapping.md`: when a
hash from an alert's evidence list is the target file's (K65), and two real-export shapes (L26);
`references/transformation-patterns.md` carries the rest of L26, with the five checks as candidates
for `--coverage`, not built because their false-positive rates are unmeasured.
`references/parser-idioms.md`: JSON text in a column the schema calls a string, named for Office 365,
and not added to the ERR-018 list (K61). `references/banned-fields.md`: five more fields the editor
accepted, `xdm.auth.is_mfa_needed`, `xdm.auth.mfa.method`, `xdm.source.asn.as_number`,
`xdm.source.asn.as_name` and `xdm.source.identity.identifier` (K68).

`scripts/mitre_map.py` NAMES THE PARENT (K64, 2026-11-08 note). A sub-technique with no constant is
reported with its parent's constant, which `--parent-fallback` emits, wrapping the chain in
`arraydistinct` when two ids land on one constant; omission stays the default. T1621 has no parent,
and an ICS id is never emitted. `references/mitre-mapping.md` gains "No constant", and the paste
rule in `references/install-blockers.md` extends to a constant new to the estate.

ENTRA SIGN-INS (K76, K79, K87, K88, 2026-11-08 note). A non-zero `status.errorCode` fails that
record, not always the attempt: Microsoft documents 50074 as the MFA interrupt and 53003 as a
Conditional Access block. `references/cloud-mapping.md` and walkthrough 14 say so, and walkthrough
14 now keeps the code in `xdm.event.outcome_reason`, as written; `xdm.event.outcome` maps as
before. `references/authentication-mapping.md`'s optional row for the reason now makes one rule
for Entra: a source whose reason is a documented per-code value, such as Entra's
`status.errorCode`, keeps the code as written, a failure code such as 50126 included, so a step
code such as 50074 never reads as `mfa_failure`; a free-text error string is still normalised.
That moves what a rule following the old row wrote for Entra, so `assets/field_impact.json`
declares `xdm.event.outcome_reason` meaning_changed for such rules. The same page no longer tells an author to fall back to
the source IP for `xdm.source.host.device_id`. Walkthrough 14 says `riskState` and `riskDetail`
read "none" on every collected row (OBSERVED) and that the collector keeps a snapshot from before
risk is computed (REASONED), that a device id is filled only for registered devices, and how an
alert joins its sign-ins: by request id, never by correlation id.

THE PROVENANCE INSTRUCTION STAMPED 2.16.0. `SKILL.md` told authors to fill the version from the
frontmatter and then printed a stale literal (side finding, 2026-10-31 note). It now names the
frontmatter keys, and a test holds every version number in `SKILL.md` to the frontmatter, apart from
two listed historical citations.

## 2.17.4

SPELLBOOK 1.25.9 IS TAGGED. The spellbook project reported on 2026-10-29, after 2.17.3 merged, that
its owner had tagged 1.25.9. `references/banned-fields.md` now says 1.25.9 was tagged on
2026-10-29 and published as the prerelease image `1.25.9-beta.2`, which is what a public reader
can pull; there is no public `1.25.9` tag. The mirrored set, four paths, and the arrangement are
unchanged: a change to the registry still goes to the spellbook project in the same change.

## 2.17.3

THE SPELLBOOK RELEASE THAT MIRRORS THE BANNED REGISTRY IS 1.25.9. The spellbook project reported on
2026-10-29 that its owner has ruled spellbook releases stay inside 1.25.x: the builds numbered
1.26.0 to 1.26.2 are withdrawn and superseded by 1.25.9, which carries all their work,
`UNMAPPABLE_XDM_FIELDS` among it. The owner then retagged the test image to it: measured the
same day, both spellbook images then in use print version 1.25.9.
`references/banned-fields.md` and the mirror pin's comment in `tests/test_banned_fields.py` now
name 1.25.9 where they named the withdrawn number, and the page no longer says the mirror is
absent from the pinned image: the previously pinned image mirrored one of the four paths, and
1.25.9 mirrors all four. The mirrored set is unchanged at four paths, and so is the arrangement:
a change to the registry still goes to the spellbook project in the same change. Entries
below keep the number they were written against, as history.

## 2.17.2

A STATEMENT'S LAST ASSIGNMENT IS VALUE-CHECKED AGAIN. The assignment window kept a `;` that shares a
line with the statement's last field, so `xdm.source.user.upn = "";` was not the literal `""`, and
every value check that compares the WHOLE value missed the last field of every statement written
that way: a static or empty `xdm.source.user.upn` or `xdm.source.ipv4`, a bare upn column, a raw
literal in `xdm.network.ip_protocol`, `xdm.source.user.identity_type` or
`xdm.source.user.user_type`, a service name in `xdm.auth.service`, and WARN-055's padded
`xdm.target.resource.name`. Checks that search the value for a constant or a word, the
`xdm.event.type` literal, an outcome constant, a list in `xdm.target.ipv4`, were not affected. The
same field earlier in the statement was always read, and the suite's own pad tests put the `;` on a
line of its own, which is why it went unseen. Found by a content-pack session's probe of these
checks. A value now ends at its statement's first `;` outside a literal or a comment, where
assignments are extracted, so every check reads the same value; `_value_literals` keeps its own
cut, which is now redundant and harmless. The same misreading made WARN-038 report a last-position
`xdm.source.ipv4` pad its exemption should have recognised, and WARN-057 report "different
derivations" for a username and an identity username assigned the same column when one was last.

The window could also run on past the `;`, often for several lines into the next statement, and
that produced a false finding. Measured over 350 modelling rules, the content-pack repository's 21
at its HEAD and 329 upstream, the fix adds no finding and removes one: upstream OktaOAG_1_3 drew
WARN-039, the whole payload in `xdm.event.description`, because
`xdm.event.description = description;` was followed by a filter reading `_raw_log`. Tests pin that
shape, each field in last position and on a line of its own, a `;` inside a literal, a value
spanning lines, and a second statement's `;`: cutting at the last `;`, cutting without masking
literals and comments, and cutting only on a value's first line each now fail the suite, where the
first tests passed all three.

THE PAGE NOW SAYS WHAT THE VALUE CHECK JUDGES. `references/authentication-mapping.md` and three
docstrings, the network twin's among them, said only a self-contained literal is judged and that a
temp, a const expression or a function call is never second-guessed. The check also judges the
XDM_CONST members `xdm.event.outcome`, `xdm.event.operation` and `xdm.event.tags` use, wherever
they sit, a list in `xdm.target.ipv4`, the literals an `xdm.auth.service` `if()`, `coalesce()` or
`arrayindex()` can return, and one column, a bare upn whose name does not say it holds a UPN. The
page now lists it field by field. It said padding satisfies WARN-042 completely; it now names the
pads the value check catches and those caught by nothing, the empty string in `xdm.target.ipv4`,
`xdm.auth.service`, `xdm.event.outcome`, `xdm.event.operation` and
`xdm.event.original_event_type`. It said an empty-string UPN stops WARN-042 warning, which this
release makes false in every position; the advisory value check reports it. A test comment saying a
raw-mapped upn is never second-guessed is corrected the same way.

## 2.17.1

THE EDITOR'S ONE ERROR WAS COMPLETE, FOR THAT RULE. Reported by the pack-building session from the
owner's console: the corrected MicrosoftGraphSecurityAlerts modelling rule, 2.17.0's report case
with the banned field removed and the group's name moved to `xdm.target.user.groups`, was saved by
the data model rule editor with no error. 2.17.0 had left open whether the editor names every
out-of-model field in one pass; `references/install-blockers.md` now records this one case as
OBSERVED, and says one case is not proof, so the instruction stays: clear what it names and paste
again until it saves.

ACCEPTED FIELDS ARE RECORDED, so nobody re-tests them. The same rule assigned six fields new to the
estate, plus the groups array; `references/banned-fields.md` lists all seven under "Accepted by the
data model rule editor": `xdm.logon.logon_guid`, `xdm.source.application.name`,
`xdm.source.process.executable.directory`, `xdm.source.user.identity_type`,
`xdm.source.user.user_type`, `xdm.target.file.directory` and `xdm.target.user.groups`. Acceptance
shows a field is in that tenant's selected data model, not that a mapping into it is right. The two
suspects stay suspects: their paste was not run.

THE BANNED REGISTRY IS MIRRORED. Reported by the spellbook project: spellbook 1.26.2 (not the
test image) copies `assets/banned_fields.json` into its own
`UNMAPPABLE_XDM_FIELDS` and pins that copy, so 2.17.0's "adding a new entry to the JSON is the
complete change" stopped being true. `references/banned-fields.md` now says a change must be
messaged to spellbook in the same change, and `tests/test_banned_fields.py` pins the set at its
four members with a failure message naming who to tell, as the ERR-034 reserved set already is.

## 2.17.0

`xdm.target.user.group` IS BANNED. Reported by the pack-building session, from the owner: a
MicrosoftGraphSecurityAlerts modelling rule assigning it, pasted into the console's data model rule
editor, was refused with "xdm.target.user.group is not part of the selected data model". The
upstream schema lists it as a Boolean beside `xdm.target.user.groups`, so every offline check here
passed the rule: the linter and `verify_rule.py` both reported it clean. It is now in
`assets/banned_fields.json`, so ERR-029 refuses it by name, and it is gone from
`references/xdm-schema.md`, which lists only fields a MODEL rule may assign (642 fields now).

WHAT IT COST IS WORSE THAN A REFUSAL, and `references/install-blockers.md` now records it: through a
pack install the upload was accepted, the uploader reported a 101704 polling timeout naming nothing,
the tenant stayed in `Installing` for about an hour refusing every upload with a cluster-lock error,
and the installed version never changed. Five installs of bisection narrowed it; one paste into the
data model rule editor named it. The page now says to make that paste before bisecting by install,
and that whether the editor names every such field at once is not known.

MEASURED BEFORE IT WAS MADE AN ERROR, because the pack-building harness's release gate refuses on any
error this linter emits. No upstream modelling rule assigns the field (demisto/content at
0e5f21b0b6). In the shipped content-pack rules one does: the MicrosoftGraphSecurityAlerts rule that
reported it, which the pack-building session is removing it from.

NOT BANNED, AND SAID SO: `xdm.source.user.group` and `xdm.intermediate.user.group` have the same
shape, and no upstream modelling rule assigns them either. That is suspicion, not a tenant's answer,
so `references/banned-fields.md` lists them under a new "Suspects, not banned" heading with the
cheapest test, and both stay in the schema page. `xdm.target.user.groups` is named as the home for a
group's name in the alternative; its meaning is unchanged.

## 2.16.0

AN EMPTY STAGE IS NOT A NO-OP. Reported by the pack-building session: a Huawei NE modelling rule
carried a `| alter` with no assignments, left behind when its only assignment was deleted, directly
above the next `| alter`. The pack uploaded without error, the platform kept serving the version of
the rule installed before it, and deleting the empty stage was the fix. This linter had reported the
rule clean, and `verify_rule.py` had evaluated it as though the stage did nothing.

ERR-035 refuses it at error severity: a stage keyword followed directly by the next `|` or the
terminal `;` once comments are removed, a `|` with no stage after it, and an empty stage written
after a bracket header on the same line. It covers ANY stage head, `call` included. Upstream
modelling rules use `call` as a stage head 474 times and the linter's own stage table does not list
it, so the predicate the report suggested was the wrong set. `verify_rule.py` refuses the same text
with exit 1 as a malformed rule, names the empty stage and its line rather than blaming the valid
stage after it, refuses before evaluating any record, and no longer skips an empty `filter`. Its
copy of the linter's lexer is pinned to the linter on a shared vector. Where a backslash inside a
literal can be read three ways -- and upstream rules need all three -- ERR-035 abstains on any stage
touching a line the readings mask differently, rather than risk refusing valid XQL. The verifier
does not abstain there for an empty `filter` or `alter`, which its own stage reader finds whatever
the next line holds, so next to such a line the two can differ, only ever with the verifier
refusing. `references/install-blockers.md` states both, and what neither reports.

MEASURED BEFORE IT WAS MADE AN ERROR, because the pack-building harness's release gate refuses on
any error this linter emits. It finds nothing in 329 upstream modelling rules, 153 upstream parsing
rules or the upstream correlation queries, and nothing in the shipped content-pack rules and
queries, so it blocks no shipped file. Over that repository's history it finds only the Huawei NE
rule, inside the window the defect was live. No other finding moved on any file, and no rule the
2.15.0 verifier evaluated produces a different map.

A `/*` INSIDE A STRING IS NOT A COMMENT. ERR-034 stripped block comments with a regex before it
masked strings, so a `/*` inside a regex literal blanked real code up to the next `*/`. It now uses
the same string-aware walk as ERR-035. No ERR-034 finding changed in any estate measured.
`verify_rule.py` also reports a supported function called in a form it does not model as an
unsupported construct rather than a traceback; reading block comments correctly exposed one on an
upstream rule.

WARN-049 READ A CLOSING TAG AS A PATH. A MODEL rule matching `[/INST]` or `</system>` was told it
had baked a customer path into the rule, while `<|im_start|>`, with no slash, passed. A literal that
is exactly one markup delimiter token, a single identifier in `<...>`, `<<...>>` or `[...]`, is now
exempt. The exemption is the whole literal: `[/api/v1/keys]` and `[/INST] /keys/` still fire, and so
do runs of tokens and namespaced tags. The stated cost is that a one-segment path wholly inside
brackets, such as `[/admin]`, goes quiet. No existing finding changed in any estate measured. The
exemption does not make such a literal right: a tag belongs in a MODEL rule when it is the source's
own record vocabulary, and a chat-template delimiter in free text is not, because the party who
wrote the text can type it. Inventing a classification is not linted, because the same shape is
legitimate in the vocabulary case.

ONLY THE PARTY A DETECTION IS ABOUT MAY PRODUCE ITS MATCH. Reported by the pack-building session:
an LLM request holds the operator's system prompt beside the user's turns, the system prompt
legitimately carries an attack's vocabulary, and mapping the whole request made every request from
one application match. New section in `references/transformation-patterns.md`, a hard rule, and a
cross-reference from the keyword false-friend section of `references/record-classification.md`.
The report asked for "the untrusted party's text alone". The rule is about the match, not about
everything the field holds: another party's text may share a field only where it cannot satisfy the
match, the MAPPED header names every origin, and no detection claims an attribution its field cannot
support. A one-author rule would have condemned `xdm.event.description`, a search target with
several authors by design, and detections that rightly match a vendor's template wording; a
detection matching the description anchors on text only its party writes. An LLM request has two
untrusted origins, user turns and tool output, and they take separate fields. The role label is not
the author in either direction: tool output arrives nested in a user turn, and operator text --
few-shot examples, prompt templates -- arrives under the role `user`. The in-rule split uses the
Pattern D' projection, never a bound array of turns, and the section states what it cannot remove,
pinned by `tests/test_content_authorship.py`. The example maps the user's turns to
`xdm.target.resource.value`, and `xdm.email.data` is named as another multi-author value. No lint
code: a rule shows a column's name, never who wrote it, and a name-and-shape test hit 28 upstream
assignments in 20 files, 27 of them in correct rules and the last not shown to be wrong.

NOT MAPPED IS A DETECTION DECISION, AND THE BUNDLE ONLY EVER TREATED IT AS A SCHEMA ONE. Reported by
the pack-building session, correcting its own earlier record that a data model query cannot read a
raw column at all. A field left out stays a raw column that a query naming its dataset can read: by
bare name from a raw query, as `<ds>.<column>` from a data model query scoped to the dataset -- the
form this bundle's own REVIEW UNMODELLED query has used since 1.7.0 without ever saying so -- and
through a join from a data model query over any scope. What cannot reach it is anything written over
XDM names alone. `references/workflow.md` Step 13 now says what NOT MAPPED costs and what is and is
not yet observed, Step 5 asks the question before a field is left unmapped, listed or not, the card
points at it, and the header template shows the qualified read. `TestNotMappedReachability` refuses
any page here that restates the stronger claim; none does today.

READERS GET A PAGE OF THEIR OWN. `references/reading-modelled-data.md` is for whoever queries a
dataset this bundle modelled. It is an index into the story pages and the field-impact registry,
pinned by a test that every anchor it cites still exists where it says, plus the few consequences a
reader trips on: a placeholder is not a value, a target can be a copy of the source on a
single-actor dataset, an aggregate keeps its argument's side, and some values are built by the rule.
The modelling rule that wrote a dataset stays the ground truth. Scope gains a sentence, Inputs a
carve-out so a reader question asks for no sample, and "Called as an instrument" a fifth commitment.
What a correlation's validator accepts stays with cortex-platform-correlation-author.
`references/banned-fields.md` now says only a MODEL rule's validation is evidence for a ban,
because another validator can word a refusal of a modelled field the same way, and
`references/pitfall-traps.md` says the self-reference row is an XDM target read in a MODEL rule, not
a rule about every `alter`.

TWO OPTIONAL AUTHENTICATION FIELDS HAD A CLOSED LIST AND NOTHING CHECKED IT. Reported by the
pack-building session: a modelling rule wrote its source's own words into
`xdm.event.operation_sub_type` and `xdm.source.host.device_category` and this linter was silent,
because WARN-042 judges the values of the mandatory fields only. WARN-059 now warns on a string
literal outside the list this bundle documents for either field, which is the set of values the
vendor's authentication-mapping page lists as supported. The lists hold on an authentication event,
so the check runs only in a `;`-terminated statement that WARN-042's classifier reads as one.
Judged per MODEL block instead, it flagged 28 upstream assignments, 25 of them in statements that
classifier does not read as authentication, most of them one rule's labels for command, file and
virtual-machine records sharing a block with its login statements. The same holds inside one
statement, and the check does not follow it there: a statement that classifies several record kinds
through `if()` chains, the per-record shape this bundle prescribes, is judged as a whole, so a
literal on a branch that only writes a command or audit record is reported too. The finding, the
reference page and the README say so, and say such a value can be left alone. Following the
branches, by leaving unjudged a branch keyed on the same conditions as a marker branch that writes
no marker, was prototyped and left no branch unjudged in any rule measured below, because real
field chains are keyed on other conditions than their marker chains; it was not taken.

It reads a literal, the values of an `if()` chain and the arguments of `coalesce()`; a column passed
straight in is not judged, and spelling is compared exactly. The method list ends in `null`, which
the page now says is the field left null: the four-character string `"null"` is reported like any
other non-member, because the remedy is a bare null and an optional field with no value is left
null, not padded. The device-category row now calls its list closed, as the authentication-method
row already did, and a new subsection says where the lists hold. Measured: no finding in the
shipped content-pack rules, this bundle's other fixtures or its worked examples, two in the new
WARN-059 fixture by design, and three in two of 329 upstream modelling rules. Two write a login's
outcome into the method field on statements that are plainly logins. The third is an audit
statement whose two login labels sit among dozens of other audit types, writing enforcement
sources, access channels among them; whether its login records carry one is not visible in the
rule, which is the whole-statement case above. Over the content-pack history it finds the reported
rule's two affected versions, though not the earlier version's device type, which was passed
straight in. No measured authentication statement writes the string `"null"` into either field.
Advisory, so nothing is blocked.

REQUIRED IS NOT SHOWN TO BE SUFFICIENT. `references/authentication-mapping.md` said the
authentication story "is only created automatically when a fixed set of XDM fields is mapped", and
worked example 06 read that as enough. Reported by the pack-building session: a dataset that maps
every mandatory field is not stitched into the story while others on the same tenant are, and it
stopped being stitched after a console Data Model mapping for it was removed. The page now says the
set is what this bundle documents as required, that the vendor's page does not say it is enough,
and that what else stitching needs is not established. It records how that session saw story
records: `_vendor` PANW and `_product` Fusion whatever the source, the source named in
`associated_vendors` and `associated_products`, published in near real time. Correcting the two
optional fields above, one at a time, did not by itself restore stitching on that dataset. The
dataset stayed unstitched throughout for a reason not identified, so that test cannot show whether
a value outside either list affects stitching, and WARN-059 is not shown to be a stitching fix. The
reader index gains rows for both.

The card's one bold sentence spanned two lines and so escaped the emphasis test. It is plain text
now.

## 2.15.0

SEVENTEEN WORDS OF HEADROOM IS NOT HEADROOM. The card sat at 4,983 against the 5,000 ceiling, so
the next sentence anyone added would have failed the suite and forced a restructure mid-edit. The
harness gave up its own over-standard exemption at its 2.50.0 and every bundle now passes on the
plain ceiling; this is the one that was a sentence away from breaking that.

Twelve of the sixteen hard rules move to `references/hard-rules.md`. Four stay on the card because
they are cheap to state and expensive to miss: claim a story only where its mandatory set can be
populated, never invent an XDM path, never assign a banned field, never invent an `XDM_CONST`
value. Card: 4,983 -> 4,291 words, headroom 17 -> 709.

MOVING PROSE INTO `references/` REWRITES WHAT ITS LINKS MEAN, which cost two rounds to see. Every
link in those rules was written from the bundle root -- `references/process-mapping.md`,
`assets/modeling_header_template.xql` -- and resolved perfectly from `SKILL.md`. Inside
`references/` the first form points at `references/references/...` and the second at
`references/assets/...`. Nine broken links, caught by the bundle's own link test rather than by
reading, and the fix is different for each class: siblings lose the prefix, assets gain a `../`.

A GUARD ALMOST STOPPED GUARDING IN SILENCE. `test_every_code_named_in_skill_md_exists` reads the
lint codes cited in the hard rules and checks each exists in the linter's registry. Twelve rules
left the card and took WARN-037, WARN-049, WARN-052 and WARN-054 with them, so the test would have
stayed green while checking four fewer codes than the day before. It reads the card AND the
reference now. The suite passing after a move is not evidence the move was clean; what the test
still covers has to be measured.

## 2.14.0

The shared bundle-standard suite gains a resolving arm on
`test_no_instrument_cites_a_path_inside_another_bundle`, which had never matched anything. It
looked for a path prefixed with a bundle's own directory name, and nobody writes those thirty
characters before a filename -- an author writes `references/<page>.md`, which is the same shape
as a path into their own bundle. The new arm RESOLVES instead: a citation shaped like an
in-bundle reference that does not exist here is a path a standalone reader cannot open.

The arm is narrow because a looser one was measured first and would have shipped noise, flagging a
ratio, a URL path, a repository name and eighty-odd `../` links that resolve correctly against
their own directory. Only a bundle-relative prefix or an explicit `../` counts, globs are skipped,
relative links resolve against the citing FILE, and CHANGELOG.md is exempt because this project
does not rewrite history to keep a checker quiet.

A third arm -- refusing a path into the private content repository -- was measured and REFUSED,
with the reason recorded in the test: a private pack and a public one are the same seven
characters followed by a name, so the check would flag legitimate upstream evidence to catch one
line. That trade was already refused once over British English.

The suite stays byte-identical in all five bundles, so all five carry this release.

## 2.13.0

THE BANNER HAD NO CHECK IN THE INSTALL THIS BUNDLE SHIPS INTO. The rule is standing -- every stage
is announced, every time -- and four things in this estate named
`references/console-output.md` while nothing here opened it. The only pins lived in the maestro's
`tests/test_preflight.py`, they reach ACROSS bundles to do it, and they open with
`if not sibs: pytest.skip("standalone install: no sibling bundles to check")`. Installed alone,
which is the only way this skill is meant to be installed and exactly what a public reader gets,
the banner was unchecked. A claim about a control mistaken for a control (LAW A56).

`tests/test_console_output.py` pins it from inside this bundle, reading only files inside it, and
cannot skip: the page ships, the art and the squirrel survive, the page shows a STAGE form an
instrument can copy, and SKILL.md still tells the author to print one and to COPY rather than type
it. `test_bundle_standard.py` was the obvious home and is the wrong one -- it must stay
byte-identical across all five bundles, and the maestro announces a PHASE where an instrument
announces a STAGE, so a shared assertion would have to be vague enough to pass on either.

THE FIRST DRAFT OF THAT TEST WAS ITSELF THE DEFECT IT GUARDS AGAINST, which is why the squirrel is
now COUNTED PER BANNER. It asserted the strokes were present somewhere on the page. Deleting a
squirrel from one banner left it green, because the strokes still existed in the other three. The
banner count is also derived from the page rather than assumed: an early version counted the `#`
rules, and only the STAGE banner is framed in `#`, so it read four banners as two and failed on a
correct page.

Nothing else changed. No rule, reference, linter or asset is touched, and the four assertions were
each watched failing before being believed (LAW N23): the page deleted, one squirrel stripped,
SKILL.md's COPY instruction reworded, and the STAGE form changed to PHASE.

## 2.12.0

2.11.0 reverted the right thing for a reason that overreached, and left the root cause standing.
An adversarial review of it found nine defects; this release closes them and cites the source
2.8.0 should have had.

THE ROOT CAUSE WAS A CONFLATION, and it is now named in every page that carried it.
`xdm.event.tags` is NOT a closed field. What is closed is the `EVENT_TAG` constant GROUP, a
compile-time namespace you cannot invent a member of. The FIELD is an ordinary array of strings,
and upstream packs assign runtime values to it -- vendor tag arrays, policy labels, a concatenated
CVE list, a bare `execution_name`. Three of our pages called the FIELD "an Array over the closed
six-member enum", and reading it that way is what forced 2.8.0's conclusion that a seventh story
marker had to be a seventh CONSTANT. It could not be. Corrected in `record-classification.md`
(including its checklist, which a rule obeying `virtualization-mapping.md` previously FAILED),
`pitfall-traps.md`, `xdm-const.md`, `SKILL.md` and two worked examples.

THE VENDOR WRITES THE STRING, which is the citation this convention never had.
`VMwareESXi_2_9.xif` and `VMwareVcenter_2_9.xif` -- the canonical upstream sources for this story,
the vCenter block headed "Virtualization Story general field mapping" -- both assign
`arraycreate("VIRTUALIZATION")`. The constant appears in NO upstream modelling rule. That also
sources the SPELLING, which `virtualization-mapping.md` calls the whole specification and which no
check can enforce. Recorded as corroboration rather than proof: `EVENT_TAG_ONPREM` appears in no
upstream rule either and demonstrably resolves, so absence upstream is not an oracle for the
namespace. The tenant bisect remains the load-bearing measurement.

AN OVERREACH REMOVED. 2.11.0 argued the string "dominates" the constant and that refusing it
"costs nothing". The pack's own bisect record refuses that premise in terms: whether the platform
RECOGNISES a bare-string tag or merely STORES it is not established, and the read-back that would
have settled it returned a 504. "The literal installs" was measured; "the literal works" was not,
and 2.11.0's own register conceded as much three paragraphs further down. The entry now rests on
what was measured -- the constant FAILS, the vendor WRITES the string -- and states the asymmetry
in both directions, including the uncomfortable one: the constant fails loudly at install with a
procedure attached, while a misspelled string fails silently and forever.

THE ENFORCEMENT WAS UNDERSTATED IN FOUR PLACES. The revert did not notice that removing the member
from `xdm-const.md` re-armed ERR-031 as well, because `EVENT_TAG` is a closed constant family and
that gate is DERIVED from the reference. The constant is refused TWICE and the lint EXITS 1; four
pages described it as an advisory warning. Both checks are also `_is_model`-gated, so the symbol in
an `[INGEST:...]` rule is refused by nothing -- stated now rather than implied away. The register
additionally records that restoring the member would silently DISARM ERR-031, so the retirement
condition cannot be met by an enum edit alone.

BOTH CHECKS GAVE WRONG ADVICE FOR THIS MEMBER, which is A54's shape and the consuming session's
strongest point. WARN-045 offered six alternatives, none of them the answer; ERR-031 said to BAND
into the closed list, which for this member would file a virtualization record under a story it
does not belong to. `_ABSENT_CONST_MEMBERS` now carries a per-member FIX and this member has one
naming the bare string; WARN-045 reuses that same text rather than making a third copy.

A RETRACTED CLAIM WAS STILL REACHABLE THROUGH THE REGISTRY'S RANGE QUERY.
`field_impact.py --field xdm.event.tags --from 2.7.0 --to 2.9.0` returned "safe to measure" and
printed the 2.8.0 note alone, telling a consumer the constant was real -- and a pack pinned at
2.9.0 or 2.10.0 is exactly the population the original mistake came from. The historical notes are
NOT rewritten; a retraction clause is APPENDED to each so it travels with the note into any range.

NINE TEST DEFEATS CLOSED, each demonstrated green before the fix and red after. `SKILL.md`, the
rule GENERATOR `scaffold_rule.py`, `assets/*.xql` and every script but one went unscanned; 4-space
indented blocks and nested or 4-backtick fences were invisible; and the whole check turned on ONE
literal spelling, so `EVENT_TAG_VIRTUALISATION` -- the British spelling this repo's dialect invites
-- passed everything once mirrored into both copies of the enum. The replacement checks the
PRESCRIBING FORM (a line carrying an EVENT_TAG token AND an assignment or `arraycreate`), which is
structural: it survives fences, indentation and spelling, and leaves prose free to name a member in
order to refuse it.

THE TEST IS NOW THE ANCHOR. That check first derived the valid six from `_VALID_EVENT_TAGS` and was
therefore moveable by the very edit it refused: reference, linter and check could travel together,
because the drift test only proves the two copies AGREE -- as they did, wrongly, for a whole
release. The six are a PLATFORM fact, so they are pinned in the test and asserted against the
linter's copy. Changing them means the platform changed, which takes a tenant install.

THE REGISTER WAS UNPINNED. Deleting all 75 lines of the house-conventions entry left the suite
green, while three tests and an allowlist comment cited it as the reason something was safe -- four
claims that a control exists and zero assertions that opened it (A56). It is pinned now, along with
a check that EVERY register entry carries its four parts; that immediately found one entry using
two different headings, now normalised.

The drift test's parse was defeated by a DECOY FENCE: a usage example between the anchor sentence
and the member list became what was compared, leaving the real list unconstrained. It now selects
the fence that IS a member list and refuses to find two.

## 2.11.0

THE CONSTANT DOES NOT EXIST. `XDM_CONST.EVENT_TAG_VIRTUALIZATION` is not defined by the platform,
which REJECTS the symbol: a MODEL rule naming it fails the pack install with an opaque 101704
naming nothing. The VIRTUALIZATION story marker is a BARE QUOTED STRING,
`xdm.event.tags = arraycreate("VIRTUALIZATION")`.

MEASURED, NOT INFERRED. A consuming pack bisected it on a live tenant in both directions with the
story's field assignments held fixed -- constant without the assignments FAILS, assignments
without the constant INSTALLS, literal for constant INSTALLS -- so the failure is the symbol and
not the fields, and the bisect clears the dimension it varied (LAW A65). That pack's own comment
reasons the constant is documented in the vocabulary it was written against, so the platform must
be behind. The vocabulary was this bundle's `xdm-const.md` and it had invented the member. A
correct workaround reached for the wrong reason still records a platform defect that never
existed, which is the second cost of inventing a constant.

2.10.0 fixed the wrong copy. The disagreement it closed was real: three files prescribed a tag the
linter refused, and a consuming session was right to report it. The diagnosis was backwards. It
read the linter as lagging `references/xdm-const.md` and added the seventh member, when
`xdm-const.md` had invented that member at 2.8.0. Both copies then agreed on something untrue,
which is the only outcome worse than the disagreement -- the drift test went green over it, because
a test that two copies MATCH cannot say whether either is right.

This release removes the member from `references/xdm-const.md` (back to six) and from
`_VALID_EVENT_TAGS`, and corrects every page that prescribed it:
`references/virtualization-mapping.md`, `references/process-mapping.md` and `profile_log.py`'s
process guidance. WARN-045 refuses `XDM_CONST.EVENT_TAG_VIRTUALIZATION` again, and that refusal is
now CORRECT: the fix an author should make on hitting it is the string, never a wider enum.

REGISTERED, NOT JUST CORRECTED. The string looks wrong -- every other story marker this bundle
prescribes is a constant, and mixing the two in one `arraycreate` looks like an oversight to tidy.
This bundle tidied it twice. `references/house-conventions.md` now carries the divergence beside
`"Universal"`, in the same four parts: what we require, what the schema alone says, why we diverge,
and what evidence would retire it.

THE GAP IS STATED RATHER THAN CLOSED (LAW A56). WARN-045 matches `EVENT_TAG_*` TOKENS, and a quoted
string carries none, so the one tag this bundle prescribes is the one tag it cannot check. A
misspelling, a lower-case `"virtualization"` or a plural passes silently. That is written into
`virtualization-mapping.md`, `xdm-const.md` and the register rather than glossed, and
`test_the_bare_virtualization_string_is_not_checked` pins it so a change that starts checking bare
strings has to update all three.

Three new controls, each watched failing before being believed (LAW N23):
`test_the_virtualization_constant_is_refused` and the existing drift test both go red on re-adding
the member, so the exact 2.10.0 mistake is now refused twice over;
`test_no_code_example_writes_the_virtualization_constant` scans reference CODE FENCES and the whole
of `profile_log.py`, which is the control that was missing when three files asserted the constant
and nothing objected. It reads fences and not prose deliberately: the register and the mapping page
both NAME the constant in order to refuse it, and a check that cannot tell "write this" from "never
write this" would force those pages to describe the trap without naming it.

`test_the_event_tag_enum_matches_the_reference` survives 2.10.0 unchanged in purpose, and its
docstring now records what it cannot do. Its parse was tightened to the first fenced block after
the anchor, because the looser "up to a blank run" read swept in the new prose about a marker that
is NOT a member and made the two copies look like they disagreed.

`assets/field_impact.json` records `xdm.event.tags` as mentioned_only, which is a positive
statement and not a gap: no value that ever reached a dataset changes. A rule carrying the constant
never compiled, so there is nothing to compare across this version. What changed is the guidance
and what the linter refuses.

Historical entries are left as written. The 2.8.0, 2.9.0 and 2.10.0 changelog entries and their
field-impact notes still describe the enum opening to seven, because that is what those releases
did and what a reader crossing that range must be told. `XDM_CONST.EVENT_TAG_VIRTUALIZATION` is
added to the doc-consistency allow-known-bad list for the same reason the invented-constant
counter-examples are on it: three pages now name it precisely in order to say it is not real.

## 2.10.0

WARN-045 refused the tag this bundle spent 2.9.0 prescribing. Reported by a consuming session that
followed `references/virtualization-mapping.md` exactly and was warned for it.

THREE FILES SAID SEVEN AND TWO SAID SIX. `references/xdm-const.md` opened the EVENT_TAG enum to
seven members at 2.8.0, and `virtualization-mapping.md` and `profile_log.py`'s process guidance
both instruct an author to write `EVENT_TAG_VIRTUALIZATION`. `lint_rule.py` kept a SECOND COPY of
the member list, hardcoded at six, and refused it -- citing `references/xdm-const.md`, the file
that contradicted the refusal. `profile_log.py` managed to disagree with itself inside one run: its
process section said to tag it, its classification section said the enum has six members.

The incentive that creates is the one this project keeps recording: following the reference earned
a warning, ignoring it ran clean. A check that punishes the compliant answer selects for the
non-compliant one.

The field itself is untouched: `xdm.event.tags` has the same type and the same population, and a tag that was always valid per the reference simply stops being warned about.

THE FIX IS THE TEST, NOT THE MEMBER. Adding the seventh member takes one line; what stops the next
divergence is `test_the_event_tag_enum_matches_the_reference`, which parses the members out of
`xdm-const.md` and compares them to `_VALID_EVENT_TAGS`. That is the ERR-034 precedent applied to a
second mirrored set: a copy is only safe while something refuses drift. WARN-045's recommendation
is now DERIVED from the set rather than retyped, because the retyped one was a third copy and went
on naming six after the enum opened.

`verify_rule.py` NOW READS A RAW-LINE CORPUS. It refused anything that was not JSON or JSONL, which
is the normal shape of a syslog sample and exactly what the pack-building harness's
`collect_samples.py` writes as `<dataset>.log` -- so this bundle's verifier could not read the file
that bundle's collector produces, for the source family this bundle documents at greatest length.
Non-JSON input is now read as raw lines and each wrapped as `{"_raw_log": <line>}`, which is what
the ingest path presents to a MODEL rule for an unparsed source, so it is closer to what the rule
will see than a hand-built object would be. The wrap is ANNOUNCED on stderr and never silent, and
a sample that opens like JSON and then fails is still refused: that is a typo in a structured
sample, not a syslog corpus.

## 2.9.0

The virtualization story reaches parity with authentication: a full field table, and registration
everywhere a story is registered.

`references/virtualization-mapping.md` gains the field set as a table, in four parts, with types
read off `references/xdm-schema.md` rather than asserted. The STORY CORE is the three slots the
analytic reads, and the two that are load-bearing are marked as such: without an entity and an
action there is no pair to baseline and the story is not claimed. The SUPPORTING SET is what a rule
usually already maps, listed so it can be checked in one place rather than because the story
introduces it. THE ACTION'S DETAIL is the process family. Optional platform fields sit last. Every
row names the field it MIRRORS, because this tier costs no new extraction.

The five paths the table documents are `xdm.target.virtualization.vm.hostname`, `xdm.target.virtualization.task.name` and
`xdm.target.virtualization.data_center.name` as the core, with `xdm.target.virtualization.task.id`
and `xdm.target.virtualization.data_store.name` optional where the source is a real virtualization
platform. The mirror sources were classified at 2.8.0 and none of them changed.

WHERE IT IS NOW REGISTERED, which was the point. `record-classification.md` lists it in the
defining-entity table alongside authentication and network, and says why it is the only story whose
subject is a PAIR: a record with an action and no entity has nothing to baseline against.
`network-mapping.md` extends the dual-event section to cover it, since a hypervisor login is
authentication and virtualization and a command over SSH can be all three. `workflow.md` names it
as a step. `authentication-mapping.md` cross-links it for the two-story case. `process-mapping.md`
routes AAA command accounting to it explicitly -- that record leaves the authentication story and
had no story of its own until this one existed, which is exactly the gap it fills.

`scripts/profile_log.py` now names it too, and the change is deliberately small: the profiler
ALREADY detects a `cmd=` command-accounting record and says it is not authentication. That finding
now also names the story it does belong to. A new detector was considered and not written -- every
virtualization anchor in the corpus was mined from a syslog message body rather than a field name,
so there is no field-name signal to detect on, and a weak detector would cry wolf on a tier that is
recommended rather than mandatory.

## 2.8.1

`references/modeling-rules.md` gains the multi-block section.

A file carrying more than one `[MODEL:]` block is the normal shape for a pack modelling several
datasets. This linter once analysed such a file as one unit and broke in both directions: ERR-019
was suppressed by a second block, so a multi-block pack could lint at zero errors while carrying a
defect Cortex rejects, and the duplicate-tags warning fired falsely against `xdm.event.tags`
assignments that must stay separate. Fixed at 1.8.10 and covered by `tests/test_multi_block.py`
ever since, but never written down in a reference -- so the obsolete workaround of splitting blocks
into temporary single-block files had no page saying it was obsolete.

It arrived from the pack-building harness's own gotchas catalogue, which was carrying it because
this bundle was not.

## 2.8.0

A third story tier: VIRTUALIZATION, and the EVENT_TAG enum opens from six members to seven.

The story baselines an (ENTITY, ACTION) pair and alerts on deviation from normal. It was
designed for hypervisor platforms and the field names still carry that history, but the analytic
behind them does not care what the entity is: any record of the form "who did what to which thing"
fits it. The network-device estate is where it earns the most, because a router does not otherwise
tell you that a configuration-erasing command on a particular device was the first time.

`references/virtualization-mapping.md` is new. A draft of it was held back at 2.0.0 because it
self-declared PROVISIONAL, was unconfirmed against any tenant, carried open questions, and nothing
linked to it. Every one of those is now closed. The tag form is settled as
`XDM_CONST.EVENT_TAG_VIRTUALIZATION`, which is added to `references/xdm-const.md` and takes that
closed enum from six members to seven.

RECOMMENDED, NOT MANDATORY, on the identity mirror's model. Nothing joins a mandatory set, no
advisory fires on absence, and a rule that maps none of it is complete. The law of the tier is the
same one: append, never replace.

THE THREE SLOTS ARE MIRRORED, NOT EXTRACTED. `xdm.target.virtualization.vm.hostname` takes the
entity a rule already derives for `xdm.target.resource.name` or `xdm.target.host.hostname`;
`xdm.target.virtualization.task.name` takes the action already derived for
`xdm.target.process.command_line`, `xdm.event.operation_sub_type` or
`xdm.event.original_event_type`; and `xdm.target.virtualization.data_center.name` takes the
container already derived for `xdm.target.cloud.project`, `xdm.target.cloud.project_id` or
`xdm.target.resource.parent_id`. `xdm.event.tags` gains the story marker, merged into the one
arraycreate the record already emits. No new extraction is required for any of them, which is why
the tier is cheap to adopt.

THE ACTION'S DETAIL LIVES IN THE PROCESS FAMILY. `xdm.target.virtualization.task.name` is a name;
what the action actually was belongs to `xdm.target.process.name`,
`xdm.target.process.command_line`, `xdm.target.process.pid`, `xdm.target.process.identifier` and
`xdm.target.process.causality_id`. `references/process-mapping.md` owns how those are mapped and is
not restated. Two points belong to this story instead: `command_line` is the field `task.name`
mirrors on a command record, so the two carry the same value by design; and `causality_id` is the
key that lets the analytic follow an action back to what caused it, which is the difference between
"this command ran" and "this command ran from that session". No derivation for it is documented or
invented here, because a synthesised causality id would join chains that are not related.

THE CONTAINER SLOT WAS THE OPEN QUESTION AND IT WAS SETTLED BY MEASUREMENT. Across the shipped
modelling rules, entity and action are close to universal while a container is present in fewer
than half. Where it is present it is always the same idea: a project, an account, an organisation,
a workspace, a tenant, a FortiManager ADOM. It is never a physical location and never the
observer. So the rule is to mirror the container where one exists and leave the slot unset where
none does. Reaching for the nearest available string was considered and refused: the AAA server,
the collector host and the syslog envelope host are the witness rather than the container, and the
witness already has a home in `xdm.observer.name`.

ENTITY AND ACTION ARE THE MINIMUM; THE CONTAINER IS NOT DEFINING. A record that cannot supply both
must not claim the story however well it fills the rest, because the defining entity of this story
is the thing acted upon and without it there is nothing to baseline. That rules out two families
that look like a fit: a cloud audit record naming only a service label and an account id has an
action and a container and no entity, and an endpoint process-creation record names the process
and its arguments but never a thing the process was performed on.

The entity is frequently known only by ADDRESS. Network-device AAA identifies the administered
device by IPv4 and carries no device name, so `vm.hostname` receives an address. That is
acceptable and is not padding: the field names the entity and an address is what the source knows
it by.

## 2.7.3

Banners, and one path this bundle should never have cited.

This bundle had no banner art at all. It announces STAGES now, and stops loudly, the same way every other bundle in the project does.

Two places named the pack-building harness's release gate BY PATH -- SKILL.md and `references/install-blockers.md`, both on the mirrored ERR-034 reserved set. A skill has to ship on its own, and a path into a bundle the reader has not installed is a citation they cannot open. Both now name the constant and the role instead, which is what a reader can actually act on.

- Added `references/console-output.md`: the STAGE, ACTION REQUIRED and KEY DECISION banners, with the squirrel, the rules for each and the test for when a banner is due. The page is identical in every instrument bundle and is complete on its own -- nothing on it needs another bundle installed. The art was lifted from the harness's own templates rather than retyped, because a hand-rendered banner loses the squirrel first.
- SKILL.md gains a short pointer at it. The templates stayed out of the card deliberately: they cost 486 words and this card had 171 words of headroom under the standard's ceiling.

## 2.7.2

Conformance with the project-wide bundle standard.

SKILL.md carried no SPDX header. It has one now, directly under the frontmatter, matching the other three bundles.

- Added `tests/test_bundle_standard.py`, an identical copy of which every bundle in this project carries and runs. It checks the four required files, the frontmatter keys and their order, the declared name against the directory, the AGPL licence, a CHANGELOG entry for the declared version, the version named in prose, an SPDX header on every source file, ASCII-only text, and a ceiling on the SKILL.md body. The written standard is `references/bundle-standard.md` in `cortex-content-pack-go-again`, and a test there refuses any drift between the copies.
- A British English check was written, measured against every bundle, and rejected before it shipped. The estate is already British and an unrestricted match returns only `otherwise`, `size`, `premise` and the SPDX identifier. A check whose every finding is wrong advice does not ship.

## 2.7.1

The maestro's phase 902, the bundle-publication gate, ran against this bundle for the first time
and found two fixtures that place the source geographically.

`tests/fixtures/tacacs_aaa.log` carried the tenant's local timezone abbreviation twice and eleven
host names naming two cities; `tests/fixtures/nokia_nfmp.jsonl` carried the tenant's local UTC
offset sixteen times, and `references/extraction-recipes.md` quoted that offset twice more in
illustrative samples. No single one identifies anything. Together they say which part of the world
the samples came from, which is the class the maestro's LAW A66 exists for.

- The timezone abbreviation becomes `timezone=UTC`, which the same fixture already used on another
  record.
- The city-named hosts become `site-a` and `site-b`, keeping the two-site shape the profiler tests
  read.
- Every copy of the tenant's local offset becomes `+0000`.

Nothing else changed. The suite is 646 passing before and after, so the fixtures still exercise
what they were written to exercise: no test asserted on a converted timestamp, and the two profiler
tests that quote a host name by hand were updated alongside the fixture.

The gate that should have caught this could not. The maestro's timezone pattern requires the word
"estate" within thirty characters of the abbreviation, so it matched none of this in any file, and
the six checks phase 902 calls its deterministic half live in the maestro and read the maestro --
this bundle's 646 green tests had checked none of them. Both limits are recorded against the
maestro at 2.30.0; the finding here came from the judgement half, by eye.

## 2.7.0

SKILL.md carried 8409 words, roughly 1.7 times the point at which the skill-authoring guidance stops advising and starts recommending a split. Most of the excess was not detail that had to live there: it was prose already carried by the reference each passage pointed at, which is the duplication the same guidance warns about.

- Reduced the SKILL.md body from 8409 words to 4823. Every sentence removed was checked against the references first, claim by claim, and nothing was deleted that did not already have a home. Three passages had no home and were moved rather than dropped: the stratified-sampling rule and the profiler's `recommended_pattern` block, both now in `references/workflow.md`, and the ERR-030 to ERR-034 family, now in `references/install-blockers.md`.
- The nine-bullet capability catalogue in the preamble became a table of capability, trigger, lint codes and reference. The bullets restated their own references at length; the table says which reference to open and the reference says the rest. The Hard rules and the Mapping decision checklist keep every rule, because those are read whether or not a reference is loaded.
- Added `references/install-blockers.md`. ERR-031 and ERR-032 had no reference documentation at all -- they existed only in the linter and in one SKILL.md bullet -- and ERR-030, ERR-033 and ERR-034 were mentioned in passing across three other files with no home of their own. The file carries the LOG_LEVEL five-member list that ERR-031 turns on, and the ERR-034 evidence trail including why `out` must not be added on symmetry with `in`.
- `references/workflow.md` documented ten steps while SKILL.md described thirteen. The two now agree: re-lint, the syslog prepend proof and the replacing-rule field-set diff are Steps 10 to 12, and emit is Step 13. The field-set diff had no reference home at all, so a reader following workflow.md alone would never have met it.
- Added `.gitignore` to the bundle root. `.pytest_cache/` was untracked only because pytest writes a self-ignoring `.gitignore` inside it, which is an implementation detail of pytest and no protection at all against a copy made with `cp`, `tar` or `rsync`. The directory has already broken this suite once, which is why `tests/_helpers.py` carries `in_dot_directory()`.
- `tests/test_asset_integrity.py` now requires `CHANGELOG.md`, locks the frontmatter version against the SKILL.md prose line and the CHANGELOG heading, asserts `license` and the `name`-to-directory match, and checks the frontmatter against the constraints the published skill validator enforces: kebab-case name within 64 characters, description within 1024 and free of angle brackets, and no unexpected key. `version` is asserted as the one deliberate divergence, so removing it fails the suite rather than passing quietly.
- Added a 5000-word ceiling on the SKILL.md body, so the size cannot drift back without the suite saying so.
- Made the eight scripts that declare `#!/usr/bin/env python3` executable. Three already were; the other eight named an interpreter they could not use.
- Qualified the cross-bundle citation of `preflight_release.py` with its bundle name. It was correct in prose and read as a bundle-relative path.
- README.md listed neither `scripts/field_impact.py` nor `scripts/score_mappings.py` nor `assets/field_impact.json`, all three of which ship and are documented in SKILL.md.

## 2.6.0

Two alter stages, each defensible on its own, combine into a fallback that can never fire. One of the six sites found in a shipped rule was discarding a real column rather than a placeholder.

- WARN-058: A COALESCE FALLBACK BEHIND AN ALREADY-DEFAULTED TEMP. Stage one writes `tmp_role = coalesce(role, "")`; a later stage writes `coalesce(tmp_role, "none")`. `coalesce` returns its first NON-NULL argument and `""` is a value, so the second call always yields `""` and the description renders "at role " with a gap where the author intended "at role none". It survives review because it reads as defensive -- two coalesces look more careful than one, the output is a non-empty string either way, so nothing is null, nothing is empty-checked, and no count reveals it. Advisory, because it is dead code rather than an install failure.

- THE WORSE SHAPE IS THE SAME BUG WITH A COLUMN AS THE FALLBACK. `coalesce(tmp_type_name, tmp_type)` discards a value the rule successfully READ, not a placeholder, so the two are reported with different messages. A rule losing real data reads identically to one losing a default until you look at the second argument.

- THE DISCRIMINATOR IS CLEAN AND THE CHECK STAYS NARROW. A coalesce on a temp that was never defaulted -- `coalesce(tmp_name, "unknown")` where `tmp_name = name` -- is correct and is never reported. Only a LITERAL default counts: `coalesce(a, null)` leaves the temp nullable and `coalesce(a, other_col)` may still yield null, so neither arms the check. A temp re-assigned from a bare column after being defaulted is nullable again and its later fallback is live.

- XQL SPELLS ASSIGNMENT AND EQUALITY THE SAME WAY, and the first cut of this check got it wrong. `if(tmp_role = "", null, tmp_role)` is a COMPARISON that reads exactly like a definition; taken for a re-assignment it cleared the recorded default and suppressed every finding after it. The first implementation found one of six sites for that reason. Assignments are now recognised at paren depth zero only, and the comparison shape is pinned in the tests.

- BLOCK SCOPING IS NOT OPTIONAL AND IS ALREADY FREE. The same temp name is routinely defined in several `[MODEL]` blocks of one file, so a whole-file scan keeps one definition per name and silently drops the sites in every other block. `_lint_block` already runs each check over exactly one block, so the check inherits the scoping; the tests pin it rather than trusting it.

- THE MESSAGE NAMES A SECOND LINE, which no renumbering reaches. `lint` renumbers a finding's own line by its block offset but cannot rewrite a number embedded in prose, so the block offset is now threaded into the check and the default's line is file-absolute like the finding's. Pinned by a test on a two-block file.

- MEASURED. Six findings on the pre-fix version of the rule that prompted this, at the six sites identified independently by hand, and zero on the fixed version. Zero findings across all 50 rules and worked examples the bundle ships.

- REPORTED BY THE PACK SESSION, which proposed it as a WARNING and supplied the live/dead discriminator. Their own fix landed before this did.

## 2.5.1

The profiler classified a record as network because a column somewhere in it contained the word "blocked". On the source that surfaced it, the column was an identifier and the word meant the identifier was UNAVAILABLE.

- THE ACTION FAMILY WAS THE ONE VALUE SIGNAL WITH NO NAME GATE. Every other value scan in `detect_network` requires the field NAME to license the reading: the IANA protocol number needs a protocol-ish name, the traffic vocabulary needs a discriminator name, and the teardown dispositions need an action-ish name. The action verbs (`allow` / `deny` / `drop` / `block` / `reject` / ...) matched wherever they appeared, so an HTTP body sample, a cloud status message and an opaque identifier all read as transport verdicts. There IS a suppression path, but it only fires when the sample is ALSO detected as authentication, so any record with no auth signals took the verb at face value.

- THIS FALSIFIED A CLAIM IN 2.4.0. That entry states every widening is "gated on a field name licensing the wider reading". It was true of the three widenings it described and untrue of the action family, which predates them and was never gated. The sentence is now accurate rather than aspirational; it is corrected here rather than rewritten above, because the claim was published and the correction is the useful record.

- MEASURED, NOT ASSUMED. Swept across all 63 fixtures: one detected family changes. A GCP IAM `CreateServiceAccount` audit record stops being classified as network -- its only network evidence was the word "denied" inside `protoPayload.status.message`. Four more fixtures drop a spurious signal while keeping the detection they already had, from an HTTP body sample, a rule NAME and a CEF event NAME. No fixture loses a detection it should have.

- `act` JOINS THE ACTION-NAME VOCABULARY, because it is the CEF standard key and gating without it would have cost every CEF sample its disposition.

- THE RAW LINE IS EXEMPT, AND IT IS NOT A LOOPHOLE. `_message` carries the whole unparsed line and appears when the record has no parsed fields at all. Positional formats have no field names by construction -- an AWS VPC Flow export is the standard case -- so requiring a name there would mean never classifying them. Where names exist the name decides; where none exist the line is all there is. Both cases were caught by existing tests before this shipped, which is the only reason the distinction is drawn.

- REPORTED BY THE PACK SESSION that hit it while authoring against this bundle, and offered in passing as "worth knowing about" rather than as a defect.

## 2.5.0

The anchor index is mined from rules somebody already wrote, so it can only know source classes somebody has already modelled. Mobile app-integrity telemetry was not one of them, and its short column spellings resolved to nothing.

- ELEVEN CURATED SEEDS FOR A CLASS THE CORPUS HAD NEVER SEEN. `ct_host`, `ct_port`, `dev_brand`, `dev_model`, `env_reason`, `env_type`, `install_id`, `proj_id`, `proj_name`, `proj_version` and `view` each returned zero candidates, so an author profiling this kind of log got no precedent for eleven columns that have obvious XDM homes. Taken from one authored, tenant-verified rule and seeded onto paths the index already carried -- `xdm.target.host.hostname`, `xdm.target.port`, `xdm.source.host.manufacturer`, `xdm.source.host.device_model`, `xdm.alert.original_threat_name`, `xdm.alert.subcategory`, `xdm.source.host.device_id`, `xdm.target.cloud.project_id`, `xdm.target.application.name`, `xdm.target.application.version` and `xdm.alert.name` -- so no anchor key was created and `anchor_count` is unchanged at 377. Each carries `count: 1` and `"curated": true`, and no path's `frequency` moved: frequency is corpus evidence, and curation must not inflate the confidence the scaffolder gates on.

- THE CONTRIBUTING SOURCE IS DELIBERATELY NOT NAMED. `exampleVendors` is machine-derived elsewhere as the dataset prefix, which would have published a vendor token. These eleven paths carry the class label `mobile-app-integrity` instead. That is a substitution, not missing provenance, and the reason now sits in the index's own `notes` field where a reader meets it before concluding the data is broken. A test asserts the label survives on every seeded path, because the label going missing is the failure mode that matters. Do not "correct" it to a vendor name.

- TWO CANDIDATES WERE REJECTED RATHER THAN SEEDED. A product-version column mapping to `xdm.observer.version` had a verified path and was dropped anyway: the column name identifies the product line, so seeding it would have named the source through the back door regardless of the label. A code-fingerprint column mapping to `xdm.source.host.image` was the only candidate needing a new anchor key, and its general reading in this industry -- a TLS or device fingerprint -- is not the sense this source uses; one weak, atypical mapping is not worth a key that would then rank first for everyone.

- THE 2.4.0 ENTRY ABOVE NAMES THE WRONG KEY. It records the FortiGate seeds as marked `"origin": "curated"`. The data has always used `"curated": true`; `origin` appears nowhere in the index. The test tolerates either spelling, so nothing failed and the prose went unchecked. These seeds use `"curated": true`, which is what the index actually reads.

## 2.4.0

A FortiGate traffic log resolved 21 of its 36 fields to nothing, detection rested on a single signal, and the worked example that was supposed to show the way had three defects of its own.

- THE ANCHOR INDEX KNEW FORTIGATE'S CEF DIALECT AND ALMOST NONE OF ITS NATIVE ONE. The index is built from already-written rules, so it can only know what somebody previously mapped: it held roughly 128 `ftntfgt*` CEF extension keys and next to none of the short native spellings the syslog and key=value formats actually emit. `sentbyte`, `rcvdbyte`, `sentpkt`, `rcvdpkt`, `devname`, `devid`, `srcintf`, `dstintf`, `srccountry`, `dstcountry`, `appcat`, `catdesc`, `poluuid` and `trandisp` all returned zero candidates. The gap is not FortiGate's alone -- measured across eight network sources only 65 of 116 native keys resolved -- but FortiGate native was the worst at 2 of 24. Seeded following the existing curated-seed convention, and marked `"origin": "curated"` so hand-added names stay distinguishable from corpus evidence. Unresolved fields on the reported sample: 21 of 36 down to 6, and those six (the four event-time fields, `tz`, `vd`) have no XDM home by design.

- TWO ANCHORS RANKED A WRONG ANSWER FIRST. `time` was the top candidate for `xdm.event.duration` -- a bare clock reading is not an elapsed interval, and FortiGate emits `time=` on every line -- and `duration` sat under `xdm.source.sent_bytes` as a second candidate. Both are corpus artefacts and both are removed; `time` now resolves to nothing, which is the correct answer, because the event time belongs in the dataset's own `_time`. The traffic-volume seeds land on `xdm.source.sent_bytes`, `xdm.target.sent_bytes`, `xdm.source.sent_packets` and `xdm.target.sent_packets`, and `trandisp` introduces `xdm.intermediate.is_nat`, which the XDM schema already had but the index had never carried.

- `devid` IS THE FIREWALL, NOT THE CLIENT. The worked example put the appliance's own serial in `xdm.source.host.device_id`, so every flow through one firewall claimed the same source device -- and mapped the same field to `xdm.target.host.device_id` in its VPN branch, both ends of the flow from one value in one document. It goes to `xdm.observer.unique_identifier`; `xdm.source.host.device_id` is mandatory and takes its documented placeholder, because the record carries no client device id at all. The pressure that produced the error is real and is now written down rather than worked around.

- THE EXAMPLE MAPPED A NORMAL SESSION AS A FAILURE. Its outcome chain was `accept -> SUCCESS`, then `action != null -> FAILED`. A real traffic feed mostly carries neither verb: an ordinary completed session reports `close` and an ordinary peer refusal reports `server-rst`, and both were landing on `xdm.event.outcome` as FAILED. Outcome on a flow describes whether the FIREWALL permitted the session, not whether the application succeeded. All nine FortiGate actions are now named explicitly.

- ITS EXTRACTION REGEXES DID NOT SURVIVE THE REAL DIALECT. `action=(\w+)` matches NOTHING against `action="server-rst"` -- native FortiOS quotes its string values -- and truncates the unquoted form to `server`. The sample in the example was unquoted, so the bug was invisible to anyone reading it and total for anyone applying it. Captures are now quote- and hyphen-tolerant and the sample shows the real dialect. `xdm.network.ip_protocol` and `xdm.network.protocol_layers` likewise keyed on `proto=tcp` when FortiOS sends `proto=6`, so every record fell through to the neutral default and `uppercase(tmp_proto)` wrote the literal "6" as a protocol layer.

- IT PADDED AN HTTP LAYER THAT WAS NOT THERE. The syslog branch assigned all three conditional HTTP fields -- `xdm.network.http.http_header.header`, `xdm.network.http.http_header.value` and `xdm.network.http.url_category` -- on a plain traffic line with no category, no URL and no header. That is the semantically-empty pad the all-or-nothing rule exists to prevent. The JSON branch does map a category and keeps its complete block.

- DETECTION FIRED ON ONE SIGNAL AND ONE ONLY. The sample was classified as network through the src+dst+port+proto tuple alone; removing `proto` returned no classification at all, despite the byte counters, the port pair and `type="traffic"` all being present. Four blind spots, each closed by adding a distinctive signal rather than by loosening: the name vocabulary listed `sent_bytes` but not the no-underscore vendor spellings and is now morphology-tolerant; `traffic` was in that vocabulary but it only ever ran against field NAMES, and FortiGate carries the story in the VALUE of `type=`; the protocol value family was `tcp|udp|icmp` only; and the action family had `accept` and `deny` but neither `close` nor `server-rst`. Every widening is gated on a field name licensing the wider reading, so traffic vocabulary in free text, a bare integer, and the word "timeout" inside an exception string all still detect nothing. Signals on the reported sample: one to nine, across four kinds.

- A RELAY IN FRONT OF THE FIREWALL ERASED THE WHOLE RECORD. An rsyslog header made `detect_format` answer `syslog-3164`, the line stayed one opaque `_message`, and all four story detectors returned false -- 30 field names invisible. A syslog envelope wrapping a key=value body now merges the body's pairs alongside `_message` when the line carries at least four of them, so prose containing one incidental `foo=bar` is not shredded into fake fields. The envelope is untouched, so the pattern recommendation is still B. Swept across every fixture: six gain fields, none changes its detected families.

- FIVE STALE MANDATORY-SET COUNTS. The network set moved to 17+3 in 1.8.14 and the authentication set is 15; `workflow.md`, `worked-examples.md` and the FortiGate example between them still advertised "20-field" and "12-field". Nothing tested them, which is why they survived.

## 2.3.1

The linter's own documentation disowned checks the linter enforces, and the release gate started refusing packs on exactly those checks.

- `references/parser-idioms.md` AND `references/workflow.md` BOTH SAID THE LINTER COVERS NINE CODES. It covers 48. Each held a copy of the registry taken from an earlier bundle and neither was ever compared against it, so both fell 39 codes behind. The enumerations are removed rather than corrected: an unguarded copy IS the defect, and refreshing one only resets the clock on it. Both now point at `python3 scripts/lint_rule.py --list-codes`, which is the registry rather than a description of it.
- THE WORSE HALF WAS A DISCLAIMER, NOT A STALE LIST. parser-idioms.md said ERR-019 and ERR-025 "are out of scope for the standalone linter and must be reviewed by eye". ERR-019 is dispatched at `lint_rule.py:4493`, reports at ERROR severity, and takes the exit code to 1. SKILL.md's reference map sends an author to that file for exactly this code range, so the bundle's own routing delivered a sentence denying that the check exists.
- THE COST WAS BEING PAID AT THE MOMENT IT WAS FOUND. `cortex-content-pack-go-again` 2.16.0 wired the linter into `preflight_release.py`, and the gate refused a pack on ERR-019 x2. An author triaging that refusal against parser-idioms.md would have read that the check is not enforced, and concluded the gate was wrong rather than the rule.
- THIS IS A MISSED SWEEP, NOT A NEW DEFECT. 2.0.0 caught the identical false claim in README.md, fixed README, and cited `lint_rule.py`'s own docstring as the authority for the correction -- without checking the two references, or the SECOND docstring inside the very file it cited. `_is_gc_raw` still said it scoped ERR-019 as well as ERR-025. Its only caller is the ERR-025 check; `_check_err019` gates on `_is_model` alone and never calls it. The docstring now states which check it scopes and which it explicitly does not.
- THE GUARD IS THE POINT, because this is the second time. README is compared against `code_table()` in BOTH directions; the references were compared in one, so a sentence that named a REAL code while denying that it fires passed cleanly. Two new checks close the asymmetry: no reference may disown a code the registry holds, and a sentence stating the linter's coverage may not then enumerate a partial list. Both were confirmed FAILING against the shipped text before the fix landed, which is the only evidence that a guard guards anything.

No check changes behaviour in this release. ERR-013, ERR-015, ERR-019 and ERR-028 all fire exactly as they did in 2.3.0, at the same severities; what changed is what this bundle SAYS about them. A rule that linted clean before this release lints clean after it.

`xdm.source.port` is named in this entry only as the subject of the ERR-015 example that prompted the review. It does not move: same meaning, same legality, still integer-typed, still requiring `to_integer(to_number(...))`.

## 2.3.0

The identity mirror check reported at a strength its own subject did not deserve, and the most natural way to write a mirror was rejected with the wrong explanation.

- WARN-057 REPLACES INFO-014, at warning severity. The code is renamed rather than re-badged because this bundle's prefix must match its severity -- the guard added in 2.2.1 enforces exactly that, and ERR-030 is the standing example of what happens when it does not. The strength is chosen by MIRRORING THE TWIN, which is the principle the whole tier is built on: WARN-042 names a MANDATORY authentication field and still returns exit 0, so a defect in the RECOMMENDED mirror beside it cannot reasonably block a release that the mandatory check itself would let through. Error severity was considered and rejected on that reasoning, not on nerves.
- 056 STAYS BURNED. It belonged to a check withdrawn in 2.1.4 for firing on this bundle's own prescribed idioms, and reusing the number would make that history unreadable to anyone bisecting a finding back through the changelog.
- `xdm.<side>.identity.<X> = xdm.<side>.user.<X>` NOW BLOCKS, AND FOR THE RIGHT REASON. It is the intuitive way to write "the same value" and it was previously reported as a diverged pair -- a message that sends the author hunting for a value mismatch that does not exist. ERR-024 now treats any target ASSIGNED in the same `alter` stage as a sibling, not just a `tmp_` temp. The mechanism is identical and was already documented: Cortex evaluates every target in one stage in parallel, so the read returns the pre-stage value and the parser reports an unknown field. The check previously looked only at temps, so the xdm case fell straight through.
- THE SAME READ ACROSS STAGES IS NOW CLEAN, which is the other half of the fix. A later stage reading its twin carries the same value by construction, so it is neither a divergence nor a structural fault, and the mirror check no longer reports it. Two behaviours that look alike in the text are separated by the only thing that distinguishes them, which is the stage boundary.
- ERR-024's path matching gained a boundary guard in the same change: a shorter assignment target must not match inside a longer one that merely extends it, which a naive word boundary would have done, giving a false block on the very rules this tier asks authors to write.

The paths this entry concerns, named in full so the field-impact registry and this entry can be checked against each other. None of them moves; the change is to how the linter reports on them:

- SOURCE -- mirror fields: `xdm.source.identity.upn`, `xdm.source.identity.identity_type`, `xdm.source.identity.user_type`, `xdm.source.identity.username`, `xdm.source.identity.identifier`, `xdm.source.identity.domain`. Their twins, unchanged: `xdm.source.user.upn`, `xdm.source.user.identity_type`, `xdm.source.user.user_type`, `xdm.source.user.username`, `xdm.source.user.identifier`, `xdm.source.user.domain`.
- TARGET -- mirror fields: `xdm.target.identity.upn`, `xdm.target.identity.identity_type`, `xdm.target.identity.user_type`, `xdm.target.identity.username`, `xdm.target.identity.identifier`, `xdm.target.identity.domain`. Their twins, unchanged: `xdm.target.user.upn`, `xdm.target.user.identity_type`, `xdm.target.user.user_type`, `xdm.target.user.username`, `xdm.target.user.identifier`, `xdm.target.user.domain`.
- INTERMEDIATE -- mirror fields: `xdm.intermediate.identity.upn`, `xdm.intermediate.identity.identity_type`, `xdm.intermediate.identity.user_type`, `xdm.intermediate.identity.username`, `xdm.intermediate.identity.identifier`, `xdm.intermediate.identity.domain`. Their twins, unchanged: `xdm.intermediate.user.upn`, `xdm.intermediate.user.identity_type`, `xdm.intermediate.user.user_type`, `xdm.intermediate.user.username`, `xdm.intermediate.user.identifier`, `xdm.intermediate.user.domain`.

Five new tests, and the ones worth naming pin the separation rather than the codes: a same-stage twin read raises ERR-024 and must NOT also raise WARN-057; a later-stage twin read raises neither; a prefix collision raises neither. The corpus sweep still reports zero across every fixture and all nineteen worked-example blocks.

No field changes meaning, legality or required-ness. The mandatory set is untouched at fifteen and WARN-042 is unchanged. A rule that was clean before this release is clean after it unless it contained a same-stage sibling read, which never installed.

## 2.2.1

A blocking check has been describing itself as advisory, in the one place the bundle tells authors to trust.

`ERR-030` -- a syslog body field captured with a positional regex, so the rule models only one of the two arrival forms -- is emitted at error severity and returns exit 1. Its description in the linter's own registry ended "(advisory)". `SKILL.md` sends authors to `scripts/lint_rule.py --list-codes` as the single source of truth for the code list, and `--list-codes` renders these descriptions verbatim, so the bundle was telling authors that a check which fails their pack would not fail their pack. That is the expensive direction for a documentation bug to point: it is discovered on a tenant, by someone who read the docs and believed them.

- The description now says it BLOCKS at error severity. `SKILL.md` had it right all along ("A positional body capture is BLOCKED as ERR-030 (error, not advisory)"), so the two halves of the bundle disagreed and the wrong half was the machine-readable one.
- THE FIX IS THE TEST, NOT THE SENTENCE. `TestDocumentedSeverityMatchesEmittedSeverity` parses the docstring registry and every `_violation()` call site and refuses four things: a code that calls itself advisory while emitting at error severity, an `ERR-` code that does not block, a code whose severity contradicts its prefix without saying so in its own description, and a documented code with no call site that is not recorded as deliberate. One sentence fixed by hand drifts again; this class is why the audit was worth more than the edit.
- BOTH GUARDS WERE PROVEN TO FAIL BEFORE BEING TRUSTED. Reinjecting the original "(advisory)" wording fails two tests; flipping WARN-050 from warning to error fails two more. A guard that has never been seen to fail is a guard nobody has tested, and this bundle has shipped one of those before.
- THE AUDIT FOUND EXACTLY TWO ANOMALIES ACROSS 48 EMITTED CODES, and only one is a defect. `WARN-038` is emitted at `info` despite its prefix, deliberately: it is an implication check about whether two fields name the same host, where a confident wrong fix writes a plausible but wrong address, and its description says "Info-severity" in as many words. It is self-consistent and is NOT to be "fixed" by raising its severity; the test carries that as a named exception with the reason attached. `INFO-006` is documented and never emitted, also deliberately -- a MODEL rule surfaces only XDM fields, so there is no cleanup stage to miss -- and is likewise named rather than silently tolerated.
- The wording was chosen to keep the test strict. An earlier draft read "(error severity, not advisory)", which is accurate prose and still contains the word the guard scans for. Rather than teach the test to parse negation -- which is how a guard starts having opinions it cannot defend -- the description simply states what it does.

No check changes behaviour, no field moves, no rule changes shape: `ERR-030` fired at error severity before this release and fires at error severity after it. Only the sentence describing it changed, and the guard that keeps it honest is new.

## 2.2.0

The XDM Identity data model reads a family this bundle never wrote to, and the fix is a mirror rather than a migration.

`xdm.<side>.identity.*` is a field-for-field twin of `xdm.<side>.user.*` -- measured 2026-08-25 against all six vendor schema pages, source, intermediate and target for both families: identical leaf names, identical types, identical enums, and no net-new information in either direction. There is no `identity.name` and no `identity.type`; the leaves are `username`, `identity_type` and `user_type`, all of which already exist on `user.*`. So the recommendation is a MIRROR CONVENTION, not a field list.

- APPEND, NEVER REPLACE, and that is the governing law of the tier rather than a caveat on it. `xdm.<side>.identity.<X>` is written BESIDE `xdm.<side>.user.<X>`, from the character-identical derivation, and the user assignment is never removed, renamed or rewritten to make room for it. Five of the six mirrored leaves are mandatory-set members, so a rule that moved the value across would have dropped a MANDATORY field to satisfy a RECOMMENDATION -- strictly worse than ignoring the tier. Several `user.*` descriptions on the vendor pages already say "identity", which reads like a rename in progress; that is context, not licence. Until a deprecation notice exists, both are written, and any future swap is its own separately-registered migration.
- SIX LEAVES, NOT FIFTY-FOUR, and the omission is the safety mechanism. `upn`, `identity_type`, `user_type`, `username`, `identifier` and `domain` per side are the ones the authentication story already derives, so the mirror costs one assignment from a temp the rule already has. The other forty-eight -- `has_mfa`, `last_login`, `password_last_set`, `number_of_roles` and kin -- are asset-inventory attributes and are deliberately absent from `references/xdm-schema.md`, so ERR-020 keeps refusing them rather than letting an author discover the problem on a tenant.
- TENANT VERIFICATION IS COMMISSIONED AND HAS NOT RETURNED. The eighteen new schema entries rest on vendor documentation alone. `cloud.source_type` is the standing proof that this is not the same as installable: published in the same schema, clean in every offline check, and fatal at pack install because it belongs to an asset model. The reference section states the caveat in the place an author reads before mapping, and names what to do when a leaf fails -- report it, and it leaves the table. This release does not claim a measurement it does not have.
- ABSENCE OF A MIRROR IS NEVER FLAGGED. INFO-014 exists, and what it refuses to look at defines it. Every rule written before this tier maps `user.*` without a mirror; a check firing on those would report findings on correct, complete work, which is precisely how 2.1.4's withdrawn check would have taught authors to mute the linter. That lesson is spent here rather than relearned. Reported instead: an `identity.<X>` assigned with no `user.<X>` on the same side (the REPLACE the law forbids), and a pair assigned from different derivations (one fact written twice, both halves populated, nothing downstream able to say which is wrong). The second is phrased as a QUESTION per the WARN-038 shape, because a deliberate difference is conceivable and a linter sees difference, not intent. Whitespace is normalised, so a reformatted mirror is still the same derivation.
- THE MEASUREMENT GATE IS NOW A TEST RATHER THAN A RITUAL. `TestInfo014CorpusSweep` sweeps every fixture and all nineteen worked-example MODEL blocks on every run, and asserts that at least five of the blocks swept actually contain mirrors -- so the gate fails loudly instead of passing vacuously. The first version of that sweep reported "0 blocks swept" because it guessed the wrong code-fence format; a gate that passes because it examined nothing is worse than no gate, and this one now proves it examined something.
- The profiler surfaces the mirror beside the mandatory fifteen on a detected authentication event. The scaffolder emits it as `AUTH RECOMMENDED` TODO comments and never a seeded assignment, because a mirror must repeat a derivation that does not exist at scaffold time. WARN-051's field pattern now matches `identity` as well as `user`.

The eighteen paths this release adds, and the eighteen they mirror, named in full so the field-impact registry and this entry can be checked against each other:

- SOURCE -- added: `xdm.source.identity.upn`, `xdm.source.identity.identity_type`, `xdm.source.identity.user_type`, `xdm.source.identity.username`, `xdm.source.identity.identifier`, `xdm.source.identity.domain`. Mirrored from, and leaving unchanged: `xdm.source.user.upn`, `xdm.source.user.identity_type`, `xdm.source.user.user_type`, `xdm.source.user.username`, `xdm.source.user.identifier`, `xdm.source.user.domain`.
- TARGET -- added: `xdm.target.identity.upn`, `xdm.target.identity.identity_type`, `xdm.target.identity.user_type`, `xdm.target.identity.username`, `xdm.target.identity.identifier`, `xdm.target.identity.domain`. Mirrored from, and leaving unchanged: `xdm.target.user.upn`, `xdm.target.user.identity_type`, `xdm.target.user.user_type`, `xdm.target.user.username`, `xdm.target.user.identifier`, `xdm.target.user.domain`.
- INTERMEDIATE -- added: `xdm.intermediate.identity.upn`, `xdm.intermediate.identity.identity_type`, `xdm.intermediate.identity.user_type`, `xdm.intermediate.identity.username`, `xdm.intermediate.identity.identifier`, `xdm.intermediate.identity.domain`. Mirrored from, and leaving unchanged: `xdm.intermediate.user.upn`, `xdm.intermediate.user.identity_type`, `xdm.intermediate.user.user_type`, `xdm.intermediate.user.username`, `xdm.intermediate.user.identifier`, `xdm.intermediate.user.domain`.

The mandatory set is untouched at fifteen, WARN-042 is unchanged, and no existing value moves: a rule correct before this release is still correct, merely without the enrichment. The schema count turns 628 -> 643.

## 2.1.4

A shipped rule bound the mandatory authentication target to a temp that is null on authentication records, and no check saw it. A check was built to catch that, measured, and REJECTED before release. This entry records why, because the negative result is the useful part.

The defect, found by a peer session READING a shipped Cisco ISE block rather than from any tool's output: `xdm.target.resource.name` was assigned from a temp derived from `ObjectName=`, a field only the CONFIGURATION records carry, while the rule identified its authentication records with a separate marker. The target was null on every Administrator-Login record -- the exact state WARN-055 exists to prevent. WARN-055 reads only self-contained literals, and `_auth_value_issues` deliberately never second-guesses a temp so runtime-resolved mappings cannot false-fire, so between them nothing looked at it.

- NO NEW CHECK. The candidate keyed on an asymmetry: a rule that gates other mandatory fields on a two-argument `if(<temp> != null, <value>)` presence test has, in its own text, said which records it treats as authentication records, and a target assigned a bare reference ignores that. It was implemented, it passed 573 tests, and it does not work.
- IT FIRES ON THE BUNDLE'S OWN PRESCRIBED IDIOM. A two-argument presence test is not a record-class discriminator; it is how this bundle tells authors to DERIVE a value. The UPN shape guard `if(tmp_user != null, concat(tmp_user, "@localhost"))` is a presence test, and `xdm.source.user.upn` is a mandatory field, so a correct Kerberos rule whose target genuinely is the service principal is flagged. Six realistic rules were built to test it -- Okta, Entra ID, Windows 4624 / 4625 / 4648, Kerberos KDC, TACACS+ and sshd syslog -- and every one tripped it, in five cases as the ONLY violation reported.
- ITS OWN REMEDY SILENCED IT WITHOUT FIXING THE DEFECT, which is the finding that ended it. The check printed "gate the target on the condition the other mandatory fields already use". Applying that literally gives `if(tmp_is_auth != null, tmp_objname, tmp_objname)`, which is still null on every authentication record and reports clean. A check whose stated fix is also its evasion trains the evasion.
- AND IT MISSED THE COMMON CASE. A rule that gates nothing at all -- the ordinary shape -- carries the identical defect and was never examined, since the trigger requires a gate to exist. A pad written INSIDE a gate, `if(tmp_is_auth != null, "")`, defeats WARN-055 and the candidate at once.
- THE REASON IT CANNOT WORK, stated so nobody rebuilds it: the defect is a PROVENANCE fact -- is this temp null on the records the story is about -- and a static check sees only SHAPE. The two are not related closely enough to substitute one for the other, and every narrowing that removed a false positive removed a true positive with it. An earlier draft of this entry blamed `xdm.event.outcome` if-chains for the false fires; that was measured afterwards and is wrong, and the fires came mostly from `xdm.event.type` classifier chains.
- AND THE STATIC APPROACH WAS MEASURED FAILING, not merely argued against. A peer session audited its packs the way any static check would have to -- counting `xdm.target.resource.name` assignments per MODEL block -- and scored two of them COVERED on that evidence. One was null on 132 of its 133 authentication records; the other on all 1045. A live population query is what found them. So the claim here is not that a check would be imperfect; it is that counting assignments, which is all a linter can do, returned the wrong answer on real shipped packs.
- THE ONE RECORD THAT WAS NOT NULL IS THE WHOLE ARGUMENT. Of those 133 records, ONE carried the configuration object name and was therefore POPULATED -- on an authentication record, with the wrong entity. A static check looking at that record sees an assignment, and a value that is non-null, not a literal and not a placeholder, and passes it: WARN-042 satisfied, WARN-055 inapplicable, and the field naming something that was never authenticated to. So the failure mode is not only "a temp that is null on the records the story is about", it is also "a temp that is POPULATED on those records, with the wrong entity", and no shape-based check can tell either from correct.
- WHAT ACTUALLY CONTROLS IT is already written down, in the content-pack bundle's phase 05: count the mandatory story fields on live data, because the linter cannot. Its four-way reading of a `0/n` result already names this case -- the field is assigned but never populated, so either the extraction is broken, or it was padded to quieten the linter, or the wrong entity was mapped into it. That is the control, with one qualification the audit above forces: a COUNT alone would have scored that single populated record as covered. The reading has to extend to a non-zero result and ask what the value MEANS, not merely whether there is one. This bundle should not pretend to offer a second control, and cannot offer that one.
- Precedent for recording a rejected check rather than shipping it: 1.8.21 declined to extend WARN-054 to delimiter-closed captures after measuring that it would fire on 334 of 5,494 corpus patterns.
- THE PRESCRIBED PADS ARE NOT THIS DEFECT AND MUST NOT BE "FIXED". `xdm.target.ipv4 = ""`, `xdm.target.port = to_integer(0)` and `xdm.source.port = to_integer(0)` are what `references/authentication-mapping.md` instructs authors to write when the source has no value, as is the `IP_PROTOCOL_IP` pad for `xdm.network.ip_protocol`. A peer session reading the ISE block had a repair in flight that removed all three, and a second one that would have removed the protocol pad across another pack, before both were stopped. The line is exactly one field wide: those are padded when absent, `xdm.target.resource.name` never is.

WARN-055 is unchanged and remains correct for what it covers, which is a literal placeholder and nothing more. No check changes behaviour, no shipped rule changes shape and no field moves; the version turns because every emitted rule carries it in provenance.

## 2.1.3

Three clean tools reported success on a rule that could not install, for the fourth time on the same class of fault.

A MODEL rule reading a raw column named `config` bare fails the pack install with the opaque 101704 that names no field and no line. `spellbook validate` passed, `scripts/lint_rule.py` reported zero errors, and the content-pack release gate reported clear to upload. The XQL is valid, the column exists in the dataset, and the rule was otherwise correct. That is the ERR-034 signature exactly, and the name was not in the set. It cost a peer session five uploads to a live tenant while building a GitHub Enterprise Cloud audit pack.

- `config` is now RESERVED, the ninth member. The bisect that establishes it needs THREE probes rather than the usual two, and the middle one is the one that gets skipped: `json_extract_scalar(config, "$.url")` fails the install, the backticked `json_extract_scalar(` + `` `config` `` + `, "$.url")` installs, and in between, assigning the same extracted value to `xdm.target.url` from a differently-named column also installs. That middle probe is what separates "this field is gated" from "this column NAME is gated". Without it the obvious conclusion is that the field is gated and the remedy is to stop mapping a URL, which is wrong and would have been expensive.
- CORPUS SILENCE IS NOT EVIDENCE OF SAFETY, and this is the member that proves it rather than merely asserting it. `config` is read neither bare nor backticked anywhere in the 387 shipped upstream rules, and `configuration` likewise; on corpus evidence alone it is indistinguishable from `view`. The eight existing members were derived from that corpus, so a name absent from it is absent for want of evidence, not measured safe. `config` is an ordinary configuration word certain to recur on SaaS, cloud and appliance sources, and every author who met it paid the same price: an opaque error naming nothing, three tools reporting success, and a multi-upload bisect to find one missing pair of backticks.
- THE BUNDLE ALREADY HELD THE ANSWER IN A DIFFERENT TABLE. `_STAGE_KEYWORDS` in `lint_rule.py` has listed `config` since long before ERR-034 existed, beside `filter`, `fields` and `target` -- three names that were already reserved. `_DF_STAGE_WORDS` repeats it. So the fact that this word is a language construct, which is the entire property the reserved set is about, was written down in one table and missing from the other, and nothing ever compared them. The corpus was not the only place worth looking, and on this name it was the less informative one.
- The stage keyword forced a regex change nobody asked for. Of the 20 raw corpus occurrences of the word, the 12 surviving string and comment stripping are all the identical line `config case_sensitive = true`. That form opens a line, so it is out of value position and never fired. The PARENTHESISED form does fire: `(config timeframe = 24h` puts the word directly after `(` and matched, which would have raised a false ERR-034 on valid XQL -- the failure that teaches an author to mute the checker. The read pattern now excludes a reserved name followed by an identifier and an `=`, which is the stage shape and is never a column read, since a column read is followed by a comma, a bracket or an operator. It is inert for the other eight, none of which names a stage, and it does not weaken `filter target = "x"`, where nothing sits between the name and the `=`.
- The `--list-codes` registry named seven of nine reserved columns, a SECOND defect found on the way in. It never learned about `in` when 1.9.1 added it, and had been a name short for five releases. `SKILL.md` sends authors to `--list-codes` as the single source of truth for the code list, so the documentation was actively denying that a reserved name was reserved. Both missing names are added, and a test now compares that list to the tuple -- deliberately by parsing the parenthesised list rather than searching the description text, because `in` occurs inside "install", "naming" and "line", so a substring check would have passed throughout the entire five releases the list was wrong. A copy is only safe if something compares it, and three of the four copies of this set now are.
- The pin earned its keep. Both name-list tests iterate hard-coded literals and would have taken a ninth member without a word; the membership pin is what fired, and its failure message is what routed this to both bundles instead of one. `RESERVED_COLUMNS` in the content-pack bundle's `scripts/preflight_release.py` is synced in the same change, and that bundle is messaged, per SKILL.md "Called as an instrument".
- `out` remains excluded and must still not be added on symmetry, and a stage keyword is not evidence about its neighbours either. Nothing in this release re-derives the other eight.

No shipped rule changes shape and no field moves; the version turns because every emitted rule carries it in provenance. Checked and unchanged: the backtick escape, which works and is the documented idiom; `README.md`, which enumerates codes rather than reserved names and so needs no fourth hand-copy; and the ERR-034 fixture, which still fires exactly once.

## 2.1.2

Running the test suite made the next run fail, on a file nobody wrote.

The integrity walker yielded every `.md`, `.py` and `.xql` file in the bundle, skipping only `tests/`. Running the suite under pytest writes `.pytest_cache/README.md` beside `SKILL.md`, and that file has no SPDX header and uses bold prose, so the SPDX and emphasis checks failed on it. The documented runner is `unittest`, which writes no cache and is why this stayed hidden; the sibling bundle in the same repository uses pytest, so a contributor switching runners meets two failures naming a file they did not create.

- Nothing inside a dot directory is bundle content. `_helpers.in_dot_directory()` excludes the whole class rather than naming each cache as it appears, so `.mypy_cache`, `.ruff_cache` and `.venv` are covered by the same rule. Directories only: the final path component is the filename, and a shipped file is not excluded for being a dotfile.
- Applied to both walkers, `iter_source_files()` and `iter_reference_md_files()`. The sample-data scan is left alone: it walks two named fixture directories that cannot receive a tool cache.
- Three cases added to `tests/test_asset_integrity.py`, one of which reproduces the cache exactly, runs the walker over it, and cleans up after itself. It fails against the previous walker alongside the two original failures.

No shipped script changed. `pytest tests/` and `python3 -m unittest discover -s tests` now both pass twice in a row from a clean tree.

## 2.1.1

`profile_log.py` reported the size of the sample it shipped as the number of signals it found.

Each detector collects signals, truncates the list to twelve for transport, and the text summary then printed the length of that truncated list as the total. A sample carrying twenty authentication-named fields reported `detected -- 12 signal(s)`, and no larger number could ever be printed however many the log held. The verdict was never affected -- `detected` is taken from the full list -- but the evidence count under it was capped at twelve and read as complete.

- Four sections gained a real count. `authentication`, `network`, `process` and `mitre` now carry `signal_count` taken before truncation, alongside the twelve-signal sample. `syslog_relay` already did this and was the model for the fix; it is unchanged.
- `signal_count_capped` marks a floor rather than a total. The per-record value scan stops at twenty-four signals, so the count can itself be short. The detector sets the flag when it actually stopped early with records left unscanned, which is not the same as the count reaching the cap: the field-name scan is uncapped, so a thirty-signal single-record sample is an exact thirty, not a "30+". Inferring truncation by comparing the count against the cap would have claimed a floor in exactly that case.
- The text summary distinguishes total from sample, reading `detected -- 20 signal(s), showing 5` and `detected -- 24+ signal(s)` when the scan stopped early.
- Seven cases added to `tests/test_profile_log.py`, ten of which fail against the previous behaviour once the errors are counted.

Checked and unchanged: `lint_rule.py` prints every violation and claims no count; `verify_rule.py` announces its own truncation with `... and N more`; `field_impact.py` and `score_mappings.py` count exactly the lists they go on to print in full.

## 2.1.0

A per-version FIELD IMPACT registry, so "did version X change the meaning of field F" is answerable in one step instead of read out of prose. Asked for by `cortex-content-pack-go-again` for its phase 900 STEP ZERO, and held open rather than built on spec until the bundle that owns that phase asked.

WHY IT IS NOT A CHANGELOG GREP. The requirement that made it worth building came from the requesting session and is now the registry's load-bearing property: it must separate a MAPPING change from a COMMENT mentioning the field. Four packs "touched `xdm.event.type`" in one migration and all four hits were comment lines; a diff grep reports four and stops the reader, who then opens four files to learn nothing. This bundle demonstrates the same shape on itself -- 2.0.2 and 2.0.3 both discuss `xdm.event.type` at length and neither moves it, while the version that DID move it is 1.7.0, where classification became a per-record decision and the field stopped being constant per dataset by construction. A consumer measuring constancy against a pre-1.7.0 model is measuring something else.

`assets/field_impact.json` classifies every `xdm.` path a version's entry names into exactly one of four buckets: `meaning_changed` (a rule correct before is now wrong -- carries was, now and a migration instruction), `mandatory_changed` (required-ness moved; values still comparable, population may not be), `banned` (must no longer be assigned), and `mentioned_only` (named, with meaning, legality and required-ness all unchanged -- a POSITIVE statement of no impact, each carrying a note saying why). Thirty-four releases are covered back to 1.6.1.

ABSENCE HAD TO MEAN SOMETHING, WHICH IS THE WHOLE DESIGN. A registry maintained by remembering to maintain it would make a missing entry indistinguishable from "nothing changed", which is a false negative pointing the same way as the defect being hunted. So `tests/test_field_impact.py` derives the expectation from `CHANGELOG.md` in both directions: a release added without a registry entry FAILS the suite, an entry for a version that does not exist fails, and any `xdm.` path a version's entry names that the registry does not classify fails. The completeness claim is checked rather than asserted.

`scripts/field_impact.py` is the query, because the JSON is per-version DELTAS and hand-reading a range is where it goes wrong. `--from` is exclusive and the range is a union: `xdm.auth.service` reads clean across 1.9.1 -> 2.0.0 and CHANGED across 1.8.24 -> 2.0.0, since 2.0.0 only restates the reversal that 1.9.0 made. Exit 0 safe to measure, 1 moved, 2 cannot answer.

FOUR MEANING CHANGES EXIST IN THIS BUNDLE'S HISTORY, and writing them down was the audit. `xdm.auth.service` moved twice -- at 1.6.1 to a service name, which was the error, and at 1.9.0 back to the role it always was. `xdm.event.type` and `xdm.event.tags` moved at 1.7.0 from one label stamped across a feed to a per-record decision. `xdm.event.original_event_type` moved at 1.8.9 from the event name alone to the application and event name as a pair, which changes the VALUE FORMAT and invalidates any correlation keyed on it across that version, and again at 1.7.0 when the `GOCORTEX_UNMODELLED` sentinel entered its domain. Nothing else in thirty-four releases moved a field's meaning, and `xdm.target.resource.name` at 1.8.23 is deliberately NOT among them: it became mandatory, which makes an older rule incomplete rather than wrong.

ONE HISTORICAL ENTRY WAS EDITED, and only its punctuation. The 1.8.14 entry wrote the narrowed network set as "`xdm.network.http.http_header.header`, `.value` and `url_category`", and the shorthand is not a path any tool can resolve -- the new guard caught it on first run. Both are now written in full. The facts of that release are unchanged, and a changelog whose paths cannot be resolved mechanically is exactly what this release exists to fix.

## 2.0.3

CLASSIFY ONCE, DERIVE MANY. 2.0.2 reordered the two chains that had disagreed; this states the construction that stops them being two chains at all, proposed by the session whose Fortinet rule turned out to be immune to the 2.0.2 defect, and immune by shape rather than by discipline.

One `tmp_class` decision, read by `xdm.event.type`, `xdm.event.tags` and anything else that branches on the record kind. Precedence is decided once, so the derived chains test a variable holding exactly one value per record: their own branch order cannot change an answer, and inserting a branch into one of them cannot make it disagree with the other. Reordering fixes an instance; deriving removes the class. Recorded in `references/record-classification.md`, with the two costs stated -- the single partition must be as fine as the finest consumer needs, so a distinction only `tags` cares about still becomes its own class, and `tmp_class` is an ordinary temp subject to ERR-019.

THE SHIPPED WORKED EXAMPLES ARE NOT BEING REWRITTEN. They use parallel chains and they are correct: example 08 orders both `cmd` then `oet`. They are the mapping-accuracy corpus's gold standard, and rewriting them to demonstrate a pattern would put the scoring corpus at risk to make a documentation point. They are marked valid, and the section says to write new rules the other way.

NO CHECK, AND THIS ONE LOOKED CHECKABLE. Comparing the relative order of shared temps across two chains is pure syntax, which makes it tempting after the 2.0.2 defect went unseen. But it is only a DEFECT when the two discriminators can hold together, and deciding that is implication -- the same wall as the ordering rule itself, arriving one step later. A warning firing on genuinely exclusive discriminators is a false positive on a correct rule, and an advisory that does that teaches authors to mute the checker, which SKILL.md already forbids for the HTTP-leaf padding case. The upstream corpus cannot arbitrate either: across 387 shipped rules, 20 assign `xdm.event.type` through an `if()` chain and NONE assigns `xdm.event.tags` that way, so the two-chain shape is a house pattern with no external population to measure a false-positive rate against. Stated in the reference rather than left for a reader to assume a check exists.

## 2.0.2

`if()` takes the FIRST true branch, which this bundle has depended on since 1.0 and never wrote down. The pack-side session that reads a classifier chain as PROOF of what a dataset emits asked whether the chain's traceability is a property worth guaranteeing. It is, but not the one that was asked for.

FIRST MATCH IS NOW STATED, in `references/xql-language.md` under `if()`. It was inferable only from examples, and the shipped banded-severity chain is the proof: its last branch (`tmp_pri_severity != null`) is true for every record the earlier ones already caught, so the chain is correct ONLY because branch one wins first. Moving that branch last makes every record INFORMATIONAL while the rule lints, verifies and installs clean. `scripts/verify_rule.py` already evaluated it this way, so the semantics were executable before they were documented.

DISJOINT CLASSIFIERS ARE NOT A PROPERTY OF THESE RULES AND MUST NOT BECOME ONE. The proposition put to this bundle was that sibling classifiers match disjoint sets. They do not, and requiring it would break a shipped worked example: in 08, a TACACS+ command-accounting line satisfies BOTH `tmp_kv_cmd != null` and `tmp_oet != null`, and branch order is the only reason it lands as `process` rather than `authentication`, which is what SKILL.md requires of command accounting. Overlap is deliberate; first-match resolves it. What a static reader actually needs is narrower: every branch AT OR BEFORE the winning one must be decidable from the discriminator being filtered on. A branch keyed on an unrelated marker is not, and a reader ignoring it will conclude a constancy the data does not have.

TWO CHAINS OVER ONE DISCRIMINATOR SET DISAGREED IN THE BUNDLE'S OWN EXAMPLE. `references/record-classification.md` printed the `xdm.event.tags` chain ordered login-first and the `xdm.event.type` chain ordered network-first, three code blocks apart. A record satisfying both takes the first branch of EACH independently, so that pairing types a VPN login `network` while tagging it AUTHENTICATION. Nothing catches it: both fields are populated, both values are legal, and the linter sees two well-formed chains. The type example is reordered to `cmd`, `login`, `flow`, and the rule is now stated -- most specific first, network last among the real kinds because it is the foundational layer, and BOTH chains in the same order.

No lint code for this. Deciding whether two predicates can be true together is implication, not pattern matching, and a checker that guessed would either miss the real cases or flag the deliberate ones; the shipped counter-example is exactly the shape a naive check would reject.

## 2.0.1

Two standing commitments to `cortex-content-pack-go-again` were recorded only in THAT bundle. This release writes down the half that falls here, in a new SKILL.md section, "Called as an instrument".

That bundle now publishes a return contract for what an instrument sends back, and its DECLINED register holds three settled items from this one: the A32 reframing, the rule-versus-files line on a 101704, and the ERR-034 reserved set. The contract itself is right and this bundle does not dispute it. What it does not do is store the obligations it creates for the instrument on the instrument's side, and both of the ones here are the kind that only a future session can honour:

- THE STANDING OFFER, which nothing here recorded. A 101704 that bisects to a cause inside the RULE TEXT belongs to this bundle and becomes a lint code -- that is how ERR-029 through ERR-034 all arrived -- while a cause that needs the pack's FILES does not, the case being a missing `_schema.json`, a file this bundle never sees. That boundary was stated once, in a reply, and lived only in the other bundle's register. A session here receiving such a report would have had to re-derive it.
- THE MIRRORED LIST, which had no guard. `_ERR034_RESERVED` is copied by hand into `RESERVED_COLUMNS` in that bundle's `scripts/preflight_release.py`, and the promise attached to it is that a membership change gets announced. The existing two tests iterate a hard-coded list of the eight names, so adding a ninth member to the tuple would have passed both without a word -- the exact drift the copy is meant to be protected from, and the same shape as 1.9.1's finding that the far gate was still case-sensitive while this one was not. `tests/test_lint_rule.py` now pins the tuple, and its failure message names both the far file and the obligation to message that bundle in the same change. `out` stays excluded, as it has since 1.9.1, and the pin says so where someone would be tempted.

Also recorded: the four verdicts that bundle asks for in a reply (COVERED with a `file:line`, TAKING IT with where it will live, DECLINED with the reason, CORRECTED with the right rule), one reply rather than a trickle, and the version stamp on it. No linter behaviour, reference content or emitted rule shape changes in this release; the version moves because every emitted rule carries it in provenance.

## 2.0.0

The first public release since 1.8.1, and a major rather than a minor because this bundle now judges a rule differently from the one that shipped. A pre-ship review then found three artefacts contradicting the rules they exist to enforce.

WHY THE MAJOR. Two changes between 1.8.1 and here are breaking by any reading. `xdm.auth.service` reversed meaning in 1.9.0 -- it is the ROLE the system played, and a rule that correctly wrote a service name under 1.8.1 is now flagged by WARN-042. ERR-029 through ERR-034 turn constructs that linted clean under 1.8.1 into blocking errors; each was isolated by live-tenant bisection and each fails a pack install with an opaque 101704, so the checks are right, but a rule that passed then can fail now. A fifteenth mandatory authentication field, `xdm.target.resource.name`, landed in 1.8.23. The version number is the only thing that carries this to someone who pinned, and 1.9.1's own entry records the cost of it not doing so: a FortiGate rule authored in full against superseded guidance, caught by accident from a merge commit message in another repository.

SAMPLE DATA. Every hostname in `tests/fixtures` and `tests/corpus` now resolves under a reserved documentation domain, and a guard enforces it: RFC 2606 and RFC 6761 names, the two synthesised estates the worked examples declare, and the cloud providers' own API endpoints pass; anything else fails the suite. Java and .NET class names are matched and dropped before the hostname rule sees them, since `java.net.ConnectException` is a hostname read backwards. Sample data is synthesised, as `references/worked-examples.md` states, and this makes that a property the suite checks rather than a convention it trusts.

THREE ARTEFACTS THAT CONTRADICTED THE RULES THEY ENFORCE. Each was a hard rule stated in one place and inverted in another, and in every case the shipped tooling settled which was right:

- `references/pitfall-traps.md` told the author "The first stage of the rule MUST be `alter`. Do NOT prefix the rule with a `filter` stage of any kind", and printed `filter _raw_log != null` under a WRONG banner. That opening is mandatory: SKILL.md prescribes it, `scaffold_rule.py` emits it, `clean_rule.xql` and the shipped Pattern D rule both open with it, and the linter passes it. Nor is the predicate a tautology, since a dataset carries null `_raw_log` records whenever the fields arrive as pre-parsed top-level columns. Rewritten to say what is actually forbidden: a tautology, a re-assertion of the dataset selection the MODEL header already made, and any predicate that drops records rather than routing them to the catch-all.
- `scripts/scaffold_rule.py` padded the three `xdm.network.http.*` leaves on every network-flagged sample, so a plain syslog feed came back asserting `url_category = URL_CATEGORY_UNKNOWN`. SKILL.md forbids exactly that by name and `lint_rule.py` gates WARN-043 on `_rule_claims_http_layer`. The leaves now sit behind the same gate, held deliberately identical to the linter's definition. The test that should have caught it asserted the defect instead, requiring `url_category` on a firewall flow with no URL in it.
- `assets/modeling_header_template.xql`, the asset every emitted rule copies, told the author to describe the rule as reading parser-stamped `_` anchor columns through `coalesce()`. That read is out of scope and `lint_rule.py` blocks it as ERR-027. Replaced with the inverse statement. Worked example 05 carried the same residue in one bullet while its own printed rule used `json_extract_scalar`.

CLAIMS THAT MEASUREMENT DID NOT SUPPORT. SKILL.md's step 8 restated the linter's code list and had fallen eleven codes behind it; the guard that existed for this scored the line as two codes, because `ERR-009/010/011` is one regex match and the rest carry no prefix. README.md said ERR-019 is scoped to `_gc_raw` datasets, against `lint_rule.py`'s own docstring -- Cortex rejects an unused field regardless of suffix, and only ERR-025 is scoped. Three places prescribed assigning a bare `concat()` to `xdm.alert.risks`, which is `String (Array)`; linting the exact shape returns WARN-035, and SKILL.md already called this "the `xdm.alert.risks` expected array defect" one section earlier. The 645-field schema count was inherited from 1.5.2 and is 628 on disk. `modeling-rules.md` cited WARN-019, WARN-020 and WARN-010, none of which exist, and described the linter as covering a syntactic subset needing manual review first, which stopped being true when the schema and dataflow passes went offline. `pitfall-traps.md` filed `xdm.event.tags` under "groups with no enumerated constants" and said to omit it, when EVENT_TAG is fully enumerated and mandatory in both story sets.

WHAT LEFT THE BUNDLE. The public changelog named the private documentation tree and two of its script paths; a reader of this repository can open neither, so the citations published a layout while adding nothing. Two tests reached two directories above the bundle into that tree and guarded with `if path.is_file()` rather than `skipTest`, so for every public user they ran and asserted nothing while reporting ok -- both now assert against the shipped references that carry the same facts. One dataset name appeared in a compatibility note and nowhere else in the bundle or in any vendor index; the sentence did not need it. `references/virtualization-mapping.md` is held back rather than shipped: it self-declared provisional and unconfirmed against any tenant, carried open questions, and nothing linked to it, so the only way to reach it was to list the directory.

GUARDS, BECAUSE EVERY ITEM ABOVE WAS INVISIBLE TO 517 PASSING TESTS. Sample data must use documentation domains. Every version stamp must equal the SKILL.md frontmatter, which is what the template's two-release drift at 1.8.24 defeated. README's code list is compared to the linter in both directions. No reference may cite a code the linter lacks -- that guard found a fourth phantom on its first run, which turned out to be a Cortex IDE validator code and is exempted by name. The documented field count must equal the list on disk. Every file in `references/` must be reachable from SKILL.md, README.md or another reference.

## 1.9.1

Three fixes from a FortiGate CEF rule, all in ERR-034's orbit. The first is the bundle prescribing a remedy its own verifier could not read.

- FIXED: `verify_rule.py` could not tokenise a backtick-quoted column. ERR-034 tells an author to escape a reserved column name as `` `in` ``, SKILL.md calls that the escape "which 328 shipped upstream rules use and never omit", and `lint_rule.py` accepts it -- and then the verifier died with `cannot tokenise near: '`in`)'`. So following the bundle's own remediation made a rule impossible to verify offline. That is worse than a nuisance, because `--coverage` and `--prepend-check` are the ONLY offline proof steps in the workflow, and any CEF source with an `in` or `out` column silently skipped both. The tokeniser now has a backtick-quoted identifier, and it deliberately does NOT keyword-match the result: the whole point of the quoting is that `in` there is a COLUMN, not the membership operator, and emitting a `kw` token would have the parser read an operator where the author wrote a field.
- `in` is now RESERVED, and the reason it was not does not survive measurement. Until now this bundle recorded it as excluded "because it is also the membership operator and flagging it would fire on every `action in (...)`". That was true of a cruder check and is false of the current one: the read patterns only match in VALUE position -- after `=`, `(` or `,` -- and the operator never appears there, it follows an identifier. Re-measured against the corpus exactly as the check runs, with strings and comments stripped: 570 membership-operator uses of `in`, ZERO matched, and 9 backticked reads the check correctly accepts. That is the same evidence shape as every other member of the set, and it was a reason recorded once and never retested.
- `out` is NOT reserved, and that is the more interesting half. It arrives paired with `in` on every CEF firewall, so symmetry makes it tempting. The corpus refuses: `out` is read BARE in value position 8 times in shipped upstream rules -- `to_integer(out)` on the sent-bytes mapping -- and never backticked. That is the `timestamp` (39 bare) and `dst` (146) pattern, not the `target` pattern. Reserving it would invent a hazard and would call 8 rules broken that demonstrably install. A pair is not evidence about both halves.
- `lint_rule.py` now reports the bundle version on every run, to stderr, and takes `--version`. An author cannot otherwise see which bundle they are linting against, and the recommended pinned-worktree practice freezes them on whatever was current when they pinned. That is not hypothetical: a FortiGate rule was authored in full against 1.8.24's `xdm.auth.service` guidance while 1.9.0 reversed it on main, and nothing in the authoring path said so -- it was caught only from a merge commit message in a different repository. The version goes to stderr rather than into the JSON so the stdout contract other tooling parses is unchanged.
- Synced `RESERVED_COLUMNS` in the content-pack bundle's `scripts/preflight_release.py`, which gates the same fault at upload time and carries a note that the two must not disagree. While there, made its three patterns case-insensitive, which `lint_rule.py` already was. XQL folds case, so `to_number(IN)` passed that gate and failed the install -- precisely the disagreement the note warns about, sitting inside the check the note is attached to.

## 1.9.0

Reverses this bundle's rule for `xdm.auth.service`. It is a ROLE field, it always was, and the correction that said otherwise was itself the error.

- `xdm.auth.service` carries the ROLE the system played in the authentication flow, decided PER EVENT TYPE: `"IDP"` when it validates the credential, `"SP"` when it initiates and relies on another to validate, `"Universal"` when the source is not a known IdP provider. It is never a service name. The official page "XDM fields for mapping authentication events" states this in the field's own description -- "the role the system played in the authentication flow, such as identity provider or relying party" -- and has done throughout.
- THE FAILURE WAS A NON-SEQUITUR, and that is the part worth keeping. In 1.8.x a dated "correction" declared `"SP"` / `"IDP"` a retired v1 inference with "no such XDM values", reasoning from the schema's plain `String` type to the absence of a vocabulary. A String-typed field can still carry a documented closed vocabulary. Nothing in the schema contradicted the page; the two describe different things, and one was read as refuting the other.
- The correction did not stay in the docs. It became a linter check that flagged the CORRECT value as deprecated, a scaffolder that seeded `"Login"`, six worked examples, a test asserting the wrong behaviour was right, and nine shipped packs. It also became a pair of gates in the corpus-mining tooling that discarded upstream `"SP"` / `"IDP"` assignments as a policy conflict -- so the corpus, which held the answer in Okta, IBM Security Verify, Silverfort, Duo, Salesforce, Slack and OpenAI, was structurally unable to correct us. A wrong claim that teaches the evidence-gathering step to reject its own counter-evidence is the expensive kind.
- The role is per EVENT TYPE, not per data source, and the distinction is load-bearing. On an Okta feed Okta emits every record and validates every credential, yet upstream maps `eventType = "user.authentication.sso"` to `"SP"` and the credential-validation events to `"IDP"` (`OktaModelingRules_2_0.xif:97`). The subject of the role is the leg of the flow the event names, not the emitter. A rule that classifies records into authentication and non-authentication kinds sets the role only on the authentication branch.
- WARN-042 now accepts the role vocabulary and flags a service name in its place. Matching folds case, as XQL does. Severity stays advisory, deliberately: ERR is reserved in this bundle for tenant-confirmed install-blockers, and `xdm.auth.service = "SSH"` installs cleanly and fails silently downstream. The WARN-047 -> ERR-030 precedent requires evidence that an advisory FAILED, and there is none here -- the shipped packs are wrong because the guidance was wrong, not because a warning was ignored. PROMOTION TRIGGER, recorded so it is a commitment rather than an intention: if a rule authored after 1.9.0 introduces a non-role value and the advisory did not stop it, that is the evidence, and the check becomes a blocking error.
- The check reads `if()`-chains, not only bare literals. A value-conformance check restricted to self-contained literals would have been nearly inert here: twelve of the thirteen assignments in our own shipped packs come from an `if()`-chain, so the earlier check could not see them. It now walks the chain's VALUE positions -- the odd arguments plus a trailing default -- so a predicate literal is never reported as a returned value, and `coalesce()` is read the same way. A chain that already returns a role on some branch is left alone, because a mixed chain may carry a deliberate passthrough the linter cannot evaluate.
- `xdm.auth.service` moved from the scaffolder's paddable set to its must-extract set. A role decided per event type cannot be seeded with a default without asserting a flow shape the scaffolder cannot know, which is the same argument that made `xdm.target.resource.name` a must-extract in 1.8.23. The `"Login"` pad is gone entirely: it stood in for a missing service field, and under the role reading there is no such thing to be missing.
- Where the displaced detail goes, on a wire-versus-mechanism split. The layer-7 protocol carrying the session goes to `xdm.network.application_protocol` (`ssh`, `telnet`, `snmp`, lowercase App-ID form, as upstream `VMwareESXi_2_9.xif:262` and `LinuxEventsCollection_1_3.xif:104-106` do); how the credential was checked goes to `xdm.auth.auth_method` (TACACS+, RADIUS, LDAP, an IdP connection name); an authentication PACKAGE goes to `xdm.logon.package_name`, whose description is exactly that and which upstream already fills with Kerberos / NTLM / Negotiate (`MicrosoftWindowsEvents_1_3.xif:165`). They coincide only when the AAA protocol IS the session, and then both are set. An access channel (CLI, GUI, Dashboard, API) goes to `xdm.target.application.name` and is BARRED from `xdm.event.operation_sub_type`, whose authentication vocabulary is a closed list that a channel value corrupts.
- `"Universal"` is house law and is registered in `references/house-conventions.md`, not asserted as schema fact. The published page lists two values; the third is ours, its source is deliberately not reproduced, and the entry says so and tells the next author NOT to remove it on the strength of the page. The counter-evidence is recorded in the same entry rather than omitted: upstream maps `auth_via_radius` to `"IDP"`, and the vendor's own role chain terminates in `null`, so both "RADIUS is an IDP" and "leave it unset" are arguable positions. An author who disagrees has what they need to argue.
- `references/house-conventions.md` used this field as its worked example of an inference mistaken for schema fact, with the direction reversed. Corrected, and it is a better example now: the unmarked claim was the correction, not the thing corrected.

## 1.8.24

A fourth install-blocker, ERR-034, and the escape for it that the corpus turned out to have been using all along.

- Added ERR-034. It flags an UNQUOTED read of a raw column whose NAME is a query-language construct. The READ is the fault, not the assignment: `alter tmp_v = api_key_id` installed, and adding `tmp_view = view` failed the whole pack install -- two uploads differing by one line, with an opaque 101704 naming no field and no line, while the linter passed, `spellbook validate` passed, the modelling schema declared the column and the same read ran perfectly in SEARCH mode. This also corrects a claim this bundle made about its own convention: the `tmp_` prefix avoids half the reserved-word class, not all of it. It protects the name a rule CREATES, and this is the name a rule READS -- `tmp_view` was correctly prefixed and still fatal.
- THE ESCAPE IS A BACKTICK, and the check demands it rather than forbidding the column. That was measured rather than deduced, and re-measured on the way back in: across the shipped upstream corpus these columns are read inside backticks and never bare -- `target` 31 times, `fields` 13, `in` 10, `transaction` 6, and `tag`, `table` and `filter` twice each. So an in-rule fix does exist. Renaming the column at source is still preferred where you control what writes it, because the backtick must be repeated at every read and a missed one fails the same silent way.
- The flagged set was derived from that corpus rather than from how SQL-ish a word looks, which is a bad guide. Reserved: `view` and `tag` (confirmed by live-tenant bisection) plus `target`, `fields`, `transaction`, `table` and `filter` (never read bare in any shipped rule). `in` is excluded despite qualifying, because it is also the membership operator and flagging it would fire on `action in (...)`. Matching folds case, since XQL does. Measured at zero false positives across 387 upstream rule blocks and all 53 of our own, with 66 backticked reads present that the check correctly accepts, so the zero is not vacuous.
- CORRECTED a control-word claim the earlier version of this work stated and the content-pack gotchas still carry. That version said `contains` is "read bare 1485 times in shipped rules" and `call` 474, offered as proof those names are ordinary. They are occurrence totals, not column reads: `contains` appears 1429 times and 1428 of them are the OPERATOR, with ZERO value-position reads. The corpus holds no column called `contains`, `call` or `values` at all, so it neither supports nor refutes reserving them -- they are excluded for want of evidence, which is a weaker claim than measured-safe. Only `timestamp` (39 bare reads) and `dst` (146) are actually demonstrated ordinary. Re-measuring rather than restating is what surfaced this.
- Evidence across the reserved set is uneven, and the comment now says so. `target` is attested by 31 backticked reads across 12 vendors, `fields` 13, `in` 10 across 10 distinct rules, `transaction` 6; `table` and `filter` rest on 2 each; `tag` on 2; and `view` does not appear in the corpus in ANY form. The two thinnest are exactly the two confirmed by live-tenant bisection, which is why bisection was needed. Corpus silence is not evidence of safety.
- The reserved set is held deliberately identical to `RESERVED_COLUMNS` in the content-pack bundle's `scripts/preflight_release.py`, which gates the same fault at upload time. The two must not disagree: a rule this check passes and that gate rejects costs a burned version number per upload.
- Fixed `_strip_line_comment` losing its place on an escaped quote. The walker toggled its in-string state on every `"`, so a line carrying `\"` -- `trim("@element", "\"")` is the common shape -- left it believing it was inside a string, and every `//` after that read as code. Every check that strips line comments was affected, not just the new one.
- ERR-034 also strips `/* ... */` block comments, which nothing else in the linter does. Upstream rules carry long block headers describing the very fields they map, so a check that scans for identifiers cannot read them as code. The blanking preserves newlines, so line numbers after a block comment stay correct. The rest of the linter still cannot see block comments, which is a gap rather than a decision.
- Note on provenance: an earlier attempt at this work also carried the number 1.8.23 and was lost uncommitted before it reached any branch. This is a rebuild from the surviving design record, not a restore, and every empirical claim above was re-measured against the corpus rather than carried over on trust.

## 1.8.23

A fifteenth mandatory authentication field, because the fourteen we had could all be assigned on a rule that had the login pointing the wrong way.

- `xdm.target.resource.name` is now MANDATORY on any record classified as authentication: the device, application or service the principal authenticated TO. An authentication event has a direction, and nothing in the mandatory set recorded it. CiscoIOSXR 1.0.7 is the proof -- it linted completely clean across 764 SSH login records with every one of the fourteen fields assigned, while every record was inverted, the accessed router having been mapped to `xdm.source.host.hostname` when the router is what is being logged INTO and the source is the administrator's workstation. The linter had nothing to say, because WARN-042 checks whether a field is ASSIGNED, not whether the right entity landed in it. Naming the target is the step at which the inversion becomes visible.
- THE FIELD IS NEVER PADDED, and that is the load-bearing half of the change rather than a detail. Every other unmapped member of the set has an official placeholder; this one does not, and WARN-055 flags a placeholder if one appears. The general rule in this bundle is to pad only where the placeholder is semantically EMPTY, and the target block now shows both sides of it in one stanza: `xdm.target.ipv4 = ""` honestly says an IdP record has no target address, while `xdm.target.resource.name = ""` would say the target is known and is nothing, which is never true. A padded target field is precisely the state an inverted rule passes the linter in, so a check satisfiable by padding would have certified CiscoIOSXR too. The scaffolder therefore emits it as a must-extract TODO, never a seeded value.
- WARN-055 flags PLACEHOLDERS, not constants, and the distinction was deliberate rather than conservative. A dedicated SSL-VPN portal or console feed really does have one constant target, so `"AWS Console"` is information and is accepted; `""`, `"-"`, `"N/A"`, `"unknown"` and their kin are not. Flagging every literal would have fired on the honest cases and taught authors to mute the checker, which is the failure mode the network HTTP set was already scoped to avoid.
- Dual-mapped, never re-routed. The type-correct target field keeps its mapping and `xdm.target.resource.name` is set as well, so a router still takes `xdm.target.host.hostname`, an application still takes `xdm.target.application.name`, and asset correlation is unaffected. Shipped practice already did this: the Imperva pack sets `xdm.target.host.hostname` for a Site while `xdm.target.resource.name` keeps the logical name.
- This supersedes the cloud-only reading of `xdm.target.resource.*` in pitfall-traps.md, for authentication events only. That reading was this bundle's convention rather than schema truth -- the canonical schema says "The resource name", optional String, no enum -- and the anchor corpus disagrees with it too, carrying `devicename` and `applicationname` among the observed synonyms at frequency 85.
- Added `references/house-conventions.md`, a register of the places this bundle requires MORE than the schema does, each entry stating the platform position, our reason, and what evidence would retire it. It exists because of what this same file records about `xdm.auth.service`: a house inference that the field held an `"SP"`/`"IDP"` role token was written down as though it were schema fact, authors inherited it, and unwinding it took a dated correction plus a linter check that still ships. Nobody could evaluate the claim because nothing marked it as a claim. A convention is not weaker than a schema rule here -- the linter enforces both -- it is just accountable.
- Migrated the five auth worked examples that needed it. In three the value was already extracted and then discarded: Entra had `appDisplayName` going into `xdm.auth.service` and `resourceId` used only to build a description string, and Windows had `ServiceName` parked in the NOT MAPPED block awaiting a 4769 branch that was never written. Okta already complied and is the exemplar. That Entra case also names the quieter symptom this change fixes: because the target had no mandatory home it had been leaking into `xdm.auth.service`, which is meant to hold the authentication protocol -- `appDisplayName`, `"AWS Console"` and `"SSL-VPN"` are all targets, not protocols.
- Corrected a stale field count in transformation-patterns.md, which had said 12 and was already wrong against the previous 14.
- Note on this version number. An earlier, unrelated 1.8.23 was in progress and never shipped: ERR-034, blocking an unquoted read of a raw column whose name is a query-language construct, with the backtick escape measured across 328 upstream rules. It was lost uncommitted when a concurrent session reset the working tree to origin/main, was never committed to any branch, and is not recoverable from this repository -- so the number was free and is reused here. ERR-034 itself still needs redoing from the live-tenant bisection that produced it, and will take the next number when it does.

## 1.8.22

Three install-blocking constructs, and the removal of a lookahead this bundle shipped twice.

- Added ERR-031, ERR-032 and ERR-033. All three block a pack install with an opaque 101704 that names no field and no line, or (ERR-033) never return at all; none was visible offline; all three were isolated by bisection against a live tenant; and each measures at ZERO false positives against a corpus of shipped rules.
- ERR-031 flags an `XDM_CONST` member that does not exist. The trap is that the closed lists look like well-known external enumerations and are not: syslog severity has eight levels and the XDM log-level list has five, six of the eight share a name, so writing the remaining two reads as completing a table rather than inventing a constant. There is no EMERGENCY, no ALERT and no DEBUG -- floor 0 and 1 to CRITICAL and 7 to INFORMATIONAL. Likewise there is no logout verb: a logout is not a login, so leave `xdm.event.operation` unset and let `xdm.event.type` and the vendor token carry it. The check is scoped to families this bundle documents COMPLETELY, established by measuring the reference against the corpus -- `IP_PROTOCOL`, `OPERATION_TYPE` and `IDENTITY_TYPE` are deliberately NOT gated, because there the reference is a subset and flagging would report our own incompleteness as the author's error. The four members proven absent on a live tenant are listed explicitly so they are caught regardless.
- ERR-032 flags a `regextract` with more than one capturing group. The shape is natural -- a Cisco ACL line puts an address and its port adjacent, so capturing both in one pass reads as economical -- and it is also silently pointless, because `arrayindex()` reads one element and the second group was never going to be used. The group counter ignores escaped parentheses, `(?:` groups and parentheses inside a character class, so a pattern whose only parentheses are literals inside a character class counts as one group, not three.
- ERR-033 flags a lookahead or lookbehind. This engine does not support lookaround and does not report that it does not: the query HANGS. Measured back to back on one dataset, the control returned in about ten seconds and the lookahead version was still running twelve minutes later with no result and no error. That is worse than a rejection, because the caller sees a timeout and reads it as a crash in whatever ran the query -- and the stall appears to belong to whatever ran BEFORE it.
- REMOVED the lookahead this bundle shipped. Recipe 15 (1.8.19) used `(?!SLOT\d)` to exclude the card wrapper and the syslog envelope (1.8.17) used `(?![^<]*<\d{1,3}>)` to guard the relay tag. Neither would have run. Recipe 15 loses nothing material: a card wrapper PRECEDES the real token, so the greedy `.*` already skips it, and the only case the lookahead added was a wrapper carrying no inner message, which by definition contains no event. The syslog guard has no replacement -- there is no regex answer on this engine -- so the guidance now says plainly not to derive a process tag from the line on a source that emits tagless records behind a relay, and to record that in the MAPPED header instead of padding it.
- Added the one outlier to the story gate that should keep its tag. Cisco IOS SSH transport failures (`SSH-3-NO_MATCH`, `SSH-4-DH_RANGE_FAIL`) are genuinely authentication events that genuinely cannot fill the authentication story: they are algorithm negotiation failures, so they happen BEFORE any principal exists. The discriminator is not "is a principal present" but "could this event, BY ITS NATURE, ever have had a principal". A negotiation failure never could; a login that merely lost its username to a bad capture always could, and that is the case the gate exists to catch. Stripping the tag from the first would hide a real authentication failure from the story that exists to hold it.

## 1.8.21

CIDS and WPS: two security facilities that do not log the security event.

- Mined CIDS (11 messages) and WPS (57), and both are the facility-name false friend in its sharpest form. CIDS is the external IDS/IPS sensor integration and every one of its eleven documented messages is a failure -- severities 1 and 3 only, no informational member at all, and NO successful-shun record anywhere. WPS is the Wireless Protection System and 52 of its 57 messages are signature-FILE PARSING errors. The enforcement both facilities exist to perform is emitted elsewhere: by the mobility manager (`MM-1-CLIENT_SHUNNED`) and the policy layer (`APF-*` rogue and exclusion records).
- Generalised it in record-classification.md, because one controller now supplies three instances -- SSHPM owns SSH policy and logs no logins, CIDS owns IDS integration and logs no shuns, WPS owns wireless protection and logs mostly file parsing. A facility name tells you which subsystem OWNS a feature; the event is frequently emitted somewhere else. Find an event by reading TEMPLATES, never by reading facility names. The failure mode is quiet and expensive: a rule keyed on the plausible facility lints clean, classifies records, and reports zero detections forever, because the facility it modelled genuinely never emits any.
- Recorded the inverse value. A security facility that logs only its own failures is telling you the control is not working: `CIDS-1-SHUN_LIST_ENTRY_CREATE_FAIL` means a sensor asked for an enforcement and the controller could not apply it, so the client stayed connected. That is a control failure and it is more urgent than most of the detections it sits beside.
- Documented the split alarm. `WPS-4-SIG_ALARM_OFF` carries the detecting AP, the signature, the track mode, the precedence, the hit count, the slot and the channel -- everything except who did it -- and the offending station's MAC arrives in a separate `WPS-4-SIG_ALARM_OFF_CONT` record beginning `...continue`. Model only the first and the result is a detection with a detector and no subject. The continuation carries no signature identity of its own, so correlation is by adjacency. This is the third instance of an event split across records, after the Cisco `**MSG ... CONTINUATION #YY` form and the Nokia NFM-P header-less line, and the check is now stated once: before mapping a record, ask whether the event is CONTAINED in it.
- Noted that `SIG_ALARM_ON` does not appear in the guide at all. The alarm CLEAR is documented and the alarm RAISE is not, so a rule built from the catalogue models the end of a signature match and never the start of one. Confirm the raise form against real data rather than assuming it does not exist.
- Added the CAPWAP join-rejection subset while adjacent (`DISC_MAX_JOIN`, `INVALID_MSG`, `INVALID_PAYLOAD`, `INVALID_PREAMBLE`). A run of malformed CAPWAP from one MAC is a device pretending to be an access point, or a broken one; `INVALID_PREAMBLE` is the only member carrying an address and port rather than a MAC, so it is the only one that can join to a flow.

## 1.8.20

The WLC client-session chapters: APF, MM and PEM.

- Mined the three remaining client chapters (APF 286 messages, MM 75, PEM 62) and recorded the organising fact, which the controller states itself: they are THREE COUPLED STATE MACHINES over ONE session, not three subsystems that mention clients. `PEM-3-BADWLANID2` prints the PEM state, the APF state and the MM state for a single mobile in one record. A rule modelling one of the three sees a third of the session.
- There is no `AuditSessionID` on the controller, unlike IOS-XE. The STATION MAC is the only key that joins the three, so it must be mapped on every record carrying it, including the many where it is the only identity present.
- Only three records bind an account to a MAC and an address: `PEM-6-GUESTIN`, `PEM-6-GUESTOUT` and `APF-6-GUEST_ASSIGNED_IP`. Everything else on the client path is MAC-only, so these are what make a wireless session attributable to a person. GUESTIN and GUESTOUT are also the only matched login/logout pair the controller emits, and therefore the only pair that yields a session duration.
- Two cautions on that pair. The capitalisation differs between facilities (`Guest user` in PEM, `Guest User` in APF) and so do the delimiters -- PEM writes the MAC bare while APF brackets all three values -- so two records describing the same binding in the same product cannot share a capture. And `MM-1-EXPORT_FOREIGN_DOWN` states it is cleaning up client entries, so one record ends many sessions with no per-client GUESTOUT; a duration analysis assuming a matched pair reports every session on a failed controller as open forever.
- Recorded the records that are a security finding rather than an error. `MM-1-CLIENT_SHUNNED` is an IDS-driven enforcement carrying the MAC, the triggering address and the cause in one line. `APF-3-APF_WIRED_GUEST_EXCLUDED_CLIENT` is an excluded client STILL SENDING -- the exclusion being tested is worth more than the exclusion. `PEM-1-SETNAME` is a concurrent-session rejection, better read as possible credential sharing than as a failure. `APF-1-CHANGE_ORPHAN_PKT_IP` carries the old AND new address, and the pair is the finding. `MM-6-MEMBER_ADDED` extends the trust boundary, since a mobility member is a peer controller trusted to receive client state including PMK cache material.
- A mobility member MAC is a peer CONTROLLER, not a client, and a test pins that distinction: mapping it as a station identity would invent a session that never existed.
- PEM is the weakest chapter documented so far -- roughly twenty of its 62 entries have a bare `[chars]` as the entire template and one is named `PEM-2-XXX` -- and one APF entry leaked its own source macro (`Msgdef (APPLY_OVERRIDE_FAILED, APF, LOG_ERR, ...)`). Those templates must come from real samples.

## 1.8.19

Cisco, mined from the vendor's own message guides: IOS 15.0SY, IOS-XE 17.13.x, and WLC 8.0.

- Corrected the message token. Cisco documents it as `%FACILITY-SUBFACILITY-SEVERITY-MNEMONIC`, and the SUBFACILITY -- optional, one OR two extra hyphenated codes on a distributed system -- was absent from every statement of the format in this bundle. The consequence is not a mis-parse: a three-part pattern does not match `%DIAG-SP-STDBY-6-RUN_MINIMUM` at all, so every Catalyst 6500 / 7600 distributed-system message lands on the catch-all and is never classified.
- Added the card-prefix trap, which is the dangerous half. A card-prefixed line wraps a SECOND complete token (`%VIP-3-MSG:SLOT5 %LINK-3-UPDOWN: ...`), the wrapper looks exactly like a real token, and a left-anchored pattern reports `VIP-3-MSG` as the event -- populated, non-empty, not the sentinel, and not an event at all. Cisco's guide notes the prepended portion is not shown in the message listings, so an author working from the catalogue never learns the form exists. Also added the `**MSG XXXXX TRUNCATED**` / `**MSG XXXXX CONTINUATION #YY` split-message markers and the older `%Log packet overrun` form; a continuation part carries no token and takes the catch-all.
- Added extraction Recipe 15 with a pattern verified against all of it. It prefers the LAST token on the line, so a card wrapper or a relay prefix is skipped, and excludes the wrapper by its own signature -- the wrapper's colon is always followed by `SLOT<n>`. A wrapper with no inner message yields null rather than the wrapper, which is what makes the exclusion worth having.
- Mapped the authentication families. Administrative login is `SEC_LOGIN-*`, whose WEB variants carry no `localport` -- that absence is the CLI-versus-web-UI discriminator. `LOGIN-3-TOOMANY_AUTHFAILS` and `SEC_LOGIN-1-QUIET_MODE_ON` are the brute-force pair, the latter naming the ACL that admitted the attempt. `SYS-5-PRIV_*` is privilege escalation, not login. For port-based access the FACILITY is the METHOD and the mnemonic is the outcome, so `DOT1X` and `MAB` report authentication while `AUTHMGR` reports authorization of the same session -- collapsing them loses the case where one succeeds and the other fails. `AuditSessionID` is the only key joining a session start, its policy application and its stop.
- Mapped the network families, where the mnemonic SUFFIX declares which fields exist. `SEC-6-IPACCESSLOGS` has a source and no destination, so a rule assuming the full tuple pads one that was never there, and `SEC-6-IPACCESSLOGRL` is not a flow at all -- it reports that ACL logging dropped records, which is a visibility gap and a monitoring alarm. The same six events also arrive as `FMANFP-6-IPACCESSLOG*` from the IOS-XE data plane, so a rule handling only `SEC-6-*` loses the hardware-switched majority. `FW-6-SESS_AUDIT_TRAIL` is the only firewall record carrying bytes in both directions.
- Mapped the command corpus, which most estates model only through TACACS+ accounting. The device emits it locally: `PARSER-5-CFGLOG_LOGGEDCMD` is the local equivalent, `SYS-5-CONFIG_I` names who and from where while bare `SYS-5-CONFIG` does not, and `PARSER-5-HIDDEN` / `PARSER-5-INTERNAL` record use of undocumented commands. `SYS-5-LOGGING_STOP` and `SYS-6-LOGGINGHOST_STARTSTOP` are anti-forensic signals -- the record announcing a blind spot is the only evidence the blind spot exists.
- Recorded two false friends. On WLC the mnemonic states the population, so `AAA_AUTH_ADMIN_USER` and `AAA_AUTH_NETWORK_USER` are an operator and a wireless client and must not be merged; and both put the OUTCOME in the middle of the prose with the username second, so "capture the first variable" returns the outcome and calls it an account. Separately `SSHPM` -- 237 of 302 messages in its chapter -- is the SSH POLICY manager (IPsec, certificates, L2TP) and not one of its messages is a user login. That is the facility-name version of the keyword false friend: the name of the producing subsystem is no more a classifier than the message prose.
- Noted that the guides' own placeholders (`[chars]`, `[dec]`, `[enet]`, `[node]`, and printf tokens in the same catalogue) never appear in an emitted message, and that the placeholder syntax collides with the message's literal brackets -- `[localport: [node]` reads as unbalanced only because the placeholder swallowed the closing bracket. Infer bracket structure from a real record, never from a template. Several IOS-XE entries carry a build artefact (`polaris-smd`, `INVALID`) instead of a template, and four WLC DOT1X entries have their Explanation in the message slot, so the guide is not complete.
- The facility lists are deliberately not reproduced here -- 2,019 in IOS-XE alone -- and the vendor's own source URLs are cited instead, so the catalogue stays where it is maintained.

## 1.8.18

A management plane, where the work is mostly deciding what NOT to claim.

- Added worked example 16, Nokia NFM-P (NSP): a Java application log carried over syslog, where the application writes its OWN header inside the syslog message. It is the first walkthrough of a management-plane source and the first whose defining feature is an absence -- there is no human authentication anywhere in it, so the correct rule claims no authentication story at all.
- Added extraction Recipe 14 for the general shape, since an application logging through syslog with its own formatter is not Nokia-specific. Two-stage parse (envelope, then application header), each inner field captured on its real delimiter, and `*` rather than `+` so a legitimately empty field does not fail the whole header and silently drop every field the pattern was extracting.
- Recorded the keyword false friend in record-classification.md, which is the finding worth more than the example. On this source every occurrence of the phrase `logged in` is `EXCEPTION logged in java.net.ConnectException` -- logged as in written to a log -- and there are thousands of them. A keyword-built authentication rule would tag every connection timeout as a login and pass every mechanical check while doing it. The same phrase on the same vendor's network element IS a genuine login, so the contrast is available inside this bundle: extraction-recipes Recipe 7 uses an SR OS line ending `logged in` that carries `SECURITY-MINOR-ssh_user_login-2009`. The structured token says what a record is; the prose never does, in either direction.
- Corrected the 1.8.13 claim that a delimiter-closed capture is safe. It is safe against whitespace OUTSIDE the delimiter and not against whitespace the vendor writes INSIDE it: `management IP Address [198.51.100.28 ]` defeats `\[([^\]]+)\]`, and WARN-054 is verified silent on it because the capture does not run to end-of-line. Where the value will be compared, bound the capture on the content it must contain rather than trusting the delimiter. No new check: extending WARN-054 to negated-class delimiter captures was measured against the reference corpus and would fire on 334 of 5,494 patterns, that idiom being the most common correct extraction there.
- The walkthrough also pins two traps that produce a uniformly wrong mapping rather than a visible failure. `divide()` returns a float, so a priority severity needs `to_integer(divide(...))` before the quotient is multiplied back -- without it every record decodes as severity 0 and every log level comes out ERROR while looking fully populated. And an empty string is not a value: an empty class field survives `coalesce` and must be nulled explicitly for the catch-all to apply.
- Completed the worked-examples index, which had drifted badly: it described five walkthroughs, listed eight, and the directory held fifteen. It now lists all sixteen.

## 1.8.17

Greedy is not the same as last, and a block splitter that lost every dataset name after the first.

- Recorded that a greedy `^.*` prefix is NECESSARY but NOT SUFFICIENT for relay-prepended syslog. Greedy makes the engine PREFER the last place the pattern can match, which on a relayed line is the origin's copy -- but only while the origin satisfies the whole pattern. Where it does not, the engine backtracks rather than giving up, and the relay's copy has the same shape by construction, so the relay wins and the field silently reports the relay's value. This makes greedy alone wrong for any field that can be ABSENT from the origin record, of which the process tag is the common case, because a tagless record is ordinary.
- The fix is to assert what must NOT follow the capture rather than to make the anchor more specific: `\[\d+\]:(?![^<]*<\d{1,3}>)`. Re-anchoring on a fuller RFC 3164 header is the intuitive next move and is worse -- the relay's own header matches that shape exactly as well as the origin's, so backtracking still reaches it, and it additionally breaks on a relayed line whose origin priority was stripped, where the looser form had succeeded.
- Corrected a false claim in the same reference. The "when the priority is stripped" section said the Stage 0 host captures return null. That holds on a DIRECT line; on a RELAYED line the relay supplies a priority of its own, the origin no longer has one to be preferred, and the captures silently become the RELAY's host and priority. That arrival form is the one Stage 0 as written does not survive, and it is now stated rather than implied otherwise.
- Fixed a block-splitting defect in both `lint_rule.py` and `verify_rule.py`. The block start was `^\s*\[MODEL:`, and `\s*` also matches the preceding newline, so a block with a blank line in front -- the normal way to format a multi-block rule -- began on that blank line. The dataset name was then parsed from an empty string and came back null, so every block after the first lost its name: `--dataset` could not select it, and the linter labelled its findings with no dataset at all. Anchoring on horizontal whitespace only (`^[ \t]*\[MODEL:`) fixes both tools, and a commented-out `[MODEL: ...]` line in a MAPPED header is still correctly ignored.
- `SKILL.md` now names the `prepend_check` key of the verifier's JSON result, so a caller looking for `differences` or `mismatches` does not read an empty list as a pass.

## 1.8.16

Housekeeping before a push: a list that was maintained in two places, and had drifted in one of them.

- `SKILL.md` carried a hand-written enumeration of the linter's check codes. It was the longest single line in the always-loaded body at 286 words, and it had fallen behind: 26 codes listed against 43 defined, missing thirteen shipped checks including WARN-051. A list restated by hand in a second place will drift, so the fix removes the duplication rather than re-syncing it once.
- `scripts/lint_rule.py` gains `--list-codes`, which parses the check table out of the module docstring and prints it, grouped by family, in text or JSON. The docstring was already where every check documented itself, so it becomes the single registry and nothing new has to be kept in step. `--format` and the existing linting behaviour are unchanged; `rule_file` is now optional so the flag can run alone.
- `SKILL.md` now describes the three families of check in prose and points at `--list-codes` for the current list, keeping the inline code mentions that sit inside individual hard rules, where naming the check is the point. The always-loaded body drops from 6,281 to 6,144 words.
- Added a drift guard in `tests/test_doc_consistency.py`: every check code named in `SKILL.md` must exist in the linter registry, and no single line may name more than six, which is what an enumeration looks like. Two families are allow-listed for opposite reasons -- ERR-001 / 002 / 003 / 005 are parser-conformance codes cited in the Scope section to say parsing rules are out of scope, and INFO-006 is named precisely to record that it is deliberately not emitted, so its absence from the registry is the documented state rather than drift.

## 1.8.15

An advisory that assumed two fields described the same thing.

- Fixed WARN-038, which fired whenever a hostname and an address were both set on a side with no `ipv4_addresses` companion. The implicit premise is that the two name the SAME host, and the check never tested it. On a flow-bearing record the premise is routinely false: the hostname is the device that EMITTED the log and the address is a flow endpoint, so satisfying the advisory asserts that a firewall's own host record carries whatever address the traffic happened to be going to. That value is populated, non-empty and not the sentinel, so it passes every count-based check while every host-based correlation join silently uses it.
- This is the fourth failure mode -- a plausible but WRONG value -- arriving through a linter recommendation, which is the most dangerous route to it, because the author who introduces it is being conscientious. The finding is now info-severity and phrased as a question rather than an instruction: it states the condition under which it applies and says plainly that where the two fields name different entities the advisory does not apply and the array must not be added.
- Two cases where the premise is provably false are suppressed outright. An address expression that can only ever yield the empty string -- a bare `""` or an `if()` whose every value branch is `""` -- would produce `arraycreate("")`, so the check would be asking an author to convert a correct semantically-empty pad into a populated but meaningless value. And a hostname that also names the observer is the emitting device by construction, so on a record carrying a flow it cannot be the flow endpoint.
- Added the general rule to pitfall-traps.md, since it is not specific to this check. Every companion-field and mandatory-set check reasons about which FIELDS are present and none can reason about which ENTITY each field describes -- and `xdm.target.*` is not one object per record. Before satisfying any companion-field advisory, name the entity each field belongs to and confirm they are the same one; where they are not, record the false premise in the rule header rather than leaving a bare advisory for the next reader to fix confidently. The asymmetry decides it: declining leaves a visible gap, satisfying wrongly leaves no trace.

## 1.8.14

Two checks that were asking for the wrong thing.

- Fixed an INFO-013 false positive on a gate temp. The check counted the XDM categories a temp was "mapped across" by scanning the whole right-hand side, so it followed the temp into the CONDITION argument of an `if()` as well as into the value positions. A boolean gate holds `"y"` or null, is never assigned to any XDM field, and only decides WHETHER a family is padded -- and conditionally padding several families from one gate is the prescribed idiom for claiming a story only where its mandatory set can be populated. The check now counts a temp only where its VALUE reaches a field, so a gate conditioning many families is silent while the same temp used in a value position across three families still fires. The exemption is positional rather than name-based, and the trailing default branch of an `if()` counts as a value.
- Narrowed the network mandatory set from 20 fields to 17, moving `xdm.network.http.http_header.header`, `xdm.network.http.http_header.value` and `xdm.network.http.url_category` into a separate set that is mandatory only where the event CARRIES an HTTP layer -- a proxy, web gateway, WAF, CASB or DNS-over-HTTPS record. The set is self-declared and all-or-nothing: a rule claims an HTTP layer by mapping some other `xdm.network.http.*` field, mapping a URL, or naming HTTP among its protocol layers, and having claimed one it must complete the set. WARN-043 applies the same test.
- The reason for the narrowing is that the previous requirement could not be satisfied honestly by a router. Padding a header name, a header value and a URL category onto an SSH login, an SNMP failure or a control-plane record asserts a protocol the source never saw. That is the semantically-empty pad the placeholder policy exists to prevent rather than an instance of it: a placeholder stands in for a value the event HAS but the log did not carry, and an SSH login has no URL category at all. A requirement no honest rule can meet is worse than no requirement, because a permanently unsatisfiable advisory trains authors to mute the checker that raises it, and a muted checker protects nothing -- including in the cases where it was right.
- Corrected the two places the bundle itself demonstrated the bad practice: the network-mapping worked shape (a firewall flow with no HTTP layer) and the FortiGate SSL-VPN login in worked example 07 both padded the three leaves. The two FortiGate webfilter blocks keep theirs, because a URL category is genuinely part of those records.
- Value conformance still covers the HTTP leaves. They are conditionally required, but a leaf that IS mapped must hold a legal value.

## 1.8.13

A capture that ends where the line ends, and a regex result that is wrong but clean.

- Stated that a capture must terminate on CONTENT, not on the end of the line, wherever the extracted value will be COMPARED rather than merely displayed. A capture running to end-of-line inherits whatever the device put there, and a trailing space after a CLI command is common, so `(.+)` keeps it. The resulting field is populated, non-empty and not the sentinel; it reads correctly in every sample and in a `comp count() by`, and differs from the same value written without the space under exact comparison alone. A filter for the command therefore returns zero rows rather than an error, which means a correlation keyed on a specific command is structurally incapable of matching and fails as an empty result set that nobody investigates. The fix needs no trim function: `(.*\S)` is greedy up to a required final non-space, so it takes the whole value and drops the trailing whitespace. `xdm.target.process.command_line` and `xdm.event.original_event_type` are called out as the fields where this bites hardest, both being natural correlation keys; a free-text description legitimately wants the tail.
- Corrected two shipped rules that had the defect: the SR OS command capture in extraction-recipes Recipe 7 and the sudo `COMMAND=` capture in worked example 11. The Cisco WSA envelope strip was left greedy deliberately -- its result is re-parsed rather than compared, so a trailing space there is inert, and the rule is stated in terms of where it matters rather than applied blanket.
- Added lint WARN-054 for a comparison-key field fed by an end-of-line capture, following the temp variable through a bare rename to the pattern that produced it and reporting once per fragile capture rather than once per field it feeds. The check is scoped to compared fields by design: flagging every greedy capture would be noise, and a group already closed by a delimiter (`command '(.+)'`) cannot pick up whitespace outside the delimiter and stays silent. Advisory, because a source may be known never to emit trailing whitespace.
- Recorded that the loud escaping failure is the lucky one. A double-escaped metacharacter returns HTTP 500 and announces itself, but a double-escaped character CLASS silently asks a different question -- `\\s` is a literal backslash followed by the letter s, so it matches nothing and returns a clean zero. A clean zero is indistinguishable from a true negative, so it reads as "the condition does not occur here" and closes the investigation. A zero result from a pattern that has not been read is not evidence of absence; print the pattern as the platform receives it and read it, particularly when a script builds the query and its own string escaping runs first.
- `verify_rule.py --coverage` now names the likely cause when a mapped field is populated on no record, pointing at the pattern that feeds it rather than leaving the reading as a bare statistic. The tool cannot distinguish a sample set that lacks the event from a pattern that was never capable of matching, and says so.

## 1.8.12

Two rules about identity values, which pull in opposite directions and are easy to conflate.

- Stated that an identity field records what was PRESENTED, not what is valid. A rule must not sanitise, normalise, trim or reject an odd identity at model time, and must never substitute the catch-all for an unparseable one. A login attempt whose account is a template-injection payload is a probe typed at the authentication prompt, and it is detectable only because the rule preserved it verbatim; dropping values that fail a shape test, stripping metacharacters or declining to map the field would each have destroyed the evidence.
- Gave the distinction that resolves this against the gating rules elsewhere in the same file: SHAPE decides whether to read the SOURCE, and must never decide whether to keep the VALUE. Reading a field that is not an identity into an identity field is a defect, gated by where the authenticator recorded the principal; reading the identity field whose value happens to be hostile is correct.
- Stated the consequence rather than leaving it implicit: a faithfully modelled identity field can carry arbitrary attacker-controlled text into every downstream consumer. That is the right trade against silently discarding attack evidence, but it is a trade, and it matters most where a pack ships publicly.
- Added the rule that a check over identity values must define what a field can NEVER contain, never what a valid value looks like. The first is closed and universal; the second is estate-specific and cannot survive another customer's naming convention. The worked failure is a character allowlist of `[A-Za-z0-9._@\-]`, which flags every Active Directory machine account because a computer account legitimately ends in a dollar sign -- and which presents as a tuning problem rather than a design error, so the likely repair is adding exclusions instead of correcting the premise. Never match a bare metacharacter where the pattern of concern requires a PAIR, because the bare form is where the legitimate collisions live.
- Reinforced in Recipe 7 that its account test must stay a test of shape only, with a regression test pinning that a machine account ending in a dollar sign survives it.
- Documented that a double-escaped metacharacter is rejected by the API with a 500 that reads as an unsupported construct rather than a quoting error, and that a failing compound pattern should be tested one token at a time.

## 1.8.11

A field can satisfy every check the skill prescribes and still be useless. The UPN synthesis idiom was already documented in three places, and the padding policy sat between them and won, so an author reached "pad with empty" without ever passing "derive".

- Made the ordering structural in `authentication-mapping.md`: an unmapped mandatory field has THREE treatments, and padding is the last of them. Map the value; failing that DERIVE it from a field the record does carry; only then pad, and only where the placeholder asserts nothing. The question an author naturally asks is whether the source contains the value, when the question that matters is whether the value can be CONSTRUCTED from what the source does contain.
- Named `xdm.source.user.upn` as the canonical derivation. A device carrying an account and no domain can always produce a UPN, and `<account>@localhost` is not an invented fact -- it states the account is local to the device, which is true for a router or appliance login. An empty UPN is correct only when the record carries no account either, in which case the authentication story should not be claimed at all.
- Recorded why the failure is quiet: an empty-string UPN is not null, not missing, and populated on every record, so a null check, WARN-042 and a population ratio all pass while the account sits in the record and no operator pivoting on a UPN can find it.
- `verify_rule.py --coverage` now reports a field that is populated on every record and empty on every record as a DEFECT rather than a statistic, and points at derivation as the likely fix. The all-sentinel case is reported the same way.
- Recipe 7 now DERIVES the UPN rather than leaving it to the padding policy, and validates the account SHAPE before using the bracketed subject. The command events also fire when a script drives the CLI, and the subject then names the mechanism, so an account is required to be a single token. It matters that this is a shape test and not an allowlist: the same field carries a login attempt with an injection payload as the account, which is a single token, is real security data, and must stay visible.
- Strengthened the recipe drift test to compare the whole rule body against the reference rather than only the dataset header. The body had drifted twice while the header matched, so the tests passed against their own stale copy while the shipped recipe was wrong.

## 1.8.10

Three tooling defects with one root cause: the linter and the verifier assumed a rule file holds ONE `[MODEL: ...]` block. A pack routinely ships several, one per dataset, so multi-block is the normal shape rather than an edge case. Every check reasons about a single rule, so analysing the concatenation was wrong in both directions.

- ERR-019 was SUPPRESSED by a second block, a false negative on an error-severity check. A temp unused in its own block looked used because a later block defined the same name, so a multi-block file could carry a defect the platform rejects and still lint at zero errors. Both blocks are now checked independently and each reports its own finding.
- The duplicate-tags warning fired on multi-block files, a false positive that advised merging assignments which must stay separate: two blocks each assigning their own tags exactly once is correct and necessary. The check now counts assignments within a block.
- `verify_rule.py` could not parse a multi-block file at all, failing to tokenise at the second block's terminator. That mattered because the prepend check is mandatory for a syslog rule, and a pack modelling several datasets could not run it on the file it ships. The verifier now evaluates each block on its own and reports a labelled section per dataset, with `--dataset <name>` to select one. `--coverage` and `--expect` follow the same path.
- Lint findings from a multi-block file now carry the dataset they belong to, and line numbers stay relative to the whole file, so a finding in the third block is locatable.
- Split the duplicate-tags hazard out of WARN-042 and WARN-043 into WARN-053. It is a tag-shape defect rather than a member of either story's mandatory set, and sharing an id with the mandatory-set checks made the two impossible to filter or suppress independently and made a count of findings under that id meaningless.

Five documentation points from the same source:

- Documented that `xdm.observer.*` has NO address field, so the natural mapping of a sending device's address is rejected by ERR-020, together with the `xdm.target.ipv4` workaround and the conflation it accepts.
- Documented that the syslog HOSTNAME slot frequently holds an address rather than a name, which is correct in `xdm.observer.name` but unreachable by address-based correlation, with an anchored shape test that maps the address only when the value is one.
- Resolved the tension between the padding advice and the rule against inventing values: pad only where the placeholder is semantically empty, such as a zero port or an empty address, and leave a field unset where the pad would assert something. `xdm.network.ip_protocol` is the counter-example, since any protocol name is a factual claim, so leave it unset and accept the advisory.
- Added the following-delimiter capture idiom for a value that is optional in prose. Requiring the token that must FOLLOW the value makes the capture structurally incapable of the wrong answer, and is more portable than a negative lookahead.
- Added the test for the partial story case, which the hard rule did not cover: not whether the record has a field from the story, but whether it can ANSWER the questions the story exists to answer. A record with a peer address but no port, protocol, direction or volume is not a flow, and tagging it makes the story bigger and less true at once.

## 1.8.9

Corrects two defects in extraction Recipe 7. The first produced a wrong principal on an entire event family while passing every check the skill prescribes.

- Recipe 7 captured the principal with a bare `\bUser (\S+)`. Some applications name the account in the message body; others write a bare `User from <ip>` and carry the account only in the bracketed subject, so on that second shape the recipe captured the literal string `from` as the username. That is the fourth failure state: not null, not empty, not the catch-all, lints clean, not case-qualified, and invisible to every count-based check -- while a failed-logins-by-user correlation groups the whole family under one fictional account and hides a real credential attack beneath it. The recipe now guards the literal explicitly and prefers the bracketed subject on user-authentication events, gated to those events because the subject is a general-purpose field that elsewhere holds equipment names, ports, addresses and empty brackets.
- Recipe 7 anchored the event token on the literal router instance `Base `, which silently drops every event inside a named VPRN -- the routing instances carrying customer-VPN activity, not a random subset. The token is now anchored on the SEVERITY, a closed documented vendor enum and therefore a legitimate literal under the WARN-049 carve-out, and the router instance is captured as a field rather than consumed as an anchor.
- The recipe now maps the full token. The event name and the event id are each ambiguous alone: the id collides across applications and so does the name, so a correlation keyed on the id matches unrelated events. `xdm.event.original_event_type` takes the application and event name as a pair, and the id goes to `xdm.event.id`.
- Added the warning that the application token must never drive classification. On this vendor the security application's largest members are a AAA server status change and a routing-protocol digest mismatch, neither of which has a principal; classifying on the application would tag device-status and routing records as user authentication. The digest-mismatch event is called out specifically because its name contains a word a keyword classifier would grab.
- Added routing for command-I/O events to the process family, matching the existing treatment of AAA command accounting: the command to `xdm.target.process.command_line` with `OPERATION_TYPE_AUDIT`, no outcome and no authentication tag.
- Noted that the third syslog token is the TAG rather than the device name, and varies, so a rule that reads it as the hostname gets a constant on a large share of records.
- Added a four-line fixture covering both principal shapes, a record with no principal and a command-I/O record, plus three tests. One asserts directly that the username is never the literal `from`, which would have caught the defect outright.

## 1.8.8

Adds a platform behaviour that has to be a hard rule rather than a gotcha, because the natural way to write the affected capture is the wrong way.

- Documented that XQL matches case-insensitively everywhere -- string comparison, `contains`, `~=` and `regextract` alike -- and stated the consequences. An uppercase character class does NOT restrict a capture: `[A-Z]` also matches lowercase text. `(?i)` is redundant, harmless as a statement of intent but changing nothing, and no rule may depend on case-sensitivity because it cannot be requested. `uppercase(x) = x` is always true, so no query can test for case either; auditing a field for case means reading its distinct values outside the query.
- Added the hard rule that follows: case can never qualify a capture, structure must. An uppercase class is the obvious way to express "this token is a vendor tag, not prose", and it silently does not work -- the capture takes whatever token occupies the position, such as a function name from microcode output. Anchor on structure that identifies the token (the `%` sigil and severity digit, a key name, a quote). Where the position genuinely is free text, enumerate the documented vendor tags in an alternation; those are not the sample-derived literals WARN-049 forbids, being the same class of value as `UI_LOGIN_EVENT`.
- Named the fourth failure state for a mapped field: populated with a plausible but WRONG value. It passes the null, empty and sentinel checks together, so no count reveals it, and it is what a mis-qualified capture produces. Catching it means reading the distinct values rather than counting them.
- Added lint WARN-052, which flags a capture group qualified by an uppercase class alone -- reached through whitespace and positional wildcards with no literal anchor. A group introduced by a literal word, sigil or key is structurally anchored and stays silent, as is an enumerated alternation of vendor tags. Advisory.
- Replaced an uppercase class with `[\w\-]` in the `extraction-patterns.md` mnemonic example, which had implied that the class was doing the qualifying when the `%` and the trailing space were.

## 1.8.7

- Added lint WARN-051: an account captured from qualifier-bearing prose with no guard against the qualifier itself being captured. An unquoted group directly after `for` or `user` returns `invalid` or `Masked` on a redacted line, and a correlation keyed on that collapses unrelated attempts from different hosts onto one fictional identity. A quote-delimited capture and a `key=` capture are both bounded and are not flagged, and a rule that guards the value anywhere is silent. Advisory rather than blocking, because the absence of a guard is inferred and a source may be known never to emit a qualifier. The check follows a bare rename stage to the capture that produced the value.
- A companion check for an `xdm.event.operation` chain terminating on a broad subsystem flag was designed and deliberately NOT shipped. The detectable signal is the terminal branch's VALUE, but the defect is in its CONDITION, and the two come apart: a chain that ends on a specific condition and assigns the generic verb correctly is indistinguishable from one that sweeps a subsystem. Separating them needs semantics the linter cannot see, so this stays documented guidance in `record-classification.md` rather than becoming a check that fires on correct rules.

## 1.8.6

Two of these describe defects that a clean lint AND a clean population audit both report as healthy.

- The post-deploy audit now counts THREE states per field, not two: a real value, the empty string, and the catch-all sentinel. A field whose extraction failed and fell back to `GOCORTEX_UNMODELLED` is non-null, non-empty and reports full population while carrying no information, so it passes every check the skill previously prescribed. `scripts/verify_rule.py --coverage` counts sentinel values separately and flags a field that is predominantly or entirely sentinel.
- Added the rule that a body capture must not anchor on a structural character that is optional. Anchoring MSG on the close of the RFC 5424 structured-data element (`"\]\s+(.+)$"`) returns null on every record whose SD is nil, because there is no bracket in the line at all; the field then falls back to its default, which is how the sentinel case above arises.
- Added a field-set diff step for a rule that REPLACES an existing one. Correlations and dashboards bind to fields, not to datasets, so a rewrite that stops emitting a field some content reads makes that content structurally incapable of firing rather than merely short of data -- and nothing detects it, because the rule lints clean, the dataset name is unchanged and row parity is perfect. The step enumerates the old rule's `xdm.*` assignments and set-subtracts the new one's.
- Made the RFC 5424 envelope captures prepend-safe. They were `^`-anchored on the reasoning that a compliant 5424 relay records itself in structured data rather than prepending a header, which is true of a compliant relay and not true of a BSD relay in a mixed estate; a prepended header then shifted every field and the capture read the relay's values. The captures now anchor on the `<PRI>VERSION ISO-8601` sequence, which is unambiguous, occurs once, and is correct for both arrival forms.
- Added the RFC 5424 field-offset table. The header fields are bare tokens, so extracting one while believing it is another produces plausible output -- APP-NAME mistaken for MSGID yields daemon names, which is why the error survives review.
- Documented the NILVALUE `-` as first-class rather than an edge case. It is permitted in any 5424 header field and vendors use it heavily; a record with APP-NAME, PROCID, MSGID and SD all nil is the standard repeated-message marker. Every header field must be tested for the dash explicitly, not merely for null, since a dash is non-null and passes every population check. Includes the nil-MSGID fallback chain and the failure it replaces, where a naive fallback produced one meaningless identity for every nil-MSGID record and put a dash in the process name.
- Added stratified sampling to workflow step 1. A `limit N` pull from a live dataset is not a sample: it returns whichever records the engine reaches first, routinely an unrepresentative minority, and a rule authored from it can look perfect on row count while modelling the wrong shape. Count by the discriminator first, then take a few records per group.
- Documented that envelope coverage and payload-structure coverage are separate figures. A feed can be almost entirely one envelope standard while only around half carries a structured payload, and the two drive different parts of the rule: the envelope drives extraction, the payload structure drives classification.
- Documented that there is no negated regex operator. `not ~=` is rejected by the server; negate the comparison as `not (<expr> ~= "...")`.
- Added a caution that a `set` verb is not by itself a configuration change. On Junos, `set cli screen-width` and `set cli screen-length` are session terminal preferences that change nothing on the device, and a feed can contain many of them and no `commit` at all. Classify on the configuration hierarchy or the commit, never on the bare verb.

## 1.8.5

Makes the both-arrival-forms requirement for syslog enforceable rather than advisory. A syslog source reaches Cortex direct off the device and behind one or more relays that prepend their own header, and one rule must model both, always.

- Promoted the prepend-fragile check from advisory WARN-047 to blocking ERR-030. A positional or `^`-anchored body capture in a syslog rule now fails lint with a non-zero exit instead of emitting a warning that could be passed over. Prepend-fragile extraction is common enough in real syslog rules that an advisory was not carrying the weight the requirement needs.
- Fixed a false positive that had to be cleared before the check could block: `^\<`, the escaped form of the envelope anchor and a common way to write it in XQL, was not recognised as a sanctioned envelope capture, so a correctly written envelope was reported as fragile. Only the unescaped `^<` was exempt.
- Added `--prepend-check` to `scripts/verify_rule.py`, and made it a required workflow step for every syslog rule. It evaluates each record twice, as supplied and with a relay header prepended, and exits 1 naming every field whose value differs, with both values shown. This is the mechanical proof of the requirement: static lint cannot establish it, because a pattern can look like a sanctioned envelope capture and still be position-dependent. The typical finding is an observer name that resolves to the origin host directly and to the relay's host behind a relay.
- Restated the requirement at the top of `references/syslog-envelope.md` and in the SKILL.md hard rules: both forms, one rule, never two rules and never only the observed form, with the two mechanisms that achieve it and the command that proves it.

## 1.8.4

Addresses a class of defect the linter cannot see: a rule can map every mandatory field, lint completely clean, and still be wrong about what the record IS.

- Added the story-claim discipline, now a hard rule. A story tag is a promise that the story's mandatory fields mean something on that record, and downstream content queries them as though populated, so tagging a record into a story it cannot fill pollutes the story. Before tagging AUTHENTICATION confirm the record can supply an actor; before tagging NETWORK confirm it can supply a peer. Records from one subsystem differ: an interface transition never carries a peer, while an SSH transport record does when the line names a client. When a record cannot fill a story it takes an honest event type and description instead.
- Extended the facility guidance from "never the operation verb" to "never gate `xdm.event.type`, `xdm.event.tags` or any mandatory story field". A single branch keying the event type on an SSH facility sweeps terminal-window errors, handshake errors, socket closes and AAA reachability changes into the authentication story.
- An `xdm.event.operation` chain must not end on a broad subsystem flag. The skill already forbade blind-defaulting to `AUTH_LOGIN`; the same applies to the generic `OPERATION_TYPE_AUTHENTICATION`. If nothing specific matches, leave the verb unset.
- The post-deploy population audit now includes a RATIO test, not only a zero test. Padding fills the mandatory set, so no field reads as 0-of-n even when most records do not belong in the story. Comparing the records claiming a story against the records carrying its defining entity exposes the gap; a large one means the classification is too broad, and the fix is upstream in `xdm.event.type` rather than another regex.
- Added a discriminator preference order: a numeric vendor event code first, then the mnemonic, then the facility as a fallback identity only, and never the message text. Matching English prose silently misses variants, because one product can phrase the same outcome several ways.
- Added Recipe 13 for an identity carried in vendor prose rather than a structured field, covering relayed sshd and PAM phrasing and quoted vendor prose that states account, address and terminal line together. Failure records resolving to many accounts from few addresses are a spraying signature that a rule which never reads the body discards entirely.
- Added a guard against redaction and qualifier tokens in a prose capture. Taking the first word after "for" in a masked sshd line yields `invalid` or `Masked`, and a correlation keyed on that collapses unrelated attempts from different hosts onto one fictional user. A null actor is the truth; a plausible fictional one is a correlation defect.
- Stated the logout convention so it is not re-decided per rule: a logout takes `OUTCOME_SUCCESS` and NO operation, because `OPERATION_TYPE` has no logout member. Asserting `AUTH_LOGIN` on a logout inflates every login count that filters on the verb.
- Documented that some products log one login twice under two event codes, from the operating-system and application layers. Both records are genuine; the consequence is that any login count doubles unless it deduplicates, and a double-logging source should be called out in the MAPPED header NOTES.

## 1.8.3

- Fixed `_raw_log` binding in `scripts/verify_rule.py`. A record carrying an explicit `_raw_log` column had that value silently overwritten with the record's JSON text, so a syslog sample handed over in its most natural form, `{"_raw_log": "<190>Jul 29 ..."}`, was verified against `{"_raw_log": "<190>Jul 29 ..."}` rather than the log line itself. The failure was plausible rather than loud: `^`-anchored patterns stopped matching and trailing captures picked up JSON syntax, which skewed field population without any error. An explicit column now wins; only a record without one has `_raw_log` synthesised, which preserves the Pattern A behaviour for a JSON-bodied dataset.
- Added `--coverage` to `scripts/verify_rule.py`. It reports, per `xdm.*` field, how many records populated it and how many of those values were the empty string, and flags any field that is entirely or predominantly empty. This is the signature of a capture that matches every record and captures nothing, which no match count reveals. It also makes sample representativeness visible, so a low population reads as a property of the sample rather than a broken mapping.
- WARN-046 no longer repeats per pipeline. A MODEL block holding several `;`-terminated pipelines, each selecting the record kind it maps, routes records rather than dropping them, so the question is whether the rule as a whole ends with a catch-all. The check now reports once for such a rule instead of once per pipeline; a thirty-pipeline rule produced thirty copies of one finding. Single-pipeline behaviour is unchanged.

## 1.8.2

- Recipe 1 could fail SILENTLY on a doubly-quoted payload. A forwarding chain that CSV-escapes the line turns `user="x"` into `user=""x""`, and the delimiter-anchored `"([^"]*)"` form then matches the zero-length gap between the quotes: it captures the empty string on every record while a coverage count reports the mapping healthy. `extraction-recipes.md` now documents the trap, gives a delimiter-agnostic default that handles bare, single-quoted and doubly-quoted values, and states that a match count is not evidence a capture works -- print real values, including a multi-word one, so a truncating non-greedy quantifier is caught.
- The syslog FACILITY is not a stable classifier. On Junos, `UI_LOGIN_EVENT`, `UI_AUTH_EVENT`, `UI_LOGOUT_EVENT` and `UI_CMDLINE_READ_LINE` each arrive under two different facilities from the same daemon. `extraction-recipes.md` and `record-classification.md` now state that the MNEMONIC is the stable identity, the facility is a fallback only for records carrying no mnemonic, and the facility must never become the operation verb. The recipe also handles a two-part facility (`%SECURITY-SSHD_SYSLOG_PRX-6-INFO_GENERAL`), which the previous single-facility pattern missed.
- Added device-local authentication topology to `authentication-mapping.md`. The existing AAA-gateway guidance covers a three-party shape (operator, AAA server, administered device) but not a device authenticating a user INTO ITSELF, where the device is both observer and target and the remote end is the source. Getting it wrong inverts every record while the linter stays clean.
- Gated placeholder padding for ENTITY fields. Padding satisfies WARN-042 completely, so a rule could assign every mandatory field, lint clean, and still hold the wrong entity or none at all. Before padding `xdm.source.ipv4`, `xdm.target.ipv4`, `xdm.*.host.hostname` or `xdm.source.user.*`, confirm the source genuinely cannot supply the value under another name or topology, then pad and record the reason in NOT MAPPED. Padding remains correct for scalars and enums the source genuinely lacks. Added the post-deploy discipline of counting each mandatory field's population, since a 0-of-n on an entity field is usually a topology error the linter cannot see.
- Corrected the `priv_lvl` banding against RFC 8907 section 9. Level `0` is `TAC_PLUS_PRIV_LVL_MIN`, an UNAUTHENTICATED session, so it bands to `PRIVILEGE_LEVEL_GUEST`; the previous guidance banded it to `PRIVILEGE_LEVEL_USER`, which asserted an authenticated principal the protocol does not claim. Level `1` is a regular authenticated session and `15` (`0x0f`) is `TAC_PLUS_PRIV_LVL_ROOT`. The levels are ordered supersets, so the guidance now bands with `>=` rather than enumerating.
- Grounded two recipes in their authoritative public sources: RFC 8907 section 8.2 states that multiple `cmd-arg` arguments may be specified and are ORDER DEPENDENT (so Recipe 12 must preserve their order), and Juniper documents the message TAG as the unique identifier of a system log message while a facility is only a grouping of messages sharing a process or condition.
- Added a consolidated AAA and network-device field crosswalk to `authentication-mapping.md`. The `priv_lvl` -> `xdm.auth.privilege_level` mapping was already documented but sat about 340 lines below the mandatory table and was missed in practice; the vendor field names an AAA or device source emits are now in one table.
- Added Recipe 12 for one value split across repeated tokens. A TACACS+ authorisation record expresses a command as one `cmd=` plus N `cmd-arg=` tokens, and mapping `cmd=` alone yields a useless fragment. `arraystring()` over a multi-match `regextract()` rebuilds the whole command; the idiom generalises to any repeated-key shape.
- Documented that one source can spell one field several ways (`priv_lvl`, `priv-lvl` and `privilege` side by side in a single dataset) and that all variants belong in one alternation.
- Documented `tag` as a reserved field name. It is rejected in SEARCH mode as well as in a rule, and it is the natural name for a `%FAC-SEV-MNEMONIC` token; `extraction-patterns.md` now shows `tmp_mnemonic` instead and explains that the `tmp_` prefix exists to avoid the whole keyword class.

## 1.8.1

- Added a banned-field mechanism: `assets/banned_fields.json` registers real Cortex XDM paths that must never be assigned in a MODEL rule because they belong to an internal or non-event data model (Cortex rejects them at compile time with "not part of the selected data model"). New lint ERR-029 blocks any assignment to a registered path with the reason and the correct alternative; ERR-020 defers to it. Documented in `references/banned-fields.md`; a bundle test keeps the doc, the registry, the schema and the shipped references in sync.
- Banned `xdm.source.cloud.source_type`, `xdm.target.cloud.source_type` and `xdm.intermediate.cloud.source_type`: the field is an internal-only XCloud asset-inventory attribute (asset types such as `t2.micro`, `gp3`), not part of any event data model, so Cortex rejects a MODEL rule that assigns it.
- Removed the three paths from `references/xdm-schema.md` and corrected every place that recommended parking the raw cloud service name there (SKILL.md cloud story and hard rules, `cloud-mapping.md`, `pitfall-traps.md`, `xdm-const.md`, the profiler's cloud hint, and worked examples 13 / 14 / 15). The raw service name now stays in `xdm.event.type` / `xdm.event.description` or the NOT MAPPED block; `xdm.*.cloud.service` (CLOUD_SERVICE_TYPE) is still set only on a confident known match.

## 1.8.0

First stable release of the 1.8 line, consolidating the 1.8.0-beta series. Hardens three ways a rule could bake in sample-specific data instead of the authoritative domain:

- A const-typed enum must be mapped over its COMPLETE set. `xdm.network.http.response_code` now ships a full 60-code crosswalk (`assets/http_status_crosswalk.json`, rendered by `scripts/http_status_map.py`) and lint WARN-048 flags any partial `if()`-chain.
- An unused `tmp_` scratch field is now a hard block (ERR-019) on EVERY dataset, since Cortex rejects an unused field regardless of the dataset suffix.
- A hardcoded, sample-derived customer literal (a tenant path / host / IP / ID baked into a `contains` / `=` branch) is flagged WARN-049. Extract the value dynamically or keep it in a free-String field, and never invent a classification the source does not define.

Also in 1.8.0:

- Every skill-authored scratch temp moved to the `tmp_` prefix. The `_` prefix is reserved by the platform for internal / system-generated fields, so a rule must never create a `_`-prefixed field; lint ERR-028 blocks it (reading `_raw_log` is fine). No `fields -` cleanup is needed, as a MODEL rule surfaces only `xdm.*`.
- Source-reference intake step: after profiling a sample, the skill asks once for the format-matched reference (OpenAPI / JSON Schema for JSON, a message / mnemonic doc for syslog, a CEF / LEEF or column dictionary otherwise), proceeds sample-only when none is available, and stamps `GOCORTEX_SKILLS_SOURCE_BASIS` in provenance.
- Prepend-robust syslog extraction: every generated syslog rule captures identically whether a record arrives direct off the device or behind an intermediate relay that prepends its own `<PRI>` header. A relay-aware Stage 0 (greedy `^.*` prefix -> origin host + origin PRI) plus token-anchored body extraction, enforced by advisory lint WARN-047.
- Cloud audit-log mapping: AWS CloudTrail, Azure Activity and Entra sign-in, GCP Cloud Audit, each with a convention-derived operation verb and a permanent scored mapping-accuracy harness (`scripts/score_mappings.py`).
- Endpoint telemetry mapping: Linux / Windows / Sysmon process, registry and logon events, with complete OPERATION_TYPE / LOGON_TYPE / Kerberos crosswalks and advisory WARN-050.
- Broader vendor coverage through new verified extraction recipes and field anchors: Celonis audit-log authentication plus Nokia SR OS, Cisco Catalyst, Cisco WLC, HPE ArubaOS-Switch, Huawei VRP and Apache / Tomcat.

## 1.7.2

- Authoritative MITRE ATT&CK mapping: the full T-code -> constant crosswalk plus high-confidence multi-match tactic keywords.
- Fixed the top-of-rule comment order: SPDX licence always first, then the REVIEW UNMODELLED query and a RAISE SKILL ISSUES pointer always last.

## 1.7.0

- Classification became a PER-RECORD decision: every rule decides `xdm.event.type` and `xdm.event.tags` on each record from its own discriminators (not one label stamped across the feed), drawing tags from the full closed six-member `EVENT_TAG` enum (authentication, network, cloud, saas, onprem, vpn).
- Catch-all sentinel: any record a rule cannot classify receives `xdm.event.original_event_type = "GOCORTEX_UNMODELLED"` with blank tags, so a `datamodel` search never returns fewer rows than the raw dataset.

## 1.6.1

- Added a process / command-execution mapping capability and a verified extraction-recipe layer.
- Corrected `xdm.auth.service` to the authentication service name.
- Broadened vendor field-name coverage.
