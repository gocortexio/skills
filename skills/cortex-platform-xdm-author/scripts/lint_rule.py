#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: GoCortexIO
"""lint_rule.py <rule.xql>

Standalone linter for Cortex XSIAM XQL Data Model Rules. Emits a JSON
list of violations on stdout, ordered by source line. Reads the XDM
schema and XDM_CONST closed lists from the bundle's own references
(via _xdm_schema), and runs a dataflow pass over the rule, so it
performs the schema and dataflow checks offline with no external state.

Structural and parser-conformance checks:

    ERR-009  Missing terminal semicolon.
    ERR-010  Trailing comma before the terminal semicolon.
    WARN-060 Empty item in a comma list, outside literals, comments,
             parentheses and brackets, in any stage: two top-level commas
             with only whitespace or comments between (a stray ',,'), a
             comma straight after the stage keyword, or one straight
             before the next '|' (before the terminal ';' it is ERR-010).
             That the platform refuses it is REASONED, not observed, so
             it warns: this bundle does not add a new error-severity
             check on an unobserved parser premise, and ERR-013, still
             an error pending the owner's severity decision, is why.
             verify_rule.py refuses the same text in an alter stage.
    ERR-011  Self-referencing xdm.* field (reads itself on its own RHS).
    ERR-012  Infix arithmetic in alter (use add / subtract / multiply / divide).
    ERR-013  Compound null guard inside an if() condition (X != null and/or
             Y != null), in any condition, operands as written. Reported
             to be rejected by the parser; not established.
    ERR-014  Bareword true / false equality on a string-typed column.
    ERR-015  to_number() result assigned to an integer-typed XDM field without to_integer().
    ERR-016  Invented xdm.event.start_time / end_time path.
    ERR-017  Bare arraymap(arr, "@element") passthrough on object arrays.
    ERR-018  Array function called on a known JSON-string column without the '-> []' cast.
    ERR-024  Sibling reference inside a single alter stage.
    ERR-027  MODEL reads a parser-stamped or undefined underscore field instead of deriving it from raw columns.
    WARN-015 Quoted dataset name in the MODEL header.
    WARN-017 Leading pipe on the first stage after the MODEL header.
    WARN-018 _time assigned in a MODEL rule.
    ERR-028  A skill-authored scratch temp uses the reserved _ prefix; it
             must use tmp_ (the _ namespace is platform/system-only).
    ERR-035  A pipeline stage with no body: a stage keyword followed
             directly by the next '|' or the terminal ';', with only
             comments or whitespace between, or a '|' with no stage
             after it. Reported by the pack-building session: the pack
             uploaded without error, the rule was never applied and the
             platform kept serving the version installed before it, so
             this blocks.
    ERR-036  `contains "$"`: a bare one-character dollar literal as the
             right operand of contains. Reported by the pack-building
             session: two packs' modelling rules installed and then raised
             "unable to resolve operator CONTAINS ... right operator must
             be string" at each shared recompile, and replacing the test
             with `~= "\\$$"` stopped it. Ad hoc queries accept the form.
    WARN-064 An [INGEST:] parsing rule header whose target_dataset is a
             platform-native Palo Alto Networks NGFW dataset name,
             panw_ngfw_<type>_raw, quoted or not, outside comments and
             literals. A parsing rule must target a dataset the pack
             owns, <vendor>_<product>_raw: a pack-building session found
             these names not permitted as a target (OBSERVED, relayed
             2026-11-21). Its console message was NOT CAPTURED, so it
             warns, as WARN-060 does with no refusal message recorded;
             ERR-013, an error whose refusal message survives nowhere,
             is why the bundle does not block on one. Lower case and
             a one-word type are this bundle's narrowing of the family
             the report names, not an observation: which types were
             tried was not relayed. Whether every platform-native
             dataset is refused is NOT ESTABLISHED, and no other name is
             matched. Read once over the whole file, so a header outside
             every [MODEL:] block is seen if it starts its own line; a
             MODEL rule that reads such a dataset is not judged
             (advisory).
    WARN-065 A Recipe 17 key capture as 2.20.0's scaffold wrote it
             (advisory). A quote straight after a value's first character
             (msg=5" ...) or an empty value (note=;) leaves every later
             key on the line unread, and a key spelled only inside the
             first value (user=uid=bob,...) is read from inside it.
             ERR-030 still exempts it, because it assumes no offset.
             Scaffold the rule again with the current scaffold_rule.py.
    INFO-012 Cascade root-cause hint when two parser-conformance violations land adjacent.

Schema-aware checks (XDM schema + XDM_CONST loaded from references):

    ERR-020  Invented xdm.* assignment target (not a real leaf field).
    ERR-029  Assignment to a banned (internal-only) XDM field -- a real
             Cortex path that is not part of any event data model
             (assets/banned_fields.json).
    WARN-051 Account captured from qualifier-bearing prose with no guard
             against the qualifier itself being captured.
    WARN-052 Capture qualified by letter case alone. XQL folds case, so an
             uppercase class does not restrict what the group captures.
    WARN-053 xdm.event.tags assigned more than once within one MODEL
             block, so the later assignment overwrites the earlier.
    WARN-054 Comparison-key field taken from a capture that runs to the
             end of the line, so it inherits any trailing whitespace.
    ERR-031  XDM_CONST member that does not exist (install-blocking).
    ERR-032  regextract with more than one capturing group
             (install-blocking).
    ERR-033  Lookahead / lookbehind assertion; unsupported, and the
             query hangs rather than failing.
    ERR-034  UNQUOTED read of a raw column whose NAME is a query-language
             construct (tag / view / target / fields / transaction /
             table / filter / in / config). Fails the PACK INSTALL with an
             opaque 101704 naming no field and no line, while validate, the
             rest of this linter and an ad-hoc SEARCH-mode query all pass.
             The READ is the fault, not the assignment, so the tmp_ prefix
             is no defence. The escape is a backtick, which the check
             accepts.
    WARN-014 Quoted XDM_CONST value (dropped as a string literal).
    WARN-035 Array-typed XDM field assigned a scalar value.
    WARN-037 Log-level word (warning / error / notice / debug) echoed into
             xdm.alert.severity instead of a proper band.
    WARN-038 Host named (host.hostname) with a known ipv4 but no
             host.ipv4_addresses companion array. Info-severity, and a
             QUESTION: it applies only where both fields describe the
             same entity, which field presence cannot establish.
    WARN-039 Whole payload (_raw_log / to_json_string) dumped into
             xdm.event.description instead of a concat() summary.
    WARN-040 Syslog header parsed with a vendor-anchored / positional
             regex instead of the PRI-anchored envelope idiom.
    WARN-041 Syslog priority captured but never decoded into
             xdm.event.log_level / xdm.alert.severity.
    WARN-061 Regex literal whose ISO 8601 timestamp class after the
             date's T (`\\d{2}T`, `\\d{1,2}T`, `\\d+T`, `[0-9][0-9]T`, a
             lower-case `t`, a class holding T such as `[Tt]`, `[T]` or
             `[T ]`, `(?:T)`, and whitespace after it such as `T\\s*`)
             admits no Z, when what follows it cannot take the Z either:
             each following token is tested against "Z" as the class is,
             folding case (`Z?`, `z?`, `\\S*`, `.*?`, a group holding Z
             all pass, `$` does not), the walk steps past the `)` of the
             class's own group to the tokens after it, a group opening
             between the T and the class (plain, non-capturing or named)
             is seen, a group wrapping the class alone carries its
             quantifier, a sibling alternative excuses the class only when
             its own match runs through the Z of a Z-stamped timestamp and
             what follows the group then matches, begun where the
             alternative holding the class can begin: where that
             alternative's own text runs to the T, narrowed to where the
             text before the group can end, each tried whole and then with
             its leading tokens dropped, on four Z-stamped strings; a
             sibling's group may open with a scoped flag, `(?i:`; and a
             class with nothing after it at all is not reported. RFC 5424
             allows a UTC timestamp ending in Z, and on such a record every
             capture keyed past the timestamp comes back null.
             An advisory heuristic with KNOWN LIMITS, which it does not
             read; tests/test_lint_rule.py pins its verdict on 150 probe
             shapes. SILENT, though the host is lost or misread, on: a
             sibling that stands in on some Z-stamped timestamps only, a
             whole-second Z, `(?:<date>T[\\d:.+\\-]+|<date>T\\d{2}:\\d{2}:\\d{2}Z)`;
             the T spelled `[T\\s]`, `(?:T|\\s)`, `.`, `[T ]?`, `T{1}` or
             `\\x54`, `\\d{2}[T\\s][\\d:.+\\-]+\\s+(\\S+)`; a field that takes
             the Z after skippable whitespace, behind the class's own group
             too, `(?:<date>T[\\d:.+\\-]+)\\s*(\\S+)`; a scoped-flag group
             between the T and the class, `\\d{2}T(?i:[\\d:.+\\-]+)`; and an
             anchored prefix whose sibling lacks the alternative's vendor
             literal, `^(?:ts=<date>T[\\d:.+\\-]+|<date>T\\S+)`. WARNS, though
             the host is read, on: a sibling with the same vendor literal or
             counted-token prefix, `(?:id=\\w{3}:<date>T[\\d:.+\\-]+|id=\\w{3}:\\S+)`;
             and a tail that opens on a literal the Z-stamped test strings
             lack, `\\[(?:<date>T[\\d:.+\\-]+|\\S+?)\\]\\s+(\\S+)`.
    WARN-042 Auto-detected authentication event missing a field from the
             authentication-story mandatory set (advisory, never blocks).
             A field whose every assignment ERR-037 refuses or WARN-062
             asks about is missing: an observer value never satisfies the
             story, and a column WARN-062 asks about satisfies it only once
             the header declares it as a resident agent. xdm.source.ipv4
             left unassigned is not reported when a header NOT MAPPED row
             names it with a reason, the honest answer on a record with
             no client.
    WARN-043 Auto-detected network event missing a field from the
             network-story mandatory set (advisory, never blocks). A
             field whose every assignment ERR-037 refuses or WARN-062
             asks about is missing.
    WARN-044 Process / command-execution event mapping the executable to a
             parent-process field (advisory).
    WARN-045 xdm.event.tags assigned a value outside the closed six-member
             EVENT_TAG enum (advisory).
    WARN-046 Record-dropping content filter with no GOCORTEX_UNMODELLED
             catch-all sentinel (advisory).
    ERR-030 Prepend-fragile syslog extraction: a body field captured with
             a ^-anchored / positional regex instead of a payload token, so
             it misses the direct or relay-prepended arrival form. BLOCKS
             at error severity: a rule that models only the arrival form
             its sample happened to show is incomplete, not merely
             untidy. Recipe 17's quote-aware scan, followed by a key
             token, is exempt: it assumes no offset.
    WARN-048 Incomplete HTTP response-code mapping: xdm.network.http.
             response_code assigned via an if()-chain that covers fewer status
             codes than the authoritative crosswalk (advisory).
    WARN-049 Hardcoded sample-derived customer literal (path / host / IP /
             ID) baked into a contains / = branch (advisory). A literal
             that is exactly one markup delimiter token, such as [/INST]
             or </s>, is not read as a path.
    WARN-050 Endpoint event (process / file / registry / module entity mapped)
             with no xdm.event.operation verb assigned (advisory).
    WARN-055 Authentication event whose xdm.target.resource.name is padded
             with a placeholder rather than derived. The field names the
             entity the principal authenticated TO, so a placeholder leaves
             the event targetless while satisfying the mandatory-field
             check -- the state an inverted rule passes the linter in. A
             meaningful constant is not flagged (advisory).
    WARN-057 Identity mirror defect on a recommended pair. Fires two
             ways: xdm.<side>.identity.<X> assigned with NO
             xdm.<side>.user.<X> in the same block (a REPLACE, which
             drops a mandatory field to satisfy a recommendation), or
             both assigned from DIFFERENT derivations (a diverged
             pair, where both halves look populated and one is
             wrong). Absence of a mirror is NEVER flagged -- the tier
             is recommended, so a rule mapping only user.* is
             complete. Warning severity, matching the severity at
             which the twin's own mandatory-set check reports
             (advisory).
    WARN-059 String literal outside the closed vocabulary this bundle
             documents for an OPTIONAL authentication field:
             xdm.event.operation_sub_type (the authentication method)
             or xdm.source.host.device_category (the client class).
             Judged only in a ';'-terminated statement that WARN-042's
             classifier reads as an authentication event, because
             outside that story both fields carry the source's own
             vocabulary by design. Spelling is compared exactly. A
             column passed straight in is not judged. A statement that
             classifies several record kinds through if() chains is
             judged as a whole, so a value on a branch that never
             writes an authentication record is reported too, and can
             be left alone. The string "null" is not a member: leave
             the field null instead (advisory).
    INFO-013 Advisory: one underscore temp mapped across 3+ XDM entity
             families (likely over-mapping; event / observer excluded).

Dataflow checks (reach + array-typing over the rule's temps):

    ERR-019  tmp_ temp never reaches an xdm.* assignment (all datasets).
    ERR-025  Temp whose only consumer is inside a concat() / arraystring() body (_gc_raw).
    WARN-058 Unreachable coalesce fallback: a temp given a literal
             default by an earlier coalesce in the SAME block is
             never null, so a later coalesce(temp, fallback) can
             never take that fallback. Dead when the fallback is a
             literal; silently LOSES A VALUE when it is another
             column (advisory).
    ERR-037  Observer identity in an XTI-matched field. The fifteen
             fields XTI matches (scripts/_xti.py) carry the PARTIES to
             the event, never the device that wrote, relayed or
             collected the record (the observer law,
             references/hard-rules.md). A taint check over each
             ';'-terminated statement of a block, alone. TIER (owner
             ruling 2026-11-14, split by case): a value's tier is its
             ROOT's, never whether a temp carries it. ERROR-TIER ROOTS:
             (1) a
             regextract of _raw_log whose pattern spells a syslog header
             before its one capturing group -- a PRI token; a BSD
             timestamp, a month ([A-Za-z]{3}, \\w{3}, [A-Z][a-z]{2},
             \\S{3} or an alternation of month names), a day and a clock;
             or an ISO date, but only behind a PRI token or a ^ anchor
             -- and, run on fixed synthetic headers whose HOSTNAME is a
             name, an IPv4 address and an IPv6 address, returns that
             HOSTNAME or a relay's at its arrayindex, a negative index
             counting from the end; (2) a platform column
             _reporting_device_*, _final_reporting_device_* or
             _collector_*; (3) a name the statement defines and writes
             to xdm.observer.name or xdm.observer.unique_identifier,
             bare or through coalesce(), the value branches AND the
             default of if(), lowercase, uppercase, trim, ltrim, rtrim
             or to_string, followed back through those same positions
             of its own definitions, whose root is (1), (2) or the raw
             line read as text -- _raw_log in any value position, a
             regextract, a split() or the column itself: written to the
             observer, that is the rule's own capture of its header,
             O5's "the envelope host and any capture of it"
             (coordinator ruling 2026-11-14); (4) a regextract at the
             position of
             a capture
             that is itself a root by (1) or (3): the same
             subject and arrayindex, the pattern equal outside its one
             capturing group, and either the same group body or an
             anchored context outside the group (a ^, or a literal
             letter or digit such as a key). WARNING-TIER ROOTS: a
             vendor self-column on the list in scripts/_xti.py read by
             its own name or as an arrow or json_extract leaf (relay_ip
             is not on it: a relay the record names is a different hop,
             which O7 allows in xdm.intermediate.*); and a dataset
             column,
             or a field an arrow or json_extract reads, that the
             statement writes to xdm.observer.name or .unique_identifier,
             directly or through temps. A value with both is the error
             tier. PROPAGATION: a name is
             tainted when any definition of it in the statement holds a
             tainted name or capture in a value position. Not a value
             position: an operand only compared (=, !=, ~=, !~=, <, >,
             contains, in, and, or, not, and incidr / incidr6 written as
             an operator or a function), an if() condition, arrayfilter's
             predicate, split()'s delimiter, the pattern of regextract()
             or replex(), and the text replace() looks for; replace()'s
             and replex()'s replacement IS a value. The object an arrow
             or json_extract reads a field OF carries the error tier
             only, and is never asked about by its name; a root path
             ("$.") reads the object itself. _raw_log is never tainted.
             GATE: a tainted value is allowed only where the INNERMOST
             if() around it holds it in a value branch, not as its
             default, in the XTI field's OWN right-hand side, not under
             coalesce(), and the condition of that branch or of an
             enclosing value branch has every or-separated part naming
             a record-class temp: a name the statement defines,
             untainted, whose every definition returns only literals,
             tmp_is_x = if(<test>, "yes"), and reads no observer value
             of either tier anywhere, its condition included, directly
             or through another temp so excluded (probe p8:
             tmp_has_dev = if(tmp_dev_ip != null, "yes") is a null test
             of the device in disguise, not a record class), or one a
             [RULE:] the statement calls defines that way, wherever in
             the file the rule sits, since every block of a file can
             call it (final review, F12), judged with
             the calling statement's own temps beside it, since XQL
             inlines the rule there, so a rule temp that tests the
             caller's device value is no gate. VERDICT: on EITHER
             tier, refused gated, declared or not, in (a) a *.host.fqdn
             field, (b) any xdm.intermediate.* field, XTI-matched or not
             (O7; a different hop the record names is not observer-rooted),
             (c) the mirror and (d) an XTI field no host stands in, the
             DNS question and the four hashes, where no resident agent
             can stand (coordinator ruling 2026-11-14). The MIRROR is an
             observer value in a source-side and an observer value in a
             target-side XTI field that can hold on one record: every
             observer value is the same device, so the two need not
             share a name, and the record is decided by the SET of
             record-class temps the conditions of each value's enclosing
             value branches name, never by their spelling. Two gated
             sides mirror when the sets share a temp (tmp_is_x = "yes"
             and tmp_is_x != null are one gate, and an extra and-term or
             a nested null test does not make another); an ungated side,
             present on every record, mirrors with ANY gated or ungated
             side, declared or not. A value carrying a platform column is
             refused in every XTI field through any alias, gated or not.
             In a field a resident agent can stand in (source and target
             ipv4 and ipv6, target.host.ipv4_addresses) an error-tier
             value is refused unless gated, and a warning-tier value is
             WARN-062 unless gated or the header's OBSERVER AS PARTY
             section declares that field with role "resident agent".
             Source and target host.hostname are not XTI-matched, and
             neither tier judges them. KNOWN LIMITS:
             not seen -- a payload token naming the device (a review
             judgement; verify_rule.py --observer counts it at runtime);
             a value set in a [RULE:] the statement calls; a [RULE:]
             before the first of several [MODEL:] blocks, which is not
             linted itself; a header capture whose pattern spells no
             header unless it is written to xdm.observer.name or
             .unique_identifier through a temp or as a regextract (an
             inline split() grab is not); a header shape the synthetic
             lines lack; whether a gate's class or a declaration is true;
             residency, which only the declaration states; a line whose
             lexing depends
             on the backslash reading. Refused though it may be a
             party: a record that is not syslog but begins with a BSD
             timestamp, where a value captured right after the timestamp
             reads as the header host (anchor such a capture on a
             payload literal); two sides whose gates name one
             record-class temp but test it oppositely (tmp_is_x = "yes"
             against tmp_is_x = null), which cannot hold on one record
             and are still read as one gate; and a temp whose condition
             pairs a real class test with a test of the device's value,
             if(tmp_evt ~= "RADIUS" and tmp_dev_ip != null, "yes"),
             which reads the device and so is no gate (keep the
             class test in its own temp). tests/test_observer_law.py
             pins the verdict on a probe set.
    WARN-062 A warning-tier observer value (ERR-037's), a vendor
             self-column or a dataset column the rule writes to
             xdm.observer.name or .unique_identifier, raw or through
             temps, in an XTI field where an agent resident on the host it
             reports about could stand for that host: source and target
             ipv4 and ipv6, and target.host.ipv4_addresses. A hostname
             leaf is not XTI-matched and is not judged. A QUESTION,
             silent under a
             record-class gate or where the header's OBSERVER AS PARTY
             section declares that field with role "resident agent"
             (owner ruling 2026-11-14). The same value in a host.fqdn or
             xdm.intermediate.* field, mirrored, or in the DNS question
             or a hash is ERR-037 (advisory).
    WARN-063 The XTI tier: a party indicator the rule writes where XTI
             cannot see it (advisory, never blocks). XTI matches the
             fifteen fields in scripts/_xti.py and no others, so the tier
             is VALUE-FLOW, not presence: every party indicator a record
             carries reaches an XTI field of its family, no field is
             padded for XTI, and a pad never stands for a carried value
             (references/xti-mapping.md). The linter sees the rule text
             only, so it judges three shapes, each per ';'-terminated
             statement together with the [RULE:]s it calls, which XQL
             inlines into it, with ERR-037's parser and taint. A [RULE:]
             is joined to every block of its file that calls it,
             wherever it sits, and judged in each caller, not alone; one
             no block calls is judged alone in its own block; a value a
             [RULE:] outside the block writes (before the first of
             several blocks, or in another block) counts unless it reads
             an observer value, gated or not, since ERR-037 judges it, if
             at all, in its own block (final review, F12). A header row
             is read for the block it heads: the comment run immediately
             above a block's [MODEL:] line, or one inside the block; the
             run before the first [MODEL:] is the file's header, which
             every block reads (final review, F3). (a) SIBLING: the
             statement writes a field on the sibling list in
             scripts/_xti.py -- a source or target host address array XTI
             does not read (ipv4_addresses on the source side,
             ipv4_public_addresses, ipv6_addresses, ipv6_public_addresses)
             or, in a statement that names
             XDM_CONST.OPERATION_TYPE_PROCESS_CREATE in a value, the source
             process image hash (sha256, md5) -- from a value the record
             carries (a column, a field, a capture or a temp that is not
             literal-only), and writes none of that sibling's XTI fields
             from such a value, where an assignment ERR-037 refuses or
             WARN-062 asks about does not count, as WARN-042 and WARN-043
             do not count it, and a literal-only assignment (a pad) does
             not count. A sibling whose value holds an observer value of
             either tier is not a party indicator and is not judged. Its
             XTI fields: the same side's ipv4 or ipv6 scalar, and for the
             target's public IPv4 array target.host.ipv4_addresses too;
             for the image hash, target.process.executable or target.file
             of the same algorithm. Worded three ways: a one-element
             arraycreate(), through if() and coalesce() values and the
             statement's temps, is a finding; a list or a bare column is a
             question, because a host's interface inventory or a
             configured list is not a party; the image hash is a question,
             because only a record whose source process IS the created
             one takes its hash on the target. (b) HASH LENGTH: an XTI
             hash field takes, directly or through the statement's temps,
             arrayindex(), arraystring() and the case, trim and to_string
             wrappers, a regextract capture -- whatever the regextract's
             subject, since only the pattern is read -- whose one group
             matches a fixed number of characters other than the
             field's length (32 for md5, 64 for sha256), the width
             computed over classes, escapes, literals, non-capturing
             groups and {N} counts, so ((?:[0-9a-f]{2}){32}) is 64; or,
             into an md5 field, one whose pattern names IMPHASH before
             the group. (c) WEB: XTI reads the host a client requested
             only in target.host.fqdn, never in http.domain or a URL. The
             statement writes xdm.network.http.domain, or a URL field
             (xdm.network.http.url, xdm.target.url), from a value the
             record carries that holds no observer value of either tier,
             and writes no xdm.target.host.fqdn from a carried value
             that counts, as for the sibling shape (a pad, a value
             ERR-037 refuses and one WARN-062 asks about do not count).
             Reported once per statement, at its http.domain assignment,
             else its first URL assignment. Worded two ways: a finding
             where the statement also derives xdm.network.http.url_category
             from the record -- its value or a condition reads a column, a
             capture or a temp that does, through the statement's temps,
             and some value it can take is not a pad (null, "" or
             URL_CATEGORY_UNKNOWN), so URL_CATEGORY_UNKNOWN, gated or
             not, is not derived -- because a URL filter classified the
             host the record names, which makes it a requested host; a
             question where the statement writes
             xdm.network.http.domain and derives no category, because the
             linter cannot see whether the record is egress, where the
             host goes to target.host.fqdn as well, or ingress (a WAF, a
             reverse proxy, a load balancer, a web server), where it is
             the site itself as the client named it. Silent where the
             header's NOT MAPPED section names xdm.target.host.fqdn with a
             reason and the statement assigns no xdm.target.host.fqdn at
             all, the ingress answer. KNOWN
             LIMITS: whether a value reaches an XTI field on a record is
             a sample question (profile_log.py's xti block reports what a
             sample carries), and a column the rule leaves unmapped
             altogether is not seen; the side is the proxy for the party,
             so a sibling whose value reaches an XTI field of another
             side, or another value in its own side's scalar, is judged
             by its side alone; the xdm.intermediate.host.* arrays are
             not judged, because measured upstream the address in one is
             most often the device's own or a configured one (O7); a
             process-create record whose operation is not that constant
             (a vendor string) is not recognised, and a creator's hash is
             not told from the created process's; hash case and a DNS
             name's trailing dot are not judged (normalisation, a sample
             question), nor a capture whose width varies or cannot be
             read (a range such as {32,64}, a ?, * or +, alternatives
             of different widths); a pad in a
             field no story requires is not judged
             (measured: neither corpus pads one); for the web shape, a
             URL field in a statement that derives no URL category is not
             judged (measured: most such URLs are a link the record
             mentions or an origin-form path, and a forward proxy that
             logs no category, Squid's shape, is missed), nor are
             xdm.network.tls.server_name and xdm.target.domain, which a
             certificate's name and an account's domain share; the URL's
             value is not read, so whether it carries a host is not
             seen, nor is the record's direction, which is why the host
             wording is a question; another value in target.host.fqdn
             satisfies the shape, since the side is the proxy for the
             party; and the NOT MAPPED answer covers every statement of
             the block it heads, not one record class. Two false
             positives are declared rather than patched, each reported
             though no client requested the host: a link a message
             carries, written to http.domain or, beside a category, to a
             URL field (upstream Fortimail's categorised link, a finding;
             the AzureEventsHub pack's EmailUrlInfo UrlDomain, a
             question), which has no XTI home on a mail record and is
             answered by leaving it; and navigation in the reporting
             device's own management or user interface (upstream
             ClearswiftDLP's User Interface Service log, a finding),
             whose URL names the device, so its host is never mirrored
             (O7). Excluding statements that write mail fields would
             drop one true hit (Menlo Security) with two false ones
             (Fortimail, and Clearswift, which is false for its UI, not
             for its mail fields) and would still miss AzureEventsHub,
             which writes none: the signal would match by coincidence.
             tests/test_xti_tier.py pins the verdict on a probe set.

ERR-019 is a hard block on EVERY dataset -- Cortex rejects an unused field
("Datamodel contains unused fields") regardless of the dataset suffix.
ERR-025 (the concat-hidden shape) stays scoped to _gc_raw, where Cortex is
strict about it; on plain _raw datasets that shape is tolerated.

INFO-006 (fields - cleanup) is deliberately NOT emitted: underscore
temps are dropped by the dataset model layer at query time, so an
explicit cleanup stage is not idiomatic in a MODEL rule. See
references/extraction-patterns.md "A note on intermediate variables".

Python 3.9+ stdlib only.

Exit codes:
    0   no errors (warnings / info may still be present)
    1   one or more error-severity violations
    2   argument or I/O failure
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Iterable, List, Optional, Tuple

# Sibling shared loader. The bundle ships scripts/ as a flat directory; this
# insert lets lint_rule.py import _xdm_schema whether run as a script or
# imported by the test suite via importlib.
sys.path.insert(0, str(Path(__file__).resolve().parent))

from _xdm_schema import (  # noqa: E402
    all_consts,
    banned_field,
    is_banned_field,
    load_banned_fields,
    load_xdm_consts,
    load_xdm_paths,
    xdm_path_exists,
    xdm_path_is_array,
)
from _xti import (  # noqa: E402
    INTERMEDIATE_PREFIX,
    OBSERVER_COLUMNS,
    OBSERVER_SINKS,
    PLATFORM_OBSERVER_RE,
    RESIDENT_CAPABLE_FIELDS,
    XTI_CREATE_SIBLINGS,
    XTI_FIELDS,
    XTI_FQDN_FIELDS,
    XTI_HASH_LENGTH,
    XTI_SIBLINGS,
    XTI_SOURCE_SIDE,
    XTI_TARGET_SIDE,
    normalise_column,
)


# --------------------------------------------------------------------
# Data model
# --------------------------------------------------------------------


def _violation(
    rule_id: str,
    severity: str,
    line: int,
    message: str,
    recommendation: str = "",
) -> dict:
    out = {
        "rule_id": rule_id,
        "severity": severity,
        "line": line,
        "message": message,
    }
    if recommendation:
        out["recommendation"] = recommendation
    return out


# --------------------------------------------------------------------
# Source preparation
# --------------------------------------------------------------------


def _strip_line_comment(line: str) -> str:
    """Drop ``// ...`` line comments but preserve the original column
    layout for the surviving code prefix."""
    # Walk the line and cut at the first '//' that is outside a string.
    # A backslash escapes the next character, so an escaped quote inside a
    # literal must NOT toggle the in-string state. trim("@element", "\"")
    # is the common shape: without this the walker leaves that literal
    # believing it is still inside a string, and every '//' after it on the
    # line reads as code instead of as a comment. Every check that strips
    # line comments was affected, not only the one that found it.
    in_dq = False
    in_sq = False
    i = 0
    while i < len(line):
        ch = line[i]
        if ch == "\\" and (in_dq or in_sq) and i + 1 < len(line):
            i += 2
            continue
        if ch == '"' and not in_sq:
            in_dq = not in_dq
        elif ch == "'" and not in_dq:
            in_sq = not in_sq
        elif ch == "/" and i + 1 < len(line) and line[i + 1] == "/" \
                and not in_dq and not in_sq:
            return line[:i]
        i += 1
    return line


def _strip_strings(line: str) -> str:
    """Replace string-literal bodies with spaces (preserving length) so
    quoted operators / punctuation are invisible to regex scans but
    column positions still map back to ``line``."""

    def _blank(match: re.Match) -> str:
        body = match.group(0)
        return body[0] + " " * (len(body) - 2) + body[-1] if len(body) >= 2 else body

    line = re.sub(r'"(?:\\.|[^"\\])*"', _blank, line)
    line = re.sub(r"'(?:\\.|[^'\\])*'", _blank, line)
    return line


def _xql_spans(text: str, escapes: str = "pairs"):
    r"""Yield ``(kind, start, end, closed)`` for every string literal,
    backtick identifier, line comment and block comment in ``text``, found
    in ONE left-to-right walk, so each construct is recognised only where
    the others are not open.

    That ordering is the point. A ``/*...*/`` regex run over the raw text
    reads a ``/*`` INSIDE a string as the start of a comment and blanks
    real code up to the next ``*/``. Upstream CiscoCatalyst_1_3.xif and
    HPESwitch.xif both carry the regex literal
    "Interface\s([^\/]+\/\d+\/*\d*)", and lose some 85 lines each that way.
    The walk also keeps a ``/*`` inside a ``//`` comment from opening a
    block comment, and a quote inside either comment from opening a string.

    A string or backtick identifier ends at its closing quote or at the end
    of the line, whichever comes first. An unclosed block comment runs to
    the end of the text.

    What a backslash does inside a string (never inside a backtick
    identifier) is not settled by the shipped corpus, which needs three
    readings in different rules (MEASURED over upstream modelling rules):

      "pairs"  a backslash escapes whatever follows it, so "\\" is one
               escaped backslash and closes. The default; split(user, "\\")
               needs it.
      "quote"  a backslash escapes only the quote that opened the literal,
               so \\" is a backslash and then an escaped quote. The regex
               literal "([^\"]+)\\"\s+from\s+" in AzureKubernetesServices.xif
               needs it; "pairs" closes that literal early.
      "none"   a backslash escapes nothing, so "\" is one backslash and
               closes. Trellix_ePO.xif writes split(x, "\") and needs it.

    A check that must not refuse valid XQL lexes with "pairs" and then
    abstains wherever the readings disagree (_lexically_doubtful_lines).

    ``verify_rule.py`` carries its own copy of this walk, kept local so the
    two CLIs stay independent; a shared test vector pins the two
    together."""
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch in "\"'`":
            j = i + 1
            while j < n and text[j] != ch and text[j] != "\n":
                if (ch != "`" and escapes != "none" and text[j] == "\\"
                        and j + 1 < n and text[j + 1] != "\n"
                        and (escapes == "pairs" or text[j + 1] == ch)):
                    j += 2
                    continue
                j += 1
            closed = j < n and text[j] == ch
            if closed:
                j += 1
            yield ("backtick" if ch == "`" else "string", i, j, closed)
            i = j
            continue
        if text.startswith("//", i):
            j = text.find("\n", i)
            j = n if j < 0 else j
            yield ("line_comment", i, j, True)
            i = j
            continue
        if text.startswith("/*", i):
            j = text.find("*/", i + 2)
            closed = j >= 0
            j = j + 2 if closed else n
            yield ("block_comment", i, j, closed)
            i = j
            continue
        i += 1


def _blank_keeping_newlines(chunk: str) -> str:
    return "".join(c if c == "\n" else " " for c in chunk)


def _blank_block_comments(text: str) -> str:
    """Blank every ``/* ... */`` comment, keeping its newlines so line
    numbers after it stay true. Strings, backtick identifiers and line
    comments pass through untouched; only the walk in ``_xql_spans`` decides
    where a block comment starts."""
    out: List[str] = []
    last = 0
    for kind, start, end, _closed in _xql_spans(text):
        if kind == "block_comment":
            out.append(text[last:start])
            out.append(_blank_keeping_newlines(text[start:end]))
            last = end
    out.append(text[last:])
    return "".join(out)


def _blank_comments(text: str) -> str:
    """Blank both comment forms, keeping every newline and the column of
    every other character. String literals and backtick identifiers pass
    through whole, quotes and bodies; only the walk in ``_xql_spans``
    decides where a comment starts, so a ``//`` inside a string is kept."""
    out: List[str] = []
    last = 0
    for kind, start, end, _closed in _xql_spans(text):
        if kind in ("line_comment", "block_comment"):
            out.append(text[last:start])
            out.append(_blank_keeping_newlines(text[start:end]))
            last = end
    out.append(text[last:])
    return "".join(out)


def _mask_literals_and_comments(text: str, escapes: str = "pairs") -> str:
    """Blank both comment forms and the BODIES of string literals and
    backtick identifiers, keeping every newline and the column of every
    other character. The quotes and backticks themselves survive, so a
    stretch holding only a literal is still not empty. ``escapes`` picks
    the reading of a backslash inside a string (see ``_xql_spans``)."""
    out: List[str] = []
    last = 0
    for kind, start, end, closed in _xql_spans(text, escapes):
        out.append(text[last:start])
        if kind in ("line_comment", "block_comment"):
            out.append(_blank_keeping_newlines(text[start:end]))
        else:
            body_end = end - 1 if closed else end
            out.append(text[start])
            out.append(_blank_keeping_newlines(text[start + 1:body_end]))
            out.append(text[body_end:end])
        last = end
    out.append(text[last:])
    return "".join(out)


def _lexically_doubtful_lines(text: str) -> set:
    """1-based numbers of the lines whose lexing depends on what a
    backslash means: the lines the three readings of ``_xql_spans`` mask
    differently, and any line where the default reading leaves a literal
    unclosed. A misread literal changes its own line and, through a block
    comment it opens or hides, the lines after it, so both are caught."""
    masks = [_mask_literals_and_comments(text, e).split("\n")
             for e in ("pairs", "quote", "none")]
    doubtful = {i + 1 for i, row in enumerate(zip(*masks))
                if row[0] != row[1] or row[0] != row[2]}
    for kind, start, _end, closed in _xql_spans(text):
        if kind in ("string", "backtick") and not closed:
            doubtful.add(text.count("\n", 0, start) + 1)
    return doubtful


_STAGE_KEYWORDS = {
    "alter",
    "filter",
    "fields",
    "comp",
    "config",
    "target",
    "dedup",
    "sort",
    "limit",
    "join",
    "union",
    "bin",
}


def _classify_stages(code_lines: List[str]) -> Tuple[List[str], List[int]]:
    """Walk the source line by line, with paren-depth tracking, and
    label each line with its enclosing pipe stage and the index of the
    line that started that stage. A stage header at paren-depth > 0
    (inside a multi-line function call) does not switch stages."""
    stage_of: List[str] = []
    start_idx: List[int] = []
    cur_stage = ""
    cur_start = 0
    depth = 0
    header_re = re.compile(r"^\s*\|?\s*(\w+)\b")
    for i, raw in enumerate(code_lines):
        if depth == 0:
            m = header_re.match(raw)
            if m and m.group(1).lower() in _STAGE_KEYWORDS:
                cur_stage = m.group(1).lower()
                cur_start = i
        stage_of.append(cur_stage)
        start_idx.append(cur_start)
        for ch in _strip_strings(raw):
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth = max(0, depth - 1)
    return stage_of, start_idx


# --------------------------------------------------------------------
# Dataflow analyser
#
# Port of the engine's analyseDataflow: collects every `name =` def
# inside alter stages (paren-depth 0), computes each def's multi-line
# RHS window, then derives two sets:
#   reachable   -- defs that flow into an xdm.* assignment, directly or
#                  transitively through other reachable defs' RHS.
#   array_typed -- defs whose RHS produces an array, propagated through
#                  bare-reference chains.
# ERR-019 (unused temp) and the array-vs-scalar warnings consume these.
# --------------------------------------------------------------------


_ARRAY_PRODUCING_FNS = {
    "arraycreate", "arrayconcat", "arraydistinct", "arraymap",
    "arrayfilter", "arraymerge", "arraypop", "arrayrange",
    "arrayresize", "split", "regextract", "json_extract_array",
    "json_extract_scalar_array", "values",
    "object_keys", "object_values",
}
_ARRAY_FN_RE = re.compile(r"\b(" + "|".join(sorted(_ARRAY_PRODUCING_FNS)) + r")\s*\(")
# Arrow array access. Matches both the JSON-string cast ``col -> []`` and an
# array-typed sub-field access ``col -> field[]`` / ``col -> a.b[]``; both
# yield an array. (The engine only matched ``-> []``; recognising the named
# form too removes a false-positive WARN-035 on rules that read a native
# array sub-field via the arrow operator.)
_ARRAY_SUFFIX_RE = re.compile(r"->\s*[\w.]*\[\s*\]")
_XDM_ASSIGN_RE = re.compile(r"xdm\.[\w.]+\s*=")
_DF_STAGE_RE = re.compile(r"^\s*\|\s*(\w+)\b")
_DF_DEF_RE = re.compile(r"^\s*([a-zA-Z_]\w*)\s*=")
_DF_RESERVED = {"_time", "_raw_log"}
_DF_STAGE_WORDS = {"alter", "filter", "comp", "config", "target"}


def _split_top_level_args(s: str) -> List[str]:
    """Split a function-arg list at top-level commas (paren and string aware)."""
    out: List[str] = []
    depth = 0
    start = 0
    in_str = None
    for i, ch in enumerate(s):
        if in_str:
            if ch == in_str and s[i - 1] != "\\":
                in_str = None
            continue
        if ch in ('"', "'"):
            in_str = ch
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif ch == "," and depth == 0:
            out.append(s[start:i])
            start = i + 1
    out.append(s[start:])
    return [a.strip() for a in out if a.strip()]


def _rhs_is_array_typed(rhs: str, known_array_vars: set) -> bool:
    """Decide whether an RHS expression produces an array. ``known_array_vars``
    feeds in already-classified array temps so chains propagate."""
    t = re.sub(r"[,;]\s*$", "", rhs.strip())
    if not t:
        return False
    if _ARRAY_SUFFIX_RE.search(t):
        return True
    fn_match = re.match(r"^([a-zA-Z_]\w*)\s*\(", t)
    if fn_match:
        # Verify the matching close paren is at the end of the expression.
        depth = 0
        close_idx = -1
        in_str = None
        for i in range(len(fn_match.group(0)) - 1, len(t)):
            ch = t[i]
            if in_str:
                if ch == in_str and t[i - 1] != "\\":
                    in_str = None
                continue
            if ch in ('"', "'"):
                in_str = ch
                continue
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    close_idx = i
                    break
        fn_name = fn_match.group(1).lower()
        wraps_whole = close_idx == len(t) - 1
        if wraps_whole:
            if fn_name in _ARRAY_PRODUCING_FNS:
                return True
            if fn_name in ("if", "coalesce"):
                inner = t[len(fn_match.group(0)):close_idx]
                args = _split_top_level_args(inner)
                # if(cond, then, ..., else): value positions are everything
                # after the first arg. coalesce: every arg is a value.
                value_args = args[1:] if fn_name == "if" else args
                for a in value_args:
                    cleaned = a.strip()
                    if cleaned in ("null", ""):
                        continue
                    if _rhs_is_array_typed(cleaned, known_array_vars):
                        return True
                return False
            # Other scalar-returning calls (arraystring, arrayindex,
            # array_length, to_string, concat, ...) are not array-typed.
            return False
    bare = re.match(r"^([a-zA-Z_]\w*)\s*$", t)
    if bare and bare.group(1) in known_array_vars:
        return True
    if _ARRAY_FN_RE.search(t):
        return True
    return False


def _analyse_dataflow(code_lines: List[str]) -> dict:
    """Return ``{"defs": [...], "reachable": set, "array_typed": set}``.

    ``defs`` is a list of ``{name, line (1-indexed), is_temp,
    rhs_text}`` (is_temp = a tmp_-prefixed scratch temp). Mirrors the
    engine's analyseDataflow exactly so the bundle linter's verdicts
    match the full engine offline.
    """
    all_parts: List[str] = []
    for raw in code_lines:
        if raw.lstrip().startswith("//"):
            all_parts.append("")
        else:
            all_parts.append(raw.split("//", 1)[0])

    # Stage tracking -- only collect defs inside alter stages.
    cur_stage = ""
    stage_of: List[str] = []
    for cp in all_parts:
        sm = _DF_STAGE_RE.match(cp)
        if sm:
            cur_stage = sm.group(1).lower()
        stage_of.append(cur_stage)

    # Paren-aware def detection at depth 0.
    defs: List[dict] = []
    paren_depth = 0
    for i, cp in enumerate(all_parts):
        stage = stage_of[i]
        start_depth = paren_depth
        stripped = re.sub(r'"[^"]*"', '""', cp)
        stripped = re.sub(r"'[^']*'", "''", stripped)
        for ch in stripped:
            if ch == "(":
                paren_depth += 1
            elif ch == ")":
                paren_depth = max(0, paren_depth - 1)
        if stage and stage != "alter":
            continue
        if start_depth > 0:
            continue
        m = _DF_DEF_RE.match(cp)
        if not m:
            continue
        name = m.group(1)
        if name in _DF_RESERVED or name in _DF_STAGE_WORDS:
            continue
        defs.append(
            {"name": name, "line": i + 1, "is_temp": name.startswith("tmp_"), "rhs_text": ""}
        )

    real_def_lines = {d["line"] - 1 for d in defs}

    def _is_stage_start(cp: str) -> bool:
        return bool(re.match(r"^\s*\|\s*\w+", cp))

    def _rhs_end(start: int) -> int:
        end = len(all_parts) - 1
        for j in range(start + 1, len(all_parts)):
            cp = all_parts[j]
            if _is_stage_start(cp) or j in real_def_lines or _XDM_ASSIGN_RE.search(cp):
                return j - 1
        return end

    for d in defs:
        start = d["line"] - 1
        d["rhs_text"] = "\n".join(all_parts[start: _rhs_end(start) + 1])

    # Locate the xdm.* assignment block (first xdm.* assignment to EOF).
    first_xdm_idx = -1
    for i, cp in enumerate(all_parts):
        if _XDM_ASSIGN_RE.search(cp):
            first_xdm_idx = i
            break

    reachable: set = set()
    if first_xdm_idx >= 0:
        # Seed: a def is reachable if its name appears in the xdm.* block
        # OUTSIDE its own def window (a self-reference must not count).
        for d in defs:
            if d["name"] in reachable:
                continue
            skip_idx: set = set()
            for dd in defs:
                if dd["name"] != d["name"]:
                    continue
                start = dd["line"] - 1
                for k in range(start, _rhs_end(start) + 1):
                    skip_idx.add(k)
            blob = [
                "" if k in skip_idx else all_parts[k]
                for k in range(first_xdm_idx, len(all_parts))
            ]
            if re.search(r"\b" + re.escape(d["name"]) + r"\b", "\n".join(blob)):
                reachable.add(d["name"])
        # Transitive expansion through reachable defs' RHS.
        changed = True
        while changed:
            changed = False
            for reach_name in list(reachable):
                for cand in defs:
                    if cand["name"] in reachable or cand["name"] == reach_name:
                        continue
                    for d in defs:
                        if d["name"] != reach_name:
                            continue
                        if re.search(r"\b" + re.escape(cand["name"]) + r"\b", d["rhs_text"]):
                            reachable.add(cand["name"])
                            changed = True

    # Array-typed BFS.
    array_typed: set = set()
    changed = True
    while changed:
        changed = False
        for d in defs:
            if d["name"] in array_typed:
                continue
            rhs = d["rhs_text"]
            eq = rhs.find("=")
            if eq >= 0:
                rhs = rhs[eq + 1:]
            if _rhs_is_array_typed(rhs, array_typed):
                array_typed.add(d["name"])
                changed = True

    return {"defs": defs, "reachable": reachable, "array_typed": array_typed}


# --------------------------------------------------------------------
# ERR-012  Infix arithmetic in alter
# --------------------------------------------------------------------


_INFIX_RE = re.compile(r"(?:[\w\)])\s*([\-+*/])\s*(?:[\w(])")


def _check_err012(code_lines: List[str], stage_of: List[str]) -> List[dict]:
    out: List[dict] = []
    seen: set = set()
    for i, raw in enumerate(code_lines):
        if stage_of[i] != "alter":
            continue
        cp = _strip_line_comment(raw)
        cleaned = _strip_strings(cp).replace("->", "@@")
        # Drop the LHS so '=' is not read as '+/-' neighbour glue.
        m = re.match(r"^\s*[\w\.]+\s*=", cleaned)
        rhs_start = m.end() if m else 0
        rhs = cleaned[rhs_start:]
        for hit in _INFIX_RE.finditer(rhs):
            key = (i, rhs_start + hit.start(1))
            if key in seen:
                continue
            seen.add(key)
            op = hit.group(1)
            out.append(
                _violation(
                    "ERR-012",
                    "error",
                    i + 1,
                    f"Infix arithmetic '{op}' in an alter assignment is "
                    "rejected by the Cortex parser. Use the function "
                    "form (add / subtract / multiply / divide).",
                    "Replace 'a - b' with 'subtract(a, b)', 'a + b' "
                    "with 'add(a, b)', etc. The parser produces a "
                    "cascade of unrelated-looking errors when infix "
                    "arithmetic is used inside alter.",
                )
            )
            break  # one ERR-012 per line is enough
    return out


# --------------------------------------------------------------------
# ERR-013  Compound null guard inside if() predicate
# --------------------------------------------------------------------


# The check reads every CONDITION of every if(), not only the first, and
# reads each condition's and / or operands at paren depth zero, so an
# operand may be a function call. Until 2.18.0 it was a regex anchored on
# `if(` whose operands could not cross a comma or a ')', so it missed
# `if(arrayindex(x, 0) = null and y = null, ...)`,
# `if(lowercase(x) = null and y = null, ...)` and a guard in a later
# branch, `if(c = 1, x, a = null and b = null, y, z)` (reported by the
# pack-building session, 2026-10-31). That is the reach L20 asked for, and
# no more: an operand is a null test only AS WRITTEN at depth zero, so a
# parenthesised group, including a negated one such as `not (a = null)`,
# is not looked into -- the old regex did not reach into one either, and
# nothing asked for it. A null test under a bare `not` (`not a = null`)
# still ends in `= null` and still counts, as it did under 2.17.4. One
# null test per condition is not flagged: `if(a = null, x, b = null, y, z)`
# was seen to work in read-only queries.
#
# The premise is weaker than the severity. No refusal of a compound null
# guard is recorded anywhere this bundle can read: the claim predates its
# records, upstream modelling rules ship the shape (the canonical WRONG
# form among them), and the wider reach above extends the same unverified
# premise (REASONED). Error severity stays until the owner decides it.

_ERR013_NULL_TEST_RE = re.compile(
    r"(?:!=|=)\s*null\s*\Z|\Anull\s*(?:!=|=)", re.IGNORECASE
)


def _split_bool_operands(expr: str) -> Tuple[List[str], bool]:
    """Split a masked expression on `and` / `or` at paren depth zero.
    Returns the operands and whether any connective joined them."""
    operands: List[str] = []
    depth = 0
    cur = 0
    i = 0
    joined = False
    while i < len(expr):
        c = expr[i]
        if c in "([":
            depth += 1
        elif c in ")]":
            depth -= 1
        elif depth == 0 and (i == 0 or not (expr[i - 1].isalnum() or expr[i - 1] in "_.")):
            m = re.match(r"(and|or)\b", expr[i:], re.IGNORECASE)
            if m:
                operands.append(expr[cur:i])
                i += m.end()
                cur = i
                joined = True
                continue
        i += 1
    operands.append(expr[cur:])
    return [o.strip() for o in operands], joined


def _err013_null_tests(expr: str) -> Tuple[int, bool]:
    """Count the depth-zero operands of a masked condition that are null
    comparisons as written, and say whether an and / or joins them. A
    parenthesised group, `not (...)` included, is one operand and is never
    looked into; a bare `not a = null` still ends in `= null` and counts."""
    operands, joined = _split_bool_operands(expr)
    count = sum(1 for op in operands if _ERR013_NULL_TEST_RE.search(op))
    return count, joined


def _check_err013(code_lines: List[str]) -> List[dict]:
    out: List[dict] = []
    # Masked from the rule text itself, in one walk, so a '//' inside a
    # block comment (a URL, say) cannot cut the line that closes it.
    masked = _mask_literals_and_comments("\n".join(code_lines))
    for m in _IF_CALL_RE.finditer(masked):
        open_idx = m.end() - 1
        close_idx = _matching_paren(masked, open_idx)
        if close_idx < 0:
            continue
        inner = masked[open_idx + 1:close_idx]
        # The depth-zero splitter. The text is masked, so no literal is
        # open; each argument is found again in order for its line.
        args = _split_top_level_args(inner)
        offsets: List[int] = []
        pos = 0
        for arg in args:
            at = inner.find(arg, pos)
            offsets.append(at)
            pos = at + len(arg)
        # Conditions sit at even positions; a trailing odd argument is
        # the default value, never a condition.
        for k in range(0, len(args) - 1, 2):
            count, joined = _err013_null_tests(args[k])
            if not (joined and count >= 2):
                continue
            line_no = masked.count("\n", 0, open_idx + 1 + offsets[k]) + 1
            branch = k // 2 + 1
            out.append(
                _violation(
                    "ERR-013",
                    "error",
                    line_no,
                    "Compound null guard ('X != null and/or Y != null') as "
                    f"condition {branch} of an if(). It is reported to be "
                    "rejected by the Cortex parser, which is not "
                    "established: no refusal is recorded, and upstream "
                    "modelling rules ship the shape.",
                    "Split it: drop the guard (null propagates through "
                    "arithmetic and most functions), or nest if() / "
                    "coalesce() calls so each condition holds one null "
                    "test.",
                )
            )
    return out


# --------------------------------------------------------------------
# ERR-014  Bareword true/false equality on string-typed column
# --------------------------------------------------------------------


_ERR014_FWD = re.compile(
    r"([A-Za-z_][\w\.]*\s*\([^()]*(?:\([^()]*\)[^()]*)*\)"
    r"(?:\s*->\s*\w+)?|[\w\.@\"\']+)\s*=\s*(true|false)\b"
)
_ERR014_REV_FWD = re.compile(r'\bto_boolean\s*\([^)]*\)\s*=\s*"(true|false)"')
_ERR014_REV_BWD = re.compile(r'"(true|false)"\s*=\s*to_boolean\s*\([^)]*\)')


def _lhs_is_string_typed(lhs: str) -> bool:
    if re.search(r"\bjson_extract_scalar\s*\(", lhs):
        return True
    if re.search(r"\bto_string\s*\(", lhs):
        return True
    if re.search(r"->\s*\w+\s*$", lhs):
        return True
    return False


def _check_err014(code_lines: List[str], stage_of: List[str]) -> List[dict]:
    out: List[dict] = []
    for i, raw in enumerate(code_lines):
        if stage_of[i] not in ("alter", "filter"):
            continue
        cp = _strip_line_comment(raw)
        for m in _ERR014_FWD.finditer(cp):
            lhs = m.group(1)
            literal = m.group(2)
            if re.search(r"to_boolean\s*\(", lhs, re.IGNORECASE):
                continue
            if lhs.startswith("xdm."):
                continue
            # Bare identifier 'name = true' usually an assignment.
            if re.fullmatch(r"[A-Za-z_]\w*", lhs.strip()):
                trim = cp.lstrip()
                if trim.startswith(lhs.strip()) or re.search(r",\s*$", cp[: m.start()]):
                    continue
            if not _lhs_is_string_typed(lhs):
                continue
            out.append(
                _violation(
                    "ERR-014",
                    "error",
                    i + 1,
                    f"'{lhs} = {literal}' compares against a bareword "
                    "boolean. The Cortex parser rejects this when the "
                    "column is string-typed.",
                    f"Quote the literal ('{lhs} = \"{literal}\"') if "
                    "the column is a string, or wrap the column: "
                    f"'to_boolean({lhs}) = {literal}'.",
                )
            )
        for m in _ERR014_REV_FWD.finditer(cp):
            out.append(
                _violation(
                    "ERR-014",
                    "error",
                    i + 1,
                    f'to_boolean(...) = "{m.group(1)}" compares a '
                    "Boolean expression against a quoted string. The "
                    "Cortex parser rejects this type mismatch.",
                    f"Drop the quotes and use the bareword: "
                    f"to_boolean(...) = {m.group(1)}.",
                )
            )
        for m in _ERR014_REV_BWD.finditer(cp):
            out.append(
                _violation(
                    "ERR-014",
                    "error",
                    i + 1,
                    f'"{m.group(1)}" = to_boolean(...) compares a '
                    "quoted string against a Boolean expression.",
                    f"Drop the quotes: {m.group(1)} = to_boolean(...).",
                )
            )
    return out


# --------------------------------------------------------------------
# ERR-015  to_number() into integer-typed XDM field
# --------------------------------------------------------------------


_INTEGER_XDM_TARGETS = {
    "xdm.event.duration",
    "xdm.source.port",
    "xdm.target.port",
    "xdm.intermediate.port",
    "xdm.network.bytes",
    "xdm.network.packets",
    "xdm.source.sent_bytes",
    "xdm.source.sent_packets",
    "xdm.target.sent_bytes",
    "xdm.target.sent_packets",
    "xdm.source.process.pid",
    "xdm.target.process.pid",
}


def _check_err015(code_lines: List[str]) -> List[dict]:
    out: List[dict] = []
    pat = re.compile(r"^\s*(xdm\.[\w.]+)\s*=\s*(.+)")
    for i, raw in enumerate(code_lines):
        cp = _strip_line_comment(raw)
        m = pat.match(cp)
        if not m:
            continue
        path = m.group(1)
        rhs = m.group(2)
        if path not in _INTEGER_XDM_TARGETS:
            continue
        if not re.search(r"\bto_number\s*\(", rhs):
            continue
        if re.search(r"\bto_integer\s*\(", rhs):
            continue
        out.append(
            _violation(
                "ERR-015",
                "error",
                i + 1,
                f"'{path}' is integer-typed but is assigned the result "
                "of to_number() (which returns float).",
                f"Wrap the to_number() call: {path} = "
                "to_integer(to_number(...)).",
            )
        )
    return out


# --------------------------------------------------------------------
# ERR-016  Invented xdm.event.start_time / end_time path
# --------------------------------------------------------------------


_ERR016_RE = re.compile(r"xdm\.event\.(start_time|end_time)\s*=")


def _check_err016(code_lines: List[str]) -> List[dict]:
    out: List[dict] = []
    for i, raw in enumerate(code_lines):
        cp = _strip_line_comment(raw)
        m = _ERR016_RE.search(cp)
        if m:
            out.append(
                _violation(
                    "ERR-016",
                    "error",
                    i + 1,
                    f"xdm.event.{m.group(1)} does not exist in the XDM "
                    "schema. Cortex rejects this with 'unknown field'.",
                    "Fold start/end millisecond pairs into "
                    "xdm.event.duration via subtract(). Cortex sets "
                    "_time automatically -- there is no separate XDM "
                    "start/end pair.",
                )
            )
    return out


# --------------------------------------------------------------------
# ERR-017  Bare arraymap(arr, "@element") passthrough
# --------------------------------------------------------------------


_BARE_ARRAYMAP_RE = re.compile(
    r'arraymap\s*\(\s*([^,]+?)\s*,\s*"@element"\s*\)(?!\s*->)'
)
_PRIM_CTOR_RE = re.compile(
    r"^(?:arraycreate|split|regextract|arrayrange|arrayconcat)\s*\("
)
_PRIM_VAR_RE = re.compile(
    r"(?:^|[,\s|])\s*(_?[A-Za-z_]\w*)\s*=\s*"
    r"(?:arraycreate|split|regextract|arrayrange|arrayconcat)\s*\("
)


def _check_err017(joined_text: str, code_lines: List[str], line_starts: List[int]) -> List[dict]:
    out: List[dict] = []
    primitive_vars: set = set()
    for m in _PRIM_VAR_RE.finditer(joined_text):
        primitive_vars.add(m.group(1))

    seen_lines: set = set()
    for i, raw in enumerate(code_lines):
        cp = _strip_line_comment(raw)
        for m in _BARE_ARRAYMAP_RE.finditer(cp):
            arg = m.group(1).strip()
            if _PRIM_CTOR_RE.match(arg):
                continue
            bare = re.fullmatch(r"[A-Za-z_]\w*", arg)
            if bare and bare.group(0) in primitive_vars:
                continue
            if i in seen_lines:
                continue
            seen_lines.add(i)
            out.append(
                _violation(
                    "ERR-017",
                    "error",
                    i + 1,
                    'arraymap(arr, "@element") returns the original '
                    "struct array. The Cortex parser rejects this "
                    "when the input is an array of objects.",
                    'Project ONE scalar at a time: arraymap(arr -> [], '
                    '"@element" -> field_name).',
                )
            )
    return out


# --------------------------------------------------------------------
# ERR-018  Missing '-> []' cast on JSON-string column
# --------------------------------------------------------------------


_JSON_STRING_COLS = {
    "tags",
    "filters",
    "detail",
    "labels",
    "annotations",
    "metadata",
    "raw_event",
}

_ARRAY_FN_CALL_RE = re.compile(
    r"\b(arraymap|arrayfilter|arraystring|arraydistinct|array_length)\s*\(\s*"
    r"([A-Za-z_][\w]*)\b"
)


def _check_err018(code_lines: List[str]) -> List[dict]:
    out: List[dict] = []
    seen: set = set()
    for i, raw in enumerate(code_lines):
        cp = _strip_line_comment(raw)
        for m in _ARRAY_FN_CALL_RE.finditer(cp):
            col = m.group(2)
            if col not in _JSON_STRING_COLS:
                continue
            # Skip if followed by '-> []' or '-> field'.
            tail = cp[m.end():]
            if re.match(r"\s*->\s*(\[\s*\]|\w+)", tail):
                continue
            key = (i, col)
            if key in seen:
                continue
            seen.add(key)
            out.append(
                _violation(
                    "ERR-018",
                    "error",
                    i + 1,
                    f"JSON-string column '{col}' is passed to "
                    f"{m.group(1)}() without a '-> []' cast. The "
                    "Cortex parser rejects this with a type mismatch.",
                    f"Add the cast: {m.group(1)}({col} -> [], ...).",
                )
            )
    return out


# --------------------------------------------------------------------
# ERR-024  Sibling reference inside a single alter stage
# --------------------------------------------------------------------


_ASSIGN_RE = re.compile(r"^\s*(xdm\.[\w.]+|_[A-Za-z]\w*|[A-Za-z]\w*)\s*=")


def _check_err024(
    code_lines: List[str],
    stage_of: List[str],
    stage_start: List[int],
) -> List[dict]:
    out: List[dict] = []
    if not any(re.match(r"\s*\[MODEL:", ln) for ln in code_lines):
        return out

    # Collect assignment slots, paren-depth aware.
    depth = 0
    slots: List[dict] = []
    for i, raw in enumerate(code_lines):
        cp = _strip_line_comment(raw)
        start_depth = depth
        for ch in _strip_strings(cp):
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth = max(0, depth - 1)
        if stage_of[i] != "alter" or start_depth > 0:
            continue
        m = _ASSIGN_RE.match(cp)
        if not m:
            continue
        name = m.group(1)
        if name in _STAGE_KEYWORDS or name in ("_time", "_raw_log"):
            continue
        kind = "xdm" if name.startswith("xdm.") else ("_temp" if name.startswith("tmp_") else "bare")
        slots.append(
            {
                "name": name,
                "line": i + 1,
                "stage_start": stage_start[i],
                "kind": kind,
                "rhs_start": i,
                "rhs_end": i,
            }
        )

    slot_lines = {s["rhs_start"] for s in slots}
    for s in slots:
        end = len(code_lines) - 1
        for j in range(s["rhs_start"] + 1, len(code_lines)):
            if stage_start[j] != s["stage_start"]:
                end = j - 1
                break
            if j in slot_lines:
                end = j - 1
                break
        s["rhs_end"] = end

    # A sibling is anything ASSIGNED in the same alter stage -- a tmp_
    # temp or another xdm.* target. Cortex evaluates the whole stage in
    # parallel, so the mechanism is identical either way: the reader gets
    # the pre-stage value, not the one being assigned beside it. The xdm
    # case matters for a mirrored pair, where writing
    # `xdm.<side>.identity.<X> = xdm.<side>.user.<X>` is the intuitive
    # way to express "same value" and is silently wrong.
    sibling_defs = [s for s in slots if s["kind"] in ("_temp", "xdm")]
    reported: set = set()
    for consumer in slots:
        siblings = [
            t
            for t in sibling_defs
            if t["stage_start"] == consumer["stage_start"] and t["line"] != consumer["line"]
        ]
        if not siblings:
            continue
        rhs_text = "\n".join(
            _strip_line_comment(code_lines[k])
            for k in range(consumer["rhs_start"], consumer["rhs_end"] + 1)
        )
        # Drop the LHS prefix of the first line.
        rhs_body = re.sub(r"^\s*(?:xdm\.[\w.]+|_?[A-Za-z]\w*)\s*=", "", rhs_text)
        for sib in siblings:
            # The trailing guard stops a shorter path matching inside a
            # longer one: xdm.source.user must not match against
            # xdm.source.user.upn.
            pat = re.compile(
                r"(?<![\w.])" + re.escape(sib["name"]) + r"(?![\w.])"
            )
            if not pat.search(rhs_body):
                continue
            key = (consumer["line"], sib["name"])
            if key in reported:
                continue
            reported.add(key)
            out.append(
                _violation(
                    "ERR-024",
                    "error",
                    consumer["line"],
                    f"'{consumer['name']}' references sibling "
                    f"{'field' if sib['kind'] == 'xdm' else 'temp'} "
                    f"'{sib['name']}' assigned in the same alter "
                    "stage. Cortex evaluates all targets in one alter "
                    "in parallel, so this reads the PRE-stage value "
                    "rather than the one being assigned beside it, and "
                    f"is rejected as 'unknown field {sib['name']}'.",
                    (
                        f"Assign both from the same source expression "
                        f"instead of reading '{sib['name']}': a mirrored "
                        "pair repeats the derivation, it does not "
                        "reference its twin."
                        if sib["kind"] == "xdm"
                        else f"Split the alter stage: define "
                        f"'{sib['name']}' in stage N, reference it in "
                        "stage N+1."
                    ),
                )
            )
    return out


# --------------------------------------------------------------------
# ERR-027  MODEL reads an ingest-stamped or undefined underscore field
# --------------------------------------------------------------------


# Underscore fields that Cortex makes available to a MODEL rule without
# the rule assigning them. Everything else with a leading underscore is
# expected to be produced inside the rule (a modelled temp). A bare read
# of an underscore field that is NOT in this set and is never assigned a
# parser-independent value inside the rule is rejected statically as
# 'unknown field' -- the parser stamps it on a different (INGEST) rule,
# so it is absent from the dataset schema the MODEL validates against,
# and a coalesce(_anchor, fallback) wrapper does not help because the
# bare reference is rejected before the fallback can run.
_RESERVED_UNDERSCORE = {
    "_time",
    "_insert_time",
    "_raw_log",
    "_id",
    "_vendor",
    "_product",
    "_log_type",
    "_collector_name",
    "_collector_type",
    "_dataset",
    "_model",
    "_rule",
}

_USCORE_TOKEN = re.compile(r"(?<![A-Za-z0-9_])(_[A-Za-z]\w*)")
_USCORE_LHS = re.compile(r"^\s*(_[A-Za-z]\w*)\s*=(?!=)")

# Skill-authored scratch temps use the tmp_ prefix. The _ prefix is
# reserved by the platform for internal / system fields (_raw_log, _time,
# ...), so a rule must never CREATE a _-prefixed field -- ERR-028 blocks
# that, and _USCORE_LHS above stays purely to detect it. The dataflow
# checks (ERR-019 / 024 / 025 / 027, INFO-013) track tmp_ temps via these.
_TEMP_TOKEN = re.compile(r"(?<![A-Za-z0-9_])(tmp_[A-Za-z0-9_]+)")
_TEMP_LHS = re.compile(r"^\s*(tmp_[A-Za-z0-9_]+)\s*=(?!=)")
_ASSIGN_START = re.compile(r"^\s*[\w.]+\s*=(?!=)")


def _check_err027(
    code_lines: List[str],
    stage_of: List[str],
    stage_start: List[int],
) -> List[dict]:
    if not any(re.match(r"\s*\[MODEL:", ln) for ln in code_lines):
        return []

    cleaned = [_strip_strings(_strip_line_comment(ln)) for ln in code_lines]

    # 1. Collect underscore-LHS assignment slots inside alter stages, at
    #    paren-depth 0, with their RHS line span (mirrors ERR-024).
    depth = 0
    slots: List[dict] = []
    for i, cp in enumerate(cleaned):
        start_depth = depth
        for ch in cp:
            if ch in "([":
                depth += 1
            elif ch in ")]":
                depth = max(0, depth - 1)
        if stage_of[i] != "alter" or start_depth > 0:
            continue
        m = _TEMP_LHS.match(cp)
        if not m:
            continue
        slots.append({"name": m.group(1), "line": i, "stage_start": stage_start[i]})

    # An assignment's RHS runs until the next comma-separated alter term
    # (any LHS: underscore temp, tmp_*, or xdm.* path) or the end of the
    # stage. Stopping only at the next underscore slot would over-extend a
    # single-line assignment across later siblings and misread a self-ref.
    for s in slots:
        end = len(cleaned) - 1
        for j in range(s["line"] + 1, len(cleaned)):
            if stage_start[j] != s["stage_start"] or _ASSIGN_START.match(cleaned[j]):
                end = j - 1
                break
        s["rhs_end"] = end

    # 2. produced_clean: a field with at least one assignment whose RHS
    #    does not read the field itself (i.e. it is derived from raw
    #    columns, not lifted from its own parser-stamped value).
    assigned: set = set()
    produced_clean: set = set()
    for s in slots:
        assigned.add(s["name"])
        rhs = "\n".join(cleaned[s["line"]: s["rhs_end"] + 1])
        rhs = re.sub(r"^\s*[A-Za-z_]\w*\s*=", "", rhs, count=1)
        self_ref = re.search(
            r"(?<![A-Za-z0-9_])" + re.escape(s["name"]) + r"(?![A-Za-z0-9_])",
            rhs,
        )
        if not self_ref:
            produced_clean.add(s["name"])

    # 3. Reads: every tmp_ token that is not the single LHS token of its
    #    own line, recorded at first occurrence.
    first_read_line: dict = {}
    for i, cp in enumerate(cleaned):
        lhs = _TEMP_LHS.match(cp)
        lhs_name = lhs.group(1) if lhs else None
        lhs_skipped = False
        for m in _TEMP_TOKEN.finditer(cp):
            name = m.group(1)
            if name == lhs_name and not lhs_skipped:
                lhs_skipped = True
                continue
            first_read_line.setdefault(name, i)

    out: List[dict] = []
    for name, line_idx in sorted(first_read_line.items(), key=lambda kv: kv[1]):
        if name in _RESERVED_UNDERSCORE or name in produced_clean:
            continue
        if name in assigned:
            detail = (
                f"'{name}' is only ever assigned from its own value "
                f"(e.g. coalesce({name}, ...)), so it still reads the "
                "parser-stamped column."
            )
        else:
            detail = f"'{name}' is read but never assigned in this rule."
        out.append(
            _violation(
                "ERR-027",
                "error",
                line_idx + 1,
                f"MODEL rule reads underscore field '{name}' that is not "
                "produced from raw columns within the rule. "
                + detail
                + " Cortex validates MODEL rules statically against the "
                "dataset schema and rejects a parser-only field as "
                f"'unknown field {name}' before any coalesce() fallback "
                "runs.",
                "Make the MODEL self-sufficient: derive the value from "
                "raw dataset columns inside this rule. Drop the bare "
                f"'{name}' from a coalesce({name}, fallback) so only the "
                "modelled fallback remains, or remove the reference if no "
                "raw source exists.",
            )
        )
    return out


# --------------------------------------------------------------------
# Schema-aware + dataflow rules
# --------------------------------------------------------------------


def _is_model(code_lines: List[str]) -> bool:
    return any(re.match(r"\s*\[MODEL:", ln) for ln in code_lines)


_GC_RAW_HEADER_RE = re.compile(r'\s*\[MODEL:\s*dataset\s*=\s*"?(\w+)')


def _is_gc_raw(code_lines: List[str]) -> bool:
    """True when the MODEL header targets a ``_gc_raw`` dataset. ERR-025 --
    the concat-hidden shape -- is a hard block only on GoCortex ``_gc_raw``
    datasets; a plain ``_raw`` dataset tolerates it, so that check alone is
    scoped here to match Cortex. ERR-019 is NOT scoped: Cortex rejects an
    unused field regardless of dataset suffix, so ``_check_err019`` gates on
    ``_is_model`` only and never calls this. Saying otherwise sent a reader
    of parser-idioms.md looking for a false positive in a true one."""
    for ln in code_lines:
        m = _GC_RAW_HEADER_RE.match(ln)
        if m:
            return m.group(1).endswith("_gc_raw")
    return False


# ----- ERR-019  unused underscore temp (never reaches an xdm.* assignment)


def _check_err019(code_lines: List[str], df: dict) -> List[dict]:
    """A tmp_ temp that is defined but never READ anywhere in the rule --
    not on another temp's RHS, not in an if() / filter condition, not in
    an xdm.* assignment. Cortex rejects it on EVERY dataset ('Datamodel
    contains unused fields'), so this is a hard error on all MODEL rules.

    Sound by construction: if the temp's name appears anywhere except as
    its own assignment LHS it is treated as used, so a legitimate temp
    consumed through a coalesce() / if() chain is never flagged. (The older
    transitive-reach analysis mis-parsed multi-line if() conditions such as
    ``tmp_x = null`` as definitions, which produced false positives; this
    name-appearance check does not depend on paren-depth tracking.)"""
    if not _is_model(code_lines):
        return []
    # Count every tmp_ token across the rule (comments + string bodies
    # stripped). A temp that is USED -- on another RHS, in an if() /
    # filter condition (`tmp_x = "PERMIT"`), or in an xdm.* assignment --
    # appears at least twice: its definition plus the use. A temp that is
    # never referenced again appears exactly once. Counting is immune to
    # the def-vs-condition ambiguity (both `tmp_x = expr` forms count the
    # token) and to paren-depth / escaped-quote parsing pitfalls.
    counts: dict = {}
    defline: dict = {}   # tmp_name -> first definition line (1-indexed)
    for i, raw in enumerate(code_lines):
        cp = _strip_strings(_strip_line_comment(raw))
        for name in _TEMP_TOKEN.findall(cp):
            counts[name] = counts.get(name, 0) + 1
        m = _TEMP_LHS.match(cp)
        if m:
            defline.setdefault(m.group(1), i + 1)
    out: List[dict] = []
    for name, line in sorted(defline.items(), key=lambda kv: kv[1]):
        if counts.get(name, 0) > 1:
            continue
        out.append(
            _violation(
                "ERR-019",
                "error",
                line,
                f"Temp '{name}' is defined but never used -- it does not "
                "reach any xdm.* assignment or feed any other temp. Cortex "
                "rejects an unused field on every dataset ('Datamodel "
                "contains unused fields').",
                f"Map '{name}' to an xdm.* field (directly or through a "
                "temp that reaches one), or remove the extraction.",
            )
        )
    return out


# ----- ERR-025  orphan temp whose only consumer is inside concat/arraystring


_HIDING_FNS = ("concat", "arraystring")


def _inside_hiding_fn(full_text: str, abs_start: int) -> bool:
    """Walk back from a reference to find its enclosing call; True if that
    call (or an outer call) is concat() / arraystring()."""
    before = full_text[:abs_start]
    depth = 0
    k = len(before) - 1
    while k >= 0:
        ch = before[k]
        if ch == ")":
            depth += 1
        elif ch == "(":
            if depth == 0:
                head = before[:k]
                fm = re.search(r"([A-Za-z_]\w*)\s*$", head)
                if not fm:
                    return False
                if fm.group(1).lower() in _HIDING_FNS:
                    return True
                return _inside_hiding_fn(full_text, k)
            depth -= 1
        k -= 1
    return False


def _check_err025(code_lines: List[str]) -> List[dict]:
    if not _is_model(code_lines) or not _is_gc_raw(code_lines):
        return []
    cl: List[str] = []
    for raw in code_lines:
        cl.append("" if raw.lstrip().startswith("//") else raw.split("//", 1)[0])
    defs: List[dict] = []
    pd = 0
    for i, cp in enumerate(cl):
        start_depth = pd
        st = re.sub(r'"[^"]*"', '""', cp)
        st = re.sub(r"'[^']*'", "''", st)
        for ch in st:
            if ch == "(":
                pd += 1
            elif ch == ")":
                pd = max(0, pd - 1)
        if start_depth > 0:
            continue
        m = _TEMP_LHS.match(cp)
        if not m:
            continue
        defs.append({"name": m.group(1), "line": i + 1})
    if not defs:
        return []
    full = "\n".join(cl)
    offs: List[int] = []
    off = 0
    for ln in cl:
        offs.append(off)
        off += len(ln) + 1
    out: List[dict] = []
    for d in defs:
        rx = re.compile(r"\b" + re.escape(d["name"]) + r"\b")
        refs: List[int] = []
        for m in rx.finditer(full):
            li = 0
            for idx, o in enumerate(offs):
                if o <= m.start():
                    li = idx
                else:
                    break
            if li + 1 == d["line"]:
                continue
            refs.append(m.start())
        if not refs:
            continue
        if all(_inside_hiding_fn(full, r) for r in refs):
            out.append(
                _violation(
                    "ERR-025",
                    "error",
                    d["line"],
                    f"'{d['name']}' is only referenced inside concat() / "
                    "arraystring() bodies. Cortex's unused-field tracer does "
                    "not follow into these function bodies and reports it as "
                    "'unused field' on _gc_raw datasets.",
                    f"Inline the derivation of '{d['name']}' directly into "
                    "the concat() / arraystring() call, or drain it through a "
                    "bareword identity assignment to an xdm.* field before the "
                    "consumer.",
                )
            )
    return out


# ----- ERR-020  invented xdm.* assignment target (not a real leaf field)


def _edit_distance(a: str, b: str) -> int:
    if a == b:
        return 0
    la, lb = len(a), len(b)
    if not la:
        return lb
    if not lb:
        return la
    prev = list(range(lb + 1))
    for i in range(la):
        cur = [i + 1] + [0] * lb
        for j in range(lb):
            cost = 0 if a[i] == b[j] else 1
            cur[j + 1] = min(cur[j] + 1, prev[j + 1] + 1, prev[j] + cost)
        prev = cur
    return prev[lb]


def _check_err020(code_lines: List[str]) -> List[dict]:
    if not _is_model(code_lines):
        return []
    known = list(load_xdm_paths().keys())
    out: List[dict] = []
    seen: set = set()
    lhs_re = re.compile(r"^\s*(xdm\.[\w.]+)\s*=(?!=)")
    for i, raw in enumerate(code_lines):
        if raw.lstrip().startswith("//"):
            continue
        m = lhs_re.match(raw.split("//", 1)[0])
        if not m:
            continue
        path = m.group(1)
        if path in seen:
            continue
        seen.add(path)
        if xdm_path_exists(path):
            continue
        # A banned field is real but off-limits; ERR-029 owns it with a
        # precise message, so do not also flag it as an invented path.
        if is_banned_field(path):
            continue
        scored = sorted(known, key=lambda p: _edit_distance(path, p))[:3]
        hint = f" Closest matches: {', '.join(scored)}." if scored else ""
        out.append(
            _violation(
                "ERR-020",
                "error",
                i + 1,
                f"'{path}' is not a known XDM field. Cortex rejects "
                f"assignments to invented paths.{hint}",
                "Use a real XDM field from references/xdm-schema.md, or pick "
                "the closest semantic match above.",
            )
        )
    return out


# ----- ERR-029  assignment to a banned (internal-only) XDM field


def _check_err029(code_lines: List[str]) -> List[dict]:
    """Flag any assignment to a banned XDM path. A banned field is a real
    Cortex path that must never be mapped in a MODEL rule because it
    belongs to an internal / non-event data model (rejected at compile
    time with 'not part of the selected data model'). The registry is
    assets/banned_fields.json."""
    if not _is_model(code_lines):
        return []
    if not load_banned_fields():
        return []
    out: List[dict] = []
    seen: set = set()
    lhs_re = re.compile(r"^\s*(xdm\.[\w.]+)\s*=(?!=)")
    for i, raw in enumerate(code_lines):
        if raw.lstrip().startswith("//"):
            continue
        m = lhs_re.match(raw.split("//", 1)[0])
        if not m:
            continue
        path = m.group(1)
        if path in seen:
            continue
        seen.add(path)
        entry = banned_field(path)
        if entry is None:
            continue
        out.append(
            _violation(
                "ERR-029",
                "error",
                i + 1,
                f"'{path}' is a banned XDM field and must never be "
                f"assigned in a MODEL rule. {entry['reason']}",
                entry["alternative"]
                or "Remove the assignment; see references/banned-fields.md.",
            )
        )
    return out


# ----- WARN-014  quoted XDM_CONST value


_QUOTED_CONST_RE = re.compile(r'"(XDM_CONST\.[A-Z][A-Z0-9_]*)"')


def _check_warn014(code_lines: List[str]) -> List[dict]:
    out: List[dict] = []
    for i, raw in enumerate(code_lines):
        if raw.lstrip().startswith("//"):
            continue
        for m in _QUOTED_CONST_RE.finditer(raw.split("//", 1)[0]):
            out.append(
                _violation(
                    "WARN-014",
                    "warning",
                    i + 1,
                    f"XDM_CONST value {m.group(1)} is quoted. Cortex treats a "
                    "quoted constant as a string literal and drops the "
                    "mapping.",
                    f"Remove the quotes: {m.group(1)}.",
                )
            )
    return out


# ----- WARN-015  quoted dataset name in the MODEL header


_MODEL_QUOTED_DS = re.compile(r'\[MODEL:\s*dataset\s*=\s*"')


def _check_warn015(code_lines: List[str]) -> List[dict]:
    out: List[dict] = []
    for i, raw in enumerate(code_lines):
        if _MODEL_QUOTED_DS.search(raw):
            out.append(
                _violation(
                    "WARN-015",
                    "warning",
                    i + 1,
                    "Dataset name is quoted in the MODEL header. MODEL "
                    "declarations use an unquoted dataset name.",
                    'Write dataset=name_raw, not dataset="name_raw".',
                )
            )
    return out


# ----- WARN-017  leading pipe on the first stage after the MODEL header


def _check_warn017(code_lines: List[str]) -> List[dict]:
    out: List[dict] = []
    seen_model = False
    for i, raw in enumerate(code_lines):
        if re.match(r"\s*\[MODEL:", raw):
            seen_model = True
            continue
        if not seen_model:
            continue
        if not raw.strip() or raw.lstrip().startswith("//"):
            continue
        if raw.lstrip().startswith("|"):
            out.append(
                _violation(
                    "WARN-017",
                    "warning",
                    i + 1,
                    "The first stage after the MODEL header has a leading "
                    "pipe. Write 'alter' or 'filter' directly.",
                    "Remove the leading '|' on the first stage.",
                )
            )
        break
    return out


# ----- WARN-018  _time assigned in a MODEL rule


_TIME_ASSIGN_RE = re.compile(r"^\s*_time\s*=(?!=)")


def _check_warn018(code_lines: List[str]) -> List[dict]:
    if not _is_model(code_lines):
        return []
    out: List[dict] = []
    for i, raw in enumerate(code_lines):
        if raw.lstrip().startswith("//"):
            continue
        if _TIME_ASSIGN_RE.match(raw.split("//", 1)[0]):
            out.append(
                _violation(
                    "WARN-018",
                    "warning",
                    i + 1,
                    "_time is assigned in a MODEL rule. Cortex sets the event "
                    "timestamp during INGEST; MODEL rules must not assign "
                    "_time.",
                    "Remove the _time assignment.",
                )
            )
    return out


# ----- ERR-028  reserved _ namespace: skill temps must use the tmp_ prefix


def _check_err028(code_lines: List[str]) -> List[dict]:
    """A skill-authored scratch temp must use the ``tmp_`` prefix. The ``_``
    prefix is reserved by the platform for internal / system-generated
    fields (``_raw_log``, ``_time``, ``_message``, ...), so a rule must never
    CREATE a ``_``-prefixed field. Fires on any alter-stage LHS that assigns
    a ``_``-prefixed name; ``_time`` is exempt here because WARN-018 already
    governs the (also forbidden) ``_time`` assignment."""
    if not _is_model(code_lines):
        return []
    out: List[dict] = []
    for i, raw in enumerate(code_lines):
        if raw.lstrip().startswith("//"):
            continue
        m = _USCORE_LHS.match(_strip_line_comment(raw))
        if not m or m.group(1) == "_time":
            continue
        name = m.group(1)
        out.append(
            _violation(
                "ERR-028",
                "error",
                i + 1,
                f"'{name}' assigns a _-prefixed field. The _ prefix is "
                "reserved for platform / system-generated fields (_raw_log, "
                "_time, _message, ...); a skill-authored scratch temp must "
                "use the tmp_ prefix.",
                f"Rename '{name}' to 'tmp{name}' throughout the rule "
                f"(every definition and every read of '{name}').",
            )
        )
    return out


# ----- ERR-009 / ERR-010  terminal semicolon + no trailing comma


def _check_err009_010(code_lines: List[str]) -> List[dict]:
    last_idx = -1
    parts: List[str] = []
    for i, raw in enumerate(code_lines):
        cp = _strip_line_comment(raw)
        parts.append(cp)
        if cp.strip():
            last_idx = i
    if last_idx < 0:
        return []
    tail = "\n".join(parts).rstrip()
    if not tail.endswith(";"):
        return [
            _violation(
                "ERR-009",
                "error",
                last_idx + 1,
                "Rule does not end with a terminal semicolon. The Cortex IDE "
                "rejects a rule with no ';' at the end.",
                "End the rule with ';'.",
            )
        ]
    pre = tail[:-1].rstrip()
    if pre.endswith(","):
        return [
            _violation(
                "ERR-010",
                "error",
                last_idx + 1,
                "Trailing comma before the terminal semicolon. The last field "
                "assignment must not have a trailing comma.",
                "Remove the comma before ';'.",
            )
        ]
    return []


# ----- WARN-060  an empty item in a comma list

# Reported by the pack-building session (2026-11-11): a stray `,,` in the
# middle of an alter stage linted exit 0 with no code, and verify_rule.py
# dropped the empty item, so its output was byte-identical to the clean
# file's. A comma straight after the stage keyword, and one straight before
# the next '|' (a stage's last assignment deleted, its comma left behind),
# are the same defect. That the platform refuses an empty item is REASONED,
# not observed: no refusal, and no editor message for it, has been
# recorded. So this is a warning. This bundle does not add a new
# error-severity check on an unobserved parser premise; ERR-013, still an
# error pending the owner's severity decision, is why. A comma before the
# terminal ';' is ERR-010's and is not reported here. verify_rule.py
# refuses all of them in an alter stage.

_WARN060_LEADING_RE = re.compile(r"\|\s*[A-Za-z_]\w*\s*(,)")
_WARN060_TRAILING_RE = re.compile(r"(,)\s*\|")


def _warn060_head_re() -> "re.Pattern[str]":
    """A comma straight after the stage keyword that opens a pipeline, with
    no '|' before it: a block's first stage, at the start of the text or
    after a bracket header. Limited to the stage heads ERR-035 knows
    (_ERR035_STAGE_HEADS, defined further down), so a list line such as
    `    a,` is not read as a keyword."""
    words = "|".join(sorted(_ERR035_STAGE_HEADS, key=len, reverse=True))
    return re.compile(
        r"(?:\A|^[ \t]*\[(?:MODEL|RULE|INGEST|CONST)\b[^\]\n]*\])\s*"
        r"(?:" + words + r")\b\s*(,)", re.I | re.M)


def _check_warn060(code_lines: List[str]) -> List[dict]:
    """An empty item in a comma list at depth zero, outside literals,
    comments, parentheses and brackets, in any stage: two commas with only
    whitespace or comments between them, a comma straight after a stage
    keyword (a first stage's, with no '|' before it, included), or a comma
    straight before the next '|'. Reported on the line of the stray comma.
    Silent where the stretch touches a line whose lexing depends on what a
    backslash means (see _lexically_doubtful_lines), as ERR-035 is."""
    text = "\n".join(code_lines)
    masked = _mask_literals_and_comments(text)
    found: List[Tuple[int, int, str]] = []
    depth = 0
    open_comma: Optional[int] = None
    for i, ch in enumerate(masked):
        if ch in "([":
            depth += 1
            open_comma = None
        elif ch in ")]":
            depth = max(0, depth - 1)
            open_comma = None
        elif ch == ";":
            depth = 0
            open_comma = None
        elif ch == "," and depth == 0:
            if open_comma is not None:
                found.append((open_comma, i, "between"))
            open_comma = i
        elif not ch.isspace():
            open_comma = None
    for m in _WARN060_LEADING_RE.finditer(masked):
        found.append((m.start(), m.start(1), "leading"))
    for m in _warn060_head_re().finditer(masked):
        found.append((m.start(1), m.start(1), "leading"))
    for m in _WARN060_TRAILING_RE.finditer(masked):
        found.append((m.start(1), m.end(), "trailing"))
    if not found:
        return []
    doubtful = _lexically_doubtful_lines(text)
    what = {
        "between": "this comma closes an item with nothing in it but "
                   "whitespace or comments (a stray ',,')",
        "leading": "this comma opens the stage body with nothing before it",
        "trailing": "this comma ends the stage with nothing after it before "
                    "the next '|'",
    }
    out: List[dict] = []
    for lo_off, hi_off, kind in sorted(found):
        lo = text.count("\n", 0, lo_off) + 1
        hi = text.count("\n", 0, hi_off) + 1
        if any(ln in doubtful for ln in range(lo, hi + 1)):
            continue
        comma = hi_off if kind != "trailing" else lo_off
        out.append(_violation(
            "WARN-060", "warning", text.count("\n", 0, comma) + 1,
            f"An empty item in a comma list: {what[kind]}. That the platform "
            "refuses it is REASONED, not observed, so this warns rather than "
            "blocks. verify_rule.py refuses the rule rather than evaluate it "
            "as if the comma were not there.",
            "Delete the stray comma. It is usually left behind when an "
            "assignment is deleted.",
        ))
    return out


# ----- ERR-011  self-referencing xdm field


def _check_err011(code_lines: List[str]) -> List[dict]:
    out: List[dict] = []
    pat = re.compile(r"^\s*(xdm\.[\w.]+)\s*=(?!=)(.*)$")
    for i, raw in enumerate(code_lines):
        if raw.lstrip().startswith("//"):
            continue
        m = pat.match(_strip_line_comment(raw))
        if not m:
            continue
        lhs, rhs = m.group(1), m.group(2)
        if re.search(r"(?<![\w.])" + re.escape(lhs) + r"(?![\w])", rhs):
            out.append(
                _violation(
                    "ERR-011",
                    "error",
                    i + 1,
                    f"{lhs} references itself on the right-hand side of its "
                    "own assignment. Cortex rejects self-referencing XDM "
                    "fields.",
                    f"Assign {lhs} from a temp or raw column, not from "
                    f"coalesce({lhs}, ...) or any expression that reads "
                    f"{lhs}.",
                )
            )
    return out


# ----- WARN-035  array-typed XDM field assigned a scalar value


_WARN035_ASSIGN_RE = re.compile(r"^(xdm\.[\w.]+)\s*=\s*(.+?)\s*$")


def _check_warn035(code_lines: List[str], df: dict) -> List[dict]:
    if not _is_model(code_lines):
        return []
    known_array = df["array_typed"]
    out: List[dict] = []
    for i, raw in enumerate(code_lines):
        t = raw.lstrip()
        if t.startswith("//"):
            continue
        m = _WARN035_ASSIGN_RE.match(t.split("//", 1)[0])
        if not m:
            continue
        path = m.group(1)
        rhs = re.sub(r"[,;]\s*$", "", m.group(2).strip())
        if not rhs or rhs == "null" or "XDM_CONST." in rhs:
            continue
        if not xdm_path_is_array(path):
            continue
        if _rhs_is_array_typed(rhs, known_array):
            continue
        # Multi-line if(...arraycreate...) wrappers are common; defer when the
        # next few lines complete the array wrap.
        lookahead = " ".join(code_lines[i: i + 8])
        if re.search(r"\b(arraycreate|arrayconcat|arraymerge)\s*\(", lookahead) and re.search(
            r"\b(if|coalesce)\s*\(", rhs
        ):
            continue
        out.append(
            _violation(
                "WARN-035",
                "warning",
                i + 1,
                f"'{path}' is an Array-type XDM field but is assigned a "
                "scalar value. Wrap with arraycreate() or use an "
                "array-producing function so the shape matches the declared "
                "field.",
                f"Wrap the value: {path} = if(_value != null, "
                "arraycreate(_value), null).",
            )
        )
    return out


# ----- WARN-037  log-level word echoed into xdm.alert.severity


# A log-level word, only when it is the WHOLE quoted literal (so a value
# that merely contains "error", e.g. "Error Page Probe", is not flagged).
_LOG_LEVEL_VALUE_RE = re.compile(
    r'^"\s*(warning|warn|error|err|notice|debug)\s*"$', re.IGNORECASE
)
_SEVERITY_ASSIGN_START = re.compile(r"^\s*xdm\.alert\.severity\s*=(?!=)")
_ANY_ASSIGN_START = re.compile(r"^\s*(?:xdm\.[\w.]+|_[A-Za-z]\w*|[A-Za-z]\w*)\s*=(?!=)")
_FN_CALL_WRAP_RE = re.compile(r"^(if|coalesce)\s*\((.*)\)$", re.IGNORECASE | re.DOTALL)


def _depth_delta(text: str) -> int:
    """Net paren/bracket depth change for a line, string-aware."""
    d = 0
    for ch in _strip_strings(text):
        if ch in "([":
            d += 1
        elif ch in ")]":
            d -= 1
    return d


def _severity_value_log_levels(rhs: str) -> List[str]:
    """Log-level words used in VALUE positions of a severity RHS.

    A severity RHS is a direct literal, an ``if(cond, val, ..., default)``
    chain, or a ``coalesce(val, ...)``. Only the value positions matter:
    ``if(_level = "warning", ...)`` tests the vendor input (fine), whereas
    ``..., "Warning")`` echoes a log-level word into the band field (bad).
    Recurses into nested if() / coalesce() value branches.
    """
    rhs = re.sub(r"[,;]\s*$", "", rhs.strip()).strip()
    m = _FN_CALL_WRAP_RE.match(rhs)
    if m:
        fn = m.group(1).lower()
        args = _split_top_level_args(m.group(2))
        if fn == "coalesce":
            values = args
        else:  # if: values at odd indices, plus a trailing default if odd count
            values = [a for idx, a in enumerate(args) if idx % 2 == 1]
            if len(args) % 2 == 1 and args:
                values.append(args[-1])
        found: List[str] = []
        for v in values:
            found.extend(_severity_value_log_levels(v))
        return found
    mv = _LOG_LEVEL_VALUE_RE.match(rhs)
    return [mv.group(1)] if mv else []


def _check_warn037(code_lines: List[str]) -> List[dict]:
    """xdm.alert.severity is a band scale (Informational / Low / Medium /
    High / Critical), not a syslog level. A log-level word assigned to it
    -- directly or as an if-branch RESULT -- is a silent miscategorisation.
    Band it instead (see transformation-patterns.md log-level vocabulary).
    Comparison conditions (`_level = "warning"`) are the correct banding
    input and are not flagged."""
    out: List[dict] = []
    n = len(code_lines)
    i = 0
    while i < n:
        first = _strip_line_comment(code_lines[i])
        if _SEVERITY_ASSIGN_START.match(first):
            # Collect the assignment window: this line plus continuations,
            # tracking paren depth so an inner if() that spans several lines
            # is captured whole.
            window = [i]
            depth = _depth_delta(first)
            j = i + 1
            while j < n:
                cp = _strip_line_comment(code_lines[j])
                if not cp.strip():
                    j += 1
                    continue
                if depth <= 0 and (
                    _ANY_ASSIGN_START.match(cp)
                    or cp.lstrip().startswith("|")
                    or cp.strip() == ";"
                ):
                    break
                window.append(j)
                depth += _depth_delta(cp)
                j += 1
            rhs = "\n".join(_strip_line_comment(code_lines[k]) for k in window)
            rhs = re.sub(r"^\s*xdm\.alert\.severity\s*=", "", rhs, count=1)
            for word in _severity_value_log_levels(rhs):
                out.append(
                    _violation(
                        "WARN-037",
                        "warning",
                        i + 1,
                        f'xdm.alert.severity is assigned the log-level word '
                        f'"{word}". Severity is a band scale (Informational / '
                        "Low / Medium / High / Critical), not a syslog level, "
                        "so a log-level word there is a silent miscategorisation "
                        "downstream severity filters miss.",
                        "Band log-level vocabulary into proper severity bands "
                        "and map the raw level to xdm.event.log_level via "
                        "XDM_CONST.LOG_LEVEL_* -- see "
                        "references/transformation-patterns.md log-level "
                        "vocabulary.",
                    )
                )
            i = j
            continue
        i += 1
    return out


# ----- WARN-038  missing host.ipv4_addresses companion


_HOST_SIDES = ("source", "target", "intermediate")


_PAD_ADDRESS_RE = re.compile(r'^\s*""\s*$')


def _is_pad_address(rhs: str) -> bool:
    """True when the address expression can only ever yield the empty
    string -- a bare "" or an if() whose every value branch is "".

    An array built from a pad is arraycreate(""), which is junk. Asking
    for it converts a correct semantically-empty pad into a populated but
    meaningless value, so the advisory cannot apply."""
    body = rhs.strip().rstrip(",").strip()
    if _PAD_ADDRESS_RE.match(body):
        return True
    m = _IF_CALL_RE.match(body)
    if not m:
        return False
    close = _matching_paren(body, m.end() - 1)
    if close < 0:
        return False
    args = _split_top_level_args(body[m.end() : close])
    values = [a for idx, a in enumerate(args) if idx % 2 == 1]
    if len(args) % 2 == 1:
        values.append(args[-1])
    return bool(values) and all(_PAD_ADDRESS_RE.match(v) for v in values)


def _check_warn038(code_lines: List[str]) -> List[dict]:
    """A host is named (`xdm.<side>.host.hostname`) and an address is set
    (`xdm.<side>.ipv4`) with no `xdm.<side>.host.ipv4_addresses` companion.

    The companion only makes sense when both fields describe the SAME
    entity, and field presence cannot establish that. Two cases where they
    provably do not are suppressed: an address that is only ever a pad,
    and a hostname that also names the observer (the emitting device),
    which on a flow-bearing record is a different host from the flow
    endpoint. Everything else is raised as a QUESTION, not an instruction:
    a confident wrong fix here populates the field with a plausible but
    wrong address that passes every count-based check."""
    if not _is_model(code_lines):
        return []
    targets: dict = {}
    for i, raw in enumerate(code_lines):
        if raw.lstrip().startswith("//"):
            continue
        m = re.match(r"^\s*(xdm\.[\w.]+)\s*=(?!=)", raw.split("//", 1)[0])
        if m:
            targets.setdefault(m.group(1), i + 1)
    rhs_by_path = {a["path"]: a["rhs"] for a in _top_level_xdm_assignments(code_lines)}
    observer_temps = {
        t
        for path, rhs in rhs_by_path.items()
        if path.startswith("xdm.observer.")
        for t in re.findall(r"\b(\w+)\b", rhs)
    }
    out: List[dict] = []
    for side in _HOST_SIDES:
        hostname = f"xdm.{side}.host.hostname"
        ipv4 = f"xdm.{side}.ipv4"
        arr = f"xdm.{side}.host.ipv4_addresses"
        if not (hostname in targets and ipv4 in targets and arr not in targets):
            continue
        if _is_pad_address(rhs_by_path.get(ipv4, "")):
            continue
        # The hostname also names the observer, so it is the device that
        # EMITTED the record. On a flow-bearing record the flow endpoint
        # is a different host, and hanging its address off the emitter
        # would be wrong.
        host_temps = set(re.findall(r"\b(\w+)\b", rhs_by_path.get(hostname, "")))
        if host_temps & observer_temps:
            continue
        out.append(
            _violation(
                "WARN-038",
                "info",
                targets[hostname],
                f"{hostname} and {ipv4} are both set but the companion "
                f"{arr} is missing. IF the two name the SAME host, the "
                "array is a useful companion for host-based correlation. "
                "If they do not -- the hostname is the emitting device and "
                "the address is a flow endpoint, say -- this advisory does "
                "NOT apply and the array must not be added.",
                f"Name the entity each field describes before acting. Only "
                f"where they are the same host, add {arr} = if(<ip> != null, "
                "arraycreate(<ip>), null). Where they are not, record why in "
                "the rule header and leave the array unset: an address "
                "hung off the wrong host is populated, non-empty and "
                "wrong, and every host-based join would silently use it.",
            )
        )
    return out


# ----- INFO-013  over-mapping advisory (one temp across 3+ XDM families)


def _top_level_xdm_assignments(code_lines: List[str]) -> List[dict]:
    """Return [{path, line, rhs}] for each top-level `xdm.* =` assignment,
    capturing the full multi-line RHS window (paren-depth aware)."""
    cleaned = [_strip_line_comment(ln) for ln in code_lines]
    n = len(cleaned)
    out: List[dict] = []
    i = 0
    while i < n:
        cp = cleaned[i]
        m = re.match(r"^\s*(xdm\.[\w.]+)\s*=(?!=)", cp)
        if m:
            window = [i]
            depth = _depth_delta(cp)
            j = i + 1
            while j < n:
                c2 = cleaned[j]
                if not c2.strip():
                    j += 1
                    continue
                if depth <= 0 and (
                    _ANY_ASSIGN_START.match(c2)
                    or c2.lstrip().startswith("|")
                    or c2.strip() == ";"
                ):
                    break
                window.append(j)
                depth += _depth_delta(c2)
                j += 1
            rhs = "\n".join(cleaned[k] for k in window)
            rhs = re.sub(r"^\s*xdm\.[\w.]+\s*=", "", rhs, count=1)
            # The value ends at the statement's ';'. A ';' sharing the line
            # with the last assignment used to stay in its value, so `"";`
            # was not the literal `""` and every value check read past the
            # statement's last field (found 2026-10-28); and the window can
            # run on into the next statement's first line. Cut at the first
            # ';' outside a literal or a comment.
            semi = _mask_literals_and_comments(rhs).find(";")
            if semi >= 0:
                rhs = rhs[:semi]
            out.append({"path": m.group(1), "line": i + 1, "rhs": rhs})
            i = j
            continue
        i += 1
    return out


_IF_CALL_RE = re.compile(r"\bif\s*\(", re.IGNORECASE)


def _matching_paren(s: str, open_idx: int) -> int:
    """Index of the ')' closing the '(' at open_idx, ignoring parens that
    sit inside a double-quoted string. -1 when unbalanced."""
    depth = 0
    in_str = False
    i = open_idx
    while i < len(s):
        c = s[i]
        if in_str:
            if c == "\\":
                i += 2
                continue
            if c == '"':
                in_str = False
        elif c == '"':
            in_str = True
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _split_top_level_args(s: str) -> List[str]:
    """Split on commas at paren depth zero, outside quoted strings."""
    args: List[str] = []
    cur: List[str] = []
    depth = 0
    in_str = False
    i = 0
    while i < len(s):
        c = s[i]
        if in_str:
            cur.append(c)
            if c == "\\" and i + 1 < len(s):
                cur.append(s[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
        elif c == '"':
            in_str = True
            cur.append(c)
        elif c == "(":
            depth += 1
            cur.append(c)
        elif c == ")":
            depth -= 1
            cur.append(c)
        elif c == "," and depth == 0:
            args.append("".join(cur))
            cur = []
        else:
            cur.append(c)
        i += 1
    args.append("".join(cur))
    return args


def _value_positions_only(expr: str) -> str:
    """Return expr with the CONDITION arguments of every if() removed, so
    only the positions whose VALUE reaches the field remain.

    A temp that appears solely in a condition is a gate: it decides
    WHETHER a field is populated, never what the field holds. Conditional
    padding is the prescribed idiom for claiming a story only where its
    mandatory set can be populated, and one boolean gate legitimately
    conditions fields across several entity families. Counting a gate by
    the families it conditions therefore flags correct code."""
    out: List[str] = []
    i = 0
    while i < len(expr):
        m = _IF_CALL_RE.search(expr, i)
        if not m:
            out.append(expr[i:])
            break
        out.append(expr[i : m.start()])
        open_idx = m.end() - 1
        close_idx = _matching_paren(expr, open_idx)
        if close_idx < 0:
            out.append(expr[m.start() :])
            break
        args = _split_top_level_args(expr[open_idx + 1 : close_idx])
        # if(cond, val [, cond, val]... [, default]) -- values sit at the
        # odd indices, and an odd argument count means a trailing default.
        values = [a for idx, a in enumerate(args) if idx % 2 == 1]
        if len(args) % 2 == 1:
            values.append(args[-1])
        out.append("if(" + ", ".join(_value_positions_only(v) for v in values) + ")")
        i = close_idx + 1
    return "".join(out)


# ----- WARN-057  identity mirror defects (recommended tier)

# The six leaves the authentication story names, mirrored between the
# user.* and identity.* families. Canonical source: the "Recommended
# fields (the identity mirror)" table in references/authentication-
# mapping.md. Mirrored in profile_log.py and scaffold_rule.py; the
# three-way sync is pinned by a test.
_IDENTITY_MIRROR_LEAVES = (
    "upn",
    "identity_type",
    "user_type",
    "username",
    "identifier",
    "domain",
)

_MIRROR_SIDES = ("source", "target", "intermediate")


def _normalise_rhs(rhs: str) -> str:
    """Collapse an RHS to compare two derivations for sameness. Whitespace
    and a trailing comma carry no meaning across a line break, so a mirror
    reformatted by an author is still the same derivation."""
    return re.sub(r"\s+", "", rhs.strip().rstrip(",").strip())


def _check_warn057(code_lines: List[str]) -> List[dict]:
    """The identity mirror is a RECOMMENDED tier: a rule that maps
    xdm.<side>.user.<X> is encouraged to also map xdm.<side>.identity.<X>
    from the same derivation, so the Identity data model populates.

    ABSENCE IS NEVER FLAGGED, deliberately and permanently. Every rule in
    this bundle and every rule shipped before this tier existed maps
    user.* without a mirror; a check that fired on that would report a
    finding on correct, complete work and teach authors to mute it. What
    IS reported is a mirror that is present and WRONG, in the two shapes
    that are decidable from the rule text:

      (a) identity.<X> assigned with no user.<X> on the same side in the
          same block. The recommendation is APPEND, never replace, and
          five of these six leaves are mandatory-set members -- so a rule
          that moved the assignment across has dropped a mandatory field
          to satisfy a recommendation, which is strictly worse than
          ignoring the tier.

      (b) both assigned, from different derivations. A pair is one fact
          written twice; two derivations mean one of them is wrong, and
          because both fields are populated nothing downstream can tell
          which. This is reported as a QUESTION rather than an
          instruction -- a deliberate divergence is conceivable (a rule
          that genuinely knows a different value belongs on one side) and
          the linter cannot see the intent, only the difference.

    Advisory (info severity), one finding per side per block."""
    if not _is_model(code_lines):
        return []
    assigns = _top_level_xdm_assignments(code_lines)
    by_path = {a["path"]: a for a in assigns}
    out: List[dict] = []
    for side in _MIRROR_SIDES:
        for leaf in _IDENTITY_MIRROR_LEAVES:
            ident = by_path.get(f"xdm.{side}.identity.{leaf}")
            if ident is None:
                continue  # absence is not a finding, ever
            user = by_path.get(f"xdm.{side}.user.{leaf}")
            if user is None:
                out.append(
                    _violation(
                        "WARN-057",
                        "warning",
                        ident["line"],
                        f"xdm.{side}.identity.{leaf} is assigned but "
                        f"xdm.{side}.user.{leaf} is not. The identity "
                        "mirror is APPENDED beside the user field, never "
                        "written instead of it: the user field is what the "
                        "mandatory authentication set, the story "
                        "correlation key and every existing consumer read. "
                        "As written this rule has moved the value onto a "
                        "surface most content does not query yet.",
                        f"Add xdm.{side}.user.{leaf} with the SAME "
                        "right-hand side and keep both. See the "
                        "'Recommended fields (the identity mirror)' "
                        "section of references/authentication-mapping.md.",
                    )
                )
                continue
            # An identity field whose RHS is exactly a read of its own
            # user twin carries the same value by construction, so it is
            # not a divergence. Where that read sits in the SAME alter
            # stage it is structurally broken and ERR-024 owns it --
            # reporting a divergence there too would send the author
            # hunting for a value mismatch that does not exist.
            if _normalise_rhs(ident["rhs"]) == f"xdm.{side}.user.{leaf}":
                continue
            if _normalise_rhs(ident["rhs"]) != _normalise_rhs(user["rhs"]):
                out.append(
                    _violation(
                        "WARN-057",
                        "warning",
                        ident["line"],
                        f"xdm.{side}.user.{leaf} and "
                        f"xdm.{side}.identity.{leaf} are both assigned, "
                        "from DIFFERENT derivations. A mirrored pair is one "
                        "fact written twice, so IF these are meant to carry "
                        "the same value, one of them is wrong and both are "
                        "populated -- nothing downstream can tell which. If "
                        "they are deliberately different values, this "
                        "advisory does NOT apply and the pair should stay "
                        "as it is.",
                        "Decide which derivation is the correct one for "
                        "this fact before editing. Where they should "
                        "match, give both the same right-hand side -- "
                        "assign the same temp, or repeat the same "
                        "expression, since a rule cannot read a sibling "
                        "xdm.* field. Where they should not, record why in "
                        "the rule header.",
                    )
                )
    return out


def _check_info013(code_lines: List[str]) -> List[dict]:
    """A single underscore temp consumed by xdm.* assignments across 3+
    distinct top-level XDM categories is usually over-mapping (forcing one
    value into unrelated field families). Advisory only -- the documented
    source<->target mirror (two categories) is excluded."""
    if not _is_model(code_lines):
        return []
    # `event` and `observer` are metadata sinks, not entity families:
    # xdm.event.description legitimately summarises many temps, and the
    # observer is the device, so neither counts toward over-mapping.
    metadata_cats = {"event", "observer"}
    temp_cats: dict = {}
    temp_line: dict = {}
    for a in _top_level_xdm_assignments(code_lines):
        parts = a["path"].split(".")
        cat = parts[1] if len(parts) > 1 else a["path"]
        if cat in metadata_cats:
            continue
        for m in _TEMP_TOKEN.finditer(_value_positions_only(a["rhs"])):
            name = m.group(1)
            temp_cats.setdefault(name, set()).add(cat)
            temp_line.setdefault(name, a["line"])
    out: List[dict] = []
    for name in sorted(temp_cats, key=lambda nm: temp_line[nm]):
        cats = temp_cats[name]
        if len(cats) >= 3 and cats != {"source", "target"}:
            cat_list = ", ".join("xdm." + c for c in sorted(cats))
            out.append(
                _violation(
                    "INFO-013",
                    "info",
                    temp_line[name],
                    f"Temp '{name}' is mapped across {len(cats)} XDM categories "
                    f"({cat_list}). Spreading one value over unrelated field "
                    "families is usually over-mapping -- confirm each target "
                    "genuinely holds this value.",
                    "Map the value only to the fields it truly belongs to. The "
                    "source <-> target mirror (two categories) is the one "
                    "routine multi-family case.",
                )
            )
    return out


# ----- WARN-039  raw payload dumped into xdm.event.description


def _check_warn039(code_lines: List[str]) -> List[dict]:
    """xdm.event.description is the analyst summary, not a payload sink.
    Assigning the whole ingested payload to it -- via `_raw_log` or by
    serialising an object with `to_json_string(...)` -- buries data that
    belongs in structured fields and defeats structured search. A correct
    description is a concat() over scalar temps and touches neither."""
    if not _is_model(code_lines):
        return []
    out: List[dict] = []
    for a in _top_level_xdm_assignments(code_lines):
        if a["path"] != "xdm.event.description":
            continue
        rhs = a["rhs"]
        if re.search(r"(?<![A-Za-z0-9_])_raw_log(?![A-Za-z0-9_])", rhs):
            trigger = "_raw_log"
        elif re.search(r"\bto_json_string\s*\(", rhs):
            trigger = "to_json_string(...)"
        else:
            continue
        out.append(
            _violation(
                "WARN-039",
                "warning",
                a["line"],
                f"xdm.event.description is assigned the whole payload via "
                f"{trigger}. The description is the analyst summary, not a "
                "payload sink -- dumping the raw log there buries data that "
                "belongs in structured fields and defeats structured search.",
                "Build the description with concat() over the identifying "
                "scalar fields, and map the rest of the payload to their own "
                "structured XDM homes. Never put _raw_log or to_json_string() "
                "in the description.",
            )
        )
    return out


# ----- WARN-040 / WARN-041  syslog envelope discipline


# A regextract(_raw_log, "PATTERN") call; group(1) is the raw pattern text
# with backslashes preserved. Header patterns sit on one physical line.
_REGEXTRACT_RAW_RE = re.compile(
    r'regextract\s*\(\s*_raw_log\s*,\s*"((?:\\.|[^"\\])*)"'
)

# A syslog positional timestamp header expressed as a regex: a month-name
# or RFC 5424 version token, a day number, then a clock. Matched against
# the pattern TEXT, so the metacharacters appear as literal backslash
# sequences. Tolerant of the common spellings ([A-Za-z]{3} or \w{3};
# \d+ or \d{1,2}; [\d:]+ or \d\d:\d\d).
_SYSLOG_HDR_SIG = re.compile(
    r"(?:\[A-Za-z\]\{3\}|\\w\{3\}|>\\w\+)"  # month name / 5424 version token
    r".{0,12}?\\d"                          # a day digit soon after
    r".{0,18}?"
    r"(?:\[\\d:\]|\\d\{1,2\}:\\d|\\d\\d:\\d|:\\d\{2\})"  # a clock fragment
)

# The PRI-capturing regextract is the only canonical pattern that opens a
# capture group immediately after the priority token: ^<(\d{1,3})>. The
# relay-aware variant skips a prepended relay/transport header with a
# greedy prefix and captures the innermost origin PRI: ^.*<(\d{1,3})>...
_PRI_CAPTURE_PREFIX = "^<("
_PRI_CAPTURE_PREFIX_RELAY = "^.*<("

# A syslog envelope capture opens either on the priority token (^<...) or
# behind a greedy relay-prefix (^.*...) that absorbs any prepended
# relay/transport header. Either way it is prepend-robust, so it must never
# be flagged as vendor-anchored (WARN-040) or prepend-fragile (ERR-030).
# A sanctioned envelope anchor: ^< (the PRI at the start of a direct
# line) or ^.* (the greedy relay-skipping prefix). The `<` is commonly
# written escaped as `\<` in XQL, which is the same anchor, so tolerate
# the backslash -- otherwise a correctly written envelope capture is
# flagged as prepend-fragile.
_ENVELOPE_ANCHOR_RE = re.compile(r"^\^(?:\\?<|\.\*)")

# A greedy rest-of-line capture group -- (.*), (.+), (.*?) etc. Combined
# with a ^ anchor this is the "everything after the header" body grab that
# breaks the moment the header is absent (direct) or duplicated (relayed).
_GREEDY_REST_RE = re.compile(r"\(\.[*+]\??\)")

# Recipe 17's key captures, as written inside an XQL string. From the
# line start a quote-aware scan crosses whole quoted values (a quote opens
# a run only at a value's start) and stops before the key: after a key
# boundary on a space-delimited line, after the delimiter on a comma or
# semicolon line, or at the line's first key. None of it assumes an offset
# or a prefix, so a relay header passes through like any other text, and
# the key -- a literal token followed by its separator and the capture --
# is the anchor. Exempt from ERR-030 in exactly these shapes, and in
# 2.20.0's (_R17_LEGACY_PREFIXES), which WARN-065 reports.
_R17_QS = r'\"(?:[^\"]|\"\")*\"'
_R17_QS_WS = r'\"[^\"]*\"'


def _r17_scan(openers: str, stop: str = "", legacy: bool = False) -> str:
    o, x = openers, stop
    run = _R17_QS if ":" in openers else _R17_QS_WS
    if legacy:
        # 2.20.0's scan: the opener alternative took no quote after a
        # value's first character.
        return (r'(?:[' + o + r']\s*' + run + r'(?:\s+' + run + r')*'
                + r'|[' + o + r']\s*[^\"\s' + x + r']'
                + r'|[^\"' + o + x + r']'
                + r'|[^' + o + r'\s\"' + x + r']\s*\"+|^\"+)*?')
    return (r'(?:[' + o + r']\s*' + run + r'(?:\s+' + run + r')*'
            + r'|[' + o + r']\s*[^\"\s' + o + x + r'](?:\s*\"+)?'
            + r'|[' + o + r']\s*[' + o + r'](?:\s*' + run + r'(?:\s+' + run + r')*)?'
            + r'|[^\"' + o + x + r']'
            + r'|[^' + o + r'\s\"' + x + r']\s*\"+|^\"+)*?')


# The space-delimited shape (its scan opens quotes after = only; a later
# key follows a space, an empty value or a quoted value), then the comma
# and semicolon shapes: the scan and the delimiter, an empty value's
# separator included, or the first key of the line or of the first
# segment, or the line start for a key of several words.
_R17_EQ_FIRST = (r'(?:\"?(?:[^=\"]|\[[^\]=]*(?:=\"[^\"]*\"[^\]=]*)+\])*?'
                 r'[^\w.=-])?')
_R17_EQ_FIRST_LEGACY = (r'(?:\"?(?:[^=\"]|\[[^\]=]*(?:=\"[^\"]*\"[^\]=]*)+\])*?'
                        r'[^\w.-])?')
_R17_PREFIXES = (
    r'^(?:' + _r17_scan("=") + r'(?:\s|=\s+|=' + _R17_QS_WS + r'[,;]?)|' + _R17_EQ_FIRST + r')',
) + tuple(
    r'^(?:' + _r17_scan("=:") + r'(?:[=:]\s*)?' + d + r'\s*|' + first + r')'
    for d in (";", ",")
    for first in (_R17_EQ_FIRST, _r17_scan("=:", d) + r'(?:^|[^\w.-])', r'\s*')
)
# The same captures as 2.20.0's scaffold wrote them: a scan that strands
# a quote straight after a value's first character and an empty value's
# separator, and a first-key boundary that may be `=`. They assume no
# offset either, so ERR-030 still exempts them; WARN-065 asks for the rule
# to be scaffolded again.
_R17_LEGACY_PREFIXES = (
    r'^(?:' + _r17_scan("=", legacy=True) + r'(?:\s|=' + _R17_QS_WS + r'[,;]?)|' + _R17_EQ_FIRST_LEGACY + r')',
) + tuple(
    r'^(?:' + _r17_scan("=:", legacy=True) + d + r'\s*|' + first + r')'
    for d in (";", ",")
    for first in (_R17_EQ_FIRST_LEGACY, _r17_scan("=:", d, legacy=True) + r'(?:^|[^\w.-])', r'\s*')
)
# The key, bare or with its case pinned by a scoped (?-i:...).
_R17_KEY_RE = re.compile(
    r"(?:\(\?-i:[A-Za-z_](?:[\w -]|\\.)*?\)|[A-Za-z_](?:[\w -]|\\.)*?)(?:=|\\s\*:)\(")


def _top_level_alternation(pat: str) -> bool:
    """A `|` outside every group, or a `^` after the key, in what follows a
    Recipe 17 key: either would let a second, offset-bound capture ride on
    the exemption."""
    depth, i, n = 0, 0, len(pat)
    in_class = False
    while i < n:
        ch = pat[i]
        if ch == "\\":
            i += 2
            continue
        if in_class:
            in_class = ch != "]"
        elif ch == "[":
            in_class = True
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif ch == "|" and depth == 0:
            return True
        elif ch == "^" and depth == 0:
            return True
        i += 1
    return False


def _is_quote_scan_key_capture(pat: str, prefixes=None) -> bool:
    """True for a Recipe 17 key capture: one of the scan prefixes above,
    then a literal key token, its separator and the capture group. The
    current and the 2.20.0 shapes both qualify unless ``prefixes`` names
    one set."""
    for prefix in (prefixes if prefixes is not None
                   else _R17_PREFIXES + _R17_LEGACY_PREFIXES):
        if pat.startswith(prefix):
            rest = pat[len(prefix):]
            if bool(_R17_KEY_RE.match(rest)) and not _top_level_alternation(rest):
                return True
    return False


def _is_legacy_r17_capture(pat: str) -> bool:
    """A Recipe 17 key capture as 2.20.0's scaffold wrote it, and not as
    the current scaffold writes it."""
    return (_is_quote_scan_key_capture(pat, _R17_LEGACY_PREFIXES)
            and not _is_quote_scan_key_capture(pat, _R17_PREFIXES))


def _check_warn040(code_lines: List[str]) -> List[dict]:
    """A syslog header parsed with a vendor-anchored or positional regex
    instead of the PRI-anchored envelope idiom. Fires when a
    regextract(_raw_log, ...) pattern carries a syslog timestamp-header
    signature but is not anchored on the priority token (^<...). The
    canonical idiom in references/syslog-envelope.md always anchors on
    ^<\\d{1,3}>, so it is never flagged."""
    if not _is_model(code_lines):
        return []
    out: List[dict] = []
    for i, raw in enumerate(code_lines):
        cp = _strip_line_comment(raw)
        for m in _REGEXTRACT_RAW_RE.finditer(cp):
            pat = m.group(1)
            if _ENVELOPE_ANCHOR_RE.match(pat):
                # PRI-anchored, optionally behind a greedy relay-prefix.
                continue
            if not _SYSLOG_HDR_SIG.search(pat):
                continue
            out.append(
                _violation(
                    "WARN-040",
                    "warning",
                    i + 1,
                    "Syslog header parsed with a vendor-anchored or "
                    "positional regex. The header layout shifts between "
                    "sources, so this breaks on the next vendor and "
                    "discards the priority value entirely.",
                    "Anchor on the priority token instead: capture the host "
                    "with the RFC 3164 + RFC 5424 coalesce keyed on "
                    "^<\\d{1,3}> -- see references/syslog-envelope.md.",
                )
            )
    return out


def _check_warn041(code_lines: List[str]) -> List[dict]:
    """The syslog priority is captured but never decoded. Fires when a
    regextract anchors and captures the PRI (^<(\\d...)) yet the rule
    assigns neither xdm.event.log_level nor xdm.alert.severity anywhere.
    The priority is the one severity signal every syslog record carries;
    capturing it and dropping its severity wastes that floor."""
    if not _is_model(code_lines):
        return []
    pri_line = None
    for i, raw in enumerate(code_lines):
        cp = _strip_line_comment(raw)
        for m in _REGEXTRACT_RAW_RE.finditer(cp):
            pat = m.group(1)
            if pat.startswith(_PRI_CAPTURE_PREFIX) or pat.startswith(
                _PRI_CAPTURE_PREFIX_RELAY
            ):
                pri_line = i + 1
                break
        if pri_line is not None:
            break
    if pri_line is None:
        return []
    for raw in code_lines:
        cp = _strip_line_comment(raw)
        if re.match(
            r"\s*(?:xdm\.event\.log_level|xdm\.alert\.severity)\s*=(?!=)", cp
        ):
            return []
    return [
        _violation(
            "WARN-041",
            "warning",
            pri_line,
            "The syslog priority is captured but never decoded into "
            "xdm.event.log_level or xdm.alert.severity. The priority is the "
            "one severity signal every syslog record carries, so capturing "
            "it and dropping its severity loses that floor.",
            "Decode the priority (facility = PRI div 8, severity = PRI mod "
            "8) and use it as the fallback: coalesce(<payload severity>, "
            "_pri_sev_band) -- see references/syslog-envelope.md.",
        )
    ]


# ----- WARN-061  an ISO 8601 timestamp class that admits no Z

# RFC 5424 section 6.2.3 lets TIME-OFFSET be "Z", so 2026-06-18T07:12:09Z
# is a valid TIMESTAMP. A pattern that steps over it with a class after
# the `\d{2}T` that admits no Z stops before the Z, the `\s+` after it
# cannot match, and every capture keyed past the timestamp -- host,
# APP-NAME, PROCID, MSGID, a positional MSG -- comes back null on a
# record stamped in UTC. That is regex semantics, not an engine premise.
# Reported by the pack-building session (2026-11-11); this bundle's own
# syslog-envelope.md taught the class until 2.18.1. A warning, because a
# source that never stamps in UTC loses nothing.
# The day before the T is one or two digit atoms, `\d` or `[0-9]`, each
# with or without a quantifier (`\d{2}`, `\d{1,2}`, `\d+`, `\d\d`,
# `[0-9][0-9]`). The T may be written `t`, or as a class of T, t and
# space holding a T (`[Tt]`, `[T]`, `[T ]`, `[Tt ]`), because regextract
# folds case (OBSERVED 2026-11-11), and any of those may sit alone in a
# group, `(?:T)` or `(T)`. Optional whitespace (`\s*`, `\s?`, ` *`, ` ?`)
# may follow it. Date groups may close just before the T, and any number
# of groups -- plain, non-capturing or named -- may open between the T and
# the class (2.18.1 third review, F14; fourth review, F19; split review,
# F12; split re-review, F6).
_WARN061_T = r"(?:[Tt]|\[[Tt ]*[Tt][Tt ]*\])"
_WARN061_WS = r"(?:\\s[*?]| [*?])?"
_WARN061_TS_RE = re.compile(
    r"(?:(?:\\d|\[0-9\])(?:\{\d*,?\d*\}|[+*])?){1,2}\)*"
    r"(?:" + _WARN061_T + r"|\((?:\?:)?" + _WARN061_T + r"\))"
    + _WARN061_WS + r"(?:\((?:\?(?::|P?<\w+>))?)*" + _WARN061_WS + r"(\[)")
_WARN061_QUANT_RE = re.compile(r"[+*]\??|\{\d*,?\d*\}\??")


def _class_end(pattern: str, start: int) -> int:
    """Offset just past the character class opening at ``start`` (a
    '['), or -1 when it is not closed. A ']' first in the class, or first
    after '^', is a literal; a backslash escapes the next character."""
    j = start + 1
    if j < len(pattern) and pattern[j] == "^":
        j += 1
    if j < len(pattern) and pattern[j] == "]":
        j += 1
    while j < len(pattern):
        if pattern[j] == "\\":
            j += 2
            continue
        if pattern[j] == "]":
            return j + 1
        j += 1
    return -1


_WARN061_TOKEN_QUANT_RE = re.compile(r"[*+?]\??|\{\d*,?\d*\}\??")


def _group_close(rest: str) -> int:
    """Offset of the ')' that closes the group ``rest`` sits in, or -1 when
    ``rest`` is at the top level. Escapes and classes are stepped over."""
    depth, k = 0, 0
    while k < len(rest):
        ch = rest[k]
        if ch == "\\":
            k += 2
            continue
        if ch == "[":
            k = _class_end(rest, k)
            if k < 0:
                return -1
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            if depth == 0:
                return k
            depth -= 1
        k += 1
    return -1


# Z-stamped timestamps a sibling alternative is tried against.
_Z_STAMPED = ("2026-06-18T07:12:09Z h1 x", "2026-06-18T07:12:09.512Z h1 x",
              "<13>1 2026-06-18T07:12:09Z h1 x", "<13>2026-06-18T07:12:09Z h1 x")


# A scoped-flag opener, `(?i:` or `(?i-s:`, opens a group as `(?:` does
# (final check, F5: read as part of the alternative, it did not compile,
# and the class was excused unjudged).
_WARN061_OPENER_RE = re.compile(
    r"\((?:\?(?:[:=!]|<[=!]|P?<\w+>|[a-zA-Z]+(?:-[a-zA-Z]+)?:|-[a-zA-Z]+:))?")


def _path_text(pattern: str, start: int, end: int) -> str:
    """``pattern[start:end]`` as the text a match runs through on its way
    to ``end``, balanced so it compiles: a group closed before ``end`` is
    kept whole, a group still open at ``end`` gives only its alternative
    that holds ``end``, without its opener, and a '|' at the outer level
    drops what came before it. Escapes and classes are copied whole."""
    frames = [["", ""]]  # per open group: [whole text, current alternative]
    openers: List[str] = []
    k = start
    while k < end:
        ch = pattern[k]
        if ch == "\\":
            piece, k = pattern[k:k + 2], k + 2
        elif ch == "[":
            close = _class_end(pattern, k)
            if close < 0 or close > end:
                return frames[0][1]
            piece, k = pattern[k:close], close
        elif ch == "(":
            flags = re.match(r"\(\?[a-zA-Z]*(?:-[a-zA-Z]+)?\)", pattern[k:])
            if flags:
                piece, k = flags.group(0), k + flags.end()
            else:
                m = _WARN061_OPENER_RE.match(pattern, k)
                openers.append(m.group(0))
                frames.append(["", ""])
                k = m.end()
                continue
        elif ch == ")" and len(frames) > 1:
            whole = frames.pop()[0]
            piece, k = openers.pop() + whole + ")", k + 1
        elif ch == "|":
            frames[-1][0] += "|"
            frames[-1][1] = ""
            k += 1
            continue
        else:
            piece, k = ch, k + 1
        frames[-1][0] += piece
        frames[-1][1] += piece
    return "".join(f[1] for f in frames)


def _regex_tokens(text: str) -> List[str]:
    """``text`` cut into its outer tokens, each with its quantifier: a
    group, a class, an escape or one character."""
    out, k = [], 0
    while k < len(text):
        ch = text[k]
        if ch == "\\":
            end = k + 2
        elif ch == "[":
            end = _class_end(text, k)
            if end < 0:
                return out + [text[k:]]
        elif ch == "(":
            close = _group_close(text[k + 1:])
            end = k + 2 + close if close >= 0 else len(text)
        else:
            end = k + 1
        q = _WARN061_TOKEN_QUANT_RE.match(text, end)
        if q:
            end = q.end()
        out.append(text[k:end])
        k = end
    return out


def _sibling_starts(pattern: str, group_open: int, class_start: int,
                    z: str) -> Optional[set]:
    """Where, in the Z-stamped string ``z``, the alternative that holds
    the class can begin in the group opening at ``group_open``, and so
    where a sibling standing in for it must begin (split re-review, F2).
    Derived from the pattern: the alternative's own text up to the class
    must run from there to the T (so an alternative that opens after the
    T begins just past it, and one holding the date or the whitespace
    before it begins there), and the text before the group must be able
    to end there. Each is tried whole first and then with its leading
    tokens dropped, one at a time, so a prefix the Z-stamped strings do
    not carry (a vendor's literal, a `^`) narrows the starts only where it
    can match. None when the alternative's text does not compile."""
    body = _WARN061_OPENER_RE.match(pattern, group_open).end() if group_open >= 0 else 0
    head = _path_text(pattern, body, class_start)
    t = z.index("T", z.index("2026"))
    starts: set = set()
    tokens = _regex_tokens(head)
    for drop in range(len(tokens) + 1):
        try:
            rx = re.compile("(?:" + "".join(tokens[drop:]) + ")", re.IGNORECASE)
        except re.error:
            return None
        starts = {k for k in range(t + 2) if rx.fullmatch(z, k, t + 1)}
        if starts:
            break
    pre = _regex_tokens(_path_text(pattern, 0, group_open))
    for drop in range(len(pre) + 1):
        try:
            rx = re.compile("(?:" + "".join(pre[drop:]) + ")", re.IGNORECASE)
        except re.error:
            return starts
        ends = {k for k in starts if any(rx.fullmatch(z, s0, k) for s0 in range(k + 1))}
        if ends:
            return ends
    return starts


def _open_group_at(pattern: str, pos: int) -> int:
    """Offset of the '(' of the innermost group around offset ``pos``, or
    -1 at the top level. Escapes and classes are stepped over."""
    stack: List[int] = []
    k = 0
    while k < len(pattern) and k < pos:
        ch = pattern[k]
        if ch == "\\":
            k += 2
            continue
        if ch == "[":
            k = _class_end(pattern, k)
            if k < 0:
                return -1
            continue
        if ch == "(":
            stack.append(k)
        elif ch == ")" and stack:
            stack.pop()
        k += 1
    return stack[-1] if stack else -1


def _top_level_alternatives(text: str) -> List[str]:
    """``text`` cut at its depth-zero '|'. Escapes and classes are
    stepped over."""
    out, depth, k, start = [], 0, 0, 0
    while k < len(text):
        ch = text[k]
        if ch == "\\":
            k += 2
            continue
        if ch == "[":
            k = _class_end(text, k)
            if k < 0:
                break
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif ch == "|" and depth == 0:
            out.append(text[start:k])
            start = k + 1
        k += 1
    out.append(text[start:])
    return out


def _balanced_tail(after: str) -> str:
    """What follows a group, up to the end of the group around it: a ')'
    or a '|' at depth zero ends it, so the tail compiles on its own."""
    depth, k = 0, 0
    while k < len(after):
        ch = after[k]
        if ch == "\\":
            k += 2
            continue
        if ch == "[":
            k = _class_end(after, k)
            if k < 0:
                return after
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            if depth == 0:
                return after[:k]
            depth -= 1
        elif ch == "|" and depth == 0:
            return after[:k]
        k += 1
    return after


def _alternatives_take_z(alts, after: str, pattern: str, group_open: int,
                         class_start: int) -> bool:
    """True when a sibling alternative of the group opening at
    ``group_open`` can stand in for the alternative that holds the class
    on a Z-stamped timestamp: begun where that alternative can begin
    (_sibling_starts, derived from the pattern), the sibling's OWN match
    runs through the timestamp's Z, and what follows the group then
    matches. Then such a record matches the group by that sibling, and the
    class is not judged. Decided by matching (_Z_STAMPED), folding case.
    In the fourth review (F14) a month-name sibling whose class holds the
    letter Z switched the check off; in the split review (F1) an unanchored
    search let `\\d+`, `\\w+` and `[A-Za-z]+` siblings excuse the class by
    matching "1 x", "24Z h1" or "Z h1" rather than the timestamp; in the
    split re-review (F2) fixed start offsets missed an alternative that
    opens after the T or on the whitespace before the date, and let
    `[\\w:]+`, `[^\\s-]+` and `\\d+T\\S+` begin inside the date. A sibling, or
    an alternative, that does not compile is not judged."""
    if isinstance(alts, str):
        alts = _top_level_alternatives(alts)
    tail = _balanced_tail(after)
    starts = {}
    for z in _Z_STAMPED:
        starts[z] = _sibling_starts(pattern, group_open, class_start, z)
        if starts[z] is None:
            return True
    for alt in alts:
        try:
            rx = re.compile("(?P<_sib>(?:" + alt + "))" + tail, re.IGNORECASE)
        except re.error:
            return True
        for z in _Z_STAMPED:
            zpos = z.index("Z", z.index("T"))
            for k in sorted(starts[z]):
                m = rx.match(z, k)
                if m and m.end("_sib") > zpos:
                    return True
    return False


def _next_token(rest: str, pattern: str = "", class_start: int = -1
                ) -> Optional[Tuple[str, str, str]]:
    """``(token, quantifier, remainder)`` for the next real token of
    ``rest``, a suffix of ``pattern``: a group, a class, an escape, `$` or
    one character. A ')' that closes the group the class sits in is stepped
    past, with its quantifier, and so is the rest of an alternative after a
    '|' inside a group, so the tokens AFTER the group are judged; the
    siblings after that '|' are tried first (_alternatives_take_z), with
    their start derived from ``pattern`` and the class at ``class_start``.
    None only at the true end of the pattern, or after a top-level '|'."""
    while True:
        if not rest:
            return None
        if rest[0] == ")":
            q = _WARN061_TOKEN_QUANT_RE.match(rest, 1)
            rest = rest[1 + (len(q.group(0)) if q else 0):]
            continue
        if rest[0] == "|":
            close = _group_close(rest[1:])
            if close < 0:
                return None
            after = rest[2 + close:]
            q = _WARN061_TOKEN_QUANT_RE.match(after)
            bar = len(pattern) - len(rest)
            if _alternatives_take_z(rest[1:1 + close], after[len(q.group(0)) if q else 0:],
                                    pattern, _open_group_at(pattern, bar), class_start):
                return "|", "", rest[1 + close:]
            rest = rest[1 + close:]
            continue
        break
    if rest[0] == "$":
        return "$", "", rest[1:]
    if rest[0] == "(":
        depth, k = 0, 0
        while k < len(rest):
            ch = rest[k]
            if ch == "\\":
                k += 2
                continue
            if ch == "[":
                k = _class_end(rest, k)
                if k < 0:
                    return None
                continue
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    break
            k += 1
        else:
            return None
        end = k + 1
    elif rest[0] == "[":
        end = _class_end(rest, 0)
        if end < 0:
            return None
    elif rest[0] == "\\":
        end = 2
        if rest[1:2] == "x":
            end = rest.find("}", 2) + 1 if rest[2:3] == "{" else 4
    else:
        end = 1
    q = _WARN061_TOKEN_QUANT_RE.match(rest, end)
    quant = q.group(0) if q else ""
    return rest[:end], quant, rest[end + len(quant):]


def _admits_z_after(rest: str, pattern: str = "", class_start: int = -1) -> bool:
    """True when what follows the quantified class can take a Z, judged as
    the class is judged: each token is compiled and tested against "Z",
    folding case as the engine does (OBSERVED 2026-11-11), so a literal Z
    or z, `Z?`, a class holding Z, `\\S`, `.`, a negated class without Z
    and a group such as `(?:Z|[+\\-]\\d{2}:\\d{2})` or `(\\S*)` all count. A
    token that can be skipped (`?`, `*`, `{0,...}`) passes the question to
    the next one. A ')' closing the class's own group is stepped past, so a
    grouped timestamp followed by a host is judged. `$` cannot take a Z.
    True when nothing follows the class at all: the match then succeeds on
    a Z-stamped record and nothing after it comes back null."""
    while True:
        tok = _next_token(rest, pattern or rest, class_start)
        if tok is None:
            return True
        token, quant, rest = tok
        if token == "|":
            return True  # a sibling alternative can take the Z
        if token == "$":
            return False
        try:
            if re.fullmatch(token, "Z", re.IGNORECASE):
                return True
        except re.error:
            return True  # not judged
        if not (quant.startswith(("?", "*")) or quant.startswith("{0")
                or quant.startswith("{,")):
            return False


def _other_alternatives(pattern: str, pos: int) -> Tuple[List[str], str]:
    """The alternatives, other than the one holding offset ``pos``, of the
    innermost group around ``pos``, and the text after that group and its
    quantifier; ([], "") at the top level or in a group of one
    alternative. Escapes and classes are stepped over."""
    stack: List[Tuple[int, List[int]]] = []
    k = 0
    while k < len(pattern) and k < pos:
        ch = pattern[k]
        if ch == "\\":
            k += 2
            continue
        if ch == "[":
            k = _class_end(pattern, k)
            if k < 0:
                return [], ""
            continue
        if ch == "(":
            stack.append((k, []))
        elif ch == ")" and stack:
            stack.pop()
        elif ch == "|" and stack:
            stack[-1][1].append(k)
        k += 1
    if not stack:
        return [], ""
    start, bars = stack[-1]
    close = _group_close(pattern[start + 1:])
    if close < 0:
        return [], ""
    end = start + 1 + close
    body_start = start + 1
    m = re.match(r"\?(?:[:=!]|P?<\w+>|[a-zA-Z]+(?:-[a-zA-Z]+)?:|-[a-zA-Z]+:)",
                 pattern[body_start:end])
    if m:
        body_start += m.end()
    cuts = [body_start - 1] + bars
    rest = pattern[pos:end]
    depth, k = 0, 0
    while k < len(rest):
        ch = rest[k]
        if ch == "\\":
            k += 2
            continue
        if ch == "[":
            k = _class_end(rest, k)
            if k < 0:
                break
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif ch == "|" and depth == 0:
            cuts.append(pos + k)
        k += 1
    cuts.append(end)
    alts = [(cuts[n] + 1, cuts[n + 1]) for n in range(len(cuts) - 1)]
    if len(alts) < 2:
        return [], ""
    after = pattern[end + 1:]
    q = _WARN061_TOKEN_QUANT_RE.match(after)
    after = after[len(q.group(0)) if q else 0:]
    return [pattern[a:b] for a, b in alts if not (a <= pos < b)], after


def timestamp_class_without_z(pattern: str) -> List[str]:
    """Every class, as written, that follows the day and the T of a date
    in ``pattern`` (see _WARN061_TS_RE) with a quantifier, its own or that
    of a group wrapping it alone, and admits no Z, when something after it would then
    have to take the Z and cannot (see _admits_z_after). The class is
    tested against "Z" in Python, folding case, so `\\S`, `\\w`, `.`, `z`
    and a negated class count."""
    found: List[str] = []
    for m in _WARN061_TS_RE.finditer(pattern):
        start = m.start(1)
        end = _class_end(pattern, start)
        if end < 0:
            continue
        q = _WARN061_QUANT_RE.match(pattern, end)
        if not q and pattern[end:end + 1] == ")":
            # A group that wraps the class alone and carries the quantifier,
            # `T(?:[\\d:.+\\-])+`, quantifies the class (split review, F12).
            q = _WARN061_QUANT_RE.match(pattern, end + 1)
        if not q:
            continue
        cls = pattern[start:end]
        try:
            if re.fullmatch(cls, "Z", re.IGNORECASE):
                continue
        except re.error:
            continue
        if _admits_z_after(pattern[q.end():], pattern, start):
            continue
        others, after = _other_alternatives(pattern, start)
        if others and _alternatives_take_z(others, after, pattern,
                                           _open_group_at(pattern, start), start):
            continue  # a sibling alternative can match the Z-stamped record
        found.append(cls + q.group(0))
    return found


def _check_warn061(code_lines: List[str]) -> List[dict]:
    """A string literal, outside comments, whose ISO 8601 timestamp class
    after `\\d{2}T` admits no Z (see timestamp_class_without_z). No literal
    is exempt: Stage 0 as references/syslog-envelope.md writes it lets the
    Z through, so it lints clean on its own text."""
    text = "\n".join(code_lines)
    out: List[dict] = []
    spans = [(start, end) for kind, start, end, closed in _xql_spans(text)
             if kind == "string" and closed]
    for start, end in spans:
        lit = text[start + 1:end - 1]
        for cls in timestamp_class_without_z(lit):
            out.append(_violation(
                "WARN-061", "warning", text.count("\n", 0, start) + 1,
                f"Timestamp class {cls} after the date's 'T' admits no Z. "
                "RFC 5424 allows a timestamp stamped in UTC with a trailing "
                "Z (2026-06-18T07:12:09Z): the class stops before the Z, "
                "what follows it cannot match, and every capture keyed "
                "past the timestamp -- host, APP-NAME, PROCID, MSGID, a "
                "positional MSG -- comes back null on such a record.",
                "Let the Z through: write `Z?` after the class, as in "
                "T[\\d:.+\\-]+Z?\\s+, or admit Z in the class. See "
                "references/syslog-envelope.md.",
            ))
    return out


# ----- ERR-030  prepend-fragile syslog extraction (support both forms)


def _rule_is_syslog(code_lines: List[str]) -> bool:
    """True when the rule parses a syslog transport: it carries a
    PRI/envelope capture (^<... or ^.*<...) or a regextract pattern with a
    syslog timestamp-header signature. Used to gate ERR-030 so non-syslog
    shapes (CLF web access, CSV, JSON) are never touched."""
    for raw in code_lines:
        cp = _strip_line_comment(raw)
        for m in _REGEXTRACT_RAW_RE.finditer(cp):
            pat = m.group(1)
            if _ENVELOPE_ANCHOR_RE.match(pat) or _SYSLOG_HDR_SIG.search(pat):
                return True
    return False


def _check_warn047(code_lines: List[str]) -> List[dict]:
    """A syslog body field extracted with a ^-anchored / positional regex.

    Syslog rarely arrives byte-for-byte as the device emits it: bounced
    through an intermediate relay the line gains a prepended
    ``<PRI> ts host tag:`` header (sometimes two), and direct off the box
    it may have none. A ^-anchored body capture assumes a fixed prefix, so
    it silently misses every record whose arrival form differs from the
    build-time sample. The hard rule for syslog: anchor each field on its
    own payload token (position-independent regextract), and let the
    relay-aware Stage 0 (^.*<) own the envelope. Fires only in a syslog
    rule, and only on a ^-anchored _raw_log capture that is neither a
    sanctioned envelope capture (^<... / ^.*<...) nor -- when it is the
    envelope prefix -- an "everything after the header" grab ((.*)/(.+))."""
    if not _is_model(code_lines):
        return []
    if not _rule_is_syslog(code_lines):
        return []
    out: List[dict] = []
    for i, raw in enumerate(code_lines):
        cp = _strip_line_comment(raw)
        for m in _REGEXTRACT_RAW_RE.finditer(cp):
            pat = m.group(1)
            if not pat.startswith("^"):
                continue  # token-anchored -> position independent, fine
            if _is_quote_scan_key_capture(pat) and not _GREEDY_REST_RE.search(pat):
                continue  # Recipe 17: anchored on the key, not on ^
            # An envelope capture is prepend-robust (^< / ^.*) or is a
            # header field (host / tag, carries a timestamp-header
            # signature) -- the latter is WARN-040's domain, not ours.
            envelope = bool(
                _ENVELOPE_ANCHOR_RE.match(pat) or _SYSLOG_HDR_SIG.search(pat)
            )
            greedy_rest = bool(_GREEDY_REST_RE.search(pat))
            if envelope and not greedy_rest:
                continue  # sanctioned host / PRI / tag envelope capture
            out.append(
                _violation(
                    "ERR-030",
                    "error",
                    i + 1,
                    "Prepend-fragile syslog extraction: a body field is "
                    "captured with a ^-anchored / positional regex (or an "
                    "'everything after the header' grab). The same source "
                    "arrives direct off the box and behind a relay-prepended "
                    "<PRI> header, so a fixed-prefix anchor misses whichever "
                    "form the build sample did not show.",
                    "Anchor on the payload's own token instead (e.g. "
                    "regextract(_raw_log, \"key=([^\\s]+)\") or the "
                    "%FAC-SEV-MNEMONIC token) so extraction is identical for "
                    "both forms; leave the envelope to the relay-aware Stage "
                    "0 (^.*<) -- see references/syslog-envelope.md.",
                )
            )
    return out


# ----- WARN-065  a Recipe 17 capture as 2.20.0 wrote it


def _check_warn065(code_lines: List[str]) -> List[dict]:
    """One advisory per line holding a Recipe 17 key capture in 2.20.0's
    shape (_R17_LEGACY_PREFIXES)."""
    if not _is_model(code_lines):
        return []
    out: List[dict] = []
    for i, raw in enumerate(code_lines):
        cp = _strip_line_comment(raw)
        if any(_is_legacy_r17_capture(m.group(1))
               for m in _REGEXTRACT_RAW_RE.finditer(cp)):
            out.append(
                _violation(
                    "WARN-065",
                    "warning",
                    i + 1,
                    "Recipe 17 key capture in the shape 2.20.0's scaffold "
                    "wrote: a quote straight after a value's first character, "
                    "or an empty value, leaves every later key on the line "
                    "unread, and a key spelled only inside the first value is "
                    "read from inside it.",
                    "Scaffold the rule again with the current "
                    "scripts/scaffold_rule.py, whose scan crosses such a quote "
                    "and an empty value's separator "
                    "(references/extraction-recipes.md, Recipe 17).",
                )
            )
    return out


# ----- WARN-048  incomplete HTTP response-code mapping


_HTTP_RC_LHS_RE = re.compile(r"^\s*xdm\.network\.http\.response_code\s*=(?!=)")
_HTTP_RC_CONST_RE = re.compile(r"XDM_CONST\.HTTP_RSP_CODE_[A-Z0-9_]+")
_IF_OPEN_RE = re.compile(r"\bif\s*\(")


def _http_rsp_code_full_set() -> set:
    """The complete HTTP_RSP_CODE const set the linter knows. Backed by
    assets/http_status_crosswalk.json (merged in _xdm_schema); empty only if
    the asset is missing, in which case WARN-048 stays silent."""
    return set(load_xdm_consts().get("HTTP_RSP_CODE", set()))


def _paren_delta(text: str) -> int:
    """Net '(' minus ')' in text, ignoring parens inside string literals."""
    stripped = _strip_strings(text)
    return stripped.count("(") - stripped.count(")")


def _check_warn048(code_lines: List[str]) -> List[dict]:
    """xdm.network.http.response_code is const-typed over the full HTTP status
    set. When a rule maps it with a hand-written if()-chain that covers fewer
    codes than the authoritative crosswalk, every code the build sample did
    not contain is silently dropped -- yet a production source can return any
    of them. Advisory: render the complete chain with http_status_map.py."""
    if not _is_model(code_lines):
        return []
    full = _http_rsp_code_full_set()
    if not full:
        return []
    out: List[dict] = []
    n = len(code_lines)
    for i, raw in enumerate(code_lines):
        cp = _strip_line_comment(raw)
        if not _HTTP_RC_LHS_RE.match(cp):
            continue
        # Gather the RHS span by paren depth: the if()-chain's branch lines
        # start with `tmp_status =`, so a line-shape boundary scan would
        # truncate at the first branch. Consume lines until the if() closes.
        rhs_first = cp.split("=", 1)[1]
        parts = [rhs_first]
        depth = _paren_delta(rhs_first)
        j = i + 1
        while depth > 0 and j < n:
            nxt = _strip_line_comment(code_lines[j])
            parts.append(nxt)
            depth += _paren_delta(nxt)
            j += 1
        rhs = "\n".join(parts)
        # Only a conditional chain over status codes is in scope; a single
        # constant assignment or a coalesce / lookup is left alone.
        if not _IF_OPEN_RE.search(rhs):
            continue
        covered = {m for m in _HTTP_RC_CONST_RE.findall(rhs) if m in full}
        if not covered or len(covered) >= len(full):
            continue
        out.append(
            _violation(
                "WARN-048",
                "warning",
                i + 1,
                f"xdm.network.http.response_code is mapped with an if()-chain "
                f"covering {len(covered)} of {len(full)} HTTP status codes. "
                "The field is const-typed over the full status set, so any "
                "code the build sample did not contain is silently dropped in "
                "production.",
                "Render the COMPLETE chain with "
                "'python3 scripts/http_status_map.py --render' (optionally "
                "--temp <tmp_status>) and paste it in, rather than "
                "hand-listing the codes the sample happened to show.",
            )
        )
    return out


# ----- WARN-049  hardcoded sample-derived customer literal


# A string literal that is the operand of `contains "..."` or the RHS of an
# `= "..."` comparison / assignment (NOT a regextract / split / json path,
# which are reached via `, "..."`).
_CONTAINS_LIT_RE = re.compile(r'\bcontains\s+"([^"]*)"')
# The RHS of an `= "..."` comparison / assignment. The negative lookbehind
# excludes `!=`, `<=`, `>=`, `==` and `~=` -- in particular a `~= "regex"`
# match operand is a regular expression, not a hardcoded value, and regexes
# legitimately contain `/`, so they must not be treated as customer literals.
_EQ_LIT_RE = re.compile(r'(?<![!<>=~])=\s*"([^"]*)"')
_IPV4_LIT_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_UUID_LIT_RE = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)
# A literal that is, in its entirety, ONE markup delimiter token: a tag in
# <...>, <<...>> or [...] form, opening or closing, whose name is one
# identifier (a letter, then letters, digits or underscores). Chat templates
# delimit turns with these -- [INST] / [/INST] and <<SYS>> / <</SYS>>,
# <s> / </s>, <system> / </system> -- and the closing form carries a '/'
# that the path test reads as a URL path. For a single closing tag that
# diagnosis is simply wrong, so the token is not read as a path.
#
# The exemption is the WHOLE literal, never a slash somewhere inside
# brackets: "[/api/v1/keys]", "</var/log/secure>", "[/INST] /keys/" and
# "</tool-call>" still fire. A bracket-wrapped multi-segment path is still
# a path (REASONED; in every WARN-049 position in every estate measured the
# looser "slash inside brackets" form gave the same findings as this one).
#
# Stated limits, both deliberate:
#   - A one-segment path written wholly inside brackets -- "[/admin]",
#     "</tmp>" -- has the same characters as a closing tag and is exempt.
#     No shape separates "[/admin]" from "[/INST]"; only a vocabulary list
#     would, and a list goes stale with each template family. None exists
#     in a WARN-049 position in any estate measured.
#   - A RUN of tokens, or a token with anything beside it -- "[/INST] "
#     with a trailing space, "</s><s>[INST]", "[/INST]</s>", a namespaced
#     "</soap:Envelope>" -- still fires. Exempting runs measured no
#     different on any estate and opens holes such as "[/admin] [/keys]".
#
# What this does NOT decide is whether the literal belongs in a MODEL rule
# at all. A tag that is the source's own record vocabulary does, like the
# bracketed log levels some upstream rules test for. A chat-template
# delimiter inside free text does not: the untrusted party can type it, so
# it neither classifies the record nor marks where one author's text ends,
# and matching it as an injection marker is a classification the source
# does not define, which belongs in a correlation over the mapped field.
# Inventing a classification is not linted -- the same shape is legitimate
# in the vocabulary case -- and on the one rule measured that did invent
# one with these tokens, WARN-049 had been its only finding, by accident.
_MARKUP_TOKEN_RE = re.compile(
    r"^(?:</?[A-Za-z][A-Za-z0-9_]*>"
    r"|<</?[A-Za-z][A-Za-z0-9_]*>>"
    r"|\[/?[A-Za-z][A-Za-z0-9_]*\])$"
)


def _looks_customer_specific(lit: str) -> bool:
    """A literal that looks tenant / sample-specific: a path or URL (any
    '/'), a bare IPv4 address, or a UUID. Standard vendor-agnostic tokens
    (``kerberos``, ``$``, ``PERMIT``, category words) carry none of these,
    so they are not flagged; nor are identity strings like ``"Cisco"`` or
    normalised categories like ``"authentication"``. A literal that is
    exactly one markup delimiter token (``[/INST]``, ``</s>``,
    ``</system>``, ``<</SYS>>``) is a delimiter, not a path, so its slash
    is not read as one -- see ``_MARKUP_TOKEN_RE``."""
    if not lit:
        return False
    if _MARKUP_TOKEN_RE.match(lit):
        return False
    if "/" in lit:
        return True
    if _IPV4_LIT_RE.match(lit):
        return True
    if _UUID_LIT_RE.search(lit):
        return True
    return False


def _check_warn049(code_lines: List[str]) -> List[dict]:
    """A hardcoded literal that came from the sample -- a tenant URL path,
    hostname, IP or ID -- baked into a `contains "..."` branch or an
    `= "..."` assignment. This leaks customer-internal data into the rule
    and does not scale beyond the paths the sample happened to show (the
    root of the tmp_uri_res_type anti-pattern). Advisory."""
    if not _is_model(code_lines):
        return []
    out: List[dict] = []
    seen: set = set()
    for i, raw in enumerate(code_lines):
        cp = _strip_line_comment(raw)
        for rx in (_CONTAINS_LIT_RE, _EQ_LIT_RE):
            for m in rx.finditer(cp):
                lit = m.group(1)
                if not _looks_customer_specific(lit):
                    continue
                key = (i + 1, lit)
                if key in seen:
                    continue
                seen.add(key)
                out.append(
                    _violation(
                        "WARN-049",
                        "warning",
                        i + 1,
                        f"Hardcoded literal \"{lit}\" looks sample / "
                        "tenant-specific (a path, host, IP or ID). Baking a "
                        "value observed in the sample into the rule leaks "
                        "customer-internal data and does not scale beyond the "
                        "values the sample happened to show.",
                        "Extract the value dynamically instead -- e.g. "
                        "arrayindex(regextract(<field>, \"/([^/]+)/\"), N) for "
                        "a path segment -- or keep the raw value in a "
                        "free-String XDM field. Only hardcode XDM_CONST "
                        "members, the observer vendor / product identity, and "
                        "well-known vendor-agnostic tokens; never invent a "
                        "classification the source does not define.",
                    )
                )
    return out


# ----- WARN-050  endpoint event with no operation verb

# An LHS that maps an endpoint entity (process / file / registry / module). If
# the rule assigns any of these it is modelling an endpoint event, which should
# carry a precise xdm.event.operation verb.
_ENDPOINT_ENTITY_RE = re.compile(
    r"^\s*xdm\.(?:"
    r"(?:source|target)\.process\.(?:command_line|name|pid|parent_id|"
    r"integrity_level|is_injected|executable\.[a-z0-9_]+)"
    r"|target\.(?:file|file_before|registry|registry_before|module)\.[a-z0-9_]+"
    r")\s*=(?!=)"
)
_EVENT_OPERATION_LHS_RE = re.compile(r"^\s*xdm\.event\.operation\s*=(?!=)")


def _check_warn050(code_lines: List[str]) -> List[dict]:
    """An endpoint event (a process / file / registry / module entity field is
    mapped) that never assigns xdm.event.operation. The operation verb is where
    the meaning of an endpoint record lives, and the OPERATION_TYPE enum has a
    precise member for every process / image / file / registry action, so it
    should not be left blank. Advisory."""
    if not _is_model(code_lines):
        return []
    entity_line = None
    has_operation = False
    for i, raw in enumerate(code_lines):
        cp = _strip_line_comment(raw)
        if entity_line is None and _ENDPOINT_ENTITY_RE.search(cp):
            entity_line = i + 1
        if _EVENT_OPERATION_LHS_RE.match(cp):
            has_operation = True
    if entity_line is None or has_operation:
        return []
    return [
        _violation(
            "WARN-050",
            "warning",
            entity_line,
            "This rule maps an endpoint entity (process / file / registry / "
            "module) but never assigns xdm.event.operation. An endpoint "
            "record's meaning lives in the operation verb.",
            "Set xdm.event.operation to the precise XDM_CONST.OPERATION_TYPE_* "
            "verb for the record (PROCESS_CREATE, PROCESS_TERMINATE, "
            "IMAGE_LOAD, FILE_CREATE, FILE_REMOVE, REGISTRY_SET_VALUE, "
            "REGISTRY_DELETE_KEY, EXECUTION, ...) -- see the derivation table "
            "in references/process-mapping.md. Leave it unset only when no "
            "enum member applies.",
        )
    ]


# ----- WARN-051  unguarded account captured from qualifier-bearing prose

# The dangerous shape: an UNQUOTED capture group directly after a
# qualifier word. `password for (\S+)` captures `invalid` on
# "Failed password for invalid user Masked(...)", and `Masked` if the
# qualifier is skipped. Neither is an account.
#
# A quote-delimited capture (`User '(\S+)'`) and a key= capture
# (`user=([^\s]+)`) are both safe: the delimiter bounds the value, so a
# qualifier word cannot be captured in its place. Only the bare form is
# flagged, which keeps this check quiet on ordinary structured sources.
_PROSE_ACCOUNT_RE = re.compile(r"\b(?:for|user)\b(?:\\s[*+]|\s)+\(")
_USER_FIELD_RE = re.compile(
    r"^xdm\.\w+\.(?:user|identity)\.(?:username|upn)$")
# Qualifier / redaction vocabulary a prose capture can return instead of
# an account. A rule that compares against any of these has a guard.
_REDACTION_TOKENS = ("invalid", "masked", "unknown", "nobody")


def _temp_var_patterns(text: str) -> Dict[str, str]:
    """Map each temp variable to the regextract pattern that produced its
    value.

    A rule commonly passes a capture through a plain rename stage
    (tmp_user = tmp_user_raw) before mapping it, so bare aliases are
    followed back to the pattern that produced the value. A stage that
    TRANSFORMS the value is not a bare alias and is not followed."""
    temp_pattern: Dict[str, str] = {}
    for m in re.finditer(
        r'(\w+)\s*=\s*[^\n]*?regextract\([^,]+,\s*"((?:\\.|[^"\\])*)"', text
    ):
        temp_pattern.setdefault(m.group(1), m.group(2))
    aliases: Dict[str, str] = {}
    for m in re.finditer(r"^\s*(\w+)\s*=\s*(\w+)\s*,?\s*$", text, re.MULTILINE):
        if m.group(1) != m.group(2):
            aliases[m.group(1)] = m.group(2)
    for name in list(aliases):
        seen_alias, cur = {name}, aliases[name]
        while cur in aliases and cur not in seen_alias:
            seen_alias.add(cur)
            cur = aliases[cur]
        if cur in temp_pattern:
            temp_pattern.setdefault(name, temp_pattern[cur])
    return temp_pattern


def _check_warn051(code_lines: List[str]) -> List[dict]:
    """An account captured from qualifier-bearing prose with no guard
    against the qualifier itself being captured.

    A null actor is correct; a plausible fictional one is a correlation
    defect, because a correlation keyed on the account collapses unrelated
    attempts from different hosts onto one invented identity. Advisory:
    the absence of a guard is inferred, and a source may be known never
    to emit a qualifier."""
    if not _is_model(code_lines):
        return []
    text = "\n".join(_strip_line_comment(ln) for ln in code_lines)
    if any(
        re.search(r'!=\s*"' + re.escape(t) + r'"', text, re.IGNORECASE)
        for t in _REDACTION_TOKENS
    ):
        return []  # a guard is present
    temp_pattern = _temp_var_patterns(text)
    out: List[dict] = []
    seen: set = set()
    for a in _top_level_xdm_assignments(code_lines):
        if not _USER_FIELD_RE.match(a["path"]):
            continue
        for name in re.findall(r"\b(\w+)\b", a["rhs"]):
            pat = temp_pattern.get(name)
            if not pat or not _PROSE_ACCOUNT_RE.search(pat):
                continue
            # One finding per unguarded capture, not per field it feeds:
            # username and upn commonly take the same temp, and the root
            # cause is the single missing guard.
            if pat in seen:
                break
            seen.add(pat)
            out.append(
                _violation(
                    "WARN-051",
                    "warning",
                    a["line"],
                    f"'{a['path']}' takes an account captured from prose "
                    f'("{pat}") with an unquoted group directly after a '
                    "qualifier word, and the rule has no guard against the "
                    "qualifier being captured instead. A masked line yields "
                    "'invalid' or 'Masked', which is not an account.",
                    "Guard the capture before mapping it, so the field stays "
                    "null when the qualifier matched: "
                    'tmp_actor = if(tmp_actor_raw != "invalid" and '
                    'tmp_actor_raw != "Masked", tmp_actor_raw). A null actor '
                    "is the truth; a fictional one collapses unrelated "
                    "attempts onto one identity. See "
                    "references/extraction-recipes.md Recipe 13.",
                )
            )
            break
    return out



# ----- ERR-031 / ERR-032 / ERR-033  install-blocking constructs
#
# All three were isolated by bisection against a live tenant: the pack
# install fails with an opaque 101704 that names no field and no line, or
# (ERR-033) the query never returns at all. None of them is visible in
# the rule's behaviour offline, which is why they are errors here.

# Members proven ABSENT on a live tenant. Kept separate from the
# family gate below because their family is one this bundle does not
# document completely, so the gate alone would not catch them.
# Each value is (REASON, FIX). A FIX of None takes the generic
# recommendation below. The per-member fix exists because the generic one
# ("band into the closed list") is WRONG for at least one member: the
# virtualization marker is not a coarser member of a finer enumeration, it
# is the same marker in a different FORM, and banding it would file the
# record under a story it does not belong to.
_ABSENT_CONST_MEMBERS = {
    "LOG_LEVEL_EMERGENCY": (
        "syslog severity 0; XDM_CONST.LOG_LEVEL has no EMERGENCY member. "
        "Floor 0 and 1 to LOG_LEVEL_CRITICAL.", None),
    "LOG_LEVEL_ALERT": (
        "syslog severity 1; XDM_CONST.LOG_LEVEL has no ALERT member. Floor 0 "
        "and 1 to LOG_LEVEL_CRITICAL.", None),
    "LOG_LEVEL_DEBUG": (
        "syslog severity 7; XDM_CONST.LOG_LEVEL has no DEBUG member. Map 7 to "
        "LOG_LEVEL_INFORMATIONAL.", None),
    "OPERATION_TYPE_AUTH_LOGOUT": (
        "there is no logout verb. A logout is not a login: leave "
        "xdm.event.operation unset and let xdm.event.type and the vendor "
        "token carry it.", None),
    "EVENT_TAG_VIRTUALIZATION": (
        "the VIRTUALIZATION story is real but its marker is NOT a constant. "
        "Bisected on a live tenant in both directions: the symbol fails the "
        "install, the bare string installs.",
        'Write the marker as a bare quoted string: xdm.event.tags = '
        'arraycreate("VIRTUALIZATION") -- upper case, singular, no '
        "underscore -- merged into the ONE arraycreate(...) the record "
        "already emits. Mixing forms in one call is correct and is the form "
        "with tenant evidence behind it: "
        'arraycreate(XDM_CONST.EVENT_TAG_AUTHENTICATION, "VIRTUALIZATION"). '
        "Do NOT band into another EVENT_TAG member and do NOT drop the tag. "
        "See references/virtualization-mapping.md and "
        "references/house-conventions.md."),
}

# Families this bundle documents COMPLETELY, established by measuring the
# reference against a corpus of shipped rules: no shipped rule uses a
# member of these families that the reference does not list. Families
# where the reference is a subset (IP_PROTOCOL, OPERATION_TYPE,
# IDENTITY_TYPE) are deliberately NOT gated -- flagging there would be
# reporting our own incompleteness as the author's error.
_CLOSED_CONST_FAMILIES = (
    "LOG_LEVEL", "EVENT_TAG", "OUTCOME", "USER_TYPE",
    "SIGNATURE_STATUS", "URL_CATEGORY", "LOGON_TYPE",
)

_CONST_USE_RE = re.compile(r"XDM_CONST\.([A-Z][A-Z0-9_]*)")


def _check_err031(code_lines: List[str]) -> List[dict]:
    """An XDM_CONST member that does not exist. Cortex rejects the pack
    install with an opaque 101704 naming no field and no line.

    The trap is that the closed lists LOOK like well-known external
    enumerations and are not. Syslog severity has eight levels and
    XDM_CONST.LOG_LEVEL has five; six of the eight share a name, so
    writing the remaining two reads as completing a table rather than
    inventing a constant."""
    if not _is_model(code_lines):
        return []
    known = {c.split(".", 1)[1] for c in all_consts() if "." in c}
    out: List[dict] = []
    seen: set = set()
    for i, raw in enumerate(code_lines):
        cp = _strip_line_comment(raw)
        for m in _CONST_USE_RE.finditer(cp):
            member = m.group(1)
            if member in seen:
                continue
            entry = _ABSENT_CONST_MEMBERS.get(member)
            reason, fix = entry if entry else (None, None)
            if reason is None:
                fam = next(
                    (f for f in _CLOSED_CONST_FAMILIES
                     if member.startswith(f + "_")), None)
            
                if fam is None or not known or member in known:
                    continue
                reason = (f"XDM_CONST.{fam} is a closed list and this member "
                          "is not in it")
            seen.add(member)
            out.append(
                _violation(
                    "ERR-031", "error", i + 1,
                    f"XDM_CONST.{member} does not exist -- {reason} Assigning "
                    "a non-existent member fails the pack install with an "
                    "opaque 101704 that names no field and no line, so it "
                    "cannot be diagnosed from the error.",
                    fix or (
                        "Use a member from the closed list in "
                        "references/xdm-const.md. Where the source "
                        "enumeration is larger than the XDM one, BAND into it "
                        "rather than extending it by name."),
                )
            )
    return out


_CAPTURE_GROUP_LIMIT = 1


def _capturing_groups(pattern: str) -> int:
    """Count groups that CAPTURE: not escaped, not (?...), and not a
    parenthesis sitting inside a character class."""
    n = 0
    i = 0
    in_class = False
    while i < len(pattern):
        c = pattern[i]
        if c == "\\":
            i += 2
            continue
        if in_class:
            if c == "]":
                in_class = False
        elif c == "[":
            in_class = True
        elif c == "(" and pattern[i + 1 : i + 2] != "?":
            n += 1
        i += 1
    return n


def _check_err032(code_lines: List[str]) -> List[dict]:
    """More than one capturing group in a regextract pattern. Cortex
    rejects the install; and since arrayindex() reads one element the
    extra group was never going to be read anyway."""
    if not _is_model(code_lines):
        return []
    out: List[dict] = []
    for i, raw in enumerate(code_lines):
        cp = _strip_line_comment(raw)
        for m in _REGEXTRACT_RAW_RE.finditer(cp):
            pat = m.group(1)
            n = _capturing_groups(pat)
            if n > _CAPTURE_GROUP_LIMIT:
                out.append(
                    _violation(
                        "ERR-032", "error", i + 1,
                        f'regextract pattern has {n} capturing groups: "{pat}". '
                        "Cortex rejects the pack install with an opaque 101704. "
                        "The extra group is also dead weight, because "
                        "arrayindex() reads a single element -- so the value it "
                        "captures was never going to be used.",
                        "Demote every group but the one you read to "
                        "non-capturing (?:...), or extract each value with its "
                        "own regextract. Adjacent values -- an address and its "
                        "port -- read as economical to capture together and "
                        "are not.",
                    )
                )
    return out


_LOOKAROUND_RE = re.compile(r"\(\?[=!]|\(\?<[=!]")


def _check_err033(code_lines: List[str]) -> List[dict]:
    """A lookahead or lookbehind assertion. The engine does not support
    them and does not say so: the query HANGS rather than failing, so the
    caller sees a timeout with no error and no partial result."""
    if not _is_model(code_lines):
        return []
    out: List[dict] = []
    for i, raw in enumerate(code_lines):
        cp = _strip_line_comment(raw)
        for m in _REGEXTRACT_RAW_RE.finditer(cp):
            pat = m.group(1)
            if _LOOKAROUND_RE.search(pat):
                out.append(
                    _violation(
                        "ERR-033", "error", i + 1,
                        f'Lookaround assertion in a regex: "{pat}". This engine '
                        "does not support lookahead or lookbehind, and does not "
                        "report that it does not: the query HANGS instead of "
                        "failing. There is no error and no partial result, so "
                        "the caller sees only a timeout -- which reads like a "
                        "crash in whatever ran the query, not like a rejected "
                        "pattern.",
                        "Express the constraint positionally instead. Where a "
                        "value must be excluded, capture what IS there and "
                        "filter or guard it in a later alter stage, or require "
                        "the delimiter that must follow it.",
                    )
                )
    return out


# ----- ERR-034  unquoted read of a raw column named for a language construct

# A MODEL rule that READS a raw column whose NAME is a query-language
# construct, without backticks, fails the whole PACK INSTALL with the
# opaque 101704. The READ is the fault, not the assignment and not the
# value, and every other signal says the pack is fine: spellbook validate
# passes, this linter passed before the check existed, the modelling schema
# declares the column, and XQL SEARCH mode reads the same column happily --
# so an ad-hoc query does NOT reproduce it.
#
# Confirmed on a live tenant by single-variable bisection, two uploads
# differing by exactly one line:
#
#     | alter tmp_v = api_key_id                      <- INSTALLED
#     | alter tmp_v = api_key_id, tmp_view = view     <- FAILED the install
#
# Note that tmp_view is correctly tmp_-prefixed. The tmp_ convention
# protects the name a rule CREATES and does nothing for the name it READS,
# so it is no defence here -- which corrects a claim this bundle used to
# make about its own convention.
#
# THE ESCAPE IS A BACKTICK, so the check demands the quoted form rather
# than forbidding the column. That was measured, not deduced: across 328
# shipped upstream modelling rules every column of this kind is read inside
# backticks and not one is read bare -- `target` 31 times, `fields` 13,
# `in` 10, `transaction` 6, and `tag`, `table` and `filter` twice each.
#
# The flagged set comes from that corpus rather than from how SQL-ish a
# word looks, which is a bad guide -- but the counts that make that case
# have to be read carefully, and an earlier statement of this comment got
# them wrong. `timestamp` is read bare in value position 39 times and
# `dst` 146, so those two are demonstrably ordinary column names. `call`,
# `contains` and `values` are NOT: `contains` occurs 1429 times and 1428
# of those are the OPERATOR, with zero value-position reads, so the corpus
# holds no column of that name and neither supports nor refutes reserving
# it. They are left out because there is no evidence to put them in, which
# is a weaker claim than "measured safe" and should not be restated as
# one.
#
# `in` IS reserved as of 1.9.1, and the reason it was not before does not
# survive measurement. This comment used to say it was excluded "because
# it is also the membership operator and flagging it would fire on every
# `action in (...)`". That was true of a cruder check and is not true of
# this one: the read patterns only match in VALUE position -- after `=`,
# `(` or `,` -- and the operator never appears there, it follows an
# identifier. Re-measured against the corpus with strings and comments
# stripped, exactly as the check runs: 570 membership-operator uses of
# `in`, ZERO of them matched, and 9 backticked reads that the check
# correctly accepts. That is the same evidence shape as every other
# member of this set. It arrived from a FortiGate CEF source, where `in`
# and `out` are the standard byte-count extension keys, so this recurs on
# every CEF firewall rather than being a one-off.
#
# `config` IS reserved as of 2.1.3, established on a live tenant at the
# cost of five uploads while building a GitHub Enterprise Cloud audit
# pack. The bisect took THREE probes, and the middle one is the one that
# is easy to skip:
#
#     json_extract_scalar(config, "$.url")     <- 101704, install FAILED
#     xdm.target.url = url_path                <- INSTALLED
#     json_extract_scalar(`config`, "$.url")   <- INSTALLED
#
# Feeding the same XDM field from a DIFFERENT column is what separates
# "this field is gated" from "this column NAME is gated". Without that
# middle probe the obvious and wrong conclusion is that xdm.target.url is
# a gated field, and the fix would have been to stop mapping a URL.
#
# Its corpus evidence is the `view` shape -- zero bare reads and zero
# backticked reads, and zero of `configuration` either way -- but it does
# NOT rest on silence the way `view` does. Of 20 raw occurrences, 8 sit
# inside string literals, regexes or comments and vanish under stripping;
# the 12 that survive are all the identical line `config case_sensitive =
# true`, which is XQL's own STAGE keyword. The corpus does not merely
# fail to mention a column of this name, it shows the word being used as
# a language construct, which is the property this whole set is about.
#
# AND THIS BUNDLE ALREADY KNEW. _STAGE_KEYWORDS above lists `config`, and
# has since long before this check existed, beside `filter`, `fields` and
# `target` -- three names that were already reserved here. _DF_STAGE_WORDS
# repeats it. So the fact was written down in one table and missing from
# the other, and the two were never compared. That is the same defect as
# the stale `--list-codes` name list this release also repairs, and it is
# why the corpus was not the only place worth looking.
#
# The stage form is also why _ERR034_READ carries a lookahead the other
# eight do not need; see the comment there.
#
# `out` is NOT reserved, and the same measurement is why. It is read BARE
# in value position 8 times in shipped upstream rules -- `to_integer(out)`
# on the sent-bytes mapping -- and never backticked. That is the
# `timestamp` and `dst` pattern, i.e. demonstrably an ordinary column
# name, not the `target` pattern. Reserving it would invent a hazard and
# would call 8 shipped rules broken when they demonstrably install. It is
# named here only because it always arrives paired with `in`, and the
# pairing is exactly what makes it tempting to add on symmetry rather
# than on evidence.
#
# Evidence is uneven across the set, and that is worth knowing before
# changing it. `target` (31 backticked reads, 12 vendors), `fields` (13),
# `in` (10) and `transaction` (6) are strongly attested. `table` and
# `filter` rest on 2 each. `tag` rests on 2 backticked reads, and `view`
# and `config` do not appear in the corpus as a column in ANY form --
# those three are here on the strength of live-tenant bisection instead,
# which is the stronger evidence anyway. Corpus silence is not evidence
# of safety, and `config` is the case that proves the point: an ordinary
# configuration word certain to recur on SaaS, cloud and appliance
# sources, absent from the corpus purely for want of evidence, and fatal.
#
# Kept deliberately identical to the hand copy in a pack-building release
# gate, which gates the same fault at upload time. The two must not
# disagree: a rule this check passes and that gate rejects costs a burned
# version number per upload.
#
# The gate's copy is by hand and nothing in this bundle can see it, so
# changing the MEMBERSHIP of this tuple is not a local edit: open an issue
# at https://github.com/gocortexio/skills/issues in the same change, so
# that copy moves with it. SKILL.md records
# that as a standing commitment under "Called as an instrument", and
# test_lint_rule.py pins the nine members so an addition cannot land
# silently -- both existing tests iterate a hard-coded name list and would
# have passed a tenth member without a word. The pin worked: it is what
# routed the `config` report here rather than leaving the two lists to
# drift, which is the failure it was written for.
_ERR034_RESERVED = (
    "tag", "view",                                          # confirmed by bisection
    "config",                                               # confirmed by bisection; already in _STAGE_KEYWORDS, see below
    "target", "fields", "transaction", "table", "filter",   # never read bare in a shipped rule
    "in",                                                   # 9 backticked reads, 0 bare, 570 operator uses all unmatched
)
_ERR034_ALT = "|".join(sorted(_ERR034_RESERVED))
# Value position: after '=', '(' or ','. The negative lookahead for '('
# keeps a function call of the same name from reading as a column; \b keeps
# view_name, preview, etag, header_fields and xdm.event.tags out of it; and
# the optional leading backtick plus the lookahead for a trailing one keep
# the ESCAPED form out, which is the form shipped rules use.
#
# The trailing lookahead is for `config`, the one member that is also a
# query STAGE -- `config case_sensitive = true`, `config timeframe = 24h`,
# `config max_runtime_minutes = 5`. At the head of a stage the word is
# already out of value position and never matched, but the PARENTHESISED
# form `(config timeframe = 24h` puts it directly after '(' and did match,
# which would have raised a false ERR-034 on valid XQL. A stage is the
# only place one of these names is followed by an identifier and an '=',
# so excluding that shape costs no true positive: a column read is
# followed by ',', ')' or an operator. It is inert for the other eight,
# none of which has a stage form, and it does NOT weaken `filter target =
# "x"`, where nothing sits between the name and the '='.
_ERR034_READ = re.compile(
    rf"[=(,]\s*`?({_ERR034_ALT})\b(?!\s*[(`])(?!\s+\w+\s*=)", re.IGNORECASE
)
# Creating a field of that name, which SEARCH mode rejects too.
_ERR034_TARGET = re.compile(
    rf"\balter\s+`?({_ERR034_ALT})\b(?!`)\s*=", re.IGNORECASE
)
# A filter reads the column as its first operand, where nothing precedes it.
_ERR034_FILTER = re.compile(
    rf"\bfilter\s+`?({_ERR034_ALT})\b(?!\s*[(`])", re.IGNORECASE
)
# Upstream rules carry long block headers naming the very fields they map,
# so a check that scans for bare identifiers cannot read them as code.
# Blanking preserves the newlines, or every line number after a block
# comment would be wrong.
#
# Until 2.16.0 this was a /\*.*?\*/ regex run over the raw text, before
# strings were masked. That form reads a '/*' INSIDE a string literal as
# the start of a comment and blanks real code up to the next '*/' --
# measured on upstream CiscoCatalyst_1_3.xif and HPESwitch.xif, where a
# regex literal ending '\/*\d*' swallowed some 85 lines each. The blanking
# is now _blank_block_comments, the string-aware walk ERR-035 shares.
# Swapping it in changed no ERR-034 finding on any rule measured, so the
# fix closes a blind spot rather than moving a result.


def _check_err034(code_lines: List[str]) -> List[dict]:
    """An UNQUOTED read of a raw column whose NAME is a query-language
    construct. Fails the pack install with an opaque 101704 that names no
    field and no line, while every other check passes and the same read
    works in SEARCH mode. The escape is a backtick, which is what shipped
    rules use, so the quoted form is accepted."""
    if not _is_model(code_lines):
        return []
    # Block comments first, then strings, then line comments -- in that
    # order, so a JSON path or a URL inside a literal cannot leave a '//'
    # behind for the line-comment strip, and so a literal never reads as a
    # column. The block-comment pass is string-aware (see above).
    text = _blank_block_comments("\n".join(code_lines))
    out: List[dict] = []
    for i, raw in enumerate(text.split("\n")):
        line = _strip_line_comment(_strip_strings(raw))
        m = (_ERR034_READ.search(line) or _ERR034_TARGET.search(line)
             or _ERR034_FILTER.search(line))
        if not m:
            continue
        name = m.group(1)
        out.append(
            _violation(
                "ERR-034", "error", i + 1,
                f"Reads a raw column named '{name}' UNQUOTED, and that name is "
                "a query-language construct. The pack WILL NOT INSTALL, and "
                "the error is the opaque 101704 naming no field and no line, "
                "while spellbook validate, the rest of this linter and an "
                "ad-hoc XQL query in SEARCH mode all pass. The READ is the "
                "fault, not the assignment: a correctly tmp_-prefixed target "
                "is no defence, because the prefix protects the name the rule "
                "CREATES and this is the name it READS.",
                f"Backtick it -- `{name}` -- which is how all 328 shipped "
                "upstream rules read these columns. Better, rename it in the "
                f"COLLECTOR ('dimension_{name}') so the escape is not needed "
                "at every read and a missed one cannot fail the same silent "
                "way.",
            )
        )
    return out


# ----- ERR-035  a pipeline stage with no body

# A stage keyword with nothing after it -- `| alter` followed directly by
# the next `| alter`, or by the terminal `;` -- is not a no-op on the
# platform. Reported by the pack-building session on a Huawei NE modelling
# rule (OBSERVED on its tenant): the pack uploaded without error, the rule
# was never applied, and the platform kept serving the version installed
# before it, with nothing reported anywhere. A one-line change deleting the
# empty stage was the fix. The stage was left behind when its only
# assignment was deleted. It sat directly above the next `| alter`, whose
# own comment block followed, so on screen the bare keyword read as the
# header of a commented stage. Comments are not a body either way, which is
# why the test is applied AFTER comments are stripped: it fires on the
# adjacent shape and on the comment-separated one alike.
#
# Neither this linter nor verify_rule.py caught it, and the offline
# verifier evaluated the rule as if the empty stage were a no-op. Both now
# refuse it.
#
# Measured before it was made an error (MEASURED, 2026-10): no hit in any
# upstream modelling or parsing rule, in any .xif the content-pack
# repository ships, or in any fixture or worked-example block in this
# bundle; over the content-pack repository's history, the only hits are
# the one rule inside the window the defect was live. No working rule
# anywhere measured has a stage without a body.
#
# Two places a stage word may appear. After a pipe, ANY lone word is a
# stage with no body. At the head of a pipeline, a lone word is reported
# when it names a processing stage (_ERR035_STAGE_HEADS). That set is
# wider than _STAGE_KEYWORDS on purpose: it carries `call`, which upstream
# modelling rules use as a stage head 474 times (MEASURED) and which
# _STAGE_KEYWORDS does not list, and the other processing stages. Adding
# them to _STAGE_KEYWORDS itself would change how _classify_stages labels
# lines for every other check, so they are listed here only. Source
# stages (dataset / datamodel / preset) are left out: a MODEL rule never
# opens with one, and `datamodel` alone is a whole query, so naming it
# could refuse valid XQL if this linter were ever handed a query.
#
# A bracket header ends one pipeline and starts the next: [RULE:] blocks
# sit inside a MODEL file as call targets. Code after a header on the same
# line belongs to the new pipeline.
#
# Comments and literals are blanked by _mask_literals_and_comments, the
# string-aware walk, never by a /*...*/ regex: the regex form reads a '/*'
# inside a string literal as a comment opener and blanks real code to the
# next '*/', where an empty stage would hide. What a backslash inside a
# literal means is not settled by the shipped corpus (see _xql_spans), and
# a misread literal can expose a '|' or ';' that is really inside it. The
# check blocks, and a refusal of valid XQL is the expensive direction, so
# it lexes with the default reading and abstains on any stage whose lines
# the readings disagree on. The cost is recall: an empty stage written on
# such a line is not reported, and where the default reading leaves a
# literal unclosed, its unbalanced brackets can hide the rest of the file.
_ERR035_HEADER = re.compile(r"^\s*\[(?:MODEL|RULE|INGEST|CONST)\b[^\]]*\]", re.I)
_ERR035_WORD = re.compile(r"[A-Za-z_]\w*\Z")
_ERR035_STAGE_HEADS = frozenset(_STAGE_KEYWORDS) | {
    "call", "arrayexpand", "getrole", "iploc", "replacenull", "tag",
    "top", "transaction", "view", "windowcomp",
}


def _err035_segments(code_lines: List[str]) -> List[tuple]:
    """Cut the masked text into pipeline segments at paren / bracket depth
    0 on '|' and ';', with a bracket header closing a segment too. Returns
    ``(intro, open_line, line, words, end, end_line)`` per segment, where
    ``intro`` is "pipe" when a '|' opened it and "start" otherwise,
    ``open_line`` is the line it opened on, ``line`` is the line of its
    first word (or ``open_line`` when it has none) and ``end`` is the
    '|' / ';' that closed it, or "header" / "eof"."""
    lines = _mask_literals_and_comments("\n".join(code_lines)).split("\n")
    segs: List[tuple] = []
    seg = {"intro": "start", "open": 1, "first": None, "chars": []}

    def close(end: str, end_line: int) -> None:
        segs.append((seg["intro"], seg["open"], seg["first"] or seg["open"],
                     "".join(seg["chars"]).split(), end, end_line))
        seg.update(intro="pipe" if end == "|" else "start",
                   open=end_line, first=None, chars=[])

    depth = 0
    for i, raw in enumerate(lines):
        ln = i + 1
        hdr = _ERR035_HEADER.match(raw)
        if hdr:
            close("header", ln)
            depth = 0
            raw = " " * hdr.end() + raw[hdr.end():]
        for ch in raw:
            if ch in "([":
                depth += 1
            elif ch in ")]":
                depth = max(0, depth - 1)
            elif depth == 0 and ch in "|;":
                close(ch, ln)
                continue
            if seg["first"] is None and not ch.isspace():
                seg["first"] = ln
            seg["chars"].append(ch)
        seg["chars"].append(" ")
    close("eof", len(lines))
    return segs


def _err035_empty(segs: List[tuple], doubtful: set) -> List[tuple]:
    """``(line, word, end, end_line)`` for each segment that is a stage
    with no body; ``word`` is None for a '|' with no stage after it. A
    segment touching a lexically doubtful line is skipped."""
    found: List[tuple] = []
    for intro, open_line, line_no, words, end, end_line in segs:
        if end not in ("|", ";"):
            continue
        if any(ln in doubtful for ln in range(open_line, end_line + 1)):
            continue
        if intro == "pipe" and not words:
            found.append((line_no, None, end, end_line))
            continue
        if len(words) != 1 or not _ERR035_WORD.match(words[0]):
            continue
        word = words[0].lower()
        if intro == "start" and word not in _ERR035_STAGE_HEADS:
            continue
        found.append((line_no, word, end, end_line))
    return found


def _check_err035(code_lines: List[str], line_offset: int = 0) -> List[dict]:
    """A stage keyword with no body, or a '|' with no stage after it.
    Reported on the line of the stage keyword, or of the pipe when there is
    no keyword, and never across a line whose lexing depends on what a
    backslash means (see _lexically_doubtful_lines).

    ``line_offset`` is added to the SECOND line the message names, which
    lint() cannot renumber (the WARN-058 precedent)."""
    segs = _err035_segments(code_lines)
    found = _err035_empty(segs, set())
    if found:
        found = _err035_empty(
            segs, _lexically_doubtful_lines("\n".join(code_lines)))
    out: List[dict] = []
    for line_no, word, end, end_line in found:
        nxt = ("the next '|'" if end == "|" else "the terminal ';'")
        where = f"{nxt} on line {end_line + line_offset}"
        if word is None:
            out.append(_violation(
                "ERR-035", "error", line_no,
                f"A '|' with no stage after it: it is followed directly by "
                f"{where}. The rule text is malformed. What the platform "
                "does with a bare '|' has not been observed; an empty "
                "stage was observed to upload WITHOUT ERROR and never be "
                "applied, so this blocks.",
                "Delete the stray '|'.",
            ))
            continue
        out.append(_violation(
            "ERR-035", "error", line_no,
            f"The '{word}' stage has no body: it is followed directly by "
            f"{where}, with only comments or whitespace between. An empty "
            "stage was observed to upload WITHOUT ERROR while the rule was "
            "never applied and the platform kept serving the version "
            "installed before it. Nothing reports the failure, so it reads "
            "as a mapping that does not work rather than a rule that did "
            "not land.",
            f"Delete the empty '{word}' line, or restore the assignment it "
            "was written for. Comments are not a body. It is usually left "
            "behind when a stage's only assignment is deleted.",
        ))
    return out



# ----- ERR-036  `contains "$"`: a one-character dollar literal

# Reported by the pack-building session (2026-11-08), discharging the
# hold placed on its 2026-10-31 report: two packs' modelling rules raised
# the health error "unable to resolve operator CONTAINS ... right
# operator must be string" from `contains "$"`. In one of them a release
# whose only model change was those tests rewritten as `~= "\$$"`
# stopped the error, while `contains "@"` stayed in the model and raised
# nothing, so the operator is not the fault. Ad hoc XQL and
# `datamodel dataset =` queries both accept the failing form, so no
# query reproduces it. Upstream modelling rules carry no
# `contains "$"` and do carry `~= "\$$"` (MEASURED at demisto/content
# 0e5f21b0b6). Scoped to the bare one-character literal: a longer
# literal containing `$` is not linted, because it has not been tried.
_ERR036_RE = re.compile(r"""\bcontains\s*("\$"|'\$')""", re.IGNORECASE)


def _check_err036(code_lines: List[str]) -> List[dict]:
    """``contains "$"`` written in a MODEL rule, outside literals and
    comments. Silent on anything else: the evidence is for modelling
    rules, and ad hoc queries accept the form."""
    if not _is_model(code_lines):
        return []
    text = "\n".join(code_lines)
    masked = _mask_literals_and_comments(text)
    out: List[dict] = []
    for m in _ERR036_RE.finditer(text):
        if masked[m.start():m.start() + 8].lower() != "contains":
            continue  # inside a literal or a comment
        line_no = text.count("\n", 0, m.start()) + 1
        out.append(_violation(
            "ERR-036", "error", line_no,
            "`contains \"$\"` -- a bare one-character dollar literal as the "
            "right operand of contains -- installed in two packs' modelling "
            "rules and then raised the health error 'unable to resolve "
            "operator CONTAINS ... right operator must be string' at each "
            "shared recompile while the dataset received data, under either "
            "health label. Ad hoc XQL and "
            "datamodel queries accept it, so no query reproduces the "
            "fault.",
            "Write `~= \"\\$$\"` (a trailing dollar, the machine-account "
            "marker): replacing the contains test with it stopped the error. "
            "A UPN-shaped value puts the dollar before the @ (HOST$@REALM), "
            "which the trailing anchor does not match; `~= \"\\$@\"` would "
            "cover it, but that form has not been compiled in a model rule.",
        ))
    return out


# ----- WARN-064  a parsing rule that targets a platform-native NGFW dataset

# OBSERVED by a pack-building session and relayed by the owner on
# 2026-11-21: the platform's native Palo Alto Networks NGFW dataset names,
# panw_ngfw_<type>_raw, are not permitted as a parsing rule's
# target_dataset. The console or install message was not captured, so this
# warns: a refusal is not blocked on until its message can be cited (see
# ERR-013 in references/parser-idioms.md, and WARN-060). Scoped to the
# family the report names, panw_ngfw_; lower case and a one-word type are
# this bundle's narrowing choice, not what was seen, as which types were
# tried was not relayed. Whether every platform-native dataset is refused
# is not established.
# MEASURED at demisto/content 0e5f21b0b6: the 153 upstream parsing rules
# carry 169 [INGEST:] headers, every target ends _raw, none is a
# panw_ngfw_ name, and upstream names one only as a dataset a query
# reads.
#
# An [INGEST:] header sits outside every [MODEL:] block -- in a parsing
# rule file of its own, or before, between or after a multi-block file's
# blocks -- so this reads the WHOLE file once, from lint(), rather than
# per block. Only a header starting its own line is matched, spaces or
# tabs before it, as _MODEL_BLOCK_RE matches a [MODEL:] header; one after
# a ';' on the same line is not read. MEASURED at demisto/content
# 0e5f21b0b6: all 169 upstream headers start their own line.
_WARN064_HEADER_RE = re.compile(r"^[ \t]*\[INGEST:", re.IGNORECASE | re.MULTILINE)
_WARN064_TARGET_RE = re.compile(
    r"""\btarget_dataset\s*=\s*(["']?)(panw_ngfw_[a-z0-9]+_raw)\1(?=\s*[,\]])"""
)


def _check_warn064(source: str) -> List[dict]:
    """An ``[INGEST:]`` header, outside comments and literals, whose
    ``target_dataset`` is ``panw_ngfw_<type>_raw``. Line numbers are the
    file's own, as this runs over the whole file."""
    masked = _mask_literals_and_comments(source)
    # The target is read in a copy with only the comments blanked, columns
    # kept: a commented-out target is not judged, and a comment between
    # the target and its ',' or ']' reads as spaces, so it does not hide
    # the target. The value's quotes survive for the regex to read.
    uncommented = _blank_comments(source)
    out: List[dict] = []
    for hm in _WARN064_HEADER_RE.finditer(masked):
        # The header ends at the first ']' outside a comment or literal;
        # the masked text has both blanked, so one in a quoted value does
        # not end it.
        end = masked.find("]", hm.end())
        if end < 0:
            continue
        # A key inside a string literal is blank in the masked text, so a
        # match that starts there is a value's text, not the key.
        tm = next((m for m in _WARN064_TARGET_RE.finditer(uncommented, hm.start(), end + 1)
                   if masked.startswith("target_dataset", m.start())), None)
        if not tm:
            continue
        name = tm.group(2)
        out.append(_violation(
            "WARN-064", "warning", source.count("\n", 0, tm.start(2)) + 1,
            f"Parsing rule target_dataset {name} is a platform-native Palo "
            "Alto Networks NGFW dataset name. A pack-building session found "
            "these names not permitted as a parsing rule's target (OBSERVED, "
            "relayed 2026-11-21; the console message was not captured). "
            "Whether every platform-native dataset is refused is not "
            "established.",
            "Target a dataset the pack owns, <vendor>_<product>_raw, and "
            "model that same name in the pack's [MODEL: dataset=...] header. "
            "If the platform refuses a target, raise its console or install "
            "message as an issue at https://github.com/gocortexio/skills/issues "
            "(references/install-blockers.md).",
        ))
    return out


# ----- WARN-054  a comparison key captured to the end of the line

# A capture that runs to end-of-line inherits whatever the device put
# there. Devices commonly emit a trailing space after a CLI command, and
# a greedy tail keeps it: the field is populated, non-empty, not the
# sentinel, and reads correctly in every sample and table. It differs
# from the same value written without the space only under exact
# comparison -- so a comp by the field shows the command, and a filter
# written the obvious way against those same records returns nothing.
# The correlation is then structurally incapable of matching, and it
# fails as an empty result set rather than an error.
#
# Scoped deliberately to fields that are COMPARED rather than displayed.
# A free-text description legitimately wants the tail; flagging every
# greedy capture would be noise. Advisory, because a source may be known
# never to emit trailing whitespace.
_GREEDY_TAIL_RE = re.compile(r"\((?:\.\+|\.\*)\)(?:\$)?$")
_COMPARISON_KEY_RE = re.compile(
    r"^xdm\.(?:[\w]+\.)*process\.command_line$"
    r"|^xdm\.event\.original_event_type$"
)


def _check_warn054(code_lines: List[str]) -> List[dict]:
    """A comparison-key field taking a capture that runs to the end of
    the line, so any trailing whitespace the device emitted is retained
    and every exact comparison against the field silently fails."""
    if not _is_model(code_lines):
        return []
    text = "\n".join(_strip_line_comment(ln) for ln in code_lines)
    temp_pattern = _temp_var_patterns(text)
    out: List[dict] = []
    seen: set = set()
    for a in _top_level_xdm_assignments(code_lines):
        if not _COMPARISON_KEY_RE.match(a["path"]):
            continue
        for name in re.findall(r"\b(\w+)\b", a["rhs"]):
            pat = temp_pattern.get(name)
            if not pat or not _GREEDY_TAIL_RE.search(pat):
                continue
            # One finding per fragile capture, not per field it feeds:
            # source and target command_line commonly take the same temp.
            if pat in seen:
                break
            seen.add(pat)
            fixed = _GREEDY_TAIL_RE.sub(r"(.*\\S)", pat)
            out.append(
                _violation(
                    "WARN-054",
                    "warning",
                    a["line"],
                    f"'{a['path']}' takes a capture that runs to the end of "
                    f'the line ("{pat}"), so it inherits any trailing '
                    "whitespace the device emitted. The field still looks "
                    "correct in a sample and in a comp, but an exact "
                    "comparison against it fails silently -- a filter for "
                    "the command returns zero rows rather than an error, "
                    "and nobody investigates an empty result set.",
                    "Terminate the capture on CONTENT rather than on the "
                    f'line ending: "{fixed}". The required final \\S is '
                    "greedy up to the last non-space character, so it takes "
                    "the whole value and drops the trailing whitespace "
                    "without needing a trim. See "
                    "references/process-mapping.md.",
                )
            )
            break
    return out


# ----- WARN-052  a capture qualified by letter case alone

# XQL matches case-insensitively, so an uppercase character class does NOT
# restrict a capture to uppercase text: [A-Z] matches lowercase too. A
# pattern that lifts an identifier out of free text and relies on the
# class to mean "this token is a message tag, not prose" therefore
# captures whatever sits in that position -- a function name, a word --
# and the field ends up populated with a plausible but wrong value, which
# passes a null check, an empty check and a sentinel check alike.
#
# Structure is what qualifies a capture. A group introduced by a literal
# (a % sigil, a key name, a quote) is anchored and safe; only a group
# reached through nothing but whitespace and positional wildcards is
# flagged. A pattern containing any literal word is treated as anchored.
_CASE_GROUP_RE = re.compile(r"(?:\\s[*+]|\s)\(\[A-Z")
_CLASS_STRIP_RE = re.compile(r"\[[^\]]*\]")
_ESCAPE_STRIP_RE = re.compile(r"\\[A-Za-z]")
_LITERAL_WORD_RE = re.compile(r"[A-Za-z]{3,}")


def _pattern_has_literal_anchor(pattern: str) -> bool:
    """True when the pattern contains a literal word outside a character
    class -- a key name, a vendor token, a phrase -- which identifies the
    position structurally rather than by case."""
    stripped = _CLASS_STRIP_RE.sub("", pattern)
    stripped = _ESCAPE_STRIP_RE.sub("", stripped)
    return bool(_LITERAL_WORD_RE.search(stripped))


def _check_warn052(code_lines: List[str]) -> List[dict]:
    """A capture group whose only qualifier is an uppercase character
    class, reached through whitespace and positional wildcards with no
    literal anchor. Case cannot qualify a capture because XQL folds case;
    structure must. Advisory."""
    if not _is_model(code_lines):
        return []
    out: List[dict] = []
    seen: set = set()
    for i, raw in enumerate(code_lines):
        cp = _strip_line_comment(raw)
        for m in _REGEXTRACT_RAW_RE.finditer(cp):
            pat = m.group(1)
            if not _CASE_GROUP_RE.search(pat):
                continue
            if _pattern_has_literal_anchor(pat):
                continue
            if pat in seen:
                continue
            seen.add(pat)
            out.append(
                _violation(
                    "WARN-052",
                    "warning",
                    i + 1,
                    f'Capture qualified by letter case alone: "{pat}". XQL '
                    "matches case-insensitively, so [A-Z] also matches "
                    "lowercase text and the class does not restrict what "
                    "the group captures. Reached through whitespace with no "
                    "literal anchor, this takes whatever token sits in that "
                    "position -- and the field is then populated with a "
                    "plausible but wrong value, which passes a null, empty "
                    "and sentinel check alike.",
                    "Qualify the capture STRUCTURALLY: anchor it on a sigil "
                    "or key that identifies the token (%FACILITY-SEV-MNEMONIC, "
                    "key=value). Where the position is free text, enumerate "
                    "the documented vendor tags explicitly and let anything "
                    "else fall back, rather than relying on case.",
                )
            )
    return out


# ----- WARN-042  authentication-story mandatory mapping (auto-detected)


_AUTH_MANDATORY = [
    "xdm.source.ipv4",
    "xdm.source.port",
    "xdm.target.ipv4",
    "xdm.target.port",
    "xdm.target.resource.name",
    "xdm.network.ip_protocol",
    "xdm.event.type",
    "xdm.event.tags",
    "xdm.event.operation",
    "xdm.event.original_event_type",
    "xdm.event.outcome",
    "xdm.auth.service",
    "xdm.source.user.upn",
    "xdm.source.user.identity_type",
    "xdm.source.user.user_type",
]

_AUTH_FIELD_HINT = {
    "xdm.source.ipv4": "map the real client address from the raw log "
    "(never a static value, list, empty string, or the reporting device); "
    "a record that carries no client may leave it unmapped with a NOT "
    "MAPPED row in the header saying so",
    "xdm.source.port": "map the value, else xdm.source.port = to_integer(0)",
    "xdm.target.ipv4": 'map the value, else xdm.target.ipv4 = "" '
    "(string here, never a list)",
    "xdm.target.port": "map the value, else xdm.target.port = to_integer(0)",
    "xdm.target.resource.name": "name the device / application / service "
    "the principal authenticated TO, derived from the raw log (an explicit "
    "target or application field, a Kerberos service principal, the "
    "accessed device name, else its address); set it IN ADDITION to "
    "xdm.target.host.hostname / xdm.target.application.name / "
    "xdm.target.ipv4 when the target is a party other than the device "
    "that wrote the record; on a login INTO that device it carries the "
    "device and xdm.target.ipv4 is \"\" (O6); never pad it",
    "xdm.network.ip_protocol": "assign XDM_CONST.IP_PROTOCOL_* "
    "(pad IP_PROTOCOL_IP when the protocol is absent)",
    "xdm.event.type": 'resolve to a value containing "authentication"',
    "xdm.event.tags": "xdm.event.tags = "
    "arraycreate(XDM_CONST.EVENT_TAG_AUTHENTICATION)",
    "xdm.event.operation": "derive the specific XDM_CONST.OPERATION_TYPE_* "
    "(AUTH_LOGIN for a password login, AUTH_MFA for MFA); leave unmapped "
    "rather than guessing when the event kind is unclear",
    "xdm.event.original_event_type": "carry the raw vendor event name",
    "xdm.event.outcome": "XDM_CONST.OUTCOME_SUCCESS / OUTCOME_FAILED only, "
    "on conclusive events",
    "xdm.auth.service": "the ROLE this system played in the "
    'authentication flow, decided per event type: "IDP" when it '
    'validates the credential, "SP" when it initiates and relies on '
    'another to validate, "Universal" when the source is not a known IdP '
    "provider (local auth, TACACS+, SSH onto a device). Never a service "
    "name -- the protocol or mechanism belongs in xdm.auth.auth_method, "
    "xdm.network.application_protocol or xdm.logon.package_name",
    "xdm.source.user.upn": "the authenticated identity in UPN format "
    "(the authentication-story correlation key)",
    "xdm.source.user.identity_type": "derive the XDM_CONST.IDENTITY_TYPE_* "
    "member (IDENTITY_TYPE_USER for a human principal -- the common case; "
    "MACHINE / BUILTIN / VIRTUAL per the principal); pad "
    "XDM_CONST.IDENTITY_TYPE_UNKNOWN",
    "xdm.source.user.user_type": "always derive the XDM_CONST.USER_TYPE_* "
    "member: USER_TYPE_MACHINE_ACCOUNT for a $-suffixed account, "
    "USER_TYPE_SERVICE_ACCOUNT for a svc_/service/gserviceaccount name, "
    "else USER_TYPE_REGULAR (the default)",
}

_AUTH_OPERATION_RE = re.compile(r"OPERATION_TYPE_AUTH_\w+")

# Broader event-signal vocabulary, mirroring profile_log.py's
# _AUTH_VALUE_RE. A rule can model an authentication event without ever
# using an explicit XDM auth marker (EVENT_TAG_AUTHENTICATION,
# OPERATION_TYPE_AUTH_*, or the word "authentication" in event.type) --
# e.g. xdm.event.original_event_type = "user.login". When an
# event-classification field carries such a literal, WARN-042 must still
# classify the rule as authentication so the mandatory-field checklist
# applies. Word-ish boundaries (allowing a leading "_"/"-"/".") keep the
# tokens from matching inside unrelated words while still firing on
# "user.login" and "ssh_user_login".
_AUTH_LITERAL_RE = re.compile(
    r"(?<![a-z0-9])("
    r"logon|logoff|login|logout|logged[ _-]?in|logged[ _-]?out|"
    r"sign[ _-]?in|sign[ _-]?on|signin|signon|"
    r"authentication|authenticated|"
    r"mfa|multi-factor|two-factor|2fa|otp|sso|saml|kerberos|"
    r"password|credential"
    r")(?![a-z0-9])",
    re.IGNORECASE,
)

# The event-classification fields whose literal values carry event
# semantics. Only these are scanned for the broader auth literal signal,
# to keep classification conservative (an auth token in, say, a hostname
# or username field must not flip a rule to "authentication").
_AUTH_SIGNAL_FIELDS = (
    "xdm.event.type",
    "xdm.event.original_event_type",
    "xdm.event.operation",
)

# Value-conformance vocabularies. A mandatory authentication field that is
# present but assigned a value the authentication story forbids is as
# damaging as leaving it unmapped, so WARN-042 also checks the value when
# it can do so with certainty.
_AUTH_ANY_OPERATION_RE = re.compile(r"OPERATION_TYPE_[A-Z_]+")
_AUTH_OUTCOME_RE = re.compile(r"OUTCOME_[A-Z_]+")
_AUTH_OUTCOME_OK = {"OUTCOME_SUCCESS", "OUTCOME_FAILED"}
# xdm.auth.service is the ROLE the logging system played in the
# authentication flow, not a service name. The official page "XDM fields
# for mapping authentication events" documents "SP" (the system
# initiating the request) and "IDP" (the system that validates the
# authentication), mapped per event type. "Universal" is GoCortexIO house
# law for a source that is not a known IdP provider (local auth, TACACS+,
# SSH onto a device); it is deliberately absent from the published page,
# so do NOT drop it on the strength of that page listing only two values.
# See references/house-conventions.md.
#
# The schema types this field as a plain String, and that is exactly how
# an earlier version of this check came to have the rule backwards: it
# reasoned from the String type to the absence of a vocabulary and
# flagged the two correct values as deprecated. A String-typed field can
# still carry a documented closed vocabulary.
_AUTH_SERVICE_ROLES = {"SP", "IDP", "UNIVERSAL"}
# Literals seen in shipped rules that are service NAMES rather than
# roles. Used only to make the remedy concrete when one is found; the
# check flags any non-role literal, not merely these.
_AUTH_SERVICE_KNOWN_NAMES = {
    "KERBEROS", "NTLM", "OAUTH2", "SAML", "SSO", "RADIUS", "TACACS+",
    "LDAP", "LOGIN", "MFA", "SSH", "TELNET", "SNMP", "SNMPV3", "CLI",
    "GUI", "DASHBOARD", "API", "LOCAL",
}
# xdm.target.resource.name carries the identity of the entity the
# principal authenticated TO, so it must never be padded. A MEANINGFUL
# constant is legitimate -- a dedicated SSL-VPN portal or console feed
# where every record targets the same named thing really does have a
# constant target, and "AWS Console" is information. What is never
# legitimate is a PLACEHOLDER: it satisfies the mandatory-field check
# while asserting that the target is known and is nothing, which is how
# an inverted authentication rule passes the linter. Only placeholders
# are flagged (WARN-055), so the check has nothing to say about an
# honest constant.
_AUTH_TARGET_PLACEHOLDERS = {
    "",
    "-",
    "--",
    "n/a",
    "na",
    "none",
    "null",
    "nil",
    "unknown",
    "unspecified",
    "not applicable",
}


def _rhs_has_dynamic(rhs: str) -> bool:
    """True when the RHS can resolve to a value the linter cannot see
    statically: a temp reference, an xdm.* read, an XDM_CONST.*, or any
    function call. Used to suppress value-conformance flags on anything
    that is not a self-contained literal -- the linter must never guess a
    temp's or expression's runtime value."""
    if "XDM_CONST." in rhs:
        return True
    if re.search(r"[A-Za-z_]\w*\s*\(", rhs):  # function call e.g. if(, concat(
        return True
    if re.search(r"(?<![\w.])_[A-Za-z]\w*", rhs):  # temp reference
        return True
    if re.search(r"\bxdm\.", rhs):  # reads another xdm field
        return True
    return False


def _rhs_is_static_literal(rhs: str) -> bool:
    """True only when the RHS is a self-contained static literal: a single
    quoted string (including the empty string) or a bare number. A bare
    identifier is a raw-column reference, not a literal, so it returns
    False -- the linter must never mistake a direct-column mapping
    (xdm.source.ipv4 = src_ip) for a hard-coded value."""
    body = rhs.strip().rstrip(",").strip()
    if not body:
        return False
    if re.fullmatch(r'"[^"]*"', body):
        return True
    if re.fullmatch(r"-?\d+(?:\.\d+)?", body):
        return True
    return False


def _auth_value_issues(path: str, rhs: str) -> List[tuple]:
    """Return [(message, suggestion)] for a mapped mandatory auth field
    whose value violates the closed vocabulary the authentication story
    demands. Conservative on purpose. A definitively wrong, self-contained
    literal is flagged; the XDM_CONST members xdm.event.outcome,
    xdm.event.operation and xdm.event.tags use are judged wherever they sit
    in the value, if() branches included; a list in xdm.target.ipv4 is
    flagged; and one branch reads a column, a bare xdm.source.user.upn
    whose own name does not say it holds a UPN, because the upn must be
    UPN-shaped and only the shape guard makes it so. xdm.auth.service is
    judged by _auth_service_bad_literals. An xdm read, and a function call
    in any other field, is left alone so that legitimate runtime-resolved
    mappings never false-fire."""
    issues: List[tuple] = []
    lits = re.findall(r'"([^"]*)"', rhs)

    if path == "xdm.source.ipv4":
        if _rhs_is_static_literal(rhs):
            issues.append((
                "This rule models an authentication event, but "
                "xdm.source.ipv4 is assigned a static literal. The source "
                "address must be mapped from the raw log (never a static "
                "value, list, or empty string), or the authentication "
                "story cannot correlate the client.",
                "Map the real client address from the raw log.",
            ))
    elif path == "xdm.source.user.upn":
        if _rhs_is_static_literal(rhs):
            issues.append((
                "This rule models an authentication event, but "
                "xdm.source.user.upn is assigned a static literal. The upn "
                "is the story correlation key and cannot be empty or "
                "hard-coded -- it must carry the authenticated identity "
                "from the raw log.",
                "Derive the upn from the raw principal with the shape "
                'guard: if(_u contains "@", _u, _u != null, '
                'concat(_u, "@localhost")).',
            ))
        else:
            # The upn must ALWAYS be UPN-shaped. A bare identifier is only
            # acceptable when its own name says the source is a UPN
            # (upn / userPrincipalName / principal / email / mail /
            # alternateId); any other bare username must go through the
            # shape-guard idiom.
            body = rhs.strip().rstrip(",").strip()
            m = re.fullmatch(r"_?[A-Za-z]\w*", body)
            if m and body.lower() not in ("null", "true", "false"):
                name = body.lower()
                if not any(t in name for t in
                           ("upn", "principal", "email", "mail",
                            "alternateid", "alternate_id")):
                    issues.append((
                        "This rule models an authentication event, but "
                        f"xdm.source.user.upn is assigned the bare "
                        f"identifier '{body}', which may not be UPN-shaped. "
                        "The upn must ALWAYS be user@domain.",
                        "Use the shape guard: xdm.source.user.upn = "
                        f'if({body} contains "@", {body}, {body} != null, '
                        f'concat({body}, "@localhost")). A direct mapping '
                        "is only safe when the source field is a UPN by "
                        "definition (see authentication-mapping.md).",
                    ))
    elif path == "xdm.target.ipv4":
        if "arraycreate(" in rhs or re.match(r"\s*\[", rhs):
            issues.append((
                "This rule models an authentication event, but "
                "xdm.target.ipv4 is assigned a list. This field is a single "
                "string, not an array.",
                'Map a single value, else xdm.target.ipv4 = "".',
            ))
    elif path == "xdm.network.ip_protocol":
        if "IP_PROTOCOL_" not in rhs and _rhs_is_static_literal(rhs):
            issues.append((
                "This rule models an authentication event, but "
                "xdm.network.ip_protocol is assigned a raw literal instead "
                "of the XDM enum.",
                "Assign XDM_CONST.IP_PROTOCOL_* "
                "(IP_PROTOCOL_TCP for interactive auth).",
            ))
    elif path == "xdm.source.user.identity_type":
        if "IDENTITY_TYPE_" not in rhs and _rhs_is_static_literal(rhs):
            issues.append((
                "This rule models an authentication event, but "
                "xdm.source.user.identity_type is assigned a raw literal "
                "instead of the XDM enum.",
                "Assign XDM_CONST.IDENTITY_TYPE_* "
                "(IDENTITY_TYPE_USER for a human principal; "
                "IDENTITY_TYPE_UNKNOWN as the fall-back).",
            ))
    elif path == "xdm.source.user.user_type":
        if "USER_TYPE_" not in rhs and _rhs_is_static_literal(rhs):
            issues.append((
                "This rule models an authentication event, but "
                "xdm.source.user.user_type is assigned a raw literal "
                "instead of the XDM enum.",
                "Assign XDM_CONST.USER_TYPE_* "
                "(USER_TYPE_REGULAR as the default; MACHINE_ACCOUNT / "
                "SERVICE_ACCOUNT per the principal).",
            ))
    elif path == "xdm.event.type":
        if lits and not _rhs_has_dynamic(rhs) and not any(
            "authentication" in s.lower() for s in lits
        ):
            issues.append((
                "This rule models an authentication event, but "
                'xdm.event.type does not resolve to a value containing '
                '"authentication", which the authentication story keys on.',
                'Resolve xdm.event.type to a value containing '
                '"authentication".',
            ))
    elif path == "xdm.event.tags":
        if "EVENT_TAG_" in rhs and "EVENT_TAG_AUTHENTICATION" not in rhs:
            issues.append((
                "This rule models an authentication event, but "
                "xdm.event.tags enumerates tag constants without "
                "XDM_CONST.EVENT_TAG_AUTHENTICATION, the story marker tag.",
                "xdm.event.tags = "
                "arraycreate(XDM_CONST.EVENT_TAG_AUTHENTICATION).",
            ))
    elif path == "xdm.event.operation":
        ops = _AUTH_ANY_OPERATION_RE.findall(rhs)
        if ops and not any(o.startswith("OPERATION_TYPE_AUTH") for o in ops):
            issues.append((
                "This rule models an authentication event, but "
                "xdm.event.operation is a non-authentication operation.",
                "Use XDM_CONST.OPERATION_TYPE_AUTH_LOGIN (password) or "
                "OPERATION_TYPE_AUTH_MFA (involves MFA).",
            ))
    elif path == "xdm.event.outcome":
        bad = sorted(
            {o for o in _AUTH_OUTCOME_RE.findall(rhs) if o not in _AUTH_OUTCOME_OK}
        )
        if bad:
            issues.append((
                "This rule models an authentication event, but "
                f"xdm.event.outcome uses {', '.join(bad)}. The "
                "authentication story supports OUTCOME_SUCCESS / "
                "OUTCOME_FAILED only.",
                "Use XDM_CONST.OUTCOME_SUCCESS or OUTCOME_FAILED, on "
                "conclusive events only.",
            ))
    elif path == "xdm.auth.service":
        # xdm.auth.service is the ROLE the system played in the
        # authentication flow: SP / IDP / Universal. A service NAME here
        # (Kerberos, SSH, TACACS+, "Login", ...) is the defect, and it is
        # the one this bundle itself taught for several versions.
        #
        # Two shapes are judged. A self-contained literal is decided
        # outright. An if()-chain is decided only when EVERY literal it
        # can return is a non-role value: a chain mixing roles and
        # non-roles is left alone, because the non-role branch may be a
        # deliberate passthrough the linter cannot evaluate. Without the
        # chain case the check would be nearly inert -- shipped rules
        # assign this field from an if()-chain far more often than from a
        # bare literal.
        bad = _auth_service_bad_literals(rhs)
        if bad:
            shown = ", ".join(f'"{b}"' for b in bad)
            issues.append((
                "This rule models an authentication event, but "
                f"xdm.auth.service is assigned {shown}. That is an "
                "authentication service NAME; the field carries the ROLE "
                "the system played in the authentication flow.",
                'Use "IDP" when this system validates the credential, '
                '"SP" when it initiates the request and relies on another '
                'to validate, or "Universal" when the source is not a '
                "known IdP provider (local auth, TACACS+, SSH onto a "
                "device). Move the protocol or mechanism to "
                "xdm.auth.auth_method, xdm.network.application_protocol "
                "or xdm.logon.package_name -- see "
                "references/authentication-mapping.md.",
            ))
    return issues


def _auth_service_bad_literals(rhs: str) -> List[str]:
    """Return the non-role string literals xdm.auth.service can resolve
    to, or [] when the value is acceptable or cannot be judged.

    Judged conservatively, in the same spirit as the rest of WARN-042:

    - a self-contained literal is judged directly;
    - an if()-chain is judged only when every literal it can return is a
      non-role value, so a chain that already returns a role on some
      branch is never second-guessed;
    - anything else (a bare column, a temp, a function result) returns []
      because the linter cannot see its runtime value.
    """
    body = rhs.strip().rstrip(",").strip()
    if not body:
        return []
    if _rhs_is_static_literal(body):
        lit = body.strip('"')
        if lit.upper() in _AUTH_SERVICE_ROLES:
            return []
        return [lit] if lit else []
    m = re.match(r"^([A-Za-z_]\w*)\s*\((.*)\)\s*$", body, re.DOTALL)
    if not m:
        return []
    fn, inner = m.group(1).lower(), m.group(2)
    args = _split_top_level_args(inner)
    if fn == "if":
        # if(pred1, val1, pred2, val2, ..., [default]) -- only the odd
        # positions, plus a trailing default on an odd argument count,
        # are values the field can actually receive. Reading predicate
        # literals as returned values would put "yes" and "23" in the
        # finding and send the author looking for a field that never
        # holds them.
        vals = [a for i, a in enumerate(args) if i % 2 == 1]
        if len(args) % 2 == 1:
            vals.append(args[-1])
    elif fn in ("coalesce", "arrayindex"):
        vals = args
    else:
        # concat(), to_string(), lowercase() and friends BUILD a value
        # rather than select one, so their literals are fragments of the
        # result rather than the result. Not judged.
        return []
    lits = []
    for v in vals:
        v = v.strip()
        if re.fullmatch(r'"[^"]*"', v):
            lit = v.strip('"')
            if lit:
                lits.append(lit)
    if not lits:
        return []
    if any(x.upper() in _AUTH_SERVICE_ROLES for x in lits):
        return []
    seen, out = set(), []
    for x in lits:
        if x not in seen:
            seen.add(x)
            out.append(x)
    return out


def _split_top_level_args(inner: str) -> List[str]:
    """Split a function argument list on commas that are not nested
    inside parentheses or a string literal."""
    args, buf, depth, in_str = [], [], 0, False
    i = 0
    while i < len(inner):
        ch = inner[i]
        if in_str:
            buf.append(ch)
            if ch == "\\" and i + 1 < len(inner):
                buf.append(inner[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
            buf.append(ch)
        elif ch == "(":
            depth += 1
            buf.append(ch)
        elif ch == ")":
            depth -= 1
            buf.append(ch)
        elif ch == "," and depth == 0:
            args.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
        i += 1
    if buf:
        args.append("".join(buf))
    return [a.strip() for a in args if a.strip()]


def _auth_marker_line(assigns: List[dict]) -> Optional[int]:
    """The line of the first assignment that classifies the assignments
    as an authentication event, or None. ``assigns`` is what
    ``_top_level_xdm_assignments`` returns, over a whole block (WARN-042)
    or over one statement (WARN-059)."""
    for a in assigns:
        path, rhs = a["path"], a["rhs"]
        if path == "xdm.event.tags" and "EVENT_TAG_AUTHENTICATION" in rhs:
            return a["line"]
        if path == "xdm.event.operation" and _AUTH_OPERATION_RE.search(rhs):
            return a["line"]
        # Marker words are matched against QUOTED LITERALS only -- a temp
        # named _authentication_kind on the RHS must not classify the rule.
        if path == "xdm.event.type" and any(
            "authentication" in lit.lower()
            for lit in re.findall(r'"([^"]*)"', rhs)
        ):
            return a["line"]
        # Broader event signal: an auth literal in an event-classification
        # field (e.g. xdm.event.original_event_type = "user.login") models
        # an authentication event even without an explicit XDM auth marker.
        if path in _AUTH_SIGNAL_FIELDS:
            if any(_AUTH_LITERAL_RE.search(lit) for lit in re.findall(r'"([^"]*)"', rhs)):
                return a["line"]
    return None


_NOT_MAPPED_ROW_RE = re.compile(r"^\s*//\s+(xdm\.[\w.]+)\s+--\s+(\S.*)$")
# The scaffold's own TODO rows, which instruct the author to map a field:
# a leading TODO, its AUTH / NETWORK MANDATORY and RECOMMENDED markers and
# its "(map from raw)". Case-sensitive, so a reason that merely uses the
# word "mandatory" is still a reason.
_NOT_MAPPED_TODO_RE = re.compile(
    r"^(?:TODO\b|(?:AUTH|NETWORK) MANDATORY\b|AUTH RECOMMENDED\b|"
    r"PROCESS \(recommended)|\(map from raw\)")
# The headings a header carries, as the template and the scaffolder write
# them. A section runs from its heading, across any prose, to the next of
# these or the end of the comment run, so a section that keeps the
# template's explanatory paragraph still holds its rows.
_HEADER_HEADING_RE = re.compile(
    r"^(?:OBSERVER AS PARTY|NAMED PARTIES|NOTES|NOT MAPPED|TODO / NOT MAPPED|"
    r"REVIEW UNMODELLED|RAISE SKILL ISSUES|ALERT / EVENT FIELD MAPPING|"
    r"SOURCE FIELD MAPPING|EVENT FIELD MAPPING|FIELD MAPPING|MAPPED)\b")


def _header_section_rows(lines: Iterable[str], heading: str) -> List[Tuple[str, str]]:
    """``[(xdm path, text after --)]`` for every ``//   xdm.x -- text``
    row inside the header section that opens at ``heading``. A row still
    holding a template placeholder (``<...>``) is not a row."""
    out: List[Tuple[str, str]] = []
    inside = False
    for raw in lines:
        stripped = raw.lstrip()
        if not stripped.startswith("//"):
            inside = False
            continue
        text = stripped[2:].strip()
        known = _HEADER_HEADING_RE.match(text)
        if known:
            inside = known.group(0) == heading
            continue
        m = _NOT_MAPPED_ROW_RE.match(raw)
        if inside and m and not re.search(r"<[^<>]+>", m.group(2)):
            out.append((m.group(1), m.group(2)))
    return out


def _not_mapped_rows(lines: Iterable[str]) -> set:
    """The xdm.* paths a header's NOT MAPPED section names with a reason,
    as ``//   xdm.source.ipv4   -- <reason>`` rows (see
    _header_section_rows). A reason that is one of the scaffold's TODO
    rows, an instruction to map the field, is not a reason."""
    return {path for path, reason in _header_section_rows(lines, "NOT MAPPED")
            if not _NOT_MAPPED_TODO_RE.search(reason)}


def _story_satisfied(code_lines: List[str], assigns: List[dict],
                     preamble: Iterable[str] = ()) -> set:
    """The paths a story check may count as mapped: assigned at least once
    with a value ERR-037 does not refuse. An observer value never
    satisfies the authentication or network story."""
    refused = _observer_refused(code_lines, preamble)
    return {a["path"] for a in assigns if (a["path"], a["line"]) not in refused}


_STORY_OBSERVER_NOTE = (
    " It is assigned, but only from the identity of the device that wrote "
    "the record (ERR-037), or from a column WARN-062 asks about that the "
    "header does not declare as a resident agent, and such a value never "
    "satisfies the story."
)


def _check_warn042(code_lines: List[str], preamble: Iterable[str] = ()) -> List[dict]:
    """Auto-detect an authentication event and warn (never block) when a
    field in the authoritative authentication-story mandatory set is not
    mapped. A rule is treated as an authentication rule when it carries a
    definitive auth marker -- the EVENT_TAG_AUTHENTICATION tag on
    xdm.event.tags, an OPERATION_TYPE_AUTH_* operation on
    xdm.event.operation, or an xdm.event.type value containing
    "authentication" -- OR a broader auth literal (login, logon, signin,
    mfa, sso, ...) in an event-classification field such as
    xdm.event.original_event_type = "user.login", so a rule that models
    authentication without ever using an explicit XDM marker is still
    classified. When a marker is found, every missing mandatory field is
    reported at the marker line,
    and every mapped mandatory field whose value violates the closed
    vocabulary the authentication story demands (the wrong const, a static
    source address, a list where a string is required, and so on) is
    reported at its own line. Advisory only (warning severity), so the
    exit code stays 0. Value conformance is conservative: it judges
    self-contained literals, the XDM_CONST members of outcome, operation and
    tags, a list in target.ipv4, the literals an auth.service value can
    return, and one column, a bare upn whose name does not say it holds a
    UPN; xdm reads are never second-guessed. See
    references/authentication-mapping.md."""
    if not _is_model(code_lines):
        return []
    assigns = _top_level_xdm_assignments(code_lines)
    targets = {a["path"]: a["line"] for a in assigns}
    rhs_by_path = {a["path"]: a["rhs"] for a in assigns}
    marker_line = _auth_marker_line(assigns)
    if marker_line is None:
        return []
    satisfied = _story_satisfied(code_lines, assigns, preamble)
    declared = _not_mapped_rows(list(preamble) + list(code_lines))
    out: List[dict] = []
    for field in _AUTH_MANDATORY:
        if field in satisfied:
            continue
        # A record with no client: the header's NOT MAPPED section says so,
        # which is the honest answer, never the reporting device's address.
        if field == "xdm.source.ipv4" and field not in targets and field in declared:
            continue
        note = _STORY_OBSERVER_NOTE if field in targets else ""
        out.append(
            _violation(
                "WARN-042",
                "warning",
                marker_line,
                f"This rule models an authentication event, so {field} is "
                "mandatory for the XDM authentication story but is not "
                f"mapped.{note} A mandatory field left unmapped drops the "
                "event from the story and from identity analytics.",
                f"Map {field}: {_AUTH_FIELD_HINT[field]} "
                "(see references/authentication-mapping.md).",
            )
        )
    # A second xdm.event.tags assignment silently overwrites the first,
    # dropping its story tag. Reported here for auth-marked rules; when
    # the NETWORK marker is also present, WARN-043 owns the finding, so
    # skip it to avoid double-reporting on a dual rule.
    tags_assigns = [a for a in assigns if a["path"] == "xdm.event.tags"]
    network_marked = any(
        "EVENT_TAG_NETWORK" in a["rhs"] for a in tags_assigns
    )
    if len(tags_assigns) > 1 and not network_marked:
        out.append(
            _violation(
                "WARN-053",
                "warning",
                tags_assigns[1]["line"],
                "xdm.event.tags is assigned more than once IN THIS BLOCK; "
                "the later "
                "assignment overwrites the earlier one, dropping its story "
                "tag.",
                "Emit ONE merged xdm.event.tags = arraycreate(...) carrying "
                "every story tag.",
            )
        )
    # WARN-055: the no-pad rule for the authentication target. The
    # PRESENCE of xdm.target.resource.name is WARN-042's business (the
    # field is in _AUTH_MANDATORY); this is the separate, separately
    # promotable rule that a placeholder does not count as mapping it.
    # Emitted from here, like WARN-053 above, so it reuses the auth-marker
    # detection rather than repeating it.
    resource_rhs = rhs_by_path.get("xdm.target.resource.name")
    if resource_rhs is not None and _rhs_is_static_literal(resource_rhs):
        body = resource_rhs.strip().rstrip(",").strip().strip('"')
        if body.strip().lower() in _AUTH_TARGET_PLACEHOLDERS:
            out.append(
                _violation(
                    "WARN-055",
                    "warning",
                    targets["xdm.target.resource.name"],
                    "This rule models an authentication event and pads "
                    "xdm.target.resource.name with a placeholder. That field "
                    "carries the identity of the device / application / "
                    "service the principal authenticated TO, so a "
                    "placeholder asserts that the target is known and is "
                    "nothing, which is never true. Padding it satisfies the "
                    "mandatory-field check while leaving the event "
                    "targetless -- the state in which an inverted "
                    "authentication rule passes the linter.",
                    "Derive xdm.target.resource.name from the raw log (an "
                    "explicit target or application field, a Kerberos "
                    "service principal, the accessed device name, else its "
                    "address), or let an if() resolve it to null on records "
                    "that genuinely have no target. A null is visible in a "
                    "population count; a pad is not. See "
                    "references/authentication-mapping.md.",
                )
            )
    # Value conformance: a mandatory field that is mapped but carries a
    # forbidden value is as damaging as one left unmapped.
    for field in _AUTH_MANDATORY:
        if field not in rhs_by_path:
            continue
        for msg, fix in _auth_value_issues(field, rhs_by_path[field]):
            out.append(
                _violation(
                    "WARN-042",
                    "warning",
                    targets[field],
                    f"{msg} (see references/authentication-mapping.md).",
                    fix,
                )
            )
    return out


# ----- WARN-059  closed vocabulary on an OPTIONAL authentication field
#
# WARN-042 checks the values of the MANDATORY authentication fields. Two
# OPTIONAL fields also have a vocabulary this bundle documents as a closed
# list, and nothing checked them: a rule could write its source's own
# words into either and lint clean. The sets are the "Optional fields"
# table of references/authentication-mapping.md, the values the vendor's
# authentication-mapping page lists as supported; a test keeps the two
# copies equal.
#
# The scope is exactly where the bundle states the sets: an
# AUTHENTICATION event, and xdm.source.host.device_category only (no set
# is stated for the target or intermediate host). Outside the
# authentication story both fields carry the source's own vocabulary by
# design -- virtualization-mapping.md takes a vendor label into
# operation_sub_type, and asset feeds write vendor device classes into
# device_category -- so the check does not run there.
#
# Authentication is judged per STATEMENT, not per block. A MODEL block can
# hold several ';'-terminated statements over different record kinds, and
# a marker in one says nothing about the records another writes: judged
# per block, an upstream rule with an authentication statement beside its
# VM-lifecycle statements had its VM-lifecycle labels flagged. The marker
# is WARN-042's. A marker set inside a [RULE:] the statement calls is not
# seen, so such a statement goes unjudged.
#
# The same reasoning applies inside one statement, and this check does
# not follow it there. A statement can classify several record kinds
# through if() chains, which is the shape this bundle prescribes
# (per-record classification), so a marker in a statement does not make
# every record it writes an authentication record. The statement is
# judged as a whole: every literal branch of the field's chain is read,
# including a branch that only ever writes a command or audit record, and
# such a value is reported although the list does not apply to it. The
# finding and the reference page say so. Following the branches was
# prototyped (a field branch keyed on the same conditions, in the same
# order, as a marker branch that writes no marker is left unjudged) and
# measured: it left no branch unjudged in the shipped content-pack rules,
# their history, the upstream modelling rules or this bundle's worked
# examples, because real field chains are keyed on other conditions than
# the marker chains, so it was not taken.
#
# Only literals are judged: a self-contained string, the VALUE positions
# of an if() chain and the arguments of coalesce(), recursively. A column
# or temp passed straight in is not judged, because its value is not
# visible here. Spelling is compared exactly, where WARN-042's role check
# folds case: matching the documented spelling costs nothing, and whether
# every consumer of these fields folds case is not established.
#
# The documented operation_sub_type list ends in null, read here as the
# field left null (a bare null, or no default branch), which is what the
# finding's remedy asks for and how the reference page leaves an optional
# field with no value. The four-character string "null" is not a null, so
# it is reported like any other non-member.
_AUTH_OPTIONAL_VOCAB = {
    "xdm.event.operation_sub_type": (
        "hardware_token", "password", "application", "email", "sms",
        "voice", "trusted_login", "Generic SSO",
    ),
    "xdm.source.host.device_category": ("Computer", "Mobile", "Tablet", "IOT"),
}


def _statement_numbers(code_lines: List[str]) -> List[int]:
    """The statement each line belongs to, by line index. A statement ends
    at a ';' outside strings and comments, so the line holding the ';'
    belongs to the statement it closes."""
    masked = _mask_literals_and_comments("\n".join(code_lines))
    out: List[int] = []
    n = 0
    for ln in masked.split("\n"):
        out.append(n)
        n += ln.count(";")
    return out


def _value_literals(rhs: str) -> List[str]:
    """The string literals a value can resolve to: a self-contained
    literal, the value positions of if() and the arguments of coalesce(),
    recursively. Anything else -- a column, a temp, a function that BUILDS
    a value -- contributes nothing, because its value is not visible. A
    trailing ',' is not part of the value, and nor is anything from the
    statement's ';' on: the assignment window can run past a ';' into the
    next statement's first line."""
    semi = _mask_literals_and_comments(rhs).find(";")
    if semi >= 0:
        rhs = rhs[:semi]
    body = rhs.strip().rstrip(",").strip()
    if re.fullmatch(r'"[^"]*"', body):
        return [body[1:-1]]
    m = re.match(r"(if|coalesce)\s*\(", body, re.IGNORECASE)
    if not m or _matching_paren(body, m.end() - 1) != len(body) - 1:
        return []
    args = _split_top_level_args(body[m.end():-1])
    if m.group(1).lower() == "if":
        vals = [a for i, a in enumerate(args) if i % 2 == 1]
        if len(args) % 2 == 1:
            vals.append(args[-1])
    else:
        vals = args
    out: List[str] = []
    for v in vals:
        out += _value_literals(v)
    return out


def _check_warn059(code_lines: List[str]) -> List[dict]:
    """Warn (never block) when a statement that carries an authentication
    marker writes a string literal outside the closed vocabulary this
    bundle documents for an optional authentication field. See the comment
    above _AUTH_OPTIONAL_VOCAB for the scope and what is not judged."""
    if not _is_model(code_lines):
        return []
    assigns = _top_level_xdm_assignments(code_lines)
    stmt_of = _statement_numbers(code_lines)
    by_stmt: dict = {}
    for a in assigns:
        by_stmt.setdefault(stmt_of[a["line"] - 1], []).append(a)
    out: List[dict] = []
    for stmt_assigns in by_stmt.values():
        if _auth_marker_line(stmt_assigns) is None:
            continue
        for a in stmt_assigns:
            members = _AUTH_OPTIONAL_VOCAB.get(a["path"])
            if members is None:
                continue
            bad: List[str] = []
            for lit in _value_literals(a["rhs"]):
                if lit not in members and lit not in bad:
                    bad.append(lit)
            if not bad:
                continue
            shown = ", ".join(f'"{b}"' for b in bad)
            listed = ", ".join(f'"{m}"' for m in members)
            case_only = [
                f'"{b}" differs from the member "{m}" only in letter case'
                for b in bad
                for m in members
                if b.lower() == m.lower()
            ]
            case_note = (" " + "; ".join(case_only) + ".") if case_only else ""
            null_note = (
                ' The string "null" is not a null: leave the field null '
                "with a bare null or no default branch."
                if any(x.lower() == "null" for x in bad)
                else ""
            )
            fix = (
                "Map the source's value onto a member with an if() chain "
                "keyed on the raw value, and let a value with no member "
                "resolve to null (omit the default branch)."
            )
            if a["path"] == "xdm.event.operation_sub_type":
                fix += (
                    " The field records the authentication METHOD; an "
                    "access channel (CLI, GUI, Dashboard, API) belongs in "
                    "xdm.target.application.name."
                )
            out.append(
                _violation(
                    "WARN-059",
                    "warning",
                    a["line"],
                    "This statement carries an authentication marker, and "
                    f"{a['path']} is assigned {shown}, outside the closed "
                    "list this bundle documents for that field on an "
                    f"authentication event: {listed}, or null.{case_note}"
                    f"{null_note} The list is the vendor's documented "
                    "supported values; what a consumer of the field does "
                    "with any other value is not established, so this is "
                    "advisory. A statement that classifies several record "
                    "kinds through if() chains is judged as a whole, so a "
                    "value written only on records that are not "
                    "authentication is reported too; the list does not "
                    "apply to such a value, and it can be left alone.",
                    fix + " See the Optional fields table in "
                    "references/authentication-mapping.md.",
                )
            )
    return out


# ----- WARN-043  network-story mandatory mapping (auto-detected)


# Mandatory XDM target set for the network story. Canonical in-bundle
# source: the "Mandatory fields" table in references/network-mapping.md
# (mirrored in profile_log.py; the drift-guard test keeps all three
# aligned).
_NETWORK_MANDATORY = [
    "xdm.event.outcome",
    "xdm.event.type",
    "xdm.event.tags",
    "xdm.network.ip_protocol",
    "xdm.network.protocol_layers",
    "xdm.source.host.device_id",
    "xdm.source.ipv4",
    "xdm.source.ipv6",
    "xdm.source.is_internal_ip",
    "xdm.source.port",
    "xdm.source.sent_bytes",
    "xdm.target.host.device_id",
    "xdm.target.ipv4",
    "xdm.target.ipv6",
    "xdm.target.is_internal_ip",
    "xdm.target.port",
    "xdm.target.sent_bytes",
]

# Mandatory only for a network event that CARRIES an HTTP layer (proxy,
# web gateway, WAF, CASB, DNS-over-HTTPS).
#
# These were originally mandatory for every network event, which asked a
# router SSH login or an SNMP failure to pad a header name, a header
# value and a URL category -- asserting a protocol the source never saw.
# A requirement no honest router rule can satisfy is worse than absent,
# because a permanently unsatisfiable advisory trains authors to mute the
# checker that raises it, and a muted checker protects nothing.
#
# The HTTP set is therefore conditional on the rule itself claiming an
# HTTP layer. Claim one and the set must be complete; claim none and the
# leaves are not required.
_NETWORK_HTTP_MANDATORY = [
    "xdm.network.http.http_header.header",
    "xdm.network.http.http_header.value",
    "xdm.network.http.url_category",
]

# Evidence that the record has an HTTP layer at all.
_HTTP_LAYER_FIELD_RE = re.compile(
    r"xdm\.network\.http\.\w+\s*=|xdm\.target\.url\s*=|xdm\.source\.url\s*="
)
_HTTP_LAYER_LITERAL_RE = re.compile(r'"(?:HTTPS?)"')


def _rule_claims_http_layer(code_lines: List[str], targets: dict) -> bool:
    """True when the rule already asserts an HTTP layer: it maps some
    other xdm.network.http.* field or a URL, or names HTTP among the
    protocol layers."""
    if any(f in targets for f in _NETWORK_HTTP_MANDATORY):
        return True
    text = "\n".join(_strip_line_comment(ln) for ln in code_lines)
    if _HTTP_LAYER_FIELD_RE.search(text):
        return True
    layers = targets.get("xdm.network.protocol_layers")
    if layers is not None:
        for ln in code_lines:
            cp = _strip_line_comment(ln)
            if "protocol_layers" in cp and _HTTP_LAYER_LITERAL_RE.search(cp):
                return True
    return False


_NETWORK_FIELD_HINT = {
    "xdm.event.outcome": "map allow -> OUTCOME_SUCCESS, deny/drop/block -> "
    "OUTCOME_FAILED; pad XDM_CONST.OUTCOME_UNKNOWN",
    "xdm.event.type": 'resolve to a value containing "network"; pad '
    '"network"',
    "xdm.event.tags": "xdm.event.tags = "
    "arraycreate(XDM_CONST.EVENT_TAG_NETWORK) -- one merged arraycreate "
    "with EVENT_TAG_AUTHENTICATION on a dual event",
    "xdm.network.http.http_header.header": 'the HTTP header name; map when '
    'headers are logged, else ""',
    "xdm.network.http.http_header.value": 'the HTTP header value; map when '
    'headers are logged, else ""',
    "xdm.network.http.url_category": "map via an XDM_CONST.URL_CATEGORY_* "
    "if-chain; pad XDM_CONST.URL_CATEGORY_UNKNOWN",
    "xdm.network.ip_protocol": "assign XDM_CONST.IP_PROTOCOL_*; pad "
    "XDM_CONST.IP_PROTOCOL_IP",
    "xdm.network.protocol_layers": "arraycreate(...) over the known layers "
    '(highest last); pure pad arraycreate("IP")',
    "xdm.source.host.device_id": 'map the client device id, else ""',
    "xdm.source.ipv4": 'map the observed client address, never the '
    'reporting device; pad "" only when the source is IPv6-only. A record '
    "whose only address is the device's own has no peer and does not claim "
    "the network story",
    "xdm.source.ipv6": 'map the observed client address; pad "" when '
    "IPv4-only",
    "xdm.source.is_internal_ip": "derive via incidr() over RFC 1918; pure "
    "pad false",
    "xdm.source.port": "map the value, else xdm.source.port = to_integer(0)",
    "xdm.source.sent_bytes": "bytes sent by the source, else to_integer(0)",
    "xdm.target.host.device_id": 'map when known, else ""',
    "xdm.target.ipv4": 'map the observed peer address, never the reporting '
    'device; pad ""',
    "xdm.target.ipv6": 'map the observed peer address, never the reporting '
    'device; pad ""',
    "xdm.target.is_internal_ip": "derive via incidr() over RFC 1918; pure "
    "pad false",
    "xdm.target.port": "map the value, else xdm.target.port = to_integer(0)",
    "xdm.target.sent_bytes": "bytes sent by the target, else to_integer(0)",
}

# Network outcome vocabulary: the padding value OUTCOME_UNKNOWN is legal
# here (unlike the authentication story, which is SUCCESS / FAILED only).
_NETWORK_OUTCOME_OK = {"OUTCOME_SUCCESS", "OUTCOME_FAILED", "OUTCOME_UNKNOWN"}


def _network_value_issues(path: str, rhs: str) -> List[tuple]:
    """Return [(message, suggestion)] for a mapped mandatory network field
    whose value violates what the network story demands. Same conservatism
    as the authentication twin: a definitively wrong, self-contained
    construct is flagged, and so are the XDM_CONST members xdm.event.outcome
    and xdm.event.tags use; temps, xdm reads and function calls are never
    second-guessed."""
    issues: List[tuple] = []
    lits = re.findall(r'"([^"]*)"', rhs)

    if path == "xdm.event.tags":
        if "EVENT_TAG_" in rhs and "EVENT_TAG_NETWORK" not in rhs:
            issues.append((
                "This rule models a network event, but xdm.event.tags "
                "enumerates tag constants without "
                "XDM_CONST.EVENT_TAG_NETWORK, the story marker tag.",
                "Include XDM_CONST.EVENT_TAG_NETWORK in the single "
                "arraycreate(...) (alongside EVENT_TAG_AUTHENTICATION on a "
                "dual event).",
            ))
    elif path == "xdm.network.ip_protocol":
        if "IP_PROTOCOL_" not in rhs and _rhs_is_static_literal(rhs):
            issues.append((
                "This rule models a network event, but "
                "xdm.network.ip_protocol is assigned a raw literal instead "
                "of the XDM enum.",
                "Assign XDM_CONST.IP_PROTOCOL_*; the padding value is "
                "IP_PROTOCOL_TCP.",
            ))
    elif path == "xdm.network.protocol_layers":
        if "arraycreate(" not in rhs and _rhs_is_static_literal(rhs):
            issues.append((
                "This rule models a network event, but "
                "xdm.network.protocol_layers is assigned a bare scalar. "
                "Content packs emit this field as an array of layers.",
                "Wrap the layers in arraycreate(...), highest layer last; "
                'the pure pad is arraycreate("TCP").',
            ))
    elif path == "xdm.event.outcome":
        bad = sorted(
            {o for o in _AUTH_OUTCOME_RE.findall(rhs)
             if o not in _NETWORK_OUTCOME_OK}
        )
        if bad:
            issues.append((
                "This rule models a network event, but xdm.event.outcome "
                f"uses {', '.join(bad)}. The network story supports "
                "OUTCOME_SUCCESS / OUTCOME_FAILED, with OUTCOME_UNKNOWN as "
                "the padding value.",
                "Map allow -> OUTCOME_SUCCESS, deny/drop/block -> "
                "OUTCOME_FAILED; pad OUTCOME_UNKNOWN.",
            ))
    elif path == "xdm.event.type":
        # On a dual event the single event.type string carries the
        # authentication value and the tags array carries the network
        # marker, so an "authentication" literal is also acceptable.
        if lits and not _rhs_has_dynamic(rhs) and not any(
            ("network" in s.lower()) or ("authentication" in s.lower())
            for s in lits
        ):
            issues.append((
                "This rule models a network event, but xdm.event.type does "
                'not resolve to a value containing "network" (or the '
                "authentication value on a dual event).",
                'Resolve xdm.event.type to a value containing "network"; '
                "on a dual event keep the authentication value and carry "
                "the network marker in xdm.event.tags.",
            ))
    return issues


def _check_warn043(code_lines: List[str], preamble: Iterable[str] = ()) -> List[dict]:
    """Auto-detect a network event and warn (never block) when a field in
    the authoritative network-story mandatory set is not mapped. Detection
    is deliberately conservative -- transport fields alone never classify a
    rule -- so a rule is treated as a network rule only on a definitive
    marker: the EVENT_TAG_NETWORK tag on xdm.event.tags, or an
    xdm.event.type value containing "network". When a marker is found,
    every missing mandatory field is reported at the marker line, a
    duplicated xdm.event.tags assignment is flagged (the second overwrites
    the first -- a dual event needs ONE merged arraycreate), and every
    mapped mandatory field whose value violates the network vocabulary is
    reported at its own line, with the same only-definitive-literals
    conservatism as WARN-042. Advisory only (warning severity), so the
    exit code stays 0. Independent of WARN-042: a dual authentication +
    network rule receives both advisories. See
    references/network-mapping.md."""
    if not _is_model(code_lines):
        return []
    assigns = _top_level_xdm_assignments(code_lines)
    targets = {a["path"]: a["line"] for a in assigns}
    rhs_by_path = {a["path"]: a["rhs"] for a in assigns}
    marker_line = None
    for a in assigns:
        path, rhs = a["path"], a["rhs"]
        if path == "xdm.event.tags" and "EVENT_TAG_NETWORK" in rhs:
            marker_line = a["line"]
            break
        # Quoted literals only -- a temp named _network_type on the RHS
        # must not classify the rule as a network event.
        if path == "xdm.event.type" and any(
            "network" in lit.lower()
            for lit in re.findall(r'"([^"]*)"', rhs)
        ):
            marker_line = a["line"]
            break
    if marker_line is None:
        return []
    out: List[dict] = []
    satisfied = _story_satisfied(code_lines, assigns, preamble)
    required = list(_NETWORK_MANDATORY)
    if _rule_claims_http_layer(code_lines, targets):
        required += _NETWORK_HTTP_MANDATORY
    for field in required:
        if field in satisfied:
            continue
        http_note = (
            " This rule claims an HTTP layer, so the HTTP set must be "
            "complete; a network event with no HTTP layer does not need it."
            if field in _NETWORK_HTTP_MANDATORY
            else ""
        )
        note = _STORY_OBSERVER_NOTE if field in targets else ""
        out.append(
            _violation(
                "WARN-043",
                "warning",
                marker_line,
                f"This rule models a network event, so {field} is mandatory "
                f"for the XDM network story but is not mapped.{note} A "
                f"mandatory field left unmapped drops the event from the "
                f"story.{http_note}",
                f"Map {field}: {_NETWORK_FIELD_HINT[field]} "
                "(see references/network-mapping.md).",
            )
        )
    # A dual event must merge its story tags into ONE arraycreate; a second
    # xdm.event.tags assignment silently overwrites the first.
    tags_assigns = [a for a in assigns if a["path"] == "xdm.event.tags"]
    if len(tags_assigns) > 1:
        out.append(
            _violation(
                "WARN-053",
                "warning",
                tags_assigns[1]["line"],
                "xdm.event.tags is assigned more than once IN THIS BLOCK; "
                "the later "
                "assignment overwrites the earlier one, dropping its story "
                "tag.",
                "Emit ONE merged xdm.event.tags = arraycreate(...) carrying "
                "every story tag (for a dual event: "
                "EVENT_TAG_AUTHENTICATION and EVENT_TAG_NETWORK).",
            )
        )
    # Value conformance: a mandatory field mapped to a forbidden value is
    # as damaging as one left unmapped.
    # Value conformance covers the HTTP leaves too: they are conditionally
    # required, but a leaf that IS mapped must still hold a legal value.
    for field in _NETWORK_MANDATORY + _NETWORK_HTTP_MANDATORY:
        if field not in rhs_by_path:
            continue
        for msg, fix in _network_value_issues(field, rhs_by_path[field]):
            out.append(
                _violation(
                    "WARN-043",
                    "warning",
                    targets[field],
                    f"{msg} (see references/network-mapping.md).",
                    fix,
                )
            )
    return out


# --------------------------------------------------------------------
# ERR-037 / WARN-062  observer identity in an XTI-matched field
# --------------------------------------------------------------------
#
# The semantics are fixed in the module docstring and in
# references/hard-rules.md, and the verdict is pinned on a probe set in
# tests/test_observer_law.py. Change all three together or not at all: a
# check grown by patching one shape at a time does not converge.
#
# The pieces, in the order the analysis uses them:
#   a tolerant tokenizer and expression parser over ONE statement, which
#   only has to say where a name sits (a value position or a comparison),
#   inside which if() branch, under which coalesce();
#   the four error-tier roots, the warning-tier roots, forward closure;
#   the gate test; the verdict on each XTI assignment.

_E37_TOKEN_RE = re.compile(
    r"""
    (?P<ws>\s+)
  | (?P<num>\d+(?:\.\d+)?)
  | (?P<arrow>->)
  | (?P<op>!~=|!=|>=|<=|~=|==|=|<|>|\+|\*|/|-)
  | (?P<lp>\()
  | (?P<rp>\))
  | (?P<lb>\[)
  | (?P<rb>\])
  | (?P<comma>,)
  | (?P<pipe>\|)
  | (?P<semi>;)
  | (?P<name>@?[A-Za-z_]\w*(?:\.[A-Za-z_@]\w*)*)
  | (?P<other>.)
    """,
    re.VERBOSE,
)
_E37_WORD_OPS = {"and", "or", "not", "in", "contains", "incidr", "incidr6"}
_E37_CMP = {"=", "==", "!=", "~=", "!~=", "<", ">", "<=", ">="}
# Wrappers through which a value is still the same value. Everything else
# (an extraction, concat, arrayindex of a temp) makes a different value.
_E37_PRESERVING = {
    "coalesce", "if", "lowercase", "uppercase", "trim", "ltrim", "rtrim",
    "to_string",
}
# Functions whose arguments after the first are not values that reach the
# result: a split delimiter, a regex pattern, the text a replace() looks
# for. Their SUBJECT carries the value; replace's and replex's
# replacement does too, since it is written into the result.
_E37_SUBJECT_ONLY = {
    "split": (0,),
    "regextract": (0,),
    "regexcapture": (0,),
    "replace": (0, 2),
    "replex": (0, 2),
}
# incidr() and incidr6() written as functions are tests, like the
# operator form: every argument is compared, none is a value.
_E37_PREDICATE_FNS = {"incidr", "incidr6"}


def _e37_tokens(text: str) -> List[tuple]:
    """``(kind, value, line)`` over one statement. Literals and backtick
    identifiers are found by _xql_spans; comments are dropped. A word
    operator immediately followed by ``(`` is a function name."""
    out: List[tuple] = []

    def code(chunk: str, base: int) -> None:
        i = 0
        while i < len(chunk):
            m = _E37_TOKEN_RE.match(chunk, i)
            kind, val = m.lastgroup, m.group()
            if kind != "ws":
                line = text.count("\n", 0, base + i) + 1
                is_call = chunk[m.end():].lstrip().startswith("(")
                if kind == "name" and val.lower() in _E37_WORD_OPS and not (
                        is_call and val.lower() in _E37_PREDICATE_FNS):
                    out.append(("wop", val.lower(), line))
                else:
                    out.append((kind, val, line))
            i = m.end()

    last = 0
    for kind, start, end, closed in _xql_spans(text):
        code(text[last:start], last)
        body = text[start + 1:end - 1 if closed else end]
        line = text.count("\n", 0, start) + 1
        if kind == "string":
            out.append(("str", body, line))
        elif kind == "backtick":
            out.append(("name", body, line))
        last = end
    code(text[last:], last)
    return out


class _E37Parser:
    """Recursive descent over the token list. Nodes are tuples:
    ("name", n), ("lit", kind, text), ("call", fn, [args]),
    ("cmp", [l, r]), ("bool", [operands]) for and / not, ("or", l, r),
    ("arith", [l, r]), ("tuple", [items]), ("arrow", base, path).
    An unknown token is consumed as a literal, so the walk always ends."""

    def __init__(self, toks: List[tuple]):
        self.t = toks
        self.i = 0

    def peek(self, k: int = 0) -> tuple:
        j = self.i + k
        return self.t[j] if j < len(self.t) else ("eof", "", 0)

    def nxt(self) -> tuple:
        tok = self.peek()
        self.i += 1
        return tok

    def expr(self):
        node = self.conj()
        while self.peek()[:2] == ("wop", "or"):
            self.nxt()
            node = ("or", node, self.conj())
        return node

    def conj(self):
        node = self.neg()
        while self.peek()[:2] == ("wop", "and"):
            self.nxt()
            node = ("bool", [node, self.neg()])
        return node

    def neg(self):
        if self.peek()[:2] == ("wop", "not"):
            self.nxt()
            return ("bool", [self.neg()])
        return self.cmp()

    def cmp(self):
        node = self.arith()
        kind, val, _ = self.peek()
        if (kind == "op" and val in _E37_CMP) or (
                kind == "wop" and val in ("in", "contains", "incidr", "incidr6")):
            self.nxt()
            return ("cmp", [node, self.arith()])
        if kind == "wop" and val == "not" and self.peek(1)[0] == "wop":
            self.nxt()
            self.nxt()
            return ("cmp", [node, self.arith()])
        return node

    def arith(self):
        node = self.unary()
        while self.peek()[0] == "op" and self.peek()[1] in ("+", "-", "*", "/"):
            self.nxt()
            node = ("arith", [node, self.unary()])
        return node

    def unary(self):
        if self.peek()[:2] == ("op", "-"):
            self.nxt()
            node = self.unary()
            # A negative number stays a number: arrayindex(x, -1) reads the
            # LAST element, and dropping the sign read it as index 1.
            if node[:2] == ("lit", "num"):
                return ("lit", "num", "-" + node[2])
            return node
        node = self.primary()
        while self.peek()[0] == "arrow":
            self.nxt()
            path = []
            while self.peek()[0] in ("name", "lb", "rb", "num"):
                path.append(self.nxt()[1])
            node = ("arrow", node, "".join(path))
        return node

    def primary(self):
        kind, val, line = self.peek()
        if kind == "lp":
            self.nxt()
            items = self.items("rp")
            return items[0] if len(items) == 1 else ("tuple", items)
        if kind in ("str", "num"):
            self.nxt()
            return ("lit", kind, val)
        if kind == "name":
            self.nxt()
            if self.peek()[0] == "lp":
                self.nxt()
                return ("call", val.lower(), self.items("rp"))
            low = val.lower()
            if low in ("null", "true", "false") or val.startswith("XDM_CONST."):
                return ("lit", "kw", val)
            return ("name", val)
        self.nxt()
        return ("lit", "other", val)

    def items(self, close: str) -> list:
        out: list = []
        if self.peek()[0] == close:
            self.nxt()
            return out
        while True:
            start = self.i
            out.append(self.expr())
            kind = self.peek()[0]
            if kind == "comma":
                self.nxt()
                continue
            if kind == close:
                self.nxt()
                return out
            if kind == "eof":
                return out
            if self.i == start:
                self.nxt()


def _e37_split(toks: List[tuple], kind: str) -> List[List[tuple]]:
    parts: List[List[tuple]] = [[]]
    depth = 0
    for tok in toks:
        if tok[0] in ("lp", "lb"):
            depth += 1
        elif tok[0] in ("rp", "rb"):
            depth = max(0, depth - 1)
        if tok[0] == kind and depth == 0:
            parts.append([])
            continue
        parts[-1].append(tok)
    return parts


def _e37_parse(text: str) -> dict:
    """One statement: ``{rule, calls, defs}``. ``rule`` is the name of a
    ``[RULE: name]`` header, ``calls`` the rules its ``call`` stages name,
    and ``defs`` every alter assignment, ``{lhs, node, line, last}``,
    lines relative to the statement's first line."""
    out: dict = {"rule": None, "calls": [], "defs": []}
    for n, seg in enumerate(_e37_split(_e37_tokens(text), "pipe")):
        if seg and seg[0][0] == "lb":  # [MODEL: ...] / [RULE: ...]
            head = []
            depth = 0
            for j, tok in enumerate(seg):
                depth += {"lb": 1, "rb": -1}.get(tok[0], 0)
                head.append(tok)
                if depth == 0:
                    seg = seg[j + 1:]
                    break
            names = [t[1] for t in head if t[0] == "name"]
            if n == 0 and names and names[0].upper() == "RULE" and len(names) > 1:
                out["rule"] = names[1]
        if not seg or seg[0][0] != "name":
            continue
        stage = seg[0][1].lower()
        if stage == "call" and len(seg) > 1 and seg[1][0] == "name":
            out["calls"].append(seg[1][1])
            continue
        if stage != "alter":
            continue
        for item in _e37_split(seg[1:], "comma"):
            if len(item) < 3 or item[0][0] != "name" or item[1][:2] != ("op", "="):
                continue
            out["defs"].append({
                "lhs": item[0][1],
                "node": _E37Parser(item[2:]).expr(),
                "line": item[0][2],
                "last": item[-1][2],
            })
    return out


def _e37_walk(node, frames: tuple = (), pred: bool = False):
    """Yield ``(atom, frames, pred)`` for every name and capture in a
    value. ``pred`` is True where the atom is only compared or otherwise
    does not reach the value. ``frames`` records each enclosing
    ("branch", condition), ("default", None), ("coalesce", None) or
    ("call", fn), outermost first. Atoms: ("name", n); ("base", n), the
    object an arrow or json_extract reads a field OF; ("rx", subject,
    pattern, index); ("leaf", field) and ("path", base, path), the field
    an arrow or json_extract reads."""
    kind = node[0]
    if kind == "name":
        yield ("name", node[1]), frames, pred
    elif kind == "call":
        fn, args = node[1], node[2]
        if fn == "if":
            pairs = len(args) // 2
            for i in range(pairs):
                yield from _e37_walk(args[2 * i], frames, True)
                yield from _e37_walk(
                    args[2 * i + 1], frames + (("branch", args[2 * i]),), pred)
            if len(args) % 2 == 1:
                yield from _e37_walk(args[-1], frames + (("default", None),), pred)
            return
        if fn == "coalesce":
            for a in args:
                yield from _e37_walk(a, frames + (("coalesce", None),), pred)
            return
        if fn in _E37_PREDICATE_FNS:
            for a in args:
                yield from _e37_walk(a, frames + (("call", fn),), True)
            return
        cap = _e37_capture(node)
        if cap is not None:
            yield cap, frames, pred
            if fn == "arrayindex":
                # The capture was read at its index; walk the regextract's
                # own operands, not the regextract again at index 0.
                fn, args = args[0][1], args[0][2]
        if fn.startswith("json_extract") and len(args) >= 2 and args[1][:2] == ("lit", "str"):
            leaf = [p for p in re.split(r"[.\[\]'\"$]+", args[1][2]) if p]
            if leaf:
                yield ("leaf", leaf[-1]), frames, pred
            if args[0][0] == "name" and leaf:
                # A field OF the object is read, so the object's own name is
                # not what the value is. A root path ("$.") reads the object
                # itself, which stays a name.
                yield ("path", args[0][1], args[1][2].strip()), frames, pred
                yield ("base", args[0][1]), frames + (("call", fn),), pred
                args = args[1:]
        keep = _E37_SUBJECT_ONLY.get(fn)
        for idx, a in enumerate(args):
            yield from _e37_walk(
                a, frames + (("call", fn),),
                pred or (fn == "arrayfilter" and idx == 1)
                or (keep is not None and idx not in keep))
    elif kind in ("cmp", "bool"):
        for c in node[1]:
            yield from _e37_walk(c, frames, True)
    elif kind == "or":
        yield from _e37_walk(node[1], frames, True)
        yield from _e37_walk(node[2], frames, True)
    elif kind in ("arith", "tuple"):
        for c in node[1]:
            yield from _e37_walk(c, frames, pred)
    elif kind == "arrow":
        if node[1][0] == "name":
            yield ("base", node[1][1]), frames, pred
            yield ("path", node[1][1], "$." + node[2]), frames, pred
        else:
            yield from _e37_walk(node[1], frames, pred)
        leaf = [p for p in re.split(r"[.\[\]]+", node[2]) if p]
        if leaf:
            yield ("leaf", leaf[-1]), frames, pred


def _e37_capture(node) -> Optional[tuple]:
    """("rx", subject, pattern, index) for regextract(subject, "p") and
    arrayindex(regextract(subject, "p"), n); else None."""
    if node[0] != "call":
        return None
    fn, args = node[1], node[2]
    index = 0
    if fn == "arrayindex" and len(args) == 2 and args[0][0] == "call" \
            and args[1][:2] == ("lit", "num"):
        index = int(float(args[1][2]))
        fn, args = args[0][1], args[0][2]
    if fn == "regextract" and len(args) >= 2 and args[0][0] == "name" \
            and args[1][:2] == ("lit", "str"):
        return ("rx", args[0][1], args[1][2], index)
    return None


def _e37_identity(node, out: list) -> list:
    """What a value IS, through value-preserving wrappers only: a bare
    name, a capture, or a structured field ("path", base, path). An if()
    contributes its value branches AND its default."""
    kind = node[0]
    if kind == "name":
        out.append(("name", node[1]))
    elif kind == "call":
        cap = _e37_capture(node)
        fn, args = node[1], node[2]
        if cap is not None:
            out.append(cap)
        elif fn == "if":
            for i in range(len(args) // 2):
                _e37_identity(args[2 * i + 1], out)
            if len(args) % 2 == 1:
                _e37_identity(args[-1], out)
        elif fn == "coalesce":
            for a in args:
                _e37_identity(a, out)
        elif fn in _E37_PRESERVING and args:
            _e37_identity(args[0], out)
        elif fn.startswith("json_extract") and len(args) >= 2 \
                and args[0][0] == "name" and args[1][:2] == ("lit", "str"):
            out.append(("path", args[0][1], args[1][2].strip()))
    elif kind == "arrow" and node[1][0] == "name":
        out.append(("path", node[1][1], "$." + node[2]))
    return out


def _e37_canon(node) -> str:
    if isinstance(node, tuple) and node and node[0] == "name":
        return node[1]
    if isinstance(node, (tuple, list)):
        return "(" + " ".join(_e37_canon(x) for x in node) + ")"
    return str(node)


def _e37_names(node) -> set:
    return {a[1] for a, _f, _p in _e37_walk(node) if a[0] == "name"}


# Root (1): a capture of the syslog header's HOSTNAME. A pattern is one
# when it spells a header before its capturing group -- a PRI token; a BSD
# timestamp (a month, a day, a clock); or an ISO date, but only behind a
# PRI token or a ^ anchor, because an application log line may itself start
# with one -- AND, run by Python's re with case folding on these fixed
# lines, returns the line's HOSTNAME (or a relay's) at its arrayindex. The
# HOSTNAME is written as a name, an IPv4 address and an IPv6 address,
# because the slot holds an address on some sources on every record.
# Measured, not reasoned: what the pattern does on a header is what decides.
_E37_HOSTS = ("obsvhost01", "192.0.2.77", "2001:db8::77")
_E37_RELAY = "relayhost77"
_E37_ENVELOPE_LINES = (
    "<134>Jan  1 00:00:00 {h} app[123]: msg text one",
    "<134>Jan 11 00:00:00 {h} app: msg text one",
    "<134>Jan 11 00:00:00.123 2026 {h} app: msg text one",
    "Jan 11 00:00:00 {h} app: msg text one",
    "<134>1 2026-01-11T00:00:00.000Z {h} app 123 - - msg text one",
    "<134>1 2026-01-11T00:00:00+00:00 {h} app 123 ID47 - msg text one",
    "<190>Jan 11 00:00:05 {r} <134>Jan 11 00:00:00 {h} app: msg text one",
    "<190>Jan 11 00:00:05 {r} app: msg text one",
)
_E37_PRI_SIG = re.compile(r"<(?:\\d|\[0-9\])")
_E37_ISO_SIG = re.compile(r"(?:\\d|\[0-9\])\{4\}\\?-")
_E37_MONTH = (r"(?:\[A-Za-z\]\{3\}|\[a-zA-Z\]\{3\}|\[A-Z\]\[a-z\]\{2\}|\\w\{3\}"
              r"|\\S\{3\}|\b(?i:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)\|)")
# A digit is \d or [0-9]; a clock is a digit run then a colon, [\d:] or
# [0-9:], and the day is a digit, in either spelling.
_E37_DIGIT = r"(?:\\d|\[0-9\])"
_E37_CLOCK = (r"(?:\[(?:\\d|0-9):\]|" + _E37_DIGIT + r"(?:\{\d(?:,\d)?\}|\+)?\\?:|\\?:"
              + _E37_DIGIT + r")")
_E37_BSD_SIG = re.compile(_E37_MONTH + r".{0,16}?" + _E37_DIGIT + r".{0,24}?" + _E37_CLOCK)
_E37_ENVELOPE_CACHE: dict = {}


def _e37_group_bounds(pattern: str) -> List[Tuple[int, int]]:
    """(open, close) of every capturing group, outside classes."""
    out: List[Tuple[int, int]] = []
    stack: List[Tuple[int, bool]] = []
    i, n = 0, len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "\\":
            i += 2
            continue
        if ch == "[":
            j = i + 1
            if j < n and pattern[j] == "^":
                j += 1
            if j < n and pattern[j] == "]":
                j += 1
            while j < n and pattern[j] != "]":
                j += 2 if pattern[j] == "\\" else 1
            i = j + 1
            continue
        if ch == "(":
            capturing = not pattern.startswith("(?", i) or pattern.startswith("(?P<", i)
            stack.append((i, capturing))
        elif ch == ")" and stack:
            start, capturing = stack.pop()
            if capturing:
                out.append((start, i))
        i += 1
    return sorted(out)


def _e37_header_shaped(pattern: str, pre: str) -> bool:
    if _E37_PRI_SIG.search(pre) or _E37_BSD_SIG.search(pre):
        return True
    return bool(_E37_ISO_SIG.search(pre)) and pattern.startswith("^")


def _e37_envelope_capture(pattern: str, index: int) -> bool:
    key = (pattern, index)
    if key in _E37_ENVELOPE_CACHE:
        return _E37_ENVELOPE_CACHE[key]
    hit = False
    groups = _e37_group_bounds(pattern)
    if len(groups) == 1 and _e37_header_shaped(pattern, pattern[:groups[0][0]]):
        try:
            rx = re.compile(pattern, re.IGNORECASE)
        except re.error:
            rx = None
        if rx is not None and rx.groups == 1:
            hosts = {h.lower() for h in _E37_HOSTS} | {_E37_RELAY}
            for tpl in _E37_ENVELOPE_LINES:
                for host in _E37_HOSTS:
                    found = rx.findall(tpl.format(h=host, r=_E37_RELAY))
                    if -len(found) <= index < len(found) \
                            and str(found[index]).lower() in hosts:
                        hit = True
                        break
                if hit:
                    break
    _E37_ENVELOPE_CACHE[key] = hit
    return hit


def _e37_anchored(context: str) -> bool:
    """True when a pattern's text outside its capturing group pins the
    position: a ^ anchor, or a literal letter or digit (a key, a vendor
    word), as opposed to bare classes like ``\\s(...)\\s`` that any token
    satisfies."""
    if context.startswith("^"):
        return True
    t = re.sub(r"\\.", "", context)
    t = re.sub(r"\[(?:\\.|[^\]])*\]", "", t)
    t = re.sub(r"\{\d*,?\d*\}", "", t)
    t = re.sub(r"\(\?(?:P?<\w+>|[:!=]|<[=!])?", "", t)
    return bool(re.search(r"[A-Za-z0-9]", t))


def _e37_position(cap: tuple) -> Optional[tuple]:
    """Root (4): ``(key, body, anchored)``. Two captures read the same
    position when their keys match -- the same subject and arrayindex, the
    pattern equal outside its one capturing group -- AND either the group
    bodies are equal or that outside context is anchored."""
    _rx, subject, pattern, index = cap
    groups = _e37_group_bounds(pattern)
    if len(groups) != 1:
        return None
    start, end = groups[0]
    pre, post = pattern[:start], pattern[end + 1:]
    key = "%s\x00%s()%s\x00%d" % (subject, pre, post, index)
    return key, pattern[start:end + 1], _e37_anchored(pre + "\x00" + post)


def _e37_same_position(cap: tuple, roots: dict) -> bool:
    pos = _e37_position(cap) if cap[0] == "rx" else None
    if pos is None or pos[0] not in roots:
        return False
    key, body, anchored = pos
    return any(anchored or body == b for b in roots[key])


def _e37_literal_temps(defs: List[dict]) -> set:
    """Names whose every definition here returns only literals."""
    by_lhs: dict = {}
    for d in defs:
        by_lhs.setdefault(d["lhs"], []).append(d)
    return {
        nm for nm, ds in by_lhs.items()
        if not nm.startswith("xdm.") and all(
            not any(not p and a[0] in ("name", "base", "rx", "leaf", "path")
                    for a, _f, p in _e37_walk(d["node"]))
            for d in ds)
    }


def _e37_taint(parsed: dict) -> dict:
    """The observer taint of one statement: the error-tier and
    warning-tier names, the names carrying a platform column, and the
    predicates the verdict and the gate test read (``err_name``,
    ``err_capture``, ``warn_atom``, ``is_observer``). Annotates each
    definition with its ``atoms`` and its value positions, ``vals``."""
    defs = parsed["defs"]
    defined = {d["lhs"] for d in defs}
    by_lhs: dict = {}
    for d in defs:
        by_lhs.setdefault(d["lhs"], []).append(d)
        d["atoms"] = list(_e37_walk(d["node"]))
        d["vals"] = [a for a, _f, p in d["atoms"] if not p]

    err: dict = {}    # name -> why, error tier
    warn: dict = {}   # name -> why, warning tier
    plat: set = set()  # names carrying a platform column
    err_keys: dict = {}  # root (4) position key -> group bodies
    warn_cols: set = set()
    warn_paths: set = set()

    def is_platform(nm: str) -> bool:
        return PLATFORM_OBSERVER_RE.match(nm) is not None

    def add_key(cap: tuple) -> None:
        pos = _e37_position(cap)
        if pos:
            err_keys.setdefault(pos[0], set()).add(pos[1])

    # Roots (1) and (2).
    for d in defs:
        for a in d["vals"]:
            if a[0] == "rx" and a[1] == "_raw_log" and _e37_envelope_capture(a[2], a[3]):
                err.setdefault(d["lhs"], "a capture of the syslog header host")
                add_key(a)
            elif a[0] in ("name", "base") and is_platform(a[1]):
                err.setdefault(d["lhs"], "the platform column " + a[1])
                plat.add(d["lhs"])
    # Root (3), and the warning tier's column root: what the statement
    # writes to xdm.observer.name / unique_identifier, followed back. Its
    # tier is its ROOT's, never whether a temp carries it (owner ruling
    # 2026-11-14, split by case): the raw line read as text (a capture of
    # it), the envelope or a platform column is the error tier; a dataset
    # column or a structured field (an arrow or json_extract read) is the
    # warning tier.
    memo: dict = {}

    def root_class(atom: tuple, stack: frozenset = frozenset()) -> set:
        if atom[0] == "rx":
            return {"error"} if atom[1] == "_raw_log" else root_class(("name", atom[1]), stack)
        if atom[0] == "path":
            return {"warning"}
        if atom[0] != "name":
            return set()
        nm = atom[1]
        if nm == "_raw_log" or is_platform(nm):
            return {"error"}
        if nm not in defined:
            return {"warning"}
        if nm in memo:
            return memo[nm]
        if nm in stack:
            return set()
        found: set = set()
        for d in by_lhs[nm]:
            ids = _e37_identity(d["node"], [])
            if ids:
                for i in ids:
                    found |= root_class(i, stack | {nm})
                continue
            for a in d["vals"]:
                if a[0] == "rx" and a[1] == "_raw_log":
                    found.add("error")
                elif a[0] == "name":
                    found |= root_class(a, stack | {nm})
                elif a[0] == "base":
                    found |= ({"error"} if is_platform(a[1]) else
                              root_class(("name", a[1]), stack | {nm})
                              if a[1] in defined else {"warning"})
                elif a[0] in ("path", "leaf"):
                    found.add("warning")
        memo[nm] = found or {"error"}
        return memo[nm]

    stack = [(a, sink) for sink in OBSERVER_SINKS
             for d in by_lhs.get(sink, []) for a in _e37_identity(d["node"], [])]
    seen: set = set()
    while stack:
        atom, sink = stack.pop()
        if atom in seen:
            continue
        seen.add(atom)
        if atom[0] == "name":
            nm = atom[1]
            if nm == "_raw_log" or is_platform(nm):
                continue
            if nm in defined:
                store = err if "error" in root_class(atom) else warn
                store.setdefault(nm, "written to " + sink)
                for d in by_lhs[nm]:
                    stack += [(a, sink) for a in _e37_identity(d["node"], [])]
            else:
                warn_cols.add(nm)
        elif atom[0] == "rx":
            if "error" in root_class(atom):
                add_key(atom)
        elif atom[0] == "path":
            warn_paths.add((atom[1], atom[2]))

    def err_name(nm: str) -> bool:
        return nm in err or is_platform(nm)

    def warn_name(nm: str) -> bool:
        return nm in warn or (nm not in defined and (
            nm in warn_cols or normalise_column(nm) in OBSERVER_COLUMNS))

    def err_capture(a: tuple) -> bool:
        return a[0] == "rx" and (_e37_same_position(a, err_keys) or (
            a[1] == "_raw_log" and _e37_envelope_capture(a[2], a[3])))

    def warn_atom(a: tuple) -> Optional[str]:
        if a[0] == "name" and warn_name(a[1]):
            return warn.get(a[1]) or ("a column this rule writes to xdm.observer.*"
                                      if a[1] in warn_cols else "a vendor column naming the device")
        if a[0] == "leaf" and normalise_column(a[1]) in OBSERVER_COLUMNS:
            return "a vendor column naming the device"
        if a[0] == "path" and (a[1], a[2]) in warn_paths:
            return "the field the rule writes to the observer"
        return None

    # Forward closure. Root (4)'s positions are the root captures' own,
    # never a capture that merely sits inside a tainted value, which may be
    # a party's (coalesce(<party capture>, <device>)). An object read
    # through an arrow or json_extract carries the error tier only.
    changed = True
    while changed:
        changed = False
        for d in defs:
            lhs = d["lhs"]
            for a in d["vals"]:
                if a[0] in ("name", "base") and (a[1] in plat or is_platform(a[1])) \
                        and lhs not in plat:
                    plat.add(lhs)
                    changed = True
            if lhs not in err:
                for a in d["vals"]:
                    if a[0] in ("name", "base") and err_name(a[1]):
                        err[lhs] = err.get(a[1], "the platform column " + a[1])
                    elif err_capture(a):
                        err[lhs] = "a capture at the observer's position"
                    else:
                        continue
                    changed = True
                    break
            if lhs in err or lhs in warn:
                continue
            for a in d["vals"]:
                why = warn_atom(a)
                if why:
                    warn[lhs] = ("derived from " + a[1]) if a[0] == "name" else why
                    changed = True
                    break

    def is_observer(a: tuple) -> bool:
        return (a[0] in ("name", "base") and err_name(a[1])) or err_capture(a) \
            or warn_atom(a) is not None

    return {"defs": defs, "defined": defined, "err": err, "warn": warn,
            "plat": plat, "err_name": err_name, "err_capture": err_capture,
            "warn_atom": warn_atom, "is_observer": is_observer,
            "is_platform": is_platform}


def _e37_record_class(parsed: dict, taint: dict) -> set:
    """The record-class temps a statement defines: untainted, every
    definition returning only literals in its value positions, and no
    definition reading an observer value of either tier anywhere, its
    condition included, directly or through another temp so excluded.
    ``tmp_has_dev = if(tmp_dev_ip != null, "yes")`` returns only literals,
    but it is a null test of the device in disguise, not a record class
    (stage 2 fix, probe p8)."""
    defs = parsed["defs"]
    candidates = {nm for nm in _e37_literal_temps(defs)
                  if nm not in taint["err"] and nm not in taint["warn"]}
    reads_device: set = set()
    changed = True
    while changed:
        changed = False
        for d in defs:
            nm = d["lhs"]
            if nm not in candidates or nm in reads_device:
                continue
            if any(taint["is_observer"](a) or (a[0] == "name" and a[1] in reads_device)
                   for a, _f, _p in d["atoms"]):
                reads_device.add(nm)
                changed = True
    return candidates - reads_device


def _e37_statement(parsed: dict, called_class: set = frozenset(),
                   resident: set = frozenset()) -> List[dict]:
    """The verdicts for one statement: ``{line, last, field, atom, tier,
    shape, why}``, tier "error" (ERR-037) or "warning" (WARN-062).
    ``called_class`` holds the record-class temps of the [RULE:]s the
    statement calls; ``resident`` the fields the header declares under
    OBSERVER AS PARTY with role "resident agent"."""
    taint = _e37_taint(parsed)
    defs, defined = taint["defs"], taint["defined"]
    err, warn, plat = taint["err"], taint["warn"], taint["plat"]
    err_name, err_capture = taint["err_name"], taint["err_capture"]
    warn_atom, is_platform = taint["warn_atom"], taint["is_platform"]

    # A record-class temp: see _e37_record_class; or one a called [RULE:]
    # defines that way and this statement does not define.
    record_class = _e37_record_class(parsed, taint)
    record_class |= {nm for nm in called_class if nm not in defined}

    def disjuncts(node) -> list:
        if node[0] == "or":
            return disjuncts(node[1]) + disjuncts(node[2])
        return [node]

    def is_gate(cond) -> bool:
        return all(_e37_names(part) & record_class for part in disjuncts(cond))

    out: List[dict] = []
    uses: List[tuple] = []  # (def, atom label, gate context, tier, why)
    for d in defs:
        lhs = d["lhs"]
        if lhs not in XTI_FIELDS and lhs not in RESIDENT_CAPABLE_FIELDS \
                and not lhs.startswith(INTERMEDIATE_PREFIX):
            continue
        for a, frames, pred in d["atoms"]:
            if pred:
                continue
            tier = why = None
            if a[0] in ("name", "base") and err_name(a[1]):
                tier, why, label = "error", err.get(a[1], "the platform column " + a[1]), a[1]
            elif err_capture(a):
                tier, why, label = "error", "a capture at the observer's position", "regextract(" + a[1] + ", ...)"
            else:
                why = warn_atom(a)
                if why:
                    tier = "warning"
                    label = a[1] if a[0] != "path" else a[1] + " " + a[2]
            if tier is None:
                continue
            ifs = [f for f in frames if f[0] in ("branch", "default")]
            branches = [f[1] for f in ifs if f[0] == "branch"]
            platform = a[0] in ("name", "base") and (a[1] in plat or is_platform(a[1]))
            if any(f[0] == "coalesce" for f in frames):
                shape = "coalesce"
            elif ifs and ifs[-1][0] == "default":
                # The innermost if() decides: a value that is the default of
                # its own if() is a fallback; a gated value branch nested in
                # an outer default is not.
                shape = "default"
            elif not ifs:
                shape = "ungated"
            elif not any(is_gate(c) for c in branches):
                shape = "nogate"
            else:
                shape = None
            if lhs in XTI_FIELDS:
                gates = frozenset().union(*[_e37_names(c) & record_class for c in branches])
                uses.append((d, label, gates, tier, why))
            verdict = _e37_judge(tier, shape, lhs, platform, lhs in resident)
            if verdict:
                out.append({"line": d["line"], "last": d["last"], "field": lhs,
                            "atom": label, "tier": verdict[0], "shape": verdict[1],
                            "why": why})
    # The mirror: an observer value on a source-side and an observer value
    # on a target-side XTI field of the same record. Every observer value is
    # the same device, so the two need not share a name: an alias temp does
    # not hide a mirror. "The same record" is decided by the record-class
    # temps the enclosing value branches name, never by how the condition is
    # spelled: two sides whose gates share a record-class temp meet, and a
    # side with no gate is on every record, so it meets any gate. Never
    # right on either tier, declared or not.
    mirrored: dict = {}  # (def, label) -> whether some pairing had both sides ungated
    for u1 in uses:
        for u2 in uses:
            if u1[0]["lhs"] in XTI_SOURCE_SIDE and u2[0]["lhs"] in XTI_TARGET_SIDE \
                    and (not u1[2] or not u2[2] or u1[2] & u2[2]):
                both_ungated = not u1[2] and not u2[2]
                for key in ((id(u1[0]), u1[1]), (id(u2[0]), u2[1])):
                    mirrored[key] = mirrored.get(key, False) or both_ungated
    for d, label, _ctx, _tier, why in uses:
        if (id(d), label) in mirrored:
            out = [f for f in out if not (
                f["line"] == d["line"] and f["field"] == d["lhs"] and f["atom"] == label)]
            out.append({"line": d["line"], "last": d["last"], "field": d["lhs"],
                        "atom": label, "tier": "error",
                        "shape": "mirror_ungated" if mirrored[(id(d), label)] else "mirror",
                        "why": why})
    # One verdict per assignment: the error tier over the warning tier, and
    # the first atom in reading order within a tier.
    best: dict = {}
    for f in out:
        key = (f["line"], f["field"])
        if key not in best or (best[key]["tier"] == "warning" and f["tier"] == "error"):
            best[key] = f
    return [best[k] for k in sorted(best)]


def _e37_judge(tier: str, shape: Optional[str], field: str, platform: bool,
               declared_resident: bool) -> Optional[Tuple[str, str]]:
    """``(finding tier, shape)`` or None, by the value's ROOT tier and the
    field (owner ruling 2026-11-14, split by case). ``shape`` is the gate
    verdict: None when gated, else ungated / nogate / coalesce / default.
    The mirror is decided by the caller.

    Any observer value, on either tier, is refused in an xdm.intermediate.*
    field (O7), in a *.host.fqdn field and in an XTI field no host stands
    in (the DNS question, a hash), gated or declared or not; that is
    tested BEFORE any gate. A platform column is refused in every XTI
    field, gated or not. Elsewhere, in a field a resident agent can stand
    in, an error-tier value is refused unless gated, and a warning-tier
    value is asked about unless gated or declared as a resident agent. A
    hostname leaf, which XTI does not read, is not judged."""
    if field.startswith(INTERMEDIATE_PREFIX):
        return ("error", "intermediate")
    if field in XTI_FQDN_FIELDS:
        return ("error", "fqdn")
    if field in XTI_FIELDS and field not in RESIDENT_CAPABLE_FIELDS:
        return ("error", "nothere")
    if platform:
        return ("error", "platform") if field in XTI_FIELDS else None
    if tier == "error":
        if field not in XTI_FIELDS or not shape:
            return None
        return ("error", shape)
    if declared_resident or not shape:
        return None
    return ("warning", shape)


_E37_CACHE: dict = {}


def _e37_statements(text: str):
    """``(start offset, statement text)`` for each ';'-terminated
    statement of ``text``."""
    masked = _mask_literals_and_comments(text)
    bounds = [m.end() for m in re.finditer(";", masked)]
    if text[bounds[-1] if bounds else 0:].strip():
        bounds.append(len(text))
    start = 0
    for end in bounds:
        yield start, text[start:end]
        start = end


def _e37_rule_defs(pre_parsed: List[dict], block_parsed: List[dict]) -> dict:
    """``{rule name: [definitions]}`` for the [RULE:]s the block can call:
    those in the text lint() hands it beside itself (the file's text
    before its first block and the other blocks' rules) and its own."""
    out: dict = {}
    for p in pre_parsed + block_parsed:
        if p["rule"]:
            out.setdefault(p["rule"], []).extend(p["defs"])
    return out


def _observer_analysis(code_lines: List[str], preamble: Iterable[str] = ()) -> List[dict]:
    """ERR-037 / WARN-062 verdicts for one block, line numbers 1-based in
    the block. Each statement is analysed alone, with the record-class
    temps of the [RULE:]s it calls, wherever in the file they sit. A verdict whose lines depend on how a
    backslash is read is dropped, since a misread literal can move a name
    into or out of a value."""
    text = "\n".join(code_lines)
    pre = "\n".join(preamble)
    key = (text, pre)
    if key in _E37_CACHE:
        return _E37_CACHE[key]
    doubtful = _lexically_doubtful_lines(text)
    resident = {f for f, roles in _observer_party_rows(
        list(preamble) + list(code_lines)).items()
        if any("resident agent" in r for r in roles)}
    parsed = [(start, _e37_parse(stmt)) for start, stmt in _e37_statements(text)]
    rule_defs = _e37_rule_defs([_e37_parse(s) for _o, s in _e37_statements(pre)],
                               [p for _s, p in parsed])
    out: List[dict] = []
    for start, p in parsed:
        base = text.count("\n", 0, start)
        called = set()
        if p["calls"]:
            # A called [RULE:]'s record-class temps, judged together with
            # the calling statement's own definitions, because XQL inlines
            # the rule's alters there: a rule temp that tests the caller's
            # device value is no gate (fix round, F15).
            inlined = [dict(d) for name in p["calls"] for d in rule_defs.get(name, [])]
            merged = {"rule": None, "calls": [],
                      "defs": inlined + [dict(d) for d in p["defs"]]}
            from_rules = {d["lhs"] for d in inlined}
            called = _e37_record_class(merged, _e37_taint(merged)) & from_rules
        for f in _e37_statement(p, called, resident):
            f = dict(f, line=f["line"] + base, last=f["last"] + base)
            if not any(ln in doubtful for ln in range(f["line"], f["last"] + 1)):
                out.append(f)
    if len(_E37_CACHE) > 8:
        _E37_CACHE.clear()
    _E37_CACHE[key] = out
    return out


def _observer_refused(code_lines: List[str], preamble: Iterable[str] = ()) -> set:
    """``{(path, line)}`` of every assignment ERR-037 refuses or WARN-062
    asks about. The story checks read this: an observer value never
    satisfies the authentication or network story, and a column WARN-062
    asks about satisfies it only once the header declares it as a resident
    agent, which is what silences the question (owner ruling 2026-11-14)."""
    return {(f["field"], f["line"]) for f in _observer_analysis(code_lines, preamble)}


_PARTY_ROW_RE = re.compile(r"^\s*//\s+(xdm\.[\w.]+)\s+--\s+(\S.*)$")


def _observer_party_rows(lines: Iterable[str]) -> dict:
    """``{xdm path: [role, ...]}`` from the header's OBSERVER AS PARTY
    section: ``//   <field> -- gate <temp>; class <value>; role <role>``,
    read by _header_section_rows, which verify_rule.py mirrors."""
    out: dict = {}
    for path, text in _header_section_rows(lines, "OBSERVER AS PARTY"):
        role = re.search(r"\brole\s+(.+?)\s*$", text, re.IGNORECASE)
        out.setdefault(path, []).append(role.group(1).lower() if role else "")
    return out


_E37_SHAPE_TEXT = {
    "ungated": "with no gate at all",
    "nogate": "inside an if() whose condition names no record-class temp, "
              "a temp whose every definition returns only literals and reads "
              'no device value, such as tmp_is_aaa = if(<test>, "yes") (a null '
              "test of the value itself, or a temp built on one, is a "
              "fallback, not a gate)",
    "coalesce": "as a coalesce() argument, a fallback that puts the device "
                "wherever the party is absent",
    "default": "as the default of its if(), a fallback that puts the device "
               "on every record no branch matched",
    "platform": "from a platform column, the device that delivered the "
                "record, which is never a party, gated or not",
    "fqdn": "into a host.fqdn field, which never takes an observer-derived "
            "name, gated, declared or not",
    "intermediate": "into an xdm.intermediate.* field: a device reporting "
                    "its own traffic is never the intermediate (O7), gated, "
                    "declared or not; a DIFFERENT hop the record names is "
                    "not observer-rooted and is not refused",
    "nothere": "into an XTI field no host can stand in (the DNS question, a "
               "hash), where nothing excuses it",
    "mirror": "into both a source-side and a target-side XTI field of the "
              "same record -- the two gates share a record-class temp, or one "
              "side has no gate and so is on every record -- so one device is "
              "both ends of the event, gated, declared or not",
    "mirror_ungated": "into both a source-side and a target-side XTI field, "
                      "both ungated, so one device is both ends of every "
                      "record's event",
}


# The shapes no gate and no declaration clear (owner ruling 2026-11-14).
_E37_CATEGORICAL = {"fqdn", "intermediate", "nothere", "platform", "mirror",
                    "mirror_ungated"}


def _check_err037(code_lines: List[str], preamble: Iterable[str] = ()) -> List[dict]:
    """ERR-037 and WARN-062. See the module docstring for the semantics
    and references/hard-rules.md for the law."""
    if not _is_model(code_lines):
        return []
    out: List[dict] = []
    for f in _observer_analysis(code_lines, preamble):
        how = _E37_SHAPE_TEXT.get(f["shape"], "")
        if f["tier"] == "error" and f["shape"] in _E37_CATEGORICAL:
            why_wrong = (
                "The fifteen XTI-matched fields carry the PARTIES to the event, "
                "so XTI would test indicators against the device itself."
                if f["field"] in XTI_FIELDS else
                "XTI does not read this field, but a device reporting its own "
                "traffic is never its own intermediate hop (O7).")
            out.append(_violation(
                "ERR-037", "error", f["line"],
                f"{f['field']} takes {f['atom']}, the identity of the device "
                f"that wrote, relayed or collected the record ({f['why']}), "
                f"{how}. {why_wrong} No gate or declaration makes this shape "
                "right.",
                "Take the device out of this field: its identity belongs in "
                "xdm.observer.name or .unique_identifier. Map this field only "
                "from a party the record names (a different hop, a remote "
                "host), or leave it unmapped. See the observer law in "
                "references/hard-rules.md.",
            ))
        elif f["tier"] == "error":
            out.append(_violation(
                "ERR-037", "error", f["line"],
                f"{f['field']} takes {f['atom']}, the identity of the device "
                f"that wrote, relayed or collected the record ({f['why']}), "
                f"{how}. The fifteen XTI-matched fields carry the PARTIES to "
                "the event, so XTI would test indicators against the device "
                "itself, and an observer value never satisfies the "
                "authentication, network or virtualization story.",
                "Put the device in xdm.observer.name (its name, or its address "
                "when the record carries only an address) or "
                "xdm.observer.unique_identifier (a serial). On a login, command "
                "or configuration change INTO the device, name it in "
                'xdm.target.resource.name and set xdm.target.ipv4 = "". Where '
                "the device is genuinely a party -- the source of a connection "
                "it initiates, or its own interface named by a payload token on "
                "a flow or tunnel record -- classify the record first, "
                'tmp_is_x = if(<a test that does not read the device>, "yes"), '
                'write the value only inside '
                "if(tmp_is_x ..., value) in this assignment, and declare it in "
                "the header's OBSERVER AS PARTY section. A client-less "
                "authentication record may leave xdm.source.ipv4 unmapped with "
                "a NOT MAPPED reason. See the observer law in "
                "references/hard-rules.md.",
            ))
        else:
            out.append(_violation(
                "WARN-062", "warning", f["line"],
                f"{f['field']} takes {f['atom']} ({f['why']}) {how}. IF this "
                "column is the device that wrote or relayed the record it is "
                "the observer, never a party; it stands for a host only when "
                "it is an agent RESIDENT on the host it reports about, on a "
                "host-scoped record. The linter cannot see which, so this is "
                "a question, not an instruction.",
                "Decide what the column names before editing. The reporting "
                "device goes to xdm.observer.name or .unique_identifier. A "
                "resident agent's host may stay: declare the field in the "
                "header's OBSERVER AS PARTY section with role resident agent, "
                "which answers this question and lets the value count for the "
                "authentication or network story, as a record-class gate "
                "does. Nothing excuses it in a host.fqdn or "
                "xdm.intermediate.* field, the DNS question or a hash, or "
                "mirrored into both sides. See the observer law in "
                "references/hard-rules.md.",
            ))
    return out


# --------------------------------------------------------------------
# WARN-063  the XTI tier
# --------------------------------------------------------------------
#
# The semantics are fixed in the module docstring and in
# references/xti-mapping.md, and the verdict is pinned on a probe set in
# tests/test_xti_tier.py. It reuses ERR-037's parser and taint: an
# observer value is never a party indicator, and an XTI field written only
# from one does not carry the party (owner decision O5).

_W63_CREATE = "XDM_CONST.OPERATION_TYPE_PROCESS_CREATE"
_W63_QUANT_RE = re.compile(r"\{(\d+)(,(\d*))?\}")
_W63_IMPHASH_RE = re.compile(r"imphash", re.IGNORECASE)
# The web shape (stage 3, O9): where a requested host can sit that XTI
# does not read, in the order the hit is reported, and the one field it
# reads a requested host in.
_W63_WEB_HOST = "xdm.network.http.domain"
_W63_WEB_FIELDS = (_W63_WEB_HOST, "xdm.network.http.url", "xdm.target.url")
_W63_WEB_XTI = "xdm.target.host.fqdn"
_W63_URL_CATEGORY = "xdm.network.http.url_category"


def _w63_names_const(node, const: str) -> bool:
    """True when ``node`` holds the literal XDM_CONST member ``const``."""
    if isinstance(node, tuple):
        if node[:2] == ("lit", "kw") and node[2] == const:
            return True
        return any(_w63_names_const(c, const) for c in node[1:]
                   if isinstance(c, (tuple, list)))
    if isinstance(node, list):
        return any(_w63_names_const(c, const) for c in node)
    return False


def _w63_single_element(node, by_lhs: dict, seen: frozenset = frozenset()) -> bool:
    """True when every value the expression can take is a literal or a
    one-element arraycreate(), through if() value branches and default,
    coalesce() arguments and the statement's own temps: one party address,
    not a host's inventory."""
    if node[0] == "lit":
        return True
    if node[0] == "name":
        defs = by_lhs.get(node[1], [])
        return bool(defs) and node[1] not in seen and all(
            _w63_single_element(d["node"], by_lhs, seen | {node[1]}) for d in defs)
    if node[0] != "call":
        return False
    fn, args = node[1], node[2]
    if fn == "arraycreate":
        return len(args) == 1
    if fn == "if":
        vals = [args[2 * i + 1] for i in range(len(args) // 2)]
        if len(args) % 2 == 1:
            vals.append(args[-1])
        return bool(vals) and all(_w63_single_element(v, by_lhs, seen) for v in vals)
    if fn == "coalesce":
        return bool(args) and all(_w63_single_element(a, by_lhs, seen) for a in args)
    return False


_W63_CATEGORY_PADS = {"null", "XDM_CONST.URL_CATEGORY_UNKNOWN"}


def _w63_category_derived(node, by_lhs: dict) -> bool:
    """True when a URL category is derived from the record: the value or
    a condition reads a column, a capture or a temp that does, followed
    through the statement's temps, AND some value it can take is not a pad
    (null, "" or URL_CATEGORY_UNKNOWN). A vendor if() chain over a column
    is derived; URL_CATEGORY_UNKNOWN, gated or not, is not."""

    def reads(n, seen: frozenset) -> bool:
        for a, _f, _p in _e37_walk(n):
            if a[0] in ("rx", "leaf", "path", "base"):
                return True
            if a[0] == "name":
                if a[1] not in by_lhs:
                    return True
                if a[1] not in seen and any(
                        reads(d["node"], seen | {a[1]}) for d in by_lhs[a[1]]):
                    return True
        return False

    def informative(n, seen: frozenset) -> bool:
        kind = n[0]
        if kind == "lit":
            return not (n[2] in _W63_CATEGORY_PADS or n[2].lower() == "null"
                        or (n[1] == "str" and n[2] == ""))
        if kind == "name":
            if n[1] not in by_lhs:
                return True
            return n[1] not in seen and any(
                informative(d["node"], seen | {n[1]}) for d in by_lhs[n[1]])
        if kind == "call" and n[1] == "if":
            args = n[2]
            vals = [args[2 * i + 1] for i in range(len(args) // 2)]
            if len(args) % 2 == 1:
                vals.append(args[-1])
            return any(informative(v, seen) for v in vals)
        if kind == "call" and n[1] == "coalesce":
            return any(informative(a, seen) for a in n[2])
        return True

    return reads(node, frozenset()) and informative(node, frozenset())


def _w63_patterns(node, by_lhs: dict, seen: frozenset = frozenset()) -> List[str]:
    """The regextract patterns a value can be a capture of, whatever the
    regextract's subject: the length test reads the pattern only. Followed
    through arrayindex(), arraystring(), the case, trim and to_string
    wrappers, the value positions of if() and coalesce(), and the
    statement's own temps."""
    kind = node[0]
    if kind == "name":
        if node[1] in by_lhs and node[1] not in seen:
            return [pat for d in by_lhs[node[1]]
                    for pat in _w63_patterns(d["node"], by_lhs, seen | {node[1]})]
        return []
    if kind != "call":
        return []
    fn, args = node[1], node[2]
    if fn == "regextract":
        return [args[1][2]] if len(args) >= 2 and args[1][:2] == ("lit", "str") else []
    if fn == "if":
        vals = [args[2 * i + 1] for i in range(len(args) // 2)]
        if len(args) % 2 == 1:
            vals.append(args[-1])
    elif fn == "coalesce":
        vals = args
    elif fn in ("arrayindex", "arraystring") or fn in _E37_PRESERVING:
        vals = args[:1]
    else:
        return []
    return [pat for v in vals for pat in _w63_patterns(v, by_lhs, seen)]


def _w63_split_alternatives(text: str) -> List[str]:
    """``text`` split at its top-level ``|``, outside classes and groups."""
    out, depth, i, last = [], 0, 0, 0
    while i < len(text):
        ch = text[i]
        if ch == "\\":
            i += 2
            continue
        if ch == "[":
            end = _class_end(text, i)
            i = end if end > 0 else len(text)
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif ch == "|" and depth == 0:
            out.append(text[last:i])
            last = i + 1
        i += 1
    out.append(text[last:])
    return out


def _w63_width(text: str) -> Optional[int]:
    """The fixed number of characters a regex fragment matches, or None
    when it varies (a ?, *, + or an open range, alternatives of different
    widths) or the fragment cannot be read. ``(?:[0-9a-f]{2}){32}`` is 64."""
    widths = set()
    for alt in _w63_split_alternatives(text):
        w = _w63_seq_width(alt)
        if w is None:
            return None
        widths.add(w)
    return widths.pop() if len(widths) == 1 else None


def _w63_seq_width(s: str) -> Optional[int]:
    total, i = 0, 0
    while i < len(s):
        ch = s[i]
        if ch == "(":
            depth, j = 0, i
            while j < len(s):
                if s[j] == "\\":
                    j += 2
                    continue
                if s[j] == "[":
                    end = _class_end(s, j)
                    if end < 0:
                        return None
                    j = end
                    continue
                if s[j] == "(":
                    depth += 1
                elif s[j] == ")":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            if j >= len(s):
                return None
            inner = s[i + 1:j]
            if inner.startswith("?"):
                m = re.match(r"\?(?:P?<\w+>|[a-zA-Z-]*:)", inner)
                if not m:
                    return None
                inner = inner[m.end():]
            width = _w63_width(inner)
            j += 1
        elif ch == "[":
            j = _class_end(s, i)
            if j < 0:
                return None
            width = 1
        elif ch == "\\":
            if i + 1 >= len(s):
                return None
            nxt = s[i + 1]
            if nxt in "bBAzZ":
                width, j = 0, i + 2
            elif nxt in "xpP" and i + 2 < len(s) and s[i + 2] == "{":
                close = s.find("}", i + 2)
                if close < 0:
                    return None
                width, j = 1, close + 1
            elif nxt == "x":
                width, j = 1, i + 4
            else:
                width, j = 1, i + 2
        elif ch in "^$":
            width, j = 0, i + 1
        elif ch in "*+?{|)":
            return None
        else:
            width, j = 1, i + 1
        if width is None:
            return None
        if j < len(s) and s[j] in "*+?":
            return None
        if j < len(s) and s[j] == "{":
            m = _W63_QUANT_RE.match(s, j)
            if not m:
                return None
            if m.group(2) and (not m.group(3) or int(m.group(3)) != int(m.group(1))):
                return None
            width *= int(m.group(1))
            j = m.end()
            if j < len(s) and s[j] in "?+":
                j += 1
        total += width
        i = j
    return total


def _w63_capture_width(pattern: str) -> Optional[int]:
    """The fixed width of a pattern's one capturing group, or None."""
    groups = _e37_group_bounds(pattern)
    if len(groups) != 1:
        return None
    g_open, g_close = groups[0]
    inner = pattern[g_open + 1:g_close]
    m = re.match(r"\?P?<\w+>", inner)
    if m:
        inner = inner[m.end():]
    return _w63_width(inner)


def _xti_tier_analysis(code_lines: List[str], preamble: Iterable[str] = (),
                       file_calls: frozenset = frozenset()) -> List[dict]:
    """WARN-063 verdicts for one block: ``{line, field, shape, xti, why}``,
    lines 1-based in the block. See the module docstring."""
    refused = _observer_refused(code_lines, preamble)
    text = "\n".join(code_lines)
    doubtful = _lexically_doubtful_lines(text)
    # The web shape's ingress answer: target.host.fqdn named under NOT
    # MAPPED with a reason, in the file's header or the block's.
    fqdn_declared = _W63_WEB_XTI in _not_mapped_rows(list(preamble) + list(code_lines))
    out: List[dict] = []
    # XQL inlines a called [RULE:]'s alters into the calling statement, so
    # a statement is judged together with the rules it calls, and a rule
    # its block calls is judged there, not alone (fix round, F5, F11, F16).
    # A rule's definition keeps its block line; one from the file's text
    # before the first block has none.
    blocks = [(start, _e37_parse(stmt)) for start, stmt in _e37_statements(text)]
    rule_defs: dict = {}
    for p in [_e37_parse(st) for _o, st in _e37_statements("\n".join(preamble))]:
        if p["rule"]:
            rule_defs.setdefault(p["rule"], []).extend(dict(d, bline=None) for d in p["defs"])
    for start, p in blocks:
        if p["rule"]:
            base = text.count("\n", 0, start)
            rule_defs.setdefault(p["rule"], []).extend(
                dict(d, bline=d["line"] + base) for d in p["defs"])
    # A rule some block of the file calls is judged where it is called.
    called_here = {name for _s, p in blocks for name in p["calls"]} | set(file_calls)
    for start, own in blocks:
        if own["rule"] and own["rule"] in called_here:
            continue
        base = text.count("\n", 0, start)
        defs = [dict(d) for name in own["calls"] for d in rule_defs.get(name, [])]
        defs += [dict(d, bline=d["line"] + base) for d in own["defs"]]
        parsed = {"rule": own["rule"], "calls": own["calls"], "defs": defs}
        first = min([d["bline"] for d in defs if d["bline"] is not None] or [base + 1])
        taint = _e37_taint(parsed)
        defs = taint["defs"]
        by_lhs: dict = {}
        for d in defs:
            by_lhs.setdefault(d["lhs"], []).append(d)
        literal = _e37_literal_temps(defs)

        def carries(d: dict) -> bool:
            return any(a[0] in ("rx", "leaf", "path", "base")
                       or (a[0] == "name" and a[1] not in literal)
                       for a in d["vals"])

        def counts(d: dict) -> bool:
            # A definition in the block counts unless ERR-037 refuses it or
            # WARN-062 asks about it; one in a [RULE:] before the first
            # block, which ERR-037 does not judge, counts unless it reads
            # an observer value at all.
            if d["bline"] is None:
                return not any(taint["is_observer"](a) for a in d["vals"])
            return (d["lhs"], d["bline"]) not in refused

        def written(field: str) -> bool:
            # An XTI field counts when one assignment carries a value from
            # the record that ERR-037 does not refuse and WARN-062 does not
            # ask about: a pad never satisfies a carried value.
            return any(carries(d) and counts(d) for d in by_lhs.get(field, []))

        create = any(_w63_names_const(d["node"], _W63_CREATE) for d in defs)
        siblings = dict(XTI_SIBLINGS)
        if create:
            siblings.update(XTI_CREATE_SIBLINGS)
        for d in defs:
            field = d["lhs"]
            line = d["bline"] if d["bline"] is not None else first
            if field in siblings and carries(d) \
                    and not any(taint["is_observer"](a) for a in d["vals"]) \
                    and not any(written(x) for x in siblings[field]):
                if field in XTI_CREATE_SIBLINGS:
                    shape = "create"
                elif _w63_single_element(d["node"], by_lhs):
                    shape = "sibling"
                else:
                    shape = "inventory"
                out.append({"line": line, "field": field, "shape": shape,
                            "xti": siblings[field], "why": ""})
            if field in XTI_HASH_LENGTH:
                want = XTI_HASH_LENGTH[field]
                for pattern in _w63_patterns(d["node"], by_lhs):
                    groups = _e37_group_bounds(pattern)
                    if len(groups) != 1:
                        continue
                    width = _w63_capture_width(pattern)
                    why = ""
                    if width is not None and width != want:
                        why = "exactly %d characters" % width
                    elif want == 32 and _W63_IMPHASH_RE.search(pattern[:groups[0][0]]):
                        why = "an IMPHASH, the import-table hash, not the file's"
                    if why:
                        out.append({"line": line, "field": field, "shape": "length",
                                    "xti": (field,), "why": why})
                        break
        # (c) WEB: a requested host written where XTI cannot see it, with
        # no target.host.fqdn from a carried value beside it.
        web = [d for d in defs if d["lhs"] in _W63_WEB_FIELDS and carries(d)
               and not any(taint["is_observer"](a) for a in d["vals"])]
        if web and not written(_W63_WEB_XTI) \
                and not (fqdn_declared and _W63_WEB_XTI not in by_lhs):
            host = [d for d in web if d["lhs"] == _W63_WEB_HOST]
            # A category derived from the record, in a value or a
            # condition, never a pad: a URL filter classified the host.
            category = any(_w63_category_derived(d["node"], by_lhs)
                           for d in by_lhs.get(_W63_URL_CATEGORY, []))
            if category or host:
                d = (host or web)[0]
                out.append({"line": d["bline"] if d["bline"] is not None else first,
                            "field": d["lhs"],
                            "shape": "web" if category else "webhost",
                            "xti": (_W63_WEB_XTI,), "why": ""})
    best: dict = {}
    for f in out:
        if f["line"] in doubtful:
            continue
        best.setdefault((f["line"], f["field"]), f)
    return [best[k] for k in sorted(best)]


def _check_warn063(code_lines: List[str], preamble: Iterable[str] = (),
                   file_calls: frozenset = frozenset()) -> List[dict]:
    """WARN-063, the XTI tier. See the module docstring for the semantics
    and references/xti-mapping.md for the tier."""
    if not _is_model(code_lines):
        return []
    out: List[dict] = []
    for f in _xti_tier_analysis(code_lines, preamble, file_calls):
        xti = " or ".join(f["xti"])
        if f["shape"] == "length":
            msg = (f"{f['field']} takes a capture of {f['why']}, "
                   f"where a value in this field is {XTI_HASH_LENGTH[f['field']]} "
                   "hex characters. XTI matches the field against hash "
                   "indicators of that algorithm, so a value of another kind "
                   "never matches and reads as a hash it is not.")
            fix = ("Capture the hash of the field's own algorithm, or leave the "
                   "field unmapped: a SHA-1 (40 hex) and an import hash have no "
                   "XTI field. See references/xti-mapping.md.")
        elif f["shape"] == "sibling":
            msg = (f"{f['field']} takes a single party address, and this "
                   f"statement writes {xti} only as a pad or from the device "
                   "that wrote the record, or not at all. XTI reads "
                   f"{xti} and never {f['field']}, so this address is invisible "
                   "to it.")
            fix = (f"Write the same value to {xti} as well, from a value the "
                   f"record carries, and keep {f['field']} (append, never "
                   "instead). See the XTI tier in references/xti-mapping.md.")
        elif f["shape"] == "inventory":
            msg = (f"{f['field']} takes a list or a column, and this statement "
                   f"writes {xti} only as a pad or from the device that wrote "
                   "the record, or not at all. XTI never reads "
                   f"{f['field']}. IF one of these addresses is the party the "
                   "record is about, XTI cannot see it; if the list is an "
                   "inventory of a host's interfaces, this does not apply. The "
                   "linter cannot see which, so this is a question.")
            fix = (f"Decide what the list is. Where it holds the party's "
                   f"address, write that address to {xti} as well. Where it is "
                   "an inventory, leave it. See references/xti-mapping.md.")
        elif f["shape"] == "web":
            msg = (f"{f['field']} takes a requested host, alone or inside a URL, "
                   "and this statement derives a URL category, so a URL filter "
                   "classified that host. It writes xdm.target.host.fqdn only as a "
                   "pad or from the device that wrote the record, or not at all. "
                   "XTI reads a requested host only in xdm.target.host.fqdn, never "
                   f"in {f['field']}, so this host is invisible to it.")
            fix = ("Derive the host once into one temp -- the vendor's host "
                   "field, else the CONNECT authority, else the URL's host by "
                   "Recipe 16 in references/extraction-recipes.md -- and write "
                   "that temp to xdm.target.host.fqdn as well as "
                   "xdm.network.http.domain: a dotted name only, an address "
                   "literal to xdm.target.ipv4 or .ipv6 instead, never the DNS "
                   "question. Never mirror a host that names the device "
                   "itself, such as the URL of its own management or user "
                   "interface (O7). Where the record is ingress, declare "
                   "xdm.target.host.fqdn under NOT MAPPED with the reason. See "
                   "the web and proxy section of references/xti-mapping.md.")
        elif f["shape"] == "webhost":
            msg = (f"{f['field']} takes the host a client requested, and this "
                   "statement writes xdm.target.host.fqdn only as a pad or from "
                   "the device that wrote the record, or not at all. XTI reads a "
                   "requested host only in xdm.target.host.fqdn. IF the record is "
                   "egress, a client's request leaving through a proxy, gateway "
                   "or firewall, that host is invisible to XTI; if it is ingress, "
                   "a WAF, reverse proxy, load balancer or web server, the host is "
                   "the site itself as the client named it, and this does not "
                   "apply. The linter cannot see which, so this is a question.")
            fix = ("On egress, write the same temp to xdm.target.host.fqdn as "
                   "well, a dotted name only, gated on the egress class where the "
                   "source logs both directions. On ingress, declare "
                   "xdm.target.host.fqdn under NOT MAPPED with the reason. See "
                   "the web and proxy section of references/xti-mapping.md.")
        else:
            msg = (f"This statement can write a process-create record, and "
                   f"{f['field']} takes an image hash that reaches no XTI field: "
                   f"XTI reads process hashes only in {xti}. IF the source "
                   "process is the process the record created (Sysmon 1, "
                   "Windows 4688, an execve), its hash is the indicator XTI "
                   "should see. If the source is the creator and the record "
                   "names the created process separately, this does not apply. "
                   "The linter cannot see which, so this is a question.")
            fix = ("Where the source is the created process, ALSO write its "
                   f"image hash to {f['xti'][0]}, gated on the process-create "
                   "class, and keep the source-side hash (owner decision O8). "
                   "Never copy a creator's hash to the target. See "
                   "references/process-mapping.md and references/xti-mapping.md.")
        out.append(_violation("WARN-063", "warning", f["line"], msg, fix))
    return out


# --------------------------------------------------------------------
# INFO-012  Cascade root-cause hint
# --------------------------------------------------------------------


_CASCADE_RULES = {"ERR-012", "ERR-013", "ERR-014", "ERR-015", "ERR-017", "ERR-018"}


def _cascade_hint(violations: List[dict]) -> List[dict]:
    rel = sorted(
        [v for v in violations if v["rule_id"] in _CASCADE_RULES],
        key=lambda v: v["line"],
    )
    if len(rel) < 2:
        return []
    # Group entries where each consecutive pair sits within 1 line.
    first = rel[0]
    out: List[dict] = []
    cluster_size = 1
    for prev, cur in zip(rel, rel[1:]):
        if cur["line"] - prev["line"] <= 1:
            cluster_size += 1
        else:
            cluster_size = 1
        if cluster_size == 2:
            out.append(
                _violation(
                    "INFO-012",
                    "info",
                    first["line"],
                    "Multiple parser-conformance violations land on "
                    "adjacent lines. The earliest is almost always "
                    "the root cause; the rest are cascade noise.",
                    f"Fix the violation on line {first['line']} "
                    "first, then re-lint. Subsequent cascade errors "
                    "typically clear by themselves.",
                )
            )
            break
    return out


# --------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------


def _line_at(line_starts: List[int], offset: int) -> int:
    """Binary-ish search: return the 0-indexed line that contains
    ``offset`` in the joined-text representation."""
    lo, hi = 0, len(line_starts) - 1
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if line_starts[mid] <= offset:
            lo = mid
        else:
            hi = mid - 1
    return lo


def _join_with_offsets(lines: List[str]) -> Tuple[str, List[int]]:
    out_parts: List[str] = []
    offsets: List[int] = []
    pos = 0
    for ln in lines:
        offsets.append(pos)
        out_parts.append(ln)
        pos += len(ln) + 1
    return "\n".join(out_parts), offsets


# --------------------------------------------------------------------
# WARN-058  Unreachable coalesce fallback on an already-defaulted temp
# --------------------------------------------------------------------
#
# Two alter stages, read separately, each look careful:
#
#     alter tmp_role = coalesce(role, "")          <- stage one defaults it
#     ...
#     alter ... concat(" at role ", coalesce(tmp_role, "none"))
#
# coalesce returns its first NON-NULL argument. The first stage already
# guaranteed tmp_role is non-null -- "" is a value, not a null -- so the
# second coalesce always returns "" and can never return "none". The
# description renders "at role " with a gap where the author intended
# "at role none".
#
# It survives review because it reads as defensive: two coalesces look
# more careful than one, the output is a non-empty string either way, so
# nothing is null, nothing is empty-checked, and no count reveals it. It
# is visible only by reading both stages together, which is what a linter
# is for.
#
# The worse shape is the same bug with a COLUMN as the fallback --
# coalesce(tmp_type_name, tmp_type) -- where the rule discards a real
# value it successfully read rather than a placeholder.
#
# Scoping matters and is easy to get wrong. The same temp name is
# routinely defined in several [MODEL] blocks of one file, so a
# whole-file scan keeps one definition per name and silently drops the
# sites in every other block. This runs per block because _lint_block
# does, which is the architecture doing the work.
#
# Deliberately narrow, so the discriminator stays clean:
#   - only a LITERAL default counts. coalesce(a, null) leaves the temp
#     nullable, and coalesce(a, other_col) may still yield null.
#   - the temp's LAST assignment before the read decides. A temp
#     re-assigned from a bare column after being defaulted is nullable
#     again, and its later fallback is live.
# A coalesce on a temp that was never defaulted -- coalesce(tmp_name,
# "unknown") where tmp_name = name -- is correct and is never flagged.

_W058_ANY_ASSIGN = re.compile(r"(?<![A-Za-z0-9_])(tmp_[A-Za-z0-9_]+)\s*=(?!=)")
_W058_READ = re.compile(
    r"(?<![A-Za-z0-9_])coalesce\s*\(\s*(tmp_[A-Za-z0-9_]+)\s*,", re.IGNORECASE
)
_W058_COALESCE_RHS = re.compile(r"\s*coalesce\s*\(", re.IGNORECASE)
_W058_LITERAL = re.compile(r"""^(?:"[^"]*"|'[^']*'|-?\d+(?:\.\d+)?)$""")


def _w058_mask_strings(text: str) -> str:
    """Blank string-literal BODIES, preserving length and offsets, so a
    quoted 'tmp_x = 1' inside a description cannot look like code."""
    out = list(text)
    i, n, quote = 0, len(text), ""
    while i < n:
        ch = text[i]
        if quote:
            if ch == "\\" and i + 1 < n:
                out[i] = out[i + 1] = " "
                i += 2
                continue
            if ch == quote:
                quote = ""
            else:
                out[i] = " "
        elif ch in ('"', "'"):
            quote = ch
        i += 1
    return "".join(out)


def _w058_close_paren(text: str, open_idx: int) -> int:
    """Index just past the ')' matching the '(' at open_idx, or -1."""
    depth = 0
    for i in range(open_idx, len(text)):
        if text[i] == "(":
            depth += 1
        elif text[i] == ")":
            depth -= 1
            if depth == 0:
                return i + 1
    return -1


def _w058_top_level_args(inner: str) -> List[str]:
    args, depth, buf = [], 0, []
    for ch in inner:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            args.append("".join(buf).strip())
            buf = []
            continue
        buf.append(ch)
    args.append("".join(buf).strip())
    return args


def _w058_depths(masked: str) -> List[int]:
    """Paren depth BEFORE each character. String bodies are already
    blanked, so a paren inside a literal cannot skew it."""
    depths, depth = [], 0
    for ch in masked:
        depths.append(depth)
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
    return depths


def _check_warn058(
    joined_text: str, line_starts: List[int], line_offset: int = 0
) -> List[dict]:
    masked = _w058_mask_strings(joined_text)
    depths = _w058_depths(masked)

    # Every assignment to a tmp_, in source order, flagged with whether it
    # leaves the temp non-null. Masked text locates them; the ORIGINAL is
    # read for the literal, because masking blanks the literal's body.
    #
    # XQL spells assignment and equality the SAME WAY, so `if(tmp_role =
    # "", ...)` is a COMPARISON that reads exactly like a definition. Only
    # depth 0 is a real assignment; without this the comparison is taken
    # for a re-assignment that clears the default, and every genuine
    # finding after it is suppressed. A depth-0 `filter tmp_x = "y"` is
    # also a comparison and is still misread, which costs a finding rather
    # than inventing one.
    assigns: Dict[str, List[Tuple[int, bool]]] = {}
    for m in _W058_ANY_ASSIGN.finditer(masked):
        name, at = m.group(1), m.start()
        if depths[at] != 0:
            continue
        defaults = False
        rhs = _W058_COALESCE_RHS.match(masked, m.end())
        if rhs:
            open_idx = rhs.end() - 1
            close = _w058_close_paren(masked, open_idx)
            if close != -1:
                args = _w058_top_level_args(joined_text[open_idx + 1:close - 1])
                if len(args) >= 2 and _W058_LITERAL.match(args[-1]):
                    defaults = True
        assigns.setdefault(name, []).append((at, defaults))

    out: List[dict] = []
    for m in _W058_READ.finditer(masked):
        name, at = m.group(1), m.start()
        prior = [a for a in assigns.get(name, []) if a[0] < at]
        if not prior or not prior[-1][1]:
            continue                      # never defaulted, or nullable again
        open_idx = masked.index("(", m.start())
        close = _w058_close_paren(masked, open_idx)
        if close == -1:
            continue
        args = _w058_top_level_args(joined_text[open_idx + 1:close - 1])
        if len(args) < 2:
            continue
        fallback = args[1]
        def_line = _line_at(line_starts, prior[-1][0]) + 1 + line_offset
        if _W058_LITERAL.match(fallback):
            detail = (
                f"the fallback {fallback} is dead code and the expression "
                f"always yields the default set on line {def_line}"
            )
        else:
            detail = (
                f"the fallback '{fallback}' is a COLUMN, so the rule "
                f"silently discards a real value it read rather than a "
                f"placeholder"
            )
        out.append(
            _violation(
                "WARN-058",
                "warning",
                _line_at(line_starts, at) + 1,
                f"coalesce({name}, ...) can never take its fallback: "
                f"{name} was given a literal default on line {def_line}, "
                f"so it is never null. coalesce returns the "
                f"first NON-NULL argument, and \"\" is a value -- "
                f"{detail}.",
                f"Test the default instead of coalescing again, e.g. "
                f"if({name} = <the default>, <fallback>, {name}); or drop "
                f"the default from line {def_line} so {name} stays null "
                f"and the fallback becomes reachable.",
            )
        )
    return out


# --------------------------------------------------------------------
# Public API
# --------------------------------------------------------------------


# ----- WARN-044  process / command-execution advisory

# Recommended (NOT mandatory) process fields -- XDM has no process story
# tag, so there is no mandatory gate. Mirrors _PROCESS_RECOMMENDED in
# profile_log.py. See references/process-mapping.md.
_PROCESS_RECOMMENDED = [
    "xdm.source.process.name",
    "xdm.source.process.command_line",
    "xdm.source.process.pid",
    "xdm.source.process.executable.path",
]

# The executable parent node is typed Number in the schema (it is a
# container, not the image name). Assigning a value to it -- instead of a
# leaf such as executable.path / executable.filename -- silently mistypes
# the field. This is the one high-signal, zero-ambiguity process error.
_PROCESS_EXECUTABLE_PARENT_RE = re.compile(
    r"^xdm\.(?:source|target|intermediate)\.process\.executable$"
)


def _check_warn044(code_lines: List[str]) -> List[dict]:
    """Advisory for process / command-execution mappings. Flags a value
    assigned to the xdm.*.process.executable parent (a Number container),
    which mistypes the field -- the image name belongs on a leaf
    (executable.path / executable.filename). Advisory only (warning
    severity), so the exit code stays 0. See
    references/process-mapping.md."""
    if not _is_model(code_lines):
        return []
    out: List[dict] = []
    for a in _top_level_xdm_assignments(code_lines):
        if _PROCESS_EXECUTABLE_PARENT_RE.match(a["path"]):
            out.append(
                _violation(
                    "WARN-044",
                    "warning",
                    a["line"],
                    f"{a['path']} is the executable parent node (typed "
                    "Number in the schema), not the image name, so this "
                    "assignment mistypes the field.",
                    "Map a leaf instead: <side>.process.executable.path or "
                    "executable.filename (see references/process-mapping.md).",
                )
            )
    return out


# ----- WARN-045  event.tags conformance to the closed EVENT_TAG enum

# xdm.event.tags is a CLOSED enum. Any other EVENT_TAG_* token is invented
# and mistypes the field.
#
# THIS IS A SECOND COPY OF THE LIST IN references/xdm-const.md.
# `test_the_event_tag_enum_matches_the_reference` compares the two, on the
# ERR-034 precedent -- a mirrored set is only safe while something refuses
# drift. That test exists because the two DID disagree: 2.10.0 read a
# consuming session's report of the disagreement as the linter lagging the
# reference, and closed it by adding EVENT_TAG_VIRTUALIZATION here. It was
# the reference that was wrong. There is no such constant on the platform,
# and 2.11.0 removed it from both copies.
#
# The VIRTUALIZATION story marker is a bare string, `"VIRTUALIZATION"`, and
# is therefore invisible to this check -- `_EVENT_TAG_TOKEN_RE` matches
# tokens, and a quoted string carries none. That is a real gap, stated
# rather than papered over: see references/virtualization-mapping.md. Do NOT
# close it by re-adding the member, which would make the linter accept a
# constant that does not compile.
_VALID_EVENT_TAGS = {
    "EVENT_TAG_AUTHENTICATION",
    "EVENT_TAG_NETWORK",
    "EVENT_TAG_CLOUD",
    "EVENT_TAG_SAAS",
    "EVENT_TAG_ONPREM",
    "EVENT_TAG_VPN",
}
_EVENT_TAG_TOKEN_RE = re.compile(r"EVENT_TAG_[A-Z0-9_]+")


def _check_warn045(code_lines: List[str]) -> List[dict]:
    """Flag any EVENT_TAG_* token in an xdm.event.tags assignment that is
    not a member of the closed EVENT_TAG enum. The members are
    `_VALID_EVENT_TAGS` above and are not restated here, because the copy
    that was restated fell behind the reference. An invented tag mistypes the
    field. Advisory only (warning severity), so the exit code stays 0. See
    references/xdm-const.md."""
    if not _is_model(code_lines):
        return []
    out: List[dict] = []
    for a in _top_level_xdm_assignments(code_lines):
        if a["path"] != "xdm.event.tags":
            continue
        bad = sorted(
            {
                t
                for t in _EVENT_TAG_TOKEN_RE.findall(a["rhs"])
                if t not in _VALID_EVENT_TAGS
            }
        )
        if bad:
            # The virtualization marker earns a message of its own. The
            # derived advice below is CORRECT for an invented tag and WRONG
            # for this one: it offers six alternatives, none of which is the
            # answer, so an author following it bands a virtualization record
            # into a story it does not belong to or drops the tag. A check
            # whose finding is wrong advice does not ship.
            if bad == ["EVENT_TAG_VIRTUALIZATION"]:
                out.append(
                    _violation(
                        "WARN-045",
                        "warning",
                        a["line"],
                        "xdm.event.tags uses EVENT_TAG_VIRTUALIZATION, which "
                        "the platform does not define. The VIRTUALIZATION "
                        "story is real; this is its marker in the wrong FORM, "
                        "and it is the one story marker written as a bare "
                        "quoted string rather than a constant. See ERR-031 on "
                        "the same line for the install consequence.",
                        _ABSENT_CONST_MEMBERS["EVENT_TAG_VIRTUALIZATION"][1],
                    )
                )
                continue
            out.append(
                _violation(
                    "WARN-045",
                    "warning",
                    a["line"],
                    "xdm.event.tags uses "
                    + ", ".join(bad)
                    + ", which is not a member of the closed EVENT_TAG enum.",
                    # DERIVED from the set, never retyped: a message that restates a
                    # list is a third copy of it, and the copy that was restated is the
                    # one that falls behind.
                    "Use only "
                    + " / ".join("XDM_CONST." + m for m in sorted(_VALID_EVENT_TAGS))
                    + " (see references/xdm-const.md).",
                )
            )
    return out


# ----- WARN-046  record-dropping content filter without a catch-all

# The only filter that does not shrink the datamodel row count is the
# `_raw_log != null` guard (it drops only empty records). Any other filter
# predicate narrows by content, so a `datamodel` search returns fewer rows
# than the raw dataset -- unless the rule instead classifies per record and
# gives the unmatched records the catch-all sentinel. See
# references/record-classification.md.
_CATCHALL_SENTINEL = "GOCORTEX_UNMODELLED"
_NULL_GUARD_RE = re.compile(r"_raw_log\s*!=\s*null", re.IGNORECASE)


def _count_pipelines(code_lines: List[str]) -> int:
    """Number of ``;``-terminated pipelines in the rule. A MODEL block may
    hold several, each selecting and mapping one record kind."""
    n = 0
    for raw in code_lines:
        if raw.lstrip().startswith("//"):
            continue
        if _strip_strings(_strip_line_comment(raw)).rstrip().endswith(";"):
            n += 1
    return n


def _check_warn046(code_lines: List[str]) -> List[dict]:
    """Advisory when a MODEL rule narrows records with a content filter
    (anything beyond the `_raw_log != null` guard) yet carries no catch-all
    (the GOCORTEX_UNMODELLED sentinel). Such a filter drops the unmatched
    records, so a `datamodel` search returns fewer rows than the raw
    dataset. Advisory only (warning severity), so the exit code stays 0.
    See references/record-classification.md."""
    if not _is_model(code_lines):
        return []
    if _CATCHALL_SENTINEL in "\n".join(code_lines):
        return []
    # A MODEL block can hold several `;`-terminated pipelines, each
    # selecting the record kind it maps (the extract-a-[RULE:]-and-call
    # shape). There the per-pipeline predicate ROUTES records rather than
    # dropping them, and the concern is whether the rule as a whole ends
    # with a catch-all -- not whether each pipeline narrows. Report once
    # for the rule instead of once per pipeline, or a thirty-pipeline rule
    # produces thirty copies of one finding.
    multi_pipeline = _count_pipelines(code_lines) > 1
    stage_of, start_idx = _classify_stages(code_lines)
    out: List[dict] = []
    seen_starts: set = set()
    for i, kind in enumerate(stage_of):
        if kind != "filter":
            continue
        start = start_idx[i]
        if start in seen_starts:
            continue
        seen_starts.add(start)
        pred_lines = [
            _strip_strings(code_lines[j])
            for j in range(len(stage_of))
            if start_idx[j] == start and stage_of[j] == "filter"
        ]
        pred = " ".join(pred_lines)
        pred = re.sub(r"^\s*\|?\s*filter\b", "", pred, count=1)
        stripped = _NULL_GUARD_RE.sub("", pred)
        remainder = re.sub(r"\b(and|or|not)\b", " ", stripped, flags=re.IGNORECASE)
        remainder = re.sub(r"[()\s\"']", "", remainder)
        if remainder:
            if multi_pipeline:
                out.append(
                    _violation(
                        "WARN-046",
                        "warning",
                        start + 1,
                        "This rule routes records across several pipelines "
                        "with per-pipeline content filters, but no pipeline "
                        "supplies the catch-all, so any record matching none "
                        "of them is dropped and a datamodel search returns "
                        "fewer rows than the raw dataset.",
                        "Add a final pipeline that matches the records the "
                        "others do not and gives them "
                        'xdm.event.original_event_type = "GOCORTEX_UNMODELLED" '
                        "(see references/record-classification.md).",
                    )
                )
                break
            out.append(
                _violation(
                    "WARN-046",
                    "warning",
                    start + 1,
                    "This filter narrows records by content beyond the "
                    "_raw_log != null guard, but the rule has no catch-all, "
                    "so a datamodel search returns fewer rows than the raw "
                    "dataset (the unmatched records are dropped).",
                    "Keep only filter _raw_log != null, classify per record, "
                    "and give unmatched records the catch-all "
                    'xdm.event.original_event_type = "GOCORTEX_UNMODELLED" '
                    "(see references/record-classification.md).",
                )
            )
    return out


# Anchor on the header LINE. `\s*` would also swallow the preceding
# newline(s), so a block with a blank line before it -- the normal way to
# format a multi-block rule -- would start on that blank line and its
# dataset name would parse as None. Horizontal whitespace only.
_MODEL_BLOCK_RE = re.compile(r"^[ \t]*\[MODEL:", re.MULTILINE)


def split_model_blocks(source: str) -> List[dict]:
    """Split a rule file into its ``[MODEL: ...]`` blocks.

    A pack routinely ships several blocks in one file, one per dataset.
    Every check reasons about a single rule -- its temps, its stages, its
    assignments -- so analysing the concatenation of several blocks is
    wrong in both directions: a temp unused in its own block looks used
    because a LATER block happens to define the same name, and a field
    assigned once per block looks assigned repeatedly.

    Returns ``[{dataset, line_offset, text}]``, one entry per block.
    """
    starts = [m.start() for m in _MODEL_BLOCK_RE.finditer(source)]
    if len(starts) <= 1:
        ds = _GC_RAW_HEADER_RE.match(source[starts[0]:].splitlines()[0]) if starts else None
        return [{
            "dataset": ds.group(1) if ds else None,
            "line_offset": 0,
            "text": source,
        }]
    blocks = []
    bounds = starts + [len(source)]
    for i, begin in enumerate(starts):
        text = source[begin:bounds[i + 1]]
        header = text.splitlines()[0] if text.splitlines() else ""
        m = _GC_RAW_HEADER_RE.match(header)
        blocks.append({
            "dataset": m.group(1) if m else None,
            "line_offset": source[:begin].count("\n"),
            "text": text,
        })
    return blocks


def lint(source: str) -> List[dict]:
    """Return the ordered list of violations for ``source``.

    A file holding several ``[MODEL: ...]`` blocks is linted block by
    block, because every check reasons about one rule. Findings carry the
    dataset they belong to and line numbers relative to the whole file.
    WARN-064 reads the whole file once, since the [INGEST:] header it
    judges sits outside every [MODEL:] block; its findings carry no
    dataset."""
    blocks = split_model_blocks(source)
    if len(blocks) <= 1:
        return sorted(_lint_block(source) + _check_warn064(source),
                      key=lambda v: (v["line"], v["rule_id"]))
    # The file's header comments sit before the first block, so a check
    # that reads the header (WARN-042's NOT MAPPED rows) is handed them.
    preamble = source[:source.find(blocks[0]["text"])].splitlines()
    texts = [blk["text"].splitlines() for blk in blocks]
    # A block's own header is the comment run immediately above its
    # [MODEL:] line, as the header template lays it out, and the splitter
    # leaves that run at the end of the PREVIOUS block. It is moved to the
    # block it heads, for every header reader at once (final review, F3):
    # blanked in the previous block, line numbers kept, and handed to its
    # own block beside the file's header.
    heads: List[List[str]] = [[] for _ in blocks]
    for i in range(len(blocks) - 1):
        start = _trailing_comment_run(texts[i])
        heads[i + 1] = texts[i][start:]
        texts[i] = texts[i][:start] + [""] * (len(texts[i]) - start)
    # A [RULE:] is callable from every block of its file, wherever it sits,
    # so each block is handed the [RULE:]s the other blocks define, and a
    # rule some block calls is judged where it is called (F12).
    parsed = [[_e37_parse(st) for _o, st in _e37_statements(blk["text"])]
              for blk in blocks]
    rules: List[List[str]] = []
    for blk, ps in zip(blocks, parsed):
        stmts = [st for _o, st in _e37_statements(blk["text"])]
        rules.append([_strip_comment_lines(st) for st, p in zip(stmts, ps) if p["rule"]])
    file_calls = frozenset(name for ps in parsed for p in ps for name in p["calls"])
    findings: List[dict] = []
    for i, blk in enumerate(blocks):
        others = [ln for j, rs in enumerate(rules) if j != i for st in rs
                  for ln in st.splitlines()]
        pre = list(preamble) + [""] + heads[i] + [""] + others
        text = "\n".join(texts[i]) + ("\n" if blk["text"].endswith("\n") else "")
        for v in _lint_block(text, blk["line_offset"], pre, file_calls):
            v = dict(v)
            v["line"] += blk["line_offset"]
            if blk["dataset"]:
                v["dataset"] = blk["dataset"]
            findings.append(v)
    findings += _check_warn064(source)
    return sorted(findings, key=lambda v: (v["line"], v["rule_id"]))


_COMMENT_LINE_RE = re.compile(r"^\s*//")


def _trailing_comment_run(lines: List[str]) -> int:
    """Where the comment run at the end of a block's lines begins: the
    comment lines, with any blank lines among or after them, that
    immediately precede the next block's [MODEL:] line. ``len(lines)``
    when the block ends in code."""
    end = len(lines)
    while end and not lines[end - 1].strip():
        end -= 1
    start = end
    while start and (_COMMENT_LINE_RE.match(lines[start - 1])
                     or not lines[start - 1].strip()):
        start -= 1
    while start < end and not lines[start].strip():
        start += 1
    return start if start < end else len(lines)


def _strip_comment_lines(text: str) -> str:
    """``text`` without its whole-line comments, so a [RULE:] handed to
    another block brings its code and none of its comments, which a
    header reader would otherwise read."""
    return "\n".join(ln for ln in text.splitlines() if not _COMMENT_LINE_RE.match(ln))


def _lint_block(source: str, line_offset: int = 0,
                preamble: Iterable[str] = (),
                file_calls: frozenset = frozenset()) -> List[dict]:
    """Run every check over exactly ONE model block.

    ``line_offset`` is the block's position in the file. Findings
    are renumbered by ``lint``; this is for checks that name a
    SECOND line inside their message, which no renumbering reaches.
    ``preamble`` is the header and the code the block reads from outside
    itself: the file's text before its first block, the comment run that
    heads the block, and the [RULE:]s the file's other blocks define.
    ``file_calls`` names every [RULE:] some block of the file calls."""
    code_lines = source.splitlines()
    stage_of, stage_start = _classify_stages(code_lines)
    joined, line_starts = _join_with_offsets(
        [_strip_line_comment(ln) for ln in code_lines]
    )

    df = _analyse_dataflow(code_lines)

    findings: List[dict] = []
    findings += _check_err009_010(code_lines)
    findings += _check_warn060(code_lines)
    findings += _check_err011(code_lines)
    findings += _check_err012(code_lines, stage_of)
    findings += _check_err013(code_lines)
    findings += _check_err014(code_lines, stage_of)
    findings += _check_err015(code_lines)
    findings += _check_err016(code_lines)
    findings += _check_err017(joined, code_lines, line_starts)
    findings += _check_err018(code_lines)
    findings += _check_err019(code_lines, df)
    findings += _check_err020(code_lines)
    findings += _check_err029(code_lines)
    findings += _check_err024(code_lines, stage_of, stage_start)
    findings += _check_err025(code_lines)
    findings += _check_err027(code_lines, stage_of, stage_start)
    findings += _check_err028(code_lines)
    findings += _check_warn014(code_lines)
    findings += _check_warn015(code_lines)
    findings += _check_warn017(code_lines)
    findings += _check_warn018(code_lines)
    findings += _check_warn035(code_lines, df)
    findings += _check_warn037(code_lines)
    findings += _check_warn038(code_lines)
    findings += _check_warn039(code_lines)
    findings += _check_warn040(code_lines)
    findings += _check_warn041(code_lines)
    findings += _check_warn061(code_lines)
    findings += _check_warn042(code_lines, preamble)
    findings += _check_warn059(code_lines)
    findings += _check_warn043(code_lines, preamble)
    findings += _check_warn044(code_lines)
    findings += _check_warn045(code_lines)
    findings += _check_warn046(code_lines)
    findings += _check_warn047(code_lines)
    findings += _check_warn065(code_lines)
    findings += _check_warn048(code_lines)
    findings += _check_warn049(code_lines)
    findings += _check_warn050(code_lines)
    findings += _check_warn051(code_lines)
    findings += _check_warn052(code_lines)
    findings += _check_warn054(code_lines)
    findings += _check_err031(code_lines)
    findings += _check_err032(code_lines)
    findings += _check_err033(code_lines)
    findings += _check_err034(code_lines)
    findings += _check_err035(code_lines, line_offset)
    findings += _check_err036(code_lines)
    findings += _check_info013(code_lines)
    findings += _check_err037(code_lines, preamble)
    findings += _check_warn063(code_lines, preamble, file_calls)
    findings += _check_warn057(code_lines)
    findings += _check_warn058(joined, line_starts, line_offset)

    findings.sort(key=lambda v: (v["line"], v["rule_id"]))
    findings += _cascade_hint(findings)
    findings.sort(key=lambda v: (v["line"], v["rule_id"]))
    return findings


def _format_text(violations: Iterable[dict]) -> str:
    parts = []
    for v in violations:
        parts.append(
            f"[{v['severity'].upper():>7}] line {v['line']:>4} "
            f"{v['rule_id']}: {v['message']}"
        )
        rec = v.get("recommendation")
        if rec:
            parts.append(f"           -> {rec}")
    return "\n".join(parts)


_CODE_ENTRY_RE = re.compile(r"^ {4}((?:ERR|WARN|INFO)-\d+)\s+(\S.*)$")
_CODE_CONT_RE = re.compile(r"^ {8,}(\S.*)$")
_CODE_SECTION_RE = re.compile(r"^(\S.*:)\s*$")


def code_table() -> List[dict]:
    """Parse the module docstring into [{section, code, description}].

    The docstring is the single registry of check codes: every check
    documents itself there, so nothing else needs to carry a second copy
    that can drift out of date. SKILL.md points at --list-codes rather
    than restating the list."""
    out: List[dict] = []
    section = ""
    for line in (__doc__ or "").splitlines():
        sec = _CODE_SECTION_RE.match(line)
        if sec and not _CODE_ENTRY_RE.match(line):
            section = sec.group(1).rstrip(":")
            continue
        entry = _CODE_ENTRY_RE.match(line)
        if entry:
            out.append(
                {
                    "section": section,
                    "code": entry.group(1),
                    "description": entry.group(2).strip(),
                }
            )
            continue
        cont = _CODE_CONT_RE.match(line)
        if cont and out:
            out[-1]["description"] += " " + cont.group(1).strip()
    return out


def _format_code_table(entries: List[dict]) -> str:
    lines: List[str] = []
    section = None
    for e in entries:
        if e["section"] != section:
            section = e["section"]
            lines.append(("" if not lines else "\n") + section + ":")
        lines.append(f"  {e['code']:<9} {e['description']}")
    lines.append(f"\n{len(entries)} checks.")
    return "\n".join(lines)


def bundle_version() -> str:
    """The version in SKILL.md's frontmatter, or "unknown".

    Reported on every run because an author cannot otherwise see which
    bundle they are linting against, and a pinned worktree silently keeps
    them on the version they started from. That is not hypothetical: a
    FortiGate rule was authored in full against 1.8.24's authentication
    guidance while 1.9.0 reversed it on main, and nothing in the authoring
    path said so. A stale version is indistinguishable from a current one
    until it is hand-copied into the provenance block, by which point the
    rule is written.
    """
    try:
        skill = Path(__file__).resolve().parent.parent / "SKILL.md"
        for line in skill.read_text(encoding="utf-8").splitlines()[:20]:
            if line.startswith("version:"):
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return "unknown"


def main(argv: List[str]) -> int:
    ap = argparse.ArgumentParser(
        description="Standalone syntactic linter for Cortex XSIAM XQL "
        "Data Model Rules. JSON on stdout."
    )
    ap.add_argument(
        "rule_file", nargs="?", help="path to a single .xql file"
    )
    ap.add_argument(
        "--format",
        choices=("json", "text"),
        default="json",
        help="output format (default: json)",
    )
    ap.add_argument(
        "--list-codes",
        action="store_true",
        help="list every check code with its description and exit",
    )
    ap.add_argument(
        "--version",
        action="store_true",
        help="print the bundle version and exit",
    )
    args = ap.parse_args(argv[1:])

    if args.version:
        sys.stdout.write(bundle_version() + "\n")
        return 0

    if args.list_codes:
        entries = code_table()
        if args.format == "json":
            sys.stdout.write(json.dumps(entries, indent=2) + "\n")
        else:
            sys.stdout.write(_format_code_table(entries) + "\n")
        return 0

    if args.rule_file is None:
        ap.error("rule_file is required unless --list-codes is given")

    path = Path(args.rule_file)
    if not path.is_file():
        sys.stderr.write(f"error: {path} not found or not a file\n")
        return 2
    try:
        source = path.read_text(encoding="utf-8")
    except OSError as exc:
        sys.stderr.write(f"error: cannot read {path}: {exc}\n")
        return 2

    findings = lint(source)

    # To STDERR, so it reaches the author without corrupting the JSON on
    # stdout that other tooling parses.
    sys.stderr.write(
        f"cortex-platform-xdm-author {bundle_version()} -- "
        f"check this matches the bundle you mean to be using\n"
    )

    if args.format == "json":
        sys.stdout.write(json.dumps(findings, indent=2) + "\n")
    else:
        if findings:
            sys.stdout.write(_format_text(findings) + "\n")
        else:
            sys.stdout.write("no violations\n")

    if any(v["severity"] == "error" for v in findings):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
