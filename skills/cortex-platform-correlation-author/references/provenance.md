<!--
SPDX-FileCopyrightText: GoCortexIO
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Saying where a rule came from, and keeping that honest

A correlation outlives the session that wrote it. These are the marks it carries so the next reader can tell what it rests on, and the sweeps that keep those marks true.

## The two sweeps that keep provenance honest

Provenance drifts because it is prose, and prose is not checked. These two greps are, and
both run across the whole repository in a second.

**Every correlation cites something.**

```bash
for f in Packs/*/CorrelationRules/*.yml; do
  grep -qiE "PROVENANCE|attack\.mitre\.org|https?://" "$f" || echo "NO REFERENCE: $f"
done
```

**Every correlation carrying a NUMBER says where the number came from.** This is the one
that finds real gaps: a threshold with no recorded derivation cannot be defended when
challenged and cannot be safely changed.

```bash
for f in Packs/*/CorrelationRules/*.yml; do
  q=$(sed -n '/^xql_query: |-/,/^[a-z_]*:/p' "$f" | grep -v '^\s*//')
  echo "$q" | grep -qE '(>=|<=|>|<)\s*[0-9]+' || continue
  grep -qiE "threshold|referenced|chosen|operating point" "$f" || echo "UNDOCUMENTED THRESHOLD: $f"
done
```

An audit of one pack repository found 17 correlations carrying a threshold and 10 of them
silent about it, which is how a number that measured as a SLOPE stayed in production
unnoticed.

**A plateau at ZERO is not a gap, it is an empty population.** The gap test looks for
neighbouring thresholds that return the same count, and a query returning nothing returns the
same nothing at every threshold, so an empty result set renders as an unbroken run of perfect
gaps. This is not a hypothetical: a breadth threshold run over a week printed a run of
consecutive GAP flags, and the population was zero because the feed was a backfill older than
the window. Assert a non-empty population BEFORE reading the shape, and widen the window until
the population is non-empty rather than reading the flags.

**A zero is never evidence on its own. Widen the window BEFORE concluding anything.** This has
now produced three wrong conclusions in one session: a breadth rule declared to have an empty
population, a shipped rule declared dead, and a key-creation rule declared unable to fire. All
three were fine, and all three were queried over seven days when the activity they detect is
monthly or the feed was a backfill. Make the first response to an unexpected zero a wider
timeframe, not a diagnosis.

**Check the timeframe before concluding a rule is broken.** The same measurement returned zero
twice for two different reasons that both looked like a wrong query: once because the API host
prefix was mistyped so the call landed on the sign-in page and returned HTML, and once because
the query was sent with no timeframe, so the query API applied its own default, a much shorter
window than the correlation uses. A shipped rule was very nearly reported as dead on the strength
of it. Run the query VERBATIM from the YAML, with a window at least as wide as the rule's
`search_window`, before believing a zero. And before declaring a shipped rule dead because it
raised no alert, read whether it RUNS: a rule failing every scheduled run raises nothing at any
window, and only its run history tells that apart from a quiet estate
(`references/run-history.md`).

**That default is also ROLLING, and so is any relative window, which poisons every DENOMINATOR
you quote from one**: one unchanged dataset counted one total and then roughly half of it
overnight, nothing ingested or deleted between. Ratios survive, because both sides shared the
window; the absolute figures you print as a denominator beside every count do not. A `relativeTime` fixes the
window's WIDTH and not its drift, because it is measured back from the moment the query runs. A
count you intend to QUOTE or compare across sessions needs a CLOSED window, `{"from": <epoch ms>,
"to": <epoch ms>}`, ending far enough in the past that ingest lag cannot still add to it; print
that window beside the count. A query helper that refuses a call with no window is the control
for this.

**State the population size next to the number.** A threshold sitting in a clean plateau across
a population of two is not a finding, it is a coincidence with good manners. Both facts belong
beside the measurement -- where the number sits, and how much data that judgement rests on -- and
neither belongs in a rule that may be published.

**When a threshold sits on a slope in data you already have, the rule still says what it is.**
Removing a shipped detection is not automatically better than keeping a number that cannot be
defended, but leaving the reader to assume the number was earned is worse than both. In the rule,
write it as CHOSEN, with the property it is set on and what an operator should tune it against;
the slope itself goes beside the measurement, outside the pack. Then look for a discriminator
that needs no threshold at all.

## ALWAYS record where the rule came from, inside the rule

A correlation outlives the conversation that produced it. Six months on, whoever asks "why
does this fire" or "can we raise this number" has the query and nothing else, and a rule
whose origin cannot be traced is a rule nobody can defend or safely change.

Put a PROVENANCE block at the top of the `xql_query`, so it travels with the logic:

```
  // PROVENANCE
  //   Pattern: <the shape being detected, in one line>
  //   Basis:   <the campaign or advisory this came from, or ORIGINAL>
  //   Source:  <publisher> <url>
  //   ATT&CK:  <Txxxx> https://attack.mitre.org/techniques/Txxxx/
  //   Corroboration: <where else this shape is carried, if anywhere>
  //   Threshold: <REFERENCED | CHOSEN | none>, <what it is set on, and why a value there separates the behaviour>
  //   Alert fields: <the column each grouping artifact is mapped to, or why it is left unmapped>
```

Add `//   Shape: POSTURE` where a rule over a snapshot reports a standing condition on purpose
(`references/archetypes.md`); it is what clears `INFO-CORR-STANDING-CONDITION`.

The threshold line matters most. It is the first thing challenged and the first thing forgotten.
It says which kind of number this is and what it is set on -- "CHOSEN, distinct accounts failed
per source inside the window, set where a single mistyped password cannot reach it" -- and nothing
about what any measurement returned. A REFERENCED number cites its source. A number chosen after
measuring your own data is CHOSEN in the rule, and the measurement record -- the distribution,
its gap or slope, the population, the period -- lives outside the pack, in the pack repository's
own private notes. MEASURED is not a shipped class: the label carried a figure-free account of
the distribution beside it, which is the corpus reasoning the last section of this page forbids,
and a release gate refuses `Threshold: MEASURED` in shipped content.

Where the idea came from a consultation rather than a public advisory, say so and name what
it rested on. Where it came from your own analysis, say THAT, as `Basis: ORIGINAL` and nothing
about the data behind it, because it tells the next reader the rule has no external
corroboration and should be weighed accordingly.

## Corroborated and observed are different claims

Provenance must say which one it has. They are routinely conflated because both feel like
support:

- **CORROBORATED**: other people ship a rule for this shape. It says the shape is recognised.
- **OBSERVED**: this has actually happened and was written up. It says the shape is real.

Only the second is evidence. A rule can be heavily corroborated by external rule sets and have
no incident behind it at all, which is worth knowing before defending it as proven.

**A refinement never inherits its base's corroboration.** A shipped rule here claimed support
for its whole shape when only the base was supported: repeated authentication failure is well
corroborated, but the refinement of counting distinct DEVICES rather than attempts was our own
and is evidenced nowhere. Splitting the two in the comment costs one sentence and stops the rule
claiming more than it has.

### Say plainly that a rule has NO corroboration. The gate is on the claim, not on the word.

The provenance check in `scripts/lint_correlation.py`, which a release gate may import,
asks a rule that CLAIMS external corroboration to carry a link to it. Its first version matched the substring and could not tell an assertion from a denial, so it
flagged a rule for the sentence in which it disclaims the support it was being accused of
claiming: "Basis: ORIGINAL ... named rather than given a loose technique citation implying
corroboration it does not have."

**The finding was one rule. The damage was the incentive.** An author who wrote "Basis: ORIGINAL,
no external corroboration" failed the gate and an author who wrote nothing about corroboration at
all passed it, so a check written to make this axis explicit rewarded staying silent on it. That
did not stay hypothetical: the shipped rule above had "implying corroboration it does not have"
reworded to "implying external support it does not have" to clear the release, which is a
detection gate successfully teaching an author to write vaguer provenance.

The check now reads a provenance block clause by clause and treats a clause carrying a denial as
a denial. Two things follow for anyone writing one:

- **"No corroboration" is a compliant answer and the right one when it is true.** Deleting the
  sentence that says so is not compliance, it is the failure the law exists to prevent.
- A denial only covers the clause it is in. "Corroborated by external rule sets, but no incident
  sits behind it" still asserts corroboration in its first clause and still owes a link, which is
  correct: those are two claims and only one of them has been disclaimed.

**The general form is worth more than the fix.** A gate on a CLAIM must not punish the denial of
that claim, or it selects for authors who say less. When adding a check to a gate, write the
fixture for the honest disclaimer before the fixture for the violation.

## Attribution is mandatory

Every correlation that rests on third-party work MUST carry the references that justified it.
Detections are security claims, and a claim a reviewer cannot trace back to a source is an
assertion. Attribution also makes the rule maintainable: when a technique write-up is superseded,
whoever revisits the rule can see what it was built on.

- **Where:** a comment block at the TOP of the `xql_query`, above the `datamodel` line, using
  `//` comments. The XQL is the artefact an analyst reads when tuning the rule, and a comment
  block survives editing far better than a sentence at the end of a long description. The
  correlation `description` field stays a single clean sentence about what the rule detects.
- **How many:** at most THREE. Pick the ones that actually drove the design, not a bibliography.
  A rule needing more than three sources is usually two rules.
- **What counts:** the vendor's own documentation for the mechanism being detected, the technique
  catalogue entry (MITRE ATT&CK technique page), an incident write-up or an established
  community catalogue (OWASP and similar). Prefer stable, canonical URLs over blog posts that
  rot.
- **When to omit:** a rule derived purely from the tenant's own data and the vendor API needs no
  third-party citation. Do not manufacture one to satisfy the format.
- **Verify every URL before it ships.** Do not write a URL from memory. Fetch it, or check it
  returns 200, and never invent a plausible-looking documentation path. A fabricated citation is
  worse than none, because it looks authoritative and sends the next reader nowhere.

Format, verbatim:

```
xql_query: |-
  // References
  //   https://attack.mitre.org/techniques/T1584/
  //   https://developers.cloudflare.com/workers/configuration/secrets/
  datamodel dataset = ...
```

## Keep the comment SHORT, and never reason from the corpus in it

Requiring provenance is not licence to write an essay. An audit of one pack repository found
rules carrying 39 comment lines above a 9-line query, and 37 above a 7-line query. The comment had
become the artefact and the rule an afterthought.

A PROVENANCE block is a fixed set of LABELLED FIELDS, not prose. Pattern, Source, ATT&CK, Basis,
Threshold, and at most one Note or Limit where the query does something genuinely non-obvious.
One line each, wrapping only where a URL forces it. If a point needs a paragraph, it belongs in
the pack's own file of deferred work, `FUTURE_PLANS.md` on these pages (any backlog the pack
keeps serves), not above the query and not in a release note, which ships with the pack.

**Count the FIELDS, not the lines, and never count a citation.** This rule used to name a
comment-to-query ratio of roughly 0.5, and that number did more harm than the essays it was
written against. A ratio can always be satisfied by deleting whatever is longest, and on a short
query the longest thing is always the URLs, so the target quietly ate the citations and the result
looked tidier for it. Worse, the arithmetic does not work: the block prescribed above is eight
labelled lines, two of them URL-bearing, so on a five-line query the minimum COMPLIANT block is
already a ratio of 1.6. **Any author following both rules on a short query had to break one**, and
the one that gives way is always the one measured by length.

So: seven or eight labelled fields is right at any length, and a block of two fields and nine lines
of prose is wrong at any ratio. The failure this section exists to prevent was 39 lines of PROSE,
which a field count catches and a line count catches only by accident.

**Where brevity and the required provenance conflict, provenance wins.** Never drop a source link, an ATT&CK id or the
threshold basis to make a block shorter. If the citations make the comment longer than the query,
the comment is correct and the query is simply short.

**And never reason from the observed corpus, even with the numbers removed.** Stripping the
figures out of a measurement does not make it publishable, it just launders it. All of these
are the same violation:

| Do not ship | Ship instead |
| --- | --- |
| "every source that failed at all failed heavily, so the rule keys on breadth" | "keys on breadth rather than attempt count" |
| "the failure count per source did not separate anything" | (delete: it describes the corpus, not the rule) |
| "observed on the live estate across a large share of the devices" | "a standing configuration state, not an event" |
| "Threshold: MEASURED. The distribution has a gap and no source sits between one and several" | "Threshold: CHOSEN, distinct accounts per source inside the window" |

The test is whether a sentence would still be true and useful if the pack were installed by
someone who has never seen the data it was built from. "Keys on breadth rather than attempt
count" survives that. "The failure count did not separate anything" does not, because it is a
report on somebody else's estate.
