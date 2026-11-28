<!--
SPDX-FileCopyrightText: GoCortexIO
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Numbers in a correlation, and where they come from

Whether the rule needs a number at all, what makes one defensible, and the window that bounds every other figure in the rule.

## Ask whether the rule needs a number BEFORE asking what the number should be

This is the first question, and it is easy to skip because measuring feels like the rigorous
thing to do. It is not rigorous if the axis is wrong. A measured threshold on the wrong axis is
still the wrong rule, and the measurement will look perfectly sound while producing it.

The case that established this: an SNMP rule asked how many devices one source had probed, and
the distribution came back a smooth decay with no break anywhere. The correct reading was not
"pick a better number". It was that **devices probed per source is a genuinely continuous
quantity** on which monitoring systems, discovery scans and an attacker all sit somewhere, so no
value on that axis separates them. The measurement was sound and its result was that the axis
was wrong.

The fix is a CATEGORICAL discriminator that replaces counting altogether. Advisory guidance made
the same move in four separate places, and the pattern is always the same shape:

| Counting question, unusable | Categorical question, threshold-free |
| --- | --- |
| how many devices did this source probe | is this source the monitoring platform |
| how many roles did this principal assume | has this principal ever assumed this role |
| how many keys were created | did one principal create a credential FOR ANOTHER |
| how many injection attempts | did the injection reach STORED context |
| how many failures preceded the success | did the success come from a source with no history |

Each replaces a number with a yes or no, and each is stronger than any threshold on the same
data. Where such a discriminator exists, use it. Where none exists, then measure.

Note the honest cost: several of these need something the feed may not carry, such as an
inventory of polling platforms, or a record of who created a credential. That is a real
prerequisite rather than a refinement, and when it is missing it belongs in the pack's own file of
deferred work, `FUTURE_PLANS.md` on these pages (any backlog the pack keeps serves).

### Establish the `search_window` CEILING before designing any of them

Look at the last two rows above. "Has this principal EVER assumed this role" and "a source with NO
history" are claims about all of time, and a correlation cannot make them: it sees one
`search_window` and nothing before it.

**The ceiling is 168 hours, as observed on the pack-building session's tenant**: a
`search_window` of 168 hours installs, and 192 hours was refused at install with the opaque
101704; nothing between them has been tried, so treat a week as the ceiling and confirm anything
near it on your own tenant. A release gate refuses a window above 168 hours. Most rules
sit at 24 hours or less, and a window beyond a day should be argued: it collides with the
suppression ceiling (`references/suppression.md`, "Above a day, the mute is not the lever"). A
question about longer than a week cannot be asked of a correlation at all.

This is not bookkeeping, and it is not a number to fix up at the end. It silently **changes what the
rule claims**: "an address never seen before" becomes "an address not seen in the window" -- the
past day, at the usual window -- which a scanner rotating on a 48-hour cycle satisfies every
single time. The rule still fires, still looks
correct, and is a materially weaker detection than the one that was designed. A window discovered
after the query is written gets accepted as a detail; the same fact known first sends you to a
different discriminator, or to a real baseline held outside the correlation.

So: establish the ceiling FIRST, then pick the discriminator that survives it. If the detection
genuinely needs "ever", say so in the rule comment and record what it actually measures, so nobody
reads the stronger claim off the alert name.

**A count threshold is a count over the search window, not per run.** Overlap does not inflate
one run's count; each run counts what its own window holds. So calibrate a threshold over spans of
`search_window` length, and expect the same finding to be raised again by later runs whose window
still holds it, which suppression governs (`INFO-CORR-REALERT`).

### The schedule and the window: the owner's rule

The owner's rule, 2026-11-05: a scheduled correlation runs EVERY 10 MINUTES, on an explicit minute
list staggered per rule (`3,13,23,33,43,53 * * * *`, the next rule on another minute), because a
30-minute or hourly cron delays every alert by up to a run, and a long window re-scans history on
every run for nothing. The window is the detection's OWN span -- 1 hour for a single-event rule,
otherwise the span the sequence needs, such as 2 hours from a block to its retry -- PLUS the
ingest lag measured for the dataset ("Measure the ingest lag", below), so that a late arrival still
falls inside it; never history the detection does not need. Argue the span in the rule's comment.
Write windows in `hours`: `minutes` parses in this bundle's linter, but no installed rule is
recorded as using it, so it is untried on install. A rule that must look further back -- a "second
X" seen days apart -- takes the span its definition needs and no more, under the ceiling above. A
counting rule's suppression duration then equals that window, by the owner's ruling of 2026-11-06
(`references/suppression.md`, "Duration follows the key's specificity").

### Measure the ingest lag

The owner's rule above adds the ingest lag to the detection's span, and the card's inequality takes
it too: on a scheduled rule, `search_window` must exceed the cron period plus the worst-case ingest
lag, or boundary events are missed permanently.

Worst-case ingest lag is MEASURED, not estimated: the p99 of `timestamp_diff(_insert_time, _time,
"SECOND")`. Estimating it is how the inequality gets satisfied on paper and violated on the tenant.
This query computes it (OBSERVED: the owner ran it on a tenant on 2026-11-19, and it returned one
row):

```
config timeframe = 7d
| dataset = <x>_raw
| filter _time != _insert_time
| alter lag_s = timestamp_diff(_insert_time, _time, "SECOND")
| comp count() as n, approx_quantiles(lag_s, 100) as q, max(lag_s) as max_s
| alter p50 = arrayindex(q, 50), p99 = arrayindex(q, 99)
| fields n, p50, p99, max_s
```

`p99` is the worst-case lag the inequality takes, and the lag the owner's rule adds to the span;
`max_s` is read beside it, never in its place.

XQL has no `percentile()`: the vendor's XQL function reference lists `approx_quantiles` among the
approximate aggregates `comp` takes, and no `percentile`. The pack-building session also reported
a query calling it failing with a generic error (2026-11-19), which agrees but would not show it
alone: a generic error does not show that a function is unknown. The vendor documents
`approx_quantiles(<field>, <number>)` as returning `<number>` + 1 approximate boundaries, the first
the approximate minimum and the last the approximate maximum, and `arrayindex` as 0-based, so with
100 the element at index 99 is the approximate p99 and the one at index 50 the approximate median.
`max()` is an exact aggregate in the same documentation, so `max_s` is the true maximum over the
period measured.

**Filter it to `_time != _insert_time` first, and exclude the first backfill.** Records predating
the parsing rule carry both stamps equal BY CONSTRUCTION, so leaving them in reported a fraction of
a second on a feed whose real p99 was minutes; a backfill run the other way quoted tens of minutes.
The recipe's filter does the first. Its first line does the second when it names a period after
the backfill, `config timeframe between "<from>" and "<to>"` (each written `YYYY-MM-DD HH:MM:SS
+0000`), a form the pack-building session
OBSERVED overriding the query API's own window (2026-11-05). A contaminated population here is
worse than a missing number, because it returns a REASSURING one.

**On a snapshot feed, measure the FIRST arrival, not every row.** Where `_time` is the vendor's
own timestamp on an object the collector re-sends every run, each re-send carries the same `_time`
with a later `_insert_time`, so the p99 above measures how long objects stay OPEN, in days, and
asks for a window over the ceiling above. This third contamination inflates rather than reassures.
Take the first landing per object and timestamp, `comp min(_insert_time) as first_in by <object
id>, _time | alter lag_s = timestamp_diff(first_in, _time, "SECOND")`, and budget its worst case.
That lag runs from the vendor's timestamp, so it includes the vendor's own publishing delay and up
to one poll interval, which the poll-to-ingest delay alone understates. **The query is UNRUN**:
that XQL accepts `_time` as a `comp ... by` key is unconfirmed, so run it and read one row per
object and timestamp back before budgeting from it. Observed by the pack-building session: a
finding whose first snapshot landed about an hour after its own timestamp was missed by a 1-hour
window on a 10-minute schedule, and caught by 2 hours.

A tail whose late records all ARRIVED within a few minutes of one another is a backlog delivered
at once, after an outage or from a redeploy's re-read, not lag, so measure a period without it, as
with the first backfill: on one tenant reading (OBSERVED, 2026-11-19), such a burst put the p99 at hours where
the transport lag was seconds.

## A threshold is only measured if the data has a GAP. Otherwise it is invented.

Run the candidate threshold across a range and look at the SHAPE of the alert count, not at
whether one value gives a tolerable rate. Any threshold gives a tolerable rate if you push it
high enough; that is not the same as being right.

**A measured threshold sits in a gap**, and the giveaway is that neighbouring values produce the
IDENTICAL result:

```
devices >= 3    7 alerts
devices >= 4    6 alerts
devices >= 5    6 alerts      <- 4, 5 and 6 are the same rule
devices >= 6    6 alerts
devices >= 8    4 alerts
```

The underlying per-account spread behind that table, invented here but arithmetically consistent
with it, is 31, 24, 15, 9, 7, 7 then 3, 2, 2, 1. There is a real break between 7 and 3, so anything
in that gap describes the same population and the exact number is not load-bearing. That rule
ships. Read the SHAPE; the values are an illustration and never a measurement to reproduce.

**An invented threshold sits on a slope**, where every value changes the answer:

```
changes >= 4    1.9 alerts/day
changes >= 5    1.4 alerts/day
changes >= 6    1.0 alerts/day
changes >= 8    0.2 alerts/day
```

The distribution decayed smoothly from 9 with no gap anywhere. Picking 6 over 5 here is choosing
an alert rate you find comfortable and calling it a detection. That rule does NOT ship, however
good the underlying idea is, because the number cannot be defended to the person woken by it and
will not survive contact with a different estate.

**When the shape says no, the answer is not a different number.** It is a different
discriminator, or the rule is deferred with its measurements written down. Reach for a
discriminator that needs no threshold at all: set membership, a diff against normal, a value that
should be unique. A rule keyed on "this device now has two backup destinations where every device
has one" has no number in it and cannot drift.

Record a deferred rule in the pack's deferred-work file, `FUTURE_PLANS.md`, with the distribution
that killed it and what would unblock it, so the next person starts from the measurement instead
of re-deriving it and reaching the same dead end.

**A feed that gains new kinds of event re-opens every number measured on the old stream.** When a
feed starts carrying kinds it did not -- a new event-action column, say -- every correlation written
for the old single-kind stream needs an explicit guard on the kind it means, and its thresholds
must be measured again on real rows of the new stream before release: a count calibrated on one
kind now counts the others too. REASONED: the feed that raised it is paused, so there is no tenant
reading yet.

**A count after a `join` counts PAIRS.** An XQL `join` is many-to-many: 3 left rows joined to 4
right rows on one key returned 12 (OBSERVED by the pack-building session through the query API,
2026-11-06, not inside a correlation). So a count threshold over a joined row can fire on the
fan-out alone (REASONED): count per key before the join, or `count_distinct()` the entity after it,
never `count()` across it.

## A change to the `by` list ahead of a count threshold is proved by replaying BOTH queries

Adding a key can only split groups, and removing one can only merge them
(`references/suppression.md`, "Add the field to the EXISTING `by` list"). Where a filter on a count
follows the comp, the question is not whether the grouping changes. It is WHICH groups cross the
threshold before the change and after it. Answer it read-only, and write nothing to the tenant:

1. Take the old and the new query from the rule's own text, comment lines stripped, never rebuilt
   from extracted filters.
2. Emulate the rule's window. Add `| bin _time span = <the rule's search_window>` before the comp,
   written as a span such as `1h`, and add `_time` to BOTH `by` lists. This puts into practice
   "calibrate a threshold over spans of `search_window` length", above. Bins TUMBLE and the
   scheduler SLIDES: each run covers its own window, one cron period after the last. A burst that
   straddles a bin edge therefore crosses in a real run and not in the replay. The replay is a
   lower bound, and both queries share the bias, so COMPARE the two numbers and never quote either
   one as an alert volume. Alert volume is counted by suppression tuple, by the caller on
   the tenant.
3. Run both over ONE closed window (`references/provenance.md`), and report the groups crossing
   before, the groups crossing after, and WHICH groups they are. The same set on both sides means
   no regression on the data you have.
4. The data you have proves only the population it holds. If the key that changed is one the ACTOR
   controls (a source address, a user agent, a client), the burst that varies it may simply not be
   in the window yet. In that case, substitute a synthetic column into both queries. Build it in an
   `alter` of its own, assigning one of two RFC 5737 documentation addresses by the parity of a
   stable per-record id, and give it a NEW name. Put that name where each query read the real
   field. Do not `alter` into the `xdm.*` path itself (`references/editor-rules.md`). Re-run both.
   A grouping that loses groups only under the synthetic burst is evadable by the actor, and the
   data alone would never have shown it. Those addresses serve query-side counting only: they
   cannot test CASE grouping, which ignored an RFC 5737 address on a lab probe
   (`references/alert-field-mapping.md`, "What a one-rule probe showed about the IP artifact").
5. Keep the counts in the pack repository's private notes, never in the rule
   (`references/provenance.md`).

The case that established this removed the source address from an aggregate's `by` list ahead of
a distinct-count threshold. Real data crossed the same groups before and after. Under a
two-address synthetic burst, the old grouping lost most of its groups below the threshold and the
new grouping lost none. A constancy test under the rule's own filter chain
(`references/suppression.md`) would have passed on the real data and said nothing about the burst.

## State the basis of every number

Applies regardless of which authoritative sources are eventually adopted, and it is the cheapest
honesty available. In a rule, every threshold, severity and window is one of three things:

- **REFERENCED**, taken from a named external source. Cite it.
- **CHOSEN**, the author's operating point. Say the property it is set on and why a value there
  separates the behaviour, so the next reader can weigh it and tune it.
- **none**, where the rule has no number.

A number chosen after measuring your own data is still CHOSEN in the rule. The measurement --
what was measured, the distribution it returned, its gap or slope and the population behind it --
is a record kept OUTSIDE the pack, in the pack repository's own private notes, because a rule may
be published and a sentence describing someone's data is a report on their estate, with or
without its figures (`references/provenance.md`). A release gate refuses
`Threshold: MEASURED` in shipped content for that reason.

All three are legitimate. Leaving it unstated is not, because it makes an assertion
indistinguishable from a measurement to everyone who reads the rule later. A shipped rule carrying
a bare `>= 5` tells a reviewer nothing about whether that number was earned.

## Case cannot discriminate, and cannot be tested

XQL is case-insensitive everywhere. `cortex-platform-xdm-author` owns the language fact, the
`[A-Z]`-folds trap and the rule that a capture is anchored by STRUCTURE rather than by case;
read the xdm-author bundle's XQL language reference for those. The consequence for a correlation is:

- `filter x = "SomeValue"` folds case, so a filter literal can never discriminate on case and
  `t6e_tvp` equals `T6E_TVP`. A detection that means to separate two values differing only in
  case cannot be written as a filter at all.
- `uppercase(x) = x` is always true, so a rule cannot test for case either. Auditing a field for
  case means pulling the distinct values out and testing them outside the query.

That second point is why reading the distinct values of a field is a step and not a formality: it
is the only place the case question can be answered at all.
