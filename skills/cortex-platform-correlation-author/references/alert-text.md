<!--
SPDX-FileCopyrightText: GoCortexIO
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Alert text: what a `$field` renders as

`alert_name` and `alert_description` replace `$<column>` with the value that column holds in the
row the rule emits. The name is what every queue shows, so it is the one line an analyst reads
first, and a rule can run, fire and install cleanly while every alert it raises is named
"INVALID_VALUE". Nothing in the platform documentation this bundle holds describes the rendering;
what is below was seen on a tenant by the pack-building session, or is labelled as argued.

## What a value renders as

| The column holds | In `alert_name` | In `alert_description` |
| --- | --- | --- |
| a number or a string | the value (OBSERVED) | the value (OBSERVED) |
| an array, as `values()` returns it | `INVALID_VALUE` (OBSERVED) | a bracketed, quoted list: `['a', 'b']` (OBSERVED) |
| null | the word `NULL` (OBSERVED) | the word `NULL` (OBSERVED) |
| an empty array | not observed | not observed |

An array in the name is refused (`ERR-CORR-ARRAY-IN-NAME`); one in the description warns
(`WARN-CORR-ARRAY-IN-DESCRIPTION`), because a bracketed list is legible, just not good text. The
check reads the KIND of each substituted column at the end of the query: `values()`, `split()`,
`regextract()`, `arraycreate()`, `arraydistinct()`, an array-typed `xdm.*` field, and an `if()` or
`coalesce()` with an array branch all make one. A function that passes one value through --
`first()`, `last()`, `min()`, `max()`, `to_string()`, `lowercase()`, `uppercase()`, `trim()` --
keeps a scalar a scalar; what any of them returns over an ARRAY is not documented, so there its
kind is unknown and the check abstains rather than guess. Which `xdm.*` fields are arrays is
cortex-platform-xdm-author's schema; the linter carries a mirror of the array paths. A function
the linter does not know has an unknown kind too, and an unknown kind is never refused, so a
clean result is not a proof. To join an array, use `arraystring()`, below.

## The column must exist when the text is rendered

Every `$name` must be a column of the FINAL row: after every `comp`, `alter` and projection. A
`comp` keeps only its `by` keys and `as` aliases, so a field an aggregate consumed is gone, and a
column an `alter` creates after the `comp` is there. A name the rule vouches for -- an `xdm.*`
path, or a name the query reads or assigns -- that the final row lacks is refused
(`ERR-CORR-TEMPLATE-UNRESOLVED`). Any other `$WORD` may be literal text, a shell variable quoted
in a description, so it warns instead, and so does a missing name in `investigation_query_link`,
whose substitution of a missing column nobody has seen (`WARN-CORR-TEMPLATE-UNRESOLVED`).

System fields, the names beginning `_`, follow the documentation ("Expected results when querying
fields"). A raw `dataset = ...` query returns every system field whether or not it names one, so
on its row, until a `comp`, no `$_name` is refused. A `datamodel` query adds `_time` alone. A
`comp` drops every system field, `_time` included, so after one a `$_name` must be a `by` key or
an alias like any other column.

The whole dotted path is the name: `$xdm.source.ipv4` substitutes that column, after a `comp` as
well as without one.

**When one column's name begins with another's.** Two observations, both the pack-building
session's, both in `alert_description`, and they point different ways:

- dotted paths: with `xdm.event.operation` and `xdm.event.operation_sub_type` both in the row,
  the shorter earlier, `$xdm.event.operation_sub_type` rendered as the shorter column's value
  followed by the literal text `_sub_type` (OBSERVED once);
- plain names: with `<name>` and `<name>_display` both in the row, the shorter earlier,
  `$<name>_display` rendered the longer column's full value (OBSERVED).

Row order does not tell them apart, since the shorter column was earlier both times. Which rule
decides in general is not established, and neither shape has been seen in `alert_name`. The
linter warns on the shape seen captured and nothing wider (`WARN-CORR-TEMPLATE-PREFIX`): a dotted
name the row holds while a shorter dotted column, also in the row, is a prefix of it ending at a
`.` or a `_`. Its fix is a plain copy, `| alter operation_channel = xdm.event.operation_sub_type`,
added to the final `| fields` and substituted. A display copy may take a suffix, `<name>_text`
beside `<name>`; the `text_<name>` names on these pages are a convention, not a requirement.

## Join an array before it reaches the name

A display column under a NEW name, in its own `alter` stage after the last `comp`, added to the
final `| fields`, and substituted in place of the array:

```
| comp values(xdm.source.application.name) as tools, ... by <group>
| alter tool_list = arraystring(tools, ", ")
| fields <group>, tools, tool_list, ...
```

and `alert_name: ... from $tool_list`. Three things about that shape are deliberate:

- **A new name, never the array's own.** `tools = arraystring(tools, ", ")` reads the column it
  assigns, which the correlation editor marked once (`references/editor-rules.md`), and it throws
  away the array an analyst or a playbook decides on. Keep `tools` emitted as the evidence; the
  display text is DERIVED from the field, never instead of it.
- **Its own stage.** A target reading a sibling the same `alter` introduces is refused
  (`ERR-CORR-SAME-STAGE-READ`): a value derived from another derived value gets a stage of its own.
- **Numbers first become strings.** `arraystring()` on an array of integers (ports, counts) fails
  the editor's type check with "Expected string but received number" (OBSERVED). Convert it in a
  stage of its own first: `| alter port_strings = arraymap(ports, to_string("@element"))`, then
  join `port_strings`.

## Any field can be null, and NULL is what the text then says

A field the model left empty on a row renders as `NULL` there, alone or beside another field.
That is OBSERVED for a single field: an actor field that is empty when an API token or the
platform itself made the change rendered as NULL in the alert name. Nothing static can say which
fields will be empty, because every XDM field is optional, so no lint here claims a field is
never null.

Where a `NULL` would mislead, give the text explicit words in a display column:

```
| alter text_actor = coalesce(to_string(xdm.source.user.username), "an API token or the platform")
```

`to_string()` on the field keeps both arguments one type, the shape the editor accepted for the
address pair below; mixing types is what it marked.

**Text that must render on every issue** -- a closing sentence a playbook matches on, say -- is
built in its OWN `alter` stage from parts built in an EARLIER one, and tests for presence with one
`coalesce(a, b, c) != null`, never a compound null test over the parts (OBSERVED in the engine by
the pack-building session). A rule built that way, with `trim()` and `concat()` inside `alter`,
installed and was validated live on MicrosoftGraphSecurityAlerts 1.0.28. The editor has accepted
`concat()` inside an `alter`; whether it accepts `trim()` has not been seen
(`references/editor-rules.md`, "What the editor accepts" and "Not settled"). The
compound null guard is a modelling-rule idiom cortex-platform-xdm-author refuses there; no lint
here checks it.

**One aggregate call, one record, only for a field set on every record.** `earliest(x)` returns
the earliest NON-NULL `x` (OBSERVED by the pack-building session), so a description built from
two `earliest()` calls in one `comp` can quote two different records where either field is null
on some of them; that `latest()` does the same is REASONED and untested
(`references/suppression.md`, "A key that cannot match twice").

## Two alternatives get ONE display column

A source that sends an IPv4 or an IPv6 address, never both, fills one of `xdm.source.ipv4` and
`xdm.source.ipv6` and leaves the other empty. Substituting either renders `NULL` on every alert
from the other family, and substituting both prints `NULL` beside the address. Give the text one
column, built from text, that ignores empty strings:

```
| alter source_ip = coalesce(if(to_string(xdm.source.ipv4) != "", to_string(xdm.source.ipv4), null),
                             if(to_string(xdm.source.ipv6) != "", to_string(xdm.source.ipv6), null))
```

That is the RECOMMENDED form wherever a model may pad an address field, which is any model this
bundle has not read. It installed and pre-flighted cleanly for the pack-building session, and the
correlation editor accepted this exact form when the owner pasted rules carrying it (OBSERVED,
2026-11-05, `references/editor-rules.md`); until then its editor status was not reported. The
reason for the guard:
`coalesce` stops at the first value that is not null, and an empty string is not null. The
network story that cortex-platform-xdm-author prescribes pads an address the source did not send
with `""`, its type-correct empty value, and some of the pack-building session's models pad the
IPv6 fields that way. Where that pad survives storage, the unguarded form returns `""` instead of
the other family's address when the first argument is the padded one, and `""` instead of null
when neither family is present, so a list built from it holds a blank address and a count counts
one. Whether `""` survives storage in an IPv6-typed field is unmeasured (the padded datasets were
empty on the session's tenant), and the guard costs nothing if it does not.

The unguarded form stays on record as the one the editor accepted:

```
| alter source_ip = coalesce(to_string(xdm.source.ipv4), to_string(xdm.source.ipv6))
```

It opened in the editor without a marker (OBSERVED), and it is enough where the dataset's
modelling rule never writes `""` to either field. The bare `coalesce(xdm.source.ipv4,
xdm.source.ipv6)` was marked "is not a valid value": wrap each argument in `to_string()` in
either form. The linter warns when the text substitutes ANY member of a pair the rule itself
declares as alternatives -- the IPv4 and IPv6 siblings of one path named in a `!= null or`
filter, or both substituted (`WARN-CORR-NULL-ALTERNATIVE`) -- and its fix offers the guarded
form. A column built either way carries both families, so it satisfies that warning, the
both-families key and group checks, and a list or count pointed at it
(`references/alert-field-mapping.md`, "Both address families").

## State the value; never point the reader at a field

The description says what the alert found. A sentence that names a column and states a
condition on it makes the reader open the alert's fields to learn the one fact the sentence is
about. The pack-building session shipped exactly that, "Where account_signed_in is true, treat it
as taken over", and replaced it with a text column built in its own `alter` stage and
substituted in the sentence. The code below illustrates that shape; it is not the session's
code, and its column name and strings are invented:

```
| alter text_outcome = if(account_signed_in = true,
                          "an account signed in from this address afterwards",
                          "no account signed in from this address")
```

with `alert_description: ... $text_outcome ...`, and `text_outcome` added to the final
`| fields`. Keep `account_signed_in` emitted: it is the field a playbook branches on, and the text
is derived from it, never instead of it. The new column gets its own stage because a target
reading a sibling the same `alter` introduces is refused (`ERR-CORR-SAME-STAGE-READ`).

The linter warns on the shape it has seen (`WARN-CORR-TEXT-POINTS-AT-FIELD`): a column the query
itself makes, named with an underscore and not substituted, followed by `is`, `are`, `was`,
`equals` or `=` and no substitution. It is narrow on purpose, so that an English word that happens
to name a column never matches: over the pack repository's history it found the shape in the
release that shipped it and nowhere else. It does not report a sentence that sends the reader to a
list for the detail ("their ids are listed in the record_ids field"); where the value fits in the
text, state it there as well.

## Finding the ones that got through

After a release, the tenant's own alerts are the canary: an alert whose name reads INVALID_VALUE
or NULL is the defect, rendered. The read, and the wider verification recipe, are in
`references/editor-rules.md`. Before a release, run each rule's own query over a week of real data
and look at every `$field` its text substitutes, on real rows, for a list or an empty value: that
found a class of NULL no static scan could.

## Not established

Do not rely on any of these until they have been seen:

- how a timestamp renders, and how an empty array renders;
- how `investigation_query_link` renders an array or a null;
- whether a full stop straight after a `$name` is read as punctuation or as part of the name --
  the linter assumes punctuation, and a rule ending a sentence with a placeholder depends on it;
- which rule decides between two columns when one name begins with the other: a dotted pair and
  a plain pair were each seen in a description with opposite results, and neither in
  `alert_name`;
- whether the editor accepts an in-place join alone in its own stage;
- alert-name rendering in a raw `dataset = ...` correlation, which has been seen only on
  `datamodel` rules;
- whether the correlation editor accepts `trim()` inside an `alter`: a rule using it installed
  and was validated live ("Text that must render on every issue", above), and no editor verdict
  on it has been seen;
- whether a `""` pad survives storage in an IPv6-typed field.
