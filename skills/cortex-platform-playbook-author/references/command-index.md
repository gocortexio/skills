<!--
SPDX-FileCopyrightText: GoCortexIO
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# The command index, and what it does not carry

`assets/command_index.json.gz` records every integration command and automation
in one snapshot of the public content repository, so that a name written into a
playbook can be checked rather than remembered. It is the only asset here
derived from a third party, and this page says exactly what it holds and where
it stops.

## Which snapshot it is

The asset records no date of its own. It was last rebuilt for 0.10.0, on
2026-09-01, from `demisto/content` master as it stood on 2026-07-24. A command
added or renamed upstream after that date is not in it, and `lookup_command.py`
reports it as unknown; that is the snapshot's age, not proof the command does
not exist, so check the vendor's integration before concluding either way, and
re-derive with `tools/build_assets.py` to pick it up.

The snapshot also carries six commands that are not on master: the
`portkey-*` commands of the Portkey event collectors, from an open public
contribution to that repository, demisto/content pull request 45228 (Portkey
API), not yet merged. They resolve here like any other command, and all six are
`thin` (below). A tenant has them only once that contribution's pack is
installed.

## The one property it exists for

A command name in a playbook cannot be invented. Every one of the 13,749
commands and 1,438 automations is present by NAME, and `lookup_command.py`
refuses a name that is not. Nothing below weakens that; a shrunk record still
proves the command is real.

## Full detail, and existence only

A brand is LIVE when any playbook in the reference corpus calls any of its
commands. 549 of the 1,311 brands the index names are (`live_brands` in its
`_meta`). Their commands carry full arguments and outputs. The other 762
brands are not live, and a command that is not deprecated and none of whose
brands is live carries existence only and is marked `thin`: 5,705 commands
(`thin_commands`). The mark is set per command, so a brand that is not live
still carries full detail on a command it shares with a live brand.

The obvious rule -- keep the commands playbooks actually called -- was measured
and rejected. It cut the index by 70 per cent but left 81 to 95 per cent of the
commands thin for CrowdStrike, Sophos, QRadar and Cortex XDR, every one of them
a vendor this content targets. A playbook uses a handful of a vendor's commands
and an author needs the rest, so per-command selection optimised for what
playbooks HAD done rather than what an author NEEDS. Per-brand selection cuts 48
per cent and leaves those vendors untouched: zero thin commands across all of
them.

A thin record is not a silent gap. `lookup_command.py` says the detail is not
shipped and names the way to get it; the linter raises WARN-016 and then treats
the command as an unresolvable producer, exactly as it treats an undocumented
Builtin, so it never concludes that a command takes no arguments and writes no
context. Re-derive with `tools/build_assets.py --content <checkout>` to fill one
in.

## Three lossless transforms

Deprecated commands drop their arguments and outputs, keeping the deprecation
and its replacement, because ERR-012 condemns the call and nothing should be
reading the rest. When this was first done without also silencing the argument
checks, the missing detail read as "no documented argument" and fired WARN-001
on every argument of every deprecated call: 2,266 findings across the corpus,
all of them noise stacked on an error that already said do not use this.

Arguments are stored as a name list, with the required and array names carried
separately. 27 per cent of arguments are required and 9 per cent are arrays, so
a flag pair on every argument spent most of its bytes saying "no" twice.

Outputs are factored under their common parent, `{"CheckPhish.URL": ["status",
"url"]}` rather than the full path repeated per leaf. Outputs are 58 per cent of
the index, so this is the transform that pays.

`scripts/_index.py` undoes all three on load. Every reader outside that one
function sees the record shape it always saw, including a `d` that is present
and false rather than absent.

## The depth cap, the only lossy part

Output paths are cut to six segments. Real playbooks put 99.82 per cent of their
declared outputs and 99.68 per cent of their context references within six,
while the index stored 1.85 per cent of its paths deeper -- detail nothing has
ever read. Four segments would have saved more and cost 12.4 per cent of real
declared outputs, which is a false positive on WARN-015 for one output in eight,
so it was not taken.

## What a refresh does not tell you

The index describes a vendor's API as its YAML declares it, and vendors declare
incompletely. A command may genuinely return a path it never documents, which is
why WARN-001 and WARN-015 are warnings rather than errors. It also cannot tell
you the SHAPE of anything: whether `CrowdStrike.CaseEvidence.alerts` holds
identifier strings or objects is not in the file, and no lint check can reach
it.
