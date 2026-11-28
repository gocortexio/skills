<!--
SPDX-FileCopyrightText: GoCortexIO
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# tests/

Integrity tests for the `cortex-platform-playbook-author` bundle.

These tests guard the bundle's own shape and the behaviour of its three scripts. They do not need a tenant or a network connection. The scripts under test need only the Python 3.9+ standard library, but the suite needs pytest (`python3 -m pip install pytest`): `test_bundle_standard.py` and `test_console_output.py` are written for it.

## Run

From the bundle root:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m pytest tests -q -p no:cacheprovider
```

From anywhere:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m pytest /path/to/cortex-platform-playbook-author/tests -q -p no:cacheprovider
```

`-p no:cacheprovider` stops pytest writing a `.pytest_cache` into the bundle, and `PYTHONDONTWRITEBYTECODE=1` keeps `__pycache__` out. `python3 -m unittest discover -s tests` is not a substitute: without pytest it fails to import `test_bundle_standard.py`, and with pytest installed it runs only the `unittest` classes and skips the pytest-style tests in those two files without saying so.

## What each file guards

`test_bundle_standard.py` -- the bundle standard every bundle in this project carries, in a copy kept identical across them: the four files every bundle ships, the frontmatter keys and their order, the declared name and licence, a CHANGELOG entry for the declared version and the version named in SKILL.md's prose, SPDX identifiers, ASCII only, and the SKILL.md word ceiling with any exception to it argued for; and, because a skill ships on its own, that the bundle cites no path inside another bundle and does not name the pack-building workflow that calls it.

`test_console_output.py` -- the banner page, `references/console-output.md`: that it ships, carries the art and a STAGE banner an author can copy, and that SKILL.md sends the reader to it.

`test_bundle_integrity.py` -- the bundle's shape. Required files present, source files decoding as UTF-8 and carrying an SPDX header, SKILL.md frontmatter keeping its leading marker and declaring the expected keys, the declared version agreeing with SKILL.md's prose and having a CHANGELOG entry, LICENSE holding the AGPL text, no non-ASCII glyphs or markdown emphasis in prose outside fenced code blocks, every reference SKILL.md links to actually existing, and, since 0.21.0, no `playbook_tasks` query printed in a page naming `issue_id`, a column the dataset does not have. Since 0.22.0 it also pins the law counts SKILL.md states over the register, and refuses a numeric code count there. Since 0.24.0 it pins LAW P23's wording: the second exception, a verdict that has not yet settled, in all six places that state it -- SKILL.md's row, the linter's statement and reason, and the drain page's invariant paragraph, EMPTY row and data-in-transit row -- and the first, a refused read, in the four that state it (the row, the statement, the reason and the invariant paragraph). It also pins the cells of the EMPTY, REFUSED and data-in-transit rows, the reason's permissive handling of an unsettled item, the weight each half carries, and a reason that no longer gives oldest-first as the only ordering.

`test_pbyaml.py` -- the playbook YAML reader and writer. The fixtures are the cases an early draft got wrong, each drawn from real corpus content rather than invented: YAML 1.1 boolean resolution, non-breaking space preservation, block scalar chomping, double-quoted folding with backslash continuations, plain keys containing colons, nested sequences, the explicit key form, and on the writing side the anchor suppression, the quoting of reserved words, and the fallback from a block scalar to a double-quoted scalar when the value cannot be represented as a block.

`test_lint_and_scaffold.py` -- the assets, the scaffolder and the linter. Asset shape and known-value spot checks; that a deprecated command carries its derived replacement; that a many-branded command asserts no required arguments; that the operator vocabulary excludes the UUIDs shipped in broken content. For the scaffolder: the example spec building lint-clean, the task identifier contract, determinism across runs, refusal of deprecated and unknown commands, and a layout that is downward-flowing and column-compact. Since 0.21.0 also: the spec `loop` key, merged over the default block on a `playbook` task and surviving a re-scaffold, with `forEach` refused without `max` and any other loop key, a wrong-typed value or a loop on another task type refused; refusal of a task key the scaffolder does not read, and of a `form` on any task type but `collection`; refusal of a condition clause with no operator, a blank or non-string `label`, `op` or `left`, an unknown clause key, `right` beside `rightctx`, a `right` that is not a literal string or number, a `rightctx` that is not a non-blank string, or a space at either end of `label`, `op`, `left` or `rightctx`, all reported at once, with no default operator; and the gate running before anything is written, so a failing spec leaves an existing `-o` file untouched and `--print` emits nothing.

The linter is tested by mutation. A clean result on a good file proves nothing on its own, so each error the bundle claims to catch has an injected fixture that must provoke its code -- identifier mismatches, orphans, dangling branches, unwired condition labels, unknown and deprecated commands, missing required arguments, unresolved context, unused and undeclared inputs, unparseable views, bad start task, bad task type, and hardcoded instance names. Operands are tested the same way: an input read only by a filter or condition operand counts as used, an operand naming nothing or an undeclared input is reported, a filter's left operand resolves nothing except `inputs.X`, a DT selector reads the path before it, and each producer added in 0.21.0 (form titles, `extend-context`, `playbookId` calls, `SetMultipleValues`) is pinned beside a control that still raises ERR-015. Two further cases pin behaviour that should NOT fire: a boolean branch key matching a string label, and every emitted code being documented in the linter's own code table. Since 0.22.0 WARN-018 is provoked by each of the four `alert_fields` address keys and by `xdmsourceipv6`, bound as an input default or read as context by a task argument in a file that otherwise raises no error, with three controls: the names that resolved stay on WARN-014, an `action_` name outside the four is not matched, and an unflattened `xdm.source.ipv6` stays WARN-017, whose note names the flattened form and WARN-018 while an unflattened IPv4 path's note does not. A further case pins that WARN-014's note for a name that is not XDM-derived no longer offers `alert_fields` as a way to confirm it. None of the three codes reads a `${...}` interpolation inside a plain string, and no test claims they do.

## What these tests do not cover

The path for checking a user's playbook is `python3 scripts/lint_playbook.py`, exercised here only against fixtures. The reader and writer were additionally verified, for 0.1.0, against every playbook in the upstream checkout of the public content repository measured then -- each parsing identically to the reference YAML implementation and re-emitting so it reads it back unchanged -- which needs that corpus checked out, so it is not part of this suite and no shipped tool repeats it.

No test here can establish that a playbook is correct in the sense that matters: that its branches go the right way and it does the right thing. See the hard rules in SKILL.md.
