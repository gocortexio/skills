<!--
SPDX-FileCopyrightText: GoCortexIO
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# cortex-platform-playbook-author

A GoCortexIO skill bundle. Authors Palo Alto Networks Cortex XSOAR and XSIAM playbooks as files, from a described response workflow, without the graphical editor.

## Responsible use of AI
This project provides AI Skills to enhance and extend your AI workflows. However, the availability of these skills is not an encouragement, endorsement, or guarantee of safety for uploading confidential, proprietary, or sensitive data into third-party AI platforms.

This projects skills merely format or route data; the ultimate data security and compliance depend entirely on the underlying AI model or platform you choose to connect them to. In line with the Australian Signals Directorate (ASD) guidelines on [Data leaks and privacy breaches](https://www.cyber.gov.au/business-government/secure-design/artificial-intelligence/artificial-intelligence-for-small-business#data-leaks-and-privacy-breaches), uploading un-anonymised corporate or personal data into public generative AI systems risks exposing private information, as external providers may retain and reuse your inputs.

Before deploying or experimenting with these skills in a professional setting, you must:

* Perform Internal Security Checks: Consult your organisation's IT security, InfoSec, or legal compliance teams to ensure the use of these tools aligns with your internal AI acceptable use frameworks.
* Verify Corporate AI Policies: Ensure your choice of third-party AI provider has been officially vetted and approved by your company or organisation for handling organisational data.
* Validate the AI Backend: Confirm that your underlying AI environment contractually guarantees data isolation and access control as outlined in the ASD's [AI Data Security Best Practices](https://www.cyber.gov.au/business-government/secure-design/artificial-intelligence/ai-data-security#best-practices-to-secure-data-for-ai-based-systems).

Never feed data into a third-party AI system that has not been internally approved by your organisation or that you would not want publicly disclosed.

## What is in this bundle

- `SKILL.md` -- entry point for a host that supports the on-disk skill convention. Describes scope, inputs, outputs, the authoring workflow, and the hard rules.
- `CHANGELOG.md` -- per-version change history. Not loaded at runtime; provenance only.
- `references/` -- on-demand reference markdown covering the playbook file structure, the six live task types and their boilerplate, context and dataflow, the validation codes with their demisto-sdk equivalents, the measured layout geometry, the silent traps, and one end-to-end worked example.
- `scripts/` -- stdlib-only Python helpers covering the lookup, scaffold and lint loop: `lookup_command.py` (resolve a command, automation or Builtin against the catalogue: brands, arguments, output context paths, deprecation and replacement), `scaffold_playbook.py` (declarative task graph to a complete playbook, self-gated through the linter), and `lint_playbook.py` (structural, catalogue and dataflow checks). Shared modules `_pbyaml.py` (the playbook YAML reader and writer) and `_index.py` (asset loaders and resolution rules) keep the format and catalogue logic in one place.
- `assets/` -- the command catalogue used by the lookup and lint scripts (13,749 integration commands and 1,438 automations with arguments, output context paths and deprecation status), the 42 server-side Builtin commands, the operator and transformer vocabularies, the per-task-type emission defaults with the measured layout geometry, and the worked example's spec.
- `tests/` -- bundle-integrity tests, run with pytest; see `tests/README.md`.
- `tools/` -- build-time only, not loaded at runtime. `build_assets.py` re-derives the catalogue, the vocabularies and the layout geometry from a local checkout of the upstream content repository. It is the one file outside `tests/` that uses a third-party package, PyYAML, because integration definitions are ordinary YAML well outside the playbook subset the runtime reader implements; the test suite needs pytest. Nothing under `scripts/` imports it.
- `LICENSE` -- AGPL-3.0-or-later, shipped with the bundle so the licence travels with the content if the bundle is copied standalone.

## Why a file-first bundle for a graphical format

The editor is the normal way to build a playbook, and the YAML it writes looks like an export. It is not: the format has a published schema, the vocabularies are small and closed, and most of a task is boilerplate fixed by its type. Deriving those parts leaves the decisions that actually need a person -- which commands to call, how the branches go, what each task reads -- and lets those be checked against a catalogue rather than against memory.

The checks that matter are the ones with no loud failure mode. A deprecated command still runs. A context reference to a path nothing writes resolves empty and the playbook carries on. A misspelt argument is ignored. None of those break a test; all of them are caught here.

## Compatible hosts

The bundle follows the on-disk skill convention: a `SKILL.md` at the bundle root plus optional `references/`, `scripts/`, and `assets/` siblings. Any host that loads skills from this layout can use it. The bundle is host-agnostic; nothing in it depends on a particular runner or model. If the host does not support the convention, the markdown is still usable as plain documentation.

## Standalone use

The only runtime dependency is Python 3.9+ stdlib. No third-party packages, no network access, no tenant.

```sh
python3 scripts/lookup_command.py xdr-endpoint-isolate
python3 scripts/scaffold_playbook.py assets/example_spec.json -o playbook-Example.yml
python3 scripts/lint_playbook.py playbook-Example.yml
```

The test suite is the one place pytest is needed (`python3 -m pip install pytest`). From the bundle root:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m pytest tests -q -p no:cacheprovider
```

`PYTHONDONTWRITEBYTECODE=1` and `-p no:cacheprovider` keep `__pycache__` and `.pytest_cache` out of the bundle.

## Provenance of the shipped data

The catalogue, the vocabularies and the layout geometry are derived from the public `demisto/content` repository, and each asset records what it was measured over. The vocabularies and the layout geometry were measured over 1,635 playbooks and 25,620 tasks (`corpus_playbooks` and `corpus_tasks` in the `_meta` of `assets/operators.json`, `corpus_tasks` in `assets/task_defaults.json`), and the layout over 32,729 parent-to-child edges (`layout.basis` in `assets/task_defaults.json`). The catalogue holds 13,749 integration commands from 1,311 brands, 549 of them live, and 1,438 automations (`command_count`, `live_brands` and `script_count` in the `_meta` of `assets/command_index.json.gz`; the brands are the distinct values of its `b` field). No asset records a count of packs or of integration definitions. When that upstream changes materially -- new integrations, renamed commands, further deprecations -- re-derive the assets with `tools/build_assets.py` so the bundle stays in sync. `assets/builtin_commands.json` is deliberately not rewritten by that tool: the 42 server-side commands have no integration definition anywhere, so the asset is hand-curated from usage and needs a person to review it. Its note records the 1,512 uses across 1,641 playbooks it was mined from: the checkout read for 0.1.0, not the one the other assets were last rebuilt from.

The command catalogue is a snapshot, not a live view of that repository, and the asset records no date of its own. It was last rebuilt for 0.10.0, on 2026-09-01, from `demisto/content` master as it stood on 2026-07-24, so a command added or renamed upstream after that date is not in it, and `lookup_command.py` reports it as unknown until the assets are re-derived. The snapshot also carries six `portkey-*` commands, the Portkey event collectors, from an open public contribution to that repository, demisto/content pull request 45228 (Portkey API), not yet merged. They resolve here, but a tenant has them only once that contribution's pack is installed. See `references/command-index.md`.

The playbook YAML reader and writer were verified for 0.1.0 against every playbook in the upstream checkout measured then: each parses to results identical to the reference YAML implementation, and each re-emits so that implementation reads it back unchanged. No shipped tool repeats that check.

## Licence

AGPL-3.0-or-later. See [LICENSE](LICENSE).
