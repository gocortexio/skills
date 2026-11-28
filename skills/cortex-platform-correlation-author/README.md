<!--
SPDX-FileCopyrightText: GoCortexIO
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# cortex-platform-correlation-author

A GoCortexIO skill bundle. Somebody has data landing in Cortex XSIAM and a detection in mind; this
bundle carries the method that ends in a correlation rule which fires when it should, stays quiet
when it should, and says on its face what it rests on.

A correlation is a query, usually a schedule, and a suppression key. The query is the easy part.
Almost every way a correlation fails in production is one of the other two, and none of them raises
an alert: a rule that never fires looks exactly like a quiet estate, and a rule with the wrong
suppression key looks exactly like a rule that has already alerted. That is what most of this
bundle is about.

It was split out of a pack-building method, where it had grown into a single phase file larger
than three entire skill cards. That method kept the SEQUENCE -- when correlations get designed,
what is measured first, and how the result is verified on the tenant -- and this bundle took the
SUBJECT. It ships, and works, without that method.

## Responsible use of AI

This project provides AI Skills to enhance and extend your AI workflows. However, the availability of these skills is not an encouragement, endorsement, or guarantee of safety for uploading confidential, proprietary, or sensitive data into third-party AI platforms.

This project's skills merely format or route data; the ultimate data security and compliance depend entirely on the underlying AI model or platform you choose to connect them to. In line with the Australian Signals Directorate (ASD) guidelines on [Data leaks and privacy breaches](https://www.cyber.gov.au/business-government/secure-design/artificial-intelligence/artificial-intelligence-for-small-business#data-leaks-and-privacy-breaches), uploading un-anonymised corporate or personal data into public generative AI systems risks exposing private information, as external providers may retain and reuse your inputs.

Before deploying or experimenting with these skills in a professional setting, you must:

* Perform Internal Security Checks: Consult your organisation's IT security, InfoSec, or legal compliance teams to ensure the use of these tools aligns with your internal AI acceptable use frameworks.
* Verify Corporate AI Policies: Ensure your choice of third-party AI provider has been officially vetted and approved by your company or organisation for handling organisational data.
* Validate the AI Backend: Confirm that your underlying AI environment contractually guarantees data isolation and access control as outlined in the ASD's [AI Data Security Best Practices](https://www.cyber.gov.au/business-government/secure-design/artificial-intelligence/ai-data-security#best-practices-to-secure-data-for-ai-based-systems).

Never feed data into a third-party AI system that has not been internally approved by your organisation or that you would not want publicly disclosed.

## What is in this bundle

- `SKILL.md` -- the card. What the skill must be given, the laws, and the method for writing a
  rule end to end.
- `scripts/lint_correlation.py` -- every predicate that judges one correlation from its own text,
  runnable on a single file and importable by a caller that has repository context. The script
  labels four of its checks A22, A41, A47 and N21, and some findings carry A41 or A47; its
  docstring says what each label names.
- `references/suppression.md` -- how a suppression key is chosen and how it goes wrong. The
  largest body of knowledge here, and the one with the most ways to be quietly wrong.
- `references/thresholds-and-numbers.md` -- whether the rule needs a number, what makes one
  defensible rather than invented, and how to measure the ingest lag a window adds.
- `references/alert-field-mapping.md` -- what the platform maps into an alert without being told,
  what has to be declared, which entity and address an alert's fields should carry, how a host's
  alerts group into one case through External Grouping, the per-host key, and the Decision values
  block an Agentic Response prompt reads from the description.
- `references/alert-text.md` -- what a `$field` renders as in an alert's name and description,
  and how to make an array or an empty value read as text.
- `references/editor-rules.md` -- what each check on a correlation proves, and what the
  correlation editor rejects that the query engine runs.
- `references/provenance.md` -- the marks a rule carries so the next reader knows what it rests
  on, and the sweeps that keep those marks true.
- `references/archetypes.md` -- aggregating sources, snapshots, network rules with one threat far
  end, alert mirrors and the real-time mode they run in, comparison findings, the shape of an
  alert that automation consumes, and foreign-grammar detections, each with its own way of
  returning nothing for ever.
- `references/run-history.md` -- whether a rule RUNS, read from the platform's record of every
  scheduled run, before whether it has FIRED; what each status and failure reason does and does
  not prove.
- `references/console-output.md` -- the three banners the skill prints, one on entering each
  stage and two for stopping when the caller must act or answer; the same page ships in every
  instrument bundle in this project.

## What it works with

Writing a rule and linting it need only this bundle. The linter runs on Python 3 and reads a rule
file through PyYAML.

The card's placement and release steps -- `spellbook summon correlation`, `validate`,
`bump-version` and `spellbook upload` -- use spellbook, GoCortexIO's public toolset for building,
validating and packaging Cortex Platform content packs. This method runs every spellbook command
from one image, the public Docker Hub image `gocortexio/spellbook:latest`, and from no other: not
another tag, and not an image built locally.

**Step zero, before any spellbook command**: pull the image, then read its version.

```
docker pull gocortexio/spellbook:latest
docker run --rm --pull never gocortexio/spellbook:latest --version
```

The version must be 1.25.11 or later. An older one means the image has not been updated yet: stop,
and report it on the spellbook project's issue tracker, https://github.com/gocortexio/spellbook/issues.
The runs after the pull may keep `--pull never`.

`spellbook upload`, run from that image, is this method's only route to a tenant: never the
platform's install endpoint, never `demisto-sdk upload`, never another image. A surprise in the
correlation file format goes to the same issue tracker, because the spellbook project owns that
format.

## Conventions

These recur across the pages and are defined once, here.

- **OBSERVED** means seen, on a tenant or in a named source. **REASONED** means argued, and is
  never presented as seen.
- **The owner** is this bundle's maintainer. A dated ruling of the owner's is a decision the method
  has adopted; an observation of the owner's is evidence, weighed like any other OBSERVED reading.
- **The pack-building session** is the workflow that built content packs with this bundle and
  installed them on a lab tenant. Most OBSERVED readings here are its. It is a source of evidence,
  not something this bundle calls or needs.
- **The caller** is whoever invokes the skill: a person, or a workflow that builds packs and
  supplies the dataset facts the card asks for.
- **`FUTURE_PLANS.md`** is a pack's own file of deferred work: rules not built yet, each with the
  measurement that stopped it and what would unblock it. Any backlog the pack keeps serves.

## Licence

AGPL-3.0-or-later. See `LICENSE`.
