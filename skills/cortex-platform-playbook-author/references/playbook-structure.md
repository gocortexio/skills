<!--
SPDX-FileCopyrightText: GoCortexIO
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Playbook file structure

Anatomy of a playbook content item. Frequencies are from the upstream corpus as measured for 0.1.0, and no shipped asset records them; the vocabularies' own counts, from the 0.10.0 rebuild, are over 1,635 playbooks and 25,620 tasks (`assets/operators.json`).

## Top-level keys

Seven keys are required by the published schema, and all seven appear in every corpus playbook:

| Key | Type | Notes |
| --- | --- | --- |
| `id` | string | Stable identifier. Sub-playbook tasks reference a playbook by this or by `name`. |
| `version` | int | Always `-1` in source content. The server manages real versions. |
| `name` | string | Display name. |
| `description` | string | What the playbook does and when it runs. |
| `starttaskid` | string | Key of the entry task, conventionally `"0"`. |
| `view` | string | JSON, serialised into a string, holding canvas dimensions. |
| `tasks` | map | The graph. Keys are numeric strings. |

`fromversion` is not marked required by the schema but appears in every corpus playbook measured; treat it as required in practice. `inputs` (99.6 per cent) and `outputs` (99.4 per cent) are near-universal. `tests` (98.6 per cent) is what content validation reads.

Optional keys worth knowing: `marketplaces` (which storefront the item ships to: `xsoar`, `marketplacev2`, `platform`, `xpanse`, `xsoar_saas`), `supportedModules` (`xsiam`, `agentix`, `edr`, `cloud`, and others), `deprecated`, `hidden`, `quiet`, `tags`, `inputSections` and `outputSections`.

## The task map

`tasks` is a mapping, not a list. Each key is the task's own identifier as a string, and the schema constrains it with a regular expression allowing an optional marketplace suffix:

```
^[0-9]+(:?(xsoar|marketplacev2|xpanse|xsoar_saas|xsoar_on_prem))?$
```

So `"3"` is a task and `"3:xsoar"` is that task's XSOAR-specific variant. Numbering need not be contiguous, and in shipped content frequently is not -- a task deleted in the editor leaves a gap. Nothing depends on the numbers being dense; everything depends on them being consistent between the map key, the `id` field and the branch targets that name them.

Every task carries five required keys: `id`, `taskid`, `type`, `task`, `view`.

```yaml
tasks:
  '3':
    id: '3'                                    # equals the map key (PB108)
    taskid: e764c3a4-f26b-47ee-82e9-1e33da961f15
    type: regular
    task:
      id: e764c3a4-f26b-47ee-82e9-1e33da961f15 # equals taskid (PB109)
      version: -1
      name: Create the issue
      description: Creates a new issue.
      script: '|||jira-create-issue'
      type: regular
      iscommand: true
      brand: ''
    nexttasks:
      '#none#':
      - '15'
    scriptarguments:
      summary:
        complex:
          root: inputs.Summary
    separatecontext: false
    view: |-
      {
        "position": {
          "x": 50,
          "y": 545
        }
      }
```

The duplication of the identifier is not redundancy to tidy away. The outer `taskid` and the inner `task.id` must hold the same value; demisto-sdk validates it as PB109 with the rationale "System requirements". See [validation-codes.md](validation-codes.md).

## The inner task object

`task` holds what the task IS, as distinct from how it sits in the graph:

- `name`, `description` -- display and documentation.
- `type` -- repeated from the outer `type`.
- `iscommand` -- true when the task runs an integration command.
- `brand` -- the integration to pin to. Empty is the portable form and the common one (1,839 of the corpus's branded tasks name `Builtin`; everything else is a long tail of 253 brands).
- One of: `script` (an integration command as `brand|||command`, or a bare automation name), `scriptName` (an automation), `playbookName` (a sub-playbook). A task with none of these is a manual task the analyst completes by hand.

Both `script: '|||jira-create-issue'` and `script: 'Set'` occur. The first is an integration command; the second, lacking the `|||` separator, names an automation. Resolving the second against the command catalogue reports every `Set` task in the estate as an unknown command, so the separator has to drive the lookup.

## Branching

`nexttasks` maps a branch key to a list of target task ids. Three keys are reserved:

- `#none#` -- unconditional continuation, the overwhelming majority (17,847 of the corpus's branch keys).
- `#default#` -- the fall-through on a condition task (5,185).
- `#error#` -- taken when a regular task declaring `continueonerrortype: errorPath` errors, observed
  once (58 in the measurement above; 57 in the 1,636-playbook glob, every one on a regular task
  declaring `errorPath`). A condition was seen not to take it: the upload accepts the branch, and
  in one run a condition whose `isAfter` operand faulted stopped the run instead (WARN-019;
  [task-types.md](task-types.md), "A condition does not take its error route").

Every other branch key is a condition label chosen by the author, which is why the corpus holds 777 distinct ones. They are not a vocabulary to validate against; they are validated against the labels declared in that task's own `conditions` block.

A list with more than one target fans out, and both branches run. Task `5` in the worked example does this to enrich two indicators in parallel.

## inputs and outputs

```yaml
inputs:
- key: Summary
  value: {}
  required: true
  description: Set the summary of the ticket.
  playbookInputQuery:
outputs:
- contextPath: Ticket.Id
  type: string
  description: The created issue id.
```

`value` holds the default: `{}` for none, or `{"simple": "..."}` for a literal. `playbookInputQuery` is written as a bare key (1,088 playbooks) or explicitly null (94); both parse to null and the bare form is the convention.

Inputs are addressed as `inputs.<key>` from any task. An input declared and never addressed is a defect (ERR-016), as is a reference to one never declared (ERR-017).

## The view string

Both the playbook-level `view` and each task's `view` are JSON documents serialised into a YAML string, not YAML mappings. The schema types them as `str`. Task views hold only a position; the playbook view holds canvas dimensions and any link label offsets. See [layout-geometry.md](layout-geometry.md).
