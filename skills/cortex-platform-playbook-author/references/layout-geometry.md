<!--
SPDX-FileCopyrightText: GoCortexIO
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Layout geometry

Every task carries a position, so a file-authored playbook has to place its own tasks. The question is whether a generated layout can look like one a person dragged into place. Measured against the corpus, it can -- because the editor's output is already a layered directed acyclic graph, and reproducing that is not an approximation of the real thing.

## The measurement

Across 32,729 parent-to-child edges in 1,635 corpus playbooks, as `assets/task_defaults.json` records them (`layout.basis`, with the 30 commonest vertical and horizontal deltas in `layout_evidence`):

- 99.9 per cent point downward, so about one edge in a thousand does not. The asset records the share, not the count.
- The vertical step clusters hard: 175 (4,757 edges), 170 (4,062), 180 (2,130). A third of all edges sit on one of those three steps.
- The horizontal delta is 0 on 14,329 edges, 44 per cent -- the child sits directly beneath its parent. Branches fork by roughly 210 to 230 either side.
- The dominant starting column is x = 50.

A graph that is 99.9 per cent forward-flowing is a layered DAG whatever tool drew it. So the algorithm is not imitating the editor; it is computing the same thing the editor's user was doing by hand.

## The algorithm

`scripts/scaffold_playbook.py` implements it in three steps.

Depth is the longest path from the start task, not the shortest. Longest-path layering guarantees every edge points strictly downward: a task sits below every one of its predecessors, so a join never rises above a branch that feeds it. Shortest-path layering does not have that property and produces the upward edges the corpus almost never contains.

```
y = 50 + depth * 175
```

Columns fork only where they must. The first successor of a task inherits its parent's column, so an unbranched chain runs straight down and reproduces the 44 per cent of edges with zero horizontal delta. Each further successor takes a fresh column. A task with several predecessors is then pulled back to the leftmost of them, which is what closes a fan-out back onto the spine.

```
x = 50 + column * 215
```

Columns are compacted last. Without that step a column allocated to a branch and then vacated when the branch rejoins leaves a hole, and the drawn playbook shows a gap where nothing ever sat. Renumbering the used columns consecutively before emitting removes it. This was a real defect in an early draft: positions came out at x = 50, 480, 695, 910, jumping 430 pixels at the first fork instead of 215.

## The view string

Positions are JSON serialised into a YAML string, not a YAML mapping:

```yaml
view: |-
  {
    "position": {
      "x": 50,
      "y": 400
    }
  }
```

The playbook-level `view` holds canvas dimensions and, in editor-written files, per-link label offsets:

```json
{
  "linkLabelsPosition": {},
  "paper": {"dimensions": {"height": 2875, "width": 1075, "x": 50, "y": 50}}
}
```

Link label positions are cosmetic. Leaving the map empty is valid and the editor repopulates it if a user moves a label.

## What this does not settle

The layout is correct and reads naturally, but whether the editor rewrites `view` on first save has not been tested against a live tenant. If it does, expect a diff on the first GUI edit of any generated playbook. That is a cosmetic churn rather than a correctness problem, and it is the one open question about file-first authoring that static analysis cannot answer.
