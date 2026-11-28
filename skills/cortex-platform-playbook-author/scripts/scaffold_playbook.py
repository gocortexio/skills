#!/usr/bin/env python3
# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""scaffold_playbook.py <spec.json> [-o playbook.yml]
   scaffold_playbook.py <spec.json> --print
   scaffold_playbook.py --example

Turn a declarative task graph into a complete playbook file.

The spec says what the playbook does; everything mechanical is derived here:
task identifiers, the per-type boilerplate every task carries, the graph
layout, and the file's own shape. That division is the point of the script.
Those mechanical parts are where hand-authoring goes wrong, and they are
entirely determined -- there is no judgement in them to preserve.

Determinism: task identifiers are UUIDv5 over the playbook id and the task
id, so the same spec produces a byte-identical file on every run and a
re-scaffold after an edit yields a reviewable diff rather than a whole new
set of identifiers.

Deprecated commands are refused outright, not warned about. A deprecated
command still resolves and still runs, so nothing downstream complains; the
cost lands later, on somebody who cannot see why the playbook behaves oddly.

Spec format (JSON):

    {
      "id": "My Playbook",
      "name": "My Playbook",
      "description": "What it does and when it runs.",
      "fromversion": "6.10.0",
      "inputs":  [{"key": "Hostname", "description": "...", "required": true,
                   "value": {"ctx": "issue.hostname.[0]"}},
                  {"key": "LookbackMinutes", "description": "...",
                   "value": 120}],
      "outputs": [{"contextPath": "Endpoint.ID", "type": "string",
                   "description": "..."}],
      "tasks": [
        {"id": "0", "type": "start", "next": {"#none#": ["1"]}},
        {"id": "1", "type": "title", "name": "Triage",
         "next": {"#none#": ["2"]}},
        {"id": "2", "type": "regular", "name": "Resolve the endpoint",
         "description": "...", "command": "xdr-get-endpoints",
         "args": {"hostname": {"ctx": "inputs.Hostname"}},
         "next": {"#none#": ["3"]}},
        {"id": "3", "type": "condition", "name": "Resolved?",
         "conditions": [{"label": "yes", "op": "isNotEmpty",
                         "left": "Endpoint.ID"}],
         "next": {"yes": ["4"], "#default#": ["5"]}}
      ]
    }

Task keys: ``id``, ``type``, ``name``, ``description``, ``next``, and then one
of ``command`` (an integration command, or ``Builtin|||name``), ``script`` (an
automation), ``playbook`` (a sub-playbook), or none at all for a manual task.
``args`` values take ``{"ctx": "path"}`` for a context reference,
``{"simple": "text"}`` for a literal. The other task keys the scaffolder reads
are ``conditions``, ``results``, ``form``, ``loop``, ``continueonerror`` and
``continueonerrortype``. Any other task key is refused. A key the scaffolder
does not read used to be dropped without a word, which is how a ``loop``
written into a spec vanished and the playbook still linted clean. Two keys are
read on one task type only, ``form`` on a ``collection`` task and ``loop`` on a
``playbook`` task, and either on any other type is refused for the same reason.

``conditions`` entries take ``label``, ``op`` and ``left``, all three required
and each a non-blank string with no space at either end, and at most one of
``right`` (a literal string or number) or ``rightctx`` (a context path, held to
the same rule as ``left``). ``op`` has no default, and a clause without one
is refused. The two operators a default would choose between, ``isExists``
and ``isNotEmpty``, are opposites on ``[]``, ``false``, ``0`` and ``""``, and
only the author knows whether those are real data on the path being tested
(references/context-and-dataflow.md, "Transformers and filters"). Up to
0.20.0 an omitted ``op`` was emitted as ``isNotEmpty`` without a word; write
``"op": "isNotEmpty"`` to keep that. Any other clause key is refused. Each
entry becomes its own label holding exactly one clause, so a label testing
more than one clause, AND or OR, is written as condition tasks in sequence
(references/task-types.md, "condition").

``loop`` belongs on a ``playbook`` task and nowhere else. Every sub-playbook
task is emitted with the block the editor writes on it -- ``iscommand: false``,
``exitCondition: ''``, ``wait: 1``, ``max: 100`` -- and calls the sub-playbook
ONCE. ``loop`` is merged over that block. It takes ``forEach`` (true runs the
sub-playbook once per element of its list arguments; false, or no key, calls
it once), ``max`` (a whole number) and ``wait`` (a whole number of at least
1). ``forEach: true`` needs ``max`` beside it, so the cap is chosen rather than
inherited. That ``max`` stops a forEach at that many elements is the bundle's
reading of the corpus default, not an observation, and what ``max: 0`` means
is not established: five corpus forEach loops carry it, and four of their
descriptions say they loop through a list. Any other loop key is refused.
Only the author knows which calls fan out, so the spec is the one place that
decision survives a re-scaffold. Gate every loop on the value it iterates: a
looping task whose list arguments resolved empty, calling a sub-playbook that
declared them required, has been seen to fail and stop the caller with
``Missing required input(s)`` (references/task-types.md, "playbook", says
what that does and does not show). Example:
``"loop": {"forEach": true, "max": 250}``.

Input keys: ``key``, ``description``, ``required``, and ``value`` -- the
DEFAULT, which is the one most easily forgotten and the one whose absence
fails silently. An input with no ``value`` resolves to the empty string at
run time, not to an error, so a ``${inputs.X}`` interpolated into a query
argument splices nothing into the text and the query reaches the integration
malformed. ``required`` does not prevent it: required is enforced on a caller
passing inputs, and a playbook started from an issue has no caller. Give
every input a default -- ``{"ctx": "issue.user_name.[0]"}`` to bind it to the
triggering issue, or a literal such as ``120``. The linter reports a missing
one as WARN-013.

The self-gate runs BEFORE anything is written: the playbook is linted as a
temporary copy, and only a clean one is written to the destination or printed.
Exits 0 when the playbook lints clean and has been written. Exits 1 on a
refused spec or a lint error, and then nothing is written: an existing
destination is left as it was, and ``--print`` prints nothing (a file stdout
is redirected into is already empty by then, so use ``-o`` to keep the last
good one). ``--no-lint`` skips the gate and writes unchecked, for debugging a
spec.
"""

from __future__ import annotations

import argparse
import collections
import json
import sys
import tempfile
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import _index  # noqa: E402
import _pbyaml  # noqa: E402
import lint_playbook  # noqa: E402

# Fixed namespace so identifiers depend on the spec alone, never on the clock.
NAMESPACE = uuid.UUID("6ba7b810-9dad-11d1-80b4-00c04fd430c8")


class SpecError(ValueError):
    """The spec is not usable as given."""


def _ctx(path, accessor=None):
    text = str(path)
    if not text.strip():
        # A blank path scaffolds to {"complex": {"root": ""}}: a reference to nothing
        # wearing the shape of a real one. It resolves to the empty string at run time
        # rather than raising, and the wrapper is non-empty, so anything judging the
        # wrapper rather than the payload sees a default here. Refuse it at the source.
        raise SpecError("a context reference needs a path; an empty one resolves to the "
                        "empty string at run time rather than raising, so it reads as a "
                        "default while behaving like a missing one")
    if accessor is None and "." in text:
        head, _, tail = text.partition(".")
        if head not in ("inputs", "Inputs"):
            return {"complex": {"root": head, "accessor": tail}}
    node = {"root": text}
    if accessor:
        node["accessor"] = accessor
    return {"complex": node}


def _input_value(value):
    """A playbook input's default.

    Accepts a literal (``120``, ``"30 days"``) or ``{"ctx": "issue.user_name.[0]"}``
    to bind the default to the triggering issue. An input left without one is not
    an error at author time and not an error at run time either -- it simply
    resolves empty -- which is why it is worth the few characters to set.
    """
    if value in (None, "", {}, []):
        return {}
    if isinstance(value, dict):
        if "ctx" in value:
            return _ctx(value["ctx"])
        if "simple" in value:
            return {"simple": str(value["simple"])}
        return value
    return {"simple": str(value)}


def _argument(value):
    if isinstance(value, dict):
        if "ctx" in value:
            return _ctx(value["ctx"], value.get("accessor"))
        if "simple" in value or "complex" in value:
            return value
    return {"simple": str(value)}


# Spec keys the scaffolder reads that the example in the format docstring above
# does not show. They were supported and undocumented, which is the worst
# combination: an author working from the documented format alone cannot write a
# condition task that delegates to a script, and cannot say where the playbook ships.
#
#   task-level:  results   -- context paths a condition reads from its script
#                continueonerror, continueonerrortype -- keep going when one
#                element of a fanned-out call fails, rather than failing the task
#   top-level:   starttaskid, tests, fromversion, outputs,
#                marketplaces, supportedModules, tags
#
# On marketplaces: `marketplacev2` is the Cortex XSIAM value. `platform` and
# `xsiam` both exist in the schema, which makes this a coin flip on a field that
# decides where the item ships, so it is stated here rather than inferred.

# Every task key the scaffolder reads, and so every task key a spec may carry. A key
# outside it was dropped without a word: a spec asking for `loop` scaffolded with exit
# 0, no forEach and the default cap, and the playbook linted clean. Measured before the
# refusal shipped, over this bundle's own specs and every spec on every ref of the pack
# repository that consumes it: no task carries a key outside the set, and every spec
# that built before builds byte-identically after.
_TASK_KEYS = frozenset({
    "id", "type", "name", "description", "next",
    "command", "script", "playbook", "args",
    "conditions", "results", "form", "loop",
    "continueonerror", "continueonerrortype",
})

# A condition clause's keys. `right` and `rightctx` are alternatives: given both, the
# scaffolder emitted `right` and dropped `rightctx` without a word.
_CLAUSE_KEYS = ("label", "op", "left", "right", "rightctx")

# The loop block every `playbook` task carries, and the part of it a spec may set.
# Measured over the 1,881 loop blocks in shipped content, every one of them on a
# `playbook` task: this exact block is on 1,169, and on 52 more with forEach added.
# Only three keys are decisions. exitCondition is '' on all 1,880 blocks that carry
# it and iscommand is false on all 1,880, so neither is one. builtincondition (22
# blocks) is the exit condition of the loop-until form, which this scaffolder does
# not build. scriptArguments (54 blocks) never sits beside forEach or
# builtincondition: it rides on single calls next to the task's own arguments, and
# what the platform does with it is not established. Both are refused rather than
# copied through blind. Every key here is in the vocabulary assets/operators.json
# records under loop_keys.
_LOOP_DEFAULT = {"iscommand": False, "exitCondition": "", "wait": 1, "max": 100}
_LOOP_SPEC_KEYS = ("forEach", "max", "wait")


# Question shape taken from shipped content. Every collection task in the corpus
# carries all thirteen keys, and the platform rejects a collection task with no
# form at all: "does not have form defined (100302)", returned by a real tenant
# on 2026-09-01 when this scaffolder emitted one without.
_QUESTION_DEFAULTS = {
    "id": "0", "label": "", "required": False, "gridcolumns": [], "defaultrows": [],
    "type": "shortText", "options": [], "optionsarg": [], "fieldassociated": "",
    "placeholder": "", "tooltip": "", "readonly": False,
}


def _collection_form(spec_form, task_name):
    """Build the form and message a data-collection task needs to import.

    A collection task without a form is not a lint problem, it is a rejected
    upload, so the scaffolder emits a complete one from a compact spec rather
    than leaving the author to discover the shape from a failed import.

    Spec form: ``{"title": ..., "description": ..., "questions": [
    {"label": ..., "type": ..., "options": [...], "required": bool}]}``
    """
    spec_form = spec_form or {}
    questions = []
    for index, question in enumerate(spec_form.get("questions") or []):
        entry = dict(_QUESTION_DEFAULTS)
        entry["id"] = str(index)
        entry["labelarg"] = {"simple": str(question.get("label", ""))}
        entry["type"] = question.get("type", "shortText")
        entry["required"] = bool(question.get("required", False))
        options = [str(o) for o in (question.get("options") or [])]
        if options:
            entry["options"] = options
            entry["optionsarg"] = [{"simple": o} for o in options]
        if question.get("tooltip"):
            entry["tooltip"] = str(question["tooltip"])
        questions.append(entry)
    if not questions:
        raise SpecError("a collection task needs at least one question in its form; "
                        "the platform refuses a collection task with no form defined")
    title = str(spec_form.get("title") or task_name)
    form = {"questions": questions, "title": title,
            "description": str(spec_form.get("description") or ""),
            "sender": "", "expired": False, "totalanswers": 0}
    message = {"to": None, "subject": None, "body": {"simple": title},
               "methods": [], "format": "", "bcc": None, "cc": None,
               "timings": {"retriescount": 2, "retriesinterval": 360,
                           "completeafterreplies": 1}}
    return form, message


def _padded(key, value):
    return (f"has {key!r} {value!r}, with a space at an end; it would be emitted verbatim, so "
            "write it without")


def _clause_problems(clause):
    """Why a spec condition clause cannot be emitted; empty when it can.

    There is deliberately no default operator. Up to 0.20.0 an omitted ``op``
    became ``isNotEmpty`` and the file linted clean, so the one choice on a
    condition that needs the author's knowledge was the one made without it:
    ``isExists`` and ``isNotEmpty`` disagree on exactly the falsy values, and
    which is right depends on whether a ``false`` or a ``0`` is real data on
    that path. A clause carrying ``operator`` instead of ``op`` was the worst
    case, because the author had chosen and the default overruled them.

    ``label`` and ``left`` are held to the same standard. Without them the build
    stopped on a bare KeyError, and a ``label`` of null emitted ``label: null``,
    which linted clean and left the branch unreachable.

    So are the right operand and the spaces at a string's ends. A ``right`` of
    null was emitted as the literal text ``None`` and linted clean, and a
    ``rightctx`` of null or 3 became a reference rooted at ``None`` or ``3``. A
    ``label``, ``op``, ``left`` or ``rightctx`` with a space at either end was
    emitted verbatim. A ``right`` literal keeps its spaces, since a literal may
    mean them.
    """
    if not isinstance(clause, dict):
        return [f"is not an object with label, op and left: {clause!r}"]
    problems = []
    unread = set(clause) - set(_CLAUSE_KEYS)
    for key in ("label", "left"):
        value = clause.get(key)
        if key not in clause:
            problems.append(f"has no {key!r}")
        elif not isinstance(value, str) or not value.strip():
            problems.append(f"has {key!r} {value!r}, which is not a non-blank string")
        elif value != value.strip():
            problems.append(_padded(key, value))
    op = clause.get("op")
    if isinstance(op, str) and op.strip() and op != op.strip():
        problems.append(_padded("op", op))
    elif not isinstance(op, str) or not op.strip():
        said = ("has no 'op'" if "op" not in clause
                else f"has 'op' {op!r}, which names no operator")
        if "op" not in clause and "operator" in clause:
            said += (f" (it carries 'operator': {clause['operator']!r}; the spec key is "
                     "'op')")
            unread.discard("operator")
        if "right" in clause or "rightctx" in clause:
            # A unary operator ignores the right operand, so the advice for a presence
            # test would be wrong here.
            advice = ("It compares 'left' with a right operand, so name the comparison, for "
                      "example \"op\": \"isEqualString\" or \"op\": \"greaterThanOrEqual\". "
                      "Up to 0.20.0 an omitted op became isNotEmpty, which ignores the right "
                      "operand altogether")
        else:
            advice = ("There is no default: isExists asks whether the key is present and "
                      "isNotEmpty whether the value is truthy, so they disagree on [], false, 0 "
                      "and \"\". Write \"op\": \"isNotEmpty\" to keep what an omitted op used "
                      "to emit, or \"op\": \"isExists\" where a falsy value is real data")
        problems.append(f"{said}. {advice}")
    if "right" in clause and "rightctx" in clause:
        problems.append("carries both 'right' and 'rightctx'; a clause takes one right "
                        "operand, and the other would be dropped")
    if "right" in clause:
        right = clause["right"]
        # bool is an int in Python, and true would be emitted as the text "True".
        if isinstance(right, bool) or not isinstance(right, (str, int, float)):
            problems.append(f"has 'right' {right!r}, which is not a literal string or number; "
                            f"it would be emitted as the text {str(right)!r}. A right operand "
                            "read from context is written 'rightctx'")
    if "rightctx" in clause:
        rightctx = clause["rightctx"]
        if not isinstance(rightctx, str) or not rightctx.strip():
            problems.append(f"has 'rightctx' {rightctx!r}, which is not a non-blank string; it "
                            f"would be emitted as a reference rooted at {str(rightctx)!r}")
        elif rightctx != rightctx.strip():
            problems.append(_padded("rightctx", rightctx))
    if unread:
        problems.append(f"carries {sorted(unread)}, which the scaffolder does not read; a "
                        f"clause takes {list(_CLAUSE_KEYS)}, with at most one of right and "
                        "rightctx")
    return problems


def _loop_problems(spec_loop, ttype):
    """Why a spec ``loop`` cannot be emitted; empty when it can, or when there is none.

    forEach is the author's decision and cannot be inferred. The pack-building
    session reported restoring the key by task type after scaffolding: in a pack
    where only some sub-playbook calls fan out, the walk set forEach on every one
    of them, and the result linted clean.
    """
    if spec_loop is None:
        return []
    if ttype != "playbook":
        return [f"'loop' belongs on a playbook task, and this one is {ttype!r}; 0 of the 1,881 "
                "corpus loop blocks sit on any other type"]
    if not isinstance(spec_loop, dict):
        return ["'loop' must be an object, for example {\"forEach\": true, \"max\": 250}, "
                f"not {spec_loop!r}"]
    problems = []
    unknown = sorted(set(spec_loop) - set(_LOOP_SPEC_KEYS))
    if unknown:
        problems.append(f"loop key(s) {unknown} not supported; a spec may set "
                        f"{list(_LOOP_SPEC_KEYS)}, and a key the scaffolder would not emit is "
                        "refused rather than dropped")
    for_each = spec_loop.get("forEach", False)
    if not isinstance(for_each, bool):
        problems.append(f"loop.forEach must be true or false, not {for_each!r}")
    for key, floor in (("max", 0), ("wait", 1)):
        if key not in spec_loop:
            continue
        value = spec_loop[key]
        # bool is an int in Python, and "max": true is a slip, not a cap of 1.
        if isinstance(value, bool) or not isinstance(value, int) or value < floor:
            problems.append(f"loop.{key} must be a whole number of at least {floor}, "
                            f"not {value!r}")
    if for_each is True and "max" not in spec_loop:
        problems.append("loop.forEach needs a max beside it. The cap is a decision about the "
                        "longest list this task can be handed, its LONGEST list argument, and "
                        "without one the default of 100 is inherited without anyone choosing "
                        "it, which is how a shipped pack's loops came to carry 100 where its "
                        "author had chosen a larger cap")
    return problems


def _loop_block(spec_loop):
    """The emitted loop block: the default, with the spec's keys merged over it.

    ``forEach: false`` is the same as leaving the key out, which is how the
    platform writes a single call (0 of the 67 corpus forEach keys are false).
    forEach is appended last, as the platform writes it on 59 of those 67.
    """
    block = dict(_LOOP_DEFAULT)
    if spec_loop:
        for key in ("max", "wait"):
            if key in spec_loop:
                block[key] = spec_loop[key]
        if spec_loop.get("forEach") is True:
            block["forEach"] = True
    return block


def _condition_block(entry):
    # build() has already refused a clause without op, label or left.
    clause = {"operator": entry["op"],
              "left": {"value": _ctx(entry["left"]), "iscontext": True}}
    if "right" in entry:
        clause["right"] = {"value": {"simple": str(entry["right"])}}
    elif "rightctx" in entry:
        clause["right"] = {"value": _ctx(entry["rightctx"]), "iscontext": True}
    return {"label": entry["label"], "condition": [[clause]]}


def _layout(tasks, start):
    """Layer the graph downward and compact the columns.

    Depth is the longest path from the start task, so every edge points down
    the way the corpus does. Columns fork only where a task has more than one
    successor, and the used columns are renumbered consecutively at the end --
    without that, a column allocated and then vacated by a join leaves a
    visible gap in the drawn playbook.
    """
    successors = {t["id"]: [n for lst in (t.get("next") or {}).values() for n in lst]
                  for t in tasks}
    predecessors = {t["id"]: [] for t in tasks}
    for tid, targets in successors.items():
        for target in targets:
            if target in predecessors:
                predecessors[target].append(tid)

    depth = {start: 0}
    for _ in range(len(tasks) + 1):
        changed = False
        for tid, targets in successors.items():
            if tid not in depth:
                continue
            for target in targets:
                if depth.get(target, -1) < depth[tid] + 1:
                    depth[target] = depth[tid] + 1
                    changed = True
        if not changed:
            break
    for t in tasks:
        depth.setdefault(t["id"], 0)

    column, next_free = {start: 0}, [1]
    for tid in sorted(successors, key=lambda z: (depth[z], str(z))):
        if tid not in column:
            continue
        for i, target in enumerate(successors[tid]):
            if target in column:
                continue
            if i == 0:
                column[target] = column[tid]
            else:
                column[target] = next_free[0]
                next_free[0] += 1
    for t in tasks:
        column.setdefault(t["id"], 0)
    for tid in sorted(column, key=lambda z: depth[z]):
        parents = [p for p in predecessors[tid] if p in column]
        if len(parents) > 1:
            column[tid] = min(column[p] for p in parents)

    # Two tasks at the same depth must not share a column. The join-centring
    # above pulls a task with several predecessors back to its leftmost
    # parent, which can land it exactly on a sibling at the same depth -- and
    # a task drawn on top of another is invisible rather than merely untidy.
    # Push the later one right into the first free column at that depth.
    by_depth = collections.defaultdict(list)
    for t in tasks:
        by_depth[depth[t["id"]]].append(t["id"])
    for ids in by_depth.values():
        taken = set()
        for tid in sorted(ids, key=lambda z: (column[z], str(z))):
            col = column[tid]
            while col in taken:
                col += 1
            column[tid] = col
            taken.add(col)

    used = sorted({column[t["id"]] for t in tasks})
    remap = {old: new for new, old in enumerate(used)}
    return depth, {tid: remap[col] for tid, col in column.items()}


def build(spec):
    """Build the playbook mapping from a spec. Raises SpecError on refusal."""
    defaults = _index.load_task_defaults()
    common = defaults["common"]
    per_type = defaults["per_type"]
    geometry = defaults["layout"]

    pb_id = spec.get("id") or spec.get("name")
    if not pb_id:
        raise SpecError("spec needs an 'id' or 'name'")
    tasks_spec = spec.get("tasks") or []
    if not tasks_spec:
        raise SpecError("spec declares no tasks")
    ids = [str(t["id"]) for t in tasks_spec]
    if len(set(ids)) != len(ids):
        raise SpecError("duplicate task ids in the spec")
    for t in tasks_spec:
        t["id"] = str(t["id"])
        t["next"] = {k: [str(x) for x in v] for k, v in (t.get("next") or {}).items()}
    start = str(spec.get("starttaskid", tasks_spec[0]["id"]))

    # Refuse deprecated content before emitting anything at all.
    refusals = []
    for t in tasks_spec:
        command = t.get("command")
        if command:
            _, name = _index.split_script(command) if "|||" in str(command) else (None, command)
            if _index.get_builtin(name) and "|||" in str(command):
                continue
            if _index.is_deprecated(name):
                replacement = _index.replacement_for(name)
                tail = (f"use {replacement!r} instead" if replacement
                        else "no replacement derivable; check the vendor documentation")
                refusals.append(f"task {t['id']}: command {name!r} is deprecated, {tail}")
            elif not _index.get_command(name) and not _index.get_builtin(name):
                refusals.append(f"task {t['id']}: command {name!r} is not in the index")
        script = t.get("script")
        if script:
            record = _index.get_script(script)
            if not record:
                refusals.append(f"task {t['id']}: automation {script!r} is not in the index")
            elif record.get("d"):
                refusals.append(f"task {t['id']}: automation {script!r} is deprecated")
    # A loop of its own: the one above skips the rest of a task with `continue` once a
    # builtin command is recognised, and nothing below may ride on that. Every problem in
    # the spec is named in one refusal, before anything is written.
    for t in tasks_spec:
        tid = t["id"]
        unread = sorted(set(t) - _TASK_KEYS)
        if unread:
            refusals.append(f"task {tid}: key(s) {unread} are not read by the scaffolder and "
                            f"would be dropped without a word; a task takes "
                            f"{sorted(_TASK_KEYS)}")
        conditions = t.get("conditions")
        if conditions is not None and not isinstance(conditions, list):
            refusals.append(f"task {tid}: 'conditions' must be a list of clauses, "
                            f"not {conditions!r}")
        else:
            for index, clause in enumerate(conditions or []):
                for problem in _clause_problems(clause):
                    refusals.append(f"task {tid}: condition {index} {problem}")
        for problem in _loop_problems(t.get("loop"), t.get("type", "regular")):
            refusals.append(f"task {tid}: {problem}")
        # `form` is in _TASK_KEYS but build() emits it on a collection task only, so on any
        # other type it was dropped without a word, the hole the unread-key refusal closes.
        # A null form reads as absent, as a null loop does.
        ttype = t.get("type", "regular")
        if t.get("form") is not None and ttype != "collection":
            refusals.append(f"task {tid}: 'form' belongs on a collection task, and this one is "
                            f"{ttype!r}; the scaffolder builds a form only there, so it would be "
                            "dropped without a word. 333 of the 334 corpus tasks carrying a "
                            "form are collection tasks")
    if refusals:
        raise SpecError("refusing to scaffold:\n  - " + "\n  - ".join(refusals))

    depth, column = _layout(tasks_spec, start)

    tasks = {}
    for t in tasks_spec:
        tid = t["id"]
        ttype = t.get("type", "regular")
        task_uuid = str(uuid.uuid5(NAMESPACE, f"{pb_id}:{tid}"))
        inner = dict(defaults["inner_task"])
        inner_ordered = {"id": task_uuid, "version": inner["version"],
                         "name": t.get("name", ""),
                         "description": t.get("description", ""),
                         "type": ttype, "iscommand": False, "brand": ""}
        if t.get("command"):
            command = str(t["command"])
            inner_ordered["script"] = command if "|||" in command else "|||" + command
            inner_ordered["iscommand"] = True
        if t.get("script"):
            inner_ordered["scriptName"] = t["script"]
        if t.get("playbook"):
            inner_ordered["playbookName"] = t["playbook"]

        entry = {"id": tid, "taskid": task_uuid, "type": ttype, "task": inner_ordered}
        if t.get("next"):
            entry["nexttasks"] = t["next"]
        if t.get("args"):
            entry["scriptarguments"] = {k: _argument(v) for k, v in t["args"].items()}
        if t.get("conditions"):
            entry["conditions"] = [_condition_block(c) for c in t["conditions"]]
        # A task that fans out over hundreds of elements should not fail wholesale
        # because one element errored. 869 regular tasks in shipped content set
        # this, and until now a spec could not express it: the emitted default is
        # continueonerror absent, which stops the branch on the first failure.
        if t.get("results"):
            entry["results"] = list(t["results"])

        # Applied AFTER the common defaults, which carry continueonerrortype: ""
        # and would otherwise blank it. The first version of this set the type and
        # watched the defaults overwrite it one loop later.
        for key, value in common.items():
            entry[key] = list(value) if isinstance(value, list) else value
        for key, value in (per_type.get(ttype) or {}).items():
            entry[key] = value
        if ttype == "collection":
            form, message = _collection_form(t.get("form"), t.get("name") or "")
            entry["form"] = form
            entry["message"] = message
        if ttype == "playbook":
            # Merged, never inferred from the type: build() has already refused a bad one.
            entry["loop"] = _loop_block(t.get("loop"))
        if t.get("continueonerror"):
            entry["continueonerror"] = True
            # Default to the EMPTY string, not to "errorPath". "errorPath" means "on failure take
            # the #error# branch", so defaulting to it hands an author who only asked to continue
            # on error a task that declares an error path and has none -- ERR-025. Measured over
            # the declared corpus: of 949 tasks that set continueonerror, 885 do not declare a
            # path at all (483 omit the key, 402 set it empty) and only 64 name errorPath. The
            # empty string is also what the platform itself serialises, on 12,219 tasks.
            entry["continueonerrortype"] = t.get("continueonerrortype", "")
        elif t.get("continueonerrortype"):
            entry["continueonerrortype"] = t["continueonerrortype"]
        entry["view"] = json.dumps(
            {"position": {"x": geometry["x_origin"] + column[tid] * geometry["x_step"],
                          "y": geometry["y_origin"] + depth[tid] * geometry["y_step"]}},
            indent=2)
        tasks[tid] = entry

    max_depth = max(depth.values()) if depth else 0
    max_col = max(column.values()) if column else 0
    playbook = {
        "id": pb_id,
        "version": -1,
        "name": spec.get("name", pb_id),
        "description": spec.get("description", ""),
        "starttaskid": start,
        "tasks": {k: tasks[k] for k in sorted(tasks, key=lambda z: int(z)
                                              if str(z).isdigit() else 0)},
        "view": json.dumps({
            "linkLabelsPosition": {},
            "paper": {"dimensions": {
                "height": geometry["y_origin"] + max_depth * geometry["y_step"] + 200,
                "width": geometry["x_origin"] + max_col * geometry["x_step"] + 380,
                "x": geometry["x_origin"], "y": geometry["y_origin"]}}}, indent=2),
        "inputs": [{"key": i["key"],
                    "value": _input_value(i.get("value")),
                    "required": bool(i.get("required")),
                    "description": i.get("description", ""),
                    "playbookInputQuery": None}
                   for i in (spec.get("inputs") or [])],
        "outputs": [{"contextPath": o["contextPath"],
                     "type": o.get("type", "unknown"),
                     "description": o.get("description", "")}
                    for o in (spec.get("outputs") or [])],
        "tests": spec.get("tests", ["No test"]),
        "fromversion": spec.get("fromversion", "6.10.0"),
    }
    for optional in ("marketplaces", "supportedModules", "tags"):
        if spec.get(optional):
            playbook[optional] = spec[optional]
    return playbook


EXAMPLE = {
    "id": "Example - Enrich And Close",
    "name": "Example - Enrich And Close",
    "description": "Minimal three-task example showing the spec shape.",
    # Bound to the trigger rather than left undefaulted. The minimal example is
    # where an author starts, so an example that emits WARN-013 teaches the
    # defect the hard rule exists to prevent -- and it did, until an evaluation
    # run pointed out that the bundle's own starting point broke its own rule.
    # The issue-side name is unverifiable, which is what WARN-014 records; that
    # is the honest state, not a defect to design away.
    "inputs": [{"key": "FileSHA256", "description": "Hash to enrich.",
                "required": True,
                "value": {"ctx": "issue.file_sha256.[0]"}}],
    "outputs": [{"contextPath": "DBotScore.Score", "type": "number",
                 "description": "Reputation score."}],
    "tasks": [
        {"id": "0", "type": "start", "next": {"#none#": ["1"]}},
        {"id": "1", "type": "regular", "name": "Enrich the file",
         "description": "Reputation lookup on the delivered file.",
         "command": "file", "args": {"file": {"ctx": "inputs.FileSHA256"}},
         "next": {"#none#": ["2"]}},
        {"id": "2", "type": "title", "name": "Done"},
    ],
}


def main(argv):
    ap = argparse.ArgumentParser(description="Scaffold a playbook from a spec.")
    ap.add_argument("spec", nargs="?", help="path to the JSON spec, or - for stdin")
    ap.add_argument("-o", "--output", help="write the playbook here")
    ap.add_argument("--print", dest="to_stdout", action="store_true",
                    help="write the playbook to stdout")
    ap.add_argument("--example", action="store_true", help="print an example spec")
    ap.add_argument("--no-lint", action="store_true",
                    help="skip the self-gate and write unchecked (for debugging a spec)")
    args = ap.parse_args(argv[1:])

    if args.example:
        print(json.dumps(EXAMPLE, indent=2))
        return 0
    if not args.spec:
        ap.print_help()
        return 1

    text = sys.stdin.read() if args.spec == "-" else Path(args.spec).read_text(encoding="utf-8")
    try:
        spec = json.loads(text)
    except json.JSONDecodeError as exc:
        print(f"[FAIL] spec is not valid JSON: {exc}")
        return 1
    try:
        playbook = build(spec)
    except SpecError as exc:
        print(f"[FAIL] {exc}")
        return 1

    emitted = _pbyaml.dump(playbook)
    destination = args.output
    if destination is None and not args.to_stdout:
        safe = str(playbook["name"]).replace(" ", "_").replace("/", "-")
        destination = f"playbook-{safe}.yml"

    if args.no_lint:
        if destination:
            Path(destination).write_text(emitted, encoding="utf-8")
        if args.to_stdout:
            sys.stdout.write(emitted)
        return 0

    # The gate runs BEFORE anything is written. Up to 0.20.0 this wrote the destination,
    # linted it and exited 1, while two reference pages said it gated first: a failing
    # re-scaffold replaced the last good playbook with one that failed its own gate, and
    # a build that did not check the exit code shipped it. The spec is the source and the
    # playbook the artefact, and an artefact that fails its own gate is not one.
    with tempfile.TemporaryDirectory() as scratch:
        check_path = Path(scratch) / "scaffold_check.yml"
        check_path.write_text(emitted, encoding="utf-8")
        findings, stats = lint_playbook.lint(str(check_path))

    n_err = len(findings.errors)
    n_warn = len(findings.warnings)
    for item in findings.items:
        where = f" task {item['task']}" if item["task"] else ""
        print(f"  [{item['severity']:5}] {item['code']:<9}{where:>9}  {item['message']}",
              file=sys.stderr)
    summary = (f"{stats.get('tasks', 0)} tasks, {stats.get('context_refs', 0)} context "
               f"references, {n_err} error(s), {n_warn} warning(s)")
    if n_err:
        kept = f"; {destination} is left as it was" if destination else ""
        printed = ("; nothing printed (a file stdout was redirected into is already empty, "
                   "so write with -o to keep the last good one)") if args.to_stdout else ""
        print(f"[FAIL] {summary}; nothing written{kept}{printed}. Fix the spec, or re-run "
              f"with --no-lint to write it unchecked", file=sys.stderr)
        return 1
    if destination:
        Path(destination).write_text(emitted, encoding="utf-8")
    if args.to_stdout:
        sys.stdout.write(emitted)
    print(f"[OK] {summary}" + (f" -> {destination}" if destination else ""), file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
