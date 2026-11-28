# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Behaviour of the linter, the scaffolder and the shipped assets.

The linter is checked by mutation rather than by assertion on a good file: a
clean result means nothing unless injecting each defect provokes the matching
code. Every error the bundle claims to catch gets an injected fixture here.
"""

from __future__ import annotations

import collections
import contextlib
import copy
import io
import json
import re
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from _helpers import (add_scripts_to_path, bundle_root, read_gzip_json,
                      read_json)  # noqa: E402

add_scripts_to_path()

import _index  # noqa: E402
import _pbyaml  # noqa: E402
import lint_playbook  # noqa: E402
import scaffold_playbook  # noqa: E402

SPEC = read_json("assets/example_spec.json")


def _lint_doc(doc):
    with tempfile.NamedTemporaryFile("w", suffix=".yml", delete=False,
                                     encoding="utf-8") as fh:
        fh.write(_pbyaml.dump(doc))
        path = fh.name
    try:
        return lint_playbook.lint(path)[0]
    finally:
        Path(path).unlink(missing_ok=True)


def _codes(findings):
    return {i["code"] for i in findings.items}


class TestAssets(unittest.TestCase):
    def test_command_index_loads(self):
        index = read_gzip_json("assets/command_index.json.gz")
        self.assertIn("commands", index)
        self.assertIn("scripts", index)
        self.assertGreater(len(index["commands"]), 10000)
        self.assertGreater(len(index["scripts"]), 1000)

    def test_known_command_shape(self):
        record = _index.get_command("xdr-endpoint-isolate")
        self.assertIsNotNone(record)
        self.assertFalse(record["d"])
        self.assertIn("endpoint_id", record["a"])
        self.assertIn("PaloAltoNetworksXDR.Isolation.endpoint_id", record["o"])

    def test_deprecated_command_names_replacement(self):
        self.assertTrue(_index.is_deprecated("xdr-isolate-endpoint"))
        self.assertEqual(_index.replacement_for("xdr-isolate-endpoint"),
                         "xdr-endpoint-isolate")

    def test_multi_brand_required_arguments_are_not_asserted(self):
        """The generic file command is provided by many brands; the union of
        required arguments across them is meaningless."""
        self.assertGreater(len(set(_index.get_command("file")["b"])), 10)
        self.assertEqual(_index.required_arguments("file"), set())

    def test_builtin_and_operator_assets(self):
        builtins = read_json("assets/builtin_commands.json")
        self.assertIn("setIncident", builtins["commands"])
        self.assertTrue(builtins["commands"]["setIncident"]["open_args"])
        operators = read_json("assets/operators.json")
        self.assertIn("isEqualString", operators["condition_operators"])
        self.assertIn("uniq", operators["transformers"])
        self.assertEqual(operators["reserved_branch_keys"],
                         ["#none#", "#default#", "#error#"])

    def test_operator_vocabulary_excludes_corpus_noise(self):
        """Shipped content contains UUIDs sitting in the operator field."""
        operators = read_json("assets/operators.json")
        for pool in ("condition_operators", "filter_operators", "transformers"):
            for name in operators[pool]:
                self.assertFalse(len(name) == 36 and name.count("-") == 4,
                                 f"{name} looks like a UUID, not an operator")

    def test_layout_geometry_matches_measurement(self):
        layout = read_json("assets/task_defaults.json")["layout"]
        self.assertEqual(layout["y_step"], 175)
        self.assertEqual(layout["x_step"], 215)


class TestScaffold(unittest.TestCase):
    def setUp(self):
        self.doc = scaffold_playbook.build(copy.deepcopy(SPEC))

    def test_continueonerror_alone_does_not_declare_an_error_path(self):
        """The scaffolder must not manufacture ERR-025.

        It used to default continueonerrortype to "errorPath", so a spec saying only
        "continueonerror": true -- exactly and only what references/context-and-dataflow.md
        tells an author to do for a task that fans out -- emitted a task declaring an error
        path with no #error# branch. It linted clean, because nothing read the key.

        The corpus settles the default: of 949 tasks that continue on error, 885 name no path
        at all and only 64 name errorPath. The empty string is also what the platform itself
        serialises, and what assets/task_defaults.json already carried.
        """
        spec = copy.deepcopy(SPEC)
        for task in spec["tasks"]:
            if task.get("id") == "12":
                task["continueonerror"] = True
                break
        else:
            self.fail("spec has no task 12 to mark")
        doc = scaffold_playbook.build(spec)
        emitted = doc["tasks"]["12"]
        self.assertIs(emitted["continueonerror"], True)
        self.assertEqual(emitted["continueonerrortype"], "",
                         "continueonerror alone must not declare an error path")
        self.assertNotIn("#error#", emitted.get("nexttasks") or {})
        self.assertNotIn("ERR-025", _codes(_lint_doc(doc)))

    def test_an_explicit_error_path_is_preserved(self):
        """Changing the default must not take the option away from an author who wants it."""
        spec = copy.deepcopy(SPEC)
        for task in spec["tasks"]:
            if task.get("id") == "12":
                task["continueonerror"] = True
                task["continueonerrortype"] = "errorPath"
                task.setdefault("next", {})["#error#"] = ["14"]
                break
        doc = scaffold_playbook.build(spec)
        self.assertEqual(doc["tasks"]["12"]["continueonerrortype"], "errorPath")
        self.assertIn("#error#", doc["tasks"]["12"]["nexttasks"])
        self.assertNotIn("ERR-025", _codes(_lint_doc(doc)))

    def test_example_spec_scaffolds_clean(self):
        findings = _lint_doc(self.doc)
        self.assertEqual(findings.errors, [], f"unexpected: {findings.errors}")
        # The worked example binds three inputs to the trigger, which is the
        # pattern SKILL.md prescribes, and no offline check can confirm that a
        # tenant's issue actually carries `hostname`, `filesha256` or
        # `destinationip`. WARN-014 on exactly those three is the CORRECT
        # result and this assertion is where that is pinned: the example is
        # otherwise clean, and the warning is the honesty rather than a defect.
        #
        # This test previously asserted no warnings at all, which quietly
        # encoded the assumption WARN-014 exists to break -- that a binding to
        # a guessed field name is as good as a confirmed one. An earlier
        # playbook built on that assumption shipped as a silent no-op.
        by_code = {}
        for w in findings.warnings:
            by_code.setdefault(w["code"], []).append(w)
        self.assertEqual(sorted(by_code), ["WARN-014"],
                         f"unexpected warning codes: {findings.warnings}")
        self.assertEqual(len(by_code["WARN-014"]), 3,
                         "the example has three issue-bound inputs, so three warnings")
        self.assertEqual(
            sorted(w["message"].split("issue field ")[1].split("'")[1]
                   for w in by_code["WARN-014"]),
            ["destinationip", "filesha256", "hostname"])

    def test_taskid_contract(self):
        for tid, task in self.doc["tasks"].items():
            self.assertEqual(task["taskid"], task["task"]["id"], f"task {tid}")
            self.assertEqual(str(task["id"]), str(tid))

    def test_deterministic(self):
        again = scaffold_playbook.build(copy.deepcopy(SPEC))
        self.assertEqual(_pbyaml.dump(self.doc), _pbyaml.dump(again))

    def test_refuses_deprecated_command(self):
        spec = copy.deepcopy(SPEC)
        for task in spec["tasks"]:
            if task.get("command") == "xdr-endpoint-isolate":
                task["command"] = "xdr-isolate-endpoint"
        with self.assertRaises(scaffold_playbook.SpecError) as ctx:
            scaffold_playbook.build(spec)
        self.assertIn("deprecated", str(ctx.exception))
        self.assertIn("xdr-endpoint-isolate", str(ctx.exception))

    def test_refuses_unknown_command(self):
        spec = copy.deepcopy(SPEC)
        spec["tasks"][3]["command"] = "xdr-endpoint-vaporise"
        with self.assertRaises(scaffold_playbook.SpecError):
            scaffold_playbook.build(spec)

    def test_refuses_blank_context_path(self):
        """An empty ``ctx`` is how a bad default reaches a playbook.

        It scaffolded to ``{"complex": {"root": ""}}``: a reference to nothing wearing
        the shape of a real one, which resolves to the empty string at run time rather
        than raising. It is the route that actually reaches the WARN-013 shape gap --
        an unfinished binding emits ``{}``, which was caught all along.
        """
        spec = copy.deepcopy(SPEC)
        for entry in spec["inputs"]:
            if entry["key"] == "FileSHA256":
                entry["value"] = {"ctx": ""}
        with self.assertRaises(scaffold_playbook.SpecError) as ctx:
            scaffold_playbook.build(spec)
        self.assertIn("path", str(ctx.exception))

    def test_layout_is_downward_and_compact(self):
        positions = {t: json.loads(v["view"])["position"]
                     for t, v in self.doc["tasks"].items()}
        for tid, task in self.doc["tasks"].items():
            for targets in (task.get("nexttasks") or {}).values():
                for target in targets:
                    self.assertGreater(positions[target]["y"], positions[tid]["y"],
                                       f"edge {tid} -> {target} does not point down")
        columns = sorted({p["x"] for p in positions.values()})
        steps = {b - a for a, b in zip(columns, columns[1:])}
        self.assertTrue(steps <= {215}, f"columns are not compact: {columns}")

    def test_no_two_tasks_share_a_position(self):
        """Join-centring pulls a task with several predecessors back to its
        leftmost parent, which can land it exactly on a sibling at the same
        depth. A task drawn on top of another is invisible, not just untidy."""
        seen = collections.defaultdict(list)
        for tid, task in self.doc["tasks"].items():
            point = json.loads(task["view"])["position"]
            seen[(point["x"], point["y"])].append(tid)
        clashes = {k: v for k, v in seen.items() if len(v) > 1}
        self.assertEqual(clashes, {}, f"tasks drawn on top of each other: {clashes}")

    def test_no_anchors_emitted(self):
        out = _pbyaml.dump(self.doc)
        self.assertNotIn("&id", out)
        self.assertNotIn("*id", out)


class TestLintCatchesDefects(unittest.TestCase):
    """Every injected defect must provoke its code. A linter that reports
    nothing on a good file proves nothing on its own."""

    def setUp(self):
        self.doc = scaffold_playbook.build(copy.deepcopy(SPEC))

    def _mutate(self, fn):
        doc = copy.deepcopy(self.doc)
        fn(doc)
        return _codes(_lint_doc(doc))

    def test_taskid_mismatch(self):
        self.assertIn("ERR-003", self._mutate(
            lambda d: d["tasks"]["12"].__setitem__("taskid", "0" * 36)))

    def test_id_key_mismatch(self):
        self.assertIn("ERR-004", self._mutate(
            lambda d: d["tasks"]["12"].__setitem__("id", "99")))

    def test_orphan_task(self):
        self.assertIn("ERR-005", self._mutate(
            lambda d: d["tasks"]["5"]["nexttasks"]["#none#"].remove("6")))

    def test_dangling_branch(self):
        self.assertIn("ERR-006", self._mutate(
            lambda d: d["tasks"]["13"].__setitem__("nexttasks", {"#none#": ["99"]})))

    def test_condition_label_without_branch(self):
        self.assertIn("ERR-008", self._mutate(
            lambda d: d["tasks"]["11"]["conditions"][0].__setitem__("label", "approved")))

    def test_default_only_branch(self):
        self.assertIn("ERR-010", self._mutate(
            lambda d: d["tasks"]["8"].__setitem__("nexttasks", {"#default#": ["18"]})))

    def test_error_path_declared_with_no_error_branch(self):
        """ERR-008's defect one key over. A task saying "on failure take the #error# branch"
        while having no such branch declares an outcome that lands nowhere, and until ERR-025
        nothing read the key, so the shape linted clean and installed."""
        self.assertIn("ERR-025", self._mutate(
            lambda d: d["tasks"]["12"].__setitem__("continueonerrortype", "errorPath")))

    def test_error_path_with_its_branch_is_clean(self):
        """The whole point of the check is that it fires on the BROKEN half only. 57 of the 64
        corpus tasks that name errorPath carry the branch; none of them should be reported."""
        def build(d):
            d["tasks"]["12"]["continueonerrortype"] = "errorPath"
            d["tasks"]["12"]["nexttasks"]["#error#"] = ["14"]
        self.assertNotIn("ERR-025", self._mutate(build))

    def test_continuing_on_error_without_declaring_a_path_is_clean(self):
        """The common shape stays clean: 885 of the 949 corpus tasks that continue on error
        never name a path. A check that flagged those would fire 126 times more often than the
        defect it exists for."""
        def build(d):
            d["tasks"]["12"]["continueonerror"] = True
            d["tasks"]["12"]["continueonerrortype"] = ""
        self.assertNotIn("ERR-025", self._mutate(build))

    def test_a_condition_declaring_an_error_path_with_no_branch_is_still_refused(self):
        """The gate that refused this shape before WARN-019 still refuses it: the declared path
        lands nowhere, whatever the task type. What changes on a condition is the advice, which
        must not be to build the branch. Task 8 is a condition."""
        doc = copy.deepcopy(self.doc)
        doc["tasks"]["8"]["continueonerrortype"] = "errorPath"
        items = _lint_doc(doc).items
        codes = {i["code"] for i in items}
        self.assertIn("ERR-025", codes)
        self.assertIn("WARN-019", codes)
        msg = next(i["message"] for i in items if i["code"] == "ERR-025")
        self.assertIn("Do not build the branch", msg)
        self.assertIn("P24", msg)

    def test_the_scaffolder_still_refuses_a_condition_with_an_unbuilt_error_path(self):
        spec = copy.deepcopy(SPEC)
        task = next(t for t in spec["tasks"] if str(t.get("id")) == "8")
        task["continueonerror"] = True
        task["continueonerrortype"] = "errorPath"
        doc = scaffold_playbook.build(spec)
        self.assertIn("ERR-025", _codes(_lint_doc(doc)))

    def test_an_error_branch_does_not_make_a_condition_decide(self):
        """#error# is not taken on a condition, so it cannot be what stops ERR-010 or ERR-009
        firing. Task 2 is a scripted condition; task 8 has a conditions block."""
        def default_and_error(d):
            d["tasks"]["8"]["nexttasks"] = {"#default#": ["18"], "#error#": ["18"]}
        codes = self._mutate(default_and_error)
        self.assertIn("ERR-010", codes)
        self.assertIn("WARN-019", codes)
        codes = self._mutate(lambda d: d["tasks"]["2"].__setitem__(
            "nexttasks", {"#error#": ["3"]}))
        self.assertIn("ERR-009", codes)

    def test_a_condition_with_its_error_branch_built_is_still_warned(self):
        """The probed shape: errorPath AND the branch, and the run still stopped at the
        condition. Building the branch is what does not help."""
        def build(d):
            d["tasks"]["8"]["continueonerror"] = True
            d["tasks"]["8"]["continueonerrortype"] = "errorPath"
            d["tasks"]["8"]["nexttasks"]["#error#"] = ["18"]
        codes = self._mutate(build)
        self.assertIn("WARN-019", codes)
        self.assertNotIn("ERR-025", codes)

    def test_an_error_branch_alone_on_a_condition_is_warned(self):
        self.assertIn("WARN-019", self._mutate(
            lambda d: d["tasks"]["8"]["nexttasks"].__setitem__("#error#", ["18"])))

    def test_continuing_on_error_alone_on_a_condition_is_not_warned(self):
        """72 corpus conditions set continueonerror with no error path, and that shape was not
        probed, so it is not flagged."""
        def build(d):
            d["tasks"]["8"]["continueonerror"] = True
            d["tasks"]["8"]["continueonerrortype"] = ""
        self.assertNotIn("WARN-019", self._mutate(build))

    def test_a_regular_task_error_route_is_not_warn_019(self):
        """The regular task is where the route IS taken, and it is where P24 sends the
        comparison."""
        def build(d):
            d["tasks"]["12"]["continueonerrortype"] = "errorPath"
            d["tasks"]["12"]["nexttasks"]["#error#"] = ["14"]
        self.assertNotIn("WARN-019", self._mutate(build))

    def test_warn_019_says_where_the_comparison_goes(self):
        doc = copy.deepcopy(self.doc)
        doc["tasks"]["8"]["nexttasks"]["#error#"] = ["18"]
        findings = _lint_doc(doc)
        items = [i for i in findings.items if i["code"] == "WARN-019"]
        self.assertTrue(items)
        text = " ".join(i["message"] for i in items)
        self.assertIn("regular task", text)
        self.assertIn("P24", text)
        # A warning, on one observation, and a code the register lists.
        self.assertTrue(all(i["severity"] == "WARN" for i in items), items)
        self.assertIn("WARN-019", lint_playbook.CODES)
        self.assertFalse([i for i in findings.items if i["severity"] != "WARN"])

    def test_warn_019_reads_a_padded_branch_key(self):
        self.assertIn("WARN-019", self._mutate(
            lambda d: d["tasks"]["8"]["nexttasks"].__setitem__(" #error# ", ["18"])))

    def test_warn_019_fires_on_a_scripted_condition(self):
        """Not probed: the cautious reading. Task 2 delegates to IsIntegrationAvailable."""
        self.assertIn("WARN-019", self._mutate(
            lambda d: d["tasks"]["2"]["nexttasks"].__setitem__("#error#", ["3"])))

    def _as_delete_context(self, doc, tid):
        task = doc["tasks"][tid]
        task["type"] = "regular"
        task["task"]["scriptName"] = "DeleteContext"
        task["task"]["script"] = "DeleteContext"
        task["task"]["iscommand"] = False
        task["scriptarguments"] = {"all": {"simple": "yes"}}

    def _first_task_id(self, doc):
        start = str(doc["starttaskid"])
        nxt = (doc["tasks"][start].get("nexttasks") or {})
        return [str(x) for v in nxt.values() for x in (v or [])][0]

    def test_delete_context_in_first_position_is_not_warned(self):
        """WARN-008 says all=yes discards every PRIOR task's output. A first task has none.

        Firing there reports a consequence that cannot happen, and it blocks the shape a drain
        needs: clearing context first is what stops a hand-started run marking records it never
        read. 18 of the 36 corpus uses sit in first position, so this is attested.
        """
        def build(d):
            self._as_delete_context(d, self._first_task_id(d))
        self.assertNotIn("WARN-008", self._mutate(build))

    def test_delete_context_later_in_the_graph_is_still_warned(self):
        """The exception is about POSITION and nothing else. Same task shape, later, still warns."""
        def build(d):
            start, first = str(d["starttaskid"]), self._first_task_id(d)
            later = [t for t in d["tasks"] if t not in (start, first)][3]
            self._as_delete_context(d, later)
        self.assertIn("WARN-008", self._mutate(build))

    def test_unknown_command(self):
        self.assertIn("ERR-011", self._mutate(
            lambda d: d["tasks"]["12"]["task"].__setitem__("script", "|||no-such-command")))

    def test_deprecated_command(self):
        self.assertIn("ERR-012", self._mutate(
            lambda d: d["tasks"]["12"]["task"].__setitem__(
                "script", "|||xdr-isolate-endpoint")))

    def test_missing_required_argument(self):
        codes = self._mutate(
            lambda d: d["tasks"]["10"].__setitem__(
                "scriptarguments", {"hashes": {"simple": "x"}}))
        self.assertIn("ERR-014", codes)
        self.assertIn("WARN-001", codes)

    def test_unresolved_context(self):
        self.assertIn("ERR-015", self._mutate(
            lambda d: d["tasks"]["12"]["scriptarguments"]["endpoint_id"].__setitem__(
                "complex", {"root": "Nowhere", "accessor": "ID"})))

    def test_unused_input(self):
        self.assertIn("ERR-016", self._mutate(
            lambda d: d["inputs"].append(
                {"key": "Unused", "value": {}, "required": False,
                 "description": "x", "playbookInputQuery": None})))

    def test_undeclared_input(self):
        self.assertIn("ERR-017", self._mutate(
            lambda d: d["tasks"]["3"]["scriptarguments"]["hostname"].__setitem__(
                "complex", {"root": "inputs.NotDeclared"})))

    def test_bad_view(self):
        self.assertIn("ERR-019", self._mutate(
            lambda d: d["tasks"]["3"].__setitem__("view", "not json")))

    def test_bad_starttaskid(self):
        self.assertIn("ERR-020", self._mutate(
            lambda d: d.__setitem__("starttaskid", "404")))

    def test_bad_task_type(self):
        self.assertIn("ERR-022", self._mutate(
            lambda d: d["tasks"]["3"].__setitem__("type", "wibble")))

    def test_overlapping_positions(self):
        self.assertIn("WARN-012", self._mutate(
            lambda d: d["tasks"]["16"].__setitem__(
                "view", d["tasks"]["13"]["view"])))

    def test_hardcoded_instance(self):
        self.assertIn("WARN-003", self._mutate(
            lambda d: d["tasks"]["3"]["scriptarguments"].__setitem__(
                "using", {"simple": "MyJiraInstance"})))

    def test_input_without_default(self):
        """Stripping an input's default provokes WARN-013.

        The live failure this guards: an undefaulted input resolves to the empty
        string rather than raising, so a ${inputs.X} interpolated into an XQL
        argument splices nothing into the query and the engine rejects it at a
        line the author never wrote.
        """
        def strip_default(d):
            for i in d["inputs"]:
                if i["key"] == "FileSHA256":
                    i["value"] = {}
        self.assertIn("WARN-013", self._mutate(strip_default))


class TestInputDefaultDepth(unittest.TestCase):
    """WARN-013 is judged on the PAYLOAD, never on the wrapper.

    Found by comparing this linter against a release gate that implements the same
    rule. Both implement it; this one short-circuited on
    ``isinstance(value, dict) and value``, so any wrapper with a key in it counted as a
    default whatever it held. ``{}`` and ``{"simple": ""}`` are the same empty string to
    the platform, and only the first looks empty to a truth test, which is why the naive
    check looked sufficient: the defect that prompted WARN-013 happened to serialise as
    ``{}``.

    The table is the point. Two implementations of one rule with nothing comparing them
    is how the divergence survived a release, and the shapes have to be enumerated --
    a prose assertion is what was already there.
    """

    RESOLVES_EMPTY = [
        ("no value key at all", None),
        ("an empty string", ""),
        ("an empty mapping, what the scaffolder emits unfinished", {}),
        ("an empty list", []),
        ("a simple wrapper round nothing", {"simple": ""}),
        ("a simple wrapper round whitespace", {"simple": "   "}),
        ("a simple wrapper round null", {"simple": None}),
        ("a complex wrapper round nothing", {"complex": {}}),
        ("a complex reference with a blank root", {"complex": {"root": ""}}),
        ("a complex reference with an accessor but no root",
         {"complex": {"accessor": "username.[0]"}}),
        ("a ctx shorthand written straight into the YAML", {"ctx": ""}),
    ]

    IS_A_REAL_DEFAULT = [
        ("a literal string", {"simple": "120"}),
        ("a literal zero, which is a legitimate lookahead window", {"simple": 0}),
        ("a literal false", {"simple": False}),
        ("a trigger-bound reference",
         {"complex": {"root": "issue", "accessor": "username.[0]"}}),
        ("a root-only reference, since an accessor is optional",
         {"complex": {"root": "issue"}}),
        ("a bare scalar", "30 days"),
        ("a bare zero", 0),
    ]

    def test_shapes_that_resolve_empty(self):
        for label, value in self.RESOLVES_EMPTY:
            with self.subTest(shape=label):
                self.assertTrue(
                    lint_playbook._default_resolves_empty(value),
                    f"{value!r} resolves to the empty string but reads as a default")

    def test_shapes_that_are_real_defaults(self):
        """A falsy literal is a REAL default and must pass.

        A truth test refuses ``0`` and ``false``, which blocks correct content: the
        author of a zero-minute window is left with no way to comply.
        """
        for label, value in self.IS_A_REAL_DEFAULT:
            with self.subTest(shape=label):
                self.assertFalse(
                    lint_playbook._default_resolves_empty(value),
                    f"{value!r} is a real default and must not be reported")

    def test_a_wrapper_round_nothing_reaches_warn_013(self):
        """End to end, not only the predicate: the shape that survived a release."""
        doc = scaffold_playbook.build(copy.deepcopy(SPEC))
        for entry in doc["inputs"]:
            if entry["key"] == "FileSHA256":
                entry["value"] = {"simple": ""}
        self.assertIn("WARN-013", _codes(_lint_doc(doc)))

    def test_the_worked_example_stays_quiet(self):
        """The deepened check must not fire on good content, or it teaches nothing."""
        doc = scaffold_playbook.build(copy.deepcopy(SPEC))
        self.assertNotIn("WARN-013", _codes(_lint_doc(doc)))


class TestIssueContext(unittest.TestCase):
    """The Cortex Platform trigger root, and defaults bound to it."""

    def test_issue_is_a_server_root(self):
        roots = _index.server_roots()
        for name in ("issue", "issues", "incident", "alert"):
            self.assertIn(name, roots)

    def test_issue_reference_resolves(self):
        """A reference to the trigger needs no upstream task producing it.

        Before this was known, the linter raised ERR-015 on issue.username.[0]
        and the scaffolder refused to emit, which pushed the author towards
        inventing a playbook input for a value the trigger already carried.
        """
        spec = {"id": "P", "name": "P", "description": "d", "inputs": [],
                "outputs": [], "tasks": [
                    {"id": "0", "type": "start", "next": {"#none#": ["1"]}},
                    {"id": "1", "type": "regular", "name": "Keep the actor",
                     "description": "d", "script": "Set",
                     "args": {"key": {"simple": "Actor"},
                              "value": {"ctx": "issue.username.[0]"}},
                     "next": {"#none#": ["2"]}},
                    {"id": "2", "type": "title", "name": "Done"}]}
        findings = _lint_doc(scaffold_playbook.build(spec))
        self.assertNotIn("ERR-015", _codes(findings))
        self.assertEqual(findings.errors, [])

    def test_context_default_emits_a_complex_reference(self):
        """An input default may be a reference, not only a literal."""
        spec = {"id": "P", "name": "P", "description": "d",
                "inputs": [{"key": "Actor", "required": True, "description": "d",
                            "value": {"ctx": "issue.username.[0]"}},
                           {"key": "Minutes", "description": "d", "value": 120}],
                "outputs": [], "tasks": [
                    {"id": "0", "type": "start", "next": {"#none#": ["1"]}},
                    {"id": "1", "type": "regular", "name": "Keep them",
                     "description": "d", "script": "Set",
                     "args": {"key": {"simple": "K"},
                              "value": {"simple": "${inputs.Actor}/${inputs.Minutes}"}},
                     "next": {"#none#": ["2"]}},
                    {"id": "2", "type": "title", "name": "Done"}]}
        doc = scaffold_playbook.build(spec)
        by_key = {i["key"]: i["value"] for i in doc["inputs"]}
        self.assertEqual(by_key["Actor"],
                         {"complex": {"root": "issue", "accessor": "username.[0]"}})
        self.assertEqual(by_key["Minutes"], {"simple": "120"})
        self.assertNotIn("WARN-013", _codes(_lint_doc(doc)))


def _issue_bound_spec(field):
    """One input whose default reads `issue.<field>.[0]`, and one task using it."""
    return {"id": "P", "name": "P", "description": "d",
            "inputs": [{"key": "SourceIP", "description": "d",
                        "value": {"ctx": f"issue.{field}.[0]"}}],
            "outputs": [], "tasks": [
                {"id": "0", "type": "start", "next": {"#none#": ["1"]}},
                {"id": "1", "type": "regular", "name": "Keep the address",
                 "description": "d", "script": "Set",
                 "args": {"key": {"simple": "Address"},
                          "value": {"simple": "${inputs.SourceIP}"}},
                 "next": {"#none#": ["2"]}},
                {"id": "2", "type": "title", "name": "Done"}]}


class TestIssueAddressFields(unittest.TestCase):
    """0.22.0: an address lands on the issue under its alert column's side.

    The pack-building session saw nine issues from one pack's correlations on one
    tenant: the caller, which those queries emit only under xdm.source, appeared
    under xdmtargetipv4 and xdmtargetipv6, no xdmsourceipv6 appeared although the
    query emitted xdm.source.ipv6, and a release binding issue.action_remote_ip.[0]
    stopped every IPv4 run at its guard. Which address key filled which field was
    not seen, because those rules map one address under both the Local and the
    Remote keys. Before WARN-018, the linter called xdmsourceipv6 "very likely
    right" and gave an alert key the generic WARN-014 note. Replayed over that
    pack's playbook in five successive versions, WARN-018 fires on the four that
    bound one of these names and not on the current one.
    """

    def _issue_warnings(self, spec):
        findings = _lint_doc(scaffold_playbook.build(spec))
        self.assertEqual(findings.errors, [], findings.errors)
        return [w for w in findings.warnings
                if w["code"] in ("WARN-014", "WARN-017", "WARN-018")]

    def _warn_codes(self, field):
        return [w["code"] for w in self._issue_warnings(_issue_bound_spec(field))]

    def test_an_alert_fields_address_key_bound_as_an_issue_field_is_warned(self):
        for key in ("action_remote_ip", "action_remote_ip_v6",
                    "action_local_ip", "action_local_ip_v6", "Action_Remote_IP"):
            with self.subTest(key=key):
                hits = self._issue_warnings(_issue_bound_spec(key))
                self.assertEqual([w["code"] for w in hits], ["WARN-018"])
                self.assertIn("one tenant", hits[0]["message"],
                              "the note records one tenant, not the platform")

    def test_xdmsourceipv6_is_warned_and_not_called_very_likely_right(self):
        hits = self._issue_warnings(_issue_bound_spec("xdmsourceipv6"))
        self.assertEqual([w["code"] for w in hits], ["WARN-018"])
        self.assertIn("xdmtargetipv6", hits[0]["message"])
        self.assertIn("one tenant", hits[0]["message"])

    def test_a_task_argument_reading_the_key_is_warned_too(self):
        """A single-defect mutation: a second task reads the key while the input
        stays bound to a name that resolved and stays used, so the file raises no
        error and the only change is the binding the task reads."""
        spec = _issue_bound_spec("xdmtargetipv4")
        spec["tasks"][1]["next"] = {"#none#": ["3"]}
        spec["tasks"].insert(2, {
            "id": "3", "type": "regular", "name": "Keep the remote key",
            "description": "d", "script": "Set",
            "args": {"key": {"simple": "Remote"},
                     "value": {"ctx": "issue.action_remote_ip.[0]"}},
            "next": {"#none#": ["2"]}})
        codes = sorted(w["code"] for w in self._issue_warnings(spec))
        self.assertEqual(codes, ["WARN-014", "WARN-018"])

    def test_the_names_that_resolved_stay_on_warn_014(self):
        """The control. The target pair and xdmsourceipv4 resolved on those issues;
        they remain names whose presence is a tenant question, nothing more."""
        for field in ("xdmtargetipv4", "xdmtargetipv6", "xdmsourceipv4"):
            with self.subTest(field=field):
                self.assertEqual(self._warn_codes(field), ["WARN-014"])

    def test_a_wider_action_prefix_is_not_the_test(self):
        """Nothing observed rules out an action_ field on another issue: the index
        lists core-get-issues taking action_remote_port and returning
        Core.Issue.action_file_macro_sha256. Only the four address keys are named,
        and an action_ field is not refused by prefix."""
        self.assertEqual(self._warn_codes("action_file_path"), ["WARN-014"])

    def test_warn_014_does_not_offer_alert_fields_to_confirm_a_name(self):
        """0.22.0 review. The non-XDM note told an author to check a name 'against a
        real issue or the rule's alert_fields mapping', which is how
        action_remote_ip came to be bound. An alert_fields key names an alert
        column, so the mapping cannot confirm an issue-side name."""
        hits = self._issue_warnings(_issue_bound_spec("action_remote_port"))
        self.assertEqual([w["code"] for w in hits], ["WARN-014"])
        message = hits[0]["message"]
        offered = re.search(r"check this against ([^.;]*)", message)
        self.assertIsNotNone(offered, message)
        self.assertIn("real issue", offered.group(1))
        self.assertNotIn("alert_fields", offered.group(1))

    def test_an_unflattened_ipv6_path_is_still_warn_017(self):
        """WARN-017 comes first: the dotted path names nothing on any issue at all.
        Its remedy, flatten the path, gives the name WARN-018 reports, so the note
        says so; an unflattened IPv4 path carries no such caveat."""
        hits = self._issue_warnings(_issue_bound_spec("xdm.source.ipv6"))
        self.assertEqual([w["code"] for w in hits], ["WARN-017"])
        self.assertIn("xdmsourceipv6", hits[0]["message"])
        self.assertIn("WARN-018", hits[0]["message"])
        control = self._issue_warnings(_issue_bound_spec("xdm.source.ipv4"))
        self.assertEqual([w["code"] for w in control], ["WARN-017"])
        self.assertNotIn("WARN-018", control[0]["message"])


class TestLintOnRealContent(unittest.TestCase):
    def test_branch_key_boolean_is_not_a_mismatch(self):
        """An unquoted yes: branch resolves to the boolean true under YAML 1.1
        while the label beside it is the string Yes. They match in fact."""
        doc = scaffold_playbook.build(copy.deepcopy(SPEC))
        task = doc["tasks"]["11"]
        task["nexttasks"] = {True: task["nexttasks"]["yes"],
                             "#default#": task["nexttasks"]["#default#"]}
        task["conditions"][0]["label"] = "Yes"
        self.assertNotIn("ERR-008", _codes(_lint_doc(doc)))

    def test_list_codes_covers_every_emitted_code(self):
        doc = scaffold_playbook.build(copy.deepcopy(SPEC))
        doc["tasks"]["12"]["task"]["script"] = "|||xdr-isolate-endpoint"
        for code in _codes(_lint_doc(doc)):
            self.assertIn(code, lint_playbook.CODES,
                          f"{code} is emitted but not documented in CODES")


# ------------------------------------------------ 0.21.0: the spec says what it means

def _loop_spec(first_loop=None, second_loop=None):
    """Two sub-playbook calls: one that may fan out, and one that must not.

    The pair is the point. Restoring forEach by task TYPE was reported to set it on every
    sub-playbook call in a pack, including the ones that call a writer once, and the result
    linted clean; only the spec knows which call is which.
    """
    first = {"id": "1", "type": "playbook", "name": "Assess each issue",
             "playbook": "Example - Assess One Issue",
             "args": {"IssueId": {"ctx": "inputs.IssueIds"}}, "next": {"#none#": ["2"]}}
    second = {"id": "2", "type": "playbook", "name": "Record the run once",
              "playbook": "Example - Record One Run",
              "args": {"Summary": {"simple": "done"}}, "next": {"#none#": ["3"]}}
    if first_loop is not None:
        first["loop"] = first_loop
    if second_loop is not None:
        second["loop"] = second_loop
    return {"id": "Example - Loop", "name": "Example - Loop", "description": "Loop key.",
            "inputs": [{"key": "IssueIds", "description": "Issues to assess.",
                        "value": {"ctx": "issue.issue_id"}}],
            "tasks": [{"id": "0", "type": "start", "next": {"#none#": ["1"]}}, first, second,
                      {"id": "3", "type": "title", "name": "Done"}]}


def _refusal(spec):
    """The SpecError text build() raises for a spec, or fail the test when it builds."""
    try:
        scaffold_playbook.build(spec)
    except scaffold_playbook.SpecError as exc:
        return str(exc)
    raise AssertionError("the spec built, and it should have been refused")


class TestLoopSpec(unittest.TestCase):
    """A spec can ask for loop.forEach, and the ask survives a re-scaffold.

    Up to 0.20.0 the scaffolder wrote every sub-playbook task's loop block by type with a fixed
    body. A spec carrying "loop" was dropped without a word, and a forEach added to the YAML by
    hand was lost on the next re-scaffold, which SKILL.md tells authors to prefer. The file
    linted clean either way.
    """

    DEFAULT = {"iscommand": False, "exitCondition": "", "wait": 1, "max": 100}

    def test_every_sub_playbook_task_keeps_the_default_block(self):
        doc = scaffold_playbook.build(_loop_spec())
        for tid in ("1", "2"):
            self.assertEqual(doc["tasks"][tid]["loop"], self.DEFAULT)

    def test_forEach_is_emitted_where_the_spec_asks_and_nowhere_else(self):
        doc = scaffold_playbook.build(_loop_spec({"forEach": True, "max": 250}))
        self.assertEqual(doc["tasks"]["1"]["loop"], dict(self.DEFAULT, max=250, forEach=True))
        self.assertEqual(list(doc["tasks"]["1"]["loop"])[-1], "forEach",
                         "the platform writes forEach last, on 59 of the 67 corpus blocks")
        self.assertNotIn("forEach", doc["tasks"]["2"]["loop"])

    def test_a_rescaffold_keeps_forEach(self):
        """Through the spec it survives a re-scaffold, and an unrelated edit that adds a task."""
        spec = _loop_spec({"forEach": True, "max": 100})
        first = _pbyaml.dump(scaffold_playbook.build(copy.deepcopy(spec)))
        again = _pbyaml.dump(scaffold_playbook.build(copy.deepcopy(spec)))
        self.assertEqual(first, again)
        edited = copy.deepcopy(spec)
        edited["tasks"][0]["next"] = {"#none#": ["4"]}
        edited["tasks"].append({"id": "4", "type": "title", "name": "Assess",
                                "next": {"#none#": ["1"]}})
        reloaded = _pbyaml.load(_pbyaml.dump(scaffold_playbook.build(edited)))
        looping = sorted(t for t, v in reloaded["tasks"].items()
                         if (v.get("loop") or {}).get("forEach") is True)
        self.assertEqual(looping, ["1"])

    def test_forEach_false_an_empty_loop_and_a_null_loop_emit_the_default(self):
        plain = _pbyaml.dump(scaffold_playbook.build(_loop_spec()))
        for loop in ({}, {"forEach": False}):
            with self.subTest(loop=loop):
                self.assertEqual(_pbyaml.dump(scaffold_playbook.build(_loop_spec(loop))), plain)
        spec = _loop_spec()
        spec["tasks"][1]["loop"] = None
        self.assertEqual(_pbyaml.dump(scaffold_playbook.build(spec)), plain)

    def test_a_null_loop_reads_as_absent_on_every_task_type(self):
        """Null is absent everywhere. It was accepted on a playbook task and refused on a title."""
        spec = _loop_spec()
        spec["tasks"][3]["loop"] = None
        scaffold_playbook.build(spec)

    def test_forEach_needs_a_max(self):
        """Stricter than the request, whose own example was {"forEach": true}. A shipped pack's
        loops came to carry the inherited 100 where its author had chosen a larger cap, so the
        cap is chosen in the spec rather than inherited."""
        self.assertIn("needs a max", _refusal(_loop_spec({"forEach": True})))
        self.assertEqual(scaffold_playbook.build(_loop_spec({"forEach": True, "max": 0}))
                         ["tasks"]["1"]["loop"]["max"], 0,
                         "max 0 sits on five corpus forEach loops, and is accepted")

    def test_refuses_a_loop_key_it_would_not_emit(self):
        for loop in ({"foreach": True}, {"exitCondition": "x"}, {"builtincondition": []},
                     {"scriptArguments": {}}, {"iscommand": True}):
            with self.subTest(loop=loop):
                self.assertIn("not supported", _refusal(_loop_spec(loop)))

    def test_refuses_a_loop_value_of_the_wrong_type(self):
        for loop in ({"forEach": "true", "max": 100}, {"forEach": True, "max": True},
                     {"forEach": True, "max": "250"}, {"forEach": True, "max": -1},
                     {"wait": 0}, {"wait": 1.5}, ["forEach"], False):
            with self.subTest(loop=loop), self.assertRaises(scaffold_playbook.SpecError):
                scaffold_playbook.build(_loop_spec(loop))

    def test_refuses_a_loop_on_any_other_task_type(self):
        """The message must not assume a command: it fires on title and condition tasks too."""
        spec = _loop_spec()
        spec["tasks"][3]["loop"] = {"forEach": True, "max": 100}
        message = _refusal(spec)
        self.assertIn("belongs on a playbook task", message)
        self.assertIn("'title'", message)
        self.assertNotIn("command", message)

    def test_every_loop_problem_is_reported_at_once(self):
        message = _refusal(_loop_spec({"forEach": True}, {"foreach": True}))
        self.assertIn("task 1:", message)
        self.assertIn("task 2:", message)

    def test_loop_keys_are_platform_vocabulary(self):
        """The spec may set a subset of what the platform writes, never a key it does not."""
        vocabulary = set(read_json("assets/operators.json")["loop_keys"])
        self.assertLessEqual(set(scaffold_playbook._LOOP_SPEC_KEYS), vocabulary)
        self.assertLessEqual(set(scaffold_playbook._LOOP_DEFAULT), vocabulary)

    def test_a_looped_playbook_lints_without_a_new_error(self):
        doc = scaffold_playbook.build(_loop_spec({"forEach": True, "max": 250}))
        self.assertEqual(_lint_doc(doc).errors, [])


class TestSpecKeysAreReadOrRefused(unittest.TestCase):
    """A task key the scaffolder does not read is refused, not dropped.

    Dropping is how a "loop" written into a spec vanished: exit 0, no forEach, and a playbook
    that linted clean. No spec this bundle's maintainers can see carries an unread key, so the
    refusal costs nothing that exists.
    """

    def test_an_unread_task_key_is_refused(self):
        spec = copy.deepcopy(SPEC)
        spec["tasks"][3]["separatecontext"] = True
        spec["tasks"][3]["argz"] = {}
        message = _refusal(spec)
        self.assertIn("task 3:", message)
        self.assertIn("'argz'", message)
        self.assertIn("'separatecontext'", message)

    def test_every_key_the_scaffolder_reads_is_accepted(self):
        """The set is the scaffolder's own reads: every one of them builds."""
        self.assertEqual(scaffold_playbook._TASK_KEYS, frozenset({
            "id", "type", "name", "description", "next", "command", "script", "playbook",
            "args", "conditions", "results", "form", "loop", "continueonerror",
            "continueonerrortype"}))
        scaffold_playbook.build(copy.deepcopy(SPEC))

    def test_a_form_on_any_other_task_type_is_refused(self):
        """`form` is a key the scaffolder reads, but only on a collection task. On a condition
        task it built without a word and emitted no form, the hole the refusal above closes."""
        form = {"title": "Approve", "questions": [{"label": "Isolate?"}]}
        for task_id, ttype in (("4", "condition"), ("3", "regular"), ("1", "title")):
            with self.subTest(ttype=ttype):
                spec = copy.deepcopy(SPEC)
                next(t for t in spec["tasks"] if t["id"] == task_id)["form"] = dict(form)
                message = _refusal(spec)
                self.assertIn(f"task {task_id}: 'form' belongs on a collection task", message)
                self.assertIn(repr(ttype), message)

    def test_a_null_form_reads_as_absent(self):
        """Guard, passes on 0.20.0 too. As a null loop does, on every task type."""
        spec = copy.deepcopy(SPEC)
        next(t for t in spec["tasks"] if t["id"] == "4")["form"] = None
        self.assertNotIn("form", scaffold_playbook.build(spec)["tasks"]["4"])

    def test_a_form_on_a_collection_task_is_emitted(self):
        """The control: the same key on the one type that reads it builds and is emitted."""
        spec = copy.deepcopy(SPEC)
        task = next(t for t in spec["tasks"] if t["id"] == "3")
        for key in ("command", "script", "args"):
            task.pop(key, None)
        task["type"] = "collection"
        task["form"] = {"title": "Approve", "questions": [{"label": "Isolate?"}]}
        self.assertEqual(scaffold_playbook.build(spec)["tasks"]["3"]["form"]["title"], "Approve")


class TestConditionClauseSpec(unittest.TestCase):
    """A condition clause with no op is refused, not defaulted.

    Up to 0.20.0 an omitted op became isNotEmpty and the playbook linted clean. isExists and
    isNotEmpty disagree on exactly the falsy values, so a default is wrong on the records that
    matter whenever the author meant the other one. The refusal names the task and both
    operators, because the message is the only migration note an author with an old spec sees.
    """

    @staticmethod
    def _spec_with_clause(mutate, task_id="4"):
        spec = copy.deepcopy(SPEC)
        task = next(t for t in spec["tasks"] if t["id"] == task_id)
        mutate(task["conditions"][0])
        return spec

    def test_refuses_a_condition_without_an_operator(self):
        message = _refusal(self._spec_with_clause(lambda c: c.pop("op")))
        self.assertIn("task 4: condition 0 has no 'op'", message)
        self.assertIn("isExists", message)
        self.assertIn('"op": "isNotEmpty"', message)

    def test_a_comparison_without_an_operator_is_not_steered_to_a_presence_test(self):
        """Task 8 compares DBotScore.Score with 3. isNotEmpty and isExists ignore the right
        operand, so recommending either there would be wrong advice."""
        message = _refusal(self._spec_with_clause(lambda c: c.pop("op"), task_id="8"))
        self.assertIn("task 8: condition 0 has no 'op'", message)
        self.assertIn("name the comparison", message)
        self.assertNotIn('"op": "isExists"', message)

    def test_refuses_a_blank_or_null_operator(self):
        """A blank op emitted `operator: ''` (WARN-005 only) and a null one `operator: null`
        with no finding at all."""
        for value in ("", "   ", None, 0):
            with self.subTest(op=value):
                self.assertIn("names no operator",
                              _refusal(self._spec_with_clause(
                                  lambda c: c.__setitem__("op", value))))

    def test_operator_typed_for_op_is_named(self):
        """The costly case: the author chose isExists and the default overruled it."""
        def retype(clause):
            del clause["op"]
            clause["operator"] = "isExists"
        message = _refusal(self._spec_with_clause(retype))
        self.assertIn("'operator': 'isExists'; the spec key is 'op'", message)

    def test_operator_beside_op_is_an_unread_key(self):
        """op won silently when both were present."""
        message = _refusal(self._spec_with_clause(lambda c: c.__setitem__("operator", "x")))
        self.assertIn("['operator'], which the scaffolder does not read", message)

    def test_a_misspelt_clause_key_is_refused(self):
        """"rigth" dropped the right operand without a word, and the playbook linted clean."""
        def misspell(clause):
            clause["rigth"] = "3"
        self.assertIn("'rigth'", _refusal(self._spec_with_clause(misspell)))

    def test_right_and_rightctx_together_are_refused(self):
        def both(clause):
            clause["right"] = "3"
            clause["rightctx"] = "DBotScore.Score"
        self.assertIn("both 'right' and 'rightctx'", _refusal(self._spec_with_clause(both)))

    def test_label_and_left_must_be_non_blank_strings(self):
        """A label of null emitted `label: null`, linted clean and left the branch
        unreachable; a missing label or left stopped on a bare KeyError."""
        for key in ("label", "left"):
            for value in (None, "", "  ", 3):
                with self.subTest(key=key, value=value):
                    self.assertIn(f"has {key!r}", _refusal(self._spec_with_clause(
                        lambda c: c.__setitem__(key, value))))
            with self.subTest(key=key, value="absent"):
                self.assertIn(f"has no {key!r}",
                              _refusal(self._spec_with_clause(lambda c: c.pop(key))))

    def test_right_must_be_a_literal_and_rightctx_a_path(self):
        """A right of null was emitted as the text 'None' and linted clean; a rightctx of null
        or 3 became a reference rooted at 'None' or '3'."""
        for value in (None, True, ["3"], {"simple": "3"}):
            with self.subTest(right=value):
                self.assertIn("is not a literal string or number", _refusal(
                    self._spec_with_clause(lambda c: c.__setitem__("right", value),
                                           task_id="8")))

        def rightctx(value):
            def mutate(clause):
                clause.pop("right", None)
                clause["rightctx"] = value
            return mutate
        for value in (None, "", "  ", 3):
            with self.subTest(rightctx=value):
                self.assertIn("'rightctx'", _refusal(
                    self._spec_with_clause(rightctx(value), task_id="8")))
        for value in ("3", 3, 2.5):
            with self.subTest(right=value):
                doc = scaffold_playbook.build(self._spec_with_clause(
                    lambda c: c.__setitem__("right", value), task_id="8"))
                clause = doc["tasks"]["8"]["conditions"][0]["condition"][0][0]
                self.assertEqual(clause["right"]["value"]["simple"], str(value))

    def test_a_space_at_either_end_is_refused(self):
        """An op, label, left or rightctx with a space at an end was emitted verbatim."""
        for key, value in (("op", " isNotEmpty"), ("op", "isNotEmpty "), ("label", "yes "),
                           ("left", " Endpoint.ID")):
            with self.subTest(key=key, value=value):
                self.assertIn(f"has {key!r} {value!r}, with a space at an end", _refusal(
                    self._spec_with_clause(lambda c: c.__setitem__(key, value))))

        def padded_rightctx(clause):
            clause.pop("right")
            clause["rightctx"] = "DBotScore.Score "
        self.assertIn("with a space at an end", _refusal(
            self._spec_with_clause(padded_rightctx, task_id="8")))

    def test_a_right_literal_keeps_its_spaces(self):
        """Guard, passes on 0.20.0 too. A literal may mean its spaces, so `right` is not trimmed."""
        doc = scaffold_playbook.build(
            self._spec_with_clause(lambda c: c.__setitem__("right", " 3 "), task_id="8"))
        clause = doc["tasks"]["8"]["conditions"][0]["condition"][0][0]
        self.assertEqual(clause["right"]["value"]["simple"], " 3 ")

    def test_conditions_must_be_a_list_of_objects(self):
        spec = copy.deepcopy(SPEC)
        spec["tasks"][4]["conditions"] = {"label": "yes"}
        self.assertIn("must be a list", _refusal(spec))
        spec["tasks"][4]["conditions"] = ["yes"]
        self.assertIn("is not an object", _refusal(spec))

    def test_every_clause_refusal_is_reported_at_once(self):
        spec = copy.deepcopy(SPEC)
        for task in spec["tasks"]:
            for clause in task.get("conditions") or []:
                clause.pop("op")
        message = _refusal(spec)
        for task_id in ("4", "8", "11"):
            self.assertIn(f"task {task_id}: condition 0 has no 'op'", message)

    def test_an_explicit_operator_is_emitted_verbatim(self):
        for op in ("isExists", "isNotEmpty", "general.isExists"):
            with self.subTest(op=op):
                doc = scaffold_playbook.build(
                    self._spec_with_clause(lambda c: c.__setitem__("op", op)))
                clause = doc["tasks"]["4"]["conditions"][0]["condition"][0][0]
                self.assertEqual(clause["operator"], op)

    def test_a_refused_clause_writes_no_file(self):
        """The refusal comes from build(), before main() writes anything."""
        spec = self._spec_with_clause(lambda c: c.pop("op"))
        with tempfile.TemporaryDirectory() as tmp:
            spec_path = Path(tmp) / "s.spec.json"
            out_path = Path(tmp) / "s.yml"
            spec_path.write_text(json.dumps(spec), encoding="utf-8")
            printed = io.StringIO()
            with contextlib.redirect_stdout(printed):
                code = scaffold_playbook.main(
                    ["scaffold_playbook.py", str(spec_path), "-o", str(out_path)])
            self.assertEqual(code, 1)
            self.assertIn("[FAIL] refusing to scaffold", printed.getvalue())
            self.assertFalse(out_path.exists())


def _operand(path, iscontext=True):
    node = {"value": {"simple": path}}
    if iscontext:
        node["iscontext"] = True
    return node


class TestOperandsAreReferences(unittest.TestCase):
    """A filter or condition operand written {value: {simple: path}, iscontext: true} reads
    context. Until 0.21.0 nothing walked it: an input read only by one was reported unused
    (ERR-016), and an operand naming nothing or naming an undeclared input was silent
    (ERR-015, ERR-017). Reported by the pack session with three one-line edits to a shipped
    playbook. The guards are marked. They pass on 0.20.0 too, because nothing walked operands
    then, so they discriminate against a walk widened into a false positive, not against
    0.20.0."""

    def setUp(self):
        self.doc = scaffold_playbook.build(copy.deepcopy(SPEC))

    def _mutate(self, fn):
        doc = copy.deepcopy(self.doc)
        fn(doc)
        return _codes(_lint_doc(doc))

    def _filter(self, doc, left, right):
        node = doc["tasks"]["12"]["scriptarguments"]["endpoint_id"]["complex"]
        node["filters"] = [[{"operator": "isEqualString", "left": left, "right": right}]]

    def _declare(self, doc, key):
        doc["inputs"].append({"key": key, "value": {"simple": "x"}, "required": False,
                              "description": "x", "playbookInputQuery": None})

    def _clause(self, doc, left):
        doc["tasks"]["4"]["conditions"][0]["condition"][0][0]["left"] = left

    def test_an_input_read_only_by_an_operand_is_used(self):
        def build(d):
            self._declare(d, "OnlyInAnOperand")
            self._filter(d, _operand("Endpoint.ID"), _operand("inputs.OnlyInAnOperand"))
        self.assertNotIn("ERR-016", self._mutate(build))

    def test_an_operand_naming_nothing_is_unresolved(self):
        self.assertIn("ERR-015", self._mutate(
            lambda d: self._filter(d, _operand("Endpoint.ID"), _operand("Nowhere.Path"))))

    def test_an_operand_naming_an_undeclared_input(self):
        self.assertIn("ERR-017", self._mutate(
            lambda d: self._filter(d, _operand("Endpoint.ID"), _operand("inputs.NotDeclared"))))

    def test_a_condition_operand_is_an_absolute_read(self):
        self.assertIn("ERR-017", self._mutate(
            lambda d: self._clause(d, _operand("inputs.NotDeclared"))))
        self.assertIn("ERR-015", self._mutate(
            lambda d: self._clause(d, _operand("Nowhere.Path"))))

    def test_an_input_on_a_filters_left_still_reads_the_input(self):
        """The one exception to "the left is relative": inputs.X under a root that is itself an
        input reads X. 1,364 corpus filter-left operands take this shape, every one under an
        inputs root."""
        def build(d):
            node = d["tasks"]["12"]["scriptarguments"]["endpoint_id"]["complex"]
            node["root"] = "inputs.EndpointHostname"
            node.pop("accessor", None)
            node["filters"] = [[{"operator": "isNotEmpty",
                                 "left": _operand("inputs.NotDeclared")}]]
        self.assertIn("ERR-017", self._mutate(build))

    def test_a_filters_left_operand_is_read_against_the_item(self):
        """Guard. `brand` under root `modules` is a field of the item, not a context root.
        Resolving the left operand as a root raised 108 false ERR-015 across the corpus."""
        codes = self._mutate(
            lambda d: self._filter(d, _operand("severity"), _operand("inputs.EndpointHostname")))
        self.assertNotIn("ERR-015", codes)
        self.assertNotIn("WARN-010", codes)

    def test_a_dt_selector_reads_the_path_before_it(self):
        """Guard. `File(val.Malicious).SHA256` reads File. Taking the head at the first dot
        gave `File(val` and a false ERR-015 on a correct read."""
        for path in ("File(val.Malicious).SHA256", "DBotScore(val.Score >= 3).Indicator",
                     "Endpoint.[0].ID"):
            with self.subTest(path=path):
                self.assertNotIn("ERR-015", self._mutate(
                    lambda d: self._clause(d, _operand(path))))
        self.assertNotIn("ERR-015", self._mutate(lambda d: self._filter(
            d, _operand("Endpoint.ID"), _operand("Endpoint(val.Hostname).ID"))))

    def test_an_input_field_names_the_input(self):
        """Guard. inputs.File.EntryID reads the input File. Taking the whole remainder as the
        key raised 309 false ERR-017 across the corpus once operands were walked."""
        def build(d):
            node = d["tasks"]["12"]["scriptarguments"]["endpoint_id"]["complex"]
            node["root"] = "inputs.EndpointHostname"
            node.pop("accessor", None)
            node["filters"] = [[{"operator": "isNotEmpty",
                                 "left": _operand("inputs.EndpointHostname.Name")}]]
        self.assertNotIn("ERR-017", self._mutate(build))

    def test_a_dot_path_is_not_resolved(self):
        """Guard. No corpus filter writes `.` on the left; whatever it means on a tenant, it
        is not a root to resolve."""
        codes = self._mutate(lambda d: self._filter(d, _operand("."), {"value": {"simple": "x"}}))
        self.assertNotIn("ERR-015", codes)

    def test_a_literal_operand_is_not_a_reference(self):
        """Guard. Without iscontext the value is a literal."""
        codes = self._mutate(lambda d: self._filter(
            d, _operand("Endpoint.ID"), _operand("inputs.NotDeclared", iscontext=False)))
        self.assertNotIn("ERR-017", codes)


def _producer_doc(producer, read_path):
    """A playbook whose task 1 is the producer under test and whose task 2 reads read_path."""
    spec = {"id": "P", "name": "P", "description": "d", "inputs": [], "outputs": [],
            "tasks": [
                {"id": "0", "type": "start", "next": {"#none#": ["1"]}},
                dict(producer, id="1", next={"#none#": ["2"]}),
                {"id": "2", "type": "regular", "name": "Read it", "description": "d",
                 "script": "Set", "args": {"key": {"simple": "Kept"},
                                           "value": {"ctx": read_path}},
                 "next": {"#none#": ["3"]}},
                {"id": "3", "type": "title", "name": "Done"}]}
    return scaffold_playbook.build(spec)


class TestProducersTheLinterNowSees(unittest.TestCase):
    """Four ways a task writes context with no output declaration.

    Walking operands without these would have newly failed 18 working upstream playbooks on
    reads these producers satisfy, so they ship in the same release. Each test has a control:
    the same read with the producer form removed is ERR-015, so the test discriminates.
    """

    def _read_codes(self, doc):
        return _codes(_lint_doc(doc))

    def test_answers_live_under_the_form_title(self):
        collection = {"type": "collection", "name": "Ask the analyst", "description": "d",
                      "form": {"title": "Approve isolation",
                               "questions": [{"label": "Isolate?", "type": "singleSelect",
                                              "options": ["Yes", "No"]}]}}
        self.assertNotIn("ERR-015", self._read_codes(
            _producer_doc(collection, "Approve isolation.Answers.0")))
        self.assertIn("ERR-015", self._read_codes(
            _producer_doc(collection, "Approve isolations.Answers.0")))

    def test_extend_context_writes_its_keys(self):
        command = {"type": "regular", "name": "Look the host up", "description": "d",
                   "command": "xdr-get-endpoints",
                   "args": {"hostname": {"simple": "h"},
                            "extend-context": {"simple": "RawHits=data.hits::Other=x"}}}
        self.assertNotIn("ERR-015", self._read_codes(_producer_doc(command, "RawHits.count")))
        self.assertIn("ERR-015", self._read_codes(_producer_doc(command, "NoHits.count")))

    def test_set_multiple_values_writes_its_keys_under_its_parent(self):
        """It has no `key` argument, which is the one the linter read."""
        script = {"type": "regular", "name": "Keep both", "description": "d",
                  "script": "SetMultipleValues",
                  "args": {"parent": {"simple": "Run"}, "keys": {"simple": "First, Second"},
                           "values": {"simple": "a,b"}}}
        self.assertNotIn("ERR-015", self._read_codes(_producer_doc(script, "Run.Second")))
        self.assertIn("ERR-015", self._read_codes(_producer_doc(script, "Elsewhere.Second")))

    def test_a_sub_playbook_named_by_id_alone_is_an_unresolvable_producer(self):
        """271 corpus playbook tasks carry playbookId and no playbookName."""
        doc = _producer_doc({"type": "playbook", "name": "Call it", "description": "d",
                             "playbook": "Example - Child"}, "ChildOutput.Value")
        inner = doc["tasks"]["1"]["task"]
        inner["playbookId"] = inner.pop("playbookName")
        codes = self._read_codes(doc)
        self.assertNotIn("ERR-015", codes)
        self.assertIn("WARN-010", codes)
        self.assertIn("WARN-011", codes)


class TestScaffolderGatesBeforeWriting(unittest.TestCase):
    """Two reference pages said the scaffolder self-gates before it writes. It wrote first,
    linted second and exited 1, so a failing re-scaffold replaced the last good playbook with a
    broken one. Now nothing is written unless the playbook lints clean, and --no-lint still
    writes."""

    def _run(self, spec, *extra):
        with tempfile.TemporaryDirectory() as d:
            spec_path = Path(d, "spec.json")
            spec_path.write_text(json.dumps(spec), encoding="utf-8")
            out = Path(d, "playbook.yml")
            out.write_text("previous\n", encoding="utf-8")
            stdout, stderr = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                rc = scaffold_playbook.main(["scaffold_playbook.py", str(spec_path),
                                             "-o", str(out), *extra])
            return rc, out.read_text(encoding="utf-8"), stdout.getvalue(), stderr.getvalue()

    def _failing_spec(self):
        spec = copy.deepcopy(SPEC)
        spec["inputs"].append({"key": "NeverRead", "description": "x", "value": "x"})
        return spec

    def test_a_failing_spec_leaves_the_destination_alone(self):
        rc, text, _, err = self._run(self._failing_spec())
        self.assertEqual(rc, 1)
        self.assertEqual(text, "previous\n")
        self.assertIn("1 error(s)", err, "a build greps this summary, so it stays")
        self.assertIn("nothing written", err)

    def test_print_emits_nothing_on_failure(self):
        """A shell redirect empties its target before the scaffolder runs, so the message
        points at -o, the route that keeps the last good file."""
        with tempfile.TemporaryDirectory() as d:
            spec_path = Path(d, "spec.json")
            spec_path.write_text(json.dumps(self._failing_spec()), encoding="utf-8")
            stdout, stderr = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                rc = scaffold_playbook.main(["scaffold_playbook.py", str(spec_path), "--print"])
            self.assertEqual(rc, 1)
            self.assertEqual(stdout.getvalue(), "")
            self.assertIn("-o", stderr.getvalue())
            self.assertEqual(sorted(p.name for p in Path(d).iterdir()), ["spec.json"])

    def test_no_lint_still_writes(self):
        rc, text, _, _ = self._run(self._failing_spec(), "--no-lint")
        self.assertEqual(rc, 0)
        self.assertNotEqual(text, "previous\n")

    def test_a_clean_spec_writes(self):
        rc, text, _, err = self._run(copy.deepcopy(SPEC))
        self.assertEqual(rc, 0)
        self.assertTrue(text.startswith("id: "))
        self.assertIn("[OK]", err)


if __name__ == "__main__":
    unittest.main()
