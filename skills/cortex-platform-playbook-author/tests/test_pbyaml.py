# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Behaviour of the playbook YAML reader and writer.

These fixtures pin the cases that were wrong in an early draft and that a
casual sample would not have surfaced. Each one is drawn from real corpus
content: double-quoted folding with backslash continuations, nested sequences
in condition filters, plain keys containing colons, non-breaking space
preservation, YAML 1.1 boolean resolution, and the anchor suppression the
emitter has to perform.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from _helpers import add_scripts_to_path  # noqa: E402

add_scripts_to_path()

import _pbyaml  # noqa: E402


class TestScalars(unittest.TestCase):
    def test_yaml_11_booleans(self):
        """A bare yes is the boolean true. The platform sees it that way and
        so must the reader, or it mis-describes real content."""
        got = _pbyaml.load("a: yes\nb: no\nc: 'yes'\nd: true\n")
        self.assertIs(got["a"], True)
        self.assertIs(got["b"], False)
        self.assertEqual(got["c"], "yes")
        self.assertIs(got["d"], True)

    def test_null_forms(self):
        got = _pbyaml.load("a:\nb: null\nc: ~\n")
        self.assertIsNone(got["a"])
        self.assertIsNone(got["b"])
        self.assertIsNone(got["c"])

    def test_numbers_and_strings(self):
        got = _pbyaml.load("a: -1\nb: 3.5\nc: '3'\nd: 0001\n")
        self.assertEqual(got["a"], -1)
        self.assertEqual(got["b"], 3.5)
        self.assertEqual(got["c"], "3")
        self.assertEqual(got["d"], 1)

    def test_non_breaking_space_survives(self):
        """YAML strips space and tab. Python's bare strip() also eats U+00A0,
        which two corpus playbooks carry inside a value."""
        got = _pbyaml.load("a: value\u00a0\n")
        self.assertEqual(got["a"], "value\u00a0")

    def test_block_scalar_chomping(self):
        text = "a: |-\n  one\n  two\nb: |\n  one\n"
        got = _pbyaml.load(text)
        self.assertEqual(got["a"], "one\ntwo")
        self.assertEqual(got["b"], "one\n")

    def test_double_quoted_backslash_continuation(self):
        """The editor wraps view payloads this way. A trailing backslash
        suppresses the folded break; joining with a space corrupts the JSON."""
        text = 'view: "{\\n  \\"x\\": 1,\\n \\\n  \\    \\"y\\": 2\\n}"\n'
        got = _pbyaml.load(text)
        self.assertIn('"x": 1', got["view"])
        self.assertIn('    "y": 2', got["view"])
        self.assertNotIn("  \n", got["view"].replace('\\n', ''))


class TestStructure(unittest.TestCase):
    def test_plain_key_with_colon(self):
        """Marketplace variants suffix the key. The separator is a colon
        followed by whitespace, not the first colon."""
        got = _pbyaml.load("description:xsoar: text here\nsimple:marketplacev2: other\n")
        self.assertEqual(got["description:xsoar"], "text here")
        self.assertEqual(got["simple:marketplacev2"], "other")

    def test_nested_sequence(self):
        """Condition filters are a list of lists."""
        text = ("filters:\n"
                "- - operator: isEqualString\n"
                "    left:\n"
                "      value:\n"
                "        simple: a\n")
        got = _pbyaml.load(text)
        self.assertIsInstance(got["filters"][0], list)
        self.assertEqual(got["filters"][0][0]["operator"], "isEqualString")
        self.assertEqual(got["filters"][0][0]["left"]["value"]["simple"], "a")

    def test_sequence_of_mappings(self):
        text = "inputs:\n- key: A\n  required: true\n- key: B\n  required: false\n"
        got = _pbyaml.load(text)
        self.assertEqual([i["key"] for i in got["inputs"]], ["A", "B"])
        self.assertIs(got["inputs"][0]["required"], True)

    def test_empty_flow_collections(self):
        got = _pbyaml.load("a: {}\nb: []\n")
        self.assertEqual(got["a"], {})
        self.assertEqual(got["b"], [])

    def test_explicit_key(self):
        """A key that picked up a trailing newline is emitted in the ? / : form.
        Two corpus playbooks carry one."""
        text = "args:\n  ? |\n    LongKeyName\n  : complex:\n      root: inputs.X\n"
        got = _pbyaml.load(text)
        key = [k for k in got["args"]][0]
        self.assertEqual(key.strip(), "LongKeyName")
        self.assertEqual(got["args"][key]["complex"]["root"], "inputs.X")


class TestEmission(unittest.TestCase):
    def test_no_anchors_for_shared_values(self):
        """Every task shares an empty timertriggers list. A general-purpose
        dumper turns that into &id001 / *id001; no corpus playbook has one."""
        shared = []
        doc = {"a": {"timertriggers": shared}, "b": {"timertriggers": shared}}
        out = _pbyaml.dump(doc)
        self.assertNotIn("&id", out)
        self.assertNotIn("*id", out)
        self.assertEqual(out.count("timertriggers: []"), 2)

    def test_reserved_words_are_quoted(self):
        out = _pbyaml.dump({"a": "yes", "b": "no", "c": "3", "d": "null"})
        self.assertIn("a: 'yes'", out)
        self.assertIn("b: 'no'", out)
        self.assertIn("c: '3'", out)
        self.assertIn("d: 'null'", out)

    def test_block_scalar_used_when_safe(self):
        out = _pbyaml.dump({"a": "one\ntwo"})
        self.assertIn("a: |-", out)

    def test_double_quoted_when_block_unsafe(self):
        """A first line starting with a space cannot be a block scalar without
        an explicit indentation indicator."""
        out = _pbyaml.dump({"a": " one\ntwo"})
        self.assertNotIn("a: |-", out)
        self.assertEqual(_pbyaml.load(out)["a"], " one\ntwo")

    def test_key_with_newline_stays_inline(self):
        out = _pbyaml.dump({"Key\n": "v"})
        self.assertEqual(_pbyaml.load(out), {"Key\n": "v"})

    def test_sequence_indent_matches_parent_key(self):
        out = _pbyaml.dump({"nexttasks": {"#none#": ["1"]}})
        self.assertIn("  '#none#':\n  - '1'", out)


class TestRoundTrip(unittest.TestCase):
    def test_example_playbook_round_trips(self):
        doc = {
            "id": "X", "version": -1, "tasks": {
                "0": {"id": "0", "taskid": "u", "type": "start",
                      "task": {"id": "u", "name": "", "type": "start"},
                      "nexttasks": {"#none#": ["1"]},
                      "timertriggers": [], "quietmode": 0,
                      "view": '{\n  "position": {\n    "x": 50,\n    "y": 50\n  }\n}'}},
            "inputs": [{"key": "A", "value": {}, "required": True,
                        "playbookInputQuery": None}],
        }
        self.assertEqual(_pbyaml.load(_pbyaml.dump(doc)), doc)


if __name__ == "__main__":
    unittest.main()
