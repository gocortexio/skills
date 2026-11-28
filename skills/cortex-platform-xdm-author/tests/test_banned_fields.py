# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Guards for the banned-field mechanism (assets/banned_fields.json, lint
ERR-029, references/banned-fields.md).

A banned field is a real Cortex XDM path that must never be assigned in a
MODEL rule because it belongs to an internal / non-event data model
(Cortex rejects it with 'not part of the selected data model'). These
tests keep the mechanism honest:

  1. Registry shape: banned_fields.json parses, every entry carries a
     path, a reason and an alternative, and no entry duplicates another.
  2. Schema exclusion: no banned path appears in references/xdm-schema.md
     (the schema lists only fields a MODEL rule may assign).
  3. Doc sync: the table in references/banned-fields.md lists exactly the
     registry entries, so the human view never drifts from the machine
     view.
  4. Regression guard: no reference file, worked example, SKILL.md or the
     MAPPED-header template contains an ASSIGNMENT to a banned path. A
     prose mention (a "never do this" warning) is fine; a code line that
     assigns the field is a regression. This guard covers every future
     registry entry automatically.
  5. Linter behaviour: the ERR-029 fixture fires ERR-029 and does NOT
     also fire ERR-020 (the ban message must win over "invented path").
  6. Mirror: the set is pinned at its membership, the page names the
     public spellbook image and the project's issue tracker, and no
     shipped file other than CHANGELOG.md names any other spellbook image.
"""

from __future__ import annotations

import importlib.util
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from _helpers import bundle_root, read_json, read_text  # noqa: E402

# The public routes to spellbook's copy of the registry.
SPELLBOOK_IMAGE = "gocortexio/spellbook:latest"
SPELLBOOK_ISSUES = "https://github.com/gocortexio/spellbook/issues"


def _registry():
    return read_json("assets/banned_fields.json")


def _banned_paths():
    return [e["path"] for e in _registry().get("banned", [])]


def _lint(fixture_name: str):
    """Run the bundled linter in-process on a fixture; return rule ids."""
    lint_path = bundle_root() / "scripts" / "lint_rule.py"
    spec = importlib.util.spec_from_file_location("lint_rule", lint_path)
    module = importlib.util.module_from_spec(spec)
    sys.path.insert(0, str(lint_path.parent))
    try:
        spec.loader.exec_module(module)
    finally:
        sys.path.pop(0)
    source = (bundle_root() / "tests" / "fixtures" / fixture_name).read_text(
        encoding="utf-8"
    )
    return [v["rule_id"] for v in module.lint(source)]


class TestRegistryShape(unittest.TestCase):
    def test_entries_complete_and_unique(self):
        entries = _registry().get("banned", [])
        self.assertTrue(entries, "banned_fields.json has no entries")
        seen = set()
        for e in entries:
            with self.subTest(path=e.get("path")):
                self.assertTrue(e.get("path"), "entry missing path")
                self.assertTrue(
                    e.get("reason"), f"{e.get('path')}: entry missing reason"
                )
                self.assertTrue(
                    e.get("alternative"),
                    f"{e.get('path')}: entry missing alternative",
                )
                self.assertNotIn(e["path"], seen, f"duplicate: {e['path']}")
                seen.add(e["path"])

    def test_paths_look_like_xdm_leaves(self):
        for path in _banned_paths():
            with self.subTest(path=path):
                self.assertRegex(path, r"^xdm\.[a-z0-9_.]+$")


class TestSchemaExclusion(unittest.TestCase):
    def test_banned_paths_absent_from_schema(self):
        schema = read_text("references/xdm-schema.md")
        for path in _banned_paths():
            with self.subTest(path=path):
                self.assertNotIn(
                    f"{path} --",
                    schema,
                    f"{path} is banned but still listed in xdm-schema.md",
                )


class TestDocSync(unittest.TestCase):
    def test_banned_fields_md_matches_registry(self):
        doc = read_text("references/banned-fields.md")
        doc_paths = set(re.findall(r"^\| `(xdm\.[a-z0-9_.]+)` \|", doc, re.M))
        self.assertEqual(
            doc_paths,
            set(_banned_paths()),
            "references/banned-fields.md table out of sync with "
            "assets/banned_fields.json",
        )


class TestNoBannedAssignmentsInDocs(unittest.TestCase):
    """No shipped reference, worked example, SKILL.md or the header
    template may ASSIGN a banned field. This is the guard that stops a
    banned field creeping back into recommended content."""

    def _assignment_re(self):
        alts = "|".join(re.escape(p) for p in _banned_paths())
        return re.compile(rf"^\s*(?:{alts})\s*=(?!=)", re.M)

    def test_no_assignments(self):
        root = bundle_root()
        scan = [root / "SKILL.md", root / "assets" / "modeling_header_template.xql"]
        scan += sorted((root / "references").rglob("*.md"))
        pattern = self._assignment_re()
        offenders = []
        for p in scan:
            text = p.read_text(encoding="utf-8")
            for m in pattern.finditer(text):
                line_no = text.count("\n", 0, m.start()) + 1
                offenders.append(f"{p.relative_to(root)}:{line_no}")
        self.assertFalse(
            offenders,
            "banned field assigned in shipped content: " + ", ".join(offenders),
        )


class TestLinterBehaviour(unittest.TestCase):
    def test_err029_fires_and_err020_stays_silent(self):
        ids = _lint("err029_banned_cloud_source_type.xql")
        self.assertIn("ERR-029", ids)
        self.assertNotIn(
            "ERR-020",
            ids,
            "banned path must yield the precise ERR-029 ban message, "
            "not the generic invented-path error",
        )


    def test_err029_refuses_the_target_user_group_boolean_only(self):
        ids = _lint("err029_banned_target_user_group.xql")
        self.assertEqual(
            ids.count("ERR-029"),
            1,
            "xdm.target.user.group is refused once; xdm.target.user.groups, "
            "the String array beside it, is a legitimate field",
        )
        self.assertNotIn("ERR-020", ids)


class TestRegistryIsMirrored(unittest.TestCase):
    def test_banned_set_membership_is_pinned(self):
        # Spellbook mirrors this registry as UNMAPPABLE_XDM_FIELDS (the full
        # set from its 1.25.9). Neither copy can see the other, so a new
        # entry here would pass every other test in this bundle while
        # spellbook's copy fell behind. This pin is what makes adding or
        # retiring an entry a deliberate change to both.
        self.assertEqual(
            set(_banned_paths()),
            {
                "xdm.source.cloud.source_type",
                "xdm.target.cloud.source_type",
                "xdm.intermediate.cloud.source_type",
                "xdm.target.user.group",
            },
            "The banned-field registry changed. Update this pin, and raise "
            "the same change on the spellbook project's issue tracker, "
            f"{SPELLBOOK_ISSUES}: spellbook mirrors the set as "
            "UNMAPPABLE_XDM_FIELDS "
            "(references/banned-fields.md, 'THE REGISTRY IS MIRRORED').",
        )

    def test_the_mirror_names_the_public_image_and_tracker(self):
        # A reader with only this bundle can pull the public image and can
        # open an issue; a local image name or a maintainer to message is
        # neither. The page names both public routes.
        page = read_text("references/banned-fields.md")
        self.assertIn(f"`{SPELLBOOK_IMAGE}`", page)
        self.assertIn(SPELLBOOK_ISSUES, page)

    def test_no_shipped_page_names_a_local_spellbook_image(self):
        # Every spellbook image a shipped file names is the public one.
        # CHANGELOG.md is history and keeps the names it recorded then.
        # Every file is read, fixtures and LICENSE included, and a registry
        # or namespace prefix of any depth is part of the name, so a name
        # written behind a registry host such as docker.io is caught.
        root = bundle_root()
        image = re.compile(r"(?<![\w/.-])(?:[\w.-]+/)*spellbook(?:-test)?:[\w.-]+")
        bad = []
        for path in sorted(root.rglob("*")):
            if not path.is_file() or path.name == "CHANGELOG.md":
                continue
            if any(part.startswith(".") or part == "__pycache__"
                   for part in path.relative_to(root).parts):
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            for m in image.finditer(text):
                if m.group(0) != SPELLBOOK_IMAGE:
                    rel = path.relative_to(root)
                    line = text.count("\n", 0, m.start()) + 1
                    bad.append(f"{rel}:{line} names {m.group(0)}")
        self.assertEqual(bad, [], f"name the public image {SPELLBOOK_IMAGE}")

if __name__ == "__main__":
    unittest.main()
