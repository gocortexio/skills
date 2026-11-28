# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""File-level integrity guards for the bundle.

  - Required top-level files present.
  - Source files decode as UTF-8 and carry an SPDX licence header.
  - SKILL.md frontmatter keeps its leading marker and declares the expected
    keys, with the version matching what SKILL.md's prose claims.
  - LICENSE holds the AGPL text.
  - No non-ASCII glyphs (em-dash, arrow, smart quote) in prose outside fenced
    code blocks, and no markdown emphasis in prose: the engineering style
    forbids both.
  - Every reference file linked from SKILL.md exists.
  - No `playbook_tasks` query printed in a page names `issue_id`.
"""

from __future__ import annotations

import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from _helpers import (GENERATED_DIRS, bundle_root, iter_source_files,  # noqa: E402
                      read_text)

sys.path.insert(0, str(bundle_root() / "scripts"))
import lint_playbook  # noqa: E402

REQUIRED_FILES = ["SKILL.md", "README.md", "CHANGELOG.md", "LICENSE",
                  "scripts/_pbyaml.py", "scripts/_index.py",
                  "scripts/lookup_command.py", "scripts/lint_playbook.py",
                  "scripts/scaffold_playbook.py",
                  "assets/command_index.json.gz", "assets/builtin_commands.json",
                  "assets/operators.json", "assets/task_defaults.json",
                  "assets/example_spec.json"]

SPDX_MARKER = "SPDX-License-Identifier: AGPL-3.0-or-later"
SPDX_HEADER_WINDOW = 10
SPDX_EXEMPT = {"LICENSE", "SKILL.md"}
AGPL_FIRST_LINE_MARKER = "GNU AFFERO GENERAL PUBLIC LICENSE"

FENCE_RE = re.compile(r"```.*?```", re.DOTALL)
INLINE_CODE_RE = re.compile(r"`[^`]*`")
NON_ASCII_RE = re.compile(r"[^\x00-\x7f]")
EMPHASIS_RE = re.compile(r"(?<![\w\\])(\*\*|__)(?=\S)")


def _prose(text):
    """Markdown with fenced blocks and inline code removed."""
    return INLINE_CODE_RE.sub("", FENCE_RE.sub("", text))


class TestSourceWalk(unittest.TestCase):
    """The walk every other guard in this file depends on.

    Without this the suite passed on a clean checkout and failed on every SECOND consecutive
    run: `rglob` picked up `.pytest_cache/README.md`, which pytest writes itself, and which has
    no SPDX header and uses markdown emphasis. Two guards duly reported a defect in a file no
    author wrote, in the one suite whose job is to be trusted about the bundle's contents.
    """

    def test_generated_directories_are_excluded(self):
        """Plants its OWN probe rather than relying on `.pytest_cache` already existing.

        The first draft asserted that cache directory was present, which made the test pass or
        fail depending on whether pytest had written one yet -- order-dependence, the exact
        fault being fixed, reintroduced by the test for it. A probe this test creates is true
        on the first run and every run after.
        """
        probe_dir = bundle_root() / "__pycache__"
        probe = probe_dir / "integrity_probe.md"
        pre_existing = probe_dir.is_dir()
        probe_dir.mkdir(exist_ok=True)
        probe.write_text("no SPDX header, and **emphasis** too\n")
        try:
            walked = list(iter_source_files())
            self.assertTrue(walked, "the walk returned nothing, so it proves nothing")
            self.assertNotIn(probe, walked, "a generated directory reached the walk")
            for p in walked:
                self.assertFalse(
                    GENERATED_DIRS & set(p.parts),
                    f"{p} sits in a generated directory and is not ours to check",
                )
        finally:
            probe.unlink()
            if not pre_existing:
                probe_dir.rmdir()

    def test_the_walk_still_reaches_real_sources(self):
        """A walk that excluded everything would pass the test above and check nothing."""
        names = {p.name for p in iter_source_files()}
        self.assertIn("README.md", names)
        self.assertIn("lint_playbook.py", names)


class TestRequiredFiles(unittest.TestCase):
    def test_present(self):
        root = bundle_root()
        for rel in REQUIRED_FILES:
            with self.subTest(file=rel):
                self.assertTrue((root / rel).is_file(), f"missing {rel}")

    def test_licence_is_agpl(self):
        self.assertIn(AGPL_FIRST_LINE_MARKER, read_text("LICENSE"))


class TestSpdxHeaders(unittest.TestCase):
    def test_every_source_file_has_spdx(self):
        root = bundle_root()
        for path in iter_source_files():
            rel = str(path.relative_to(root))
            if rel in SPDX_EXEMPT:
                continue
            with self.subTest(file=rel):
                head = "\n".join(
                    path.read_text(encoding="utf-8").splitlines()[:SPDX_HEADER_WINDOW])
                self.assertIn(SPDX_MARKER, head, f"{rel} has no SPDX header")

    def test_files_decode_as_utf8(self):
        for path in iter_source_files():
            with self.subTest(file=path.name):
                try:
                    path.read_text(encoding="utf-8")
                except UnicodeDecodeError as exc:
                    self.fail(f"{path} is not valid UTF-8: {exc}")


class TestFrontmatter(unittest.TestCase):
    def test_shape(self):
        text = read_text("SKILL.md")
        self.assertTrue(text.startswith("---\n"), "SKILL.md must open with ---")
        block = text.split("---", 2)[1]
        for key in ("name:", "description:", "version:", "license:"):
            self.assertIn(key, block, f"frontmatter missing {key}")
        self.assertIn("name: cortex-platform-playbook-author", block)
        self.assertIn("license: AGPL-3.0-or-later", block)

    def test_version_matches_prose(self):
        text = read_text("SKILL.md")
        block = text.split("---", 2)[1]
        version = re.search(r"^version:\s*(\S+)", block, re.M).group(1)
        self.assertIn(f"The current version is {version}", text,
                      "SKILL.md prose disagrees with the frontmatter version")
        self.assertIn(f"## {version}", read_text("CHANGELOG.md"),
                      "CHANGELOG.md has no entry for the declared version")


class TestTextHygiene(unittest.TestCase):
    def test_ascii_only_in_prose(self):
        root = bundle_root()
        for path in iter_source_files():
            rel = str(path.relative_to(root))
            with self.subTest(file=rel):
                found = NON_ASCII_RE.findall(_prose(path.read_text(encoding="utf-8")))
                self.assertEqual(found, [], f"{rel} carries non-ASCII prose: {found[:5]}")

    def test_no_markdown_emphasis_in_prose(self):
        root = bundle_root()
        for path in iter_source_files():
            if path.suffix != ".md":
                continue
            rel = str(path.relative_to(root))
            with self.subTest(file=rel):
                hits = EMPHASIS_RE.findall(_prose(path.read_text(encoding="utf-8")))
                self.assertEqual(hits, [], f"{rel} uses markdown emphasis in prose")


class TestRunHistoryQueries(unittest.TestCase):
    """A run-history query this bundle prints is one an author will paste into a tenant.

    `playbook_tasks` has no `issue_id` column: a query naming one is refused with `unknown
    field issue_id` (reported by the pack-building session), and a run's issue is
    `entity_id`. No query here named it when that was learned; this keeps it so.
    """

    DATASET_RE = re.compile(r"dataset\s*=\s*playbook_tasks\b")

    def test_no_playbook_tasks_query_names_issue_id(self):
        root = bundle_root()
        seen = 0
        for path in iter_source_files():
            if path.suffix != ".md":
                continue
            rel = str(path.relative_to(root))
            for block in FENCE_RE.findall(path.read_text(encoding="utf-8")):
                if not self.DATASET_RE.search(block):
                    continue
                seen += 1
                with self.subTest(file=rel):
                    self.assertNotRegex(block, r"\bissue_id\b",
                                        f"{rel} prints a playbook_tasks query naming issue_id; "
                                        "the dataset has none, use entity_id")
        self.assertGreater(seen, 0, "found no playbook_tasks query, so the guard checked nothing")


class TestReferenceLinks(unittest.TestCase):
    def test_every_linked_reference_exists(self):
        root = bundle_root()
        text = read_text("SKILL.md")
        for target in re.findall(r"\]\((references/[^)]+|assets/[^)]+)\)", text):
            with self.subTest(target=target):
                self.assertTrue((root / target).is_file(), f"SKILL.md links missing {target}")


if __name__ == "__main__":
    unittest.main()


class TestLawRegister(unittest.TestCase):
    """The laws, the codes, and SKILL.md's table must agree.

    The principle is that an exception the gate cannot check is not a control.
    This is the same idea pointed the other way. A law nobody can find in the
    register reads as a law the linter does not know about, and
    a code belonging to no law is a check nobody decided to make -- so the two
    lists are pinned to each other here rather than kept in step by hand.
    """

    def test_every_code_belongs_to_exactly_one_law(self):
        seen = {}
        for law, (_statement, codes) in lint_playbook.LAWS.items():
            for code in codes:
                self.assertNotIn(code, seen,
                                 f"{code} claimed by {seen.get(code)} and {law}")
                seen[code] = law
        self.assertEqual(sorted(seen), sorted(lint_playbook.CODES),
                         "every code must map to a law and every mapped code must exist")

    def test_unenforced_laws_name_no_code(self):
        for law, value in lint_playbook.LAWS_UNENFORCED.items():
            self.assertNotIn(law, lint_playbook.LAWS,
                             f"{law} is listed as both enforced and unenforced")
            self.assertEqual(len(value), 2, f"{law} must carry a statement and a reason")
            self.assertTrue(value[1].strip(), f"{law} must say WHY nothing enforces it")

    def test_law_ids_are_contiguous(self):
        ids = sorted(int(k[1:]) for k in
                     list(lint_playbook.LAWS) + list(lint_playbook.LAWS_UNENFORCED))
        self.assertEqual(ids, list(range(1, len(ids) + 1)),
                         "law numbers must have no gaps; a gap reads as a deleted law")

    def test_skill_md_states_the_register_counts(self):
        """The paragraph over the table said nineteen laws, two unenforced, and 39 codes
        while the register held 23, 7 and 42. Nothing read the sentence, so it drifted
        three times without a failure; the code count is now worded so it cannot, and
        the law counts are pinned here."""
        words = {n: w for n, w in enumerate(
            "zero one two three four five six seven eight nine ten eleven twelve "
            "thirteen fourteen fifteen sixteen seventeen eighteen nineteen twenty "
            "twenty-one twenty-two twenty-three twenty-four twenty-five twenty-six "
            "twenty-seven twenty-eight twenty-nine thirty".split())}
        enforced, unenforced = len(lint_playbook.LAWS), len(lint_playbook.LAWS_UNENFORCED)
        expected = (f"{words[enforced + unenforced].capitalize()} laws. "
                    f"{words[enforced].capitalize()} are enforced by a lint code and "
                    f"{words[unenforced]} have no check")
        self.assertIn(expected, read_text("SKILL.md"))
        self.assertNotRegex(read_text("SKILL.md"), r"\b\d+ codes\b",
                            "a numeric code count drifts; say 'every code'")

    def test_skill_md_table_matches_the_declaration(self):
        text = read_text("SKILL.md")
        listed = set(re.findall(r"^\|\s*\**(P\d+)\**\s*\|", text, re.M))
        declared = set(lint_playbook.LAWS) | set(lint_playbook.LAWS_UNENFORCED)
        self.assertEqual(listed, declared,
                         "SKILL.md's law table and the linter's register have drifted")

    # P23's second exception, worded once and pinned in every place that states it.
    P23_EXCEPTION = "the read itself was refused or its verdict has not yet SETTLED"
    P23_UNSETTLED = ("a source it reads is still behind, or the event is younger than the age "
                     "its settle rule waits for, the time-based form of a lag that a source's "
                     "latest timestamp cannot show")
    P23_WEIGHTS = ("The age half is OBSERVED once", "The source-behind half is REASONED")

    @staticmethod
    def _flat(text):
        return " ".join(text.split())

    def test_p23_states_both_exceptions_in_every_place(self):
        """P23 widened in 0.24.0 (K30, K31, 2026-11-08 note): an item whose verdict has not yet
        SETTLED -- a source still behind, or an event younger than its settle age -- is data in
        transit, and a drain may read newest first. The K30/K31 reply worded the exception "or a
        source it reads is still behind"; a review decision of 2026-11-08 (review findings F1 and
        F11) widened it to take in the age hold, and the owner accepted that wording on
        2026-11-11. The id check above passes whatever the statement
        says, so the wording is pinned here and a change in any one place fails: the second
        exception in all six places that state it (SKILL.md's row, the linter's statement and
        reason, the drain page's invariant paragraph, its EMPTY row and its data-in-transit row),
        and the refused-read exception in the four that state it (the row, the statement, the
        reason and the invariant paragraph). The cells of the EMPTY, REFUSED and data-in-transit
        rows, the reason's permissive handling of an unsettled item, and the weights the reason
        and the page give each half are pinned with them."""
        statement, reason = lint_playbook.LAWS_UNENFORCED["P23"]
        match = re.search(r"^\|\s*P23\s*\|([^|]+)\|", read_text("SKILL.md"), re.M)
        self.assertIsNotNone(match, "SKILL.md has no P23 row")
        row = match.group(1).strip()
        self.assertEqual(row, statement.rstrip("."),
                         "SKILL.md's P23 statement and the linter's have drifted")

        drain = read_text("references/drain-playbooks.md")
        para = re.search(r"^## The drain invariant\n\n(.*?)\n\n", drain, re.M | re.S)
        self.assertIsNotNone(para, "drain-playbooks.md lost its invariant paragraph")
        para = self._flat(para.group(1))
        lines = drain.splitlines()
        empty_rows = [ln for ln in lines if ln.startswith("| the read came back EMPTY")]
        refused_rows = [ln for ln in lines if ln.startswith("| the read was REFUSED")]
        transit_rows = [ln for ln in lines if ln.startswith("|") and "-- data in transit |" in ln]
        self.assertEqual(len(empty_rows), 1, "the drain page needs exactly one EMPTY row")
        self.assertEqual(len(refused_rows), 1, "the drain page needs exactly one REFUSED row")
        self.assertEqual(len(transit_rows), 1, "the drain page needs exactly one data-in-transit row")

        for name, text in (("SKILL.md row", row), ("linter statement", statement),
                           ("drain invariant", para)):
            with self.subTest(place=name):
                self.assertIn(self.P23_EXCEPTION, self._flat(text))
                self.assertIn(self.P23_UNSETTLED, self._flat(text))
        with self.subTest(place="linter reason"):
            self.assertIn("A REFUSED read is probably transient and is right to stop and retry.",
                          reason)
            self.assertIn("verdict has not yet SETTLED", reason)
            self.assertIn(self.P23_UNSETTLED, self._flat(reason))
            self.assertIn("may stay selectable until it settles, or be decided at once with what "
                          "could not yet be seen recorded in its marker", reason)
        with self.subTest(place="REFUSED row"):
            self.assertEqual(refused_rows[0], "| the read was REFUSED -- an error | probably not | "
                             "stopping and retrying next run is correct |")
        with self.subTest(place="data-in-transit row"):
            self.assertIn("its verdict has not yet SETTLED: " + self.P23_UNSETTLED, transit_rows[0])
            self.assertIn("| no, once it settles | do not mark and leave the item selectable, or "
                          "decide at once and record in its marker", transit_rows[0])
        with self.subTest(place="EMPTY row"):
            self.assertIn("and its verdict has SETTLED | yes | mark as unassessable",
                          empty_rows[0])
        self.assertIn("Nothing else is one.", para)

        for name, text in (("linter reason", reason), ("drain page", drain)):
            for weight in self.P23_WEIGHTS:
                with self.subTest(place=name, weight=weight):
                    self.assertIn(weight, self._flat(text))
        self.assertNotIn("reads oldest-first it is served FIRST", reason)
        self.assertIn("newest first", reason)
        self.assertIn("data in transit", reason)
