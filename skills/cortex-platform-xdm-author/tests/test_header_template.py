# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Substring guards on the MAPPED-header template.

The MAPPED-header is mandatory on every rule the skill emits, and the
template at ``assets/modeling_header_template.xql`` is the shape every
agent will follow. If a required section is renamed or removed from the
template, every downstream rule loses the same section in lock-step, so
this test guards the template's required rows.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

# Make ``_helpers`` importable regardless of unittest invocation form.
sys.path.insert(0, str(Path(__file__).resolve().parent))

from _helpers import read_text  # noqa: E402


# Required substrings that MUST appear somewhere in the template.
# Loose substring match by design: section labels are stable enough to
# pin, but exact-line matching would fail on cosmetic edits (spacing,
# punctuation) without protecting anything substantive.
REQUIRED_SUBSTRINGS = [
    # Vendor / product / dataset identification
    "<Vendor>",
    "<Product>",
    "<vendor>_<product>_raw",
    # Description rubric
    "One-paragraph description",
    # Field-mapping section
    "ALERT / EVENT FIELD MAPPING",
    # NOT MAPPED rubric -- sink for fields deliberately not mapped
    "NOT MAPPED",
    # Observer rubric -- every MODEL rule must set vendor + product
    "xdm.observer.vendor",
    "xdm.observer.product",
    # The observer law (2.19.0): the device's identity has a row of its
    # own, so it never falls into the party rows below, and a device that
    # IS a party is declared field by field, with its gate and role.
    "xdm.observer.name",
    "xdm.observer.unique_identifier",
    "OBSERVER AS PARTY",
    "gate <record-class temp>",
    "NOTES",
    "never the device that wrote the record",
    # Event classification rubric
    "xdm.event.type",
    # MODEL header line -- the rule's actual XQL opener
    "[MODEL: dataset=<vendor>_<product>_raw]",
    # SPDX licence line
    "SPDX-License-Identifier: AGPL-3.0-or-later",
    # GoCortexIO attribution
    "GoCortexIO",
]


class TestHeaderTemplate(unittest.TestCase):
    """Required substrings in assets/modeling_header_template.xql."""

    @classmethod
    def setUpClass(cls):
        cls.text = read_text("assets/modeling_header_template.xql")

    def test_required_substrings_present(self):
        for needle in REQUIRED_SUBSTRINGS:
            with self.subTest(substring=needle):
                self.assertIn(
                    needle,
                    self.text,
                    f"MAPPED-header template missing required substring: '{needle}'",
                )

    def test_starts_with_comment_block(self):
        # Mapped header begins as // comments -- the [MODEL: ...] line
        # appears later. Guards against a rewrite that drops the header
        # entirely.
        first_nonempty = next(
            (ln for ln in self.text.splitlines() if ln.strip()),
            "",
        )
        self.assertTrue(
            first_nonempty.startswith("//"),
            f"template should begin with a comment line; got: {first_nonempty!r}",
        )

    def test_ends_with_semicolon(self):
        # The XQL rule terminator. A template that doesn't end ; would
        # produce non-compiling rules.
        stripped = self.text.rstrip()
        self.assertTrue(
            stripped.endswith(";"),
            f"template must end with ';'; last 40 chars: {stripped[-40:]!r}",
        )

    def test_model_header_line_no_leading_pipe(self):
        # The first stage after [MODEL: ...] is `filter`, NOT `| filter`.
        # WARN-017 fires on a leading pipe. The template demonstrates
        # the correct shape.
        lines = self.text.splitlines()
        try:
            model_idx = next(i for i, ln in enumerate(lines) if ln.startswith("[MODEL:"))
        except StopIteration:
            self.fail("template has no [MODEL: ...] header line")
        # Find the next non-blank, non-comment line after [MODEL: ...].
        for ln in lines[model_idx + 1 :]:
            stripped = ln.strip()
            if not stripped or stripped.startswith("//"):
                continue
            self.assertFalse(
                stripped.startswith("|"),
                f"first stage after [MODEL:] must not have a leading pipe "
                f"(WARN-017); got: {stripped!r}",
            )
            break


class TestVersionStampsAgree(unittest.TestCase):
    """Every place the bundle writes its own version must agree with the
    SKILL.md frontmatter. The template's stamp sat at 1.8.24 through two
    releases while the frontmatter said 1.9.1, and 517 green tests did
    not notice, because the template test pinned structure only. A rule
    hand-authored from the template therefore carried a provenance
    version that named the wrong guidance -- which is the exact failure
    the provenance block exists to prevent."""

    @classmethod
    def setUpClass(cls):
        import re

        cls.re = re
        skill = read_text("SKILL.md")
        m = re.search(r"^version:\s*(\S+)\s*$", skill, re.MULTILINE)
        assert m, "SKILL.md frontmatter has no version line"
        cls.declared = m.group(1)
        cls.skill = skill

    def test_template_stamp_matches_frontmatter(self):
        text = read_text("assets/modeling_header_template.xql")
        found = self.re.findall(r'GOCORTEX_SKILLS_SKILL_VERSION="([^"]+)"', text)
        self.assertTrue(found, "template has no GOCORTEX_SKILLS_SKILL_VERSION line")
        for v in found:
            self.assertEqual(
                v, self.declared,
                f"assets/modeling_header_template.xql stamps {v!r} but SKILL.md "
                f"frontmatter declares {self.declared!r}",
            )

    def test_skill_md_prose_stamps_match_frontmatter(self):
        found = self.re.findall(
            r'GOCORTEX_SKILLS_SKILL_VERSION="([^"]+)"', self.skill
        )
        for v in found:
            if v.startswith("<"):      # an explicit placeholder is fine
                continue
            self.assertEqual(
                v, self.declared,
                f"SKILL.md shows a provenance version of {v!r} but its own "
                f"frontmatter declares {self.declared!r}",
            )

    # A version number SKILL.md cites as HISTORY, never as a stamp, with the
    # words that make it history. Anything else shaped like a version must
    # be the frontmatter's.
    _HISTORICAL = {
        "2.1.3": "the 2.1.3 `config` report",
        "1.9.1": "since 1.9.1",
    }

    def test_every_version_in_skill_md_is_the_frontmatter_version(self):
        # The provenance instruction told authors to stamp 2.16.0 while the
        # frontmatter said 2.17.3 (reported by the pack-building session,
        # 2026-10-31). The two tests above read only the quoted
        # GOCORTEX_SKILLS_SKILL_VERSION="..." form, so the bare literal in
        # the instruction went unseen.
        flat = " ".join(self.skill.split())
        for v in self.re.findall(r"(?<![\d.])(\d+\.\d+\.\d+)(?![\d.])", self.skill):
            if v == self.declared:
                continue
            with self.subTest(version=v):
                self.assertIn(
                    v, self._HISTORICAL,
                    f"SKILL.md names version {v!r} but its frontmatter declares "
                    f"{self.declared!r}; a stamp must be the frontmatter's, and "
                    "a historical citation must be listed here with its words",
                )
                self.assertIn(self._HISTORICAL[v], flat)

    def test_the_current_version_line_matches_frontmatter(self):
        m = self.re.search(r"The current version is (\S+?);", self.skill)
        self.assertTrue(m, "SKILL.md has no 'The current version is' line")
        self.assertEqual(m.group(1), self.declared)


if __name__ == "__main__":
    unittest.main()
