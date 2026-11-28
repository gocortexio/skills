# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Tests for the lookup_anchor.py forward / reverse / related modes and
the shared helpers that back them."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

from _helpers import bundle_root  # noqa: E402

SCRIPTS = bundle_root() / "scripts"


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


_ai = _load("_anchor_index")


class TestHelpers(unittest.TestCase):
    def test_forward_synonyms_ranked(self):
        data = _ai.load_anchors()
        syns = _ai.forward_synonyms(data, "xdm.source.ipv4")
        self.assertTrue(syns)
        counts = [s["count"] for s in syns]
        self.assertEqual(counts, sorted(counts, reverse=True))
        names = [s["synonym"] for s in syns]
        self.assertIn("src", names)

    def test_forward_synonyms_unknown_path(self):
        data = _ai.load_anchors()
        self.assertEqual(_ai.forward_synonyms(data, "xdm.not.real"), [])

    def test_snake_case_mfa_method_resolves(self):
        # Regression: a snake_case mfa_method must resolve to the real
        # xdm.auth.mfa.method anchor, not return zero (which previously led
        # an agent to bury the value in the description). camelCase and the
        # mfa_type variant must resolve too.
        data = _ai.load_anchors()
        reverse = _ai.build_reverse_index(data)
        for query in ("mfa_method", "mfaMethod", "mfa_type"):
            key = _ai.normalise_synonym(query)
            cands = reverse.get(key, [])
            self.assertTrue(cands, f"{query!r} resolved to nothing")
            self.assertEqual(cands[0]["xdm_path"], "xdm.auth.mfa.method", query)

    def test_related_is_symmetric_and_excludes_self(self):
        rel = _ai.related_fields("xdm.source.ipv4")
        self.assertIn("xdm.source.host.ipv4_addresses", rel)
        self.assertNotIn("xdm.source.ipv4", rel)
        # Symmetry: the partner lists us back.
        self.assertIn("xdm.source.ipv4",
                      _ai.related_fields("xdm.source.host.ipv4_addresses"))

    def test_no_cross_side_address_or_host_mirror(self):
        """2.19.0: --related used to answer xdm.source.ipv4 with
        xdm.target.ipv4 and xdm.source.host.hostname with
        xdm.target.host.hostname, the single-entity mirror. On a device
        status record the one entity is the device, which the observer law
        keeps out of every XTI field."""
        for a, b in (("xdm.source.ipv4", "xdm.target.ipv4"),
                     ("xdm.source.host.hostname", "xdm.target.host.hostname"),
                     ("xdm.source.host.ipv4_addresses",
                      "xdm.target.host.ipv4_addresses")):
            with self.subTest(pair=a):
                self.assertNotIn(b, _ai.related_fields(a))
                self.assertNotIn(a, _ai.related_fields(b))


class TestObserverColumnsNeverRankAParty(unittest.TestCase):
    """The observer law in the anchor index: a column naming the reporting
    device is offered no party field, and a resident agent's column no XTI
    field. Reproduced at 2.18.1: lookup_anchor.py dvc ranked xdm.source.ipv4
    first, and the scaffold wired it there."""

    @classmethod
    def setUpClass(cls):
        import _xti  # noqa: PLC0415
        cls.xti = _xti
        cls.reverse = _ai.build_reverse_index(_ai.load_anchors())

    def test_observer_columns_offer_no_party_field(self):
        for col in sorted(self.xti.OBSERVER_COLUMNS):
            for c in self.reverse.get(col, []):
                with self.subTest(column=col, path=c["xdm_path"]):
                    self.assertFalse(c["xdm_path"].startswith(
                        ("xdm.source.", "xdm.target.", "xdm.intermediate.")))

    def test_resident_agent_columns_offer_no_xti_field(self):
        for col in sorted(self.xti.RESIDENT_AGENT_COLUMNS):
            for c in self.reverse.get(col, []):
                with self.subTest(column=col, path=c["xdm_path"]):
                    self.assertNotIn(c["xdm_path"], self.xti.XTI_FIELDS)

    def test_dvc_now_resolves_to_the_observer(self):
        self.assertEqual(self.reverse["dvc"][0]["xdm_path"], "xdm.observer.name")

    def test_an_address_column_is_not_offered_the_unique_identifier(self):
        # Fix round F27: unique_identifier is a stable serial or device id,
        # never an address (hard-rules.md).
        for col in ("dvc", "device_ip", "management_ip", "deviceip"):
            with self.subTest(column=col):
                self.assertNotIn("xdm.observer.unique_identifier",
                                 [c["xdm_path"] for c in self.reverse.get(col, [])])
        self.assertEqual(self.reverse["devid"][0]["xdm_path"],
                         "xdm.observer.unique_identifier")

    def test_reverse_lookup_of_an_xti_field_names_no_observer_column(self):
        data = _ai.load_anchors()
        for path in self.xti.XTI_FIELDS:
            syns = {_ai.normalise_synonym(s["synonym"])
                    for s in _ai.forward_synonyms(data, path)}
            with self.subTest(path=path):
                self.assertEqual(
                    syns & (self.xti.OBSERVER_COLUMNS | self.xti.RESIDENT_AGENT_COLUMNS),
                    set())

    def test_administered_device_keeps_its_target_seed(self):
        # dvc_ip on a TACACS+ record is the device administered, a named
        # target, so it is not on the list and keeps its curated seed.
        self.assertEqual(self.reverse["dvc_ip"][0]["xdm_path"], "xdm.target.ipv4")

    def test_related_unknown_path_empty(self):
        self.assertEqual(_ai.related_fields("xdm.not.real"), [])


class TestCli(unittest.TestCase):
    def _run(self, *args):
        return subprocess.run(
            [sys.executable, str(SCRIPTS / "lookup_anchor.py"), *args],
            capture_output=True, text=True, check=False,
        )

    def test_forward_backcompat(self):
        cp = self._run("src_ip")
        self.assertEqual(cp.returncode, 0, cp.stderr)
        data = json.loads(cp.stdout)
        self.assertEqual(data[0]["candidates"][0]["xdm_path"], "xdm.source.ipv4")

    def test_reverse(self):
        cp = self._run("--reverse", "xdm.source.ipv4")
        self.assertEqual(cp.returncode, 0, cp.stderr)
        data = json.loads(cp.stdout)
        self.assertEqual(data["xdm_path"], "xdm.source.ipv4")
        self.assertIn("src", [s["synonym"] for s in data["synonyms"]])

    def test_related(self):
        cp = self._run("--related", "xdm.source.user.username")
        self.assertEqual(cp.returncode, 0, cp.stderr)
        data = json.loads(cp.stdout)
        self.assertIn("xdm.source.user.upn", data["related"])

    def test_bare_usage_exits_one(self):
        cp = self._run()
        self.assertEqual(cp.returncode, 1)


if __name__ == "__main__":
    unittest.main()
