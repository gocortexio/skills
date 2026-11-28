# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Spot-check the field-anchor synonym index.

Loads assets/field_anchors.json and asserts that a small allowlist of
well-known vendor synonyms resolve to the expected xdm.* target as the
TOP-RANKED candidate. The frozen expectations were sampled from the
shipped JSON; a test failure means either:

  (a) the JSON has been regenerated and the index has shifted under us
      -- update the expectations after confirming the new top candidate
      is actually correct; or
  (b) the JSON has been corrupted -- investigate before updating.

Also asserts:
  - the JSON parses and the top-level shape is what lookup_anchor.py
    expects (schema_version + anchors map);
  - a gibberish synonym returns zero candidates.

The ``normalise_synonym`` function below mirrors the one in
``scripts/lookup_anchor.py`` byte-for-byte; the test does not shell
out to Node.
"""

from __future__ import annotations

import re
import sys
import unittest
from pathlib import Path

# Make ``_helpers`` importable whether unittest was launched via
# ``-m unittest discover -s tests`` (which already puts tests/ on
# sys.path) or via the explicit module form ``-m unittest
# tests.test_field_anchors`` (which does not).
sys.path.insert(0, str(Path(__file__).resolve().parent))

from _helpers import read_json  # noqa: E402


def normalise_synonym(raw: str) -> str:
    """Port of normaliseSynonym() from scripts/lookup_anchor.py.

    Steps:
      1. trim + lowercase
      2. strip a leading '@' (JSON-path artefact)
      3. replace runs of '.', '-', whitespace with '_'
      4. strip leading underscores
      5. strip a single 'tmp_' prefix
      6. collapse runs of underscores, strip trailing underscores
    """
    s = (raw or "").strip().lower()
    if s.startswith("@"):
        s = s[1:]
    s = re.sub(r"[.\s-]+", "_", s)
    s = re.sub(r"^_+", "", s)
    if s.startswith("tmp_"):
        s = s[4:]
    s = re.sub(r"_+", "_", s).rstrip("_")
    return s


def build_reverse_index(anchors: dict) -> dict:
    """Build normalised-synonym -> ranked-candidates index."""
    reverse: dict[str, list] = {}
    for xdm_path, entry in anchors.items():
        for syn in entry.get("synonyms", []):
            key = normalise_synonym(syn["synonym"])
            if not key:
                continue
            reverse.setdefault(key, []).append(
                {
                    "xdm_path": xdm_path,
                    "score": syn["count"] * entry["frequency"],
                    "synonym_count": syn["count"],
                    "frequency": entry["frequency"],
                }
            )
    for cands in reverse.values():
        cands.sort(key=lambda c: -c["score"])
    return reverse


# Frozen expectations: (synonym_as_user_might_type_it -> expected_top_xdm_path).
# Each entry was confirmed by inspecting the shipped JSON at bundle time.
# If the index is regenerated and these shift, update with care -- the
# point of the test is to flag drift.
EXPECTED_TOP_CANDIDATES = {
    "src": "xdm.source.ipv4",
    "dst": "xdm.target.ipv4",
    "dpt": "xdm.target.port",
    "spt": "xdm.source.port",
    "username": "xdm.source.user.username",
    # The UPN identity key resolves to xdm.source.user.upn, not the
    # display-name username -- the authentication-story correlation key
    # (see references/authentication-mapping.md). Curated in
    # field_anchors.json; this pins it against corpus re-cuts.
    "upn": "xdm.source.user.upn",
    "userPrincipalName": "xdm.source.user.upn",
    "user_principal_name": "xdm.source.user.upn",
    # Network-story mandatory targets (references/network-mapping.md).
    # bytes_received / recv_bytes / is_internal are curated seeds; the
    # rest are working corpus precedents pinned against re-cuts.
    "bytes_received": "xdm.target.sent_bytes",
    "recv_bytes": "xdm.target.sent_bytes",
    "is_internal": "xdm.source.is_internal_ip",
    "dst_ip": "xdm.target.ipv4",
    "protocol": "xdm.network.ip_protocol",
    "url_category": "xdm.network.http.url_category",
    "device_id": "xdm.source.host.device_id",
    "sent_bytes": "xdm.source.sent_bytes",
    # AAA gateway tokens (references/authentication-mapping.md, AAA
    # section). dvc_ip / priv_lvl are curated seeds; the rest are working
    # precedents pinned against re-cuts.
    "dvc_ip": "xdm.target.ipv4",
    "priv_lvl": "xdm.auth.privilege_level",
    "reason": "xdm.event.outcome_reason",
    "cmd": "xdm.event.operation_sub_type",
    "group": "xdm.source.user.groups",
    # T1/T2 corpus validation seeds (validation/story-corpus): Check Point
    # s_port is the SOURCE port (vendor-documented; outranks a single
    # contrary pack precedent), Zscaler NSS cltip/svrip/urlcategory, and
    # the Zeek conn endpoint tuple (orig = source, resp = target).
    "s_port": "xdm.source.port",
    "cltip": "xdm.source.ipv4",
    "svrip": "xdm.target.ipv4",
    "urlcategory": "xdm.network.http.url_category",
    "orig_h": "xdm.source.ipv4",
    "resp_h": "xdm.target.ipv4",
    "orig_p": "xdm.source.port",
    "resp_p": "xdm.target.port",
    "useragent": "xdm.source.user_agent",
    "hostname": "xdm.source.host.hostname",
    "src_port": "xdm.source.port",
    "src_ip": "xdm.source.ipv4",
    "user_agent": "xdm.source.user_agent",
    "destinationip": "xdm.target.ipv4",
    "sourceport": "xdm.source.port",
    # Exercises the normalisation pipeline: dot and case both stripped.
    "Src.IP": "xdm.source.ipv4",
}

# FortiGate-native curated seeds (2.4.0). The index is built from
# already-written rules, so it knew FortiGate's CEF dialect (ftntfgt*)
# and almost none of the short native spellings the syslog / key=value
# formats emit. Pinned here so a corpus re-cut cannot silently drop them.
FORTIGATE_NATIVE_SEEDS = {
    "sentbyte": "xdm.source.sent_bytes",
    "rcvdbyte": "xdm.target.sent_bytes",
    "sentpkt": "xdm.source.sent_packets",
    "rcvdpkt": "xdm.target.sent_packets",
    "devname": "xdm.observer.name",
    "devid": "xdm.observer.unique_identifier",
    "srcintf": "xdm.source.interface",
    "dstintf": "xdm.target.interface",
    "srcintfrole": "xdm.source.zone",
    "dstintfrole": "xdm.target.zone",
    "srccountry": "xdm.source.location.country",
    "dstcountry": "xdm.target.location.country",
    "appcat": "xdm.network.application_protocol_category",
    "catdesc": "xdm.network.http.url_category",
    "poluuid": "xdm.network.rule",
    "trandisp": "xdm.intermediate.is_nat",
    "utmaction": "xdm.observer.action",
}

# Mobile app-integrity / RASP curated seeds (2.5.0). The corpus is mined
# from already-written rules and had no coverage of this class of source
# at all, so the short column spellings its telemetry emits resolved to
# nothing. Taken from one authored, tenant-verified rule, so each carries
# count 1. Pinned here so a corpus re-cut cannot silently drop them.
#
# The contributing source is deliberately not named, here or in the
# index: exampleVendors carries the class label "mobile-app-integrity"
# instead of a vendor token. That is a deliberate substitution, not
# missing provenance -- see the notes field in field_anchors.json. Do NOT
# "correct" these to a vendor name.
MOBILE_APP_INTEGRITY_SEEDS = {
    "ct_host": "xdm.target.host.hostname",
    "ct_port": "xdm.target.port",
    "dev_brand": "xdm.source.host.manufacturer",
    "dev_model": "xdm.source.host.device_model",
    "env_reason": "xdm.alert.original_threat_name",
    "env_type": "xdm.alert.subcategory",
    "install_id": "xdm.source.host.device_id",
    "proj_id": "xdm.target.cloud.project_id",
    "proj_name": "xdm.target.application.name",
    "proj_version": "xdm.target.application.version",
    "view": "xdm.alert.name",
}

# Names that must resolve to NOTHING. A zero here is the correct answer,
# not a gap: the event time belongs in the dataset's own _time, never an
# xdm.* path, and ranking one of these top sends an author to a wrong
# field with apparent precedent behind it.
MUST_NOT_RESOLVE = ("time",)

GIBBERISH = "__no_such_field_zzz__"


class TestFieldAnchorsShape(unittest.TestCase):
    """Top-level shape of field_anchors.json."""

    def setUp(self):
        self.j = read_json("assets/field_anchors.json")

    def test_top_level_keys_present(self):
        for k in ("schema_version", "anchors"):
            self.assertIn(k, self.j, f"missing top-level key: {k}")

    def test_anchors_map_nonempty(self):
        self.assertIsInstance(self.j["anchors"], dict)
        self.assertGreater(
            len(self.j["anchors"]),
            100,
            f"anchors map suspiciously small: {len(self.j['anchors'])} entries",
        )

    def test_each_anchor_has_frequency_and_synonyms(self):
        # Sample 20 anchors -- a structural defect would manifest on every
        # entry, so a small sample is sufficient.
        sample = list(self.j["anchors"].items())[:20]
        for xdm_path, entry in sample:
            self.assertIsInstance(
                entry.get("frequency"),
                int,
                f"{xdm_path}: frequency is not int",
            )
            self.assertIsInstance(
                entry.get("synonyms"),
                list,
                f"{xdm_path}: synonyms is not list",
            )


class TestSynonymLookups(unittest.TestCase):
    """Frozen expectations for top-1 synonym -> xdm path lookups."""

    @classmethod
    def setUpClass(cls):
        j = read_json("assets/field_anchors.json")
        cls.reverse = build_reverse_index(j["anchors"])

    def test_top_candidate_matches_expectation(self):
        for synonym, expected_top in EXPECTED_TOP_CANDIDATES.items():
            with self.subTest(synonym=synonym):
                key = normalise_synonym(synonym)
                cands = self.reverse.get(key, [])
                self.assertTrue(
                    cands,
                    f"expected at least one candidate for '{synonym}' "
                    f"(normalised: '{key}'); got none",
                )
                self.assertEqual(
                    cands[0]["xdm_path"],
                    expected_top,
                    f"top candidate for '{synonym}' drifted: expected "
                    f"{expected_top}, got {cands[0]['xdm_path']}",
                )

    def test_gibberish_returns_no_candidates(self):
        key = normalise_synonym(GIBBERISH)
        cands = self.reverse.get(key, [])
        self.assertEqual(
            cands,
            [],
            f"gibberish synonym '{GIBBERISH}' unexpectedly matched: {cands}",
        )


class TestNormalisation(unittest.TestCase):
    """Direct exercise of the synonym normaliser."""

    def test_lowercase_and_trim(self):
        self.assertEqual(normalise_synonym("  SRC_IP  "), "src_ip")

    def test_strip_leading_at(self):
        self.assertEqual(normalise_synonym("@severity"), "severity")

    def test_collapse_dots_dashes_spaces(self):
        self.assertEqual(normalise_synonym("Src.IP"), "src_ip")
        self.assertEqual(normalise_synonym("src-ip"), "src_ip")
        self.assertEqual(normalise_synonym("src ip"), "src_ip")

    def test_strip_leading_underscore_and_tmp_prefix(self):
        self.assertEqual(normalise_synonym("_src_ip"), "src_ip")
        self.assertEqual(normalise_synonym("_tmp_src_ip"), "src_ip")
        self.assertEqual(normalise_synonym("tmp_src_ip"), "src_ip")

    def test_collapse_repeated_underscores(self):
        self.assertEqual(normalise_synonym("src__ip__"), "src_ip")


class TestFortiGateNativeSeeds(unittest.TestCase):
    """The curated FortiGate-native dialect (2.4.0)."""

    @classmethod
    def setUpClass(cls):
        j = read_json("assets/field_anchors.json")
        cls.j = j
        cls.reverse = build_reverse_index(j["anchors"])

    def test_every_native_seed_resolves_top_1(self):
        for synonym, expected in FORTIGATE_NATIVE_SEEDS.items():
            with self.subTest(synonym=synonym):
                cands = self.reverse.get(normalise_synonym(synonym), [])
                self.assertTrue(cands, f"'{synonym}' resolves to nothing")
                self.assertEqual(cands[0]["xdm_path"], expected)

    def test_clock_reading_resolves_to_nothing(self):
        for synonym in MUST_NOT_RESOLVE:
            with self.subTest(synonym=synonym):
                self.assertFalse(
                    self.reverse.get(normalise_synonym(synonym), []),
                    f"'{synonym}' should have no candidate: a bare clock "
                    f"reading is not an elapsed interval, and the event "
                    f"time belongs in _time",
                )

    def test_curated_never_outweighs_corpus_evidence(self):
        # Curation fills gaps; it must not out-rank what the corpus
        # actually observed. Counts stay at the seed weights.
        for path, entry in self.j["anchors"].items():
            for syn in entry["synonyms"]:
                if syn.get("origin") == "curated" or syn.get("curated"):
                    with self.subTest(path=path, synonym=syn["synonym"]):
                        self.assertLessEqual(syn["count"], 2, syn)

    def test_anchor_count_matches_the_map(self):
        # Nothing checked this before, so adding an anchor without
        # bumping the header silently falsified it.
        self.assertEqual(
            self.j["anchor_count"],
            len(self.j["anchors"]),
            "anchor_count header does not match the number of anchors",
        )


class TestMobileAppIntegritySeeds(unittest.TestCase):
    """The curated mobile app-integrity dialect (2.5.0)."""

    @classmethod
    def setUpClass(cls):
        j = read_json("assets/field_anchors.json")
        cls.j = j
        cls.reverse = build_reverse_index(j["anchors"])

    def test_every_seed_resolves_top_1(self):
        for synonym, expected in MOBILE_APP_INTEGRITY_SEEDS.items():
            with self.subTest(synonym=synonym):
                cands = self.reverse.get(normalise_synonym(synonym), [])
                self.assertTrue(cands, f"'{synonym}' resolves to nothing")
                self.assertEqual(cands[0]["xdm_path"], expected)

    def test_seeds_are_marked_curated_and_do_not_outrank_the_corpus(self):
        # A seed that lost its curated flag would read as corpus evidence
        # the corpus never observed, and one that gained weight would
        # outrank a real precedent on a path it only contributes to.
        for synonym, path in MOBILE_APP_INTEGRITY_SEEDS.items():
            with self.subTest(synonym=synonym):
                entry = next(
                    s
                    for s in self.j["anchors"][path]["synonyms"]
                    if s["synonym"] == synonym
                )
                self.assertTrue(entry.get("curated"), entry)
                self.assertLessEqual(entry["count"], 2, entry)

    def test_no_seed_path_names_a_vendor_for_this_source(self):
        # The whole point of the class label. If a corpus re-cut or a
        # later hand-edit puts a vendor token on one of these paths, the
        # source this dialect came from stops being unnamed.
        for path in set(MOBILE_APP_INTEGRITY_SEEDS.values()):
            with self.subTest(path=path):
                self.assertIn(
                    "mobile-app-integrity",
                    self.j["anchors"][path]["exampleVendors"],
                    f"{path} lost the class label that stands in for the "
                    f"unnamed source",
                )



class TestIndexHygiene(unittest.TestCase):
    """2.21.0: the index's own ordering and caps, which a merge or a hand
    edit can break without changing any lookup a test makes. Each synonym
    list is sorted by count descending, then in the order the extractor
    wrote (punctuation, then digits, then letters); synonyms_simple is that
    list's names in the same order; exampleVendors holds at most 12."""

    @classmethod
    def setUpClass(cls):
        cls.j = read_json("assets/field_anchors.json")

    @staticmethod
    def _key(syn):
        return (-syn["count"], tuple(
            (0 if not c.isalnum() else 1 if c.isdigit() else 2, c) for c in syn["synonym"]))

    def test_synonyms_are_in_the_documented_order(self):
        for path, a in self.j["anchors"].items():
            with self.subTest(path=path):
                self.assertEqual(a["synonyms"], sorted(a["synonyms"], key=self._key))

    def test_synonyms_simple_follows_synonyms(self):
        for path, a in self.j["anchors"].items():
            with self.subTest(path=path):
                self.assertEqual(a["synonyms_simple"], [s["synonym"] for s in a["synonyms"]])

    def test_example_vendors_are_capped(self):
        for path, a in self.j["anchors"].items():
            with self.subTest(path=path):
                self.assertLessEqual(len(a["exampleVendors"]), 12)
                self.assertEqual(len(a["exampleVendors"]), len(set(a["exampleVendors"])))

    def test_no_synonym_carries_an_array_marker(self):
        # A name the profiler never looks up is dead weight: it emits a
        # leaf or a parent-qualified leaf, never "[]".
        for path, a in self.j["anchors"].items():
            for syn in a["synonyms_simple"]:
                with self.subTest(path=path, synonym=syn):
                    self.assertNotIn("[", syn)


class TestReviewedAdditions(unittest.TestCase):
    """2.21.0: a sample of the vendor field names added after review, each
    resolving to the path its vendor's own rules use."""

    def test_each_resolves_to_its_path(self):
        rev = build_reverse_index(read_json("assets/field_anchors.json")["anchors"])
        for name, path in (
            ("currentconnectionid", "xdm.network.session_id"),
            ("childproc_pid", "xdm.target.process.pid"),
            ("email_source_ip", "xdm.source.ipv4"),
            ("connection_country", "xdm.source.location.country"),
        ):
            with self.subTest(name=name):
                self.assertIn(path, [c["xdm_path"] for c in rev.get(name, [])])



class TestCarrierFieldAdditions(unittest.TestCase):
    """2.22.0: carrier voice, RADIUS accounting, SIP proxy and network-device
    field names, each the vendor's own key, judged unanimously by four
    reviews. A sample, each resolving to its path; the RADIUS counters keep
    the direction RFC 2866 defines (Input is what the NAS received from the
    user, so the user sent it)."""

    def test_each_resolves_to_its_path(self):
        rev = build_reverse_index(read_json("assets/field_anchors.json")["anchors"])
        for name, path in (
            ("acct_session_id", "xdm.network.session_id"),
            ("acct_input_octets", "xdm.source.sent_bytes"),
            ("acct_output_octets", "xdm.target.sent_bytes"),
            ("framed_ip_address", "xdm.source.ipv4"),
            ("net_calling_number", "xdm.source.user.identifier"),
            ("net_called_number", "xdm.target.user.identifier"),
            ("sip_method", "xdm.event.operation_sub_type"),
            ("h323_disconnect_cause", "xdm.event.outcome_reason"),
            ("remoteipaddress", "xdm.source.ipv4"),
        ):
            with self.subTest(name=name):
                self.assertIn(path, [c["xdm_path"] for c in rev.get(name, [])])

    def test_a_vendor_with_no_dataset_prefix_adds_no_example_vendor(self):
        anchors = read_json("assets/field_anchors.json")["anchors"]
        for path in ("xdm.network.session_id", "xdm.source.user.identifier"):
            for token in ("ribbon", "nokia", "kamailio", "audiocodes", "dialogic"):
                with self.subTest(path=path, token=token):
                    self.assertNotIn(token, anchors[path]["exampleVendors"])


if __name__ == "__main__":
    unittest.main()
