# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Behavioural tests for ``scripts/profile_log.py``.

Mirrors the test_lint_rule.py shape: import the ``profile()`` function
directly for fast assertions, and shell out via ``subprocess`` to
exercise the CLI exit-code and output-format contract.

Headline fixture is ``acmeshield_waf.log`` (enhanced WAF telemetry
with object-arrays, header-pair arrays, optional fields, and null
values) -- the dataset the spec calls out as the accuracy-collapse
case for manual log analysis.
"""

from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from _helpers import bundle_root  # noqa: E402


FIXTURES = Path(__file__).resolve().parent / "fixtures"
PROFILE_SCRIPT = bundle_root() / "scripts" / "profile_log.py"


def _load_module():
    """Import ``profile_log`` from the bundled script without making
    the script a permanent member of any package."""
    import importlib.util

    spec = importlib.util.spec_from_file_location("profile_log", PROFILE_SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


_pl = _load_module()
profile = _pl.profile
infer_type = _pl.infer_type


def _profile_fixture(name: str) -> dict:
    text = (FIXTURES / name).read_text(encoding="utf-8")
    return profile(str(FIXTURES / name), text)


# --------------------------------------------------------------------
# Headline fixture: enhanced AcmeShield WAF
# --------------------------------------------------------------------


class TestAcmeShieldWaf(unittest.TestCase):
    """The spec's accuracy-collapse case: nested object-arrays,
    header-pair arrays, a clear phase discriminator, and a
    deliberately-null optional field."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.ws = _profile_fixture("acmeshield_waf.log")
        cls.fields = {f["path"]: f for f in cls.ws["fields"]}

    def test_detected_format_is_json(self) -> None:
        self.assertEqual(self.ws["detected_format"], "json")

    def test_record_count_matches_sample(self) -> None:
        self.assertEqual(self.ws["record_count"], 2)

    def test_nested_array_path_surfaces(self) -> None:
        """``transactions[].http.method`` must be discoverable -- this
        is the central path the spec calls out as needing the profiler
        to recover."""
        self.assertIn("transactions[].http.method", self.fields)
        self.assertEqual(self.fields["transactions[].http.method"]["type"], "string")

    def test_transactions_array_discriminator_is_phase(self) -> None:
        """The ``transactions[]`` object-array must report its
        ``phase`` discriminator with values request and response so the
        agent knows to phase-filter the projection."""
        oa = next(
            (a for a in self.ws["object_arrays"] if a["path"] == "transactions[]"),
            None,
        )
        self.assertIsNotNone(oa, "no transactions[] entry in object_arrays")
        self.assertEqual(oa["discriminator"], "phase")
        self.assertEqual(sorted(oa["values"]), ["request", "response"])

    def test_session_user_id_null_rate_is_half(self) -> None:
        """``session.user_id`` is null in event 1 and present in
        event 2, so the recorded null rate must be 0.5."""
        f = self.fields.get("session.user_id")
        self.assertIsNotNone(f, "session.user_id not in field list")
        self.assertAlmostEqual(f["null_rate"], 0.5, places=2)

    def test_header_pair_array_surfaces_named_keys(self) -> None:
        """The ``{name, value}`` header arrays must surface each named
        header as its own synthetic field so the agent does not have
        to invent the routing -- the user-agent header in particular
        must be picked up because it carries a high-frequency XDM
        candidate (``xdm.source.user_agent``)."""
        path = "transactions[].http.headers[name=User-Agent]"
        f = self.fields.get(path)
        self.assertIsNotNone(f, f"{path} not in field list")
        self.assertEqual(f["leaf"], "User-Agent")
        # XDM candidate suggestion should land xdm.source.user_agent
        # near the top.
        suggested = [c["xdm_path"] for c in (f.get("xdm_candidates") or [])]
        self.assertIn(
            "xdm.source.user_agent",
            suggested,
            f"expected xdm.source.user_agent in candidates, got {suggested}",
        )

    def test_xdm_candidate_for_client_ip(self) -> None:
        """``network.client.ip`` is the canonical source-IPv4 sink and
        must surface ``xdm.source.ipv4`` as a top candidate."""
        f = self.fields["network.client.ip"]
        self.assertEqual(f["type"], "ip")
        top = [c["xdm_path"] for c in f["xdm_candidates"][:2]]
        self.assertIn("xdm.source.ipv4", top)

    def test_boolean_type_inference(self) -> None:
        """``action.intercepted`` and ``transactions[].http.body_truncated``
        are JSON booleans -- the type inference must report them as
        ``boolean``, not ``string``."""
        self.assertEqual(self.fields["action.intercepted"]["type"], "boolean")
        self.assertEqual(
            self.fields["transactions[].http.body_truncated"]["type"], "boolean"
        )

    def test_timestamp_type_inference(self) -> None:
        self.assertEqual(self.fields["timestamp"]["type"], "timestamp")


# --------------------------------------------------------------------
# CEF fixture
# --------------------------------------------------------------------


class TestCef(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.ws = _profile_fixture("sample.cef")
        cls.fields = {f["path"]: f for f in cls.ws["fields"]}

    def test_detected_format_is_cef(self) -> None:
        self.assertEqual(self.ws["detected_format"], "cef")

    def test_cef_headers_surface(self) -> None:
        for required in (
            "cef_vendor",
            "cef_product",
            "cef_signature_id",
            "cef_severity",
        ):
            self.assertIn(required, self.fields, f"{required} missing from CEF profile")

    def test_extension_kv_fields_surface(self) -> None:
        # Standard CEF extension tokens -- src / dst / spt / dpt -- must
        # be picked up by the kv parser embedded in the CEF reader.
        for required in ("src", "dst", "spt", "dpt", "act", "suser"):
            self.assertIn(required, self.fields, f"{required} missing from CEF profile")

    def test_src_field_gets_xdm_candidate(self) -> None:
        cands = self.fields["src"]["xdm_candidates"]
        self.assertTrue(
            cands and cands[0]["xdm_path"] == "xdm.source.ipv4",
            f"expected xdm.source.ipv4 top, got {cands}",
        )


# --------------------------------------------------------------------
# Key=value fixture
# --------------------------------------------------------------------


class TestKv(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.ws = _profile_fixture("sample.kv")
        cls.fields = {f["path"]: f for f in cls.ws["fields"]}

    def test_detected_format_is_kv(self) -> None:
        self.assertEqual(self.ws["detected_format"], "kv")

    def test_quoted_values_decoded(self) -> None:
        # ``user="alice@example.com"`` -- the quotes must be stripped.
        self.assertEqual(self.fields["user"]["sample"], "alice@example.com")

    def test_src_ip_gets_xdm_candidate(self) -> None:
        cands = self.fields["src_ip"]["xdm_candidates"]
        self.assertTrue(cands)
        self.assertEqual(cands[0]["xdm_path"], "xdm.source.ipv4")


# --------------------------------------------------------------------
# CLI contract -- mirrors test_lint_rule.py TestCliContract
# --------------------------------------------------------------------


class TestCliContract(unittest.TestCase):
    def _run(self, fixture: str, extra=()) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(PROFILE_SCRIPT), str(FIXTURES / fixture), *extra],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_clean_run_emits_json_worksheet(self) -> None:
        cp = self._run("acmeshield_waf.log")
        self.assertEqual(cp.returncode, 0, cp.stderr)
        parsed = json.loads(cp.stdout)
        self.assertEqual(parsed["detected_format"], "json")
        self.assertEqual(parsed["record_count"], 2)
        self.assertTrue(parsed["fields"], "fields array empty")
        self.assertTrue(parsed["object_arrays"], "object_arrays array empty")

    def test_text_format(self) -> None:
        cp = self._run("acmeshield_waf.log", ["--format", "text"])
        self.assertEqual(cp.returncode, 0, cp.stderr)
        self.assertIn("detected_format: json", cp.stdout)
        self.assertIn("transactions[]", cp.stdout)

    def test_missing_file_exits_two(self) -> None:
        cp = subprocess.run(
            [sys.executable, str(PROFILE_SCRIPT), "/nonexistent/sample.log"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(cp.returncode, 2)

    def test_no_argv_exits_one(self) -> None:
        cp = subprocess.run(
            [sys.executable, str(PROFILE_SCRIPT)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(cp.returncode, 1)


# --------------------------------------------------------------------
# Cleanup-pass regression coverage
# --------------------------------------------------------------------


class TestIntDiscriminator(unittest.TestCase):
    """An object-array discriminated by an integer field (HTTP status,
    severity level, etc.) must be detected and surfaced. The pre-cleanup
    detector had a dead int branch that silently filtered ints out."""

    def test_int_discriminator_is_detected_and_stringified(self) -> None:
        import json
        import tempfile

        payload = [
            {
                "requests": [
                    {"status": 200, "url": "/a"},
                    {"status": 302, "url": "/b"},
                ]
            },
            {
                "requests": [
                    {"status": 403, "url": "/c"},
                    {"status": 200, "url": "/d"},
                ]
            },
        ]
        with tempfile.NamedTemporaryFile(
            "w", suffix=".log", delete=False
        ) as tmp:
            tmp.write(json.dumps(payload))
            tmp_path = tmp.name
        try:
            with open(tmp_path, encoding="utf-8") as fh:
                ws = profile(tmp_path, fh.read())
        finally:
            Path(tmp_path).unlink(missing_ok=True)

        oa = next(
            (a for a in ws["object_arrays"] if a["path"] == "requests[]"),
            None,
        )
        self.assertIsNotNone(oa, "requests[] not in object_arrays")
        self.assertEqual(oa["discriminator"], "status")
        self.assertEqual(sorted(oa["values"]), ["200", "302", "403"])


class TestIpv6FalsePositives(unittest.TestCase):
    """MAC addresses and bare clock times must not be mis-tagged as ip.
    Real IPv4s and IPv6s must still be typed as ip."""

    def test_mac_is_string_not_ip(self) -> None:
        self.assertEqual(infer_type("aa:bb:cc:dd:ee:ff"), "string")

    def test_clock_time_is_string_not_ip(self) -> None:
        self.assertEqual(infer_type("12:34:56"), "string")
        self.assertEqual(infer_type("09:00"), "string")
        self.assertEqual(infer_type("23:59:59.123"), "string")

    def test_ipv4_still_typed_as_ip(self) -> None:
        self.assertEqual(infer_type("198.51.100.44"), "ip")

    def test_real_ipv6_is_typed_as_ip(self) -> None:
        # Spot a few canonical IPv6 forms.
        self.assertEqual(infer_type("2001:0db8:85a3:0000:0000:8a2e:0370:7334"), "ip")
        self.assertEqual(infer_type("fe80::1"), "ip")
        self.assertEqual(infer_type("::1"), "ip")

    def test_acmeshield_client_ip_still_ip(self) -> None:
        """Smoke guard: the headline AcmeShield fixture's
        ``network.client.ip`` must still type as ip after the
        tightening."""
        ws = _profile_fixture("acmeshield_waf.log")
        fields = {f["path"]: f for f in ws["fields"]}
        self.assertEqual(fields["network.client.ip"]["type"], "ip")


class TestPatternRecommendation(unittest.TestCase):
    """The worksheet recommends an extraction pattern from the detected
    format and object-array shape."""

    def test_json_recommends_a_and_flags_d_prime(self) -> None:
        ws = _profile_fixture("acmeshield_waf.log")
        rec = ws["recommended_pattern"]
        self.assertEqual(rec["primary"], "A")
        # The object-arrays with discriminators surface a Pattern D' note.
        joined = " ".join(rec["also"])
        self.assertIn("Pattern D'", joined)
        self.assertIn("transactions[]", joined)

    def test_cef_recommends_b(self) -> None:
        ws = _profile_fixture("sample.cef")
        self.assertEqual(ws["recommended_pattern"]["primary"], "B")

    def test_kv_recommends_a(self) -> None:
        ws = _profile_fixture("sample.kv")
        self.assertEqual(ws["recommended_pattern"]["primary"], "A")

    def test_recommendation_in_text_output(self) -> None:
        cp = subprocess.run(
            [sys.executable, str(PROFILE_SCRIPT),
             str(FIXTURES / "sample.cef"), "--format", "text"],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(cp.returncode, 0, cp.stderr)
        self.assertIn("pattern:", cp.stdout)
        self.assertIn("B --", cp.stdout)


class TestAuthenticationDetection(unittest.TestCase):
    """The profiler auto-detects authentication events from field names
    and sample values, and surfaces the mandatory mapping checklist."""

    def test_detects_auth_event_fixture(self) -> None:
        ws = _profile_fixture("auth_event.jsonl")
        auth = ws["authentication"]
        self.assertTrue(auth["detected"], auth)
        self.assertEqual(len(auth["mandatory_fields"]), 15)
        self.assertIn("xdm.source.user.upn", auth["mandatory_fields"])
        self.assertTrue(auth["signals"], "expected at least one signal")

    def test_auth_surfaces_the_recommended_identity_mirror(self) -> None:
        # The recommended tier is surfaced, not enforced: the profiler
        # names the mirror so an author sees it, while the mandatory set
        # stays exactly 15 and WARN-042 is unaffected.
        ws = _profile_fixture("auth_event.jsonl")
        auth = ws["authentication"]
        self.assertEqual(len(auth["mandatory_fields"]), 15)
        rec = auth["recommended_fields"]
        self.assertEqual(len(rec), 6)
        self.assertIn("xdm.source.identity.upn", rec)
        for path in rec:
            self.assertNotIn(path, auth["mandatory_fields"])
        self.assertIn("never instead of it", auth["guidance"])

    def test_non_auth_sample_has_no_recommended_mirror(self) -> None:
        ws = _profile_fixture("network_event.jsonl")
        self.assertNotIn("recommended_fields", ws["authentication"])

    def test_silent_on_non_auth_sample(self) -> None:
        ws = profile("bytes.jsonl", '{"src_ip":"192.0.2.11","bytes":5}\n')
        self.assertFalse(ws["authentication"]["detected"])
        self.assertEqual(ws["authentication"]["signals"], [])

    def test_does_not_false_match_author_field(self) -> None:
        ws = profile("doc.jsonl", '{"author":"jane","title":"report"}\n')
        self.assertFalse(ws["authentication"]["detected"])

    def test_detection_in_text_output(self) -> None:
        cp = subprocess.run(
            [sys.executable, str(PROFILE_SCRIPT),
             str(FIXTURES / "auth_event.jsonl"), "--format", "text"],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(cp.returncode, 0, cp.stderr)
        self.assertIn("authentication:", cp.stdout)

    def test_detects_auth_buried_in_positional_syslog(self) -> None:
        # Positional syslog collapses every line into a single _message
        # field. In this Nokia 7705 SAR sample the first records are
        # non-auth (tacplus status, MAF filter match, cli_user_io); the
        # authentication lines are a minority buried later. A
        # first-record-only scan would miss them -- the value scan must
        # walk every record.
        ws = _profile_fixture("nokia_syslog_auth.log")
        self.assertIn(ws["detected_format"], ("syslog-3164", "syslog-5424"))
        auth = ws["authentication"]
        self.assertTrue(auth["detected"], auth)
        self.assertEqual(len(auth["mandatory_fields"]), 15)
        value_signals = [s for s in auth["signals"] if s["kind"] == "value"]
        self.assertTrue(value_signals, auth["signals"])
        self.assertTrue(
            all(s["field"] == "_message" for s in value_signals), auth["signals"]
        )

    def test_silent_on_positional_syslog_without_auth(self) -> None:
        # The same wrapper carrying only non-auth events (tacplus status,
        # MAF filter match, cli_user_io) must not false-fire now that the
        # value scan walks every record.
        ws = _profile_fixture("nokia_syslog_noauth.log")
        self.assertIn(ws["detected_format"], ("syslog-3164", "syslog-5424"))
        self.assertFalse(ws["authentication"]["detected"], ws["authentication"])
        self.assertEqual(ws["authentication"]["signals"], [])


class TestFortiGateNativeDialect(unittest.TestCase):
    """FortiOS native key=value. The regression this guards: the sample
    used to detect through the src+dst+port+proto tuple ALONE, so losing
    one field lost the whole classification, and 21 of its 36 keys
    resolved to no anchor at all."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.ws = _profile_fixture("fortinet_fortigate_traffic.log")

    def _mod(self):
        return _load_module()

    def test_native_kv_is_detected_as_network(self) -> None:
        self.assertEqual(self.ws["detected_format"], "kv")
        self.assertIn("network", self.ws["classification"]["families_detected"])

    def test_detection_does_not_rest_on_the_tuple_alone(self) -> None:
        # The whole point: several INDEPENDENT signal kinds, so no single
        # missing field can silence the record.
        kinds = {s["kind"] for s in self.ws["network"]["signals"]}
        self.assertIn("name", kinds, self.ws["network"]["signals"])
        self.assertIn("value", kinds, self.ws["network"]["signals"])
        self.assertIn("structure", kinds, self.ws["network"]["signals"])

    def test_byte_and_packet_counters_are_name_signals(self) -> None:
        # sentbyte / rcvdbyte / sentpkt / rcvdpkt -- the no-underscore
        # vendor spellings the old alternation missed entirely.
        named = {s["field"] for s in self.ws["network"]["signals"]
                 if s["kind"] == "name"}
        for f in ("sentbyte", "rcvdbyte", "sentpkt", "rcvdpkt"):
            self.assertIn(f, named, named)

    def test_traffic_discriminator_value_is_a_signal(self) -> None:
        # FortiGate carries the story in the VALUE of type=, not in any
        # field NAME, so a name-only scan sees nothing.
        matches = {(s["field"], s["match"]) for s in self.ws["network"]["signals"]}
        self.assertIn(("type", "traffic"), matches, matches)

    def test_numeric_ip_protocol_is_a_signal(self) -> None:
        # proto=6, not proto=tcp.
        matches = {(s["field"], s["match"]) for s in self.ws["network"]["signals"]}
        self.assertIn(("proto", "tcp"), matches, matches)

    def test_session_teardown_actions_are_signals(self) -> None:
        # Neither server-rst nor close appears in the generic allow/deny
        # vocabulary, and they are what a real traffic feed mostly carries.
        matches = {s["match"] for s in self.ws["network"]["signals"]}
        self.assertIn("server-rst", matches, matches)
        self.assertIn("close", matches, matches)

    def test_native_keys_resolve_to_anchors(self) -> None:
        # Was: 21 of 36 unresolved. The corpus knew FortiGate's CEF
        # dialect and almost none of its native spelling.
        by_path = {f["path"]: f for f in self.ws["fields"]}
        expected = {
            "sentbyte": "xdm.source.sent_bytes",
            "rcvdbyte": "xdm.target.sent_bytes",
            "sentpkt": "xdm.source.sent_packets",
            "rcvdpkt": "xdm.target.sent_packets",
            "devname": "xdm.observer.name",
            "devid": "xdm.observer.unique_identifier",
            "srcintf": "xdm.source.interface",
            "dstintf": "xdm.target.interface",
            "srccountry": "xdm.source.location.country",
            "dstcountry": "xdm.target.location.country",
            "appcat": "xdm.network.application_protocol_category",
            "catdesc": "xdm.network.http.url_category",
            "trandisp": "xdm.intermediate.is_nat",
        }
        for field, path in expected.items():
            with self.subTest(field=field):
                self.assertIn(field, by_path)
                paths = [c["xdm_path"] for c in by_path[field]["xdm_candidates"]]
                self.assertIn(path, paths, paths)

    def test_event_time_fields_deliberately_have_no_anchor(self) -> None:
        # date / time / timestamp / eventtime are the event time and
        # belong in the dataset's own _time, never an xdm.* path. Zero
        # candidates is the CORRECT answer, not a gap to be filled.
        by_path = {f["path"]: f for f in self.ws["fields"]}
        for field in ("date", "time", "timestamp", "eventtime"):
            if field in by_path:
                with self.subTest(field=field):
                    self.assertFalse(
                        by_path[field]["xdm_candidates"],
                        f"{field} should have no anchor: it is the event "
                        f"time and belongs in _time",
                    )


class TestFortiGateDetectionSurvivesLoss(unittest.TestCase):
    """The two reproducible total failures that motivated the change."""

    _LINE = (
        'timestamp=1781587318 devname="FW-EXAMPLE-01" devid="FGTSERIAL0000001" '
        'type="traffic" subtype="forward" level="notice" '
        'srcip=10.237.222.165 srcport=52817 srcintf="port1" '
        'dstip=10.219.154.30 dstport=22 dstintf="port2" '
        'proto=6 action="server-rst" policyid=27 service="SSH" '
        'duration=43 sentbyte=3871 rcvdbyte=5126 sentpkt=13 rcvdpkt=18'
    )

    def _classify(self, line: str) -> list:
        mod = _load_module()
        return mod.profile("<mem>", line + "\n")["classification"]["families_detected"]

    def test_still_detects_without_the_protocol_field(self) -> None:
        # Regression: dropping proto= used to take the ONLY signal with
        # it and return families_detected == [], despite the byte
        # counters, the port pair and type="traffic" all being present.
        without = " ".join(
            tok for tok in self._LINE.split() if not tok.startswith("proto=")
        )
        self.assertNotIn("proto=", without)
        self.assertIn("network", self._classify(without))

    def test_still_detects_without_the_byte_counters(self) -> None:
        without = " ".join(
            tok for tok in self._LINE.split()
            if not tok.startswith(("sentbyte=", "rcvdbyte=", "sentpkt=", "rcvdpkt="))
        )
        self.assertIn("network", self._classify(without))

    def test_still_detects_behind_a_relay(self) -> None:
        # Regression: an rsyslog header in front of the line made
        # detect_format answer syslog-3164, the record collapsed to one
        # opaque _message, and every detector returned False.
        ws = _profile_fixture("fortinet_fortigate_relay.log")
        self.assertEqual(ws["detected_format"], "syslog-3164")
        self.assertIn("network", ws["classification"]["families_detected"])
        # The envelope is still an envelope: Pattern B, _message retained.
        self.assertEqual(ws["recommended_pattern"]["primary"], "B")
        paths = {f["path"] for f in ws["fields"]}
        self.assertIn("_message", paths)
        # ...but the kv body's own field names are now visible.
        self.assertIn("srcip", paths)
        self.assertIn("sentbyte", paths)

    def test_envelope_merge_needs_a_real_kv_body(self) -> None:
        # Prose that happens to contain one foo=bar must NOT be shredded
        # into fake fields.
        mod = _load_module()
        rec = mod._envelope_record(
            "Jun 16 14:23:07 host sshd[1]: connection reset by peer errno=104"
        )
        self.assertEqual(list(rec), ["_message"])


class TestNetworkPrecisionGuards(unittest.TestCase):
    """The widenings above are each gated on a field NAME licensing the
    wider reading. These pin the gates."""

    def _net(self, line: str) -> dict:
        return _load_module().profile("<mem>", line + "\n")["network"]

    def test_traffic_vocabulary_in_free_text_is_not_a_signal(self) -> None:
        # "connection" inside a message is prose, not evidence. Only the
        # value of a discriminator-ish field counts.
        net = self._net('host="a" msg="connection flow traffic firewall" id=1 n=2')
        self.assertFalse(net["detected"], net)

    def test_bare_integer_is_not_a_protocol_signal(self) -> None:
        # An IANA number only means something under a protocol-ish name.
        net = self._net('id=6 count=17 status=1 code=47 total=50')
        self.assertFalse(net["detected"], net)

    def test_timeout_in_free_text_is_not_an_action_signal(self) -> None:
        # Measured against nokia_nfmp.jsonl: the bare word "timeout"
        # appears inside exception strings.
        net = self._net(
            'host="a" err="java.net.SocketTimeoutException: timeout" id=1 n=2'
        )
        self.assertFalse(net["detected"], net)

    def test_aaa_suppression_survives_the_wider_vocabulary(self) -> None:
        # A TACACS+ / RADIUS gateway logs session verbs that are AAA
        # outcomes, not flows. Only the unambiguously transport verbs
        # (server-rst / client-rst / ip-conn) lift the suppression.
        ws = _profile_fixture("tacacs_aaa.log")
        self.assertTrue(ws["authentication"]["detected"])
        self.assertFalse(ws["network"]["detected"], ws["network"])


class TestNetworkDetection(unittest.TestCase):
    """detect_network is deliberately conservative: distinctive traffic
    vocabulary, allow/deny action values, protocol names, or the complete
    transport 5-tuple -- never a bare IP. It is independent of the
    authentication block (an event can be both stories)."""

    def test_detects_json_flow_record(self) -> None:
        ws = _profile_fixture("network_event.jsonl")
        net = ws["network"]
        self.assertTrue(net["detected"], net)
        self.assertEqual(len(net["mandatory_fields"]), 17)
        kinds = {s["kind"] for s in net["signals"]}
        # A flow record carries all three signal kinds.
        self.assertIn("name", kinds)
        self.assertIn("value", kinds)
        self.assertIn("structure", kinds)

    def test_detects_syslog_flow_record_via_values(self) -> None:
        # On a syslog line the envelope is never decomposed, so the whole
        # line is still scanned as one _message value -- that half must
        # carry detection on its own, independently of any kv body the
        # line may also have (see _envelope_record).
        ws = _profile_fixture("network_event_syslog.log")
        self.assertIn(ws["detected_format"], ("syslog-3164", "syslog-5424"))
        net = ws["network"]
        self.assertTrue(net["detected"], net)
        value_signals = [s for s in net["signals"] if s["kind"] == "value"]
        self.assertTrue(value_signals, net["signals"])
        self.assertTrue(
            any(s["field"] == "_message" for s in value_signals),
            net["signals"],
        )

    def test_independent_of_authentication(self) -> None:
        # The IdP login fixture is authentication-only: no protocol field,
        # no allow/deny vocabulary, so the network block must stay silent.
        ws = _profile_fixture("auth_event.jsonl")
        self.assertTrue(ws["authentication"]["detected"])
        self.assertFalse(ws["network"]["detected"], ws["network"])

    def test_ids_waf_profile_is_also_network(self) -> None:
        # Network is the foundational layer: a WAF / IDS event describes a
        # network connection first and a security judgement second, so the
        # WAF fixture must carry the network block on top of its primary
        # role (it holds the transport 5-tuple and block/allow vocabulary).
        ws = _profile_fixture("acmeshield_waf.log")
        self.assertTrue(ws["network"]["detected"], ws["network"])

    def test_auth_with_full_transport_is_dual(self) -> None:
        # An authentication event that carries the complete transport
        # tuple (both endpoints, a port, a protocol) is ALSO a network
        # connection -- both story blocks must fire.
        import tempfile
        rec = ('{"eventtype": "vpn.login", "user": "alice@example.com", '
               '"result": "success", "src_ip": "198.51.100.23", '
               '"src_port": 51820, "dst_ip": "10.0.0.1", '
               '"dst_port": 443, "protocol": "tcp"}')
        with tempfile.NamedTemporaryFile(
            "w", suffix=".jsonl", delete=False
        ) as fh:
            fh.write(rec + "\n")
            path = Path(fh.name)
        try:
            ws = profile(str(path), path.read_text(encoding="utf-8"))
        finally:
            path.unlink()
        self.assertTrue(ws["authentication"]["detected"], ws["authentication"])
        self.assertTrue(ws["network"]["detected"], ws["network"])

    def test_bare_ip_never_fires(self) -> None:
        # A record whose only network-ish content is an IP address field
        # must not be classified as a network event.
        import tempfile
        rec = ('{"user": "alice", "operation": "file_saved", '
               '"client_ip": "10.0.0.5", "document": "report.docx"}')
        with tempfile.NamedTemporaryFile(
            "w", suffix=".jsonl", delete=False
        ) as fh:
            fh.write(rec + "\n")
            path = Path(fh.name)
        try:
            ws = profile(str(path), path.read_text(encoding="utf-8"))
        finally:
            path.unlink()
        self.assertFalse(ws["network"]["detected"], ws["network"])
        self.assertEqual(ws["network"]["signals"], [])

    def test_detection_in_text_output(self) -> None:
        cp = subprocess.run(
            [sys.executable, str(PROFILE_SCRIPT),
             str(FIXTURES / "network_event.jsonl"), "--format", "text"],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(cp.returncode, 0, cp.stderr)
        self.assertIn("network:", cp.stdout)
        self.assertIn("WARN-043", cp.stdout)

    def test_unknown_positional_text_still_scanned(self) -> None:
        # A raw AWS VPC Flow export is positional text with no priority,
        # no key=value and no month header: format stays "unknown", but
        # the records must still surface as _message lines so the value
        # scan sees the ACCEPT / REJECT vocabulary.
        import tempfile
        lines = (
            "2 123456789010 eni-0a1b 10.20.30.40 203.0.113.9 51544 443 6 "
            "25 20000 1782648001 1782648061 ACCEPT OK\n"
            "2 123456789010 eni-0a1b 10.20.30.41 198.51.100.7 40122 53 17 "
            "1 96 1782648002 1782648062 REJECT OK\n"
        )
        with tempfile.NamedTemporaryFile(
            "w", suffix=".log", delete=False
        ) as fh:
            fh.write(lines)
            path = Path(fh.name)
        try:
            ws = profile(str(path), path.read_text(encoding="utf-8"))
        finally:
            path.unlink()
        self.assertEqual(ws["detected_format"], "unknown")
        self.assertGreater(ws["record_count"], 0)
        self.assertTrue(ws["network"]["detected"], ws["network"])

    def test_login_field_name_is_not_an_auth_event(self) -> None:
        # "login=alice@example.com" inside a proxy web log is user
        # ATTRIBUTION (a field name), not a login event: the trailing "="
        # guard must keep the sample out of the authentication story while
        # the action vocabulary still classifies it as network.
        import tempfile
        line = (
            '<14>Jun 30 12:00:01 nss01 ZS-WEB: datetime=2026-06-30,'
            "action=Allowed,urlcategory=Business,serverip=203.0.113.9,"
            "clientip=10.20.30.40,login=alice@example.com\n"
        )
        with tempfile.NamedTemporaryFile(
            "w", suffix=".log", delete=False
        ) as fh:
            fh.write(line)
            path = Path(fh.name)
        try:
            ws = profile(str(path), path.read_text(encoding="utf-8"))
        finally:
            path.unlink()
        self.assertFalse(ws["authentication"]["detected"],
                         ws["authentication"])
        self.assertTrue(ws["network"]["detected"], ws["network"])

    def test_action_verb_under_an_unlicensed_field_name_is_not_network(self) -> None:
        # The reported defect. Every other value signal in the scan is
        # gated on the field NAME -- the IANA protocol number needs a
        # protocol-ish name, the traffic vocabulary a discriminator name,
        # the teardown dispositions an action-ish name -- and the action
        # family was the one that fired on the value wherever it appeared.
        # On the source that surfaced it, `android_id: "blocked"` reports
        # that the identifier is UNAVAILABLE. Nothing about the record is
        # network, and nothing about the NAME says otherwise.
        ws = profile("/tmp/x.jsonl", '{"android_id": "blocked"}\n')
        self.assertFalse(ws["network"]["detected"], ws["network"])

    def test_action_verb_under_an_action_name_still_counts(self) -> None:
        # The other half: gating on the name must not cost a real
        # disposition. `action` licenses the reading, so this still
        # classifies as network on the verb alone.
        ws = profile("/tmp/x.jsonl", '{"action": "blocked"}\n')
        self.assertTrue(ws["network"]["detected"], ws["network"])

    def test_cef_act_key_licenses_the_action_reading(self) -> None:
        # `act` is the CEF standard action key, so the name vocabulary
        # has to carry it or every CEF sample loses its disposition.
        ws = profile("/tmp/x.jsonl", '{"act": "block"}\n')
        self.assertTrue(ws["network"]["detected"], ws["network"])

    def test_cloud_status_message_is_not_a_network_disposition(self) -> None:
        # A GCP IAM CreateServiceAccount audit record was classified as
        # network because its status MESSAGE contains the word "denied".
        # A message is prose about an outcome, not a transport verdict.
        ws = _profile_fixture("gcp_cloud_audit.jsonl")
        self.assertTrue(ws["cloud"]["detected"])
        self.assertFalse(ws["network"]["detected"], ws["network"])

    def test_aaa_permit_deny_stays_authentication_only(self) -> None:
        # AAA precision rule: a TACACS+ gateway logs PERMIT / DENY as the
        # AUTHENTICATION outcome with no transport flow behind it. The
        # action-family vocabulary alone, inside an authentication event,
        # must not classify the sample as network -- the suppression is
        # reported so the author can see why.
        ws = _profile_fixture("tacacs_aaa.log")
        self.assertIn(ws["detected_format"], ("syslog-3164", "syslog-5424"))
        self.assertTrue(ws["authentication"]["detected"])
        net = ws["network"]
        self.assertFalse(net["detected"], net)
        self.assertIn("suppressed", net)

    def test_authorization_only_sample_is_authentication(self) -> None:
        # Edge case EC1: a log of ONLY "Authorization permitted / denied"
        # lines (no login lines) is an authentication-story event. Before
        # the authorization vocabulary was added it detected as
        # auth=False, network=True -- exactly backwards.
        import tempfile
        lines = "\n".join([
            '<14>Jun 19 09:51:59 aaa05.site-a.example.local tacacsd[13844]: '
            '00000000 Authorization permitted for alice.admin at '
            '10.0.64.10, group Net Admins A, args service=shell cmd=show',
            '<14>Jun 19 13:42:14 legacy-aaa01.site-a.example.local '
            'legacy_tacd[2490]: Authorization denied for svc_vm at '
            '10.0.72.10: No context found. Expired?',
        ])
        with tempfile.NamedTemporaryFile(
            "w", suffix=".log", delete=False
        ) as fh:
            fh.write(lines + "\n")
            path = Path(fh.name)
        try:
            ws = profile(str(path), path.read_text(encoding="utf-8"))
        finally:
            path.unlink()
        self.assertTrue(ws["authentication"]["detected"],
                        ws["authentication"])
        self.assertFalse(ws["network"]["detected"], ws["network"])

    def test_ip_port_pair_lifts_aaa_suppression(self) -> None:
        # Edge case EC6: a mixed AAA + firewall syslog whose flow lines
        # quote BOTH endpoints as IP:port (but never a protocol word)
        # carries real flows -- suppression must lift. A single lone
        # IP:port (the TACACS chatter shape) must NOT lift it, which
        # test_aaa_permit_deny_stays_authentication_only pins.
        import tempfile
        lines = "\n".join([
            '<14>Jun 30 12:00:01 fw01 fw: action=allow '
            'src=10.0.0.5:51544 dst=203.0.113.9:443 bytes=1220',
            '<14>Jun 30 12:00:02 fw01 fw: action=deny '
            'src=10.0.0.6:40122 dst=198.51.100.7:53 bytes=96',
            '<14>Jun 30 12:00:03 fw01 vpn: user alice login success '
            'from 198.51.100.23',
        ])
        with tempfile.NamedTemporaryFile(
            "w", suffix=".log", delete=False
        ) as fh:
            fh.write(lines + "\n")
            path = Path(fh.name)
        try:
            ws = profile(str(path), path.read_text(encoding="utf-8"))
        finally:
            path.unlink()
        self.assertTrue(ws["authentication"]["detected"])
        self.assertTrue(ws["network"]["detected"], ws["network"])

    def test_pri_stripped_syslog_detected(self) -> None:
        # Edge case EC5: a relay can strip the <NNN> priority token; the
        # line is still syslog and must reach the syslog path. Pure
        # key=value samples must not be shadowed by the relaxed pattern.
        fmt = _pl.detect_format(
            "Jun 19 09:51:59 host1 app[1]: user session opened\n"
        )
        self.assertEqual(fmt, "syslog-3164")
        kv_text = (FIXTURES / "sample.kv").read_text(encoding="utf-8")
        self.assertEqual(_pl.detect_format(kv_text), "kv")

    def test_protocol_token_lifts_aaa_suppression(self) -> None:
        # The same suppression must NOT apply when real flow evidence is
        # present: the firewall syslog fixture carries login-free action
        # words AND proto=tcp/udp tokens, and an auth log that names a
        # protocol keeps both stories.
        ws = _profile_fixture("network_event_syslog.log")
        self.assertTrue(ws["network"]["detected"], ws["network"])
        # WAF fixture: structure signal lifts it too.
        ws2 = _profile_fixture("acmeshield_waf.log")
        self.assertTrue(ws2["network"]["detected"], ws2["network"])


class TestProcessDetection(unittest.TestCase):
    """detect_process is conservative: distinctive process / command
    vocabulary or an executable-path value, never a bare pid. It is
    independent of the auth block -- a command-accounting record is both
    reachable by AAA vocabulary and a command execution."""

    def test_detects_command_accounting(self) -> None:
        # A TACACS+-style accounting record with a command is a command
        # execution, not (only) authentication.
        ws = profile(
            "acct.jsonl",
            '{"user":"alice.admin","cmd":"show running-config",'
            '"device":"core-sw-01","pid":"4210"}\n',
        )
        proc = ws["process"]
        self.assertTrue(proc["detected"], proc)
        self.assertIn("xdm.source.process.command_line",
                      proc["recommended_fields"])

    def test_detects_endpoint_process(self) -> None:
        ws = profile(
            "edr.jsonl",
            '{"process_name":"powershell.exe","command_line":"-enc ...",'
            '"pid":"900"}\n',
        )
        self.assertTrue(ws["process"]["detected"], ws["process"])

    def test_detects_exe_path_value(self) -> None:
        # No process field name, but a value is an executable path.
        ws = profile(
            "val.jsonl",
            '{"detail":"launched C:\\\\Windows\\\\System32\\\\cmd.exe"}\n',
        )
        self.assertTrue(ws["process"]["detected"], ws["process"])
        self.assertTrue(
            any(s["kind"] == "value" for s in ws["process"]["signals"]),
            ws["process"]["signals"],
        )

    def test_no_false_fire_on_pid_only(self) -> None:
        # A lone pid is weak corroboration, never a trigger.
        ws = profile("hc.jsonl", '{"pid":"55","message":"health check ok"}\n')
        self.assertFalse(ws["process"]["detected"], ws["process"])

    def test_no_false_fire_on_plain_log(self) -> None:
        ws = profile("plain.jsonl", '{"src_ip":"192.0.2.11","bytes":5}\n')
        self.assertFalse(ws["process"]["detected"])


class TestClassificationBlock(unittest.TestCase):
    """The worksheet surfaces a per-record classification summary so a
    mixed feed is not collapsed into one story."""

    def test_mixed_feed_reports_multiple_kinds(self) -> None:
        # A TACACS+ feed with a login AND a command-accounting record must
        # report BOTH families and flag the sample as multi-kind, so the
        # author classifies per record instead of stamping one story.
        lines = "\n".join([
            '<14>Jun 19 09:50:01 aaa01 tacacsd[10]: type=AUTHENTICATION '
            'action=PERMIT user="bob" src_ip=10.0.35.9',
            '<14>Jun 19 09:51:59 aaa01 tacacsd[25]: type=ACCOUNTING '
            'action=Stop user="alice" dvc_ip=10.0.34.10 '
            'cmd="show bgp neighbors"',
        ])
        ws = profile("mixed.log", lines + "\n")
        clf = ws["classification"]
        self.assertIn("authentication", clf["families_detected"])
        self.assertIn("process", clf["families_detected"])
        self.assertTrue(clf["multi_kind"])
        self.assertIn("GOCORTEX_UNMODELLED", clf["guidance"])
        self.assertIn("per record", clf["guidance"].lower())

    def test_classification_always_present(self) -> None:
        ws = profile("plain.jsonl", '{"src_ip":"192.0.2.11","bytes":5}\n')
        self.assertIn("classification", ws)
        self.assertIn("families_detected", ws["classification"])


class TestMitreDetection(unittest.TestCase):
    """The profiler flags a MITRE reference by field name or ATT&CK-id
    value, and does not false-fire on a benign log."""

    def test_detects_name_and_value(self) -> None:
        ws = profile(
            "a.jsonl",
            '{"alert":"phish","mitre_technique":"T1566","category":"Initial Access"}\n',
        )
        m = ws["mitre"]
        self.assertTrue(m["detected"], m)
        kinds = {(s["field"], s["kind"]) for s in m["signals"]}
        self.assertIn(("mitre_technique", "name"), kinds)
        self.assertIn(("mitre_technique", "value"), kinds)
        self.assertIn("xdm.alert.mitre_techniques", m["target_fields"])

    def test_no_false_fire(self) -> None:
        ws = profile("b.jsonl", '{"src_ip":"192.0.2.11","bytes":5}\n')
        self.assertFalse(ws["mitre"]["detected"], ws["mitre"])


class TestCiscoCatalyst(unittest.TestCase):
    """Cisco IOS/IOS-XE Catalyst syslog: SEC_LOGIN success/failure lines
    (auth) mixed with LINK/SYS events profile as authentication."""

    def test_sec_login_detected(self) -> None:
        ws = _profile_fixture("cisco_catalyst_syslog.log")
        self.assertIn(ws["detected_format"], ("syslog-3164", "syslog-5424"))
        self.assertTrue(ws["authentication"]["detected"], ws["authentication"])


class TestCiscoWlc(unittest.TestCase):
    """Cisco WLC AireOS security syslog (AAA Authentication Failure for
    UserName, 802.1X/DOT1X) profiles as authentication."""

    def test_aireos_auth_detected(self) -> None:
        ws = _profile_fixture("cisco_wlc_syslog.log")
        self.assertIn(ws["detected_format"], ("syslog-3164", "syslog-5424"))
        self.assertTrue(ws["authentication"]["detected"], ws["authentication"])

    def test_relay_prepend_advisory_detected(self) -> None:
        # The fixture carries a relay-wrapped WLC line (device restated its
        # timestamp) and a double-<PRI> relayed line; the advisory fires.
        ws = _profile_fixture("cisco_wlc_syslog.log")
        relay = ws["syslog_relay"]
        self.assertTrue(relay["detected"], relay)
        kinds = {s["kind"] for s in relay["signals"]}
        self.assertTrue(
            {"double-pri", "wrapped-device-message"} & kinds, relay
        )


class TestSyslogRelayAdvisory(unittest.TestCase):
    """detect_syslog_relay flags a prepend shape (double <PRI> or a
    transport header in front of a device that restates its timestamp) and
    stays silent on a direct single-header line."""

    def test_direct_single_header_not_flagged(self) -> None:
        line = "<190>Jun 30 12:00:04 sw1 %SEC_LOGIN-5-LOGIN_SUCCESS: ok"
        self.assertFalse(_pl.detect_syslog_relay(line)["detected"])

    def test_double_pri_flagged(self) -> None:
        line = ("<190>Jun 30 12:00:10 relay01 "
                "<134>Jun 30 12:00:04 originhost app: msg")
        out = _pl.detect_syslog_relay(line)
        self.assertTrue(out["detected"])
        self.assertEqual(out["signals"][0]["kind"], "double-pri")

    def test_wrapped_device_message_flagged(self) -> None:
        line = ("<134>Jul 14 15:41:24 relay.example.net wlc01: *task: "
                "Jul 14 15:41:24.640: %APF-6-USER_NAME_CREATED: ...")
        out = _pl.detect_syslog_relay(line)
        self.assertTrue(out["detected"])
        self.assertEqual(out["signals"][0]["kind"], "wrapped-device-message")


class TestHpeSwitch(unittest.TestCase):
    """HPE ArubaOS-Switch event log (Event 3362: User <name> logged in
    from <ip> to SSH/WebUI/Console session) profiles as authentication."""

    def test_aos_switch_login_detected(self) -> None:
        ws = _profile_fixture("hpe_switch_syslog.log")
        self.assertIn(ws["detected_format"], ("syslog-3164", "syslog-5424"))
        self.assertTrue(ws["authentication"]["detected"], ws["authentication"])


class TestHuaweiVrp(unittest.TestCase):
    """Huawei VRP router syslog: SSH/AAA login lines are authentication and
    the SHELL CMDRECORD line is a command record, so the sample is
    multi-kind (authentication + process)."""

    def test_vrp_multi_kind(self) -> None:
        ws = _profile_fixture("huawei_rt_syslog.log")
        self.assertIn(ws["detected_format"], ("syslog-3164", "syslog-5424"))
        self.assertTrue(ws["authentication"]["detected"], ws["authentication"])
        fams = ws["classification"]["families_detected"]
        self.assertIn("authentication", fams)
        self.assertIn("process", fams)


class TestCelonisAudit(unittest.TestCase):
    """Celonis Audit Log API events (userId / userRole / event / ipAddress)
    profile as authentication, and the distinctive userRole field resolves
    to xdm.source.user.roles (added from the authoritative audit spec)."""

    def test_celonis_audit_is_authentication(self) -> None:
        ws = _profile_fixture("celonis_audit.jsonl")
        self.assertTrue(ws["authentication"]["detected"], ws["authentication"])

    def test_userrole_resolves_to_roles(self) -> None:
        ws = _profile_fixture("celonis_audit.jsonl")
        cand = {}
        for f in ws["fields"]:
            cand[f["path"]] = [c["xdm_path"] for c in (f.get("xdm_candidates") or [])]
        self.assertIn("xdm.source.user.roles", cand.get("userRole", []))


class TestCloudDetection(unittest.TestCase):
    """The cloud detector recognises the CloudTrail shape and names the
    provider, and stays silent on a non-cloud JSON source."""

    def test_cloudtrail_detected_as_aws(self):
        ws = _profile_fixture("aws_cloudtrail.jsonl")
        cloud = ws.get("cloud") or {}
        self.assertTrue(cloud.get("detected"))
        self.assertEqual(cloud.get("provider"), "aws")

    def test_azure_detected(self):
        ws = _profile_fixture("microsoft_azure.jsonl")
        cloud = ws.get("cloud") or {}
        self.assertTrue(cloud.get("detected"))
        self.assertEqual(cloud.get("provider"), "azure")

    def test_gcp_detected(self):
        ws = _profile_fixture("gcp_cloud_audit.jsonl")
        cloud = ws.get("cloud") or {}
        self.assertTrue(cloud.get("detected"))
        self.assertEqual(cloud.get("provider"), "gcp")

    def test_non_cloud_json_not_flagged(self):
        ws = _profile_fixture("auth_event.jsonl")
        self.assertFalse((ws.get("cloud") or {}).get("detected"))


class TestSignalCounts(unittest.TestCase):
    """A detector's count must describe the signals it found, not the sample it ships.

    ``signals`` is truncated to twelve for transport. Every section but
    syslog_relay reported the length of that truncated list as the total, so a
    sample carrying twenty auth-named fields printed "12 signal(s)" and no
    larger number could ever appear however many the log held.
    """

    SAMPLE = _pl._SIGNAL_SAMPLE

    def _synthetic(self, names, records=3):
        rec = {name: f"value{i}" for i, name in enumerate(names)}
        text = "\n".join(json.dumps(rec) for _ in range(records)) + "\n"
        return profile("synthetic.jsonl", text)

    def test_count_exceeds_the_shipped_sample(self):
        names = [
            "logon_type", "login_user", "logout_time", "signin_ip", "signon_id",
            "authentication_method", "authorization_scope", "authz_result",
            "unauthorized_flag", "authorized_by", "logoff_reason", "sign_in_source",
            "sign_on_token", "login_result", "logon_status", "authentication_stage",
            "signin_attempt", "logout_kind", "authorization_id", "login_channel",
        ]
        auth = self._synthetic(names)["authentication"]
        self.assertTrue(auth["detected"])
        self.assertEqual(auth["signal_count"], len(names))
        self.assertGreater(auth["signal_count"], len(auth["signals"]))
        self.assertEqual(len(auth["signals"]), self.SAMPLE)

    def test_every_section_carries_a_count(self):
        """syslog_relay always did; the other four are the regression."""
        for name in ("authentication", "network", "process", "mitre", "syslog_relay"):
            with self.subTest(section=name):
                ws = _profile_fixture("auth_event.jsonl")
                section = ws.get(name) or {}
                self.assertIn("signal_count", section)
                self.assertGreaterEqual(
                    section["signal_count"], len(section.get("signals", [])))

    def test_capped_flag_is_false_when_nothing_was_left_unscanned(self):
        """A scan that stopped on the last record missed nothing, so no "+"."""
        names = [f"logon_field_{i}" for i in range(30)]
        auth = self._synthetic(names, records=1)["authentication"]
        self.assertEqual(auth["signal_count"], 30)
        self.assertFalse(auth["signal_count_capped"])

    def test_capped_flag_is_true_when_records_went_unscanned(self):
        names = [f"logon_field_{i}" for i in range(30)]
        auth = self._synthetic(names, records=5)["authentication"]
        self.assertTrue(auth["signal_count_capped"])

    def test_text_summary_prints_the_total_not_the_sample(self):
        names = [f"logon_field_{i}" for i in range(20)]
        ws = self._synthetic(names, records=1)
        text = _pl._format_text(ws)
        line = next(l for l in text.splitlines() if l.strip().startswith("detected --"))
        self.assertIn("20 signal(s)", line)
        self.assertIn("showing 5", line)
        self.assertNotIn(f"{self.SAMPLE} signal(s)", line)

    def test_text_summary_marks_a_capped_count_as_a_floor(self):
        names = [f"logon_field_{i}" for i in range(30)]
        ws = self._synthetic(names, records=5)
        text = _pl._format_text(ws)
        line = next(l for l in text.splitlines() if l.strip().startswith("detected --"))
        self.assertIn("+ signal(s)", line)

    def test_text_summary_omits_the_showing_clause_when_all_are_shown(self):
        ws = _profile_fixture("auth_event.jsonl")
        auth = ws["authentication"]
        if auth["signal_count"] > 5:
            self.skipTest("fixture carries more signals than the summary shows")
        line = _pl._signal_summary(auth, min(5, auth["signal_count"]))
        self.assertNotIn("showing", line)


if __name__ == "__main__":
    unittest.main()


# --------------------------------------------------------------------
# The XTI block: party indicators a sample carries
# --------------------------------------------------------------------


def _xti(records: list) -> dict:
    return _pl.detect_xti(_pl.aggregate_fields(records), records)


def _carried(block: dict) -> dict:
    return {c["field"]: (c["family"], c["party"], tuple(c["xti_fields"]))
            for c in block["carried"]}


class TestXtiDetection(unittest.TestCase):
    """detect_xti reports the party indicators a sample carries and the XTI
    field each belongs in (references/xti-mapping.md). Every value here is
    fictional (RFC 5737 / RFC 3849 / RFC 2606)."""

    def test_addresses_by_party_and_family(self) -> None:
        got = _carried(_xti([{
            "src_ip": "192.0.2.1", "destination": {"ip": "2001:db8::5"},
            "senderIP": "198.51.100.7", "nat_ip": "203.0.113.5",
            "X-Forwarded-For": "198.51.100.8", "peer": "192.0.2.44",
        }]))
        self.assertEqual(got["src_ip"], ("ip", "source", ("xdm.source.ipv4",)))
        self.assertEqual(got["destination.ip"], ("ip", "target", ("xdm.target.ipv6",)))
        self.assertEqual(got["senderIP"][1], "source")
        self.assertEqual(got["X-Forwarded-For"][1], "source")
        self.assertEqual(got["peer"][1], "target")
        self.assertEqual(got["nat_ip"], ("ip", "intermediate", ("xdm.intermediate.ipv4",)))

    def test_an_intermediate_entry_carries_the_o7_note(self) -> None:
        block = _xti([{"nat_ip": "203.0.113.5"}])
        self.assertIn("O7", block["carried"][0]["note"])

    def test_addresses_that_are_not_parties(self) -> None:
        got = _carried(_xti([{
            "lo": "127.0.0.1", "ll": "169.254.1.1", "any": "0.0.0.0",
            "mask": "255.255.255.0", "netmask": "255.255.0.0",
            "mcast": "224.0.0.251", "agent_version": "10.1.2.3",
            "firmware": "10.2.3.4", "mac": "aa:bb:cc:dd:ee:ff", "t": "12:34:56",
        }]))
        self.assertEqual(got, {})

    def test_the_observer_is_set_aside(self) -> None:
        block = _xti([{"dvc": "192.0.2.9", "dvchost": "fw01.example.com",
                       "devname": "fw01", "agentIpV4": "192.0.2.10",
                       "src": "192.0.2.1"}])
        self.assertEqual(set(_carried(block)), {"src"})
        observer = {o["field"]: o["why"] for o in block["observer"]}
        self.assertEqual(set(observer), {"dvc", "dvchost", "devname", "agentIpV4"})
        self.assertIn("OBSERVER AS PARTY", observer["agentIpV4"])

    def test_domains_are_name_gated_and_shaped(self) -> None:
        got = _carried(_xti([{
            "dns": {"query": "www.example.com."}, "tls": {"sni": "api.example.org"},
            "serverName": "mail.example.net", "src_host": "ws01.example.com",
            "user": "alice.admin", "user_domain": "corp.example.com",
            "exception": "java.net.ConnectException", "event": {"name": "user.login"},
            "host": "aabb.ccdd.eeff", "hostname": "fw01", "eventSource": "s3.example.com",
        }]))
        self.assertEqual(got["dns.query"][:2], ("domain", "dns"))
        self.assertEqual(got["tls.sni"][:2], ("domain", "target"))
        self.assertEqual(got["serverName"][:2], ("domain", "target"))
        self.assertEqual(got["src_host"][:2], ("domain", "source"))
        self.assertEqual(set(got), {"dns.query", "tls.sni", "serverName", "src_host"})

    def test_a_root_dot_and_upper_case_hex_are_named(self) -> None:
        block = _xti([{"dns": {"query": "www.example.com."},
                       "file_sha256": "ABCDEF0123456789" * 4}])
        norm = {c["field"]: c["normalise"] for c in block["carried"]}
        self.assertEqual(norm["dns.query"], ['if(x = ".", x, rtrim(x, "."))'])
        self.assertEqual(norm["file_sha256"], ["lowercase()"])

    def test_hashes(self) -> None:
        block = _xti([{
            "file_sha256": "0123456789abcdef" * 4,
            "process_md5": "0123456789abcdef" * 2,
            "parent_sha256": "a" * 64, "sha1": "b" * 40,
            "session_id": "c" * 32, "request_hash_id": "d" * 32, "ja3": "e" * 32,
            "module_sha256": "f" * 64, "shared_key": "0" * 32,
            "Hashes": ("MD5=" + "1" * 32 + ",SHA256=" + "2" * 64
                       + ",IMPHASH=" + "3" * 32 + ",SHA1=" + "4" * 40),
        }])
        got = _carried(block)
        self.assertEqual(got["file_sha256"], ("hash", "file", ("xdm.target.file.sha256",)))
        self.assertEqual(got["process_md5"],
                         ("hash", "process", ("xdm.target.process.executable.md5",)))
        self.assertEqual(got["Hashes[SHA256]"][1], "unknown")
        self.assertEqual(set(got["Hashes[SHA256]"][2]),
                         {"xdm.target.process.executable.sha256", "xdm.target.file.sha256"})
        self.assertEqual(set(got), {"file_sha256", "process_md5", "Hashes[MD5]",
                                    "Hashes[SHA256]"})
        no_home = {n["field"] for n in block["no_xti_home"]}
        self.assertEqual(no_home, {"parent_sha256", "sha1", "module_sha256",
                                   "Hashes[IMPHASH]", "Hashes[SHA1]"})

    def test_free_text_is_counted_never_demanded(self) -> None:
        block = _xti([{"_message": "<134>Jan 1 00:00:00 host1 app: from 192.0.2.1"}])
        self.assertEqual(block["carried"], [])
        self.assertEqual(block["free_text"]["records_with_addresses"], 1)

    def test_xti_is_not_a_record_kind(self) -> None:
        ws = _profile_fixture("network_event.jsonl")
        self.assertTrue(ws["xti"]["detected"])
        self.assertNotIn("xti", ws["classification"]["families_detected"])

    def test_the_text_format_shows_the_block(self) -> None:
        ws = _profile_fixture("fortinet_fortigate_traffic.log")
        text = _pl._format_text(ws)
        self.assertIn("xti (party indicators", text)
        self.assertIn("devname", text)

    def test_no_false_indicator_on_the_bundle_fixtures(self) -> None:
        # Measured 2026-11-14: across every fixture, the carried fields are
        # these and only these. Re-measured 2026-11-27 for 2.20.0: the
        # NFM-P fixture's bracketed comma lists ("[entityId=192.0.2.56,
        # mgmtIp=..., ...]") now parse, so their four address-valued
        # fields read as clean addresses instead of carrying a trailing
        # comma, and are reported as the party indicators they are.
        expected = {
            "acmeshield_waf.log": {"network.client.ip", "network.server.ip",
                                   "transactions[].http.headers[name=X-Forwarded-For]"},
            "fortinet_fortigate_traffic.log": {"srcip", "dstip", "tranip", "hostname", "remip"},
            "tacacs_aaa.log": {"dvc_ip", "src_ip"},
            "aws_cloudtrail.jsonl": {"sourceIPAddress"},
            "cisco_message_shapes.log": set(),
            "nokia_nfmp.jsonl": {"entityId", "mgmtIp", "agent", "SAM IP"},
            "syslog_envelope.jsonl": set(),
        }
        for name, fields in expected.items():
            with self.subTest(fixture=name):
                self.assertEqual(set(_carried(_profile_fixture(name)["xti"])), fields)


class TestXtiFinalReviewRouting(unittest.TestCase):
    """Final review F8 / F14, F9, F16 and F17: the xti block's routing for a
    requested web host, a short version name, a two-family column and an
    image or driver load. Fictional values (RFC 2606 / RFC 5737 / 3849)."""

    def test_a_host_field_is_never_offered_the_dns_question(self) -> None:
        got = _carried(_xti([{
            "cs_host": "www.example.com", "http_host": "api.example.org",
            "Host": "cdn.example.com", "hostname": "portal.example.com",
            "dhost": "files.example.net", "request": {"host": "a.example.com"},
            "query": "q.example.net", "endpointHostName": "ws01.example.com",
        }]))
        for field in ("cs_host", "http_host", "Host", "hostname", "dhost", "request.host"):
            with self.subTest(field=field):
                self.assertEqual(got[field], ("domain", "target", ("xdm.target.host.fqdn",)))
        self.assertEqual(got["query"][2], ("xdm.network.dns.dns_question.name",))
        self.assertEqual(got["endpointHostName"][1], "unknown")
        for field, (_fam, _party, xti) in got.items():
            if field != "query":
                with self.subTest(field=field):
                    self.assertNotIn("xdm.network.dns.dns_question.name", xti)

    def test_a_requested_host_carries_the_recipe_note(self) -> None:
        block = _xti([{"cs_host": "www.example.com"}])
        note = block["carried"][0]["note"]
        self.assertIn("Recipe 16", note)
        self.assertIn("NOT MAPPED", note)
        self.assertIn("never the DNS question", note)

    def test_short_version_names_are_not_addresses(self) -> None:
        got = _carried(_xti([{
            "mpver": "10.20.0.123", "fwVer": "10.2.3.4", "swver": "10.6.4.2",
            "ver": "10.1.2.3", "fw_rev": "10.3.2.1",
            "server_ip": "192.0.2.80", "driver_ip": "192.0.2.81",
        }]))
        self.assertEqual(set(got), {"server_ip", "driver_ip"})

    def test_walkthrough_04_mpver_is_a_version(self) -> None:
        import json  # noqa: PLC0415
        import re  # noqa: PLC0415
        text = (bundle_root() / "references" / "worked-examples"
                / "04-trend-micro-vision-one-pattern-d.md").read_text(encoding="utf-8")
        record = json.loads(re.search(r"```json\n(.*?)\n```", text, re.S).group(1))
        got = _carried(_xti([record]))
        self.assertNotIn("detail.mpver", got)
        self.assertEqual(got["detail.dhost"], ("domain", "target", ("xdm.target.host.fqdn",)))

    def test_a_two_family_column_lists_both(self) -> None:
        for order in (["2001:db8::7", "192.0.2.44"], ["192.0.2.44", "2001:db8::7"]):
            with self.subTest(first=order[0]):
                got = _carried(_xti([{"client_ip": order[0]}, {"client_ip": order[1]}]))
                self.assertEqual(set(got["client_ip"][2]),
                                 {"xdm.source.ipv4", "xdm.source.ipv6"})

    def test_an_image_or_driver_load_hash_has_no_xti_field(self) -> None:
        load = {"EventID": 7, "event_data": {
            "ImageLoaded": "C:\\Windows\\System32\\x.dll",
            "Hashes": "MD5=" + "c" * 32 + ",SHA256=" + "a" * 64}}
        block = _xti([load])
        self.assertEqual(_carried(block), {})
        no_home = {n["field"]: n["why"] for n in block["no_xti_home"]}
        self.assertIn("event_data.Hashes[SHA256]", no_home)
        self.assertIn("xdm.target.module.*", no_home["event_data.Hashes[SHA256]"])
        create = {"EventID": 1, "event_data": {
            "Image": "C:\\Windows\\System32\\cmd.exe", "Hashes": "SHA256=" + "b" * 64}}
        got = _carried(_xti([create]))
        self.assertEqual(set(got["event_data.Hashes[SHA256]"][2]),
                         {"xdm.target.process.executable.sha256", "xdm.target.file.sha256"})


class TestXtiNeverRoutesAnIdentityOrASecret(unittest.TestCase):
    """Fix round F7 / F20: an account domain, a realm or a secret is never
    reported as a party indicator. Fictional values (RFC 2606 / RFC 5737)."""

    def test_kerberos_4769_and_4768(self) -> None:
        records = [
            {"event_id": 4769, "event_data": {
                "TargetUserName": "alice",
                "TargetDomainName": "CORP.EXAMPLE.COM",
                "ServiceName": "ws01$", "IpAddress": "::ffff:192.0.2.5",
                "TicketEncryptionType": "0x12"}},
            {"event_id": 4768, "event_data": {
                "TargetUserName": "bob", "TargetDomainName": "CORP.EXAMPLE.COM",
                "IpAddress": "::ffff:192.0.2.6"}},
            {"event_id": 4624, "event_data": {
                "SubjectDomainName": "CORP.EXAMPLE.COM",
                "TargetDomainName": "corp.example.com",
                "WorkstationName": "WS01"}},
        ]
        got = _carried(_xti(records))
        self.assertEqual(set(got), {"event_data.IpAddress"})
        # The IPv4-mapped client is reported as the address it carries.
        self.assertEqual(got["event_data.IpAddress"][0], "ip")
        self.assertTrue(all(f.endswith("ipv4") for f in got["event_data.IpAddress"][2]))

    def test_a_realm_or_a_bare_domain_is_an_identity(self) -> None:
        got = _carried(_xti([{
            "realm": "EXAMPLE.COM", "kerberos": {"realm": "CORP.EXAMPLE.COM"},
            "domain": "corp.example.com", "AccountDomain": "corp.example.com",
            "user_principal": "corp.example.com",
        }]))
        self.assertEqual(got, {})

    def test_a_domain_beside_a_dns_web_or_mail_word_is_a_name(self) -> None:
        got = _carried(_xti([{
            "dns": {"domain": "www.example.com"}, "url_domain": "a.example.org",
            "SenderMailFromDomain": "mail.example.net",
        }]))
        self.assertEqual(set(got), {"dns.domain", "url_domain", "SenderMailFromDomain"})

    def test_a_secret_s_hash_is_not_a_file_s(self) -> None:
        block = _xti([{
            "password_hash": "a" * 64, "token_sha256": "b" * 64,
            "api_key_hash": "c" * 32, "client_secret_md5": "d" * 32,
            "passwordHash": "e" * 64, "salt_sha256": "f" * 64,
        }])
        self.assertEqual(block["carried"], [])


class TestSemicolonShapes(unittest.TestCase):
    """2.20.0: the semicolon shapes. Before it, k=v;k=v collapsed into one
    field, k=v; k=v kept a trailing ";" on every value (so an address typed
    as a string), positional a;b;c came out "unknown", and a key: value;
    body inside syslog stayed one opaque _message."""

    def _first(self, name: str) -> dict:
        text = (FIXTURES / name).read_text(encoding="utf-8")
        return _pl.parse_records(text, _pl.detect_format(text))[0]

    def test_tight_kv_semicolon(self) -> None:
        ws = _profile_fixture("semicolon_kv.log")
        self.assertEqual(ws["detected_format"], "kv-semicolon")
        self.assertEqual(ws["kv_shape"], {"pair": "=", "delimiter": ";", "closer": None})
        rec = self._first("semicolon_kv.log")
        self.assertEqual(rec["src"], "192.0.2.10")
        self.assertEqual(rec["srcport"], "51544")
        # A quoted value keeps its own semicolon.
        self.assertEqual(rec["msg"], "Session opened; policy web")
        # The address is typed as one now that it carries no ";" (a text
        # kv port stays a string, as it does on a space-delimited line).
        types = {f["path"]: f["type"] for f in ws["fields"]}
        self.assertEqual(types["src"], "ip")
        self.assertEqual(types["dst"], "ip")

    def test_doubled_quotes_and_empty_value(self) -> None:
        text = (FIXTURES / "semicolon_kv.log").read_text(encoding="utf-8")
        recs = _pl.parse_records(text, "kv-semicolon")
        self.assertEqual(recs[1]["user"], '"bob"')
        self.assertEqual(recs[2]["msg"], "")

    def test_spaced_kv_semicolon_inside_syslog(self) -> None:
        ws = _profile_fixture("semicolon_kv_syslog.log")
        self.assertEqual(ws["detected_format"], "syslog-3164")
        self.assertEqual(ws["kv_shape"]["delimiter"], ";")
        self.assertEqual(ws["recommended_pattern"]["primary"], "B")
        self.assertTrue(any("Recipe 17" in a for a in ws["recommended_pattern"]["also"]))
        rec = self._first("semicolon_kv_syslog.log")
        self.assertEqual(rec["src"], "192.0.2.10")
        self.assertEqual(rec["msg"], "Session opened")
        self.assertTrue(ws["network"]["detected"], ws["network"])

    def test_colon_kv_inside_syslog_both_forms(self) -> None:
        ws = _profile_fixture("colon_kv_syslog.log")
        self.assertEqual(ws["detected_format"], "syslog-3164")
        # Two plain lines and one bracketed: the reading is the majority's,
        # and the one bracketed line still records its closer.
        self.assertEqual(ws["kv_shape"], {"pair": ":", "delimiter": ";", "closer": "]"})
        lines = (FIXTURES / "colon_kv_syslog.log").read_text(encoding="utf-8").splitlines()
        legacy = _pl._envelope_record(lines[0])
        self.assertEqual(legacy["rule"], "9")
        self.assertEqual(legacy["src"], "192.0.2.10")
        self.assertEqual(legacy["s_port"], "51544")
        bracketed = _pl._envelope_record(lines[2])
        self.assertEqual(bracketed["dst"], "198.51.100.22")
        # The closing bracket is the end of the list, and a quoted ";"
        # stays inside its value.
        self.assertEqual(bracketed["product"], "Example Gateway; Firewall")
        self.assertTrue(ws["network"]["detected"], ws["network"])

    def test_bare_colon_kv(self) -> None:
        text = "rule: 9; src: 192.0.2.10; dst: 198.51.100.20; proto: tcp;\n" * 2
        self.assertEqual(_pl.detect_format(text), "kv-colon")
        rec = _pl.parse_records(text, "kv-colon")[0]
        self.assertEqual(rec, {"rule": "9", "src": "192.0.2.10",
                               "dst": "198.51.100.20", "proto": "tcp"})

    def test_positional_with_header(self) -> None:
        ws = _profile_fixture("semicolon_positional.ssv")
        self.assertEqual(ws["detected_format"], "ssv")
        self.assertEqual(ws["columns"], ["time", "src", "dst", "user", "action", "msg"])
        self.assertTrue(ws["header"])
        self.assertEqual(ws["record_count"], 2)
        rec = self._first("semicolon_positional.ssv")
        self.assertEqual(rec["msg"], "Session opened; policy web")
        self.assertEqual(ws["recommended_pattern"]["primary"], "B")

    def test_positional_without_header(self) -> None:
        ws = _profile_fixture("semicolon_positional_headerless.ssv")
        self.assertEqual(ws["detected_format"], "ssv")
        self.assertFalse(ws["header"])
        self.assertEqual(ws["columns"][:2], ["col_1", "col_2"])
        # The first row is data, not column names.
        self.assertEqual(ws["record_count"], 2)
        self.assertEqual(self._first("semicolon_positional_headerless.ssv")["col_2"],
                         "192.0.2.10")

    def test_quoted_comma_csv_is_csv(self) -> None:
        # One quoted comma used to make a CSV "unknown".
        text = 'user,src,msg\nalice,192.0.2.1,"a, b"\nbob,192.0.2.2,c\n'
        self.assertEqual(_pl.detect_format(text), "csv")
        self.assertEqual(_pl.parse_records(text, "csv")[0]["msg"], "a, b")

    def test_comma_inside_ssv_does_not_make_it_csv(self) -> None:
        text = '2026-11-27;192.0.2.1;"a, b";alice\n2026-11-27;192.0.2.2;"c, d";bob\n'
        self.assertEqual(_pl.detect_format(text), "ssv")

    def test_leef2_declared_delimiter(self) -> None:
        ws = _profile_fixture("sample_leef2.leef")
        self.assertEqual(ws["detected_format"], "leef")
        text = (FIXTURES / "sample_leef2.leef").read_text(encoding="utf-8")
        caret, hex_code = _pl.parse_records(text, "leef")
        self.assertEqual(caret["usrName"], "alice smith")
        self.assertEqual(caret["dstPort"], "443")
        self.assertEqual(hex_code["src"], "192.0.2.11")
        self.assertEqual(hex_code["proto"], "17")

    def test_leef1_tab_keeps_spaces_in_a_value(self) -> None:
        rec = _pl._parse_leef(
            "LEEF:1.0|ExampleCo|ExampleGW|1.0|4001|src=192.0.2.10\tusrName=alice smith"
        )
        self.assertEqual(rec["usrName"], "alice smith")


class TestCommaKv(unittest.TestCase):
    """The comma-kv regression. The whitespace-only tokeniser read
    "a=1,b=2" as one pair, so a comma-delimited body inside syslog never
    reached the envelope merge and its fields stayed invisible. The old
    guard test used a one-token line and never reached the merge path."""

    _LINE = (
        "<14>Nov 27 10:00:01 nss01 PROXY-WEB: datetime=2026-11-27 10:00:01,"
        "action=Allowed,urlsupercategory=Business and Economy,"
        "serverip=203.0.113.9,clientip=192.0.2.40,requestsize=1220"
    )

    def test_five_token_comma_body_merges_clean(self) -> None:
        rec = _pl._envelope_record(self._LINE)
        self.assertEqual(rec["serverip"], "203.0.113.9")
        self.assertEqual(rec["clientip"], "192.0.2.40")
        # A value may hold spaces, and loses no trailing comma.
        self.assertEqual(rec["urlsupercategory"], "Business and Economy")
        self.assertEqual(rec["datetime"], "2026-11-27 10:00:01")

    def test_comma_body_is_network(self) -> None:
        ws = profile("<mem>", self._LINE + "\n")
        self.assertEqual(ws["kv_shape"]["delimiter"], ",")
        self.assertTrue(ws["network"]["detected"], ws["network"])

    def test_multi_word_key_after_a_comma(self) -> None:
        rec = _pl._parse_kv(
            "Passed-Authentication: ok, ConfigVersionId=186, "
            "Device IP Address=192.0.2.10, User-Name=alice, NAS-Port=1001"
        )
        self.assertEqual(rec["Device IP Address"], "192.0.2.10")
        self.assertEqual(rec["User-Name"], "alice")

    def test_parenthesised_list_loses_its_closer(self) -> None:
        rec = _pl._envelope_record(
            "<190>Nov 27 10:00:04 rtr1 %%01SHELL/6/CMDRECORD(s)[1]:Recorded. "
            '(Task=vty0, Ip=192.0.2.5, User=admin, Command="display version")'
        )
        self.assertEqual(rec["Ip"], "192.0.2.5")
        self.assertEqual(rec["Command"], "display version")

    def test_space_delimited_kv_is_unchanged(self) -> None:
        # Every space-delimited line keeps the original tokeniser, values
        # holding a comma included.
        line = 'user=alice tags=a,b,c msg="x, y" src=192.0.2.1'
        self.assertEqual(_pl._kv_reading(line).delim, " ")
        self.assertEqual(_pl._parse_kv(line), {
            "user": "alice", "tags": "a,b,c", "msg": "x, y", "src": "192.0.2.1"})

    def test_login_holding_an_account_is_attribution(self) -> None:
        ws = profile("<mem>", "login=alice@example.com,action=Allowed,"
                     "serverip=203.0.113.9,clientip=192.0.2.40\n")
        self.assertFalse(ws["authentication"]["detected"], ws["authentication"])

    def test_login_holding_an_outcome_is_still_a_signal(self) -> None:
        ws = profile("<mem>", "login=failed,user=alice,src=192.0.2.40,"
                     "dst=203.0.113.9\n")
        self.assertTrue(ws["authentication"]["detected"], ws["authentication"])


class TestShapeReviewRegressions(unittest.TestCase):
    """Inputs the 2.20.0 review found broken in the first build of the
    semicolon shapes, each pinned to the reading origin/main gave or to the
    reading the fix intends."""

    def test_real_header_rows_stay_headers(self) -> None:
        for header, body in (
            ("@timestamp,host.name,user.name", "2026-11-27T10:00:00,web01,alice"),
            ("Time [UTC],Src IP,Dst IP", "2026-11-27 10:00:00,192.0.2.1,198.51.100.2"),
            ("host,CPU %,Mem %", "web01,12,40"),
            ("time,user's name,src", "2026-11-27,alice,192.0.2.1"),
            ("time,src,dst,", "2026-11-27,192.0.2.1,198.51.100.2,"),
            ("FUTURE_USE,src,FUTURE_USE,dst", "0,192.0.2.1,0,198.51.100.2"),
            ("date\ttime\tsc:status", "2026-11-27\t10:00:00\t200"),
        ):
            text = f"{header}\n{body}\n{body}\n"
            ws = profile("<mem>", text)
            self.assertTrue(ws["header"], header)
            self.assertEqual(ws["record_count"], 2, header)
            self.assertNotIn("col_1", ws["columns"], header)

    def test_unquoted_dn_keeps_a_space_delimited_line(self) -> None:
        line = "src=192.0.2.1 user=alice dn=CN=alice,OU=Users,DC=example,DC=com"
        self.assertEqual(_pl._kv_reading(line).delim, " ")
        self.assertEqual(_pl.detect_format(line + "\n" + line + "\n"), "kv")
        rec = _pl._parse_kv(line)
        self.assertEqual(rec["src"], "192.0.2.1")
        self.assertEqual(rec["dn"], "CN=alice,OU=Users,DC=example,DC=com")

    def test_unquoted_dn_inside_syslog_still_merges(self) -> None:
        rec = _pl._envelope_record(
            "<134>Nov 27 10:00:00 fw1 app: src=192.0.2.1 user=alice action=allow "
            "cert=CN=alice,OU=Users,DC=example,DC=com,DC=org"
        )
        self.assertEqual(rec["src"], "192.0.2.1")
        self.assertEqual(rec["user"], "alice")
        self.assertEqual(rec["cert"], "CN=alice,OU=Users,DC=example,DC=com,DC=org")

    def test_a_dn_first_value_in_a_semicolon_line(self) -> None:
        line = "dn=CN=alice,OU=Users;src=192.0.2.1;user=alice"
        self.assertEqual(_pl._kv_reading(line).delim, ";")
        self.assertEqual(_pl._parse_kv(line)["dn"], "CN=alice,OU=Users")

    def test_user_agent_semicolons_are_not_ssv(self) -> None:
        ua = '"ExampleAgent/5.0 (ExampleOS 10.0; Arch64; x9) Browser/120.0"'
        text = "".join(
            f'192.0.2.{i} - - [27/Nov/2026:10:00:0{i} +0000] "GET / HTTP/1.1" 200 512 "-" {ua}\n'
            for i in range(1, 4)
        )
        self.assertNotEqual(_pl.detect_format(text), "ssv")

    def test_semicolon_prose_is_not_ssv(self) -> None:
        text = ("Connection denied; from 192.0.2.1; to 198.51.100.2 port 22\n"
                "Connection denied; from 192.0.2.3; to 198.51.100.4 port 22\n")
        self.assertEqual(_pl.detect_format(text), "unknown")

    def test_headerless_ssv_keeps_its_story(self) -> None:
        ws = _profile_fixture("semicolon_positional_headerless.ssv")
        self.assertIn("network", ws["classification"]["families_detected"])
        self.assertIn("_message", {f["path"] for f in ws["fields"]})

    def test_kv_shape_is_the_same_under_every_hash_seed(self) -> None:
        text = ('<134>Nov 27 10:00:00 gw01 GW: accept rule: 12; src: 192.0.2.1; dst: 198.51.100.2; proto: tcp;\n'
                '<134>Nov 27 10:00:01 gw01 GW - [action:"Accept"; rule:"14"; src:"192.0.2.2"; dst:"198.51.100.3"]\n')
        import os
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".log", delete=False) as fh:
            fh.write(text)
            path = fh.name
        try:
            seen = set()
            for seed in ("0", "1", "2", "3", "4", "5", "6", "7"):
                env = dict(os.environ, PYTHONHASHSEED=seed)
                out = subprocess.run(
                    [sys.executable, "-B", str(PROFILE_SCRIPT), path],
                    capture_output=True, text=True, env=env, check=True,
                ).stdout
                seen.add(json.dumps(json.loads(out)["kv_shape"], sort_keys=True))
        finally:
            os.unlink(path)
        self.assertEqual(len(seen), 1, seen)

    def test_leef1_tab_values_lose_their_quotes(self) -> None:
        rec = _pl._parse_leef('LEEF:1.0|ExampleCo|GW|1.0|1|src=192.0.2.1\tusrName="alice"')
        self.assertEqual(rec["usrName"], "alice")

    def test_leef1_mixed_tabs_and_spaces_loses_no_field(self) -> None:
        rec = _pl._parse_leef(
            "LEEF:1.0|ExampleCo|GW|1.0|1|src=192.0.2.1 dst=198.51.100.2\tusrName=alice"
        )
        self.assertEqual(rec["src"], "192.0.2.1")
        self.assertEqual(rec["dst"], "198.51.100.2")
        self.assertEqual(rec["usrName"], "alice")


class TestShapeSecondReview(unittest.TestCase):
    """The second 2.20.0 review's inputs: a comma or semicolon reading must
    never replace the space reading because a value holds commas, and the
    delimited detectors must not claim prose, user agents or CSV cells."""

    def test_a_dn_or_list_opening_a_space_line_keeps_it(self) -> None:
        for line, want in (
            ("dn=uid=alice,ou=people,dc=example,dc=com op=BIND result=0",
             {"dn": "uid=alice,ou=people,dc=example,dc=com", "op": "BIND", "result": "0"}),
            ("dn=CN=a,OU=b,DC=c src=192.0.2.1", {"dn": "CN=a,OU=b,DC=c", "src": "192.0.2.1"}),
            ("groups=admins,vpn user=alice src=192.0.2.1",
             {"groups": "admins,vpn", "user": "alice", "src": "192.0.2.1"}),
            ("url=https://x.example/a;jsessionid=1;b=2;c=3 user=alice src=192.0.2.1",
             {"url": "https://x.example/a;jsessionid=1;b=2;c=3", "user": "alice", "src": "192.0.2.1"}),
            ("cookie=sid=1;lang=en;theme=dark src=192.0.2.1",
             {"cookie": "sid=1;lang=en;theme=dark", "src": "192.0.2.1"}),
        ):
            self.assertEqual(_pl._kv_reading(line).delim, " ", line)
            self.assertEqual(_pl._parse_kv(line), want, line)
            self.assertEqual(_pl.detect_format(line + "\n" + line + "\n"), "kv", line)

    def test_a_dn_body_inside_syslog_still_merges(self) -> None:
        rec = _pl._envelope_record(
            "<14>Nov 27 10:00:00 host slapd[1]: dn=CN=alice,OU=Staff,DC=corp,DC=example "
            "src=192.0.2.1 op=bind result=0"
        )
        self.assertEqual((rec["dn"], rec["src"], rec["op"], rec["result"]),
                         ("CN=alice,OU=Staff,DC=corp,DC=example", "192.0.2.1", "bind", "0"))

    def test_a_comma_list_then_a_space_pair_keeps_the_space_reading(self) -> None:
        rec = _pl._envelope_record(
            "<14>Nov 27 10:00:00 host app: user=alice, action=login, result=ok src=192.0.2.1")
        self.assertEqual(rec["src"], "192.0.2.1")
        self.assertEqual(rec["result"], "ok")

    def test_header_names_starting_with_a_digit(self) -> None:
        for header, body in (
            ("Node,Interface,95th Percentile Receive", "rtr1,Gi0/1,12.5"),
            ("timestamp,edge,2xx,4xx,5xx", "2026-11-27T10:00:00,e1,100,3,0"),
            ("MAC Address,802.11 Type,802.1X User", "02:00:00:00:00:01,ac,alice"),
            ("ioc,type,1st_seen,last_seen", "192.0.2.9,ip,2026-11-01,2026-11-27"),
            ("host\t24h_logins\t7d_logins", "web01\t3\t20"),
        ):
            ws = profile("<mem>", f"{header}\n{body}\n{body}\n")
            self.assertTrue(ws["header"], header)
            self.assertEqual(ws["record_count"], 2, header)

    def test_a_month_name_date_opens_a_data_row(self) -> None:
        text = ("Nov 27 10:00:00;alice;login;success\nNov 27 10:00:05;bob;login;failure\n"
                "Nov 27 10:00:09;carol;logout;success\n")
        ws = profile("<mem>", text)
        self.assertEqual(ws["detected_format"], "ssv")
        self.assertFalse(ws["header"])
        self.assertEqual(ws["record_count"], 3)

    def test_crawler_user_agents_and_class_paths_are_not_ssv(self) -> None:
        ua = '"ExampleAgent/5.0 (compatible; ExampleBot/2.1; +https://www.example.com/bot.html)"'
        access = "".join(
            f'www.example.com:443 192.0.2.{i} - - [27/Nov/2026:10:00:0{i} +0000] "GET /p HTTP/1.1" 200 1 "-" {ua}\n'
            for i in range(1, 4))
        self.assertNotEqual(_pl.detect_format(access), "ssv")
        cp = ("Starting app with classpath lib/a.jar;lib/b.jar;lib/c.jar\n"
              "Starting app with classpath lib/d.jar;lib/e.jar;lib/f.jar\n")
        self.assertNotEqual(_pl.detect_format(cp), "ssv")

    def test_a_csv_message_cell_is_not_key_value(self) -> None:
        text = ('time,host,msg\n'
                '2026-11-27T10:00:00Z,srv1,"Error: disk full; Host: srv1; Code: 5; Path: /var"\n'
                '2026-11-27T10:00:01Z,srv2,"Error: net down; Host: srv2; Code: 7; Path: /tmp"\n')
        ws = profile("<mem>", text)
        self.assertEqual(ws["detected_format"], "csv")
        self.assertEqual(ws["record_count"], 2)

    def test_each_kv_line_keeps_its_own_reading(self) -> None:
        text = ("src=192.0.2.1;dst=198.51.100.2;act=allow;user=bob\n"
                "src=192.0.2.2;dst=198.51.100.3;act=deny;user=amy\n"
                "type=admin src=192.0.2.9 dst=198.51.100.1 user=root act=login\n")
        recs = _pl.parse_records(text, _pl.detect_format(text))
        self.assertEqual(recs[2], {"type": "admin", "src": "192.0.2.9",
                                   "dst": "198.51.100.1", "user": "root", "act": "login"})
        self.assertEqual(profile("<mem>", text)["kv_shape"]["mixed"], ["= "])

    def test_colon_pairs_inside_an_equals_value_do_not_win(self) -> None:
        line = ("src=192.0.2.1 dst=198.51.100.2 user=alice msg=Error: a; Host: b; "
                "Code: c; Path: d; Mode: e;")
        self.assertEqual(_pl._kv_reading(line).pair, "=")
        self.assertEqual(_pl._kv_record(line)["user"], "alice")

    def test_a_quoted_value_ending_in_a_backslash(self) -> None:
        line = 'path="C:\\\\Users\\\\bob\\\\";user=bob;src=192.0.2.1;act=allow'
        rec = _pl._kv_record(line)
        self.assertEqual((rec["user"], rec["src"], rec["act"]), ("bob", "192.0.2.1", "allow"))

    def test_prose_before_a_semicolon_list(self) -> None:
        rec = _pl._envelope_record(
            "<134>Nov 27 10:00:00 gw app: Connection closed, src=192.0.2.1;dst=198.51.100.2;"
            "act=allow;user=bob;proto=tcp")
        self.assertEqual(rec["src"], "192.0.2.1")

    def test_structured_data_before_a_comma_list(self) -> None:
        line = ('<165>1 2026-11-27T10:00:00.000+00:00 host app - - [meta sequenceId="1"] '
                "src=192.0.2.1,dst=198.51.100.2,act=allow,user=bob,port=443")
        rec = _pl._envelope_record(line)
        self.assertEqual((rec["src"], rec["port"]), ("192.0.2.1", "443"))

    def test_a_multi_word_first_key_after_prose(self) -> None:
        rec = _pl._parse_kv("Passed-Authentication: ok, IP Address=192.0.2.9, "
                            "Device IP Address=192.0.2.1, User-Name=alice")
        self.assertEqual(rec["IP Address"], "192.0.2.9")
        self.assertEqual(rec["Device IP Address"], "192.0.2.1")

    def test_a_list_opened_well_before_its_first_key(self) -> None:
        rec = _pl._envelope_record(
            "<182>Jun 15 17:17:18 h NFM-P-APP: failed [Set: Trap Destination for "
            "agent=192.0.2.245, view='', total varbinds=8, Log ID=98] Error: x, Cause: y")
        self.assertEqual(rec["Log ID"], "98")

    def test_a_space_before_a_quoted_ssv_cell(self) -> None:
        text = ('2026-11-27; 192.0.2.1; "a;b"; bob; allow\n'
                '2026-11-28; 192.0.2.2; "c;d"; amy; deny\n')
        ws = profile("<mem>", text)
        self.assertEqual(ws["detected_format"], "ssv")
        self.assertEqual(_pl.parse_records(text, "ssv")[0]["col_3"], "a;b")

    def test_leef_attributes_holding_a_query_string(self) -> None:
        rec = _pl._parse_leef("LEEF:2.0|V|P|1.0|41|^|src=192.0.2.8^url=http://x.example/p?a=1&b=2"
                              "^usrName=joe black^dst=198.51.100.5")
        self.assertEqual((rec["url"], rec["usrName"]), ("http://x.example/p?a=1&b=2", "joe black"))
        rec = _pl._parse_leef("LEEF:1.0|V|P|1.0|41|devTime=Nov 27 2026 10:00:00\t"
                              "url=http://x.example/p?a=1&b=2\tusrName=joe black")
        self.assertEqual((rec["devTime"], rec["usrName"]), ("Nov 27 2026 10:00:00", "joe black"))

    def test_leef2_declaring_a_space(self) -> None:
        rec = _pl._parse_leef('LEEF:2.0|Acme|GW|1.0|100|x20|src=192.0.2.1 usrName=alice '
                              'msg="Login failed for alice"')
        self.assertEqual(rec["msg"], "Login failed for alice")

    def test_a_capitalised_colon_list_with_prose_in_its_first_value(self) -> None:
        text = ("Message: Login failed: bad password; User: bob; Src: 192.0.2.4; Host: h1\n"
                "Message: Login ok; User: amy; Src: 192.0.2.5; Host: h2\n")
        rec = _pl.parse_records(text, _pl.detect_format(text))[0]
        self.assertEqual(rec["Message"], "Login failed: bad password")


class TestShapeThirdReview(unittest.TestCase):
    """The third 2.20.0 review's inputs."""

    def test_a_list_in_the_last_value_keeps_a_space_line(self) -> None:
        for line, key, want in (
            ("src=192.0.2.1 user=alice action=bind dn=CN=alice,OU=Sales,O=Corp,L=Leeds,C=GB",
             "dn", "CN=alice,OU=Sales,O=Corp,L=Leeds,C=GB"),
            ("src=192.0.2.1 url=/app;jsessionid=ABC;lang=en", "url", "/app;jsessionid=ABC;lang=en"),
            ("user=alice attrs=role=admin,dept=it,loc=uk", "attrs", "role=admin,dept=it,loc=uk"),
        ):
            rec = _pl._kv_record(line)
            self.assertEqual(rec[key], want, line)
            self.assertIn("user" if "user" in line else "src", rec)

    def test_two_dns_with_the_same_attribute_types(self) -> None:
        line = ("src=192.0.2.1 dst=198.51.100.2 subject=CN=www.example.com,O=Example,C=GB "
                "issuer=CN=R3,O=ExampleCA,C=US")
        rec = _pl._kv_record(line)
        self.assertEqual(rec["issuer"], "CN=R3,O=ExampleCA,C=US")
        self.assertEqual(rec["src"], "192.0.2.1")

    def test_an_unquoted_colon_column_keeps_a_headered_csv(self) -> None:
        text = ("time,src,user,details\n"
                "2026-11-27T10:00:00Z,192.0.2.1,alice,Policy: Block; Category: Social; Action: blocked\n"
                "2026-11-27T10:00:01Z,192.0.2.2,bob,Policy: Default; Category: News; Action: allowed\n")
        ws = profile("<mem>", text)
        self.assertEqual(ws["detected_format"], "csv")
        self.assertEqual(ws["record_count"], 2)

    def test_doubled_quotes_inside_a_quoted_value(self) -> None:
        rec = _pl._kv_record('src=192.0.2.1;ua="Mozilla ""x"";203.0.113.66";user=alice')
        self.assertEqual(rec["ua"], 'Mozilla "x";203.0.113.66')
        self.assertEqual(rec["user"], "alice")

    def test_quoted_values_holding_equals_in_a_colon_list(self) -> None:
        line = ('<134>Nov 27 10:00:00 gw01 CP - [action:"Accept"; url:"http://x.example/?a=1&b=2"; '
                'src:"192.0.2.1"; dst:"198.51.100.2"]')
        rec = _pl._envelope_record(line)
        self.assertEqual(rec["src"], "192.0.2.1")
        self.assertEqual(rec["url"], "http://x.example/?a=1&b=2")

    def test_a_short_body_with_a_repeated_key_still_merges(self) -> None:
        rec = _pl._envelope_record("<38>Nov 27 10:00:00 h sshd[1]: msg=failed user=root user=root src=203.0.113.5")
        self.assertEqual(rec["src"], "203.0.113.5")

    def test_a_class_path_of_four_entries_is_not_ssv(self) -> None:
        text = ("Starting app with classpath lib/a.jar;lib/b.jar;lib/c.jar;lib/d.jar\n"
                "Starting app with classpath lib/e.jar;lib/f.jar;lib/g.jar;lib/h.jar\n")
        self.assertEqual(_pl.detect_format(text), "unknown")

    def test_a_closer_found_across_a_delimiter(self) -> None:
        r = _pl._kv_reading("(note; user=alice; src=192.0.2.1; dst=198.51.100.1)")
        self.assertEqual((r.closer, r.pairs["dst"]), (")", "198.51.100.1"))

    def test_the_shape_reads_every_line(self) -> None:
        lines = ["a=1;b=2;c=3\n"] * 50 + ["a=1 b=2 c=3\n"] * 60
        shape = profile("<mem>", "".join(lines))["kv_shape"]
        self.assertEqual(shape["delimiter"], " ")


class TestShapeFourthReview(unittest.TestCase):
    """The fourth 2.20.0 review: a comma or semicolon reading may replace
    the space reading only where it keeps every key the space reading read."""

    def test_two_glued_values_keep_a_space_line(self) -> None:
        line = ("user=alice src=192.0.2.1 url=/portal;jsessionid=AB12 "
                "client_cert=CN=alice,OU=Staff,O=Example,L=London,C=GB")
        rec = _pl._kv_record(line)
        self.assertEqual((rec["user"], rec["src"], rec["url"]),
                         ("alice", "192.0.2.1", "/portal;jsessionid=AB12"))
        self.assertEqual(rec["client_cert"], "CN=alice,OU=Staff,O=Example,L=London,C=GB")

    def test_a_multi_word_key_covers_only_free_words(self) -> None:
        for line in ("user=sid=abc;Path=/;HttpOnly src=env=prod,team=sec,app=web",
                     "cookie=admins;users;vpn cat=a=1;b=2;c=3"):
            self.assertEqual(_pl._kv_reading(line).delim, " ", line)

    def test_structured_data_before_a_comma_body_is_kept(self) -> None:
        line = ('<38>1 2026-11-27T10:00:00.000+00:00 bastion01 authd 2211 AUTH '
                '[origin ip="192.0.2.9" software="authd"] user=alice, src=192.0.2.1, result=failure')
        rec = _pl._envelope_record(line)
        self.assertEqual((rec["ip"], rec["software"], rec["user"], rec["result"]),
                         ("192.0.2.9", "authd", "alice", "failure"))
        self.assertIn("ip", _pl._kv_reading(line).prelude)

    def test_cisco_ise_reads_clean(self) -> None:
        rec = _pl._parse_kv(
            "Passed-Authentication: Authentication succeeded, ConfigVersionId=123, "
            "Device IP Address=192.0.2.1, UserName=bob, "
            "SelectedAccessService=Default Network Access, Step=11001, NAS-Port=1")
        self.assertEqual(rec["UserName"], "bob")
        self.assertEqual(rec["Device IP Address"], "192.0.2.1")
        self.assertEqual(rec["SelectedAccessService"], "Default Network Access")

    def test_a_two_pair_line_is_left_to_the_space_reading(self) -> None:
        self.assertEqual(_pl._kv_reading("app=x; dst=env=prod,team=sec").delim, " ")

    def test_a_quoted_value_cannot_hide_a_pair_after_it(self) -> None:
        line = ("status=192.0.2.67, opened rhost=\"a b\" mpid=59768, euid=a;b, rip=5734")
        self.assertEqual(_pl._kv_record(line)["rhost"], "a b")

    def test_more_date_shapes_are_values(self) -> None:
        for cell in ("2026/11/27", "2026.11.27 10:00", "27-Nov-2026", "27 Nov 2026 10:00:00"):
            self.assertTrue(_pl._VALUE_CELL_RE.match(cell), cell)
        for cell in ("2xx", "95th Percentile", "802.1X User"):
            self.assertFalse(_pl._VALUE_CELL_RE.match(cell), cell)
