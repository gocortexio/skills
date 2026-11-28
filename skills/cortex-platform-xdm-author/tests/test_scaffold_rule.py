# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Tests for ``scripts/scaffold_rule.py``.

The scaffolder turns a profile_log.py worksheet into a starter MODEL
rule. The contract these tests pin: the output always lints clean (the
self-gate), is deterministic, wires the high-confidence scalar anchors
into the drain stage with type-correct wrapping, never duplicates a
target, and routes array / XDM_CONST leaves to the header TODO block
instead of emitting a broken assignment.
"""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

from _helpers import bundle_root  # noqa: E402

SCRIPTS = bundle_root() / "scripts"
FIXTURES = Path(__file__).resolve().parent / "fixtures"


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


_scaffold = _load("scaffold_rule")
_profile = _load("profile_log")
_lint = _load("lint_rule")
_verify = _load("verify_rule")


def _worksheet(fixture: str) -> dict:
    text = (FIXTURES / fixture).read_text(encoding="utf-8")
    return _profile.profile(str(FIXTURES / fixture), text)


def _make(fixture: str, **kw) -> str:
    ws = _worksheet(fixture)
    return _scaffold.scaffold(
        ws,
        kw.get("vendor", "Acme"),
        kw.get("product", "Demo"),
        kw.get("dataset", "acme_demo_raw"),
        kw.get("min_frequency", 3),
    )


class TestScaffoldOutput(unittest.TestCase):
    def test_kv_scaffold_lints_clean(self):
        rule = _make("sample.kv")
        errors = [v for v in _lint.lint(rule) if v["severity"] == "error"]
        self.assertEqual(errors, [], f"scaffold should self-gate clean: {errors}")

    def test_json_scaffold_lints_clean(self):
        rule = _make("acmeshield_waf.log", vendor="AcmeShield", product="WAF")
        errors = [v for v in _lint.lint(rule) if v["severity"] == "error"]
        self.assertEqual(errors, [], f"scaffold should self-gate clean: {errors}")

    def test_deterministic(self):
        a = _make("sample.kv")
        b = _make("sample.kv")
        self.assertEqual(a, b)

    def test_has_model_header_and_terminator(self):
        rule = _make("sample.kv")
        self.assertIn("[MODEL: dataset=acme_demo_raw]", rule)
        self.assertTrue(rule.rstrip().endswith(";"))
        self.assertIn("xdm.observer.vendor = \"Acme\"", rule)
        self.assertIn("xdm.observer.product = \"Demo\"", rule)

    def test_high_confidence_anchor_wired(self):
        rule = _make("sample.kv")
        # src_ip is a strong anchor for xdm.source.ipv4.
        self.assertIn("xdm.source.ipv4 = tmp_src_ip", rule)

    def test_integer_field_wrapped(self):
        rule = _make("sample.kv")
        # spt -> xdm.source.port (Number) must be wrapped to_integer(to_number()).
        self.assertIn("xdm.source.port = to_integer(to_number(tmp_spt))", rule)

    def test_no_duplicate_target(self):
        rule = _make("acmeshield_waf.log", vendor="AcmeShield", product="WAF")
        # Only the hardcoded xdm.event.type assignment should appear.
        assign_lines = [
            ln for ln in rule.splitlines()
            if ln.strip().startswith("xdm.event.type =")
        ]
        self.assertEqual(len(assign_lines), 1, assign_lines)

    def test_array_leaves_routed_to_todo(self):
        rule = _make("acmeshield_waf.log", vendor="AcmeShield", product="WAF")
        # transactions[].* leaves must not be extracted; they belong in the
        # TODO block, not the alter stages.
        self.assertNotIn("transactions[].http.method =", rule)
        self.assertIn("Pattern D'", rule)

    def test_array_xdm_field_uses_arraycreate(self):
        # A leaf whose top anchor is an Array-type XDM field must be wrapped.
        ws = {
            "detected_format": "json",
            "record_count": 1,
            "fields": [
                {
                    "path": "mac",
                    "leaf": "mac",
                    "type": "string",
                    "xdm_candidates": [
                        {"xdm_path": "xdm.source.host.mac_addresses",
                         "frequency": 50, "score": 100}
                    ],
                }
            ],
            "object_arrays": [],
        }
        rule = _scaffold.scaffold(ws, "Acme", "Demo", "acme_demo_raw")
        self.assertIn(
            "xdm.source.host.mac_addresses = if(tmp_mac != null, "
            "arraycreate(tmp_mac), null)",
            rule,
        )
        errors = [v for v in _lint.lint(rule) if v["severity"] == "error"]
        self.assertEqual(errors, [])


class TestScaffoldSyslogStage0(unittest.TestCase):
    """A syslog worksheet must gain the Stage 0 envelope layer before the
    payload: PRI-anchored host capture, the function-form priority decode
    in separate alter stages, and the envelope drains seeded as a
    fallback."""

    def _rule(self) -> str:
        return _make("syslog_cortexgrid.log", vendor="CortexGrid",
                     product="Sentinel", dataset="cortexgrid_sentinel_raw")

    def test_emits_pri_and_host_capture(self):
        rule = self._rule()
        self.assertIn('regextract(_raw_log, "^<(\\d{1,3})>")', rule)
        self.assertIn(
            "tmp_syslog_host_raw = coalesce(tmp_host_5424, tmp_host_3164)", rule
        )
        # NIL-hostname guard: RFC 5424 permits "-" for HOSTNAME; the
        # scaffold nulls it rather than mapping the literal dash.
        self.assertIn(
            'tmp_syslog_host = if(tmp_syslog_host_raw != "-", tmp_syslog_host_raw)',
            rule,
        )

    def test_stage0_is_relay_aware(self):
        # HARD RULE: the emitted envelope must be prepend-robust -- the RFC
        # 3164 host and the origin PRI are captured through a greedy ^.*
        # prefix so a relay-prepended header is skipped to the origin.
        rule = self._rule()
        self.assertIn(
            'tmp_host_3164  = arrayindex(regextract(_raw_log, '
            '"^.*<\\d{1,3}>[A-Za-z]{3}', rule
        )
        # PRI is coalesce(origin-greedy, first) -- the ^<( fallback remains.
        self.assertIn(
            'regextract(_raw_log, "^.*<(\\d{1,3})>[A-Za-z]{3}', rule
        )
        self.assertIn('regextract(_raw_log, "^<(\\d{1,3})>")', rule)
        # No ERR-030 self-flag from the relay-aware envelope captures.
        self.assertNotIn("ERR-030", [v["rule_id"] for v in _lint.lint(rule)])

    def test_facility_and_severity_in_separate_alters(self):
        rule = self._rule()
        # Severity reads the facility temp, so they cannot share an alter
        # (ERR-024). The decode must be split across two stages.
        self.assertIn("tmp_pri_facility = to_integer(divide(tmp_pri, 8))", rule)
        self.assertIn(
            "tmp_pri_severity = to_integer(subtract(tmp_pri, "
            "multiply(tmp_pri_facility, 8)))",
            rule,
        )

    def test_envelope_drains_present(self):
        rule = self._rule()
        self.assertIn("xdm.observer.name = tmp_syslog_host", rule)
        self.assertIn("xdm.event.log_level = tmp_pri_log_level", rule)
        self.assertIn("xdm.alert.severity = tmp_pri_sev_band", rule)

    def test_self_gates_clean_including_envelope_lints(self):
        rule = self._rule()
        ids = [v["rule_id"] for v in _lint.lint(rule)]
        self.assertNotIn("WARN-040", ids)  # PRI-anchored, not vendor-anchored
        self.assertNotIn("WARN-041", ids)  # severity is decoded
        errors = [v for v in _lint.lint(rule) if v["severity"] == "error"]
        self.assertEqual(errors, [], f"syslog scaffold not clean: {errors}")

    def test_non_syslog_has_no_stage0(self):
        rule = _make("sample.kv")
        self.assertNotIn("tmp_pri_facility", rule)
        self.assertNotIn("tmp_syslog_host", rule)


class TestScaffoldAuthMandatory(unittest.TestCase):
    """When the profiler flags an authentication event, the scaffold pads
    the mandatory fields that have an official placeholder, sets
    xdm.event.type to an authentication value, and lists the un-paddable
    mandatory fields as TODOs. It always self-gates clean (no errors)."""

    def _rule(self) -> str:
        return _make("auth_event.jsonl", vendor="Okta", product="SystemLog",
                     dataset="okta_systemlog_raw")

    def test_event_type_is_authentication(self):
        self.assertIn('xdm.event.type = "authentication"', self._rule())

    def test_paddable_fields_seeded(self):
        rule = self._rule()
        self.assertIn(
            "xdm.event.tags = arraycreate(XDM_CONST.EVENT_TAG_AUTHENTICATION)",
            rule,
        )
        # xdm.auth.service is NOT paddable: the role is decided per
        # event type, so a seeded default would assert a flow shape the
        # scaffolder cannot know. It is a must-extract TODO instead.
        self.assertNotIn('xdm.auth.service = "Login"', rule)
        self.assertIn("xdm.auth.service             -- AUTH MANDATORY", rule)
        self.assertIn(
            "xdm.network.ip_protocol = XDM_CONST.IP_PROTOCOL_IP", rule
        )

    def test_operation_is_not_blind_padded(self):
        # xdm.event.operation is an XDM_CONST.OPERATION_TYPE enum with no
        # neutral member, so the scaffold must NOT emit a guessed
        # AUTH_LOGIN; it is a must-extract TODO the author derives.
        rule = self._rule()
        self.assertNotIn("xdm.event.operation = XDM_CONST", rule)
        self.assertIn("xdm.event.operation", rule)  # present as a TODO line

    def test_unpaddable_fields_listed_as_todo(self):
        rule = self._rule()
        # upn / operation / original_event_type / outcome / target.resource
        # .name cannot be padded with a safe value, so they appear as AUTH
        # MANDATORY TODOs for the author.
        self.assertIn("AUTH MANDATORY", rule)
        self.assertIn("xdm.source.user.upn", rule)
        self.assertIn("xdm.event.operation", rule)
        self.assertIn("xdm.target.resource.name", rule)

    def test_target_resource_name_is_never_padded(self):
        # The contrast with xdm.target.ipv4 is the point: an empty target
        # ADDRESS is honest, an empty target IDENTITY is not. A padded
        # target is how an inverted auth rule passes the linter, so the
        # scaffold must never seed a placeholder here (WARN-055).
        rule = self._rule()
        self.assertNotIn('xdm.target.resource.name = ""', rule)
        self.assertNotIn("xdm.target.resource.name = null", rule)

    def test_self_gates_clean(self):
        errors = [v for v in _lint.lint(self._rule())
                  if v["severity"] == "error"]
        self.assertEqual(errors, [], f"auth scaffold not error-clean: {errors}")

    def test_recommended_identity_mirror_listed_as_todo(self):
        # The mirror is emitted as guidance, never as a seeded assignment:
        # it must repeat its user twin's derivation character for
        # character, and the scaffolder does not know that derivation yet.
        rule = self._rule()
        self.assertIn("AUTH RECOMMENDED", rule)
        self.assertIn("xdm.source.identity.upn", rule)
        self.assertIn("mirror of xdm.source.user.upn", rule)

    def test_mirror_is_never_seeded_as_an_assignment(self):
        rule = self._rule()
        for line in rule.splitlines():
            if ".identity." in line:
                self.assertTrue(
                    line.lstrip().startswith("//"),
                    f"identity mirror emitted as code, not a TODO: {line}",
                )

    def test_scaffold_does_not_trip_the_mirror_check(self):
        # A scaffold that raised INFO-014 on its own output would be
        # telling the author their worksheet is defective before they
        # have written anything.
        vios = [v for v in _lint.lint(self._rule())
                if v["rule_id"] == "INFO-014"]
        self.assertEqual(vios, [], vios)

    def test_non_auth_worksheet_has_no_auth_block(self):
        rule = _make("sample.kv")
        self.assertNotIn('xdm.event.type = "authentication"', rule)
        self.assertNotIn("EVENT_TAG_AUTHENTICATION", rule)
        self.assertNotIn("AUTH MANDATORY", rule)
        self.assertNotIn("AUTH RECOMMENDED", rule)


class TestScaffoldNetworkMandatory(unittest.TestCase):
    """When the profiler flags a network event, the scaffold pads the
    mandatory fields that have a type-valid placeholder, sets
    xdm.event.type to a network value, emits the story tag, and lists
    the un-paddable fields as TODOs. Always self-gates clean."""

    def _rule(self) -> str:
        return _make("network_event.jsonl", vendor="AcmeFW", product="NGFW",
                     dataset="acmefw_ngfw_raw")

    def test_event_type_and_tag(self):
        rule = self._rule()
        self.assertIn('xdm.event.type = "network"', rule)
        self.assertIn(
            "xdm.event.tags = arraycreate(XDM_CONST.EVENT_TAG_NETWORK)", rule
        )

    def test_paddable_fields_seeded(self):
        rule = self._rule()
        self.assertIn(
            "xdm.network.ip_protocol = XDM_CONST.IP_PROTOCOL_IP", rule
        )
        self.assertIn(
            'xdm.network.protocol_layers = arraycreate("IP")', rule
        )
        self.assertIn("xdm.source.is_internal_ip = false", rule)
        self.assertIn("xdm.target.is_internal_ip = false", rule)

    def test_http_leaves_not_padded_onto_a_bare_flow(self):
        # This sample is a firewall flow: addresses, ports, byte counts,
        # a rule name and a session id. No URL, no HTTP field, so it has
        # no HTTP layer and must not be given one. This test previously
        # asserted the opposite and was what locked the defect in.
        rule = self._rule()
        for leaf in (
            "xdm.network.http.http_header.header",
            "xdm.network.http.http_header.value",
            "xdm.network.http.url_category",
        ):
            self.assertNotIn(f"{leaf} =", rule)

    def test_anchor_wired_fields_not_overwritten(self):
        # src_ip is wired from the log by the anchor loop; the network pad
        # must not duplicate the target.
        rule = self._rule()
        self.assertIn("xdm.source.ipv4 = tmp_src_ip", rule)
        assigns = [ln for ln in rule.splitlines()
                   if ln.strip().startswith("xdm.source.ipv4 =")]
        self.assertEqual(len(assigns), 1, assigns)

    def test_self_gates_clean(self):
        errors = [v for v in _lint.lint(self._rule())
                  if v["severity"] == "error"]
        self.assertEqual(errors, [], f"network scaffold not clean: {errors}")

    def test_syslog_network_composes_with_stage0(self):
        rule = _make("network_event_syslog.log", vendor="AcmeFW",
                     product="NGFW", dataset="acmefw_ngfw_raw")
        # Stage 0 envelope AND the network block in the same scaffold.
        self.assertIn("tmp_pri_facility = to_integer(divide(tmp_pri, 8))", rule)
        self.assertIn("xdm.observer.name = tmp_syslog_host", rule)
        self.assertIn(
            "xdm.event.tags = arraycreate(XDM_CONST.EVENT_TAG_NETWORK)", rule
        )
        errors = [v for v in _lint.lint(rule) if v["severity"] == "error"]
        self.assertEqual(errors, [], f"syslog network scaffold: {errors}")

    def test_dual_worksheet_merges_tags_once(self):
        # Synthetic worksheet carrying BOTH story detections: exactly one
        # merged tags assignment, and outcome is NOT padded (the stricter
        # authentication vocabulary forbids OUTCOME_UNKNOWN).
        ws = {
            "detected_format": "jsonl",
            "record_count": 1,
            "fields": [],
            "object_arrays": [],
            "authentication": {"detected": True, "signals": []},
            "network": {"detected": True, "signals": []},
        }
        rule = _scaffold.scaffold(ws, "AcmeVPN", "Gateway", "acmevpn_gw_raw")
        self.assertIn(
            "xdm.event.tags = arraycreate(XDM_CONST.EVENT_TAG_AUTHENTICATION, "
            "XDM_CONST.EVENT_TAG_NETWORK)",
            rule,
        )
        tags_lines = [ln for ln in rule.splitlines()
                      if ln.strip().startswith("xdm.event.tags =")]
        self.assertEqual(len(tags_lines), 1, tags_lines)
        self.assertIn('xdm.event.type = "authentication"', rule)
        self.assertNotIn("xdm.event.outcome = XDM_CONST.OUTCOME_UNKNOWN", rule)
        errors = [v for v in _lint.lint(rule) if v["severity"] == "error"]
        self.assertEqual(errors, [], f"dual scaffold not clean: {errors}")

    def test_non_network_worksheet_has_no_network_block(self):
        # The IdP login fixture detects authentication only.
        rule = _make("auth_event.jsonl", vendor="Okta", product="SystemLog")
        self.assertNotIn("EVENT_TAG_NETWORK", rule)
        self.assertNotIn("NETWORK MANDATORY", rule)
        self.assertNotIn("xdm.target.sent_bytes", rule)


class TestScaffoldCli(unittest.TestCase):
    def test_stdin_pipe_exit_zero(self):
        ws = json.dumps(_worksheet("sample.kv"))
        cp = subprocess.run(
            [sys.executable, str(SCRIPTS / "scaffold_rule.py"), "-",
             "--vendor", "Acme", "--product", "Demo"],
            input=ws, capture_output=True, text=True, check=False,
        )
        self.assertEqual(cp.returncode, 0, cp.stderr)
        self.assertIn("[MODEL: dataset=acme_demo_raw]", cp.stdout)

    def test_bad_json_exits_two(self):
        cp = subprocess.run(
            [sys.executable, str(SCRIPTS / "scaffold_rule.py"), "-"],
            input="not json", capture_output=True, text=True, check=False,
        )
        self.assertEqual(cp.returncode, 2)


class TestScaffoldProvenanceBlock(unittest.TestCase):
    """Every generated rule carries the regexable GOCORTEX_SKILLS
    provenance block; name / version come from SKILL.md, model and the
    warning count from the build environment (or the self-lint)."""

    def test_block_present_with_all_keys(self):
        rule = _make("sample.kv")
        for key in (
            "// Generated via",
            'GOCORTEX_SKILLS_MODEL="',
            'GOCORTEX_SKILLS_SKILL_NAME="cortex-platform-xdm-author"',
            'GOCORTEX_SKILLS_SKILL_VERSION="',
            'GOCORTEX_SKILLS_SKILL_WARNING_COUNT="',
            'GOCORTEX_SKILLS_SOURCE_BASIS="',
        ):
            self.assertIn(key, rule, key)
        # The placeholder must be resolved to a concrete count.
        self.assertNotIn("__PENDING__", rule)
        # With no reference supplied, the scaffolder defaults to sample-only.
        self.assertIn('GOCORTEX_SKILLS_SOURCE_BASIS="sample-only"', rule)

    def test_env_overrides_model_count_and_basis(self):
        env = dict(os.environ)
        env["GOCORTEX_SKILLS_MODEL"] = "test-model-x"
        env["GOCORTEX_SKILLS_SKILL_WARNING_COUNT"] = "3"
        env["GOCORTEX_SKILLS_SOURCE_BASIS"] = "spec-backed"
        ws = json.dumps(_worksheet("sample.kv"))
        cp = subprocess.run(
            [sys.executable, str(SCRIPTS / "scaffold_rule.py"), "-",
             "--vendor", "Acme", "--product", "Demo"],
            input=ws, capture_output=True, text=True, check=False, env=env,
        )
        self.assertEqual(cp.returncode, 0, cp.stderr)
        self.assertIn('GOCORTEX_SKILLS_MODEL="test-model-x"', cp.stdout)
        self.assertIn('GOCORTEX_SKILLS_SKILL_WARNING_COUNT="3"', cp.stdout)
        self.assertIn('GOCORTEX_SKILLS_SOURCE_BASIS="spec-backed"', cp.stdout)


class TestHttpLeavesAreGatedOnAnHttpLayer(unittest.TestCase):
    """The three xdm.network.http.* leaves are mandatory only for a
    network event that CARRIES an HTTP layer. SKILL.md states it as a
    hard rule -- never pad a header name, a header value and a URL
    category onto a router SSH login, an SNMP failure or a control-plane
    record -- and lint_rule._rule_claims_http_layer gates WARN-043 the
    same way. The scaffolder used to pad them on every network-flagged
    sample, so its own output asserted a protocol the source never saw."""

    def test_gate_is_false_without_http_evidence(self):
        for targets in (
            set(),
            {"xdm.source.ipv4", "xdm.target.port", "xdm.network.ip_protocol"},
            {"xdm.network.application_protocol"},  # ssh / snmp, not HTTP
        ):
            with self.subTest(targets=sorted(targets)):
                self.assertFalse(_scaffold._claims_http_layer(targets))

    def test_gate_is_true_on_an_http_field_or_a_url(self):
        for targets in (
            {"xdm.network.http.method"},
            {"xdm.network.http.response_code"},
            {"xdm.target.url"},
            {"xdm.source.url"},
        ):
            with self.subTest(targets=sorted(targets)):
                self.assertTrue(_scaffold._claims_http_layer(targets))

    def test_http_leaves_absent_from_the_unconditional_network_set(self):
        unconditional = {f for f, _ in _scaffold._NETWORK_PADDABLE}
        for leaf in (
            "xdm.network.http.http_header.header",
            "xdm.network.http.http_header.value",
            "xdm.network.http.url_category",
        ):
            self.assertNotIn(leaf, unconditional)

    def test_syslog_network_source_gets_no_http_pads(self):
        # A plain syslog network feed with no HTTP layer anywhere.
        ws = json.dumps(_worksheet("network_event_syslog.log"))
        cp = subprocess.run(
            [sys.executable, str(SCRIPTS / "scaffold_rule.py"), "-",
             "--vendor", "Acme", "--product", "Router"],
            input=ws, capture_output=True, text=True, check=False,
        )
        self.assertEqual(cp.returncode, 0, cp.stderr)
        for leaf in (
            "xdm.network.http.http_header.header",
            "xdm.network.http.http_header.value",
            "xdm.network.http.url_category",
        ):
            self.assertNotIn(
                f"{leaf} =", cp.stdout,
                f"{leaf} padded onto a source with no HTTP layer",
            )


if __name__ == "__main__":
    unittest.main()


class TestObserverColumnsAreNeverSeededIntoAParty(unittest.TestCase):
    """The observer law in the scaffolder (references/hard-rules.md).

    Reproduced at 2.18.1 on a CEF sample carrying dvc, dvchost and src: the
    scaffold wired dvc (the firewall) into xdm.source.ipv4 and dvchost into
    xdm.source.ipv6, then listed the record's real src as "xdm.source.ipv4
    already mapped". The result linted clean. Every value here is
    fictional."""

    CEF = (
        "CEF:0|ExampleVendor|ExampleFW|1.0|100|Traffic allowed|3|dvc=192.0.2.10 "
        "dvchost=fw01.example.net src=10.0.0.5 spt=51000 dst=203.0.113.9 dpt=443 "
        "proto=TCP act=allow\n"
        "CEF:0|ExampleVendor|ExampleFW|1.0|100|Traffic allowed|3|dvc=192.0.2.10 "
        "dvchost=fw01.example.net src=10.0.0.6 spt=51001 dst=203.0.113.10 dpt=443 "
        "proto=TCP act=allow\n"
        "CEF:0|ExampleVendor|ExampleFW|1.0|101|Admin login|5|dvc=192.0.2.10 "
        "dvchost=fw01.example.net suser=admin src=10.0.0.7 act=login outcome=success\n"
    )

    @classmethod
    def setUpClass(cls):
        ws = _profile.profile("cef.log", cls.CEF)
        cls.rule = _scaffold.scaffold(ws, "Example", "FW", "example_fw_raw", 3)

    def test_the_device_name_goes_to_the_observer(self):
        self.assertIn("xdm.observer.name = tmp_dvchost", self.rule)

    def test_the_real_source_is_wired(self):
        self.assertIn("xdm.source.ipv4 = tmp_src", self.rule)
        self.assertNotIn("src                          -- xdm.source.ipv4 already mapped",
                         self.rule)

    def test_no_device_column_reaches_a_party_field(self):
        for line in self.rule.splitlines():
            if line.strip().startswith("xdm.") and ("tmp_dvc" in line):
                with self.subTest(line=line):
                    self.assertTrue(line.strip().startswith("xdm.observer."), line)

    def test_the_device_address_is_listed_with_the_reason(self):
        self.assertIn("dvc                          -- the reporting device's address",
                      self.rule)

    def test_the_scaffold_lints_with_no_observer_finding(self):
        ids = [v["rule_id"] for v in _lint.lint(self.rule)]
        self.assertNotIn("ERR-037", ids)
        self.assertNotIn("WARN-062", ids)

    def test_an_ambiguous_column_is_asked_about_not_routed(self):
        # Fix round F25: origin, device_ip and relay_ip MAY name the device
        # and name a party in some feeds, so the scaffold asks.
        ws = _profile.profile("amb.jsonl",
                              '{"origin": "192.0.2.30", "relay_ip": "192.0.2.31", "src": "10.0.0.9"}\n'
                              '{"origin": "192.0.2.32", "relay_ip": "192.0.2.31", "src": "10.0.0.8"}\n')
        rule = _scaffold.scaffold(ws, "Example", "App", "example_app_raw", 3)
        self.assertNotIn("= tmp_origin", rule)
        self.assertNotIn("= tmp_relay_ip", rule)
        self.assertEqual(rule.count("MAY name the reporting device"), 2)

    def test_a_resident_agent_column_is_listed_not_seeded(self):
        ws = _profile.profile("agent.jsonl",
                              '{"agentIpV4": "192.0.2.20", "src": "10.0.0.9"}\n'
                              '{"agentIpV4": "192.0.2.21", "src": "10.0.0.8"}\n')
        rule = _scaffold.scaffold(ws, "Example", "EDR", "example_edr_raw", 3)
        self.assertNotIn("= tmp_agentipv4", rule)
        self.assertIn("the host an on-host agent runs on", rule)


class TestNatTranslationIsNotAutoWired(unittest.TestCase):
    """FortiGate tranip: trandisp, not the key, says which side was
    rewritten, and the bundle's own fixture pairs trandisp="snat" with an
    address reading as the firewall's own egress. The Fortinet content pack
    leaves it NOT MAPPED; the scaffold now does too, with the reason."""

    def test_tranip_is_listed_not_wired(self):
        rule = _make("fortinet_fortigate_traffic.log")
        self.assertNotIn("xdm.intermediate.ipv4 = tmp_tranip", rule)
        self.assertIn("NAT translation: trandisp, not the key", rule)


class TestSemicolonScaffold(unittest.TestCase):
    """2.20.0: a semicolon (or comma, or key: value;) source is scaffolded
    with one Recipe 17 regextract per field from _raw_log, never as bare
    column reads, and the scaffold still lints clean (it refuses to print
    otherwise). The values are proved by evaluating the rule offline."""

    def _rule_and_values(self, fixture: str) -> tuple:
        rule = _make(fixture)
        text = (FIXTURES / fixture).read_text(encoding="utf-8")
        lines = [ln for ln in text.splitlines() if ln.strip()]
        return rule, [_verify.evaluate_rule(rule, {"_raw_log": ln}) for ln in lines]

    def _errors(self, rule: str) -> list:
        return [v["rule_id"] for v in _lint.lint(rule) if v["severity"] == "error"]

    def test_kv_semicolon_extracts_by_key(self):
        rule, outs = self._rule_and_values("semicolon_kv.log")
        self.assertEqual(self._errors(rule), [])
        self.assertIn(_scaffold._kv_regex("src", {"pair": "=", "delimiter": ";"}), rule)
        self.assertNotIn("tmp_src = src", rule)
        self.assertEqual(outs[0].get("xdm.source.ipv4"), "192.0.2.10")
        self.assertEqual(outs[0].get("xdm.source.port"), 51544)
        self.assertEqual(outs[1].get("xdm.source.user.username"), "bob")

    def test_syslog_kv_body_is_anchored_on_the_key(self):
        rule, outs = self._rule_and_values("semicolon_kv_syslog.log")
        self.assertEqual(self._errors(rule), [])
        self.assertNotIn("ERR-030", [v["rule_id"] for v in _lint.lint(rule)])
        self.assertIn(_scaffold._kv_regex("src", {"pair": "=", "delimiter": ";"}), rule)
        self.assertIn("payload is key/value pairs", rule)
        self.assertEqual(outs[1].get("xdm.target.ipv4"), "198.51.100.21")

    def test_colon_kv_body(self):
        rule, outs = self._rule_and_values("colon_kv_syslog.log")
        self.assertEqual(self._errors(rule), [])
        shape = _worksheet("colon_kv_syslog.log")["kv_shape"]
        self.assertIn(_scaffold._kv_regex("src", shape), rule)
        self.assertEqual([o.get("xdm.source.ipv4") for o in outs],
                         ["192.0.2.10", "192.0.2.11", "192.0.2.12"])

    def _expr(self, key, shape, line, fmt="kv-semicolon"):
        expr = _scaffold._extract_expr(fmt, key, shape)
        return _verify.Evaluator({"_raw_log": line}, False).eval(_verify.parse_expr(expr))

    def test_a_key_after_any_prelude_punctuation(self):
        # The profiler reads these first keys, so must the rule.
        for shape, line, key, want in (
            ({"pair": "=", "delimiter": " "}, "relay <189>timestamp=1781583407 devname=fw", "timestamp", "1781583407"),
            ({"pair": "=", "delimiter": ","}, "audit:user=alice,src=192.0.2.1", "user", "alice"),
            ({"pair": "=", "delimiter": ";"}, "id|user=alice;src=192.0.2.1", "user", "alice"),
        ):
            self.assertEqual(self._expr(key, shape, line, "syslog-3164"), want, line)

    def test_the_recorded_closer_ends_the_list(self):
        shape = {"pair": ":", "delimiter": ";", "closer": "]"}
        line = '<134>Nov 27 10:00:09 gw01 GW - [rule:"14"; product:"Example Gateway; Firewall"]'
        self.assertEqual(self._expr("product", shape, line), "Example Gateway; Firewall")
        shape = {"pair": "=", "delimiter": ",", "closer": ")"}
        line = "(Task=vty0, Ip=192.0.2.5, Command=display (x))"
        self.assertEqual(self._expr("Command", shape, line), "display (x)")
        self.assertEqual(self._expr("Ip", shape, line), "192.0.2.5")

    def test_without_a_list_a_closer_is_text(self):
        shape = {"pair": "=", "delimiter": ";", "closer": None}
        self.assertEqual(self._expr("msg", shape, "src=192.0.2.1;msg=step 1) done;user=bob"), "step 1) done")
        self.assertEqual(self._expr("data", shape, 'src=192.0.2.1;data={a:{b:1}};user=bob'), "{a:{b:1}}")
        self.assertEqual(self._expr("msg", shape, "src=192.0.2.2;msg=thanks :);user=amy"), "thanks :)")

    def test_a_space_delimited_value_reads_as_the_profiler_reads_it(self):
        shape = {"pair": "=", "delimiter": " "}
        line = '<165>1 2026-11-27T10:00:00+00:00 srx1 RT_FLOW - - [junos@2636 policy-name="allow-web" src="192.0.2.1"] done'
        self.assertEqual(self._expr("policy-name", shape, line, "syslog-5424"), "allow-web")
        self.assertEqual(self._expr("src", shape, line, "syslog-5424"), "192.0.2.1")
        line = "<189>Nov 27 10:00:00 fw01 date=2026-11-27 ua=Mozilla\"5 user=alice srcip=192.0.2.1"
        self.assertEqual(self._expr("ua", shape, line, "syslog-3164"), "Mozilla5")
        self.assertEqual(self._expr("user", shape, line, "syslog-3164"), "alice")

    def test_a_key_inside_an_earlier_quoted_value_is_skipped(self):
        shape = {"pair": "=", "delimiter": ";"}
        self.assertEqual(self._expr("user", shape, 'msg="failed for user=evil";user=alice'), "alice")

    def test_a_key_inside_an_earlier_unquoted_value_is_skipped(self):
        # A URL query, a DN or a message the source does not control must
        # not set the field: on a comma or semicolon line a key follows the
        # delimiter, or is the line's first key.
        shape = {"pair": "=", "delimiter": ";"}
        self.assertEqual(self._expr("user", shape, "src=192.0.2.1;url=/login?user=evil&x=1;user=alice"), "alice")
        self.assertEqual(self._expr("user", shape, "src=192.0.2.1;msg=Login failed for user=evil;user=alice"), "alice")
        self.assertEqual(self._expr("uid", shape, "user=uid=bob,ou=people;uid=1001"), "1001")
        shape = {"pair": ":", "delimiter": ";"}
        line = "<134>Nov 27 10:00:01 gw01 ExampleGW: note: from src: 203.0.113.9 blocked; src: 192.0.2.10; dst: 198.51.100.20;"
        self.assertEqual(self._expr("dst", shape, line), "198.51.100.20")

    def test_a_stray_quote_does_not_hide_later_fields(self):
        shape = {"pair": "=", "delimiter": ";"}
        line = 'src=192.0.2.1;dev=Monitor 27";user=alice;act=allow'
        # The unquote step strips every quote, an inch mark included
        # (Recipe 17 says so); what matters is that the fields after it read.
        self.assertEqual(self._expr("dev", shape, line), "Monitor 27")
        self.assertEqual(self._expr("user", shape, line), "alice")
        self.assertEqual(self._expr("act", shape, line), "allow")

    def test_a_multi_word_key_is_not_matched_inside_a_longer_one(self):
        shape = {"pair": "=", "delimiter": ","}
        line = "ok, Device IP Address=192.0.2.3, IP Address=192.0.2.8, User=alice"
        self.assertEqual(self._expr("IP Address", shape, line), "192.0.2.8")
        self.assertEqual(self._expr("Device IP Address", shape, line), "192.0.2.3")
        self.assertEqual(self._expr("Name", {"pair": "=", "delimiter": ";"},
                                    "a=1;Device Name=fw1;Name=alice"), "alice")

    def test_a_delimiter_inside_a_value_is_kept(self):
        shape = {"pair": "=", "delimiter": ","}
        self.assertEqual(self._expr("groups", shape, "groups=admins,users,src=192.0.2.1"), "admins,users")

    def test_a_colon_value_holding_a_drive_letter(self):
        shape = {"pair": ":", "delimiter": ";"}
        line = r"paths: C:\a; D:\b; src: 192.0.2.1; act: allow;"
        self.assertEqual(self._expr("paths", shape, line), r"C:\a; D:\b")

    def test_keys_that_differ_only_by_case_are_flagged(self):
        text = "Src=192.0.2.1;src=192.0.2.2;user=alice\nSrc=192.0.2.3;src=192.0.2.4;user=bob\n"
        ws = _profile.profile("<mem>", text)
        rule = _scaffold.scaffold(ws, "Acme", "Demo", "acme_demo_raw", 3)
        self.assertIn("Src / src", rule)
        self.assertIn("regextract folds case", rule)

    def test_a_repeated_key_and_a_mixed_sample_are_flagged(self):
        text = ("Step=11001;Step=11017;src=192.0.2.1;user=alice\n"
                "Step=11001;Step=11017;src=192.0.2.2;user=bob\n"
                "src=192.0.2.3 dst=198.51.100.1 user=carol act=login\n")
        ws = _profile.profile("<mem>", text)
        rule = _scaffold.scaffold(ws, "Acme", "Demo", "acme_demo_raw", 3)
        self.assertIn("Step", ws["kv_shape"]["repeated_keys"])
        self.assertIn("appears more than once on a line", rule)
        self.assertIn("some lines read as", rule)

    def test_a_repeated_column_name_is_left_to_the_author(self):
        text = "time;FUTURE_USE;src;FUTURE_USE;user\n2026-11-27;a;192.0.2.1;b;bob\n2026-11-28;c;192.0.2.2;d;amy\n"
        ws = _profile.profile("<mem>", text)
        rule = _scaffold.scaffold(ws, "Acme", "Demo", "acme_demo_raw", 3)
        self.assertIn("names this column more than once", rule)

    def test_a_headerless_row_message_is_never_mapped(self):
        for text in ("2026-11-27T10:00:00,192.0.2.1,bob,allow,Session opened\n" * 3,
                     "2026-11-27T10:00:00;192.0.2.1;bob;login;success;x\n" * 3):
            ws = _profile.profile("<mem>", text)
            rule = _scaffold.scaffold(ws, "Acme", "Demo", "acme_demo_raw", 3)
            self.assertNotIn("tmp_message", rule)
            self.assertIn("kept by the profiler for its story scan", rule)

    def test_a_quoted_cell_after_a_space(self):
        expr = _scaffold._extract_expr("ssv", "c", None, ["a", "b", "c", "d"])
        got = _verify.Evaluator({"_raw_log": '2026-11-27; 192.0.2.1; "a;b"; bob'}, False).eval(_verify.parse_expr(expr))
        self.assertEqual(got, "a;b")

    def test_positional_by_index(self):
        rule, outs = self._rule_and_values("semicolon_positional.ssv")
        self.assertEqual(self._errors(rule), [])
        self.assertIn(_scaffold._position_regex(1, ";"), rule)
        # The header row maps as data, which is why the scaffold says so.
        self.assertIn("drop it in the filter", rule)
        self.assertEqual(outs[1].get("xdm.source.ipv4"), "192.0.2.10")
        self.assertEqual(outs[2].get("xdm.target.ipv4"), "198.51.100.21")

    def test_headerless_columns_are_left_to_the_author(self):
        # col_1, col_2, ... name nothing, so no anchor matches and every
        # column is a TODO, never a guessed mapping.
        rule = _make("semicolon_positional_headerless.ssv")
        self.assertEqual(self._errors(rule), [])
        self.assertIn("col_2                        -- no XDM anchor match", rule)
        self.assertNotIn("drop it in the filter", rule)


class TestSemicolonScaffoldThirdReview(unittest.TestCase):
    """The third 2.20.0 review's rule-side inputs."""

    def _expr(self, key, shape, line, fmt="kv-semicolon"):
        expr = _scaffold._extract_expr(fmt, key, shape)
        return _verify.Evaluator({"_raw_log": line}, False).eval(_verify.parse_expr(expr))

    def test_a_space_line_key_never_matches_mid_value(self):
        shape = {"pair": "=", "delimiter": " "}
        line = "<134>Nov 27 10:00:00 px01 app: src=192.0.2.9 msg=hello:user=evil user=alice act=deny"
        self.assertEqual(self._expr("user", shape, line, "syslog-3164"), "alice")
        line = "<134>Nov 27 10:00:00 px01 app: src=192.0.2.9 url=/s(user=evil) user=alice"
        self.assertEqual(self._expr("user", shape, line, "syslog-3164"), "alice")

    def test_a_key_inside_the_first_value_is_never_the_first_key(self):
        shape = {"pair": "=", "delimiter": ";"}
        self.assertIsNone(self._expr("user", shape, "url=/login?user=evil;src=192.0.2.1"))
        self.assertEqual(self._expr("src", shape, '<165>1 2026-11-27T10:00:00+00:00 h a - - [meta n="1"] src=192.0.2.1;dst=198.51.100.2'), "192.0.2.1")

    def test_a_line_quoted_whole(self):
        shape = {"pair": "=", "delimiter": ";"}
        self.assertEqual(self._expr("src", shape, '"src=192.0.2.1;user=alice;act=allow"'), "192.0.2.1")
        shape = {"pair": "=", "delimiter": " "}
        line = '<134>Nov 27 10:00:01 h app: "src=192.0.2.1 dst=198.51.100.1 user=alice act=allow"'
        self.assertEqual(self._expr("src", shape, line, "syslog-3164"), "192.0.2.1")
        self.assertEqual(self._expr("user", shape, line, "syslog-3164"), "alice")

    def test_doubled_quotes_do_not_stall_the_scan(self):
        shape = {"pair": "=", "delimiter": ";"}
        line = 'src=192.0.2.1;ua="Mozilla ""x"";203.0.113.66";user=alice'
        self.assertEqual(self._expr("user", shape, line), "alice")
        self.assertEqual(self._expr("ua", shape, line), "Mozilla x;203.0.113.66")

    def test_positional_doubled_quotes_and_no_backtracking(self):
        import time
        line = '2026-11-27T10:01:00;"Mozilla ""x"";203.0.113.66;admin";192.0.2.9;alice;deny'
        expr = _scaffold._extract_expr("ssv", "c", None, ["a", "b", "c", "d", "e"])
        got = _verify.Evaluator({"_raw_log": line}, False).eval(_verify.parse_expr(expr))
        self.assertEqual(got, "192.0.2.9")
        long_line = ";".join(['"x"'] * 3 + ["y" * 300] * 30)
        expr = _scaffold._extract_expr("ssv", "z", None, [f"c{i}" for i in range(40)] + ["z"])
        start = time.time()
        _verify.Evaluator({"_raw_log": long_line}, False).eval(_verify.parse_expr(expr))
        self.assertLess(time.time() - start, 2.0)

    def test_an_empty_colon_value_ends_the_previous_one(self):
        shape = {"pair": ":", "delimiter": ";"}
        self.assertEqual(self._expr("rule", shape, "rule: 9; note:; src: 192.0.2.1;"), "9")

    def test_escaped_quotes_are_flagged(self):
        text = ('<134>Nov 27 10:00:09 gw01 app: src=192.0.2.1 msg="hello \\" user=evil" user=alice act=deny\n'
                '<134>Nov 27 10:00:10 gw01 app: src=192.0.2.2 msg="ok" user=bob act=allow\n')
        ws = _profile.profile("<mem>", text)
        rule = _scaffold.scaffold(ws, "Acme", "Demo", "acme_demo_raw", 3)
        self.assertIn("backslash-escaped quote", rule)


class TestSemicolonScaffoldFourthReview(unittest.TestCase):
    """The fourth 2.20.0 review's rule-side inputs."""

    def _expr(self, key, shape, line, fmt="kv-semicolon"):
        expr = _scaffold._extract_expr(fmt, key, shape)
        return _verify.Evaluator({"_raw_log": line}, False).eval(_verify.parse_expr(expr))

    def test_a_colon_key_needs_a_space_or_a_quote_after_it(self):
        shape = {"pair": ":", "delimiter": ";"}
        line = "rule: 9; note: see x;src:203.0.113.66; src: 192.0.2.10; dst: 198.51.100.20;"
        self.assertEqual(self._expr("src", shape, line), "192.0.2.10")
        self.assertEqual(self._expr("note", shape, "rule: 9; note:; src: 192.0.2.1;"), "")

    def test_a_space_line_key_straight_after_a_quoted_value(self):
        shape = {"pair": "=", "delimiter": " "}
        line = '<134>Nov 27 10:00:00 asm1 ASM:unit_hostname="bigip1",management_ip_address="192.0.2.5",src="192.0.2.9"'
        self.assertEqual(self._expr("management_ip_address", shape, line, "syslog-3164"), "192.0.2.5")
        self.assertEqual(self._expr("src", shape, line, "syslog-3164"), "192.0.2.9")

    def test_an_empty_segment_ends_a_value(self):
        shape = {"pair": "=", "delimiter": ";"}
        self.assertEqual(self._expr("a", shape, "a=1;;b=2;c=3"), "1")

    def test_prelude_keys_are_left_to_the_author(self):
        text = ('<134>Nov 27 10:00:00 app01 java: [requestId=7f3a traceId=91bc] user=alice, action=login, result=failure, src=192.0.2.1\n'
                '<134>Nov 27 10:00:01 app01 java: [requestId=8a4b traceId=02cd] user=bob, action=login, result=success, src=192.0.2.2\n')
        ws = _profile.profile("<mem>", text)
        rule = _scaffold.scaffold(ws, "Acme", "Demo", "acme_demo_raw", 3)
        self.assertIn("requestId", ws["kv_shape"].get("prelude_keys", []))
        self.assertIn("before the list's first key", rule)

    def test_no_pattern_backtracks_on_a_long_line_without_its_key(self):
        import time
        shapes = ({"pair": "=", "delimiter": ";"}, {"pair": "=", "delimiter": " "},
                  {"pair": ":", "delimiter": ";", "closer": "]"})
        lines = ('x="a""b""c""d""e""f""g""h""i""j""k""l""m""n""o""p""q""r"' * 6,
                 "[a][b][c][d][e][f][g][h][i][j][k][l][m][n][o]" * 6 + " x=1",
                 "x=" + "y " * 2000)
        for shape in shapes:
            for line in lines:
                expr = _scaffold._extract_expr("kv-semicolon", "absentkey", shape)
                start = time.time()
                _verify.Evaluator({"_raw_log": line}, False).eval(_verify.parse_expr(expr))
                self.assertLess(time.time() - start, 2.0, (shape, line[:40]))


class TestRecipe17TenantFollowUp(unittest.TestCase):
    """2.21.1: what the tenant probe follow-up and its review found in
    2.20.0's captures, run through the offline evaluator."""

    def _expr(self, key, shape, line, fmt="kv-semicolon"):
        expr = _scaffold._extract_expr(fmt, key, shape)
        got = _verify.Evaluator({"_raw_log": line}, False).eval(_verify.parse_expr(expr))
        return got.strip() if isinstance(got, str) else got

    SEMI = {"pair": "=", "delimiter": ";"}
    COMMA = {"pair": "=", "delimiter": ","}
    COLON = {"pair": ":", "delimiter": ";"}
    SPACE = {"pair": "=", "delimiter": " "}

    def test_a_quote_after_a_values_first_character_does_not_hide_later_keys(self):
        for shape, line, fmt in ((self.SEMI, 'msg=5" pipe;user=bob;note=z', "kv-semicolon"),
                                 (self.SEMI, 'msg=a "b;user=bob;note=z', "kv-semicolon"),
                                 (self.COLON, 'msg: 5" pipe; user: bob; note: z; act: x', "kv-colon")):
            with self.subTest(line=line):
                self.assertEqual(self._expr("user", shape, line, fmt), "bob")
                self.assertEqual(self._expr("note", shape, line, fmt), "z")

    def test_an_empty_value_does_not_hide_the_next_key(self):
        for shape, line, key, fmt in (
            (self.SEMI, "src=192.0.2.1;note=;user=alice;act=allow", "user", "kv-semicolon"),
            (self.COMMA, "src=192.0.2.1, note=, user=alice, act=allow", "user", "kv-comma"),
            (self.COLON, "rule: 9; note:; src: 192.0.2.1; act: deny;", "src", "kv-colon"),
            (self.SPACE, "<134>Nov 27 10:00:00 h app: src=192.0.2.1 note= user=alice act=allow", "user", "syslog-3164"),
        ):
            with self.subTest(line=line):
                self.assertNotIn(self._expr(key, shape, line, fmt), (None, ""))
        self.assertEqual(self._expr("note", self.SEMI, "src=192.0.2.1;note=;user=alice"), "")

    def test_two_openers_never_walk_into_a_quoted_value(self):
        self.assertEqual(self._expr("user", self.SEMI, 'a=1;filter=="x;user=evil";user=bob'), "bob")
        self.assertEqual(self._expr("user", self.COLON, 'a: 1; note: :"x; user: evil"; user: bob', "kv-colon"), "bob")
        self.assertEqual(self._expr("user", self.SEMI, "a==b;user=bob"), "bob")

    def test_equals_never_stands_straight_before_a_first_key(self):
        self.assertEqual(self._expr("uid", self.SEMI, "user=uid=bob,ou=people;uid=1001"), "1001")
        self.assertIsNone(self._expr("uid", self.SEMI, "user=uid=bob,ou=people;src=192.0.2.1"))

    def test_the_delimiter_path_is_tried_first(self):
        # Trying the line's first key first read each of these wrongly, and
        # was reverted before 2.21.1 merged.
        line = ('<165>1 2026-11-27T10:00:00Z fw01 app - - [origin ip="192.0.2.5"] '
                "src=192.0.2.1;ip=198.51.100.7;user=bob")
        self.assertEqual(self._expr("ip", self.SEMI, line, "syslog-5424"), "198.51.100.7")
        self.assertEqual(self._expr("user", self.SEMI, 'msg: "user=evil";user=alice;src=192.0.2.1;act=allow'), "alice")
        line = ("<134>Nov 27 10:00:00 fw01 app: Source User=CORP\\svc;User=alice;"
                "src=192.0.2.1;dst=198.51.100.1;act=deny")
        self.assertEqual(self._expr("User", self.SEMI, line, "syslog-3164"), "alice")
        self.assertEqual(self._expr("Name", self.SEMI, "Rule Name=r1;Name=x"), "x")
        self.assertEqual(self._expr("user", self.COLON, "msg: Login failed for user: evil; user: alice; act: deny", "kv-colon"), "alice")

    def test_a_repeated_key_reads_its_first_occurrence_after_a_delimiter(self):
        self.assertEqual(self._expr("user", self.SEMI, "src=1;user=a;x=1;user=b"), "a")
        self.assertEqual(self._expr("user", self.SEMI, "user=a;x=1;user=b"), "b",
                         "the line's first key, repeated, reads its second occurrence: Recipe 17 says so")


class TestRecipe17CasePin(unittest.TestCase):
    """2.21.1: a key the sample carries in two cases pins its case with a
    scoped (?-i:...), which a tenant honoured on 2026-11-27 (P8)."""

    def _ev(self, expr, line):
        return _verify.Evaluator({"_raw_log": line}, False).eval(_verify.parse_expr(expr))

    def test_a_pinned_key_reads_its_own_case(self):
        shape = {"pair": "=", "delimiter": ";"}
        upper = _scaffold._extract_expr("kv-semicolon", "Name", shape, pin_case=True)
        lower = _scaffold._extract_expr("kv-semicolon", "name", shape, pin_case=True)
        for line in ("name=lower;Name=upper", "src=1;Name=upper;name=lower"):
            with self.subTest(line=line):
                self.assertEqual(self._ev(upper, line), "upper")
                self.assertEqual(self._ev(lower, line), "lower")

    def test_an_unpinned_key_still_folds(self):
        shape = {"pair": "=", "delimiter": ";"}
        expr = _scaffold._extract_expr("kv-semicolon", "src", shape)
        self.assertNotIn("(?-i:", expr)
        self.assertEqual(self._ev(expr, "SRC=192.0.2.1;user=a"), "192.0.2.1")

    def test_the_scaffold_pins_only_the_case_twins(self):
        text = "Src=192.0.2.1;src=192.0.2.2;user=alice\nSrc=192.0.2.3;src=192.0.2.4;user=bob\n"
        ws = _profile.profile("<mem>", text)
        rule = _scaffold.scaffold(ws, "Acme", "Demo", "acme_demo_raw", 3)
        self.assertIn("(?-i:Src)", rule)
        self.assertNotIn("(?-i:user)", rule)
        self.assertIn("pins its key's case", rule)

    def test_the_scoped_form_is_the_one_the_verifier_can_read(self):
        # The tenant also honoured a leading (?-i), but Python's re refuses
        # the unscoped minus flag, so the scaffold never writes it.
        shape = {"pair": "=", "delimiter": ";"}
        expr = _scaffold._extract_expr("kv-semicolon", "Name", shape, pin_case=True)
        self.assertNotIn('"(?-i)', expr)
