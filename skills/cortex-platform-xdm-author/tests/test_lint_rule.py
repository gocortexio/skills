# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Behavioural tests for ``scripts/lint_rule.py``.

Each fixture under ``tests/fixtures/`` exercises one of the parser-
conformance rules the bundled linter is responsible for. The tests
both import the ``lint()`` function directly and shell out to the CLI
to confirm the exit-code contract.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from _helpers import bundle_root  # noqa: E402


FIXTURES = Path(__file__).resolve().parent / "fixtures"
LINT_SCRIPT = bundle_root() / "scripts" / "lint_rule.py"


def _load_lint():
    """Import ``lint()`` from the bundled script without making the
    script a permanent member of any package."""
    import importlib.util

    spec = importlib.util.spec_from_file_location("lint_rule", LINT_SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


_lint_mod = _load_lint()
lint = _lint_mod.lint


def _load_profiler():
    import importlib.util

    script = bundle_root() / "scripts" / "profile_log.py"
    spec = importlib.util.spec_from_file_location("profile_log", script)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


def _rule_ids(fixture_name: str) -> list:
    source = (FIXTURES / fixture_name).read_text(encoding="utf-8")
    return [v["rule_id"] for v in lint(source)]


_REF_FIELD_RE = re.compile(r"^\|\s*`(xdm\.[a-z0-9_.]+)`\s*\|")


def _mandatory_fields_from_reference(reference: Path) -> set:
    """Extract the mandatory authentication-story XDM fields from the
    canonical "Mandatory fields" table in the bundled reference doc.

    The table lists one backtick-quoted ``xdm.*`` field per row; the
    section ends at the next ``## `` heading. This is the in-bundle source
    of truth for the linter and profiler ``_AUTH_MANDATORY`` copies."""
    fields = set()
    in_section = False
    for line in reference.read_text(encoding="utf-8").splitlines():
        if line.startswith("## "):
            in_section = line.startswith("## Mandatory fields")
            continue
        if in_section:
            match = _REF_FIELD_RE.match(line)
            if match:
                fields.add(match.group(1))
    return fields


def _fields_from_reference_section(reference: Path, heading: str) -> set:
    """Extract the backtick-quoted ``xdm.*`` fields from one named section
    of a reference doc. Used for sets that are conditionally rather than
    unconditionally mandatory, which live outside the main table."""
    fields = set()
    in_section = False
    for line in reference.read_text(encoding="utf-8").splitlines():
        if line.startswith("## "):
            in_section = line.startswith(heading)
            continue
        if in_section:
            match = _REF_FIELD_RE.match(line)
            if match:
                fields.add(match.group(1))
    return fields


class TestCleanFixture(unittest.TestCase):
    """A well-formed rule must produce zero violations."""

    def test_no_violations(self):
        ids = _rule_ids("clean_rule.xql")
        self.assertEqual(ids, [], f"expected silence, got {ids}")


class TestSyntacticRules(unittest.TestCase):
    """Each fixture must surface its target rule id."""

    cases = [
        ("err012_infix_arithmetic.xql", "ERR-012"),
        ("err013_compound_null_guard.xql", "ERR-013"),
        ("err014_bareword_boolean.xql", "ERR-014"),
        ("err015_to_number_into_integer_field.xql", "ERR-015"),
        ("err016_invented_path.xql", "ERR-016"),
        ("err017_arraymap_passthrough.xql", "ERR-017"),
        ("err018_missing_cast.xql", "ERR-018"),
        ("err019_unused_temp.xql", "ERR-019"),
        ("err019_unused_temp_raw.xql", "ERR-019"),
        ("err020_invented_target.xql", "ERR-020"),
        ("err024_sibling_reference.xql", "ERR-024"),
        ("err025_concat_hidden.xql", "ERR-025"),
        ("err027_anchor_read.xql", "ERR-027"),
        ("err028_underscore_temp.xql", "ERR-028"),
        ("err029_banned_cloud_source_type.xql", "ERR-029"),
        ("err034_unquoted_reserved_read.xql", "ERR-034"),
        ("err035_empty_stage.xql", "ERR-035"),
        ("err036_contains_dollar.xql", "ERR-036"),
        ("warn060_empty_item.xql", "WARN-060"),
        ("warn061_timestamp_without_z.xql", "WARN-061"),
        ("warn014_quoted_const.xql", "WARN-014"),
        ("warn035_scalar_into_array.xql", "WARN-035"),
        ("warn037_loglevel_severity.xql", "WARN-037"),
        ("warn038_missing_host_ipv4.xql", "WARN-038"),
        ("warn039_payload_in_description.xql", "WARN-039"),
        ("warn040_vendor_anchored_header.xql", "WARN-040"),
        ("warn041_pri_no_severity.xql", "WARN-041"),
        ("warn042_auth_mandatory.xql", "WARN-042"),
        ("warn043_network_mandatory.xql", "WARN-043"),
        ("warn049_hardcoded_path.xql", "WARN-049"),
        ("warn055_auth_target_resource.xql", "WARN-055"),
        ("warn057_identity_without_user.xql", "WARN-057"),
        ("warn058_dead_coalesce_fallback.xql", "WARN-058"),
        ("warn057_diverged_mirror.xql", "WARN-057"),
        ("info013_overmapping.xql", "INFO-013"),
    ]

    def test_each_fixture_fires(self):
        for fixture, expected in self.cases:
            with self.subTest(fixture=fixture, rule=expected):
                ids = _rule_ids(fixture)
                self.assertIn(
                    expected,
                    ids,
                    f"{fixture}: expected {expected} in {ids}",
                )


class TestCliContract(unittest.TestCase):
    """End-to-end: command-line invocation, exit codes, JSON shape."""

    def _run(self, fixture: str, extra: list = ()) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(LINT_SCRIPT), str(FIXTURES / fixture), *extra],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_clean_exit_zero_and_empty_json(self):
        cp = self._run("clean_rule.xql")
        self.assertEqual(cp.returncode, 0, cp.stderr)
        parsed = json.loads(cp.stdout)
        self.assertEqual(parsed, [])

    def test_error_exits_one_and_emits_violation(self):
        cp = self._run("err012_infix_arithmetic.xql")
        self.assertEqual(cp.returncode, 1, cp.stderr)
        parsed = json.loads(cp.stdout)
        self.assertTrue(parsed, "expected at least one violation")
        self.assertEqual(parsed[0]["rule_id"], "ERR-012")
        self.assertEqual(parsed[0]["severity"], "error")
        self.assertIn("line", parsed[0])
        self.assertIn("message", parsed[0])

    def test_missing_file_exits_two(self):
        cp = subprocess.run(
            [sys.executable, str(LINT_SCRIPT), "/nonexistent/rule.xql"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(cp.returncode, 2)

    def test_text_format(self):
        cp = self._run("err012_infix_arithmetic.xql", ["--format", "text"])
        self.assertEqual(cp.returncode, 1)
        self.assertIn("ERR-012", cp.stdout)


class TestAuthMandatoryListsInSync(unittest.TestCase):
    """The linter and profiler each carry a copy of the authentication
    mandatory set. Both must stay identical to the canonical list so the
    advisory WARN-042 and the profiler checklist never drift apart.

    The canonical list ships inside the bundle as the "Mandatory fields"
    table in ``references/authentication-mapping.md``, so this drift-guard
    is fully self-contained and runs in a standalone checkout with no
    external file or environment configuration."""

    @classmethod
    def setUpClass(cls) -> None:
        reference = (
            bundle_root()
            / "references"
            / "authentication-mapping.md"
        )
        cls.expected = _mandatory_fields_from_reference(reference)
        # The reference heading promises exactly 15 mandatory fields; a
        # mismatch means the table itself drifted.
        if len(cls.expected) != 15:
            raise AssertionError(
                "expected 15 mandatory fields in the reference table, "
                "found %d" % len(cls.expected)
            )

    def test_linter_list_matches_reference(self):
        self.assertEqual(set(_lint_mod._AUTH_MANDATORY), self.expected)

    def test_profiler_list_matches_reference(self):
        prof = _load_profiler()
        self.assertEqual(set(prof._AUTH_MANDATORY), self.expected)


class TestWarn042AuthMandatory(unittest.TestCase):
    """WARN-042 auto-detects an authentication event and warns (never
    blocks) for each unmapped mandatory authentication-story field."""

    _COMPLETE_AUTH = """[MODEL: dataset=acme_idp_raw]
filter _raw_log != null
| alter
    tmp_upn = json_extract_scalar(_raw_log, "$.user"),
    tmp_src = json_extract_scalar(_raw_log, "$.src_ip"),
    tmp_dst = json_extract_scalar(_raw_log, "$.dst_ip"),
    tmp_sport = json_extract_scalar(_raw_log, "$.src_port"),
    tmp_dport = json_extract_scalar(_raw_log, "$.dst_port"),
    tmp_svc = json_extract_scalar(_raw_log, "$.service"),
    tmp_app = json_extract_scalar(_raw_log, "$.target_app"),
    tmp_action = json_extract_scalar(_raw_log, "$.action"),
    tmp_result = json_extract_scalar(_raw_log, "$.result")
| alter
    xdm.event.type = "authentication",
    xdm.event.tags = arraycreate(XDM_CONST.EVENT_TAG_AUTHENTICATION),
    xdm.event.operation = XDM_CONST.OPERATION_TYPE_AUTH_LOGIN,
    xdm.event.original_event_type = tmp_action,
    xdm.event.outcome = if(tmp_result = "success", XDM_CONST.OUTCOME_SUCCESS,
        tmp_result != null, XDM_CONST.OUTCOME_FAILED),
    xdm.auth.service = tmp_svc,
    xdm.source.user.upn = tmp_upn,
    xdm.source.user.identity_type = if(
        tmp_upn != null, XDM_CONST.IDENTITY_TYPE_USER,
        XDM_CONST.IDENTITY_TYPE_UNKNOWN),
    xdm.source.user.user_type = if(
        tmp_upn ~= "\\$$", XDM_CONST.USER_TYPE_MACHINE_ACCOUNT,
        lowercase(tmp_upn) ~= "^svc[-_.]|service", XDM_CONST.USER_TYPE_SERVICE_ACCOUNT,
        XDM_CONST.USER_TYPE_REGULAR),
    xdm.source.ipv4 = tmp_src,
    xdm.source.port = to_integer(to_number(tmp_sport)),
    xdm.target.ipv4 = tmp_dst,
    xdm.target.port = to_integer(to_number(tmp_dport)),
    xdm.target.resource.name = tmp_app,
    xdm.network.ip_protocol = XDM_CONST.IP_PROTOCOL_TCP
;
"""

    def test_fires_for_each_missing_mandatory_field(self):
        ids = _rule_ids("warn042_auth_mandatory.xql")
        # The fixture maps 5 of 15 mandatory fields, so 10 should be flagged.
        self.assertEqual(ids.count("WARN-042"), 10, ids)

    def test_only_warning_severity_so_exit_stays_zero(self):
        source = (FIXTURES / "warn042_auth_mandatory.xql").read_text(
            encoding="utf-8"
        )
        sev = {v["severity"] for v in lint(source) if v["rule_id"] == "WARN-042"}
        self.assertEqual(sev, {"warning"})

    def test_silent_on_non_auth_rule(self):
        ids = _rule_ids("clean_rule.xql")
        self.assertNotIn("WARN-042", ids)

    def test_silent_when_all_mandatory_mapped(self):
        ids = [v["rule_id"] for v in lint(self._COMPLETE_AUTH)]
        self.assertNotIn("WARN-042", ids)

    def test_value_conformance_flags_forbidden_literals(self):
        # All 15 mandatory fields are present, so none should be flagged as
        # missing. Eight, however, carry a value the authentication story
        # forbids (event.type, event.operation, event.outcome, auth.service,
        # source.ipv4, target.ipv4, network.ip_protocol, and the bare
        # possibly-not-UPN-shaped identifier assigned to source.user.upn).
        # identity_type and user_type carry valid enum members here, so they
        # are not flagged.
        source = (FIXTURES / "warn042_auth_bad_values.xql").read_text(
            encoding="utf-8"
        )
        vios = [v for v in lint(source) if v["rule_id"] == "WARN-042"]
        self.assertEqual(len(vios), 8, [v["message"] for v in vios])
        self.assertEqual({v["severity"] for v in vios}, {"warning"})

    def test_value_conformance_silent_on_temp_sourced_values(self):
        # The complete fixture maps auth.service and outcome from temps and
        # source.ipv4 from a temp. Value conformance must never second-guess
        # a runtime-resolved value, so it stays silent here.
        vios = [v for v in lint(self._COMPLETE_AUTH) if v["rule_id"] == "WARN-042"]
        self.assertEqual(vios, [])

    _DYNAMIC_AUTH = """[MODEL: dataset=acme_idp_raw]
filter _raw_log != null
| alter
    xdm.event.tags = arraycreate(XDM_CONST.EVENT_TAG_AUTHENTICATION),
    xdm.event.type = event_type_col,
    xdm.event.operation = op_col,
    xdm.event.original_event_type = action_col,
    xdm.event.outcome = outcome_col,
    xdm.auth.service = svc_col,
    xdm.source.user.upn = upn_col,
    xdm.source.user.identity_type = identity_col,
    xdm.source.user.user_type = user_type_col,
    xdm.source.ipv4 = src_ip,
    xdm.source.port = to_integer(to_number(sport_col)),
    xdm.target.ipv4 = dst_ip,
    xdm.target.port = to_integer(to_number(dport_col)),
    xdm.target.resource.name = target_app_col,
    xdm.network.ip_protocol = proto_col
;
"""

    def test_value_conformance_silent_on_bare_column_mappings(self):
        # Direct raw-column mappings (no leading underscore) are not static
        # literals. Value conformance must not mistake src_ip / proto_col
        # for hard-coded values, even though they are not temps.
        vios = [v for v in lint(self._DYNAMIC_AUTH) if v["rule_id"] == "WARN-042"]
        self.assertEqual(vios, [])

    def _account_class_rule(self, field: str, rhs: str) -> str:
        # A minimal auth-marked rule that maps <field> = <rhs>, used to probe
        # the source.user account-class value-conformance branches.
        return (
            "[MODEL: dataset=acme_idp_raw]\n"
            "filter _raw_log != null\n"
            "| alter\n"
            "    xdm.event.tags = arraycreate(XDM_CONST.EVENT_TAG_AUTHENTICATION),\n"
            "    xdm.source.user.upn = user_col,\n"
            f"    {field} = {rhs}\n"
            ";\n"
        )

    def test_identity_type_raw_literal_flagged(self):
        # A raw string on identity_type (not the XDM enum) is a value error.
        vios = [
            v for v in lint(self._account_class_rule(
                "xdm.source.user.identity_type", '"user"'))
            if v["rule_id"] == "WARN-042"
            and "identity_type is assigned a raw literal" in v["message"]
        ]
        self.assertEqual(len(vios), 1, vios)
        self.assertEqual(vios[0]["severity"], "warning")

    def test_user_type_raw_literal_flagged(self):
        # A raw string on user_type (not the XDM enum) is a value error.
        vios = [
            v for v in lint(self._account_class_rule(
                "xdm.source.user.user_type", '"regular"'))
            if v["rule_id"] == "WARN-042"
            and "user_type is assigned a raw literal" in v["message"]
        ]
        self.assertEqual(len(vios), 1, vios)
        self.assertEqual(vios[0]["severity"], "warning")

    def test_account_class_enum_members_not_flagged(self):
        # The correct XDM_CONST enum members (including a derived if-chain)
        # must never trip value conformance.
        for field, rhs in (
            ("xdm.source.user.identity_type", "XDM_CONST.IDENTITY_TYPE_USER"),
            ("xdm.source.user.user_type", "XDM_CONST.USER_TYPE_REGULAR"),
            ("xdm.source.user.user_type",
             'if(user_col ~= "\\$$", XDM_CONST.USER_TYPE_MACHINE_ACCOUNT, '
             "XDM_CONST.USER_TYPE_REGULAR)"),
        ):
            vios = [
                v for v in lint(self._account_class_rule(field, rhs))
                if v["rule_id"] == "WARN-042" and "raw literal" in v["message"]
            ]
            self.assertEqual(vios, [], (field, rhs, vios))

    def test_auth_service_role_token_accepted(self):
        # xdm.auth.service carries the ROLE the system played in the
        # authentication flow. "SP" / "IDP" are the documented values and
        # "Universal" is the house value for a non-IdP source; matching
        # folds case, as XQL does.
        for rhs in ('"IDP"', '"SP"', '"Universal"', '"idp"', '"universal"'):
            vios = [
                v for v in lint(self._account_class_rule(
                    "xdm.auth.service", rhs))
                if v["rule_id"] == "WARN-042" and "auth.service" in v["message"]
            ]
            self.assertEqual(vios, [], (rhs, vios))

    def test_auth_service_name_flagged(self):
        # A service NAME in the role field is the defect this check
        # exists for -- it is what this bundle itself taught until 1.9.0.
        for rhs in ('"Kerberos"', '"TACACS+"', '"OAuth2"', '"Login"',
                    '"SSH"'):
            vios = [
                v for v in lint(self._account_class_rule(
                    "xdm.auth.service", rhs))
                if v["rule_id"] == "WARN-042"
                and "authentication service NAME" in v["message"]
            ]
            self.assertEqual(len(vios), 1, (rhs, vios))
            self.assertEqual(vios[0]["severity"], "warning")

    def test_auth_service_dynamic_value_not_flagged(self):
        # The linter must never guess a runtime value. A raw column, a
        # temp, and an if()-chain that already returns a role on some
        # branch are all left alone.
        for rhs in ("svc_col", "tmp_svc",
                    'if(tmp_a = "x", "IDP", "SSH")'):
            vios = [
                v for v in lint(self._account_class_rule(
                    "xdm.auth.service", rhs))
                if v["rule_id"] == "WARN-042" and "auth.service" in v["message"]
            ]
            self.assertEqual(vios, [], (rhs, vios))

    def test_auth_service_if_chain_of_names_flagged(self):
        # Shipped rules assign this field from an if()-chain far more
        # often than from a bare literal, so a check that only reads
        # static literals would be nearly inert. Predicate literals are
        # not values and must not appear in the finding.
        rhs = ('if(tmp_is_ssh = "yes", "SSH", '
               'tmp_login_port = "23", "Telnet")')
        vios = [
            v for v in lint(self._account_class_rule(
                "xdm.auth.service", rhs))
            if v["rule_id"] == "WARN-042"
            and "authentication service NAME" in v["message"]
        ]
        self.assertEqual(len(vios), 1, vios)
        self.assertIn('"SSH", "Telnet"', vios[0]["message"])
        self.assertNotIn('"yes"', vios[0]["message"])
        self.assertNotIn('"23"', vios[0]["message"])

    def test_target_resource_placeholder_flagged_as_warn055(self):
        # The no-pad rule for the authentication target. A placeholder
        # satisfies the mandatory-field check while leaving the event with
        # no record of what was logged into -- the state an inverted rule
        # passes the linter in -- so it is flagged separately.
        for rhs in ('""', '"-"', '"N/A"', '"unknown"', '"null"'):
            vios = [
                v for v in lint(self._account_class_rule(
                    "xdm.target.resource.name", rhs))
                if v["rule_id"] == "WARN-055"
            ]
            self.assertEqual(len(vios), 1, (rhs, vios))
            self.assertEqual(vios[0]["severity"], "warning")

    def test_target_resource_real_value_not_flagged(self):
        # A derived value is the norm; a MEANINGFUL constant is legitimate
        # too (a dedicated portal or console feed really does have one
        # constant target). Neither may trip WARN-055.
        for rhs in ("app_col", "tmp_app", '"AWS Console"', '"SSL-VPN"',
                    'if(tmp_eid = 4768, tmp_svc, tmp_computer)'):
            vios = [
                v for v in lint(self._account_class_rule(
                    "xdm.target.resource.name", rhs))
                if v["rule_id"] == "WARN-055"
            ]
            self.assertEqual(vios, [], (rhs, vios))

    def test_target_resource_padding_fixture_exits_zero(self):
        # Advisory only: the padded fixture reports WARN-055 and nothing
        # else, and the exit code stays 0.
        ids = _rule_ids("warn055_auth_target_resource.xql")
        self.assertEqual(ids, ["WARN-055"], ids)

    def test_warn055_silent_on_non_auth_rule(self):
        ids = _rule_ids("clean_rule.xql")
        self.assertNotIn("WARN-055", ids)

    _SIGNAL_ONLY_AUTH = """[MODEL: dataset=acme_idp_raw]
filter _raw_log != null
| alter
    xdm.event.original_event_type = "user.login",
    xdm.source.user.upn = user_col
;
"""

    def test_classifies_auth_from_event_signal_without_marker(self):
        # No explicit XDM marker (no EVENT_TAG_AUTHENTICATION,
        # OPERATION_TYPE_AUTH_*, or "authentication" in event.type), but
        # original_event_type carries an auth literal. WARN-042 must still
        # classify the rule as authentication and flag the unmapped
        # mandatory fields.
        vios = [v for v in lint(self._SIGNAL_ONLY_AUTH) if v["rule_id"] == "WARN-042"]
        self.assertTrue(vios, "signal-only auth rule should trigger WARN-042")
        self.assertEqual({v["severity"] for v in vios}, {"warning"})
        # original_event_type and source.user.upn are mapped; the rest of
        # the mandatory set is missing and must be reported.
        msgs = " ".join(v["message"] for v in vios)
        self.assertIn("xdm.event.outcome", msgs)
        self.assertIn("xdm.auth.service", msgs)

    def test_classifies_auth_from_operation_literal_signal(self):
        # The literal signal must work across every event-semantic field,
        # including xdm.event.operation carrying an auth literal.
        source = (
            "[MODEL: dataset=acme_idp_raw]\n"
            "filter _raw_log != null\n"
            "| alter\n"
            '    xdm.event.operation = "signin",\n'
            "    xdm.source.user.upn = user_col\n"
            ";\n"
        )
        vios = [v for v in lint(source) if v["rule_id"] == "WARN-042"]
        self.assertTrue(vios, "operation literal signal should trigger WARN-042")

    def test_no_auth_classification_without_signal_or_marker(self):
        # A MODEL rule with an event type that has no auth token and no
        # marker must never be classified as authentication.
        source = (
            "[MODEL: dataset=acme_web_raw]\n"
            "filter _raw_log != null\n"
            "| alter\n"
            '    xdm.event.original_event_type = "file.download",\n'
            "    xdm.source.user.upn = user_col\n"
            ";\n"
        )
        vios = [v for v in lint(source) if v["rule_id"] == "WARN-042"]
        self.assertEqual(vios, [])


class TestErr027Branches(unittest.TestCase):
    """ERR-027 has two detail branches: a self-referential anchor lift
    (`tmp_x = coalesce(tmp_x, ...)`) and a bare read of an underscore field
    never assigned in the rule. Lock both so a future change cannot
    silently collapse one."""

    def _err027(self, source: str) -> list:
        return [v for v in lint(source) if v["rule_id"] == "ERR-027"]

    def test_both_branches_fire(self):
        source = (FIXTURES / "err027_anchor_read.xql").read_text(encoding="utf-8")
        hits = self._err027(source)
        names = {v["line"]: v["message"] for v in hits}
        joined = " ".join(names.values())
        self.assertIn("only ever assigned from its own value", joined)
        self.assertIn("read but never assigned", joined)
        self.assertGreaterEqual(len(hits), 2, f"expected both branches, got {hits}")

    def test_self_sufficient_derivation_is_silent(self):
        source = (
            "[MODEL: dataset=demo_raw]\n"
            "filter _raw_log != null\n"
            "| alter\n"
            "    tmp_resource_type = json_extract_scalar(_raw_log, \"$.resource_type\"),\n"
            "    tmp_action_class = if(tmp_resource_type != null,\n"
            "        arrayindex(split(tmp_resource_type, \"_\"), 0))\n"
            "| alter\n"
            "    xdm.target.resource.type = tmp_resource_type\n"
            ";\n"
        )
        self.assertEqual(self._err027(source), [])

    def test_reserved_underscores_are_silent(self):
        source = (
            "[MODEL: dataset=demo_raw]\n"
            "filter _raw_log != null\n"
            "| alter\n"
            "    xdm.event.id = _id,\n"
            "    xdm.event.type = _log_type\n"
            ";\n"
        )
        self.assertEqual(self._err027(source), [])


class TestStructuralRules(unittest.TestCase):
    """The cheap structural checks (terminal semicolon, trailing comma,
    self-reference, quoted dataset, leading pipe, _time in MODEL) fire on
    minimal inline sources."""

    def _ids(self, source: str) -> list:
        return [v["rule_id"] for v in lint(source)]

    def test_err009_missing_semicolon(self):
        source = (
            "[MODEL: dataset=demo_raw]\n"
            "alter\n"
            '    tmp_x = json_extract_scalar(_raw_log, "$.x")\n'
            "| alter\n"
            "    xdm.event.id = tmp_x\n"
        )
        self.assertIn("ERR-009", self._ids(source))

    def test_err010_trailing_comma(self):
        source = (
            "[MODEL: dataset=demo_raw]\n"
            "alter\n"
            '    tmp_x = json_extract_scalar(_raw_log, "$.x")\n'
            "| alter\n"
            "    xdm.event.id = tmp_x,\n"
            ";\n"
        )
        self.assertIn("ERR-010", self._ids(source))

    def test_err011_self_reference(self):
        source = (
            "[MODEL: dataset=demo_raw]\n"
            "alter\n"
            '    tmp_x = json_extract_scalar(_raw_log, "$.x")\n'
            "| alter\n"
            "    xdm.target.ipv4 = coalesce(xdm.target.ipv4, tmp_x)\n"
            ";\n"
        )
        self.assertIn("ERR-011", self._ids(source))

    def test_warn015_quoted_dataset(self):
        source = (
            '[MODEL: dataset="demo_raw"]\n'
            "alter\n"
            '    tmp_x = json_extract_scalar(_raw_log, "$.x")\n'
            "| alter\n"
            "    xdm.event.id = tmp_x\n"
            ";\n"
        )
        self.assertIn("WARN-015", self._ids(source))

    def test_warn017_leading_pipe(self):
        source = (
            "[MODEL: dataset=demo_raw]\n"
            "| alter\n"
            '    tmp_x = json_extract_scalar(_raw_log, "$.x")\n'
            "| alter\n"
            "    xdm.event.id = tmp_x\n"
            ";\n"
        )
        self.assertIn("WARN-017", self._ids(source))

    def test_warn018_time_in_model(self):
        source = (
            "[MODEL: dataset=demo_raw]\n"
            "alter\n"
            '    _time = parse_epoch(json_extract_scalar(_raw_log, "$.ts"), "MILLIS")\n'
            "| alter\n"
            "    xdm.event.type = \"ALERT\"\n"
            ";\n"
        )
        self.assertIn("WARN-018", self._ids(source))


class TestGcRawGating(unittest.TestCase):
    """ERR-019 (unused temp) and ERR-025 (concat-hidden temp) are a hard
    block only on _gc_raw datasets. On a plain _raw dataset the same
    shapes are tolerated by the live tenant, so the linter stays silent."""

    def _ids(self, source: str) -> list:
        return [v["rule_id"] for v in lint(source)]

    def test_err019_fires_on_plain_raw(self):
        # Cortex rejects an unused field on EVERY dataset, so ERR-019 is no
        # longer scoped to _gc_raw: tmp_dead is extracted but never used.
        source = (
            "[MODEL: dataset=demo_raw]\n"
            "alter\n"
            '    tmp_used = json_extract_scalar(_raw_log, "$.id"),\n'
            '    tmp_dead = json_extract_scalar(_raw_log, "$.never")\n'
            "| alter\n"
            "    xdm.event.id = tmp_used\n"
            ";\n"
        )
        self.assertIn("ERR-019", self._ids(source))

    def test_err019_silent_when_temp_feeds_a_chain(self):
        # A temp consumed through coalesce()/another temp is USED and must
        # not be flagged (guards the false positive the old reach analysis
        # produced on multi-line if() chains).
        source = (
            "[MODEL: dataset=demo_raw]\n"
            "alter\n"
            '    tmp_a = json_extract_scalar(_raw_log, "$.a"),\n'
            '    tmp_b = json_extract_scalar(_raw_log, "$.b")\n'
            "| alter\n"
            "    tmp_user = coalesce(tmp_a, tmp_b)\n"
            "| alter\n"
            "    xdm.source.user.username = tmp_user\n"
            ";\n"
        )
        self.assertNotIn("ERR-019", self._ids(source))

    def test_err019_fires_on_gc_raw(self):
        source = (
            "[MODEL: dataset=demo_gc_raw]\n"
            "alter\n"
            '    tmp_used = json_extract_scalar(_raw_log, "$.id"),\n'
            '    tmp_dead = json_extract_scalar(_raw_log, "$.never")\n'
            "| alter\n"
            "    xdm.event.id = tmp_used\n"
            ";\n"
        )
        self.assertIn("ERR-019", self._ids(source))

    def test_err025_silent_on_plain_raw(self):
        source = (
            "[MODEL: dataset=demo_raw]\n"
            "alter\n"
            '    tmp_note = json_extract_scalar(_raw_log, "$.note")\n'
            "| alter\n"
            '    xdm.event.description = concat("Note: ", tmp_note)\n'
            ";\n"
        )
        self.assertNotIn("ERR-025", self._ids(source))


class TestWarn037SeverityLogLevel(unittest.TestCase):
    """WARN-037 fires on a log-level word in a VALUE position of an
    xdm.alert.severity assignment, but NOT on a comparison condition that
    tests for that word (the correct banding input)."""

    def _w37(self, source: str) -> list:
        return [v for v in lint(source) if v["rule_id"] == "WARN-037"]

    def test_value_position_fires(self):
        source = (
            "[MODEL: dataset=demo_raw]\n"
            "filter _raw_log != null\n"
            "| alter\n"
            '    tmp_level = json_extract_scalar(_raw_log, "$.level")\n'
            "| alter\n"
            "    xdm.alert.severity = if(\n"
            '        tmp_level = "warning", "Warning",\n'
            '        tmp_level != null, tmp_level)\n'
            ";\n"
        )
        self.assertEqual(len(self._w37(source)), 1)

    def test_condition_only_is_silent(self):
        # The log-level word appears ONLY as a comparison input; the result
        # is a proper band. This is the correct banding and must not fire.
        source = (
            "[MODEL: dataset=demo_raw]\n"
            "filter _raw_log != null\n"
            "| alter\n"
            '    tmp_level = json_extract_scalar(_raw_log, "$.level")\n'
            "| alter\n"
            "    xdm.alert.severity = if(\n"
            '        tmp_level = "warning", "Medium",\n'
            '        tmp_level = "error", "High",\n'
            '        tmp_level != null, "Low")\n'
            ";\n"
        )
        self.assertEqual(self._w37(source), [])

    def test_direct_assignment_fires(self):
        source = (
            "[MODEL: dataset=demo_raw]\n"
            "filter _raw_log != null\n"
            "| alter\n"
            '    tmp_level = json_extract_scalar(_raw_log, "$.level")\n'
            "| alter\n"
            '    xdm.alert.severity = "Error"\n'
            ";\n"
        )
        self.assertEqual(len(self._w37(source)), 1)

    def test_substring_value_not_flagged(self):
        # A descriptive value that merely contains a log-level word is fine.
        source = (
            "[MODEL: dataset=demo_raw]\n"
            "filter _raw_log != null\n"
            "| alter\n"
            '    tmp_n = json_extract_scalar(_raw_log, "$.n")\n'
            "| alter\n"
            '    xdm.alert.subcategory = "Error Page Probe",\n'
            "    xdm.alert.severity = if(tmp_n != null, \"High\")\n"
            ";\n"
        )
        self.assertEqual(self._w37(source), [])


class TestWarn038HostCompanion(unittest.TestCase):
    """WARN-038 fires when a named host has an IP but no ipv4_addresses
    companion, and stays silent once the companion is present."""

    def _w38(self, source: str) -> list:
        return [v for v in lint(source) if v["rule_id"] == "WARN-038"]

    def test_silent_when_the_hostname_names_the_observer(self):
        """On a flow-bearing record the hostname is routinely the device
        that EMITTED the log while the address is a flow endpoint. Hanging
        the flow address off the emitter is populated, non-empty and
        WRONG, and every host-based join would silently use it."""
        source = (
            "[MODEL: dataset=router_raw]\n"
            "filter _raw_log != null\n"
            "| alter\n"
            '    tmp_syslog_host = arrayindex(regextract(_raw_log, "> (\\S+) "), 0),\n'
            '    tmp_fw_dip = arrayindex(regextract(_raw_log, "TCP \\S+ (\\S+)"), 0)\n'
            "| alter\n"
            "    xdm.observer.name = tmp_syslog_host,\n"
            "    xdm.target.host.hostname = tmp_syslog_host,\n"
            "    xdm.target.ipv4 = tmp_fw_dip\n"
            ";\n"
        )
        self.assertEqual(self._w38(source), [])

    def test_silent_when_the_address_is_a_pad(self):
        """arraycreate("") is junk -- satisfying the advisory would turn a
        correct semantically-empty pad into a meaningless value."""
        source = (
            "[MODEL: dataset=ise_raw]\n"
            "filter _raw_log != null\n"
            "| alter\n"
            '    tmp_server = json_extract_scalar(_raw_log, "$.server"),\n'
            '    tmp_is_auth = if(_raw_log contains "AUTHEN", "y")\n'
            "| alter\n"
            "    xdm.target.host.hostname = tmp_server,\n"
            '    xdm.target.ipv4 = if(tmp_is_auth != null, "")\n'
            ";\n"
        )
        self.assertEqual(self._w38(source), [])

    def test_silent_on_a_bare_empty_string_address(self):
        source = (
            "[MODEL: dataset=ise_raw]\n"
            "filter _raw_log != null\n"
            "| alter\n"
            '    tmp_server = json_extract_scalar(_raw_log, "$.server")\n'
            "| alter\n"
            "    xdm.target.host.hostname = tmp_server,\n"
            '    xdm.target.ipv4 = ""\n'
            ";\n"
        )
        self.assertEqual(self._w38(source), [])

    def test_is_advisory_and_phrased_as_a_question(self):
        """A confident wrong fix here is invisible, so the finding must
        not read as an instruction."""
        source = (
            "[MODEL: dataset=agent_raw]\n"
            "filter _raw_log != null\n"
            "| alter\n"
            '    tmp_host = json_extract_scalar(_raw_log, "$.host"),\n'
            '    tmp_ip = json_extract_scalar(_raw_log, "$.host_ip")\n'
            "| alter\n"
            "    xdm.target.host.hostname = tmp_host,\n"
            "    xdm.target.ipv4 = tmp_ip\n"
            ";\n"
        )
        vios = self._w38(source)
        self.assertEqual(len(vios), 1)
        self.assertEqual(vios[0]["severity"], "info")
        self.assertIn("IF the two name the SAME host", vios[0]["message"])
        self.assertIn("does NOT apply", vios[0]["message"])

    def test_silent_when_companion_present(self):
        source = (
            "[MODEL: dataset=demo_raw]\n"
            "filter _raw_log != null\n"
            "| alter\n"
            '    tmp_asset = json_extract_scalar(_raw_log, "$.asset"),\n'
            '    tmp_dst = json_extract_scalar(_raw_log, "$.dst")\n'
            "| alter\n"
            "    xdm.target.ipv4 = tmp_dst,\n"
            "    xdm.target.host.hostname = tmp_asset,\n"
            "    xdm.target.host.ipv4_addresses = if(tmp_dst != null, "
            "arraycreate(tmp_dst), null)\n"
            ";\n"
        )
        self.assertEqual(self._w38(source), [])

    def test_silent_when_no_hostname(self):
        # Only the IP, no named host -- nothing to companion.
        source = (
            "[MODEL: dataset=demo_raw]\n"
            "filter _raw_log != null\n"
            "| alter\n"
            '    tmp_dst = json_extract_scalar(_raw_log, "$.dst")\n'
            "| alter\n"
            "    xdm.target.ipv4 = tmp_dst\n"
            ";\n"
        )
        self.assertEqual(self._w38(source), [])


class TestInfo013OverMapping(unittest.TestCase):
    """INFO-013 fires on a temp spread across 3+ entity families, but not
    on the documented source/target mirror (two families), and not when
    the extra families are the event / observer metadata sinks."""

    def _i13(self, source: str) -> list:
        return [v for v in lint(source) if v["rule_id"] == "INFO-013"]

    def test_silent_on_source_target_mirror(self):
        source = (
            "[MODEL: dataset=demo_raw]\n"
            "filter _raw_log != null\n"
            "| alter\n"
            '    tmp_ip = json_extract_scalar(_raw_log, "$.ip")\n'
            "| alter\n"
            "    xdm.source.ipv4 = tmp_ip,\n"
            "    xdm.target.ipv4 = tmp_ip\n"
            ";\n"
        )
        self.assertEqual(self._i13(source), [])

    def test_silent_when_extra_family_is_event(self):
        # A URL legitimately lives in target + network + the event summary;
        # the event sink must not push it over the threshold.
        source = (
            "[MODEL: dataset=demo_raw]\n"
            "filter _raw_log != null\n"
            "| alter\n"
            '    tmp_url = json_extract_scalar(_raw_log, "$.url")\n'
            "| alter\n"
            "    xdm.target.url = tmp_url,\n"
            "    xdm.network.http.url = tmp_url,\n"
            '    xdm.event.description = concat("URL: ", tmp_url)\n'
            ";\n"
        )
        self.assertEqual(self._i13(source), [])

    def test_silent_on_a_gate_conditioning_many_families(self):
        """A boolean gate decides WHETHER the story is padded, never what
        the fields hold. Conditional padding is the prescribed idiom for
        claiming a story only where its mandatory set can be populated,
        so one gate legitimately conditions several entity families."""
        source = (
            "[MODEL: dataset=demo_raw]\n"
            "filter _raw_log != null\n"
            "| alter\n"
            '    tmp_src_ip = arrayindex(regextract(_raw_log, "from (\\S+)"), 0)\n'
            "| alter\n"
            '    tmp_has_peer = if(tmp_src_ip != null, "y")\n'
            "| alter\n"
            "    xdm.network.protocol_layers = "
            'if(tmp_has_peer != null, arraycreate("IP")),\n'
            '    xdm.source.ipv6 = if(tmp_has_peer != null, ""),\n'
            '    xdm.target.ipv6 = if(tmp_has_peer != null, ""),\n'
            "    xdm.source.sent_bytes = if(tmp_has_peer != null, to_integer(0))\n"
            ";\n"
        )
        self.assertEqual(self._i13(source), [])

    def test_fires_when_the_gate_value_itself_is_mapped(self):
        """The exemption is positional, not name-based: the same temp used
        in a VALUE position across three families is still over-mapping."""
        source = (
            "[MODEL: dataset=demo_raw]\n"
            "filter _raw_log != null\n"
            "| alter\n"
            '    tmp_v = json_extract_scalar(_raw_log, "$.v")\n'
            "| alter\n"
            "    xdm.network.rule = tmp_v,\n"
            "    xdm.source.ipv6 = tmp_v,\n"
            "    xdm.target.ipv6 = tmp_v\n"
            ";\n"
        )
        self.assertEqual(len(self._i13(source)), 1)

    def test_counts_the_default_branch_as_a_value(self):
        """if(c, v, default) -- the trailing default reaches the field."""
        source = (
            "[MODEL: dataset=demo_raw]\n"
            "filter _raw_log != null\n"
            "| alter\n"
            '    tmp_g = json_extract_scalar(_raw_log, "$.g"),\n'
            '    tmp_v = json_extract_scalar(_raw_log, "$.v")\n'
            "| alter\n"
            '    xdm.network.rule = if(tmp_g != null, "x", tmp_v),\n'
            '    xdm.source.ipv6 = if(tmp_g != null, "x", tmp_v),\n'
            '    xdm.target.ipv6 = if(tmp_g != null, "x", tmp_v)\n'
            ";\n"
        )
        vios = self._i13(source)
        self.assertEqual(len(vios), 1)
        self.assertIn("tmp_v", vios[0]["message"])

    def test_fires_on_three_entity_families(self):
        source = (
            "[MODEL: dataset=demo_raw]\n"
            "filter _raw_log != null\n"
            "| alter\n"
            '    tmp_thing = json_extract_scalar(_raw_log, "$.thing")\n'
            "| alter\n"
            "    xdm.source.user.username = tmp_thing,\n"
            "    xdm.target.user.username = tmp_thing,\n"
            "    xdm.alert.name = tmp_thing\n"
            ";\n"
        )
        hits = self._i13(source)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["severity"], "info")


class TestWarn039PayloadInDescription(unittest.TestCase):
    """WARN-039 fires when the whole payload (via _raw_log or
    to_json_string) is assigned to xdm.event.description, and stays silent
    on a proper concat() summary over scalar temps."""

    def _w39(self, source: str) -> list:
        return [v for v in lint(source) if v["rule_id"] == "WARN-039"]

    def test_fires_on_to_json_string(self):
        source = (
            "[MODEL: dataset=demo_raw]\n"
            "filter _raw_log != null\n"
            "| alter\n"
            '    tmp_d = json_extract_scalar(_raw_log, "$.d")\n'
            "| alter\n"
            "    xdm.event.description = to_json_string(detail)\n"
            ";\n"
        )
        self.assertEqual(len(self._w39(source)), 1)

    def test_silent_on_concat_summary(self):
        source = (
            "[MODEL: dataset=demo_raw]\n"
            "filter _raw_log != null\n"
            "| alter\n"
            '    tmp_act = json_extract_scalar(_raw_log, "$.action")\n'
            "| alter\n"
            "    xdm.observer.action = tmp_act,\n"
            '    xdm.event.description = concat("Action: ", tmp_act)\n'
            ";\n"
        )
        self.assertEqual(self._w39(source), [])


class TestNetworkMandatoryListsInSync(unittest.TestCase):
    """The linter and profiler each carry a copy of the network mandatory
    set. Both must stay identical to the canonical list -- the "Mandatory
    fields" table in ``references/network-mapping.md`` -- so the advisory
    WARN-043 and the profiler checklist never drift apart. Fully
    self-contained: runs in a standalone checkout."""

    @classmethod
    def setUpClass(cls) -> None:
        reference = bundle_root() / "references" / "network-mapping.md"
        cls.expected = _mandatory_fields_from_reference(reference)
        if len(cls.expected) != 17:
            raise AssertionError(
                "expected 17 mandatory fields in the network reference "
                "table, found %d" % len(cls.expected)
            )
        cls.expected_http = _fields_from_reference_section(
            reference, "## The HTTP set"
        )
        if len(cls.expected_http) != 3:
            raise AssertionError(
                "expected 3 conditional HTTP fields in the network "
                "reference, found %d" % len(cls.expected_http)
            )

    def test_linter_list_matches_reference(self):
        self.assertEqual(set(_lint_mod._NETWORK_MANDATORY), self.expected)

    def test_profiler_list_matches_reference(self):
        prof = _load_profiler()
        self.assertEqual(set(prof._NETWORK_MANDATORY), self.expected)

    def test_http_set_is_not_in_the_unconditional_set(self):
        """The three HTTP leaves are conditional, so a rule with no HTTP
        layer must never be asked for them."""
        self.assertEqual(
            self.expected & self.expected_http, set(),
            "an HTTP leaf leaked back into the unconditional mandatory set",
        )

    def test_linter_http_list_matches_reference(self):
        self.assertEqual(
            set(_lint_mod._NETWORK_HTTP_MANDATORY), self.expected_http
        )

    def test_profiler_http_list_matches_reference(self):
        prof = _load_profiler()
        self.assertEqual(
            set(prof._NETWORK_HTTP_MANDATORY), self.expected_http
        )


class TestWarn043HttpSetIsConditional(unittest.TestCase):
    """The three xdm.network.http.* leaves complete the story for an
    HTTP-bearing event. A router SSH login or an SNMP failure has no HTTP
    layer, and padding a header name, header value and URL category onto
    it asserts a protocol the source never saw."""

    def _rule(self, extra: str = "") -> str:
        return (
            "[MODEL: dataset=router_raw]\n"
            "filter _raw_log != null\n"
            "| alter\n"
            "    xdm.event.tags = arraycreate(XDM_CONST.EVENT_TAG_NETWORK),\n"
            '    xdm.event.type = "network",\n'
            "    xdm.event.outcome = XDM_CONST.OUTCOME_SUCCESS,\n"
            "    xdm.network.ip_protocol = XDM_CONST.IP_PROTOCOL_TCP,\n"
            '    xdm.network.protocol_layers = arraycreate("IP", "TCP"),\n'
            '    xdm.source.host.device_id = "",\n'
            '    xdm.source.ipv4 = "192.0.2.1",\n'
            '    xdm.source.ipv6 = "",\n'
            "    xdm.source.is_internal_ip = false,\n"
            "    xdm.source.port = to_integer(1024),\n"
            "    xdm.source.sent_bytes = to_integer(0),\n"
            '    xdm.target.host.device_id = "",\n'
            '    xdm.target.ipv4 = "192.0.2.9",\n'
            '    xdm.target.ipv6 = "",\n'
            "    xdm.target.is_internal_ip = false,\n"
            "    xdm.target.port = to_integer(22),\n"
            "    xdm.target.sent_bytes = to_integer(0)"
            + extra
            + "\n;\n"
        )

    def _http_findings(self, source: str) -> list:
        return [
            v
            for v in lint(source)
            if v["rule_id"] == "WARN-043"
            and "network.http" in v["message"]
        ]

    def test_no_http_layer_is_not_asked_for_the_http_set(self):
        self.assertEqual(self._http_findings(self._rule()), [])

    def test_a_url_claims_an_http_layer(self):
        vios = self._http_findings(
            self._rule(',\n    xdm.target.url = "http://example.test/a"')
        )
        self.assertEqual(len(vios), 3, [v["message"] for v in vios])

    def test_another_http_field_claims_an_http_layer(self):
        vios = self._http_findings(
            self._rule(",\n    xdm.network.http.method = XDM_CONST.HTTP_METHOD_GET")
        )
        self.assertEqual(len(vios), 3, [v["message"] for v in vios])

    def test_http_in_protocol_layers_claims_an_http_layer(self):
        source = self._rule().replace(
            'arraycreate("IP", "TCP")', 'arraycreate("IP", "TCP", "HTTP")'
        )
        self.assertEqual(len(self._http_findings(source)), 3)

    def test_partial_http_set_is_completed(self):
        """Claim the layer and the set is all-or-nothing."""
        vios = self._http_findings(
            self._rule(',\n    xdm.network.http.url_category = '
                       "XDM_CONST.URL_CATEGORY_UNKNOWN")
        )
        self.assertEqual(len(vios), 2, [v["message"] for v in vios])
        self.assertTrue(all("http_header" in v["message"] for v in vios))

    def test_http_finding_explains_the_condition(self):
        vios = self._http_findings(
            self._rule(',\n    xdm.target.url = "http://example.test/a"')
        )
        self.assertIn("claims an HTTP layer", vios[0]["message"])


class TestWarn043NetworkMandatory(unittest.TestCase):
    """WARN-043 auto-detects a network event (conservatively: only the
    EVENT_TAG_NETWORK marker or a "network" event.type value) and warns,
    never blocks, per unmapped mandatory network-story field."""

    _COMPLETE_NETWORK = """[MODEL: dataset=acmefw_raw]
filter _raw_log != null
| alter
    tmp_act = json_extract_scalar(_raw_log, "$.action"),
    tmp_src = json_extract_scalar(_raw_log, "$.src_ip"),
    tmp_dst = json_extract_scalar(_raw_log, "$.dst_ip"),
    tmp_sport = json_extract_scalar(_raw_log, "$.src_port"),
    tmp_dport = json_extract_scalar(_raw_log, "$.dst_port"),
    tmp_sent = json_extract_scalar(_raw_log, "$.bytes_out"),
    tmp_rcvd = json_extract_scalar(_raw_log, "$.bytes_in")
| alter
    xdm.observer.vendor = "AcmeFW",
    xdm.event.type = "network",
    xdm.event.tags = arraycreate(XDM_CONST.EVENT_TAG_NETWORK),
    xdm.event.outcome = if(tmp_act = "allow", XDM_CONST.OUTCOME_SUCCESS, tmp_act != null, XDM_CONST.OUTCOME_FAILED, XDM_CONST.OUTCOME_UNKNOWN),
    xdm.network.ip_protocol = XDM_CONST.IP_PROTOCOL_TCP,
    xdm.network.protocol_layers = arraycreate("TCP"),
    xdm.network.http.http_header.header = "",
    xdm.network.http.http_header.value = "",
    xdm.network.http.url_category = XDM_CONST.URL_CATEGORY_UNKNOWN,
    xdm.source.ipv4 = tmp_src,
    xdm.source.ipv6 = "",
    xdm.source.is_internal_ip = if(incidr(tmp_src, "10.0.0.0/8"), true, false),
    xdm.source.port = to_integer(to_number(tmp_sport)),
    xdm.source.sent_bytes = to_integer(to_number(tmp_sent)),
    xdm.source.host.device_id = "",
    xdm.target.ipv4 = tmp_dst,
    xdm.target.ipv6 = "",
    xdm.target.is_internal_ip = if(incidr(tmp_dst, "10.0.0.0/8"), true, false),
    xdm.target.port = to_integer(to_number(tmp_dport)),
    xdm.target.sent_bytes = to_integer(to_number(tmp_rcvd)),
    xdm.target.host.device_id = ""
;
"""

    def _w43(self, source: str) -> list:
        return [v for v in lint(source) if v["rule_id"] == "WARN-043"]

    def test_complete_rule_is_silent(self):
        self.assertEqual(self._w43(self._COMPLETE_NETWORK), [])

    def test_fires_per_missing_field(self):
        # The fixture maps type, tags and source.ipv4 -> 17 of 20 missing.
        source = (FIXTURES / "warn043_network_mandatory.xql").read_text(
            encoding="utf-8"
        )
        findings = self._w43(source)
        self.assertEqual(len(findings), 14, [f["message"] for f in findings])
        self.assertTrue(all(f["severity"] == "warning" for f in findings))

    def test_event_type_marker_alone_fires(self):
        # No tag, but event.type resolves to "network" -- still classified.
        source = (
            "[MODEL: dataset=demo_raw]\n"
            "filter _raw_log != null\n"
            "| alter\n"
            '    xdm.event.type = "network"\n;\n'
        )
        self.assertTrue(self._w43(source))

    def test_dual_rule_gets_both_advisories(self):
        source = (
            "[MODEL: dataset=vpn_raw]\n"
            "filter _raw_log != null\n"
            "| alter\n"
            '    tmp_u = json_extract_scalar(_raw_log, "$.user")\n'
            "| alter\n"
            '    xdm.event.type = "authentication",\n'
            "    xdm.event.tags = arraycreate("
            "XDM_CONST.EVENT_TAG_AUTHENTICATION, "
            "XDM_CONST.EVENT_TAG_NETWORK),\n"
            "    xdm.source.user.upn = tmp_u\n;\n"
        )
        ids = [v["rule_id"] for v in lint(source)]
        self.assertIn("WARN-042", ids)
        self.assertIn("WARN-043", ids)

    def test_duplicate_tags_assignment_flagged(self):
        source = (
            "[MODEL: dataset=vpn_raw]\n"
            "filter _raw_log != null\n"
            "| alter\n"
            "    xdm.event.tags = arraycreate("
            "XDM_CONST.EVENT_TAG_AUTHENTICATION),\n"
            "    xdm.event.tags = arraycreate(XDM_CONST.EVENT_TAG_NETWORK)\n"
            ";\n"
        )
        dup = [v for v in lint(source) if "more than once" in v["message"]]
        self.assertEqual(len(dup), 1)
        self.assertEqual(dup[0]["rule_id"], "WARN-053")

    def test_outcome_conformance_allows_unknown_pad(self):
        # OUTCOME_UNKNOWN is the documented network padding value; only a
        # const outside the network vocabulary is flagged.
        good = self._COMPLETE_NETWORK
        self.assertEqual(self._w43(good), [])
        bad = good.replace(
            "if(tmp_act = \"allow\", XDM_CONST.OUTCOME_SUCCESS, tmp_act != null, "
            "XDM_CONST.OUTCOME_FAILED, XDM_CONST.OUTCOME_UNKNOWN)",
            "XDM_CONST.OUTCOME_PARTIAL",
        )
        flagged = [v for v in self._w43(bad) if "OUTCOME_PARTIAL" in v["message"]]
        self.assertEqual(len(flagged), 1)

    def test_protocol_layers_scalar_literal_flagged(self):
        bad = self._COMPLETE_NETWORK.replace(
            'xdm.network.protocol_layers = arraycreate("TCP")',
            'xdm.network.protocol_layers = "TCP"',
        )
        flagged = [v for v in self._w43(bad) if "bare scalar" in v["message"]]
        self.assertEqual(len(flagged), 1)

    def test_non_network_rules_untouched(self):
        for fixture in ("clean_rule.xql", "warn042_auth_mandatory.xql"):
            with self.subTest(fixture=fixture):
                self.assertNotIn("WARN-043", _rule_ids(fixture))


class TestWorkedExamplesLintClean(unittest.TestCase):
    """Behaviour-parity guard: every shipped worked-example rule must lint
    clean (zero error-severity findings). This is the bundle's gold
    standard, so a future rule that mis-fires on a real production rule is
    caught here."""

    def _model_rule(self, md_path: Path) -> str:
        lines = md_path.read_text(encoding="utf-8").splitlines()
        start = next(
            (i for i, ln in enumerate(lines) if ln.startswith("[MODEL:")), None
        )
        if start is None:
            return ""
        end = next(
            (j for j in range(start, len(lines)) if lines[j].strip() == "```"),
            len(lines),
        )
        return "\n".join(lines[start:end]) + "\n"

    def test_all_worked_examples_clean(self):
        we_dir = bundle_root() / "references" / "worked-examples"
        md_files = sorted(we_dir.glob("*.md"))
        self.assertGreaterEqual(len(md_files), 5, "expected 5 walkthroughs")
        for md in md_files:
            rule = self._model_rule(md)
            if not rule.strip():
                continue
            with self.subTest(example=md.name):
                errors = [
                    v for v in lint(rule) if v["severity"] == "error"
                ]
                self.assertEqual(
                    errors,
                    [],
                    f"{md.name}: worked-example rule should lint clean, "
                    f"got {[(v['rule_id'], v['line']) for v in errors]}",
                )


class TestStoryMarkerEdgeCases(unittest.TestCase):
    """Edge-case guards for the story markers and value conformance."""

    def test_temp_names_do_not_fire_markers(self):
        # EC2: marker words are matched against quoted literals only -- a
        # temp named _network_type / _authentication_kind on the RHS must
        # not classify the rule into a story.
        base = (
            "[MODEL: dataset=x_raw]\n"
            "filter _raw_log != null\n"
            "| alter\n"
            '    {temp} = json_extract_scalar(_raw_log, "$.t")\n'
            "| alter\n"
            '    xdm.observer.vendor = "V",\n'
            "    xdm.event.type = {temp}\n;\n"
        )
        ids = _rule_ids_from(base.format(temp="tmp_network_type"))
        self.assertNotIn("WARN-043", ids)
        ids = _rule_ids_from(base.format(temp="tmp_authentication_kind"))
        self.assertNotIn("WARN-042", ids)
        # The literal forms must still classify.
        lit = base.replace("xdm.event.type = {temp}",
                           'xdm.event.type = "network"')
        self.assertIn("WARN-043", _rule_ids_from(lit.format(temp="tmp_t")))

    def test_static_upn_flagged(self):
        # EC3: upn is the story correlation key -- a static or empty
        # literal is as damaging as leaving it unmapped.
        rule = (
            "[MODEL: dataset=x_raw]\n"
            "filter _raw_log != null\n"
            "| alter\n"
            '    tmp_u = json_extract_scalar(_raw_log, "$.u")\n'
            "| alter\n"
            '    xdm.observer.vendor = "V",\n'
            '    xdm.event.type = "authentication",\n'
            '    xdm.source.user.upn = ""\n;\n'
        )
        hits = [v for v in lint(rule)
                if v["rule_id"] == "WARN-042"
                and "correlation key" in v["message"]]
        self.assertEqual(len(hits), 1, hits)
        # A raw-mapped upn draws no static-literal finding. It is not left alone: a bare
        # column whose name does not say it holds a UPN draws the shape-guard finding instead.
        ok = rule.replace('xdm.source.user.upn = ""',
                          "xdm.source.user.upn = tmp_u")
        self.assertEqual(
            [v for v in lint(ok) if "correlation key" in v["message"]], []
        )

    def test_bare_identifier_upn_flagged(self):
        # The upn must ALWAYS be UPN-shaped: a bare identifier whose name
        # does not itself indicate a UPN source is flagged; UPN-named
        # identifiers and the shape-guard idiom stay silent.
        base = (
            "[MODEL: dataset=x_raw]\n"
            "filter _raw_log != null\n"
            "| alter\n"
            '    {t} = json_extract_scalar(_raw_log, "$.u")\n'
            "| alter\n"
            '    xdm.observer.vendor = "V",\n'
            '    xdm.event.type = "authentication",\n'
            "    xdm.source.user.upn = {rhs}\n;\n"
        )

        def shape_hits(t, rhs):
            return [v for v in lint(base.format(t=t, rhs=rhs))
                    if "UPN-shaped" in v["message"]]

        self.assertEqual(len(shape_hits("tmp_user", "tmp_user")), 1)
        self.assertEqual(len(shape_hits("tmp_username", "tmp_username")), 1)
        self.assertEqual(shape_hits("tmp_upn", "tmp_upn"), [])
        self.assertEqual(shape_hits("tmp_email", "tmp_email"), [])
        guard = ('if(tmp_user contains "@", tmp_user, tmp_user != null, '
                 'concat(tmp_user, "@localhost"))')
        self.assertEqual(shape_hits("tmp_user", guard), [])

    def test_duplicate_tags_flagged_on_auth_only_rule(self):
        # EC7: the overwrite hazard exists without any network marker.
        rule = (
            "[MODEL: dataset=x_raw]\n"
            "filter _raw_log != null\n"
            "| alter\n"
            '    xdm.observer.vendor = "V",\n'
            '    xdm.event.type = "authentication",\n'
            "    xdm.event.tags = arraycreate("
            "XDM_CONST.EVENT_TAG_AUTHENTICATION),\n"
            "    xdm.event.tags = arraycreate(XDM_CONST.EVENT_TAG_MFA)\n;\n"
        )
        dups = [v for v in lint(rule) if "more than once" in v["message"]]
        self.assertEqual(len(dups), 1)
        # The duplicate-tags hazard is a tag-shape defect, not a member of
        # either story's mandatory set, so it carries its own id: sharing
        # one made the two impossible to filter or suppress separately.
        self.assertEqual(dups[0]["rule_id"], "WARN-053")
        # On a dual rule the finding is still reported exactly once,
        # never doubled by both story checks.
        dual = rule.replace("EVENT_TAG_MFA", "EVENT_TAG_NETWORK")
        dups2 = [v for v in lint(dual) if "more than once" in v["message"]]
        self.assertEqual(len(dups2), 1)
        # Same id on a dual rule too: one hazard, one code, reported once.
        self.assertEqual(dups2[0]["rule_id"], "WARN-053")


def _rule_ids_from(source: str) -> list:
    return [v["rule_id"] for v in lint(source)]


class TestMultiFormatExamplesFullyClean(unittest.TestCase):
    """The multi-format walkthroughs (06 Okta, 07 FortiGate, 08 TACACS+)
    are the story gold standards: EVERY rule block in them must lint with
    zero findings of ANY severity -- no WARN-042/043 stragglers, no
    envelope warnings -- not merely zero errors."""

    _EXAMPLES = (
        "06-okta-authentication-multi-format.md",
        "07-fortigate-network-multi-format.md",
        "08-cisco-tacacs-aaa-multi-shape.md",
    )

    def test_every_block_completely_clean(self):
        we_dir = bundle_root() / "references" / "worked-examples"
        for name in self._EXAMPLES:
            doc = (we_dir / name).read_text(encoding="utf-8")
            rules = re.findall(r"(\[MODEL:.*?;)", doc, re.DOTALL)
            self.assertTrue(rules, f"{name}: no MODEL blocks found")
            for i, rule in enumerate(rules):
                with self.subTest(example=name, block=i):
                    findings = lint(rule)
                    self.assertEqual(
                        findings,
                        [],
                        f"{name} block {i}: expected zero findings, got "
                        f"{[(v['rule_id'], v['line']) for v in findings]}",
                    )


class TestCascadeHint(unittest.TestCase):
    """INFO-012 fires when two parser-conformance violations land
    within a single source line of each other."""

    def test_info012_fires_on_adjacent_violations(self):
        source = (
            "[MODEL: dataset=demo_raw]\n"
            "filter _raw_log != null\n"
            "| alter\n"
            "    tmp_x = json_extract_scalar(_raw_log, \"$.x\"),\n"
            "    tmp_y = json_extract_scalar(_raw_log, \"$.y\")\n"
            "| alter\n"
            "    xdm.event.duration = tmp_x - tmp_y,\n"
            "    xdm.target.port = to_number(tmp_y)\n"
            ";\n"
        )
        ids = [v["rule_id"] for v in lint(source)]
        self.assertIn("ERR-012", ids)
        self.assertIn("ERR-015", ids)
        self.assertIn("INFO-012", ids)


class TestWarn044Process(unittest.TestCase):
    """WARN-044 is the process / command-execution advisory. Its one
    high-signal check is the executable-parent misuse: a value assigned to
    xdm.*.process.executable (a Number container) instead of a leaf."""

    def _rule(self, target: str) -> str:
        return (
            "[MODEL: dataset=acme_edr_raw]\n"
            "filter _raw_log != null\n"
            "| alter\n"
            '    tmp_p = json_extract_scalar(_raw_log, "$.image")\n'
            "| alter\n"
            f"    {target} = tmp_p,\n"
            "    xdm.source.process.name = tmp_p\n"
            ";\n"
        )

    def test_executable_parent_flagged(self):
        for side in ("source", "target", "intermediate"):
            vios = [
                v for v in lint(self._rule(f"xdm.{side}.process.executable"))
                if v["rule_id"] == "WARN-044"
            ]
            self.assertEqual(len(vios), 1, (side, vios))
            self.assertEqual(vios[0]["severity"], "warning")

    def test_executable_leaf_not_flagged(self):
        for leaf in ("executable.path", "executable.filename"):
            vios = [
                v for v in lint(self._rule(f"xdm.source.process.{leaf}"))
                if v["rule_id"] == "WARN-044"
            ]
            self.assertEqual(vios, [], (leaf, vios))

    def test_advisory_only_exit_zero(self):
        # WARN-044 is warning severity, so a rule whose only issue is the
        # executable-parent misuse must not raise an error-severity finding.
        vios = lint(self._rule("xdm.source.process.executable"))
        sev = {v["severity"] for v in vios if v["rule_id"] == "WARN-044"}
        self.assertEqual(sev, {"warning"})

    def test_silent_on_non_process_rule(self):
        ids = _rule_ids("clean_rule.xql")
        self.assertNotIn("WARN-044", ids)


class TestWarn045EventTagEnum(unittest.TestCase):
    """xdm.event.tags is a closed six-member enum; an invented tag is
    flagged (WARN-045, advisory), the six real members are not."""

    def _rule(self, tags_rhs: str) -> str:
        return (
            "[MODEL: dataset=x_raw]\n"
            "filter _raw_log != null\n"
            "| alter\n"
            '    xdm.observer.vendor = "V",\n'
            '    xdm.event.type = "network",\n'
            f"    xdm.event.tags = {tags_rhs}\n;\n"
        )

    def test_invented_tag_flagged(self):
        rule = self._rule(
            "arraycreate(XDM_CONST.EVENT_TAG_NETWORK, XDM_CONST.EVENT_TAG_IAM)"
        )
        vios = [v for v in lint(rule) if v["rule_id"] == "WARN-045"]
        self.assertEqual(len(vios), 1, vios)
        self.assertEqual(vios[0]["severity"], "warning")
        self.assertIn("EVENT_TAG_IAM", vios[0]["message"])

    def test_all_six_members_accepted(self):
        rule = self._rule(
            "arraycreate("
            "XDM_CONST.EVENT_TAG_AUTHENTICATION, XDM_CONST.EVENT_TAG_NETWORK, "
            "XDM_CONST.EVENT_TAG_CLOUD, XDM_CONST.EVENT_TAG_SAAS, "
            "XDM_CONST.EVENT_TAG_ONPREM, XDM_CONST.EVENT_TAG_VPN)"
        )
        self.assertNotIn("WARN-045", _rule_ids_from(rule))

    def test_per_record_if_chain_accepted(self):
        rule = self._rule(
            "if(tmp_x != null, "
            "arraycreate(XDM_CONST.EVENT_TAG_AUTHENTICATION, "
            "XDM_CONST.EVENT_TAG_SAAS), null)"
        )
        self.assertNotIn("WARN-045", _rule_ids_from(rule))

    def test_the_virtualization_constant_is_refused(self):
        """There is no XDM_CONST.EVENT_TAG_VIRTUALIZATION. 2.8.0 documented it, 2.10.0
        taught this check to accept it, and 2.11.0 removed it from both copies. This is
        the warning an author who tidies the bare string into the enum will hit, and the
        fix for it is the string -- never a wider enum."""
        rule = self._rule("arraycreate(XDM_CONST.EVENT_TAG_VIRTUALIZATION)")
        found = lint(rule)
        vios = [v for v in found if v["rule_id"] == "WARN-045"]
        self.assertEqual(len(vios), 1, vios)
        self.assertIn("EVENT_TAG_VIRTUALIZATION", vios[0]["message"])

        # ERR-031 is the one that BLOCKS, and it fired only because 2.11.0 removed the
        # member from xdm-const.md -- EVENT_TAG is in _CLOSED_CONST_FAMILIES, so the gate
        # is derived from that reference. Asserting only the advisory let the blocking
        # half stop firing unseen, and three pages described the refusal as a warning.
        errs = [v for v in found if v["rule_id"] == "ERR-031"]
        self.assertEqual(len(errs), 1, f"ERR-031 must block this: {found}")
        self.assertEqual(errs[0]["severity"], "error")
        self.assertTrue(
            any(v["severity"] == "error" for v in found),
            "the lint must exit non-zero on a rule that would fail the pack install",
        )
        # Both codes must send the author to the string. The generic advice names the six
        # and none of them is the answer, which is a check whose finding is wrong advice.
        for v in vios + errs:
            self.assertIn('arraycreate("VIRTUALIZATION")', v["recommendation"], v["rule_id"])
            self.assertNotIn("BAND into it", v["recommendation"], v["rule_id"])

    def test_the_bare_virtualization_string_is_not_checked(self):
        """The prescribed form runs clean -- and it runs clean because this check cannot
        SEE it, not because it was approved. _EVENT_TAG_TOKEN_RE matches tokens and a
        quoted string carries none, so a misspelling would pass here too. That gap is
        recorded in references/virtualization-mapping.md and in house-conventions.md.

        The first version of this docstring claimed that pinning the behaviour "means a
        change that starts checking bare strings must come past this test and update both
        pages with it" -- while the test never opened either page. That is a true
        statement about the linter presented as a control over two documents, which is the
        defect shape this bundle keeps finding in itself. It now reads them."""
        self.assertNotIn("WARN-045", _rule_ids_from(self._rule('arraycreate("VIRTUALIZATION")')))
        self.assertNotIn(
            "WARN-045",
            _rule_ids_from(
                self._rule(
                    'arraycreate(XDM_CONST.EVENT_TAG_AUTHENTICATION, "VIRTUALIZATION")'
                )
            ),
            "mixing a constant and the string in one call is correct and must run clean",
        )

        # The pages this behaviour is recorded in must actually prescribe the string, and
        # must still say that nothing checks it. If a future change starts checking bare
        # strings, these assertions are what force both pages to be updated with it.
        for name in ("virtualization-mapping.md", "house-conventions.md"):
            page = (bundle_root() / "references" / name).read_text(encoding="utf-8")
            self.assertIn('arraycreate("VIRTUALIZATION")', page, name)
            self.assertIn(
                "no check can see",
                page.lower(),
                f"{name} must still record that the prescribed form is unchecked -- if a "
                "change starts checking bare strings, this page has to be updated with it",
            )


class TestWarn046CatchAll(unittest.TestCase):
    """A content filter beyond `_raw_log != null` drops records unless the
    rule carries the GOCORTEX_UNMODELLED catch-all sentinel (WARN-046,
    advisory)."""

    def test_content_filter_without_catchall_flagged(self):
        rule = (
            "[MODEL: dataset=x_raw]\n"
            "filter _raw_log != null\n"
            '| filter _raw_log contains "type=AUTH"\n'
            "| alter\n"
            '    xdm.observer.vendor = "V"\n;\n'
        )
        vios = [v for v in lint(rule) if v["rule_id"] == "WARN-046"]
        self.assertEqual(len(vios), 1, vios)
        self.assertEqual(vios[0]["severity"], "warning")

    def test_content_filter_with_sentinel_not_flagged(self):
        rule = (
            "[MODEL: dataset=x_raw]\n"
            "filter _raw_log != null\n"
            '| filter _raw_log contains "type=AUTH"\n'
            "| alter\n"
            '    xdm.observer.vendor = "V",\n'
            '    xdm.event.original_event_type = "GOCORTEX_UNMODELLED"\n;\n'
        )
        self.assertNotIn("WARN-046", _rule_ids_from(rule))

    def test_null_guard_only_not_flagged(self):
        rule = (
            "[MODEL: dataset=x_raw]\n"
            "filter _raw_log != null\n"
            "| alter\n"
            '    xdm.observer.vendor = "V"\n;\n'
        )
        self.assertNotIn("WARN-046", _rule_ids_from(rule))


class TestErr028ReservedUnderscore(unittest.TestCase):
    """A skill-authored scratch temp must use tmp_; a _-prefixed temp is a
    hard error (ERR-028) because the _ namespace is reserved for platform /
    system fields. Reading _raw_log / _time is fine."""

    def _ids(self, source: str) -> list:
        return [v["rule_id"] for v in lint(source)]

    def test_underscore_temp_flagged(self):
        rule = (
            "[MODEL: dataset=x_raw]\n"
            "filter\n    _raw_log != null\n"
            "| alter\n"
            '    _user = arrayindex(regextract(_raw_log, "user=(\\w+)"), 0)\n'
            "| alter\n"
            "    xdm.source.user.username = _user\n;\n"
        )
        vios = [v for v in lint(rule) if v["rule_id"] == "ERR-028"]
        self.assertTrue(vios)
        self.assertEqual(vios[0]["severity"], "error")

    def test_tmp_temp_not_flagged(self):
        rule = (
            "[MODEL: dataset=x_raw]\n"
            "filter\n    _raw_log != null\n"
            "| alter\n"
            '    tmp_user = arrayindex(regextract(_raw_log, "user=(\\w+)"), 0)\n'
            "| alter\n"
            "    xdm.source.user.username = tmp_user\n;\n"
        )
        self.assertNotIn("ERR-028", self._ids(rule))

    def test_reading_platform_underscore_field_not_flagged(self):
        # Reading _raw_log (and the filter guard) must never trip ERR-028;
        # only ASSIGNING a _-prefixed field does.
        rule = (
            "[MODEL: dataset=x_raw]\n"
            "filter\n    _raw_log != null\n"
            "| alter\n"
            "    xdm.event.description = _raw_log\n;\n"
        )
        self.assertNotIn("ERR-028", self._ids(rule))

    def test_time_assignment_stays_warn018_not_err028(self):
        # _time has its own advisory WARN-018; ERR-028 exempts it to avoid
        # double-reporting the same line.
        rule = (
            "[MODEL: dataset=x_raw]\n"
            "filter\n    _raw_log != null\n"
            "| alter\n"
            "    _time = to_timestamp(1700000000)\n;\n"
        )
        ids = self._ids(rule)
        self.assertIn("WARN-018", ids)
        self.assertNotIn("ERR-028", ids)


class TestWarn048IncompleteHttpMap(unittest.TestCase):
    """WARN-048 flags an xdm.network.http.response_code if()-chain that maps
    fewer status codes than the authoritative crosswalk, and stays silent on
    the complete chain and on a single-const assignment."""

    def _ids(self, source: str) -> list:
        return [v["rule_id"] for v in lint(source)]

    _HEAD = (
        "[MODEL: dataset=web_raw]\nfilter\n    _raw_log != null\n| alter\n"
        "    tmp_status = to_integer(to_number(_raw_log))\n| alter\n"
    )

    def _complete_chain(self) -> str:
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "http_status_map", bundle_root() / "scripts" / "http_status_map.py")
        mod = importlib.util.module_from_spec(spec)
        assert spec.loader is not None
        spec.loader.exec_module(mod)
        return mod.render("tmp_status")

    def test_partial_multiline_chain_flagged(self):
        rule = (
            self._HEAD
            + "    xdm.network.http.response_code = if(\n"
            "        tmp_status = 200, XDM_CONST.HTTP_RSP_CODE_OK,\n"
            "        tmp_status = 404, XDM_CONST.HTTP_RSP_CODE_NOT_FOUND,\n"
            "        tmp_status = 500, "
            "XDM_CONST.HTTP_RSP_CODE_INTERNAL_SERVER_ERROR)\n;\n"
        )
        self.assertIn("WARN-048", self._ids(rule))

    def test_partial_single_line_chain_flagged(self):
        rule = (
            self._HEAD
            + "    xdm.network.http.response_code = if(tmp_status = 200, "
            "XDM_CONST.HTTP_RSP_CODE_OK, null)\n;\n"
        )
        self.assertIn("WARN-048", self._ids(rule))

    def test_complete_chain_not_flagged(self):
        rule = self._HEAD + "    " + self._complete_chain() + "\n;\n"
        self.assertNotIn("WARN-048", self._ids(rule))

    def test_single_const_not_flagged(self):
        # A fixed-response source mapping to one constant is not a partial
        # chain over status codes.
        rule = (
            "[MODEL: dataset=web_raw]\nfilter\n    _raw_log != null\n| alter\n"
            "    xdm.network.http.response_code = XDM_CONST.HTTP_RSP_CODE_OK\n;\n"
        )
        self.assertNotIn("WARN-048", self._ids(rule))


class TestWarn050EndpointNoOperation(unittest.TestCase):
    """WARN-050 flags an endpoint event (a process / file / registry entity is
    mapped) that never assigns xdm.event.operation, and stays silent when the
    operation verb is present or when the rule is not an endpoint event."""

    def _ids(self, source: str) -> list:
        return [v["rule_id"] for v in lint(source)]

    _HEAD = "[MODEL: dataset=win_raw]\nfilter\n    _raw_log != null\n| alter\n"

    def test_process_without_operation_flagged(self):
        rule = (
            self._HEAD
            + '    tmp_img = json_extract_scalar(_raw_log, "$.Image")\n'
            "| alter\n"
            "    xdm.source.process.executable.path = tmp_img\n;\n"
        )
        self.assertIn("WARN-050", self._ids(rule))

    def test_registry_without_operation_flagged(self):
        rule = (
            self._HEAD
            + '    tmp_k = json_extract_scalar(_raw_log, "$.TargetObject")\n'
            "| alter\n"
            "    xdm.target.registry.key = tmp_k\n;\n"
        )
        self.assertIn("WARN-050", self._ids(rule))

    def test_process_with_operation_not_flagged(self):
        rule = (
            self._HEAD
            + '    tmp_img = json_extract_scalar(_raw_log, "$.Image")\n'
            "| alter\n"
            "    xdm.source.process.executable.path = tmp_img,\n"
            "    xdm.event.operation = XDM_CONST.OPERATION_TYPE_PROCESS_CREATE\n;\n"
        )
        self.assertNotIn("WARN-050", self._ids(rule))

    def test_non_endpoint_rule_not_flagged(self):
        rule = (
            self._HEAD
            + '    tmp_ip = json_extract_scalar(_raw_log, "$.src")\n'
            "| alter\n"
            "    xdm.source.ipv4 = tmp_ip\n;\n"
        )
        self.assertNotIn("WARN-050", self._ids(rule))


class TestWarn049HardcodedLiteral(unittest.TestCase):
    """WARN-049 flags a hardcoded sample-derived literal (path / host / IP /
    ID) baked into a contains / = branch, and stays silent on standard
    tokens, identity strings and XDM_CONST values."""

    def _ids(self, source: str) -> list:
        return [v["rule_id"] for v in lint(source)]

    _HEAD = "[MODEL: dataset=x_raw]\nfilter\n    _raw_log != null\n| alter\n"

    def test_path_literal_flagged(self):
        rule = (
            self._HEAD
            + '    tmp_t = if(requestUri contains "/keys/", "appkey")\n'
            "| alter\n    xdm.alert.subcategory = tmp_t\n;\n"
        )
        self.assertIn("WARN-049", self._ids(rule))

    def test_ip_literal_flagged(self):
        rule = (
            self._HEAD
            + '    tmp_g = if(tmp_h = "10.0.0.5", "gw", tmp_h)\n'
            "| alter\n    xdm.source.host.hostname = tmp_g\n;\n"
        )
        self.assertIn("WARN-049", self._ids(rule))

    def test_standard_token_not_flagged(self):
        rule = (
            self._HEAD
            + '    tmp_svc = if(lowercase(tmp_raw) contains "kerberos", '
            '"Kerberos", tmp_raw)\n'
            "| alter\n    xdm.auth.service = tmp_svc\n;\n"
        )
        self.assertNotIn("WARN-049", self._ids(rule))

    def test_identity_and_const_not_flagged(self):
        rule = (
            self._HEAD
            + '    tmp_o = if(tmp_r contains "PERMIT", '
            "XDM_CONST.OUTCOME_SUCCESS, XDM_CONST.OUTCOME_FAILED)\n"
            "| alter\n"
            '    xdm.observer.vendor = "Cisco",\n'
            '    xdm.observer.product = "SecureX",\n'
            '    xdm.event.type = "authentication",\n'
            "    xdm.event.outcome = tmp_o\n;\n"
        )
        self.assertNotIn("WARN-049", self._ids(rule))

    def test_regex_match_operand_not_flagged(self):
        # A `~= "regex"` operand is a regular expression, not a customer
        # literal, even when it contains a slash (e.g. Azure operationName
        # verb suffixes). WARN-049 must not treat it as a hardcoded value.
        rule = (
            self._HEAD
            + '    tmp_v = if(tmp_op ~= "/write$", "w", tmp_op ~= "/delete$", "d")\n'
            "| alter\n    xdm.event.description = tmp_v\n;\n"
        )
        self.assertNotIn("WARN-049", self._ids(rule))

    def _branch(self, op: str, lit: str) -> str:
        return (
            self._HEAD
            + f'    tmp_t = if(tmp_prompt {op} "{lit}", "turn", "")\n'
            "| alter\n    xdm.event.description = tmp_t\n;\n"
        )

    def test_markup_delimiter_token_not_flagged(self):
        # A literal that IS one markup delimiter token is a tag, not a
        # path, even though its closing form carries a slash: [/INST] and
        # <</SYS>> from one chat-template family, </s> from another, an
        # XML-style </system>. Both cases, because the rule that raised
        # this lowercased its text first. Red on 2.15.0 for every subtest.
        for op in ("contains", "="):
            for tok in ("[/INST]", "[/inst]", "</s>", "</system>", "<</SYS>>"):
                with self.subTest(op=op, token=tok):
                    self.assertNotIn("WARN-049", self._ids(self._branch(op, tok)))

    def test_path_inside_brackets_still_flagged(self):
        # The exemption is a literal that IS one token, not a slash
        # anywhere inside brackets. A multi-segment path wrapped in
        # brackets, a token followed by a path, a hyphenated tag and a
        # bare path all still fire.
        for lit in ("[/api/v1/keys]", "</var/log/secure>", "[/INST] /keys/",
                    "</tool-call>", "/inst"):
            with self.subTest(literal=lit):
                self.assertIn("WARN-049", self._ids(self._branch("contains", lit)))

    def test_a_run_of_tokens_is_not_exempt(self):
        # A stated limit, not a goal: the exemption is ONE token. A token
        # with a trailing space or a run of tokens still fires, because
        # exempting runs would also exempt "[/admin] [/keys]". Widening
        # this means re-measuring the estates the narrow form was
        # measured on.
        for lit in ("[/INST] ", "</s><s>[INST]", "[/INST]</s>", "[/admin] [/keys]"):
            with self.subTest(literal=lit):
                self.assertIn("WARN-049", self._ids(self._branch("contains", lit)))


class TestWarn051UnguardedProseAccount(unittest.TestCase):
    """An account captured from qualifier-bearing prose, with an unquoted
    group directly after the qualifier word and no guard, yields the
    qualifier itself on a masked line -- 'invalid' or 'Masked', neither an
    account. A quote-delimited or key= capture is bounded and safe, and a
    rule that guards the value is fine, so both stay silent. Advisory: the
    absence of a guard is inferred."""

    def _rule(self, pattern: str, guard: bool = False) -> str:
        mid = (
            '    tmp_a = if(tmp_raw != "invalid" and tmp_raw != "Masked", tmp_raw)\n'
            if guard
            else "    tmp_a = tmp_raw\n"
        )
        return (
            "[MODEL: dataset=x_raw]\n"
            "filter\n    _raw_log != null\n"
            "| alter\n"
            f'    tmp_raw = arrayindex(regextract(_raw_log, "{pattern}"), 0)\n'
            "| alter\n" + mid + "| alter\n"
            "    xdm.source.user.username = tmp_a\n;\n"
        )

    def test_unquoted_capture_after_qualifier_flagged(self):
        ids = _rule_ids_from(self._rule(r"password for (\S+)"))
        self.assertIn("WARN-051", ids)

    def test_bare_user_prefix_flagged(self):
        self.assertIn("WARN-051", _rule_ids_from(self._rule(r"user (\S+)")))

    def test_guarded_capture_is_silent(self):
        ids = _rule_ids_from(self._rule(r"password for (\S+)", guard=True))
        self.assertNotIn("WARN-051", ids)

    def test_quote_delimited_capture_is_silent(self):
        """The quotes bound the value, so a qualifier word cannot be
        captured in its place."""
        ids = _rule_ids_from(self._rule(r"User\s+'(\S+)'"))
        self.assertNotIn("WARN-051", ids)

    def test_key_anchored_capture_is_silent(self):
        ids = _rule_ids_from(self._rule(r"\buser=([^\s]+)"))
        self.assertNotIn("WARN-051", ids)

    def test_reported_once_per_capture_not_per_field(self):
        """username and upn commonly take the same temp; the root cause is
        the one missing guard, so it is reported once."""
        rule = (
            "[MODEL: dataset=x_raw]\n"
            "filter\n    _raw_log != null\n"
            "| alter\n"
            '    tmp_raw = arrayindex(regextract(_raw_log, "password for (\\S+)"), 0)\n'
            "| alter\n"
            "    xdm.source.user.username = tmp_raw,\n"
            "    xdm.source.user.upn = tmp_raw\n;\n"
        )
        vios = [v for v in lint(rule) if v["rule_id"] == "WARN-051"]
        self.assertEqual(len(vios), 1, vios)
        self.assertEqual(vios[0]["severity"], "warning")

    def test_non_syslog_structured_source_is_silent(self):
        rule = (
            "[MODEL: dataset=x_raw]\n"
            "filter\n    _raw_log != null\n"
            "| alter\n"
            '    tmp_a = json_extract_scalar(_raw_log, "$.user")\n'
            "| alter\n    xdm.source.user.username = tmp_a\n;\n"
        )
        self.assertNotIn("WARN-051", _rule_ids_from(rule))


class TestWarn052CaseQualifiedCapture(unittest.TestCase):
    """XQL folds case, so an uppercase character class does not restrict
    what a group captures. A capture reached through whitespace with no
    literal anchor and qualified only by case takes whatever token sits in
    that position, leaving the field populated with a plausible but wrong
    value. A group introduced by a literal is structurally anchored and
    stays silent."""

    def _rule(self, pattern: str) -> str:
        return (
            "[MODEL: dataset=x_raw]\n"
            "filter\n    _raw_log != null\n"
            "| alter\n"
            f'    tmp_tag = arrayindex(regextract(_raw_log, "{pattern}"), 0)\n'
            "| alter\n    xdm.event.original_event_type = tmp_tag\n;\n"
        )

    def test_positional_case_qualified_capture_flagged(self):
        ids = _rule_ids_from(self._rule(r"\s+\S+\s+([A-Z][A-Z0-9_]{3,}):"))
        self.assertIn("WARN-052", ids)

    def test_purely_positional_uppercase_capture_flagged(self):
        ids = _rule_ids_from(self._rule(r"^\S+\s+\S+\s+([A-Z]+)"))
        self.assertIn("WARN-052", ids)

    def test_sigil_anchored_capture_is_silent(self):
        """A % sigil plus the severity digit identify the token."""
        ids = _rule_ids_from(self._rule(r"%([\w\-]+) :"))
        self.assertNotIn("WARN-052", ids)

    def test_literal_word_anchored_capture_is_silent(self):
        ids = _rule_ids_from(self._rule(r"CHECK_HOST\s*\S*\s*([A-Z]+)\s*"))
        self.assertNotIn("WARN-052", ids)

    def test_label_anchored_capture_is_silent(self):
        ids = _rule_ids_from(self._rule(r"descr: ([A-Z]{2,})\s/"))
        self.assertNotIn("WARN-052", ids)

    def test_enumerated_vendor_tags_are_silent(self):
        """The alternation IS the qualifier, so no case reliance remains."""
        ids = _rule_ids_from(
            self._rule(r"\s(PFE_FW_SYSLOG_ETH_IP|DDOS_PROTOCOL_VIOLATION_SET):")
        )
        self.assertNotIn("WARN-052", ids)

    def test_severity_is_advisory(self):
        vios = [
            v
            for v in lint(self._rule(r"\s+\S+\s+([A-Z][A-Z0-9_]{3,}):"))
            if v["rule_id"] == "WARN-052"
        ]
        self.assertEqual(len(vios), 1, vios)
        self.assertEqual(vios[0]["severity"], "warning")


class TestWarn054GreedyTailComparisonKey(unittest.TestCase):
    """A capture that runs to the end of the line inherits any trailing
    whitespace the device emitted. The field stays populated, non-empty
    and non-sentinel, so only an exact comparison reveals it -- and that
    fails as an empty result set rather than an error. Scoped to fields
    that are compared, not displayed."""

    def _rule(self, pattern: str, field: str = "xdm.target.process.command_line") -> str:
        return (
            "[MODEL: dataset=x_raw]\n"
            "filter\n    _raw_log != null\n"
            "| alter\n"
            f'    tmp_v = arrayindex(regextract(_raw_log, "{pattern}"), 0)\n'
            f"| alter\n    {field} = tmp_v\n;\n"
        )

    def test_greedy_tail_into_command_line_flagged(self):
        ids = _rule_ids_from(self._rule(r":\s+\S*[#>]\s+(.+)$"))
        self.assertIn("WARN-054", ids)

    def test_star_tail_without_dollar_flagged(self):
        ids = _rule_ids_from(self._rule(r"cmd_data=(.*)"))
        self.assertIn("WARN-054", ids)

    def test_greedy_tail_into_original_event_type_flagged(self):
        ids = _rule_ids_from(
            self._rule(r"STP State \->\s*(.+)", "xdm.event.original_event_type")
        )
        self.assertIn("WARN-054", ids)

    def test_delimiter_closed_capture_is_silent(self):
        """A group closed by a quote cannot take whitespace outside it."""
        ids = _rule_ids_from(self._rule(r"command\s+'(.+)'"))
        self.assertNotIn("WARN-054", ids)

    def test_content_terminated_capture_is_silent(self):
        ids = _rule_ids_from(self._rule(r":\s+\S*[#>]\s+(.*\S)"))
        self.assertNotIn("WARN-054", ids)

    def test_displayed_field_is_silent(self):
        """A description legitimately wants the tail."""
        ids = _rule_ids_from(self._rule(r"reason=(.+)$", "xdm.event.description"))
        self.assertNotIn("WARN-054", ids)

    def test_alias_is_followed_and_reported_once(self):
        rule = (FIXTURES / "warn054_greedy_tail_comparison_key.xql").read_text()
        vios = [v for v in lint(rule) if v["rule_id"] == "WARN-054"]
        self.assertEqual(len(vios), 1, vios)
        self.assertEqual(vios[0]["severity"], "warning")
        self.assertIn("command_line", vios[0]["message"])

    def test_recommendation_carries_the_corrected_pattern(self):
        vios = [
            v for v in lint(self._rule(r":\s+\S*[#>]\s+(.+)$"))
            if v["rule_id"] == "WARN-054"
        ]
        self.assertIn(r"(.*\S)", vios[0]["recommendation"])


class TestWarn047PrependFragile(unittest.TestCase):
    """A syslog rule must extract identically whether the record arrives
    direct or behind a relay-prepended header. A ^-anchored / positional
    body capture (or an everything-after-the-header grab) breaks on the
    other form, so it is BLOCKED as ERR-030 (error severity, exit 1 --
    modelling both arrival forms in one rule is a hard requirement, not
    an advisory). The relay-aware envelope captures and token-anchored
    bodies are exempt; non-syslog rules are never examined."""

    def _syslog_head(self) -> str:
        # A rule is 'syslog' once it carries the PRI/envelope capture.
        return (
            "[MODEL: dataset=x_raw]\n"
            "filter\n    _raw_log != null\n"
            "| alter\n"
            '    tmp_pri = to_integer(to_number(arrayindex(regextract('
            '_raw_log, "^<(\\d{1,3})>"), 0))),\n'
        )

    def test_positional_body_capture_flagged(self):
        rule = (
            self._syslog_head()
            + '    tmp_m = arrayindex(regextract(_raw_log, '
            '"^%(\\w+-\\d-\\w+):"), 0)\n'
            "| alter\n"
            "    xdm.event.original_event_type = tmp_m,\n"
            "    xdm.event.log_level = if(tmp_pri != null, "
            "XDM_CONST.LOG_LEVEL_INFORMATIONAL)\n;\n"
        )
        vios = [v for v in lint(rule) if v["rule_id"] == "ERR-030"]
        self.assertEqual(len(vios), 1, vios)
        self.assertEqual(vios[0]["severity"], "error")

    def test_escaped_angle_bracket_envelope_is_exempt(self):
        """`^\\<` is the same envelope anchor as `^<` -- XQL rules commonly
        escape it -- so it must not be flagged. Before this was fixed the
        escape defeated the exemption and a correctly written envelope
        capture was reported as prepend-fragile, which now blocks."""
        rule = (
            "[MODEL: dataset=x_raw]\n"
            "filter\n    _raw_log != null\n"
            "| alter\n"
            '    tmp_pri = to_integer(arrayindex(regextract('
            '_raw_log, "^\\<(\\d{1,3})\\>"), 0))\n'
            "| alter\n"
            "    xdm.event.log_level = if(tmp_pri != null, "
            "XDM_CONST.LOG_LEVEL_INFORMATIONAL)\n;\n"
        )
        self.assertNotIn("ERR-030", _rule_ids_from(rule))

    def test_everything_after_header_grab_flagged(self):
        rule = (
            self._syslog_head()
            + '    tmp_body = arrayindex(regextract(_raw_log, '
            '"^<\\d{1,3}>[A-Za-z]{3}\\s+\\d+\\s+[\\d:]+\\s+\\S+\\s+(.*)"), 0)\n'
            "| alter\n"
            "    xdm.event.description = tmp_body,\n"
            "    xdm.event.log_level = if(tmp_pri != null, "
            "XDM_CONST.LOG_LEVEL_INFORMATIONAL)\n;\n"
        )
        self.assertIn("ERR-030", _rule_ids_from(rule))

    def test_token_anchored_body_not_flagged(self):
        rule = (
            self._syslog_head()
            + '    tmp_m = arrayindex(regextract(_raw_log, '
            '"%(\\w+-\\d-\\w+):"), 0)\n'
            "| alter\n"
            "    xdm.event.original_event_type = tmp_m,\n"
            "    xdm.event.log_level = if(tmp_pri != null, "
            "XDM_CONST.LOG_LEVEL_INFORMATIONAL)\n;\n"
        )
        self.assertNotIn("ERR-030", _rule_ids_from(rule))

    def test_relay_aware_envelope_not_flagged(self):
        rule = (
            "[MODEL: dataset=x_raw]\n"
            "filter\n    _raw_log != null\n"
            "| alter\n"
            '    tmp_host = arrayindex(regextract(_raw_log, '
            '"^.*<\\d{1,3}>[A-Za-z]{3}\\s+\\d+\\s+[\\d:]+\\s+(\\S+)\\s"), 0)\n'
            "| alter\n"
            "    xdm.observer.name = tmp_host\n;\n"
        )
        self.assertNotIn("ERR-030", _rule_ids_from(rule))

    def test_non_syslog_positional_capture_not_flagged(self):
        # A CLF web-access rule anchors the client IP on ^ but is not syslog,
        # so the prepend rule does not apply.
        rule = (
            "[MODEL: dataset=clf_raw]\n"
            "filter\n    _raw_log != null\n"
            "| alter\n"
            '    tmp_ip = arrayindex(regextract(_raw_log, '
            '"^(\\d{1,3}(?:\\.\\d{1,3}){3})"), 0)\n'
            "| alter\n"
            "    xdm.source.ipv4 = tmp_ip\n;\n"
        )
        self.assertNotIn("ERR-030", _rule_ids_from(rule))


class TestErr034UnquotedReservedRead(unittest.TestCase):
    """ERR-034: reading a raw column whose NAME is a query-language
    construct, without backticks, fails the pack install with an opaque
    101704. The escape is a backtick, so the quoted form is correct and
    must stay silent."""

    def _rule(self, body: str) -> str:
        return (
            "[MODEL: dataset=acme_demo_raw]\n"
            "filter\n    _raw_log != null\n"
            "| alter\n"
            f"    {body}\n"
            "| alter\n"
            "    xdm.event.id = tmp_x\n;\n"
        )

    def test_fixture_fires_once_at_error_severity(self):
        source = (FIXTURES / "err034_unquoted_reserved_read.xql").read_text(
            encoding="utf-8"
        )
        vios = [v for v in lint(source) if v["rule_id"] == "ERR-034"]
        self.assertEqual(len(vios), 1, [v["message"] for v in vios])
        self.assertEqual(vios[0]["severity"], "error")

    def test_reserved_set_membership_is_pinned(self):
        # This set is MIRRORED by hand into a pack-building release gate,
        # and nothing in this bundle can see that copy. The two tests below
        # iterate a hard-coded name list, so both would have passed a tenth
        # member without a word -- which is how a mirrored list drifts while
        # each side believes itself current, exactly what happened before
        # 1.9.1 when that gate's patterns were still case-sensitive. This pin
        # is what routed the 2.1.3 `config` report to both copies instead of
        # to one, so it has now earned its keep rather than merely being
        # prudent.
        self.assertEqual(
            _lint_mod._ERR034_RESERVED,
            ("tag", "view", "config", "target", "fields", "transaction",
             "table", "filter", "in"),
            "ERR-034's reserved set changed. Update this pin and the two "
            "name lists below, and OPEN AN ISSUE at "
            "https://github.com/gocortexio/skills/issues in the same "
            "change so the hand copy in the pack-building release gate "
            "that mirrors it moves too, per SKILL.md 'Called as an "
            "instrument'. Note that `out` is deliberately excluded and "
            "must not be added on symmetry with `in`.",
        )

    def test_every_reserved_name_flagged_bare(self):
        # The set is corpus-derived, not guessed. Each must fire when read
        # bare in value position.
        for name in ("tag", "view", "config", "target", "fields",
                     "transaction", "table", "filter", "in"):
            ids = _rule_ids_from(self._rule(f"tmp_x = {name}"))
            self.assertIn("ERR-034", ids, f"{name} should fire: {ids}")

    def test_backticked_read_is_the_correct_form_and_silent(self):
        # 328 shipped upstream rules read these columns backticked and never
        # bare. Flagging the escape would flag the fix.
        for name in ("tag", "view", "config", "target", "fields",
                     "transaction", "table", "filter", "in"):
            ids = _rule_ids_from(self._rule(f"tmp_x = `{name}`"))
            self.assertNotIn("ERR-034", ids, f"`{name}` must be silent: {ids}")

    def test_membership_operator_in_is_not_a_column_read(self):
        # `in` is reserved AND is the membership operator, and the reason it
        # was excluded from the set until 1.9.1 was a fear of exactly this
        # firing. It does not: the read patterns only match in VALUE
        # position, and the operator follows an identifier. Measured at 570
        # operator uses in the corpus with zero matches.
        for expr in ('tmp_x = if(evt in ("a", "b"), "y")',
                     'tmp_x = if(evt not in ("a"), "y")'):
            ids = _rule_ids_from(self._rule(expr))
            self.assertNotIn("ERR-034", ids, f"{expr} must be silent: {ids}")

    def test_the_code_registry_names_every_reserved_word(self):
        # The --list-codes docstring is a FOURTH copy of this set, and
        # SKILL.md points authors at it as the single source of truth for
        # the code list. Nothing compared it to the tuple, so it lost `in`
        # in 1.9.1 and still said seven names five releases later -- an
        # author following the documented instruction read a list one name
        # short of the check that was actually running. A copy is only
        # safe if something compares it, which is the same argument that
        # put TestReadmeCodeListMatchesTheLinter in test_doc_consistency.
        # Parse the parenthesised list rather than searching the prose. A
        # substring test over the description is worthless for the short
        # names -- `in` occurs inside "install", "naming" and "line", so
        # the check would have passed throughout the five releases the
        # list was actually wrong, which is the one case it exists for.
        entry = next(
            e for e in _lint_mod.code_table() if e["code"] == "ERR-034"
        )
        listed = re.search(r"construct \(([^)]*)\)", entry["description"])
        self.assertIsNotNone(
            listed,
            "ERR-034's --list-codes description no longer carries a "
            f"`construct (...)` name list: {entry['description']}",
        )
        self.assertEqual(
            {n.strip() for n in listed.group(1).split("/")},
            set(_lint_mod._ERR034_RESERVED),
            "ERR-034's --list-codes name list disagrees with "
            "_ERR034_RESERVED. It is what `scripts/lint_rule.py "
            "--list-codes` prints and what SKILL.md sends authors to, so "
            "a name missing here is a name the documentation denies is "
            "reserved.",
        )

    def test_config_stage_keyword_is_not_a_column_read(self):
        # `config` is reserved AND names a query STAGE, the same collision
        # `in` has with the membership operator. Every settings form must
        # stay silent; the corpus carries 12 of them in shipped MODEL
        # rules, all `config case_sensitive = true`.
        #
        # The PARENTHESISED cases are the ones that matter. They put the
        # word directly after '(' and therefore into value position, and
        # they fired before the stage lookahead was added -- a false
        # ERR-034 on valid XQL, which is the failure mode that teaches an
        # author to mute the checker.
        for stage in ("| config case_sensitive = true",
                      "| config timeframe = 24h",
                      "| config max_runtime_minutes = 5",
                      "| config case_sensitive = false, timeframe = 7d",
                      "    (config timeframe = 24h",
                      "    (config case_sensitive = false, timeframe = 7d"):
            source = (
                "[MODEL: dataset=acme_demo_raw]\n"
                "filter\n    _raw_log != null\n"
                "| alter\n    tmp_x = api_key_id\n"
                "| alter\n    xdm.event.id = tmp_x\n"
                f"{stage}\n;\n"
            )
            ids = _rule_ids_from(source)
            self.assertNotIn("ERR-034", ids, f"{stage} must be silent: {ids}")

    def test_config_read_as_a_column_still_fires(self):
        # The shape that cost five tenant uploads on a GitHub Enterprise
        # Cloud audit source: a raw column called `config`, read bare
        # inside json_extract_scalar. The stage lookahead above must not
        # have bought this silence too -- a column read is followed by
        # ',', ')' or an operator, never by an identifier and an '='.
        for expr in ('tmp_x = json_extract_scalar(config, "$.url")',
                     "tmp_x = to_number(config)",
                     "tmp_x = arrayindex(config, 0)",
                     "tmp_x = config"):
            ids = _rule_ids_from(self._rule(expr))
            self.assertIn("ERR-034", ids, f"{expr} should fire: {ids}")

    def test_out_is_an_ordinary_column_name(self):
        # `out` always arrives paired with `in` on a CEF firewall source, so
        # it is tempting to reserve it on symmetry. The corpus says no: it
        # is read BARE in value position 8 times in shipped upstream rules
        # (to_integer(out) on the sent-bytes mapping) and never backticked,
        # which is the timestamp/dst pattern rather than the target one.
        # Reserving it would call 8 rules that demonstrably install broken.
        ids = _rule_ids_from(self._rule("tmp_x = to_number(out)"))
        self.assertNotIn("ERR-034", ids, ids)

    def test_controls_not_flagged(self):
        # Words that merely LOOK like query constructs. timestamp (39 bare
        # value-position reads) and dst (146) are demonstrably ordinary
        # column names. contains, call and values are untested rather than
        # proven safe -- the corpus holds no column of those names at all
        # (1428 of contains's 1429 occurrences are the OPERATOR) -- but
        # flagging any of them would still be a false positive, so the
        # check must stay silent on all six.
        for name in ("timestamp", "call", "contains", "dst", "values",
                     "count"):
            ids = _rule_ids_from(self._rule(f"tmp_x = {name}"))
            self.assertNotIn("ERR-034", ids, f"{name} must be silent: {ids}")

    def test_longer_identifiers_not_flagged(self):
        # The word boundary must keep these out: the name is a prefix or a
        # suffix, not the whole column.
        for name in ("view_name", "preview", "etag", "header_fields",
                     "target_ip", "tagging", "configuration", "config_id"):
            ids = _rule_ids_from(self._rule(f"tmp_x = {name}"))
            self.assertNotIn("ERR-034", ids, f"{name} must be silent: {ids}")

    def test_function_call_of_the_same_name_not_flagged(self):
        ids = _rule_ids_from(self._rule('tmp_x = filter(a, "b")'))
        self.assertNotIn("ERR-034", ids, ids)

    def test_arraycreate_position_flagged_bare(self):
        # After "(" is a read position too, not just after "=".
        ids = _rule_ids_from(self._rule("tmp_x = arraycreate(tag)"))
        self.assertIn("ERR-034", ids, ids)

    def test_xdm_target_path_not_flagged(self):
        # xdm.target.* is a field path, not a column read.
        rule = (
            "[MODEL: dataset=acme_demo_raw]\n"
            "filter\n    _raw_log != null\n"
            "| alter\n    tmp_x = src_ip\n"
            "| alter\n    xdm.target.ipv4 = tmp_x\n;\n"
        )
        self.assertNotIn("ERR-034", _rule_ids_from(rule), rule)

    def test_name_inside_a_string_literal_not_flagged(self):
        ids = _rule_ids_from(
            self._rule('tmp_x = json_extract_scalar(_raw_log, "$.view")')
        )
        self.assertNotIn("ERR-034", ids, ids)

    def test_name_inside_a_line_comment_not_flagged(self):
        ids = _rule_ids_from(self._rule("tmp_x = src_ip  // reads view here"))
        self.assertNotIn("ERR-034", ids, ids)

    def test_name_inside_a_block_comment_not_flagged(self):
        # Nothing else in the linter strips block comments. Upstream rules
        # carry long block headers naming the very fields they map.
        rule = (
            "[MODEL: dataset=acme_demo_raw]\n"
            "filter\n    _raw_log != null\n"
            "/* header: this rule maps view and tag and target\n"
            "   across several lines */\n"
            "| alter\n    tmp_x = src_ip\n"
            "| alter\n    xdm.event.id = tmp_x\n;\n"
        )
        self.assertNotIn("ERR-034", _rule_ids_from(rule), rule)

    def test_block_comment_does_not_shift_line_numbers(self):
        # Blanking preserves the newlines, so the reported line must be the
        # real one even with a multi-line block comment above it.
        rule = (
            "[MODEL: dataset=acme_demo_raw]\n"
            "filter\n    _raw_log != null\n"
            "/* a\n   multi\n   line */\n"
            "| alter\n"
            "    tmp_x = view\n"
            "| alter\n    xdm.event.id = tmp_x\n;\n"
        )
        vios = [v for v in lint(rule) if v["rule_id"] == "ERR-034"]
        self.assertEqual(len(vios), 1, vios)
        self.assertEqual(vios[0]["line"], 8, vios)

    def test_slash_star_inside_a_string_does_not_hide_a_read(self):
        # Until 2.16.0 the block-comment strip was a /*...*/ regex run
        # before strings were masked, so the '/*' inside this regex
        # literal (the upstream CiscoCatalyst / HPESwitch shape) opened a
        # "comment" that ran to the '*/' in the trailing line comment, and
        # the unquoted read of `view` between them was blanked unseen.
        rule = (
            "[MODEL: dataset=acme_demo_raw]\n"
            "filter\n    _raw_log != null\n"
            "| alter\n"
            '    tmp_x = arrayindex(regextract(_raw_log, "Interface\\s([^\\/]+\\/\\d+\\/*\\d*)"), 0),\n'
            "    tmp_view = view\n"
            "| alter\n"
            "    xdm.event.id = tmp_x, // closes nothing */\n"
            "    xdm.event.operation_sub_type = tmp_view\n;\n"
        )
        vios = [v for v in lint(rule) if v["rule_id"] == "ERR-034"]
        self.assertEqual([v["line"] for v in vios], [6], vios)

    def test_slash_star_inside_a_line_comment_opens_nothing(self):
        rule = (
            "[MODEL: dataset=acme_demo_raw]\n"
            "filter\n    _raw_log != null\n"
            "| alter\n"
            "    // the old /* form is gone\n"
            "    tmp_view = view\n"
            "| alter\n"
            "    xdm.event.operation_sub_type = tmp_view /* the field */\n;\n"
        )
        vios = [v for v in lint(rule) if v["rule_id"] == "ERR-034"]
        self.assertEqual([v["line"] for v in vios], [6], vios)


class TestErr035EmptyStage(unittest.TestCase):
    """ERR-035: a stage keyword with no body, or a '|' with no stage. The
    pack-building session reported an empty `| alter` that uploaded
    without error while the rule was never applied and the platform kept
    serving the version installed before it. The check reads the text
    AFTER comments are stripped, because comments are not a body."""

    _HEAD = "[MODEL: dataset=acme_demo_raw]\nfilter\n    _raw_log != null\n"
    _EXTRACT = '| alter\n    tmp_x = arrayindex(regextract(_raw_log, "x=(\\S+)"), 0)\n'
    _ASSIGN = "| alter\n    xdm.event.id = tmp_x\n;\n"

    def _hits(self, source: str) -> list:
        return [v for v in lint(source) if v["rule_id"] == "ERR-035"]

    def _lines(self, source: str) -> list:
        return [v["line"] for v in self._hits(source)]

    # ---- fires

    def test_fixture_fires_once_at_error_severity(self):
        source = (FIXTURES / "err035_empty_stage.xql").read_text(encoding="utf-8")
        vios = self._hits(source)
        self.assertEqual(len(vios), 1, [v["message"] for v in vios])
        self.assertEqual(vios[0]["severity"], "error")
        self.assertEqual(vios[0]["line"], 24)
        self.assertIn("line 25", vios[0]["message"])
        # Nothing else fires on it, so the fixture isolates the code.
        self.assertEqual(sorted({v["rule_id"] for v in lint(source)}), ["ERR-035"])

    def test_adjacent_stage_keywords(self):
        src = self._HEAD + self._EXTRACT + "| alter\n" + self._ASSIGN
        self.assertEqual(self._lines(src), [6])

    def test_line_comments_are_not_a_body(self):
        src = (self._HEAD + self._EXTRACT + "| alter\n    // removed\n    // and nothing replaced it\n"
               + self._ASSIGN)
        self.assertEqual(self._lines(src), [6])

    def test_block_comment_is_not_a_body(self):
        src = (self._HEAD + self._EXTRACT + "| alter /* the split\n    was here */\n"
               + self._ASSIGN)
        self.assertEqual(self._lines(src), [6])

    def test_trailing_comment_on_the_stage_line_is_not_a_body(self):
        src = self._HEAD + self._EXTRACT + "| alter // nothing left\n" + self._ASSIGN
        self.assertEqual(self._lines(src), [6])

    def test_empty_stage_before_the_terminal_semicolon(self):
        for tail in ("| alter\n;\n", "| alter;\n"):
            src = self._HEAD + self._EXTRACT + "| alter\n    xdm.event.id = tmp_x\n" + tail
            with self.subTest(tail=tail):
                self.assertEqual(self._lines(src), [8])

    def test_empty_first_stage(self):
        src = ("[MODEL: dataset=acme_demo_raw]\nfilter\n" + self._EXTRACT + self._ASSIGN)
        self.assertEqual(self._lines(src), [2])

    def test_any_stage_head_counts_not_only_stage_keywords(self):
        # The report proposed _STAGE_KEYWORDS as the scope. It does not
        # list `call`, which upstream modelling rules use as a stage head
        # 474 times, so the scope is any lone word after a pipe.
        for stage in ("call", "fields", "arrayexpand", "windowcomp", "ALTER"):
            src = self._HEAD + self._EXTRACT + f"| {stage}\n" + self._ASSIGN
            with self.subTest(stage=stage):
                self.assertEqual(self._lines(src), [6])

    def test_empty_call_at_the_head_of_a_pipeline(self):
        src = "[MODEL: dataset=acme_demo_raw]\ncall\n" + self._EXTRACT + self._ASSIGN
        self.assertEqual(self._lines(src), [2])

    def test_empty_stage_before_a_stage_the_verifier_does_not_model(self):
        # verify_rule.py models only filter and alter; the linter reads
        # every stage, so the empty alter is named, not the valid fields.
        src = (self._HEAD + self._EXTRACT + "| alter\n    xdm.event.id = tmp_x\n"
               "| alter\n| fields xdm.event.id\n;\n")
        self.assertEqual(self._lines(src), [8])

    def test_pipe_with_no_stage(self):
        doubled = self._HEAD + self._EXTRACT + "| |\nalter\n    xdm.event.id = tmp_x\n;\n"
        before_end = self._HEAD + self._EXTRACT + "| alter\n    xdm.event.id = tmp_x\n|\n;\n"
        self.assertEqual(self._lines(doubled), [6])
        self.assertEqual(self._lines(before_end), [8])

    def test_second_pipeline_in_one_block(self):
        src = ("[MODEL: dataset=acme_demo_raw]\n"
               'filter _raw_log contains "A"\n| alter xdm.event.id = "a";\n'
               'filter _raw_log contains "B"\n| alter\n| alter xdm.event.id = "b";\n')
        self.assertEqual(self._lines(src), [5])

    def test_empty_stage_on_the_header_line(self):
        # Code after a bracket header belongs to the new pipeline. No
        # upstream rule writes code there, but the header line is not a
        # place to hide an empty stage.
        src = '[MODEL: dataset=acme_demo_raw] alter\n| alter xdm.event.id = "a";\n'
        self.assertEqual(self._lines(src), [1])

    def test_crlf_line_endings(self):
        src = (self._HEAD + self._EXTRACT + "| alter\n" + self._ASSIGN).replace("\n", "\r\n")
        self.assertEqual(self._lines(src), [6])

    def test_multi_block_file_reports_file_lines_in_both_places(self):
        # The finding's own line is renumbered by lint(); the SECOND line
        # the message names is not, which is why the check takes the
        # block offset (the WARN-058 precedent).
        src = ("[MODEL: dataset=one_raw]\nfilter _raw_log != null\n"
               '| alter xdm.event.id = "one";\n\n'
               "[MODEL: dataset=two_raw]\nfilter _raw_log != null\n"
               "| alter\n    // gone\n"
               '| alter xdm.event.id = "two";\n')
        vios = self._hits(src)
        self.assertEqual([v["line"] for v in vios], [7])
        self.assertEqual(vios[0].get("dataset"), "two_raw")
        self.assertIn("line 9", vios[0]["message"])

    def test_cli_exits_one(self):
        cp = subprocess.run(
            [sys.executable, str(LINT_SCRIPT), str(FIXTURES / "err035_empty_stage.xql")],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(cp.returncode, 1, cp.stderr)
        self.assertIn("ERR-035", cp.stdout)

    # ---- silent

    def test_the_normal_layout_is_silent(self):
        # The keyword on its own line with the body on the next is the
        # house layout and the commonest shape in the corpus.
        src = self._HEAD + self._EXTRACT + self._ASSIGN
        self.assertEqual(self._hits(src), [])

    def test_pipes_and_semicolons_inside_literals_and_comments_are_silent(self):
        src = (self._HEAD
               + '| alter\n    tmp_x = arrayindex(regextract(_raw_log, "a=(x|y|z)"), 0),\n'
               + '    tmp_y = "| alter | filter ;",\n'
               + "    tmp_z = `odd|name`\n"
               + "| alter\n    // | alter\n    /* | alter ; */\n"
               + "    xdm.event.id = concat(tmp_x, tmp_y, tmp_z)\n;\n")
        self.assertEqual(self._hits(src), [])

    def test_slash_star_inside_a_string_does_not_open_a_comment(self):
        # The upstream CiscoCatalyst / HPESwitch regex. A /*...*/ regex run
        # before strings are masked reads this as a comment and blanks the
        # code after it; an empty stage hidden in that range would be missed.
        src = (self._HEAD
               + '| alter\n    tmp_x = arrayindex(regextract(_raw_log, "Interface\\s([^\\/]+\\/\\d+\\/*\\d*)"), 0)\n'
               + "| alter\n"
               + "| alter\n    xdm.event.id = tmp_x // closes nothing */\n;\n")
        self.assertEqual(self._lines(src), [6])

    def test_a_line_the_backslash_readings_disagree_on_refuses_nothing(self):
        # What a backslash means inside an XQL literal is not settled:
        # shipped upstream rules need three different readings. Under the
        # default one this literal closes after "a\\" and exposes
        # "| alter |" as code, which reads as an empty stage; under another
        # it is all one literal. The check blocks, so it abstains on any
        # stage touching a line the readings disagree on.
        src = (self._HEAD
               + '| alter\n    tmp_x = arrayindex(regextract(_raw_log, "a\\\\"| alter |"), 0)\n'
               + self._ASSIGN)
        self.assertEqual(self._hits(src), [])

    def test_an_empty_stage_beside_a_doubtful_line_still_reports(self):
        # The windows-domain split is lexed differently by the readings, so
        # its own line is doubtful. The empty stage on the next line does
        # not touch it and is reported.
        src = (self._HEAD
               + '| alter\n    tmp_x = arrayindex(split(_raw_log, "\\\\"), 1)\n'
               + "| alter\n" + self._ASSIGN)
        self.assertEqual(self._lines(src), [6])

    def test_settings_and_argument_stages_are_silent(self):
        for stage in ("| config case_sensitive = false", "| limit 1",
                      "| fields xdm.event.id", "| dedup xdm.event.id"):
            src = self._HEAD + self._EXTRACT + "| alter\n    xdm.event.id = tmp_x\n" + stage + "\n;\n"
            with self.subTest(stage=stage):
                self.assertEqual(self._hits(src), [])

    def test_multi_line_function_arguments_are_silent(self):
        src = (self._HEAD + "| alter\n    tmp_x = if(\n        _raw_log ~= \"a|b\",\n"
               "        \"yes\",\n        \"no\"\n    )\n" + self._ASSIGN)
        self.assertEqual(self._hits(src), [])

    def test_leading_pipe_is_warn017_not_err035(self):
        src = "[MODEL: dataset=acme_demo_raw]\n| alter\n    xdm.event.id = \"x\"\n;\n"
        ids = _rule_ids_from(src)
        self.assertIn("WARN-017", ids)
        self.assertNotIn("ERR-035", ids)

    def test_rule_block_and_named_call_are_silent(self):
        src = ("[RULE: acme_common]\nalter\n    tmp_x = arrayindex(regextract(_raw_log, \"x=(\\S+)\"), 0);\n"
               "[MODEL: dataset=acme_demo_raw]\ncall acme_common\n| alter\n    xdm.event.id = tmp_x;\n")
        self.assertEqual(self._hits(src), [])

    def test_const_entries_are_silent(self):
        # A [CONST] section holds NAME = value entries, never a lone word.
        src = ('[CONST]\nACME_FMT = "%Y-%m-%d";\n'
               "[MODEL: dataset=acme_demo_raw]\nfilter _raw_log != null\n"
               "| alter xdm.event.id = $ACME_FMT;\n")
        self.assertEqual(self._hits(src), [])

    def test_no_fixture_or_worked_example_fires(self):
        # The permanent measurement gate, the WARN-057 pattern: every
        # fixture except the purpose-built one, and every MODEL block in
        # every reference, on every run.
        for path in sorted(FIXTURES.glob("*.xql")):
            if path.name.startswith("err035_"):
                continue
            with self.subTest(fixture=path.name):
                self.assertEqual(self._hits(path.read_text(encoding="utf-8")), [])
        swept = 0
        for md in sorted((bundle_root() / "references").rglob("*.md")):
            lines = md.read_text(encoding="utf-8").splitlines()
            i = 0
            while i < len(lines):
                if lines[i].startswith("[MODEL:"):
                    j = i
                    while j < len(lines) and lines[j].strip() != "```":
                        j += 1
                    swept += 1
                    with self.subTest(reference=md.name, line=i + 1):
                        self.assertEqual(self._hits("\n".join(lines[i:j]) + "\n"), [])
                    i = j
                i += 1
        self.assertGreaterEqual(swept, 15, "sweep found too few MODEL blocks")


class TestStripLineCommentEscapedQuote(unittest.TestCase):
    """_strip_line_comment toggled its in-string state on every quote,
    including an escaped one, so a line carrying an escaped quote left it
    believing it was still inside a string and every // after that read as
    code. Every check that strips line comments was affected."""

    def test_escaped_quote_does_not_swallow_the_comment(self):
        line = r'    tmp_x = trim("@element", "\""),  // strip the quote'
        self.assertNotIn("//", _lint_mod._strip_line_comment(line))

    def test_double_slash_inside_a_string_is_preserved(self):
        line = r'    tmp_x = concat("a//b", "c"),  // trailing comment'
        out = _lint_mod._strip_line_comment(line)
        self.assertIn("a//b", out)
        self.assertNotIn("trailing comment", out)


if __name__ == "__main__":
    unittest.main()


class TestWarn057IdentityMirror(unittest.TestCase):
    """The recommended identity mirror. The tier's whole design rests on
    NEVER reporting an absent mirror: every rule written before this tier
    existed maps user.* without one, and a check that fired on those would
    report findings on correct, complete work -- the failure mode that
    teaches authors to mute a checker. Only a mirror that is present and
    wrong is reported."""

    def _auth(self, body: str) -> str:
        return (
            "[MODEL: dataset=acme_idp_raw]\n"
            "filter _raw_log != null\n"
            "| alter\n"
            '    tmp_u = json_extract_scalar(_raw_log, "$.user"),\n'
            '    tmp_alt = json_extract_scalar(_raw_log, "$.alt")\n'
            "| alter\n"
            "    xdm.event.tags = arraycreate(XDM_CONST.EVENT_TAG_AUTHENTICATION),\n"
            f"{body}\n"
            ";\n"
        )

    def _ids(self, rule: str):
        return [v for v in lint(rule) if v["rule_id"] == "WARN-057"]

    def test_absence_is_never_reported(self):
        # The load-bearing assertion of the whole tier.
        for body in (
            "    xdm.source.user.upn = tmp_u",
            "    xdm.source.user.username = tmp_u,\n    xdm.source.user.domain = tmp_alt",
        ):
            self.assertEqual(self._ids(self._auth(body)), [], body)

    def test_matched_mirror_is_silent(self):
        rule = self._auth(
            "    xdm.source.user.upn = tmp_u,\n"
            "    xdm.source.identity.upn = tmp_u"
        )
        self.assertEqual(self._ids(rule), [])

    def test_reformatted_mirror_is_still_matched(self):
        # Whitespace and line breaks carry no meaning across a derivation,
        # so an author who wrapped one half must not be flagged.
        rule = self._auth(
            '    xdm.source.user.upn = if(tmp_u contains "@", tmp_u,'
            ' tmp_u != null, concat(tmp_u, "@localhost")),\n'
            '    xdm.source.identity.upn = if(tmp_u contains "@", tmp_u,\n'
            '        tmp_u != null, concat(tmp_u, "@localhost"))'
        )
        self.assertEqual(self._ids(rule), [])

    def test_identity_without_user_is_reported(self):
        rule = self._auth("    xdm.source.identity.upn = tmp_u")
        vios = self._ids(rule)
        self.assertEqual(len(vios), 1, vios)
        self.assertEqual(vios[0]["severity"], "warning")
        self.assertIn("never written instead of it", vios[0]["message"])

    def test_diverged_pair_is_reported_as_a_question(self):
        rule = self._auth(
            "    xdm.source.user.upn = tmp_u,\n"
            "    xdm.source.identity.upn = tmp_alt"
        )
        vios = self._ids(rule)
        self.assertEqual(len(vios), 1, vios)
        self.assertEqual(vios[0]["severity"], "warning")
        # Phrased as a question, per the WARN-038 shape: the linter cannot
        # see intent, only difference.
        self.assertIn("IF these are meant to carry", vios[0]["message"])
        self.assertIn("does NOT apply", vios[0]["message"])
        self.assertTrue(
            vios[0]["recommendation"].startswith("Decide which derivation"),
            vios[0]["recommendation"],
        )

    def test_each_side_is_independent(self):
        rule = self._auth(
            "    xdm.source.user.upn = tmp_u,\n"
            "    xdm.source.identity.upn = tmp_u,\n"
            "    xdm.target.identity.username = tmp_alt"
        )
        vios = self._ids(rule)
        self.assertEqual(len(vios), 1, vios)
        self.assertIn("xdm.target.identity.username", vios[0]["message"])

    def test_fixtures_are_advisory_only(self):
        # Warning severity, so still exit 0: the tier is recommended and
        # a defective mirror must not block a release the twin's own
        # missing-field check would let through.
        for name in (
            "warn057_identity_without_user.xql",
            "warn057_diverged_mirror.xql",
        ):
            with self.subTest(fixture=name):
                path = bundle_root() / "tests" / "fixtures" / name
                proc = subprocess.run(
                    [sys.executable, str(LINT_SCRIPT), str(path)],
                    capture_output=True, text=True,
                )
                self.assertEqual(proc.returncode, 0, proc.stdout)

    def test_silent_on_non_auth_and_complete_auth(self):
        self.assertNotIn("WARN-057", _rule_ids("clean_rule.xql"))
        self.assertEqual(
            self._ids(TestWarn042AuthMandatory._COMPLETE_AUTH), []
        )


class TestWarn057CorpusSweep(unittest.TestCase):
    """The permanent measurement gate. A check was withdrawn from this
    bundle in 2.1.4 for firing on the bundle's own prescribed idioms, and
    the lesson recorded there was that measuring once before release is
    not enough. This sweeps every fixture and every MODEL block in every
    worked example on every run."""

    def _model_blocks(self, path: Path):
        lines = path.read_text(encoding="utf-8").splitlines()
        out, i = [], 0
        while i < len(lines):
            if lines[i].startswith("[MODEL:"):
                j = i
                while j < len(lines) and lines[j].strip() != "```":
                    j += 1
                out.append("\n".join(lines[i:j]) + "\n")
                i = j
            i += 1
        return out

    def test_no_fixture_fires_except_the_purpose_built_ones(self):
        for path in sorted((bundle_root() / "tests" / "fixtures").glob("*.xql")):
            if path.name.startswith("warn057_"):
                continue
            with self.subTest(fixture=path.name):
                vios = [
                    v for v in lint(path.read_text(encoding="utf-8"))
                    if v["rule_id"] == "WARN-057"
                ]
                self.assertEqual(vios, [], f"{path.name}: {vios}")

    def test_no_worked_example_block_fires(self):
        we_dir = bundle_root() / "references" / "worked-examples"
        swept = mirrored = 0
        for md in sorted(we_dir.glob("*.md")):
            for k, block in enumerate(self._model_blocks(md)):
                swept += 1
                if ".identity." in block:
                    mirrored += 1
                with self.subTest(example=md.name, block=k):
                    vios = [
                        v for v in lint(block) if v["rule_id"] == "WARN-057"
                    ]
                    self.assertEqual(vios, [], f"{md.name} block {k}: {vios}")
        self.assertGreaterEqual(swept, 15, "sweep found too few MODEL blocks")
        # The gate must not pass vacuously: the examples really do carry
        # mirrors, so a regression in the check has something to fire on.
        self.assertGreaterEqual(
            mirrored, 5, "no mirrored blocks swept -- gate is hollow"
        )


class TestIdentityMirrorListsInSync(unittest.TestCase):
    """The mirror set is written down in four places. Three-way drift is
    what the WARN-042 mandatory-list guard exists to prevent; this is the
    same guard for the recommended tier."""

    def test_lint_profiler_and_scaffolder_agree(self):
        import importlib.util

        def _load(name, filename):
            spec = importlib.util.spec_from_file_location(
                name, bundle_root() / "scripts" / filename
            )
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod

        lr = _load("lr_sync", "lint_rule.py")
        pl = _load("pl_sync", "profile_log.py")
        sc = _load("sc_sync", "scaffold_rule.py")

        leaves = set(lr._IDENTITY_MIRROR_LEAVES)
        self.assertEqual(len(lr._IDENTITY_MIRROR_LEAVES), 6)
        self.assertEqual(
            {p.rsplit(".", 1)[1] for p in pl._AUTH_IDENTITY_MIRROR}, leaves
        )
        self.assertEqual(
            {i.rsplit(".", 1)[1] for _u, i in sc._AUTH_RECOMMENDED}, leaves
        )
        # Every scaffolder pair really is a pair: same side, same leaf.
        for user_field, ident_field in sc._AUTH_RECOMMENDED:
            self.assertEqual(
                user_field.replace(".user.", ".identity."), ident_field
            )

    def test_reference_table_names_the_same_leaves(self):
        doc = (
            bundle_root() / "references" / "authentication-mapping.md"
        ).read_text(encoding="utf-8")
        section = doc.split("## Recommended fields (the identity mirror)")[1]
        section = section.split("\n## ")[0]
        for leaf in ("upn", "identity_type", "user_type", "username",
                     "identifier", "domain"):
            self.assertIn(f"`user.{leaf}` -> `identity.{leaf}`", section)


class TestMirrorInteractionsWithExistingChecks(unittest.TestCase):
    """A mirrored pair doubles the number of user-ish assignments in a
    rule. These pin the checks that count or categorise such assignments,
    so the mirror cannot quietly double a finding or invent a new one."""

    _PROSE = """[MODEL: dataset=acme_syslog_raw]
filter _raw_log != null
| alter
    tmp_acct = arrayindex(regextract(_raw_log, "for (\\\\S+)"), 0)
| alter
    xdm.event.tags = arraycreate(XDM_CONST.EVENT_TAG_AUTHENTICATION),
    xdm.source.user.username = tmp_acct,
    xdm.source.identity.username = tmp_acct
;
"""

    def test_warn051_reports_the_unguarded_capture_once_not_twice(self):
        # WARN-051 flags a prose-captured account with no redaction guard.
        # The mirror feeds the same temp to a second field; the finding is
        # about the CAPTURE, so it must stay a single finding.
        vios = [v for v in lint(self._PROSE) if v["rule_id"] == "WARN-051"]
        self.assertLessEqual(len(vios), 1, vios)

    def test_mirror_does_not_raise_info013_over_mapping(self):
        # INFO-013 counts XDM entity FAMILIES a temp reaches. user and
        # identity are both on the same side, so a mirror adds no family
        # and must not push a rule over the threshold.
        vios = [v for v in lint(self._PROSE) if v["rule_id"] == "INFO-013"]
        self.assertEqual(vios, [], vios)

    def test_mirror_does_not_change_the_mandatory_count(self):
        # The tier is additive: WARN-042 sees the same 15 either way.
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "lr_count", bundle_root() / "scripts" / "lint_rule.py"
        )
        lr = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(lr)
        self.assertEqual(len(lr._AUTH_MANDATORY), 15)
        for path in lr._AUTH_MANDATORY:
            self.assertNotIn(".identity.", path)


class TestMirrorTwinReadIsNotADivergence(unittest.TestCase):
    """Writing `identity.<X> = user.<X>` is the intuitive way to say "the
    same value", and it is wrong in a way worth separating from a real
    divergence. Inside one alter stage Cortex evaluates every target in
    parallel, so the read returns the pre-stage value and the rule is
    rejected -- that is ERR-024's fault to report, not a value mismatch.
    Across stages the read is legitimate and the values are identical by
    construction, so nothing should fire at all."""

    def _rule(self, body: str) -> str:
        return (
            "[MODEL: dataset=acme_idp_raw]\n"
            "filter _raw_log != null\n"
            "| alter\n"
            '    tmp_u = json_extract_scalar(_raw_log, "$.u")\n'
            "| alter\n"
            "    xdm.event.tags = arraycreate(XDM_CONST.EVENT_TAG_AUTHENTICATION),\n"
            f"{body}\n;\n"
        )

    def test_same_stage_twin_read_is_err024_not_a_divergence(self):
        rule = self._rule(
            "    xdm.source.user.upn = tmp_u,\n"
            "    xdm.source.identity.upn = xdm.source.user.upn"
        )
        vios = lint(rule)
        codes = {v["rule_id"] for v in vios}
        self.assertIn("ERR-024", codes)
        self.assertNotIn(
            "WARN-057", codes,
            "a structurally broken twin read must not also be reported as a "
            "value divergence -- that sends the author hunting for a "
            "mismatch that does not exist",
        )
        err = next(v for v in vios if v["rule_id"] == "ERR-024")
        self.assertIn("sibling field", err["message"])
        self.assertIn("repeats the derivation", err["recommendation"])

    def test_later_stage_twin_read_is_clean(self):
        rule = self._rule(
            "    xdm.source.user.upn = tmp_u\n"
            "| alter\n"
            "    xdm.source.identity.upn = xdm.source.user.upn"
        )
        codes = {
            v["rule_id"] for v in lint(rule)
            if v["rule_id"] in ("ERR-024", "WARN-057")
        }
        self.assertEqual(codes, set(), "same value by construction")

    def test_err024_does_not_match_a_path_prefix(self):
        # xdm.source.user must not match inside xdm.source.user.upn.
        rule = self._rule(
            "    xdm.source.user.upn = tmp_u,\n"
            "    xdm.source.user.username = tmp_u"
        )
        codes = {v["rule_id"] for v in lint(rule)}
        self.assertNotIn("ERR-024", codes)


class TestWarn057SeverityMirrorsItsTwin(unittest.TestCase):
    """The mirror check reports at the severity the twin's own
    mandatory-set check reports at. WARN-042 names a MANDATORY
    authentication field and returns exit 0; a defect in the recommended
    mirror beside it cannot reasonably be stricter than that."""

    def test_warn057_is_warning_severity(self):
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "lr_sev", bundle_root() / "scripts" / "lint_rule.py"
        )
        lr = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(lr)
        src = (bundle_root() / "scripts" / "lint_rule.py").read_text(
            encoding="utf-8"
        )
        self.assertIn('"WARN-057",\n                        "warning",', src)

    def test_a_defective_mirror_still_exits_zero(self):
        for name in (
            "warn057_identity_without_user.xql",
            "warn057_diverged_mirror.xql",
        ):
            with self.subTest(fixture=name):
                proc = subprocess.run(
                    [sys.executable, str(LINT_SCRIPT),
                     str(bundle_root() / "tests" / "fixtures" / name)],
                    capture_output=True, text=True,
                )
                self.assertEqual(proc.returncode, 0, proc.stdout)


class TestWarn058DeadCoalesceFallback(unittest.TestCase):
    """A coalesce fallback behind an already-defaulted temp."""

    def _codes(self, src):
        return [v for v in lint(src) if v["rule_id"] == "WARN-058"]

    _HEAD = "[MODEL: dataset=acme_demo_raw]\nfilter\n    _raw_log != null\n"

    def test_defaulted_temp_makes_the_later_fallback_dead(self):
        src = self._HEAD + (
            "| alter\n    tmp_role = coalesce(role, \"\")\n"
            "| alter\n    xdm.event.description = coalesce(tmp_role, \"none\")\n;"
        )
        self.assertEqual(len(self._codes(src)), 1)

    def test_undefaulted_temp_keeps_its_fallback(self):
        # The discriminator. tmp_name has no default, so it can be null
        # and the fallback is genuinely reachable.
        src = self._HEAD + (
            "| alter\n    tmp_name = name\n"
            "| alter\n    xdm.event.description = coalesce(tmp_name, \"unknown\")\n;"
        )
        self.assertEqual(self._codes(src), [])

    def test_a_null_second_argument_is_not_a_default(self):
        # coalesce(x, null) leaves the temp nullable, so nothing downstream
        # is unreachable.
        src = self._HEAD + (
            "| alter\n    tmp_role = coalesce(role, null)\n"
            "| alter\n    xdm.event.description = coalesce(tmp_role, \"none\")\n;"
        )
        self.assertEqual(self._codes(src), [])

    def test_a_column_second_argument_is_not_a_default(self):
        # coalesce(a, b) can still yield null when both are null.
        src = self._HEAD + (
            "| alter\n    tmp_role = coalesce(role, other_role)\n"
            "| alter\n    xdm.event.description = coalesce(tmp_role, \"none\")\n;"
        )
        self.assertEqual(self._codes(src), [])

    def test_reassignment_from_a_bare_column_makes_it_live_again(self):
        src = self._HEAD + (
            "| alter\n    tmp_role = coalesce(role, \"\")\n"
            "| alter\n    tmp_role = other_role\n"
            "| alter\n    xdm.event.description = coalesce(tmp_role, \"none\")\n;"
        )
        self.assertEqual(self._codes(src), [])

    def test_an_equality_comparison_is_not_a_reassignment(self):
        # XQL spells assignment and equality the same way. Reading
        # `if(tmp_role = "", ...)` as a re-assignment clears the recorded
        # default and silently drops every finding after it -- which is
        # exactly what happened on the first cut of this check.
        src = self._HEAD + (
            "| alter\n    tmp_role = coalesce(role, \"\")\n"
            "| alter\n    xdm.target.resource.sub_type = if(tmp_role = \"\", null, tmp_role),\n"
            "    xdm.event.description = coalesce(tmp_role, \"none\")\n;"
        )
        self.assertEqual(len(self._codes(src)), 1)

    def test_a_column_fallback_is_reported_as_a_lost_value(self):
        src = self._HEAD + (
            "| alter\n    tmp_type = type,\n    tmp_type_name = coalesce(typeName, \"\")\n"
            "| alter\n    xdm.event.description = coalesce(tmp_type_name, tmp_type)\n;"
        )
        found = self._codes(src)
        self.assertEqual(len(found), 1)
        self.assertIn("discards a real value", found[0]["message"])

    def test_each_model_block_is_scoped_separately(self):
        # The same temp name is routinely defined in several blocks. A
        # whole-file scan keeps one definition per name and drops the
        # sites in every other block; both of these must be reported.
        blk = (
            "[MODEL: dataset=acme_{n}_raw]\nfilter\n    _raw_log != null\n"
            "| alter\n    tmp_role = coalesce(role, \"\")\n"
            "| alter\n    xdm.event.description = coalesce(tmp_role, \"none\")\n;\n"
        )
        src = blk.format(n="one") + blk.format(n="two")
        found = self._codes(src)
        self.assertEqual(len(found), 2, found)
        self.assertNotEqual(found[0]["line"], found[1]["line"])

    def test_the_named_default_line_is_absolute_not_block_relative(self):
        # The message names a SECOND line, which no renumbering reaches.
        blk = (
            "[MODEL: dataset=acme_{n}_raw]\nfilter\n    _raw_log != null\n"
            "| alter\n    tmp_role = coalesce(role, \"\")\n"
            "| alter\n    xdm.event.description = coalesce(tmp_role, \"none\")\n;\n"
        )
        src = blk.format(n="one") + blk.format(n="two")
        second = self._codes(src)[1]
        # Second block starts at line 9, so its default sits on line 13
        # and its dead fallback on line 15 -- both file-absolute.
        self.assertEqual(second["line"], 15)
        self.assertIn("line 13", second["message"], second["message"])


class TestWarn059ClosedListOnOptionalAuthFields(unittest.TestCase):
    """WARN-059: a string literal outside the closed list this bundle
    documents for an OPTIONAL authentication field, judged only in a
    statement that models an authentication event. Every value written
    here is invented."""

    _AUTH = (
        "[MODEL: dataset=acme_badge_raw]\n"
        "filter\n    _raw_log != null\n"
        "| alter\n    tmp_m = json_extract_scalar(_raw_log, \"$.m\")\n"
        "| alter\n"
        "    xdm.event.tags = arraycreate(XDM_CONST.EVENT_TAG_AUTHENTICATION),\n"
        "    {field} = {value}\n;\n"
    )
    _SUB = "xdm.event.operation_sub_type"
    _DEV = "xdm.source.host.device_category"

    def _w(self, src):
        return [v for v in lint(src) if v["rule_id"] == "WARN-059"]

    def _auth(self, field, value):
        return self._AUTH.replace("{field}", field).replace("{value}", value)

    def test_the_fixture_raises_one_per_field_and_nothing_for_the_other_statement(self):
        src = (FIXTURES / "warn059_auth_closed_vocabulary.xql").read_text(encoding="utf-8")
        found = self._w(src)
        self.assertEqual([v["line"] for v in found], [23, 27], found)
        self.assertIn('"keycard", "retina_scan"', found[0]["message"])
        self.assertNotIn('"password"', found[0]["message"].split("authentication event:")[0])
        self.assertIn('"Workstation"', found[1]["message"])
        self.assertTrue(all(v["severity"] == "warning" for v in found))
        # The second statement writes "interactive_shell" on a command
        # record in the same block; a block-wide judgement would flag it.
        self.assertFalse(any("interactive_shell" in v["message"] for v in found))

    def test_advisory_exit_code_stays_zero(self):
        cp = subprocess.run(
            [sys.executable, str(LINT_SCRIPT),
             str(FIXTURES / "warn059_auth_closed_vocabulary.xql")],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(cp.returncode, 0, cp.stderr)
        self.assertIn("WARN-059", cp.stdout)

    def test_every_member_is_accepted(self):
        for field, members in _lint_mod._AUTH_OPTIONAL_VOCAB.items():
            for m in members:
                with self.subTest(field=field, member=m):
                    self.assertEqual(self._w(self._auth(field, f'"{m}"')), [])

    def test_a_literal_outside_the_list_is_flagged(self):
        for field, value in ((self._SUB, '"keycard"'), (self._DEV, '"Workstation"')):
            with self.subTest(field=field):
                found = self._w(self._auth(field, value))
                self.assertEqual(len(found), 1, found)
                self.assertIn(field, found[0]["message"])

    def test_an_empty_string_pad_is_not_a_member(self):
        # Both fields are optional: a record with no value leaves them
        # null rather than padding them.
        for field in (self._SUB, self._DEV):
            with self.subTest(field=field):
                self.assertEqual(len(self._w(self._auth(field, '""'))), 1)

    def test_if_values_are_judged_and_predicate_literals_are_not(self):
        found = self._w(self._auth(
            self._SUB,
            'if(tmp_m = "keycard", "password", tmp_m = "pin", "retina_scan")'))
        self.assertEqual(len(found), 1, found)
        self.assertIn('"retina_scan"', found[0]["message"])
        self.assertNotIn('"keycard"', found[0]["message"])

    def test_coalesce_and_a_nested_if_are_read(self):
        found = self._w(self._auth(
            self._SUB,
            'coalesce(if(tmp_m = "a", "hardware_token", "smart_ring"), "password")'))
        self.assertEqual(len(found), 1, found)
        self.assertIn('"smart_ring"', found[0]["message"])

    def test_a_passthrough_default_does_not_hide_the_literal_branches(self):
        found = self._w(self._auth(self._SUB, 'if(tmp_m = "1", "retina_scan", tmp_m)'))
        self.assertEqual(len(found), 1, found)

    def test_a_column_or_a_built_value_is_not_judged(self):
        for value in ("tmp_m", 'if(tmp_m = "", null, tmp_m)',
                      'concat("retina", "_scan")', 'lowercase("Workstation")'):
            for field in (self._SUB, self._DEV):
                with self.subTest(field=field, value=value):
                    self.assertEqual(self._w(self._auth(field, value)), [])

    def test_spelling_is_compared_exactly(self):
        found = self._w(self._auth(self._DEV, '"computer"'))
        self.assertEqual(len(found), 1, found)
        self.assertIn('"computer" differs from the member "Computer" only in letter case',
                      found[0]["message"])

    def test_outside_an_authentication_statement_nothing_is_judged(self):
        src = (
            "[MODEL: dataset=acme_shell_raw]\n"
            "filter\n    _raw_log != null\n"
            "| alter\n"
            "    xdm.event.operation = XDM_CONST.OPERATION_TYPE_EXECUTION,\n"
            '    xdm.event.operation_sub_type = "interactive_shell",\n'
            '    xdm.source.host.device_category = "Workstation"\n;\n'
        )
        self.assertEqual(self._w(src), [])

    def test_the_broad_classifier_counts_as_an_authentication_statement(self):
        # The marker is WARN-042's, including an auth literal in an
        # event-classification field rather than an explicit XDM marker.
        src = (
            "[MODEL: dataset=acme_badge_raw]\n"
            "filter\n    _raw_log != null\n"
            "| alter\n"
            '    xdm.event.original_event_type = "badge.login",\n'
            '    xdm.event.operation_sub_type = "retina_scan"\n;\n'
        )
        self.assertEqual(len(self._w(src)), 1)

    def test_the_target_host_has_no_stated_list_and_is_not_judged(self):
        src = self._auth("xdm.target.host.device_category", '"Workstation"')
        self.assertEqual(self._w(src), [])

    def test_the_last_assignment_before_the_next_statement_is_judged(self):
        # The assignment window runs past a ';' into the next statement's
        # first line; the value must be cut at the ';' or it is never read.
        src = (
            "[MODEL: dataset=acme_badge_raw]\n"
            "filter\n    _raw_log != null\n"
            "| alter\n"
            "    xdm.event.tags = arraycreate(XDM_CONST.EVENT_TAG_AUTHENTICATION),\n"
            '    xdm.source.host.device_category = if(tmp_m = "k", "Workstation", null);\n'
            "\n"
            "filter\n    _raw_log = null\n"
            "| alter\n"
            '    xdm.event.original_event_type = "GOCORTEX_UNMODELLED";\n'
        )
        found = self._w(src)
        self.assertEqual(len(found), 1, found)
        self.assertEqual(found[0]["line"], 6)

    def test_the_lists_match_the_reference(self):
        # The linter's sets are a SECOND COPY of the lists on the
        # authentication page; the operation_sub_type list is stated twice
        # there, in the optional table and in the access-channel note.
        page = (bundle_root() / "references" / "authentication-mapping.md").read_text(
            encoding="utf-8")

        def members(segment):
            return tuple(t.strip('"') for t in re.findall(r"`([^`]+)`", segment))

        # The method list ends in a bare `null`, which the page reads as the
        # field left null; the linter's set holds only the string members,
        # so the page's `null` is set aside before comparing.
        def strings(found):
            return tuple(m for m in found if m != "null")

        for field, expected in _lint_mod._AUTH_OPTIONAL_VOCAB.items():
            row = next(ln for ln in page.splitlines() if ln.startswith(f"| `{field}` |"))
            segment = row.split("CLOSED list:", 1)[1].split(". ", 1)[0]
            with self.subTest(field=field, where="optional table"):
                self.assertEqual(strings(members(segment)), expected)
        sub_row = next(ln for ln in page.splitlines() if ln.startswith(f"| `{self._SUB}` |"))
        self.assertIn("`null`", sub_row.split("CLOSED list:", 1)[1].split(". ", 1)[0])
        self.assertIn('not the string `"null"`', sub_row)
        note = page.split("Its vocabulary on an authentication event is the closed", 1)[1]
        with self.subTest(where="access-channel note"):
            self.assertEqual(strings(members(note.split(";", 1)[0])),
                             _lint_mod._AUTH_OPTIONAL_VOCAB[self._SUB])

    def test_the_string_null_is_not_a_null(self):
        # The documented `null` is the field left null. The four-character
        # string is a value, so it is reported, and the message says why;
        # a bare null and a chain with no default branch are not.
        self.assertNotIn("null", _lint_mod._AUTH_OPTIONAL_VOCAB[self._SUB])
        for field in (self._SUB, self._DEV):
            for value in ('"null"', '"NULL"', 'if(tmp_m = "x", "password", "null")'):
                with self.subTest(field=field, value=value):
                    found = self._w(self._auth(field, value.replace("password", "Mobile")
                                               if field == self._DEV else value))
                    self.assertEqual(len(found), 1, found)
                    self.assertIn('The string "null" is not a null', found[0]["message"])
            for value in ("null", 'if(tmp_m = "x", "password")', 'if(tmp_m = "x", "password", null)'):
                with self.subTest(field=field, value=value):
                    value = value.replace("password", "Mobile") if field == self._DEV else value
                    self.assertEqual(self._w(self._auth(field, value)), [])

    def test_a_statement_classifying_several_record_kinds_is_judged_as_a_whole(self):
        # The limit the page, the README and the finding state. One
        # statement classifies command and login records through if()
        # chains keyed on the same conditions, the per-record shape the
        # bundle prescribes. The command branch writes the command
        # record's own labels, which the list does not govern, and they
        # are still reported: the marker makes the statement an
        # authentication statement, and the branches are not followed.
        src = (
            "[MODEL: dataset=acme_aaa_raw]\n"
            "alter\n"
            '    tmp_cmd = json_extract_scalar(_raw_log, "$.cmd"),\n'
            '    tmp_login = json_extract_scalar(_raw_log, "$.login")\n'
            "| alter\n"
            "    xdm.event.type = if(\n"
            '        tmp_cmd != null, "process",\n'
            '        tmp_login != null, "authentication",\n'
            '        "GOCORTEX_UNMODELLED"),\n'
            "    xdm.event.tags = if(\n"
            "        tmp_cmd != null, null,\n"
            "        tmp_login != null, arraycreate(XDM_CONST.EVENT_TAG_AUTHENTICATION),\n"
            "        null),\n"
            "    xdm.event.operation_sub_type = if(\n"
            '        tmp_cmd != null, "command_accounting",\n'
            '        tmp_login != null, "password"),\n'
            '    xdm.source.host.device_category = if(tmp_cmd != null, "Router", "Computer");\n'
        )
        found = self._w(src)
        self.assertEqual([v["line"] for v in found], [14, 17], found)
        self.assertIn('"command_accounting"', found[0]["message"])
        self.assertIn('"Router"', found[1]["message"])
        for v in found:
            self.assertIn("carries an authentication marker", v["message"])
            self.assertIn("is judged as a whole", v["message"])
            self.assertIn("it can be left alone", v["message"])

    def test_the_whole_statement_limit_is_stated_where_the_check_is_described(self):
        page = (bundle_root() / "references" / "authentication-mapping.md").read_text(
            encoding="utf-8")
        section = page.split("### Closed lists on optional fields", 1)[1].split("\n## ", 1)[0]
        readme = (bundle_root() / "README.md").read_text(encoding="utf-8")
        docstring = _lint_mod.__doc__
        for where, text in (("page", section), ("README", readme), ("docstring", docstring)):
            with self.subTest(where=where):
                flat = " ".join(text.split())
                self.assertIn("judged as a whole", flat)
                self.assertIn("left alone", flat)
                self.assertIn('"null"', flat)

    def test_a_bisect_that_never_restored_stitching_is_not_read_as_proof(self):
        # The session corrected both fields on a dataset that stayed
        # unstitched throughout for a reason not identified: every step
        # failed the same way, so the test cannot say whether these values
        # affect stitching. Neither the page nor the changelog may read it
        # as showing they do not.
        page = " ".join((bundle_root() / "references" / "authentication-mapping.md")
                        .read_text(encoding="utf-8").split())
        log = " ".join((bundle_root() / "CHANGELOG.md").read_text(encoding="utf-8").split())
        self.assertNotIn("Nothing shows that a value outside either list keeps", page)
        self.assertIn("cannot show whether a value outside either list affects stitching", page)
        self.assertNotIn("WARN-059 is not a stitching fix", log)
        self.assertIn("WARN-059 is not shown to be a stitching fix", log)

    def test_registered_where_codes_are_registered(self):
        self.assertIn("WARN-059", {e["code"] for e in _lint_mod.code_table()})


def test_the_event_tag_enum_matches_the_reference():
    """WARN-045's member set is a SECOND COPY of the list in references/xdm-const.md, and the two
    have already disagreed once.

    At 2.8.0 the reference documented a seventh member, EVENT_TAG_VIRTUALIZATION, and the linter's
    set stayed at six -- so following the reference earned a warning while ignoring it ran clean.
    A consuming session reported that, and 2.10.0 closed it by adding the member to the linter.
    That was the wrong copy to change: the constant does not exist on the platform, so a rule
    naming it does not compile, and 2.11.0 removed it from both. The marker is a bare string,
    registered in references/house-conventions.md.

    This is the ERR-034 precedent applied to a second mirrored set. A copy is only safe while
    something refuses drift -- but note what this test alone cannot tell you: it proves the two
    copies AGREE, never that they are right. Both were wrong together for one release.
    """
    import lint_rule
    ref = (bundle_root() / "references" / "xdm-const.md").read_text(encoding="utf-8")
    # Take the fence that IS a member list -- every non-empty line a bare
    # XDM_CONST.EVENT_TAG_* entry -- not merely the first fence after the anchor.
    # "First fence" was defeated: a usage example placed between the anchor sentence and
    # the real list becomes what gets compared, the real list goes unconstrained, and a
    # seventh member can be added to both the reference and nothing else. That decoy
    # needs no bad faith -- it is what an author adds when asked to show the merged form.
    section = ref.split("`EVENT_TAG` is a CLOSED", 1)[1]
    fences = section.split("```")[1::2]
    lists = [
        f for f in fences
        if f.strip() and all(
            re.fullmatch(r"XDM_CONST\.EVENT_TAG_[A-Z0-9_]+", ln.strip())
            for ln in f.strip().splitlines()
        )
    ]
    assert len(lists) == 1, (
        f"expected exactly one member-list fence after the anchor, found {len(lists)}. "
        "Two would mean the reference states the enum twice, which is the drift this "
        "test exists to refuse."
    )
    documented = set(re.findall(r"XDM_CONST\.(EVENT_TAG_[A-Z0-9_]+)", lists[0]))
    assert documented, "parsed no EVENT_TAG members from the reference; this test would be vacuous"
    assert lint_rule._VALID_EVENT_TAGS == documented, (
        f"the linter accepts {sorted(lint_rule._VALID_EVENT_TAGS)} and the reference documents "
        f"{sorted(documented)}. One of them is wrong, and the reference is authoritative."
    )

def test_no_page_prescribes_an_event_tag_outside_the_six():
    """No page, script or template may SHOW an author writing an XDM_CONST.EVENT_TAG_* member
    that does not exist. Assigning one fails the pack install with an opaque 101704 (ERR-031).

    This replaces a narrower check that scanned reference CODE FENCES for one literal spelling,
    EVENT_TAG_VIRTUALIZATION. An adversarial pass defeated that check six ways while the suite
    stayed green, and every defeat is closed here:

      - SKILL.md, the always-loaded card, was not scanned at all. The only thing standing between
        it and a prescribed constant was 24 words of accidental SKILL.md word-ceiling headroom.
      - scripts/scaffold_rule.py, the rule GENERATOR, was not scanned -- only profile_log.py was.
        What it emits becomes a shipped rule rather than an example.
      - assets/*.xql, the MAPPED-header skeleton every emitted rule inherits, was not scanned.
      - A 4-space INDENTED block is not a fence, so it was invisible.
      - A 4-backtick or nested fence flips the naive parity toggle and hides what it wraps, while
        leaving the file balanced so nothing downstream notices.
      - EVENT_TAG_VIRTUALISATION -- the British spelling this repo's own dialect invites -- is a
        different literal, so a grep for one spelling missed it. Mirrored into both copies of the
        enum it also passed the drift test, because that test only proves the copies AGREE.

    So the check is on the PRESCRIBING FORM rather than on a spelling or a fence: a line that
    carries an EVENT_TAG token AND an assignment or arraycreate() is showing an author what to
    write. Prose stays free to name any member in order to refuse it, which several pages must do,
    and no page warns anyone off anything by putting it in an assignment.

    The six members come from lint_rule so this is not a fourth copy of the list. lint_rule.py is
    excluded because the token belongs in its ERR-031 registry and its absence from
    _VALID_EVENT_TAGS is already pinned by test_the_event_tag_enum_matches_the_reference.
    CHANGELOG.md and assets/field_impact.json are excluded because both are historical records of
    the releases that made this mistake; rewriting them would falsify the record.
    """
    import lint_rule
    root = bundle_root()

    # PINNED HERE, not read from the bundle. Deriving the valid set from
    # _VALID_EVENT_TAGS made this check moveable by the same edit it was meant to refuse:
    # an adversarial pass added EVENT_TAG_VIRTUALISATION -- the British spelling this
    # repo's dialect invites -- to the reference, the linter AND a prescribing page, and
    # every check stayed green, because the drift test only proves the two copies AGREE
    # and this one asked the moved copy what was valid.
    #
    # These six are a PLATFORM fact, not a bundle preference, so a test is the right place
    # to anchor them. The known failure mode of a hard-coded copy is silent drift, so this
    # copy is not merely a list: it is asserted against both other copies below, which
    # makes three-way disagreement impossible to add quietly. Changing it means the
    # platform changed, and that takes a tenant install, not an edit.
    valid = {
        "EVENT_TAG_AUTHENTICATION",
        "EVENT_TAG_NETWORK",
        "EVENT_TAG_CLOUD",
        "EVENT_TAG_SAAS",
        "EVENT_TAG_ONPREM",
        "EVENT_TAG_VPN",
    }
    assert lint_rule._VALID_EVENT_TAGS == valid, (
        "the linter's EVENT_TAG set has moved away from the six members pinned here: "
        f"{sorted(lint_rule._VALID_EVENT_TAGS)}. A member is only added on evidence that a "
        "tenant install ACCEPTS it (see references/house-conventions.md), never because the "
        "reference or a mapping page started prescribing it."
    )

    targets = [root / "SKILL.md"]
    targets += sorted((root / "references").rglob("*.md"))
    targets += [f for f in sorted((root / "scripts").glob("*.py")) if f.name != "lint_rule.py"]
    targets += sorted((root / "assets").glob("*.xql"))
    readme = root / "README.md"
    if readme.exists():
        targets.append(readme)
    assert len(targets) > 20, f"target list suspiciously small ({len(targets)}); the scan would be vacuous"

    offenders = []
    for f in targets:
        for i, line in enumerate(f.read_text(encoding="utf-8").splitlines(), 1):
            if "EVENT_TAG" not in line:
                continue
            if "arraycreate(" not in line and "xdm.event.tags" not in line:
                continue  # prose naming a member, not showing one being written
            for tok in re.findall(r"EVENT_TAG_[A-Z0-9_]+", line):
                if tok not in valid:
                    offenders.append(f"{f.relative_to(root)}:{i}: {tok} in {line.strip()[:90]}")
    assert not offenders, (
        "these show an author assigning an XDM_CONST.EVENT_TAG member that does not exist "
        "(ERR-031, fails the pack install). The virtualization marker is the bare string "
        '"VIRTUALIZATION":\n  ' + "\n  ".join(offenders)
    )


def test_the_register_entry_for_the_bare_string_tag_is_present():
    """The house-conventions register entry is what stops the next author tidying the bare string
    into the enum, and until now nothing read it.

    Deleting all 75 lines of it left the suite green: three tests NAME the file in their
    docstrings and test_doc_consistency.py's allowlist cites it as the justification for
    permitting the token bundle-wide -- four claims that the register exists and zero assertions
    that open it. That is the defect shape this project keeps finding: a claim about a control is
    not a control.

    Pins the load-bearing content, not the prose: the four-part structure, the tenant bisect, the
    upstream citation that sources the spelling, and the retirement condition.
    """
    text = (bundle_root() / "references" / "house-conventions.md").read_text(encoding="utf-8")
    assert '### "VIRTUALIZATION" as a bare-string event tag' in text, (
        "the register entry for the bare-string tag is gone; it is the only thing telling the "
        "next author not to tidy the string into the enum"
    )
    entry = text.split('### "VIRTUALIZATION" as a bare-string event tag', 1)[1].split("\n### ", 1)[0]
    for part in ("WHAT WE REQUIRE", "WHAT THE SCHEMA SAYS", "WHY WE DIVERGE", "WHAT WOULD RETIRE IT"):
        assert part in entry, f"the entry has lost its {part} section"
    for claim, why in (
        ("bisect", "the tenant measurement is what makes this more than an opinion"),
        ("VMware", "the upstream citation is where the spelling comes from"),
        ("ERR-031", "the entry must state the enforcement that actually blocks"),
        ("101704", "the install symptom is what an author actually sees"),
    ):
        assert claim in entry, f"the entry no longer names {claim}: {why}"


def test_every_register_entry_carries_its_four_parts():
    """The register's own contract, stated in its preamble: an entry states what we require, what
    the schema alone says, why we diverge, and what evidence would retire it. Nothing checked it,
    so an entry could be added or trimmed into an unaccountable instruction."""
    text = (bundle_root() / "references" / "house-conventions.md").read_text(encoding="utf-8")
    entries = text.split("\n### ")[1:]
    assert len(entries) >= 4, f"parsed {len(entries)} register entries; the check would be vacuous"
    for e in entries:
        title = e.split("\n", 1)[0]
        for part in ("WHAT WE REQUIRE", "WHAT THE SCHEMA SAYS", "WHY WE DIVERGE", "WHAT WOULD RETIRE IT"):
            assert part in e, f"register entry {title!r} is missing {part}"


def test_the_warn045_message_is_derived_from_the_set():
    """The message used to list the members by hand and went on naming six after the enum opened
    to seven. A message that restates a list is a third copy of it."""
    src = LINT_SCRIPT.read_text(encoding="utf-8")
    body = src.split("def _check_warn045", 1)[1].split("\ndef ", 1)[0]
    assert "_VALID_EVENT_TAGS" in body, "WARN-045 must build its advice from the set"
    for member in ("EVENT_TAG_CLOUD", "EVENT_TAG_SAAS", "EVENT_TAG_ONPREM"):
        assert member not in body, f"{member} is retyped in WARN-045 rather than derived"


# --- 2.17.2: a value ends at its statement's ';' -----------------------------------------
#
# The assignment window kept a ';' that shares a line with the statement's last assignment, so
# `xdm.source.user.upn = "";` was not the literal `""` and every value check missed the last
# field of every statement written that way. The suite's own pad tests put the ';' on a line of
# its own, which is why it went unseen. The window could also run on into the next statement.

_LAST_HEAD = (
    '[MODEL: dataset = "vend_auth_raw"]\n'
    "alter\n"
    '    xdm.event.type = "authentication",\n'
    '    xdm.observer.vendor = "vend",\n'
    '    xdm.observer.product = "prod",\n'
    "    xdm.event.outcome = XDM_CONST.OUTCOME_SUCCESS,\n"
    "    xdm.target.ipv4 = dst,\n"
)


def _value_findings(source: str, code: str, needle: str) -> list:
    return [v for v in lint(source)
            if v["rule_id"] == code and needle in v["message"]]


def test_a_value_check_reads_the_statements_last_assignment():
    cases = [
        ('    xdm.auth.service = "sshd",\n    xdm.source.user.upn = "";\n',
         "WARN-042", "xdm.source.user.upn is assigned a static literal"),
        ('    xdm.auth.service = "sshd",\n    xdm.source.user.upn = upn,\n'
         '    xdm.source.ipv4 = "";\n',
         "WARN-042", "xdm.source.ipv4"),
        ('    xdm.auth.service = "sshd",\n    xdm.source.user.upn = user_name;\n',
         "WARN-042", "bare identifier 'user_name'"),
        ('    xdm.auth.service = "sshd",\n    xdm.source.user.upn = upn,\n'
         '    xdm.target.resource.name = "";\n',
         "WARN-055", ""),
    ]
    for tail, code, needle in cases:
        last = _value_findings(_LAST_HEAD + tail, code, needle)
        # The same assignment on a line of its own before the ';' was always read.
        split = _value_findings(_LAST_HEAD + tail.rstrip("\n").rstrip(";") + "\n;\n", code, needle)
        assert len(last) == 1 and len(split) == 1, (tail, last, split)


def test_a_value_does_not_run_on_into_the_next_statement():
    """OktaOAG_1_3, upstream: `xdm.event.description = description;` followed by a filter reading
    `_raw_log` drew WARN-039, the whole payload in the description, from the NEXT statement."""
    rule = (
        '[MODEL: dataset = "okta_oag_raw"]\n'
        "alter description = arrayindex(regextract(_raw_log, \"x(.*)\"), 0)\n"
        "| alter xdm.event.operation = event,\n"
        "xdm.event.description = description;\n"
        "\n"
        'filter (_raw_log contains "GET")\n'
        '| alter url = arrayindex(regextract(_raw_log, "y(.*)"), 0);\n'
    )
    assert not [v for v in lint(rule) if v["rule_id"] == "WARN-039"], lint(rule)


_TAGGED_AUTH = (
    "[MODEL: dataset = acme_raw]\nalter\n"
    "    xdm.event.tags = arraycreate(XDM_CONST.EVENT_TAG_AUTHENTICATION),\n"
    "    xdm.source.user.upn = upn,\n"
)


def test_the_cut_is_at_the_first_semicolon_outside_a_literal():
    """Three wrong fixes passed the first tests: cutting at the LAST ';', cutting without masking
    literals and comments, and cutting only on the value's first line. Each case below fails one
    of them, and the fourth pins a raw-literal enum field in last position."""
    cases = [
        # A ';' inside a literal is not the statement's.
        (_TAGGED_AUTH + '    xdm.auth.service = if(p = "a;b", "SSH", "Telnet");\n',
         "WARN-042", 'assigned "SSH", "Telnet"', 1),
        # A value spanning lines ends at the ';' on its last line.
        (_TAGGED_AUTH + '    xdm.auth.service = if(p = "22",\n        "SSH", "Telnet");\n',
         "WARN-042", 'assigned "SSH", "Telnet"', 1),
        (_TAGGED_AUTH + '    xdm.source.user.identity_type = "user";\n',
         "WARN-042", "identity_type is assigned a raw literal", 1),
        # The FIRST ';' ends the value: cutting at the last reads a later statement's _raw_log.
        ("[MODEL: dataset = acme_raw]\n[RULE: a]\nalter\n    xdm.event.description = d;\n"
         "[RULE: b]\nfilter x = 1;\n[RULE: c]\nalter tmp = _raw_log;\n",
         "WARN-039", "", 0),
    ]
    for source, code, needle, want in cases:
        got = [v for v in lint(source) if v["rule_id"] == code and needle in v["message"]]
        assert len(got) == want, (source, got)


def test_a_last_position_pad_no_longer_misleads_the_pairing_checks():
    """The trailing ';' also hid a last-position pad from WARN-038's exemption, and made WARN-057
    read one column as two derivations."""
    pad = ('[MODEL: dataset = acme_raw]\nalter\n    xdm.observer.name = obs,\n'
           '    xdm.source.host.hostname = h,\n    xdm.source.ipv4 = "";\n')
    mirror = ('[MODEL: dataset = acme_raw]\nalter\n    xdm.source.user.username = tmp_u,\n'
              '    xdm.source.identity.username = tmp_u;\n')
    assert not [v for v in lint(pad) if v["rule_id"] == "WARN-038"], lint(pad)
    assert not [v for v in lint(mirror) if v["rule_id"] == "WARN-057"], lint(mirror)


class TestErr013EveryConditionDepthZero(unittest.TestCase):
    """ERR-013 reads every condition of an if(), and each condition's and /
    or operands at paren depth zero (2.18.0). Reported by the
    pack-building session, 2026-10-31: the regex it replaced could not
    cross a comma or a ')' in an operand and was anchored on `if(`, so the
    first three cases below linted clean."""

    _HEAD = ("[MODEL: dataset=acme_demo_raw]\nfilter _raw_log != null\n"
             "| alter\n    xdm.event.id = ")

    def _lines(self, expr: str) -> list:
        return [v["line"] for v in lint(self._HEAD + expr + ";\n")
                if v["rule_id"] == "ERR-013"]

    def test_function_call_operands_and_later_branches_fire(self):
        for expr in (
            'if(arrayindex(x, 0) = null and y = null, "a", "b")',
            'if(lowercase(x) = null and y = null, "a", "b")',
            "if(c = 1, x, a = null and b = null, y, z)",
            "if(c = 1, x, a = null and b = 1 and lowercase(d) = null, y, z)",
        ):
            with self.subTest(expr=expr):
                self.assertEqual(self._lines(expr), [4])

    def test_null_tests_inside_a_group_are_not_counted(self):
        # Narrowed in the 2.18.0 review: L20 asked for function-call
        # operands and later branches, not a reach into parenthesised
        # groups, `not (...)` included, which the old regex never had and
        # which would rest on the same unrecorded premise.
        for expr in (
            "if((a = null) and (b = null), y, z)",
            "if(not (a = null or b = null), y, z)",
            'if((a not in ("x") or a = null) and (b not in ("x") or b = null), y, z)',
        ):
            with self.subTest(expr=expr):
                self.assertEqual(self._lines(expr), [])

    def test_a_null_test_under_a_bare_not_still_counts(self):
        # `not a = null` ends in `= null`, so it is a null test as written,
        # as it was under 2.17.4; only a parenthesised `not (...)` is not
        # looked into.
        for expr in ("if(not a = null and b = null, y, z)",
                     "if(a = null and not b = null, y, z)"):
            with self.subTest(expr=expr):
                self.assertEqual(self._lines(expr), [4])

    def test_the_message_does_not_assert_the_refusal(self):
        v = [v for v in lint(self._HEAD + "if(a = null and b = null, y, z);\n")
             if v["rule_id"] == "ERR-013"][0]
        self.assertEqual(v["severity"], "error")
        self.assertIn("not established", v["message"])
        self.assertNotIn("is rejected by the Cortex parser", v["message"])

    def test_the_finding_names_the_line_of_the_condition(self):
        expr = ('if(c = 1, x,\n        arrayindex(split(q, ","), 0) = null\n'
                "        and b = null, y, z)")
        self.assertEqual(self._lines(expr), [5])

    def test_one_null_test_per_condition_is_not_flagged(self):
        # if() with one null test per branch was seen to work.
        for expr in (
            "if(a = null, x, b = null, y, z)",
            "if(tmp_a != null, if(tmp_b != null, subtract(tmp_b, tmp_a), null), null)",
            'if(a = null and b = "x", y, z)',
            'if(a = "p = null and q = null", y, z)',
            "if(a = 1, x, b = null and c = null)",
        ):
            with self.subTest(expr=expr):
                self.assertEqual(self._lines(expr), [])

    def test_a_url_in_a_block_comment_does_not_hide_a_later_guard(self):
        # A '//' inside a block comment must not cut the line it sits on:
        # 2.17.4 stripped `// ...` per line first, so a guard written after
        # the comment on the SAME line was lost. That case fails on 2.17.4;
        # the two-line case is kept as a guard.
        same_line = ("[MODEL: dataset=acme_demo_raw]\nfilter _raw_log != null\n| alter\n"
                     "    xdm.event.id = /* http://a.example/ */ if(a = null and b = null, y, z);\n")
        self.assertEqual(
            [v["line"] for v in lint(same_line) if v["rule_id"] == "ERR-013"], [4])
        src = ("[MODEL: dataset=acme_demo_raw]\n/* see\n   (https://example.com/x) */\n"
               "filter _raw_log != null\n| alter\n"
               "    xdm.event.id = if(a = null and b = null, y, z);\n")
        self.assertEqual([v["line"] for v in lint(src) if v["rule_id"] == "ERR-013"], [6])


class TestErr036ContainsDollar(unittest.TestCase):
    """ERR-036 (2.18.0): `contains "$"`, a bare one-character dollar
    literal as the right operand of contains. Reported by the
    pack-building session, 2026-11-08 (K60): two packs' modelling rules
    raised "unable to resolve operator CONTAINS ... right operator must be
    string", and replacing the test with `~= "\\$$"` stopped it."""

    _HEAD = ("[MODEL: dataset=acme_demo_raw]\nfilter _raw_log != null\n"
             "| alter\n    xdm.source.user.user_type = ")

    def _ids(self, expr: str) -> list:
        return [(v["rule_id"], v["severity"]) for v in lint(self._HEAD + expr + ";\n")
                if v["rule_id"] == "ERR-036"]

    def test_the_bare_literal_is_an_error(self):
        for expr in ('if(u contains "$", XDM_CONST.USER_TYPE_MACHINE_ACCOUNT, null)',
                     "if(u contains '$', XDM_CONST.USER_TYPE_MACHINE_ACCOUNT, null)",
                     'if(u CONTAINS  "$", XDM_CONST.USER_TYPE_MACHINE_ACCOUNT, null)'):
            with self.subTest(expr=expr):
                self.assertEqual(self._ids(expr), [("ERR-036", "error")])

    def test_the_regex_form_and_longer_literals_are_not_linted(self):
        for expr in ('if(u ~= "\\$$", XDM_CONST.USER_TYPE_MACHINE_ACCOUNT, null)',
                     'if(u contains "$@", XDM_CONST.USER_TYPE_MACHINE_ACCOUNT, null)',
                     'if(u contains "@", XDM_CONST.USER_TYPE_MACHINE_ACCOUNT, null)',
                     'if(u = "contains \\"$\\"", XDM_CONST.USER_TYPE_MACHINE_ACCOUNT, null)',
                     'if(u ~= "\\$$", XDM_CONST.USER_TYPE_MACHINE_ACCOUNT, null) // contains "$"'):
            with self.subTest(expr=expr):
                self.assertEqual(self._ids(expr), [])

    def test_only_a_model_rule_is_judged(self):
        # The evidence is for modelling rules; ad hoc queries accept it.
        for src in ('[INGEST:vendor="a", product="b", target_dataset="a_b_raw", no_hit=keep]\n'
                    'alter x = if(u contains "$", "a", null);\n',
                    'dataset = x\n| filter u contains "$"\n'):
            with self.subTest(src=src):
                self.assertEqual([v for v in lint(src) if v["rule_id"] == "ERR-036"], [])

    def test_no_reference_page_teaches_the_bare_literal(self):
        # The bundle taught the failing form at fourteen sites, all inside
        # code blocks, until 2.18.0. Prose may still NAME it, and a code
        # block may show it under a `// WRONG` comment.
        hits = []
        for page in sorted((bundle_root() / "references").rglob("*.md")):
            in_code = wrong = False
            for n, line in enumerate(page.read_text(encoding="utf-8").splitlines(), 1):
                if line.lstrip().startswith("```"):
                    in_code = not in_code
                    wrong = False
                    continue
                if "// WRONG" in line:
                    wrong = True
                elif "// RIGHT" in line:
                    wrong = False
                if in_code and not wrong and _lint_mod._ERR036_RE.search(line):
                    hits.append(f"{page.name}:{n}")
        self.assertEqual(hits, [], "a reference page teaches `contains \"$\"`")


class TestWarn060EmptyItem(unittest.TestCase):
    """WARN-060 (2.18.1, T1, 2026-11-11 note): an empty item between two
    top-level commas. A stray `,,` mid-alter linted exit 0 with no code.
    Shipped at WARNING because the platform's refusal of it is REASONED,
    not observed -- the ERR-013 lesson."""

    _HEAD = "[MODEL: dataset=acme_demo_raw]\nfilter _raw_log != null\n| alter\n"

    def _hits(self, src: str) -> list:
        return [(v["line"], v["severity"]) for v in lint(src)
                if v["rule_id"] == "WARN-060"]

    def test_the_fixture_warns_and_exits_zero(self):
        src = (FIXTURES / "warn060_empty_item.xql").read_text(encoding="utf-8")
        self.assertEqual(self._hits(src), [(15, "warning")])
        cp = subprocess.run(
            [sys.executable, str(LINT_SCRIPT), str(FIXTURES / "warn060_empty_item.xql")],
            capture_output=True, text=True, check=False)
        self.assertEqual(cp.returncode, 0, cp.stdout)

    def test_the_premise_is_stated_as_reasoned(self):
        desc = next(e["description"] for e in _lint_mod.code_table()
                    if e["code"] == "WARN-060")
        self.assertIn("REASONED, not observed", desc)
        self.assertIn("ERR-013", desc)
        msg = next(v["message"] for v in lint(self._HEAD + "    a = 1,, b = 2\n;\n")
                   if v["rule_id"] == "WARN-060")
        self.assertIn("REASONED, not observed", msg)

    def test_empty_items_are_named_on_the_closing_comma(self):
        cases = [
            ("    a = 1,, b = 2\n;\n", [(4, "warning")]),
            ("    a = 1, ,\n    b = 2\n;\n", [(4, "warning")]),
            ("    a = 1,\n    // removed\n    ,\n    b = 2\n;\n", [(6, "warning")]),
            ("    a = 1,\n    /* removed */,\n    b = 2\n;\n", [(5, "warning")]),
            ("    a = 1,,, b = 2\n;\n", [(4, "warning"), (4, "warning")]),
        ]
        for body, want in cases:
            with self.subTest(body=body):
                self.assertEqual(self._hits(self._HEAD + body), want)

    def test_any_stage_is_judged(self):
        src = self._HEAD + "    a = 1\n| fields a,, b\n;\n"
        self.assertEqual(self._hits(src), [(5, "warning")])

    def test_commas_inside_literals_comments_and_calls_are_silent(self):
        for body in ('    a = "x,,y", b = 2\n;\n',
                     "    a = 'x,,y', b = 2\n;\n",
                     "    a = `x,,y`, b = 2\n;\n",
                     "    a = 1, // x,,y\n    b = 2\n;\n",
                     "    a = 1, /* x,,y */ b = 2\n;\n",
                     "    a = coalesce(x,, y), b = 2\n;\n",
                     "    a = arraycreate(x,, y)\n;\n",
                     "    a = 1,\n    b = 2\n;\n"):
            with self.subTest(body=body):
                self.assertEqual(self._hits(self._HEAD + body), [])

    def test_a_comma_after_the_keyword_or_before_the_next_pipe(self):
        # 2.18.1 review (F11, F16): neither reached ERR-010 or WARN-060.
        self.assertEqual(self._hits(self._HEAD + "    a = 1,\n    b = 2,\n| alter\n    c = a\n;\n"),
                         [(5, "warning")])
        self.assertEqual(self._hits(self._HEAD + "    , a = 1,\n    b = 2\n| alter\n    c = a\n;\n"),
                         [(4, "warning")])
        self.assertEqual(self._hits("[MODEL: dataset=a_raw]\nfilter _raw_log != null\n| alter , a = 1\n;\n"),
                         [(3, "warning")])
        # A string holding ',|' is not a comma before a pipe.
        self.assertEqual(self._hits(self._HEAD + '    a = "x,|y"\n| alter\n    c = a\n;\n'), [])

    def test_a_comma_after_a_first_stage_with_no_pipe(self):
        # 2.18.1 re-review (F11): a block's first stage has no '|' before
        # its keyword, and the pipe-only form never saw its leading comma.
        for src, want in [
            ("[MODEL: dataset=a_raw]\nalter\n    , xdm.observer.vendor = \"Acme\",\n"
             "    xdm.observer.product = \"Demo\"\n;\n", [(3, "warning")]),
            ("[MODEL: dataset=a_raw]\nalter,\n    xdm.observer.vendor = \"Acme\"\n;\n",
             [(2, "warning")]),
            ("[MODEL: dataset=a_raw] alter , tmp_a = 1\n| alter\n    xdm.observer.name = tmp_a\n;\n",
             [(1, "warning")]),
            ("alter\n    , xdm.observer.vendor = \"Acme\"\n;\n", [(2, "warning")]),
            ("[MODEL: dataset=a_raw]\nalter\n    xdm.observer.vendor = \"Acme\"\n;\n", []),
            # A list line that ends on a comma is not a keyword.
            ("[MODEL: dataset=a_raw]\nalter\n    a = 1\n| fields\n    a,\n    b\n;\n", []),
        ]:
            with self.subTest(src=src):
                self.assertEqual(self._hits(src), want)

    def test_a_trailing_comma_is_err010_not_this(self):
        src = self._HEAD + "    a = 1,\n;\n"
        ids = [v["rule_id"] for v in lint(src)]
        self.assertIn("ERR-010", ids)
        self.assertNotIn("WARN-060", ids)

    def test_the_model_header_is_not_judged(self):
        self.assertEqual(self._hits(
            "[MODEL: dataset=a_raw,, model=b]\nfilter _raw_log != null\n"
            "| alter\n    a = 1\n;\n"), [])

    def test_a_lexically_doubtful_stretch_abstains(self):
        # The three backslash readings disagree on this literal, so a ',,'
        # beside it may be inside it; the linter abstains, as ERR-035 does.
        src = self._HEAD + '    a = regextract(_raw_log, "a\\\\",, "b")\n;\n'
        self.assertEqual(self._hits(src), [])

    def test_agrees_with_the_verifier_on_alter_stages(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "verify_rule", bundle_root() / "scripts" / "verify_rule.py")
        vmod = importlib.util.module_from_spec(spec)
        assert spec.loader is not None
        spec.loader.exec_module(vmod)
        vectors = [
            "    a = 1,, b = 2\n;\n",
            "    a = 1,\n    // removed\n    ,\n    b = 2\n;\n",
            "    a = 1,\n    /* removed */,\n    b = 2\n;\n",
            '    a = "x,,y", b = 2\n;\n',
            "    a = 1, // x,,y\n    b = 2\n;\n",
            "    a = 1,\n    b = 2\n| alter\n    c = a,,\n    d = b\n;\n",
            "    a = 1,\n    b = 2,\n| alter\n    c = a\n;\n",
            "    , a = 1,\n    b = 2\n| alter\n    c = a\n;\n",
            "    a = 1,\n    b = 2\n;\n",
        ]
        first_stage = [
            "[MODEL: dataset=a_raw]\nalter\n    , a = 1,\n    b = 2\n;\n",
            "[MODEL: dataset=a_raw]\nalter,\n    a = 1\n;\n",
            "[MODEL: dataset=a_raw]\nalter\n    a = 1\n;\n",
        ]
        fired = 0
        for src in [self._HEAD + body for body in vectors] + first_stage:
            with self.subTest(src=src):
                lines = [ln for ln, _sev in self._hits(src)]
                self.assertEqual(lines, vmod.empty_item_findings(src))
                fired += bool(lines)
        self.assertGreaterEqual(fired, 6)
        self.assertGreaterEqual(len(vectors) + len(first_stage) - fired, 3)

    def test_no_other_fixture_or_reference_model_block_fires(self):
        for path in sorted(FIXTURES.glob("*.xql")):
            if path.name.startswith("warn060_"):
                continue
            with self.subTest(fixture=path.name):
                self.assertEqual(self._hits(path.read_text(encoding="utf-8")), [])
        for md in sorted((bundle_root() / "references").rglob("*.md")):
            with self.subTest(reference=md.name):
                for block in re.findall(r"```[^\n]*\n(.*?)```",
                                        md.read_text(encoding="utf-8"), re.S):
                    if "[MODEL:" in block:
                        self.assertEqual(self._hits(block), [])


class TestWarn061TimestampClassWithoutZ(unittest.TestCase):
    """WARN-061 (2.18.1, T3, 2026-11-11 note): a regex literal whose ISO
    8601 timestamp class after `\\d{2}T` admits no Z. RFC 5424 allows a
    timestamp stamped in UTC with a trailing Z, and the class
    references/syslog-envelope.md taught stopped before it, so every
    capture keyed past the timestamp came back null."""

    _HEAD = ("[MODEL: dataset=acme_demo_raw]\nfilter _raw_log != null\n"
             "| alter\n    tmp_h = arrayindex(regextract(_raw_log, \"")
    _TAIL = "\"), 0)\n| alter\n    xdm.observer.name = tmp_h\n;\n"

    def _hits(self, pattern: str) -> list:
        return [(v["line"], v["severity"]) for v in lint(self._HEAD + pattern + self._TAIL)
                if v["rule_id"] == "WARN-061"]

    def test_the_fixture_warns_and_exits_zero(self):
        ids = _rule_ids("warn061_timestamp_without_z.xql")
        self.assertIn("WARN-061", ids)
        cp = subprocess.run(
            [sys.executable, str(LINT_SCRIPT),
             str(FIXTURES / "warn061_timestamp_without_z.xql")],
            capture_output=True, text=True, check=False)
        self.assertEqual(cp.returncode, 0, cp.stdout)

    def test_the_old_reference_class_warns(self):
        for pattern in (r"<\d{1,3}>\d\s+\d{4}-\d{2}-\d{2}T[\d:.+\-]+\s+(\S+)",
                        r"\d{4}-\d{2}-\d{2}T[\d:.]+\s+(\S+)",
                        r"\d\dT[0-9:.]*\s(\S+)",
                        r"[0-9]{2}T[\d:]{8}\s(\S+)"):
            with self.subTest(pattern=pattern):
                self.assertEqual(self._hits(pattern), [(4, "warning")])

    def test_the_corrected_form_and_other_z_admitting_forms_pass(self):
        for pattern in (r"\d{2}T[\d:.]+\S*\s+(\S+)",
                        r"\d{2}T[\d:]+.*?\s(\S+)",
                        r"\d{2}T[\d:.]+[^\s]*\s+(\S+)",
                        r"\d{2}T[\d:.]+(\S*)\s+(\S+)",
                        r"\d{4}-\d{2}-\d{2}T[\d:.]+",
                        r"(\d{4}-\d{2}-\d{2}T[\d:.+\-]+)",
                        r"<\d{1,3}>\d\s+\d{4}-\d{2}-\d{2}T[\d:.+\-]+Z?\s+(\S+)",
                        r"\d{2}T[\d:.+\-]+Z\s+(\S+)",
                        r"\d{2}T[\d:.+\-Z]+\s+(\S+)",
                        r"\d{2}T[\S]+\s+(\S+)",
                        r"\d{2}T[^\s]+\s+(\S+)",
                        r"\d{2}T\S+\s+(\S+)",
                        r"\d{2}T[\d:.]+(?:Z|[+\-]\d{2}:\d{2})\s+(\S+)",
                        r"\d{2}T[\d:.]+[Z+\-]\S*\s+(\S+)",
                        r"<(\d{1,3})>\d\s+\d{4}-\d{2}-\d{2}T"):
            with self.subTest(pattern=pattern):
                self.assertEqual(self._hits(pattern), [])

    def test_a_following_class_that_refuses_z_warns(self):
        # 2.18.1 review (F18): the token after the class is judged as the
        # class is, so a negated class that excludes Z is caught.
        self.assertEqual(self._hits(r"\d{2}T[\d:.+\-]+[^Z]\s"), [(4, "warning")])

    def test_a_comment_is_not_judged(self):
        src = (self._HEAD + r"\S+" + self._TAIL).replace(
            ";\n", '// was "\\d{2}T[\\d:.+\\-]+\\s+"\n;\n')
        self.assertEqual([v for v in lint(src) if v["rule_id"] == "WARN-061"], [])

    def test_the_bundle_teaches_no_such_class(self):
        # The sweep T3 asked for, made permanent: every page, walkthrough,
        # asset and script string in the bundle, with no literal exempt.
        # CHANGELOG.md records the old class as history and tests/ holds it
        # on purpose.
        root = bundle_root()
        paths = ([root / "SKILL.md", root / "README.md"]
                 + sorted((root / "references").rglob("*.md"))
                 + sorted((root / "assets").iterdir())
                 + sorted((root / "scripts").glob("*.py")))
        hits = []
        for path in paths:
            text = path.read_text(encoding="utf-8")
            for n, line in enumerate(text.splitlines(), 1):
                if _lint_mod.timestamp_class_without_z(line):
                    hits.append(f"{path.name}:{n}")
        self.assertEqual(hits, [])

    def test_the_page_stage0_lints_clean_with_no_exemption(self):
        # The T3 fix is in the page's own text, so its Stage 0 block lints
        # with no WARN-061 and no error, and the linter carries no literal
        # it declines to judge.
        page = (bundle_root() / "references" / "syslog-envelope.md").read_text(encoding="utf-8")
        block = next(b for b in re.findall(r"```[^\n]*\n(.*?)```", page, re.S)
                     if b.startswith("filter") and "tmp_syslog_host_raw" in b)
        src = ("[MODEL: dataset=acme_demo_raw]\n" + block
               + "| alter\n    tmp_pri_facility = to_integer(divide(tmp_pri, 8))\n"
               "| alter\n    tmp_pri_severity = to_integer(subtract(tmp_pri, "
               "multiply(tmp_pri_facility, 8)))\n"
               "| alter\n    xdm.observer.name = tmp_syslog_host,\n"
               "    xdm.alert.severity = to_string(tmp_pri_severity),\n"
               "    xdm.event.log_level = if(tmp_pri_severity <= 3, "
               "XDM_CONST.LOG_LEVEL_ERROR, XDM_CONST.LOG_LEVEL_INFORMATIONAL)\n;\n")
        found = lint(src)
        self.assertEqual([v for v in found if v["rule_id"] == "WARN-061"], [])
        self.assertEqual([v["rule_id"] for v in found if v["severity"] == "error"], [])
        # Without the fix the same block is reported, so the check is live.
        fixed = r"[\d:.+\-]+Z?\s+(\S+)"
        self.assertIn(fixed, block)
        old = src.replace(fixed, r"[\d:.+\-]+\s+(\S+)", 1)
        self.assertEqual(len([v for v in lint(old) if v["rule_id"] == "WARN-061"]), 1)
        source = (bundle_root() / "scripts" / "lint_rule.py").read_text(encoding="utf-8")
        self.assertNotIn("_STAGE0_", source)

    def test_groups_at_the_t_and_sibling_alternatives(self):
        # 2.18.1 third review (F14).
        for pattern in (r"\d{4}-\d{2}-\d{2}T([\d:.+\-]+)\s+(\S+)",
                        r"(\d{4}-\d{2}-\d{2})T([\d:.+\-]+)\s+(\S+)",
                        r"(\d{4}-\d{2}-\d{2})T[\d:.+\-]+\s+(\S+)",
                        r"\d{2}T(?:[\d:.+\-]+)\s+(\S+)"):
            with self.subTest(pattern=pattern):
                self.assertEqual(self._hits(pattern), [(4, "warning")])
        for pattern in (r"(?:\d{2}T[\d:.+\-]+|\d{2}T[\d:.+\-]+Z)\s+(\S+)",
                        r"(?:\d{2}T[\d:.+\-]+Z|\d{2}T[\d:.+\-]+)\s+(\S+)"):
            with self.subTest(pattern=pattern):
                self.assertEqual(self._hits(pattern), [])
        # A sibling that cannot take the Z does not excuse the class.
        self.assertEqual(self._hits(r"(?:-|\d{4}-\d{2}-\d{2}T[\d:.+\-]+)\s+(\S+)"), [(4, "warning")])

    def test_a_sibling_counts_only_if_it_can_match_a_z_stamped_timestamp(self):
        # 2.18.1 fourth review (F14): a month-name sibling's class holds the
        # letter Z, and that alone switched the check off for the RFC 5424 |
        # RFC 3164 alternation, which loses the host on a UTC record.
        # Split review (F1): an unanchored search let a sibling that matches
        # a digit or word run excuse the class by matching "1 x", "24Z h1" or
        # "Z h1" rather than the timestamp. The sibling's own match must now
        # begin where the class's alternative can and run through the Z.
        # Split re-review (F2): fixed start offsets let a sibling begin
        # inside the date, so `[\w:]+`, `[A-Za-z0-9:]+`, `[^\s-]+` and
        # `\d+T\S+` still excused it; the start is now derived from the
        # pattern.
        for sibling in (r"[A-Za-z]{3}\s+\d+\s+[\d:]+", r"[A-Z]{3}\s+\d+\s+[\d:]+",
                        r"\w+\s+\d+\s+[\d:]+", r"\d+", r"\w+", r"[A-Za-z]+",
                        r"[\w:]+", r"[A-Za-z0-9:]+", r"[^\s-]+", r"\d+T\S+"):
            for pattern in (r"^<\d{1,3}>\d?\s*(?:\d{4}-\d{2}-\d{2}T[\d:.+\-]+|" + sibling + r")\s+(\S+)",
                            r"^<\d{1,3}>\d?\s*(?:" + sibling + r"|\d{4}-\d{2}-\d{2}T[\d:.+\-]+)\s+(\S+)"):
                with self.subTest(pattern=pattern):
                    self.assertEqual(self._hits(pattern), [(4, "warning")])
        # A sibling that does match the Z-stamped timestamp still excuses it,
        # inside a nested group too.
        self.assertEqual(self._hits(
            r"<\d{1,3}>\d\s+((?:\d{4}-\d{2}-\d{2}T[\d:.+\-]+|\d{4}-\d{2}-\d{2}T[\d:.+\-]+Z))\s+(\S+)"), [])

    def test_a_sibling_begins_where_the_alternative_holding_the_class_begins(self):
        # Split re-review (F2): where a sibling may begin is derived from the
        # pattern, the text before the class's group and the alternative's own
        # text up to the T. An alternative that opens after the T, or on the
        # whitespace before the date, is stood in for there, and each of these
        # reads the host on a Z, a Z with milliseconds and an offset record.
        for pattern in (
                r"<\d{1,3}>\d\s+\d{4}-\d{2}-\d{2}T(?:[\d:.+\-]+|\d{2}:\d{2}:\d{2}(?:\.\d+)?Z)\s+(\S+)",
                r"<\d{1,3}>\d\s+\d{4}-\d{2}-\d{2}T(?P<t>[\d:.+\-]+|[\d:.]+Z)\s+(\S+)",
                r"<\d{1,3}>\d(?:\s+\d{4}-\d{2}-\d{2}T[\d:.+\-]+|\s+\S+)\s+(\S+)"):
            with self.subTest(pattern=pattern):
                self.assertEqual(self._hits(pattern), [])
                for record in ("<13>1 2026-06-18T07:12:09Z originhost a - - - m",
                               "<13>1 2026-06-18T07:12:09.512Z originhost a - - - m",
                               "<13>1 2026-06-18T07:12:09+02:00 originhost a - - - m"):
                    self.assertEqual(re.search(pattern, record).group(
                        re.compile(pattern).groups), "originhost")

    def test_a_sibling_that_takes_the_whole_timestamp_still_excuses(self):
        for sibling in (r"\S+", r"\d{4}-\d{2}-\d{2}T\S+", r"[\d:.+\-TZ]+"):
            for pattern in (r"<\d{1,3}>\d\s+(?:\d{4}-\d{2}-\d{2}T[\d:.+\-]+|" + sibling + r")\s+(\S+)",
                            r"<\d{1,3}>\d\s+(?:" + sibling + r"|\d{4}-\d{2}-\d{2}T[\d:.+\-]+)\s+(\S+)"):
                with self.subTest(pattern=pattern):
                    self.assertEqual(self._hits(pattern), [])

    def test_other_spellings_of_the_day_and_the_t(self):
        # Split review (F12): the anchor read only `\d{2}T`, `\d\dT` and
        # `[0-9]{2}T`. regextract folds case, so a lower-case t is the T.
        for pattern in (r"\d{1,2}T[\d:.+\-]+\s+(\S+)", r"\d+T[\d:.+\-]+\s+(\S+)",
                        r"[0-9][0-9]T[\d:.+\-]+\s+(\S+)", r"\d{2}t[\d:.+\-]+\s+(\S+)",
                        r"\d{2}[Tt][\d:.+\-]+\s+(\S+)", r"\d{2}T(?:[\d:.+\-])+\s+(\S+)",
                        r"\d{4}-\d{2}-\d{2}t(?:[\d:.+\-])+\s+(\S+)",
                        # Split re-review (F6): a class or a group holding the
                        # T, and whitespace after it.
                        r"\d{2}[T ][\d:.+\-]+\s+(\S+)", r"\d{2}T\s*[\d:.+\-]+\s+(\S+)",
                        r"\d{2}[T][\d:.+\-]+\s+(\S+)", r"\d{2}(?:T)[\d:.+\-]+\s+(\S+)",
                        r"\d{2}[Tt ][\d:.+\-]+\s+(\S+)", r"\d{2}(T)[\d:.+\-]+\s+(\S+)"):
            with self.subTest(pattern=pattern):
                self.assertEqual(self._hits(pattern), [(4, "warning")])
        for pattern in (r"\d{1,2}T[\d:.+\-]+Z?\s+(\S+)", r"\d{2}t[\d:.+\-]+z?\s+(\S+)",
                        r"\d{2}[Tt][\d:.+\-]+Z?\s+(\S+)", r"\d{2}T(?:[\d:.+\-])+Z?\s+(\S+)",
                        r"\d{2}[T ][\d:.+\-]+Z?\s+(\S+)", r"\d{2}T\s*[\d:.+\-]+Z?\s+(\S+)",
                        r"\d{2}(?:T)[\d:.+\-]+Z?\s+(\S+)"):
            with self.subTest(pattern=pattern):
                self.assertEqual(self._hits(pattern), [])

    # Every WARN-061 probe shape the reviews gathered (the final check's 34,
    # its scoped-flag shapes, and the last verification's batches), with the
    # verdict this release gives. That is 2.18.1's sibling and T logic as
    # first reviewed, plus the scoped-flag opener (final check, F5), so the
    # suite fails if the heuristic moves in EITHER direction. A note names
    # the known-limit family a shape belongs to (see the WARN-061 code list
    # at the top of scripts/lint_rule.py): "FN" warns on nothing that loses
    # the host on a Z-stamped record, "FP" warns on a pattern that reads it.
    # "unjudged" shapes had no single-host reading to judge them by. Each
    # shape was read through verify_rule on invented Z, Z with milliseconds,
    # z, t...z and offset records.
    _PINNED = (
        (r"<\d{1,3}>\d\s+\d{4}-\d{2}-\d{2}T[\d:.+\-]+Z?\s+(\S+)", "silent", ""),  # w061_probe:L1
        (r"\d{2}T[\d:.+\-zZ]+\s+(\S+)", "silent", ""),  # w061_probe:L2
        (r"\d{2}T[\d:.+\-]+[zZ]?\s+(\S+)", "silent", ""),  # w061_probe:L3
        (r"\d{2}T[\d:.]+(?:Z|[+\-]\d{2}:\d{2})?\s+(\S+)", "silent", ""),  # w061_probe:L4
        (r"\d{2}[Tt ][\d:.+\-]+\S*\s+(\S+)", "silent", ""),  # w061_probe:L5
        (r"^<\d+>1 (?P<ts>\d{4}-\d{2}-\d{2}T[\d:.+\-]+)(?:Z)?\s(?P<h>\S+)", "silent", "unjudged"),  # w061_probe:L6
        (r"<\d+>\d\s+(?:\d{4}-\d{2}-\d{2}T[\d:.+\-]+|.+?)\s+(\S+)", "silent", ""),  # w061_probe:L7
        (r"<\d+>\d\s+(?:\S+Z|\d{4}-\d{2}-\d{2}T[\d:.+\-]+)\s+(\S+)", "silent", ""),  # w061_probe:L8
        (r"<\d+>\d\s+(?:(?:\d{4}-\d{2}-\d{2})T(?:[\d:.+\-]+)|\S+)\s+(\S+)", "silent", ""),  # w061_probe:L9
        (r"ts=(?:\d{4}-\d{2}-\d{2}T[\d:.+\-]+|\S+)\s+(\S+)", "silent", ""),  # w061_probe:L10
        (r"(?:ts=\d{4}-\d{2}-\d{2}T[\d:.+\-]+|ts=\S+)\s+(\S+)", "warn", "FP sibling with the same prefix"),  # w061_probe:L11
        (r"\d{2}[T ][\d:.+\-]+Z?\s+(\S+)", "silent", ""),  # w061_probe:L12
        (r"\d{2}T\s?[\d:.+\-]+Z?\s+(\S+)", "silent", ""),  # w061_probe:L13
        (r"\d{2}T(?:[\d:.+\-]+|[\d:.]+[zZ])\s+(\S+)", "silent", ""),  # w061_probe:L14
        (r"\d\dT[\d:.+-]+\s(\S+)", "warn", ""),  # w061_probe:Z1
        (r"\d{2}[tT][0-9:.+\-]+\s+(\S+)", "warn", ""),  # w061_probe:Z2
        (r"\d{2}(?:T)\s?[\d:.+\-]+\s+(\S+)", "warn", ""),  # w061_probe:Z3
        (r"\d{2}T(?P<time>[\d:.]+)(?P<off>[+\-]\d{2}:\d{2})\s+(\S+)", "warn", "unjudged"),  # w061_probe:Z4
        (r"\d{2}T[\d:.+\-]{8,}\s+(\S+)", "warn", ""),  # w061_probe:Z5
        (r"\d+T[\d:]+(?:\.\d+)?[+\-]\d{2}:?\d{2}\s(\S+)", "warn", ""),  # w061_probe:Z6
        (r"<\d+>\d\s+(?:\d{4}-\d{2}-\d{2}T[\d:.+\-]+|[\d:]+)\s+(\S+)", "warn", ""),  # w061_probe:Z7
        (r"\d{2}T[\d:.+\-]+ (\S+)", "warn", ""),  # w061_probe:Z8
        (r"\d{2}T ?[\d:.+\-]+\s+(\S+)", "warn", ""),  # w061_probe:Z9
        (r"^<\d+>1 (?:(?P<ts>\d{4}-\d{2}-\d{2}T[\d:.+\-]+)|(?P<nil>-))\s+(\S+)", "warn", "unjudged"),  # w061_probe:Z10
        (r"<\d{1,3}>\d\s+(?:\d{4}-\d{2}-\d{2}T[\d:.+\-]+|\d{2}:\d{2}:\d{2}Z)\s+(\S+)", "warn", ""),  # w061_probe:Z11
        (r"<\d+>\d\s+(?:\d{4}-\d{2}-\d{2}T[\d:.+\-]+|\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)\s+(\S+)", "silent", "FN sibling on some Z only"),  # w061_probe:Z12
        (r"\d{2}[T\s][\d:.+\-]+\s+(\S+)", "silent", "FN T spelling"),  # w061_probe:Z13
        (r"\d{4}-\d{2}-\d{2}.[\d:.+\-]+\s+(\S+)", "silent", "FN T spelling"),  # w061_probe:Z14
        (r"\d{2}(?:T|\s)[\d:.+\-]+\s+(\S+)", "silent", "FN T spelling"),  # w061_probe:Z15
        (r"\d{2}[T ]?[\d:.+\-]+\s+(\S+)", "silent", "FN T spelling"),  # w061_probe:Z16
        (r"\d{2}T{1}[\d:.+\-]+\s+(\S+)", "silent", "FN T spelling"),  # w061_probe:Z17
        (r"\d{2}\x54[\d:.+\-]+\s+(\S+)", "silent", "FN T spelling"),  # w061_probe:Z18
        (r"[0-3]\dT[\d:.+\-]+\s+(\S+)", "warn", ""),  # w061_probe:Z19
        (r"\d{2}T[\d:.+\-]+\s*(\S+)", "silent", "FN Z taken after skippable whitespace"),  # w061_probe:Z20
        (r"<\d+>\d\s+(?i:\d{4}-\d{2}-\d{2}T[\d:.+\-]+|\d+)\s+(\S+)", "warn", ""),  # final-F5:F5.1
        (r"<\d+>\d\s+(?i-s:\d{4}-\d{2}-\d{2}T[\d:.+\-]+|\d+)\s+(\S+)", "warn", ""),  # final-F5:F5.2
        (r"<\d+>\d\s+(?i:\d+|\d{4}-\d{2}-\d{2}T[\d:.+\-]+)\s+(\S+)", "warn", ""),  # final-F5:F5.3
        (r"<\d+>\d\s+(?i:\d{4}-\d{2}-\d{2}T[\d:.+\-]+|\S+)\s+(\S+)", "silent", ""),  # final-F5:F5.4
        (r"<\d+>\d\s+(?i-s:\d{4}-\d{2}-\d{2}T[\d:.+\-]+|\S+Z)\s+(\S+)", "silent", ""),  # final-F5:F5.5
        (r"\d{2}T(?i:[\d:.+\-]+)\s+(\S+)", "silent", "FN scoped-flag group after the T"),  # final-F5:F5.6
        (r"<\d+>\d\s+\d{4}-\d{2}-\d{2}T(?i:[\d:.+\-]+)\s+(\S+)", "silent", "FN scoped-flag group after the T"),  # lastfix/fresh:A1
        (r"<\d+>\d\s+\d{4}-\d{2}-\d{2}T(?i:[\d:.+\-]+Z?)\s+(\S+)", "silent", ""),  # lastfix/fresh:A2
        (r"\d{4}-\d{2}-\d{2}T(?s:[\d:.]+)(?:Z|[+\-]\d{2}:\d{2})\s+(\S+)", "silent", ""),  # lastfix/fresh:A3
        (r"(?i-s:\d{4}-\d{2}-\d{2}t[\d:.+\-]+)\s+(\S+)", "warn", ""),  # lastfix/fresh:A4
        (r"\d{2}T(?m:[\d:.+\-]{8,})\s+(\S+)", "silent", "FN scoped-flag group after the T"),  # lastfix/fresh:A5
        (r"<\d+>\d\s+(?i:\d{4}-\d{2}-\d{2}T[\d:.+\-]+|\S+Z)\s+(\S+)", "silent", ""),  # lastfix/fresh:A6
        (r"<\d+>\d\s+(?i:\d{4}-\d{2}-\d{2}T[\d:.+\-]+|[a-z]{3}\s+\d+)\s+(\S+)", "warn", ""),  # lastfix/fresh:A7
        (r"\d{2}T(?-i:(?s:[\d:.+\-]+))\s+(\S+)", "silent", "FN scoped-flag group after the T"),  # lastfix/fresh:A8
        (r"\d{2}T(?P<t>(?i:[\d:.+\-]+))\s+(?:\S+\s+)?app", "silent", "unjudged"),  # lastfix/fresh:A9
        (r"(?:\d{4}-\d{2}-\d{2}T[\d:+\-]+|\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d+Z)\s+(\S+)", "silent", "FN sibling on some Z only"),  # lastfix/fresh:B1
        (r"(?:\d{4}-\d{2}-\d{2}T[\d:+\-]+|\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z)\s+(\S+)", "silent", ""),  # lastfix/fresh:B2
        (r"<\d+>\d\s+(?:\d{4}-\d{2}-\d{2}T[\d:.+\-]+|\S+Z)\s+(\S+)", "silent", ""),  # lastfix/fresh:B3
        (r"(?:<\d+>\d\s+\d{4}-\d{2}-\d{2}T[\d:.+\-]+|<\d+>\d\s+\S+Z)\s+(\S+)", "silent", ""),  # lastfix/fresh:B4
        (r"(?:<\d+>\d\s+\d{4}-\d{2}-\d{2}T[\d:.+\-]+|<\d+>\d\s+\S+:\d{2}Z)\s+(\S+)", "silent", "FN sibling on some Z only"),  # lastfix/fresh:B5
        (r"(?:\d{4}-\d{2}-\d{2}T[\d:+\-]+|[\d\-]+T[\d:]+\.\d{3}Z|[\d\-]+T[\d:]+Z)\s+(\S+)", "silent", "FN sibling on some Z only"),  # lastfix/fresh:B6
        (r"\d{2}(?:\s|T)[\d:.+\-]+\s+(\S+)", "silent", "FN T spelling"),  # lastfix/fresh:C3
        (r"\d{2}(?: |T|t)[\d:.]+\s+(\S+)", "silent", "unjudged"),  # lastfix/fresh:C4
        (r"\d{2}[Tt]?[\d:.+\-]+\s+(\S+)", "silent", "FN T spelling"),  # lastfix/fresh:C6
        (r"\d{2}T{1,1}[\d:.+\-]+\s+(\S+)", "silent", "FN T spelling"),  # lastfix/fresh:C8
        (r"\d{2}T{0,1}[\d:.+\-]+\s+(\S+)", "silent", "FN T spelling"),  # lastfix/fresh:C9
        (r"\d{2}[T\s]?[\d:.]+Z?\s+(\S+)", "silent", ""),  # lastfix/fresh:C10
        (r"\d{2}(?:T|\s)[\d:.+\-]+Z?\s+(\S+)", "silent", ""),  # lastfix/fresh:C11
        (r"\d{2}\x54[\d:.+\-]+(?:Z|z)?\s+(\S+)", "silent", ""),  # lastfix/fresh:C12
        (r"\d{2}[\sT][\d:.+\-]+\s+(\S+)", "silent", "FN T spelling"),  # lastfix/fresh:C13
        (r"\d{2}(T)[\d:.+\-]+\s+(?:\S+)", "warn", "unjudged"),  # lastfix/fresh:C14
        (r"\d{2}\x74[\d:.+\-]+\s+(\S+)", "silent", "FN T spelling"),  # lastfix/fresh:C15
        (r"\d{4}-\d{2}-\d{2}.[\d:.+\-]+Z?\s+(\S+)", "silent", ""),  # lastfix/fresh:D2
        (r"\d{4}-\d\d-\d\d.[0-9:.]+\s+(\S+)", "silent", "unjudged"),  # lastfix/fresh:D3
        (r"\d{4}-[0-9]{2}-[0-9]{2}.(?:[\d:.+\-]+)\s+(\S+)", "silent", "FN T spelling"),  # lastfix/fresh:D4
        (r"\d{4}-\d{1,2}-\d{1,2}.[\d:.+\-]+\s+(\S+)", "silent", "FN T spelling"),  # lastfix/fresh:D5
        (r"\d{4}-\d{2}-\d+.[\d:.+\-]+\s+(\S+)", "silent", "FN T spelling"),  # lastfix/fresh:D6
        (r"(?:time=\d{4}-\d{2}-\d{2}T[\d:.+\-]+|time=\S+)\s+(\S+)", "warn", "FP sibling with the same prefix"),  # lastfix/fresh:E2
        (r"(?:time=\d{4}-\d{2}-\d{2}T[\d:.+\-]+|time=\d{4}-\d{2}-\d{2}T[\d:]+)\s+(\S+)", "warn", ""),  # lastfix/fresh:E3
        (r"(?:time=\d{4}-\d{2}-\d{2}T[\d:.+\-]+|time=[\d\-]+T[\d:.]+Z)\s+(\S+)", "warn", "FP sibling with the same prefix"),  # lastfix/fresh:E4
        (r"(?:ts\[\d{4}-\d{2}-\d{2}T[\d:.+\-]+|ts\[\S+?)\]\s+(\S+)", "warn", "FP tail opening on a literal"),  # lastfix/fresh:E5
        (r"(?:id=\w{3}:\d{4}-\d{2}-\d{2}T[\d:.+\-]+|id=\w{3}:\S+)\s+(\S+)", "warn", "FP sibling with the same prefix"),  # lastfix/fresh:E6
        (r"(?:CEF:\d\|\d{4}-\d{2}-\d{2}T[\d:.+\-]+|CEF:\d\|\S+)\s+(\S+)", "warn", "FP sibling with the same prefix"),  # lastfix/fresh:E7
        (r"(?:seq=\d+ \d{4}-\d{2}-\d{2}T[\d:.+\-]+|seq=\d+ \S+)\s+(\S+)", "warn", "FP sibling with the same prefix"),  # lastfix/fresh:E8
        (r"(?:at\s+\d{4}-\d{2}-\d{2}T[\d:.+\-]+|at\s+\S+)\s+(\S+)", "warn", "FP sibling with the same prefix"),  # lastfix/fresh:E9
        (r"(?:v\d{2}\s\d{4}-\d{2}-\d{2}T[\d:.+\-]+|v\d{2}\s\S+)\s+(\S+)", "warn", "FP sibling with the same prefix"),  # lastfix/fresh:E10
        (r"(?:\[\d{4}-\d{2}-\d{2}T[\d:.+\-]+|\[\S+?)\]\s+(\S+)", "warn", "FP tail opening on a literal"),  # lastfix/fresh:E11
        (r"(?:ts=\d{4}-\d{2}-\d{2}T[\d:.+\-]+|tm=\S+)\s+(\S+)", "warn", ""),  # lastfix/fresh:E12
        (r"\d{2}T[\d:.+\-]+\s*(\S*)", "silent", "FN Z taken after skippable whitespace"),  # lastfix/fresh:F2
        (r"\d{2}T[\d:.+\-]+ ?(\S+)", "silent", "FN Z taken after skippable whitespace"),  # lastfix/fresh:F3
        (r"\d{2}T[\d:.+\-]+\s*(?P<host>\S+)", "silent", "FN Z taken after skippable whitespace"),  # lastfix/fresh:F4
        (r"\d{2}T[\d:.+\-]+[\sZ]*(\S+)", "silent", ""),  # lastfix/fresh:F5
        (r"\d{2}T[\d:.+\-]+Z?\s*(\S+)", "silent", ""),  # lastfix/fresh:F6
        (r"\d{2}T[\d:.+\-]+\s*?(\S+)", "silent", "FN Z taken after skippable whitespace"),  # lastfix/fresh:F7
        (r"\d{2}T[\d:.+\-]+(?:\s*)(\S+)", "warn", ""),  # lastfix/fresh:F8
        (r"\d{2}T[\d:.+\-]+\s*(\S+?)\s", "silent", "FN Z taken after skippable whitespace"),  # lastfix/fresh:F9
        (r"\d{2}T[\d:.+\-]+\s*([\w.-]+)", "silent", "FN Z taken after skippable whitespace"),  # lastfix/fresh:F10
        (r"\d{2}T[\d:.+\-]+\s*([a-z0-9.-]+)", "silent", "FN Z taken after skippable whitespace"),  # lastfix/fresh:F11
        (r"\d{2}T[\d:.+\-]+\s{0,2}(\S+)", "silent", "FN Z taken after skippable whitespace"),  # lastfix/fresh:F12
        (r"\d{2}T[\d:.+\-]+[ \t]*(\S+)", "silent", "FN Z taken after skippable whitespace"),  # lastfix/fresh:F13
        (r"\d{2}T[\d:.+\-]+\s*\b(\S+)", "warn", ""),  # lastfix/fresh:F14
        (r"\d{2}T[\d:.+\-]+z?\s*(\S+)", "silent", ""),  # lastfix/fresh:F15
        (r"\d{2}T[\d:.+\-]+z?\s+(\S+)", "silent", ""),  # lastfix/fresh:G1
        (r"\d{2}T[\d:.]+[+\-]\d{2}:\d{2}\s+(\S+)", "warn", ""),  # lastfix/fresh:G2
        (r"\d{2}T[\d:.]+(?:Z|[+\-]\d{2}:?\d{2})\s+(\S+)", "silent", ""),  # lastfix/fresh:G3
        (r"\d{2}(?:T|\s)(?i:[\d:.+\-]+)\s+(\S+)", "silent", "FN T spelling"),  # lastfix/fresh:G4
        (r"\d{2}[T\s]?(?:[\d:.+\-])+\s+(\S+)", "silent", "FN T spelling"),  # lastfix/fresh:G5
        (r"\d{2}(?:T|t)[\d:.]+(?:[+\-][\d:]+)?\s+(\S+)", "silent", "FN T spelling"),  # lastfix/fresh:G6
        (r"\d{2}T(?i:[\d:.+\-]+)\s*(\S+)", "silent", "FN Z taken after skippable whitespace"),  # lastfix/fresh2:H1
        (r"(?:\d{4}-\d{2}-\d{2}T[\d:.+\-]+)\s*(\S+)", "silent", "FN Z taken after skippable whitespace"),  # lastfix/fresh2:H2
        (r"\d{2}T(?:[\d:.+\-]+)\s*(\S+)", "silent", "FN Z taken after skippable whitespace"),  # lastfix/fresh2:H3
        (r"\d{2}T(?:[\d:.+\-])+\s*(\S+)", "silent", "FN Z taken after skippable whitespace"),  # lastfix/fresh2:H4
        (r"<\d+>\d\s+(?:\d{4}-\d{2}-\d{2}T[\d:.+\-]+)\s*(\S+)", "silent", "FN Z taken after skippable whitespace"),  # lastfix/fresh2:H5
        (r"(?:\d{4}-\d{2}-\d{2}T[\d:.+\-]+|-)\s*(\S+)", "silent", "FN Z taken after skippable whitespace"),  # lastfix/fresh2:H6
        (r"\d{2}T(?:[\d:.+\-]+)(?:\s*)(\S+)", "warn", ""),  # lastfix/fresh2:H7
        (r"\[(?:\d{4}-\d{2}-\d{2}T[\d:.+\-]+|[^\]]+)\]\s+(\S+)", "warn", "FP tail opening on a literal"),  # lastfix/fresh2:J1
        (r"\[(?:\d{4}-\d{2}-\d{2}T[\d:.+\-]+|\S+?)\]\s+(\S+)", "warn", "FP tail opening on a literal"),  # lastfix/fresh2:J2
        (r"(?:\d{4}-\d{2}-\d{2}T[\d:.+\-]+|\S+?),\s*(\S+)", "warn", "unjudged"),  # lastfix/fresh2:J3
        (r"\[\d{4}-\d{2}-\d{2}T[\d:.+\-]+Z?\]\s+(\S+)", "silent", ""),  # lastfix/fresh2:J4
        (r"\[\d{4}-\d{2}-\d{2}T[\d:.+\-]+\]\s+(\S+)", "warn", ""),  # lastfix/fresh2:J5
        (r"(?<=\s)(?:\d{4}-\d{2}-\d{2}T[\d:.+\-]+|\S+)\s+(\S+)", "silent", ""),  # lastfix/fresh2:K1
        (r"(?i-s:\d{4}-\d{2}-\d{2}T[\d:.+\-]+|\S+Z)\s+(\S+)", "silent", ""),  # lastfix/fresh2:K2
        (r"(?s:\d{4}-\d{2}-\d{2}T[\d:.+\-]+|\d{4}-\d{2}-\d{2}T[\d:]+)\s+(\S+)", "warn", ""),  # lastfix/fresh2:K3
        (r"(?i:\d{2}T[\d:.+\-]+|\d{2}T[\d:]+Z)\s+(\S+)", "silent", "FN sibling on some Z only"),  # lastfix/fresh2:K4
        (r"(?i:\d{2}T[\d:.+\-]+|\d{2}T[\d:.]+Z)\s+(\S+)", "silent", ""),  # lastfix/fresh2:K5
        (r"(?:[A-Z]{3}\s\d{4}-\d{2}-\d{2}T[\d:.+\-]+|[A-Z]{3}\s\S+)\s+(\S+)", "warn", "FP sibling with the same prefix"),  # lastfix/fresh2:M1
        (r"(?:\d{2}\|\d{4}-\d{2}-\d{2}T[\d:.+\-]+|\d{2}\|\S+)\s+(\S+)", "warn", "FP sibling with the same prefix"),  # lastfix/fresh2:M2
        (r"(?:\w+=\d{4}-\d{2}-\d{2}T[\d:.+\-]+|\w+=\S+)\s+(\S+)", "warn", "FP sibling with the same prefix"),  # lastfix/fresh2:M3
        (r"(?:[a-z]+:\s\d{4}-\d{2}-\d{2}T[\d:.+\-]+|[a-z]+:\s\S+)\s+(\S+)", "warn", "FP sibling with the same prefix"),  # lastfix/fresh2:M4
        (r"v\d+\.\d+-\d{2}.[0-9]+\s+(\S+)", "silent", ""),  # lastfix/fresh2:N1
        (r"\d+-\d{2}.[0-9]{2}\s+(\S+)", "silent", ""),  # lastfix/fresh2:N2
        (r"\d+.\d+.\d+.[0-9]+\s+(\S+)", "silent", ""),  # lastfix/fresh2:N3
        (r"\d{2}T[\d:.+\-]+(.*)", "silent", "unjudged"),  # lastfix/fresh2:P1
        (r"\d{2}T[\d:.+\-]+\s*(.+)", "silent", "unjudged"),  # lastfix/fresh2:P2
        (r"\d{2}T[\d:.+\-]+(Z?)\s+\S+", "silent", "unjudged"),  # lastfix/fresh2:P3
        (r"\d{2}T[\d:.+\-]+(\S*)\s+\S+", "silent", "unjudged"),  # lastfix/fresh2:P4
        (r"\d{2}T[\d:.+\-]+([Zz]?)", "silent", "unjudged"),  # lastfix/fresh2:P5
        (r"\d{2}T[\d:.+\-]+\s*(?:(\S+))", "silent", "FN Z taken after skippable whitespace"),  # lastfix/fresh2:P6
        (r"(?:ts=\d{4}-\d{2}-\d{2}T[\d:.+\-]+|\d{4}-\d{2}-\d{2}T\S+)\s+(\S+)", "silent", ""),  # lastfix/fresh3:Q1
        (r"(?:ts=\d{4}-\d{2}-\d{2}T[\d:.+\-]+|\d{4}-\d{2}-\d{2}T[\d:.]+Z)\s+(\S+)", "silent", ""),  # lastfix/fresh3:Q2
        (r"(?:time=\x22\d{4}-\d{2}-\d{2}T[\d:.+\-]+|\d{4}-\d{2}-\d{2}T\S+?)\x22?\s+(\S+)", "silent", ""),  # lastfix/fresh3:Q3
        (r"(?:\s\d{4}-\d{2}-\d{2}T[\d:.+\-]+|\d{4}-\d{2}-\d{2}T\S+)\s+(\S+)", "silent", ""),  # lastfix/fresh3:Q4
        (r"(?:\s+\d{4}-\d{2}-\d{2}T[\d:.+\-]+|\S+Z)\s+(\S+)", "silent", ""),  # lastfix/fresh3:Q5
        (r"(?:<\d+>1 \d{4}-\d{2}-\d{2}T[\d:.+\-]+|\d{4}-\d{2}-\d{2}T\S+)\s+(\S+)", "silent", ""),  # lastfix/fresh3:Q6
        (r"^(?:ts=\d{4}-\d{2}-\d{2}T[\d:.+\-]+|\d{4}-\d{2}-\d{2}T\S+)\s+(\S+)", "silent", "FN anchored prefix, sibling without the literal"),  # lastfix/fresh3:Q7
        (r"(?:\d{4}-\d{2}-\d{2}T[\d:.+\-]+|\d{4}-\d{2}-\d{2}T[\d:.]+Z)\s+(\S+)", "silent", ""),  # lastfix/f0:C3
        (r"<\d+>1 (?:\d{4}-\d{2}-\d{2}T[\d:.+\-]+|\d{4}-\d{2}-\d{2}T[\d:.]+Z)\s+(\S+)", "silent", ""),  # lastfix/f0:C4
        (r"<\d+>1 (?P<ts>\d{4}-\d{2}-\d{2}T[\d:.+\-]+)\s*(?P<h>\S+)", "silent", "unjudged"),  # lastfix/f1:G3
        (r"<\d+>1 (\d{4}-\d{2}-\d{2}T[\d:.+\-]+)\s*(\S+)", "silent", "unjudged"),  # lastfix/f1:G4
        (r"kernel \d+\.\d+\.\d+-\d{2}.[0-9]+-generic\s+(\S+)", "silent", ""),  # lastfix/f2:V1
        (r"\d+-\d\d.[0-9]+\s+(\S+)", "silent", ""),  # lastfix/f2:V4
        (r"\d{4}-\d{2}-[0-9]{2}.[\d:.+\-]+\s+(\S+)", "silent", "FN T spelling"),  # lastfix/f2:D4
        (r"\d{4}-\d{2}-\d\d.[\d:.+\-]+\s+(\S+)", "silent", "FN T spelling"),  # lastfix/f2:D5
        (r"\d{4}-\d{2}-\d.[\d:.+\-]+\s+(\S+)", "silent", "unjudged"),  # lastfix/f2:D6
        (r"\d{1,3}.[\d.]+\s+(\S+)", "silent", ""),  # round-tests:dot1
        (r"\d+.\d+.[\d.]+\s+(\S+)", "silent", ""),  # round-tests:dot2
    )

    def test_the_heuristic_is_pinned_over_every_probe_shape(self):
        self.assertEqual(len(self._PINNED), 150)
        for pattern, want, _note in self._PINNED:
            with self.subTest(pattern=pattern):
                self.assertEqual("warn" if self._hits(pattern) else "silent", want)
        # The scoped-flag opener (final check, F5) is read where a sibling
        # group opens: these were excused unjudged before.
        for pattern in (r"<\d+>\d\s+(?i:\d{4}-\d{2}-\d{2}T[\d:.+\-]+|\d+)\s+(\S+)",
                        r"<\d+>\d\s+(?i-s:\d{4}-\d{2}-\d{2}T[\d:.+\-]+|\d+)\s+(\S+)"):
            with self.subTest(pattern=pattern):
                self.assertEqual(self._hits(pattern), [(4, "warning")])
        self.assertEqual(self._hits(r"<\d+>\d\s+(?i:\d{4}-\d{2}-\d{2}T[\d:.+\-]+|\S+)\s+(\S+)"), [])

    def test_a_named_or_nested_group_after_the_t(self):
        # 2.18.1 fourth review (F19).
        for pattern in (r"\d{4}-\d{2}-\d{2}T(?P<t>[\d:.+\-]+)\s+(\S+)",
                        r"\d{4}-\d{2}-\d{2}T(?<t>[\d:.+\-]+)\s+(\S+)",
                        r"\d{4}-\d{2}-\d{2}T((?:[\d:.+\-]+))\s+(\S+)"):
            with self.subTest(pattern=pattern):
                self.assertEqual(self._hits(pattern), [(4, "warning")])


class TestWarn064RefusedParsingTarget(unittest.TestCase):
    """WARN-064 (2.19.1, owner approved 2026-11-21): a parsing rule whose
    target_dataset is a platform-native Palo Alto Networks NGFW dataset
    name, panw_ngfw_<type>_raw. A pack-building session found these names
    not permitted as a target, relayed by the owner with the console
    message NOT CAPTURED, so it ships as a WARNING, as WARN-060 did, and
    matches only the family seen."""

    _INGEST = ("[INGEST:vendor=\"acme\", product=\"edge\", target_dataset={t}, "
               "no_hit=keep]\nalter tmp_x = 1;\n")
    _MODEL = ("[MODEL: dataset={d}]\nfilter _raw_log != null\n| alter\n"
              "    xdm.observer.vendor = \"Acme\"\n;\n")

    def _hits(self, src: str) -> list:
        return [(v["line"], v["severity"]) for v in lint(src)
                if v["rule_id"] == "WARN-064"]

    def test_it_fires_on_the_native_traffic_and_threat_targets(self):
        for name in ("panw_ngfw_traffic_raw", "panw_ngfw_threat_raw"):
            for spelt in (f'"{name}"', f"'{name}'", name):
                with self.subTest(target=spelt):
                    self.assertEqual(self._hits(self._INGEST.format(t=spelt)),
                                     [(1, "warning")])

    def test_it_reads_the_header_shapes_upstream_writes(self):
        # Spaces around '=', the key last before ']', a space before a
        # comma: each is an upstream header shape (demisto/content at
        # 0e5f21b0b6).
        for header in (
            '[INGEST:vendor = "acme", product = "edge", '
            'target_dataset = "panw_ngfw_traffic_raw", no_hit = keep]',
            '[INGEST:vendor="acme", product="edge", target_dataset="panw_ngfw_threat_raw"]',
            '[INGEST:vendor="acme", product="edge", target_dataset="panw_ngfw_threat_raw" , no_hit=drop]',
            '  [INGEST:vendor="acme", product="edge",\n'
            '    target_dataset="panw_ngfw_traffic_raw", no_hit=keep]',
        ):
            with self.subTest(header=header):
                line = header.count("\n") + 1
                self.assertEqual(self._hits(header + "\nalter tmp_x = 1;\n"),
                                 [(line, "warning")])

    def test_it_is_silent_on_a_pack_owned_target(self):
        for src in (self._INGEST.format(t='"acme_edge_raw"'),
                    self._INGEST.format(t="acme_edge_raw"),
                    # The vendor and product may name the NGFW; only the
                    # target is judged.
                    '[INGEST:vendor="panw", product="ngfw_traffic", '
                    'target_dataset="acme_ngfw_relay_raw", no_hit=keep]\nalter tmp_x = 1;\n'):
            with self.subTest(src=src):
                self.assertEqual(self._hits(src), [])

    def test_a_model_rule_that_reads_the_dataset_is_not_judged(self):
        for src in (self._MODEL.format(d="panw_ngfw_traffic_raw"),
                    self._MODEL.format(d="panw_ngfw_threat_raw"),
                    "[MODEL: dataset = panw_ngfw_traffic_raw, content_id=\"x\"]\n"
                    "filter _raw_log != null\n| alter\n    xdm.observer.vendor = \"Acme\"\n;\n",
                    "dataset = panw_ngfw_traffic_raw\n| filter action = \"deny\"\n"):
            with self.subTest(src=src):
                self.assertEqual(self._hits(src), [])

    def test_a_header_in_a_comment_is_not_judged(self):
        header = ('[INGEST:vendor="acme", product="edge", '
                  'target_dataset="panw_ngfw_traffic_raw", no_hit=keep]')
        for src in ("// " + header + "\n" + self._MODEL.format(d="acme_edge_raw"),
                    "/* " + header + " */\n" + self._MODEL.format(d="acme_edge_raw"),
                    "/*\n" + header + "\n*/\nalter tmp_x = 1;\n"):
            with self.subTest(src=src):
                self.assertEqual(self._hits(src), [])

    def test_a_target_in_a_comment_or_a_literal_is_not_judged(self):
        # 2.19.1 review (X5): the target is read outside comments and
        # literals, as the header is. Commenting out the native target
        # beside a pack-owned one is the edit the warning asks for.
        for src in (
            '[INGEST:vendor="acme", product="edge",\n'
            '    // target_dataset="panw_ngfw_traffic_raw",\n'
            '    target_dataset="acme_edge_raw", no_hit=keep]\nalter tmp_x = 1;\n',
            '[INGEST:vendor="acme", product="edge", '
            '/* target_dataset="panw_ngfw_traffic_raw", */ '
            'target_dataset="acme_edge_raw", no_hit=keep]\nalter tmp_x = 1;\n',
            '[INGEST:vendor="target_dataset=panw_ngfw_traffic_raw,", product="edge", '
            'target_dataset="acme_edge_raw", no_hit=keep]\nalter tmp_x = 1;\n',
        ):
            with self.subTest(src=src):
                self.assertEqual(self._hits(src), [])

    def test_a_comment_after_the_target_does_not_hide_it(self):
        # 2.19.1 review (X5): a comment between the target and its ',' or
        # ']' reads as spaces.
        for src, line in (
            ('[INGEST:vendor="acme", product="edge", '
             'target_dataset="panw_ngfw_traffic_raw" // native\n]\nalter tmp_x = 1;\n', 1),
            ('[INGEST:vendor="acme", product="edge", '
             'target_dataset="panw_ngfw_traffic_raw" /* native */, no_hit=keep]\n'
             'alter tmp_x = 1;\n', 1),
            ('[INGEST:vendor="acme", product="edge",\n'
             '    target_dataset=panw_ngfw_threat_raw /* native\n    */\n]\n'
             'alter tmp_x = 1;\n', 2),
        ):
            with self.subTest(src=src):
                self.assertEqual(self._hits(src), [(line, "warning")])

    def test_the_whole_file_is_read_once(self):
        # An [INGEST:] header sits outside every [MODEL:] block: before the
        # first, or on a line of its own after a block's ';'. Each is
        # reported once, on the file's own line, and carries no dataset.
        src = (self._INGEST.format(t='"panw_ngfw_traffic_raw"') + "\n"
               + self._MODEL.format(d="acme_a_raw") + "\n"
               + self._INGEST.format(t='"panw_ngfw_threat_raw"') + "\n"
               + self._MODEL.format(d="acme_b_raw"))
        found = [v for v in lint(src) if v["rule_id"] == "WARN-064"]
        # Header, alter, blank, five lines of block, blank: the second
        # header is the file's line 10.
        self.assertEqual([(v["line"], v["severity"]) for v in found],
                         [(1, "warning"), (10, "warning")])
        self.assertEqual([v.get("dataset") for v in found], [None, None])
        self.assertIn("panw_ngfw_threat_raw", found[1]["message"])

    def test_a_header_after_a_semicolon_on_the_same_line_is_not_read(self):
        # Only a header starting its own line is matched, as a [MODEL:]
        # header is; all 169 upstream headers start their own line
        # (demisto/content at 0e5f21b0b6).
        header = ('[INGEST:vendor="acme", product="edge", '
                  'target_dataset="panw_ngfw_traffic_raw", no_hit=keep]\n')
        self.assertEqual(self._hits("alter tmp_x = 1;" + header), [])
        self.assertEqual(self._hits("alter tmp_x = 1;\n" + header), [(2, "warning")])

    def test_the_limits_are_pinned_silent(self):
        # Lower case and a one-word type are this bundle's narrowing of
        # the family the report names, not an observation. Whether the
        # platform refuses any of these is NOT ESTABLISHED.
        for name in ('"PANW_NGFW_TRAFFIC_RAW"', '"panw_ngfw_global_protect_raw"',
                     '"panw_ngfw_traffic_raw_copy"', '"panw_ngfw_raw"'):
            with self.subTest(target=name):
                self.assertEqual(self._hits(self._INGEST.format(t=name)), [])

    def test_it_warns_and_does_not_block(self):
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "probe_ParsingRules.xif"
            path.write_text(self._INGEST.format(t='"panw_ngfw_traffic_raw"'),
                            encoding="utf-8")
            cp = subprocess.run([sys.executable, str(LINT_SCRIPT), str(path)],
                                capture_output=True, text=True, check=False)
        self.assertEqual(cp.returncode, 0, cp.stdout)
        self.assertEqual([v["rule_id"] for v in json.loads(cp.stdout)], ["WARN-064"])

    def test_what_is_known_is_stated_as_known(self):
        desc = next(e["description"] for e in _lint_mod.code_table()
                    if e["code"] == "WARN-064")
        for phrase in ("OBSERVED", "2026-11-21", "NOT CAPTURED", "NOT ESTABLISHED",
                       "<vendor>_<product>_raw", "WARN-060", "ERR-013",
                       "not an observation"):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, desc)
        msg = self._hits_full(self._INGEST.format(t='"panw_ngfw_traffic_raw"'))[0]
        self.assertIn("not captured", msg["message"])
        self.assertIn("not established", msg["message"])
        self.assertIn("<vendor>_<product>_raw", msg["recommendation"])

    def _hits_full(self, src: str) -> list:
        return [v for v in lint(src) if v["rule_id"] == "WARN-064"]

    def test_the_fact_is_recorded_where_an_author_reads_it(self):
        page = (bundle_root() / "references" / "install-blockers.md").read_text(encoding="utf-8")
        self.assertIn("## WARN-064", page)
        section = page.split("## WARN-064", 1)[1].split("\n## ", 1)[0]
        section = " ".join(section.split())
        for phrase in ("OBSERVED", "2026-11-21", "NOT CAPTURED", "NOT ESTABLISHED",
                       "`panw_ngfw_<type>_raw`", "`<vendor>_<product>_raw`",
                       "not an observation"):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, section)
        for rel in ("SKILL.md", "references/modeling-rules.md"):
            with self.subTest(file=rel):
                text = (bundle_root() / rel).read_text(encoding="utf-8")
                self.assertIn("WARN-064", text)
                self.assertIn("install-blockers.md", text)

    def test_the_author_is_told_to_lint_the_parsing_rule(self):
        # 2.19.1 review (X9): a pack's target_dataset lives only in its
        # ParsingRules .xif, which neither the modelling-rule run nor a
        # release gate that lints only ModelingRules hands to the linter, so
        # the pages say to run it there.
        page = (bundle_root() / "references" / "install-blockers.md").read_text(encoding="utf-8")
        section = " ".join(page.split("## WARN-064", 1)[1].split("\n## ", 1)[0].split())
        header = (bundle_root() / "references" / "modeling-rules.md").read_text(encoding="utf-8")
        header = " ".join(header.split("## Header", 1)[1].split("\n## ", 1)[0].split())
        for where, text in (("install-blockers.md", section), ("modeling-rules.md", header)):
            for phrase in ("python3 scripts/lint_rule.py", "ParsingRules", "gate"):
                with self.subTest(file=where, phrase=phrase):
                    self.assertIn(phrase, text)


def test_the_alter_preference_is_registered_as_the_owners():
    """2.19.1 (owner's preference, 2026-11-21): split an alter only where a
    dependency requires it. The entry is a preference, enforced by
    nothing, and it must point at idiom (xi), the one reason to split."""
    text = (bundle_root() / "references" / "house-conventions.md").read_text(encoding="utf-8")
    title = "### One alter for independent assignments"
    assert title in text, "the register entry for the owner's alter preference is gone"
    entry = text.split(title, 1)[1].split("\n### ", 1)[0]
    flat = " ".join(entry.split())
    for phrase in ("the owner's preference", "2026-11-21", "Enforced by nothing",
                   "comma-separated", "(xi)", "parser-idioms.md", "ERR-024",
                   "predate this preference", "scripts/scaffold_rule.py"):
        assert phrase in flat, f"the alter preference entry no longer says {phrase!r}"
    idioms = (bundle_root() / "references" / "parser-idioms.md").read_text(encoding="utf-8")
    xi = idioms.split("## (xi)", 1)[1].split("\n## ", 1)[0]
    assert "house-conventions.md" in xi, "idiom (xi) no longer points at the preference"
    # 2.19.1 review (n3): the register's preamble said the linter enforces
    # every entry; this one, and the VIRTUALIZATION tag, are enforced by
    # nothing, so the preamble says so.
    preamble = " ".join(text.split("## Register", 1)[0].split())
    for phrase in ("except the entries that say they are enforced by nothing",
                   "owner's preference"):
        assert phrase in preamble, f"the register's preamble no longer says {phrase!r}"



class TestErr030QuoteScanExemption(unittest.TestCase):
    """2.20.0: Recipe 17's quote-aware scan from the line start assumes no
    offset, so followed by a key token it is anchored on the key and
    ERR-030 lets it through. Anything else ^-anchored still fires."""

    _STAGE0_HINT = '    tmp_pri = arrayindex(regextract(_raw_log, "^<(\\d{1,3})>"), 0),\n'

    def _rule(self, pattern: str) -> str:
        return (
            "[MODEL: dataset=acme_demo_raw]\nfilter\n    _raw_log != null\n| alter\n"
            + self._STAGE0_HINT
            + f'    tmp_x = arrayindex(regextract(_raw_log, "{pattern}"), 0)\n'
            "| alter\n    xdm.observer.name = to_string(tmp_pri),\n"
            "    xdm.source.ipv4 = tmp_x\n;\n"
        )

    def test_every_shape_the_scaffold_writes_is_exempt(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "scaffold_rule", bundle_root() / "scripts" / "scaffold_rule.py")
        scaffold = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(scaffold)
        for shape in ({"pair": "=", "delimiter": " "},
                      {"pair": "=", "delimiter": ";"},
                      {"pair": "=", "delimiter": ",", "closer": ")"},
                      {"pair": ":", "delimiter": ";", "closer": "]"},
                      {"pair": "=", "delimiter": ",", "closers": ")]"}):
            for key in ("src", "src.ip", "User-Name", "Device IP Address"):
                if " " in key and shape["delimiter"] == " ":
                    continue
                pattern = scaffold._kv_regex(key, shape)
                ids = [v["rule_id"] for v in lint(self._rule(pattern))]
                self.assertNotIn("ERR-030", ids, (shape, key))

    def test_a_trailing_alternation_is_not_exempt(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "scaffold_rule", bundle_root() / "scripts" / "scaffold_rule.py")
        scaffold = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(scaffold)
        pattern = scaffold._kv_regex("src", {"pair": "=", "delimiter": ";"})
        cut = pattern.index("src=")
        forged = pattern[:cut] + r"src=(x)|^\S+\s+(\S+)"
        self.assertIn("ERR-030", [v["rule_id"] for v in lint(self._rule(forged))])

    def test_the_old_scan_spelling_is_not_exempt(self):
        # Only the shapes Recipe 17 writes are exempt, not any quote scan.
        ids = [v["rule_id"] for v in lint(self._rule(r'^(?:\"[^\"]*\"|[^\"])*?(?:^|[^\w.\"-])src=([^;]*)'))]
        self.assertIn("ERR-030", ids)

    _SCAN = r'(?:[=:]\s*\"(?:[^\"]|\"\")*\"(?:\s*\"(?:[^\"]|\"\")*\")*|[^\"]|[^=:\s\"]\s*\"+|^\"+)*?'

    def test_scan_then_a_bare_capture_still_fires(self):
        ids = [v["rule_id"] for v in lint(self._rule("^" + self._SCAN + r'(?:^|[\s(\[{<>|:])([^;]*)'))]
        self.assertIn("ERR-030", ids)

    def test_scan_then_rest_of_line_still_fires(self):
        ids = [v["rule_id"] for v in lint(self._rule("^" + self._SCAN + r'(?:^|[\s(\[{<>|:])msg=(.*)'))]
        self.assertIn("ERR-030", ids)

    def test_plain_caret_still_fires(self):
        ids = [v["rule_id"] for v in lint(self._rule(r'^\S+\s+src=(\S+)'))]
        self.assertIn("ERR-030", ids)


class TestWarn065LegacyRecipe17(unittest.TestCase):
    """WARN-065 (2.21.1): a Recipe 17 key capture in the shape 2.20.0's
    scaffold wrote. ERR-030 still exempts it; the advisory asks for the
    rule to be scaffolded again."""

    _LEGACY = r'''trim(replace(arrayindex(regextract(_raw_log, "^(?:(?:[=:]\s*\"(?:[^\"]|\"\")*\"(?:\s+\"(?:[^\"]|\"\")*\")*|[=:]\s*[^\"\s]|[^\"=:]|[^=:\s\"]\s*\"+|^\"+)*?;\s*|(?:\"?(?:[^=\"]|\[[^\]=]*(?:=\"[^\"]*\"[^\]=]*)+\])*?[^\w.-])?)src=((?:\"(?:[^\"]|\"\")*\")?.*?)(?:(?:;\s*)+[A-Za-z_][\w.-]*(?: [A-Za-z_][\w.-]*)*=|;?\s*$)"), 0), "\"", ""))'''

    def _rule(self, expr):
        return ("[MODEL: dataset=acme_demo_raw]\nfilter\n    _raw_log != null\n"
                "| alter\n    tmp_pri = arrayindex(regextract(_raw_log, \"^<(\\d{1,3})>\"), 0),\n"
                "    tmp_src = " + expr + "\n| alter\n    xdm.source.ipv4 = tmp_src,\n"
                "    xdm.observer.vendor = \"Acme\"\n;\n")

    def test_a_2200_capture_warns_and_is_still_exempt_from_err030(self):
        ids = [v["rule_id"] for v in lint(self._rule(self._LEGACY))]
        self.assertIn("WARN-065", ids)
        self.assertNotIn("ERR-030", ids)

    def test_the_current_scaffolds_capture_draws_neither(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "scaffold_rule", str(Path(__file__).resolve().parent.parent / "scripts" / "scaffold_rule.py"))
        sc = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(sc)
        for shape in ({"pair": "=", "delimiter": ";"}, {"pair": ":", "delimiter": ";", "closer": "]"},
                      {"pair": "=", "delimiter": " "}, {"pair": "=", "delimiter": ","},
                      {"pair": ":", "delimiter": ","}):
            for key in ("src", "Rule Name", "Name"):
                for pin in (False, True):
                    with self.subTest(shape=shape, key=key, pin=pin):
                        ids = [v["rule_id"] for v in lint(self._rule(sc._unquote(sc._kv_regex(key, shape, pin))))]
                        self.assertNotIn("WARN-065", ids)
                        self.assertNotIn("ERR-030", ids)
