# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Tests for ``scripts/verify_rule.py``.

The verifier runs a MODEL rule over a sample offline. These tests pin the
evaluator subset that matters: json_extract_scalar + nested paths, the
null guard, banded if-chains, the arrow operator, arraymap / arrayfilter
with @element, the filter stage, and the --expect diff. Unsupported
constructs must raise rather than guess.
"""

from __future__ import annotations

import importlib.util
import json
import re
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from _helpers import bundle_root, read_text  # noqa: E402

SCRIPTS = bundle_root() / "scripts"
FIXTURES = Path(__file__).resolve().parent / "fixtures"


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


_v = _load("verify_rule")


PATTERN_A = (
    "[MODEL: dataset=acme_demo_raw]\n"
    "filter\n"
    "    _raw_log != null\n"
    "| alter\n"
    '    _id = json_extract_scalar(_raw_log, "$.event_id"),\n'
    '    _ip = json_extract_scalar(_raw_log, "$.client.ip"),\n'
    '    _score = to_number(json_extract_scalar(_raw_log, "$.risk_score")),\n'
    '    _outcome = json_extract_scalar(_raw_log, "$.outcome")\n'
    "| alter\n"
    "    _severity = if(\n"
    '        _score >= 80, "Critical",\n'
    '        _score >= 50, "High",\n'
    '        _score >= 30, "Medium",\n'
    '        _score != null, "Low")\n'
    "| alter\n"
    '    xdm.observer.vendor = "Acme",\n'
    "    xdm.event.id = _id,\n"
    "    xdm.source.ipv4 = _ip,\n"
    "    xdm.alert.severity = _severity,\n"
    "    xdm.event.outcome = if(_outcome = \"ok\", XDM_CONST.OUTCOME_SUCCESS, "
    "XDM_CONST.OUTCOME_FAILED)\n"
    ";\n"
)


class TestEvaluator(unittest.TestCase):
    def test_nested_extract_and_banding(self):
        rec = {"event_id": "e1", "client": {"ip": "10.0.0.5"},
               "risk_score": 92, "outcome": "ok"}
        out = _v.evaluate_rule(PATTERN_A, rec)
        self.assertEqual(out["xdm.event.id"], "e1")
        self.assertEqual(out["xdm.source.ipv4"], "10.0.0.5")
        self.assertEqual(out["xdm.alert.severity"], "Critical")
        self.assertEqual(out["xdm.event.outcome"], "XDM_CONST.OUTCOME_SUCCESS")

    def test_band_medium_and_failed(self):
        rec = {"event_id": "e2", "client": {"ip": "10.0.0.9"},
               "risk_score": 40, "outcome": "bad"}
        out = _v.evaluate_rule(PATTERN_A, rec)
        self.assertEqual(out["xdm.alert.severity"], "Medium")
        self.assertEqual(out["xdm.event.outcome"], "XDM_CONST.OUTCOME_FAILED")

    def test_filter_drops_record(self):
        rule = (
            "[MODEL: dataset=demo_raw]\n"
            'filter\n    _raw_log = null\n'
            "| alter\n    xdm.event.id = \"x\"\n;\n"
        )
        self.assertIsNone(_v.evaluate_rule(rule, {"a": 1}))

    def test_arrow_arraymap_arrayfilter_with_element(self):
        rule = (
            "[MODEL: dataset=demo_raw]\n"
            "filter\n    _raw_log != null\n"
            "| alter\n"
            "    _offender_ip = arrayindex(arrayfilter(arraymap(participants -> [],\n"
            '        if("@element" -> role = "offender", "@element" -> ip, null)),\n'
            '        "@element" != null), 0),\n'
            '    _cats = arraystring(categories -> [], ", ")\n'
            "| alter\n"
            "    xdm.source.ipv4 = _offender_ip,\n"
            '    xdm.event.description = concat("Cats: ", _cats)\n'
            ";\n"
        )
        rec = {
            "participants": [
                {"role": "victim", "ip": "10.0.0.1"},
                {"role": "offender", "ip": "203.0.113.7"},
            ],
            "categories": ["brute", "dos"],
        }
        out = _v.evaluate_rule(rule, rec)
        self.assertEqual(out["xdm.source.ipv4"], "203.0.113.7")
        self.assertEqual(out["xdm.event.description"], "Cats: brute, dos")

    def test_json_string_column_cast(self):
        # categories arrives as a JSON STRING; `-> []` must parse it.
        rule = (
            "[MODEL: dataset=demo_raw]\n"
            "filter\n    _raw_log != null\n"
            "| alter\n"
            '    _joined = arraystring(categories -> [], "|")\n'
            "| alter\n"
            "    xdm.event.description = _joined\n;\n"
        )
        rec = {"categories": "[\"a\",\"b\"]"}
        out = _v.evaluate_rule(rule, rec)
        self.assertEqual(out["xdm.event.description"], "a|b")

    def test_coalesce_first_non_null(self):
        rule = (
            "[MODEL: dataset=demo_raw]\n"
            "filter\n    _raw_log != null\n"
            "| alter\n"
            "    xdm.source.user.username = coalesce("
            'json_extract_scalar(_raw_log, "$.a"), '
            'json_extract_scalar(_raw_log, "$.b"))\n;\n'
        )
        out = _v.evaluate_rule(rule, {"b": "bob"})
        self.assertEqual(out["xdm.source.user.username"], "bob")

    def test_unsupported_function_raises(self):
        rule = (
            "[MODEL: dataset=demo_raw]\n"
            "filter\n    _raw_log != null\n"
            "| alter\n    xdm.event.id = nonexistent_fn(_raw_log)\n;\n"
        )
        with self.assertRaises(_v.UnsupportedConstruct):
            _v.evaluate_rule(rule, {"a": 1})

    def test_supported_function_in_an_unmodelled_form_raises_not_crashes(self):
        # trim() is modelled with one argument. Called with two, the
        # evaluator used to raise a bare TypeError, which the CLI printed
        # as a traceback rather than an unsupported construct.
        rule = (
            "[MODEL: dataset=demo_raw]\n"
            "filter\n    _raw_log != null\n"
            '| alter\n    xdm.event.id = trim(_raw_log, "x")\n;\n'
        )
        with self.assertRaises(_v.UnsupportedConstruct) as cm:
            _v.evaluate_rule(rule, {"a": 1})
        self.assertIn("trim()", str(cm.exception))


class TestCli(unittest.TestCase):
    def _write(self, name: str, text: str) -> Path:
        p = Path(self._dir.name) / name
        p.write_text(text, encoding="utf-8")
        return p

    def setUp(self):
        import tempfile
        self._dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._dir.cleanup)
        self.rule = self._write("rule.xql", PATTERN_A)
        self.sample = self._write(
            "sample.jsonl",
            '{"event_id":"e1","client":{"ip":"10.0.0.5"},"risk_score":92,"outcome":"ok"}\n',
        )

    def test_cli_json_output(self):
        cp = subprocess.run(
            [sys.executable, str(SCRIPTS / "verify_rule.py"),
             str(self.rule), str(self.sample)],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(cp.returncode, 0, cp.stderr)
        parsed = json.loads(cp.stdout)
        self.assertEqual(parsed[0]["xdm.alert.severity"], "Critical")

    def test_cli_expect_match(self):
        expect = self._write(
            "expect.json",
            '[{"xdm.alert.severity":"Critical","xdm.source.ipv4":"10.0.0.5"}]',
        )
        cp = subprocess.run(
            [sys.executable, str(SCRIPTS / "verify_rule.py"),
             str(self.rule), str(self.sample), "--expect", str(expect)],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(cp.returncode, 0, cp.stderr)

    def test_cli_expect_mismatch_exits_one(self):
        expect = self._write(
            "expect.json", '[{"xdm.alert.severity":"Low"}]'
        )
        cp = subprocess.run(
            [sys.executable, str(SCRIPTS / "verify_rule.py"),
             str(self.rule), str(self.sample), "--expect", str(expect)],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(cp.returncode, 1)
        self.assertIn("mismatch", cp.stderr)

    def test_cli_missing_file_exits_two(self):
        cp = subprocess.run(
            [sys.executable, str(SCRIPTS / "verify_rule.py"),
             "/nope.xql", str(self.sample)],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(cp.returncode, 2)


class TestRecordLevelClassification(unittest.TestCase):
    """Worked example 08 must classify PER RECORD: an auth shape gets the
    authentication tag, a command-accounting record becomes a process
    event with the command on target.process.command_line and NO auth
    tag, and an unrecognised line falls through to the catch-all."""

    def _rule(self) -> str:
        import re
        doc = (
            bundle_root() / "references" / "worked-examples"
            / "08-cisco-tacacs-aaa-multi-shape.md"
        ).read_text(encoding="utf-8")
        return re.findall(r"```\n(\[MODEL:.*?\n;)", doc, re.DOTALL)[0]

    def test_auth_shape(self):
        line = ('<14>Jun 19 09:50:01 aaa01 tacacsd[10]: type=AUTHENTICATION '
                'action=PERMIT user="bob" src_ip=10.0.35.9 dvc_ip=10.0.34.10')
        out = _v.evaluate_rule(self._rule(), line)
        self.assertEqual(out["xdm.event.type"], "authentication")
        self.assertEqual(out["xdm.event.tags"],
                         ["XDM_CONST.EVENT_TAG_AUTHENTICATION"])

    def test_command_accounting_is_process(self):
        line = ('<14>Jun 19 09:51:59 aaa01 tacacsd[25]: type=ACCOUNTING '
                'action=Stop user="alice" dvc_ip=10.0.34.10 '
                'cmd="show bgp neighbors"')
        out = _v.evaluate_rule(self._rule(), line)
        self.assertEqual(out["xdm.event.type"], "process")
        self.assertIsNone(out["xdm.event.tags"])
        self.assertEqual(out["xdm.target.process.command_line"],
                         "show bgp neighbors")
        self.assertEqual(out["xdm.event.operation"],
                         "XDM_CONST.OPERATION_TYPE_AUDIT")
        self.assertIsNone(out["xdm.event.outcome"])

    def test_unrecognised_line_catch_all(self):
        line = ('<14>Jun 19 09:52:10 aaa01 tacacsd[7]: Inconsistent lengths '
                'in PostSearchHook createreturnattrs')
        out = _v.evaluate_rule(self._rule(), line)
        self.assertEqual(out["xdm.event.type"], "GOCORTEX_UNMODELLED")
        self.assertIsNone(out["xdm.event.tags"])
        self.assertEqual(out["xdm.event.original_event_type"],
                         "GOCORTEX_UNMODELLED")


class TestBackslashStringSplit(unittest.TestCase):
    """A regex string literal that ends in an even run of backslashes
    (a Windows DOMAIN\\user split ends `...\\\\"`) must not swallow the
    assignment boundary in _split_assignments -- the escaped-backslash-
    before-quote case."""

    def test_domain_user_split(self):
        rule = (
            "[MODEL: dataset=win_raw]\n"
            "filter\n    _raw_log != null\n"
            "| alter\n"
            '    tmp_u = json_extract_scalar(_raw_log, "$.User")\n'
            "| alter\n"
            '    xdm.source.user.domain = arrayindex(regextract(to_string(tmp_u), "^([^\\\\]+)\\\\"), 0),\n'
            '    xdm.source.user.username = arrayindex(regextract(to_string(tmp_u), "\\\\([^\\\\]+)$"), 0)\n'
            ";\n"
        )
        out = _v.evaluate_rule(rule, json.dumps({"User": "ACME\\alice"}))
        self.assertEqual(out["xdm.source.user.domain"], "ACME")
        self.assertEqual(out["xdm.source.user.username"], "alice")


class TestADoubledBackslashIsTwoCharacters(unittest.TestCase):
    """2.18.1 third review (F17): a double-quoted XQL string processes no
    escapes, and the tenant passes `\\\\s` to the regex engine as a backslash
    and an s (references/xql-language.md). The verifier collapsed `\\\\` to
    one backslash, so it read the opposite way."""

    def _ev(self, expr, env):
        return _v.Evaluator(env).eval(_v.parse_expr(expr))

    def test_a_doubled_backslash_class_is_a_literal_backslash(self):
        self.assertEqual(self._ev('regextract(u, "k=a\\\\sb")', {"u": "k=a b k=a\\sb"}), ["k=a\\sb"])

    def test_the_upstream_domain_split_idiom_compiles(self):
        self.assertEqual(self._ev('regextract(u, "^([^\\\\]+)\\\\")', {"u": "CORP\\alice"}), ["CORP"])
        self.assertEqual(self._ev('regextract(u, "v=([^\\\\,]+)")', {"u": "v=x\\,y"}), ["x"])


class TestBackslashesOutsideARegex(unittest.TestCase):
    """2.18.1 (F17 family): a double-quoted string processes no escapes, so
    `\\\\` is two characters in every function, not only a regex; one
    backslash outside a regex is written triple-quoted upstream, which the
    verifier refuses rather than reads. An escaped quote of the literal's
    own kind is read as the quote, which is not established."""

    def _ev(self, expr, env=None):
        return _v.Evaluator(env or {}).eval(_v.parse_expr(expr))

    def test_a_doubled_backslash_is_two_characters_to_concat_and_contains(self):
        self.assertEqual(self._ev('concat("a", "\\\\", "b")'), "a\\\\b")
        self.assertIs(self._ev('u contains "\\\\"', {"u": "ACME\\alice"}), False)
        self.assertIs(self._ev('u contains "\\\\"', {"u": "ACME\\\\alice"}), True)

    def test_a_triple_quoted_literal_is_refused(self):
        with self.assertRaises(_v.UnsupportedConstruct):
            self._ev('split(u, """\\\\""")', {"u": "ACME\\alice"})

    def test_the_vendor_example_is_refused_not_misread(self):
        with self.assertRaises(_v.UnsupportedConstruct):
            _v._tokenise('alter test = "\\test\\"')

    def test_only_a_single_quoted_literal_unescapes_a_single_quote(self):
        self.assertEqual(_v._unquote('"x\\\\\'"'), "x\\\\'")
        self.assertEqual(_v._unquote("'it\\'s'"), "it's")
        self.assertEqual(_v._unquote('"say \\"hi\\""'), 'say "hi"')

    def test_divide_reads_a_zero_numerator(self):
        self.assertEqual(self._ev("divide(0, 8)"), 0)
        self.assertIsNone(self._ev("divide(8, 0)"))
        self.assertIsNone(self._ev("divide(x, 8)", {"x": None}))


class TestTheBundlesDomainUserSplits(unittest.TestCase):
    """The DOMAIN\\user splits the bundle teaches, read from the pages
    themselves, under the reading the verifier now models: one backslash
    between the domain and the user, as the source writes it."""

    _WT = bundle_root() / "references" / "worked-examples"

    def _literal(self, text: str, target: str) -> str:
        line = next(ln for ln in text.splitlines() if target in ln and "regextract" in ln)
        m = re.search(r'regextract\(to_string\(\w+\), ("(?:\\.|[^"\\])*")\)', line)
        return m.group(1)

    def _read(self, literal: str, value: str):
        out = _v.Evaluator({"u": value}).eval(_v.parse_expr(f"regextract(u, {literal})"))
        return out[0] if out else None

    def test_process_mapping_and_walkthrough_09(self):
        for page in (bundle_root() / "references" / "process-mapping.md",
                     self._WT / "09-sysmon-endpoint-multi-eventid.md"):
            text = page.read_text(encoding="utf-8")
            with self.subTest(page=page.name):
                user = self._literal(text, "xdm.source.user.username")
                dom = self._literal(text, "xdm.source.user.domain")
                self.assertEqual(self._read(user, "CORP\\alice"), "alice")
                self.assertEqual(self._read(dom, "CORP\\alice"), "CORP")

    def test_the_basename_captures_were_left_as_written(self):
        # A repeated backslash in a class is redundant, so the basename
        # captures read the same under either backslash reading and were
        # not edited: walkthrough 10 is byte-identical to 2.18.0.
        for page in (bundle_root() / "references" / "process-mapping.md",
                     self._WT / "09-sysmon-endpoint-multi-eventid.md",
                     self._WT / "10-windows-security-4688-process-creation.md"):
            text = page.read_text(encoding="utf-8")
            with self.subTest(page=page.name):
                lit = self._literal(text, "xdm.source.process.name")
                self.assertEqual(self._read(lit, "C:\\Windows\\System32\\cmd.exe"), "cmd.exe")
                self.assertEqual(self._read(lit, "/usr/bin/sudo"), "sudo")

    def test_walkthrough_01_reads_one_or_two_backslashes(self):
        text = (self._WT / "01-cisco-wsa-pattern-b.md").read_text(encoding="utf-8")
        user = self._literal(text, "tmp_user_raw), \"\\\\+")
        dom_line = text[text.index("tmp_user_domain = if("):]
        dom = re.search(r'regextract\(to_string\(tmp_user_raw\), ("(?:\\.|[^"\\])*")\)',
                        dom_line).group(1)
        for value in ('"ACME\\alice"', '"ACME\\\\alice"'):
            with self.subTest(value=value):
                self.assertEqual(self._read(user, value), "alice")
                self.assertEqual(self._read(dom, value), "ACME")
        self.assertIsNone(self._read(user, "-"))
        # The page's own sample writes the one backslash WSA writes.
        self.assertIn('"ACME\\alice" DIRECT/', text)
        self.assertNotIn("ACME\\\\alice", text)


class TestRawLogBinding(unittest.TestCase):
    """A record carrying an explicit ``_raw_log`` column must have that
    value bound, not the record's JSON text. Overwriting it silently
    changes the subject of every regex: a ^-anchored pattern stops
    matching and a trailing capture picks up JSON syntax."""

    _RULE = (
        "[MODEL: dataset=t_raw]\n"
        "filter\n    _raw_log != null\n"
        "| alter\n"
        '    xdm.event.description = _raw_log\n'
        ";\n"
    )

    def test_explicit_raw_log_column_wins(self):
        line = "<190>Jul 21 08:17:44 host sshd: Accepted for alice"
        out = _v.evaluate_rule(self._RULE, {"_raw_log": line})
        self.assertEqual(out["xdm.event.description"], line)

    def test_json_record_without_raw_log_is_synthesised(self):
        rec = {"user": "alice", "action": "login"}
        out = _v.evaluate_rule(self._RULE, rec)
        self.assertEqual(out["xdm.event.description"], json.dumps(rec))

    def test_anchored_pattern_matches_explicit_raw_log(self):
        rule = (
            "[MODEL: dataset=t_raw]\n"
            "filter\n    _raw_log != null\n"
            "| alter\n"
            '    tmp_pri = arrayindex(regextract(_raw_log, "^<(\\d+)>"), 0)\n'
            "| alter\n"
            "    xdm.event.description = tmp_pri\n"
            ";\n"
        )
        out = _v.evaluate_rule(rule, {"_raw_log": "<190>Jun 10 host msg"})
        self.assertEqual(out["xdm.event.description"], "190")


class TestPrependCheck(unittest.TestCase):
    """A syslog rule must model both arrival forms in one rule: direct off
    the device, and behind a relay that prepends its own header. That is a
    testable property -- evaluate each record twice and compare -- and the
    check is the mandatory proof, because static lint cannot establish it."""

    _LINE = "<190>Jul 21 08:17:44 rtr01 sshd[123]: Accepted password for alice from 10.0.0.5 port 22 ssh2"

    _FRAGILE = (
        "[MODEL: dataset=x_raw]\n"
        "filter\n    _raw_log != null\n"
        "| alter\n"
        '    tmp_host = arrayindex(regextract(_raw_log, '
        '"^<\\d{1,3}>\\w{3}\\s+\\d+\\s\\S+\\s(\\S+)"), 0)\n'
        "| alter\n"
        "    xdm.observer.name = tmp_host\n;\n"
    )

    _ROBUST = (
        "[MODEL: dataset=x_raw]\n"
        "filter\n    _raw_log != null\n"
        "| alter\n"
        '    tmp_user = arrayindex(regextract(_raw_log, '
        '"password for (\\S+)"), 0)\n'
        "| alter\n"
        "    xdm.source.user.username = tmp_user\n;\n"
    )

    def test_relay_prefix_only_changes_raw_text(self):
        rec = {"_raw_log": self._LINE, "other": "kept"}
        out = _v.prepend_relay(rec)
        self.assertTrue(out["_raw_log"].endswith(self._LINE))
        self.assertGreater(len(out["_raw_log"]), len(self._LINE))
        self.assertEqual(out["other"], "kept")

    def test_token_anchored_rule_is_identical_under_prepend(self):
        diffs = _v.prepend_check(self._ROBUST, [{"_raw_log": self._LINE}])
        self.assertEqual(diffs, [])

    def test_positional_rule_reports_the_changed_field(self):
        diffs = _v.prepend_check(self._FRAGILE, [{"_raw_log": self._LINE}])
        self.assertTrue(diffs)
        fields = {d["field"] for d in diffs}
        self.assertIn("xdm.observer.name", fields)
        d = next(d for d in diffs if d["field"] == "xdm.observer.name")
        # direct gives the origin host; relayed gives the relay's host,
        # which is precisely the defect the check exists to surface.
        self.assertEqual(d["direct"], "rtr01")
        self.assertNotEqual(d["relayed"], "rtr01")

    def test_text_output_states_the_outcome(self):
        clean = _v._format_prepend_check([], 3)
        self.assertIn("identical", clean)
        diffs = _v.prepend_check(self._FRAGILE, [{"_raw_log": self._LINE}])
        broken = _v._format_prepend_check(diffs, 1)
        self.assertIn("does not model both arrival forms", broken)


class TestCoverage(unittest.TestCase):
    """Coverage summary. A match count is not evidence a capture works:
    the doubled-quote trap matches every record and captures the empty
    string, which must be reported rather than read as full coverage."""

    def test_counts_populated_and_empty(self):
        results = [
            {"xdm.source.user.username": "", "xdm.observer.action": "PERMIT"},
            {"xdm.source.user.username": "", "xdm.observer.action": "DENY"},
            {"xdm.source.user.username": "alice", "xdm.observer.action": None},
        ]
        cov = _v.coverage(results)
        self.assertEqual(cov["records"], 3)
        self.assertEqual(cov["mapped"], 3)
        user = cov["fields"]["xdm.source.user.username"]
        self.assertEqual(user["populated"], 3)
        self.assertEqual(user["empty"], 2)
        action = cov["fields"]["xdm.observer.action"]
        self.assertEqual(action["populated"], 2)
        self.assertEqual(action["empty"], 0)

    def test_sentinel_fallback_is_counted_and_flagged(self):
        """A field defaulting to the catch-all sentinel is non-null and
        non-empty, so a population count reports it as healthy. It has to
        be counted as its own state or the failure is invisible."""
        results = [
            {"xdm.event.description": "real body"},
            {"xdm.event.description": "GOCORTEX_UNMODELLED"},
            {"xdm.event.description": "GOCORTEX_UNMODELLED"},
        ]
        cov = _v.coverage(results)
        slot = cov["fields"]["xdm.event.description"]
        self.assertEqual(slot["populated"], 3)
        self.assertEqual(slot["empty"], 0)
        self.assertEqual(slot["sentinel"], 2)
        text = _v._format_coverage(cov)
        self.assertIn("sentinel", text)
        self.assertIn("[WARN]", text)

    def test_working_field_is_not_flagged(self):
        cov = _v.coverage([{"xdm.event.id": "a"}, {"xdm.event.id": "b"}])
        self.assertEqual(cov["fields"]["xdm.event.id"]["sentinel"], 0)
        self.assertNotIn("[WARN]", _v._format_coverage(cov))

    def test_dropped_records_counted_separately(self):
        cov = _v.coverage([{"xdm.event.id": "1"}, None, None])
        self.assertEqual(cov["records"], 3)
        self.assertEqual(cov["mapped"], 1)
        self.assertEqual(cov["dropped_by_filter"], 2)

    def test_all_empty_field_is_flagged_as_a_defect_not_a_statistic(self):
        """A field populated on every record and empty on every record
        satisfies the mandatory set, the null check and the population
        ratio at once. It is a defect, and the usual cause is padding a
        value that could have been derived, so the message says so."""
        cov = _v.coverage([{"xdm.source.user.username": ""}] * 4)
        text = _v._format_coverage(cov)
        self.assertIn("xdm.source.user.username", text)
        self.assertIn("[DEFECT]", text)
        self.assertIn("derive", text)


class TestBacktickQuotedColumn(unittest.TestCase):
    """The backtick escape ERR-034 prescribes must be verifiable.

    lint_rule.py accepted `in` and verify_rule.py died on it, so a rule
    that followed the bundle's own remediation could not be verified
    offline -- and --coverage and --prepend-check are the only offline
    proof steps in the workflow.
    """

    def test_backticked_identifier_tokenises_as_a_column(self):
        toks = [t for t in _v._tokenise("to_number(`in`)")
                if t[0] != "eof"]
        self.assertEqual(
            toks,
            [("ident", "to_number"), ("punct", "("),
             ("ident", "in"), ("punct", ")")],
        )

    def test_backticked_keyword_is_not_a_keyword(self):
        # The whole point of quoting is that `in` is a COLUMN here. Emitting
        # it as a kw token would make the parser read a membership operator.
        self.assertEqual(
            [t for t in _v._tokenise("`in`") if t[0] != "eof"],
            [("ident", "in")],
        )

    def test_bare_in_is_still_the_membership_operator(self):
        toks = [t for t in _v._tokenise('evt in ("a")')
                if t[0] != "eof"]
        self.assertIn(("kw", "in"), toks)

    def test_backticked_column_evaluates(self):
        rule = (
            "[MODEL: dataset = fg_raw]\n"
            "filter\n    _raw_log != null\n"
            "| alter\n    tmp_b = to_number(`in`)\n"
            "| alter\n    xdm.target.sent_bytes = to_integer(tmp_b)\n;\n"
        )
        row = _v.evaluate_rule(rule, {"_raw_log": "x", "in": "4096"})
        self.assertEqual(row["xdm.target.sent_bytes"], 4096)


class TestEmptyStageRefused(unittest.TestCase):
    """A stage with no body is refused, never evaluated as a no-op. The
    pack-building session reported the platform doing the opposite of a
    no-op with it: the upload succeeded and the rule was never applied.
    The linter reports the same text as ERR-035; this is the verifier's
    own copy, kept local so the two CLIs stay independent."""

    _HEAD = "[MODEL: dataset=acme_demo_raw]\nfilter\n    _raw_log != null\n"
    _EXTRACT = '| alter\n    tmp_x = arrayindex(regextract(_raw_log, "x=(\\S+)"), 0)\n'
    _ASSIGN = "| alter\n    xdm.event.id = tmp_x\n;\n"
    _REC = {"_raw_log": "x=1"}

    def _refused(self, rule: str) -> str:
        with self.assertRaises(_v.MalformedRule) as cm:
            _v.evaluate_rule(rule, self._REC)
        return str(cm.exception)

    def test_adjacent_empty_alter_is_refused_with_its_line(self):
        msg = self._refused(self._HEAD + self._EXTRACT + "| alter\n" + self._ASSIGN)
        self.assertIn("line 6", msg)
        self.assertIn("no body", msg)
        self.assertIn("ERR-035", msg)

    def test_comment_only_body_is_refused(self):
        for body in ("    // removed\n", "    /* removed */\n"):
            with self.subTest(body=body):
                self._refused(self._HEAD + self._EXTRACT + "| alter\n" + body + self._ASSIGN)

    def test_empty_filter_is_refused_not_skipped(self):
        # 2.15.0 skipped an empty filter body explicitly.
        self._refused("[MODEL: dataset=acme_demo_raw]\nfilter\n" + self._EXTRACT + self._ASSIGN)

    def test_empty_stage_before_the_semicolon_is_refused(self):
        self._refused(self._HEAD + self._EXTRACT + "| alter\n    xdm.event.id = tmp_x\n| alter\n;\n")

    def test_empty_stage_before_a_stage_the_verifier_does_not_model(self):
        # The verifier models only filter and alter. 2.15.0 appended the
        # '| fields' line to the empty alter's body and blamed the valid
        # stage as an unsupported construct; the empty stage is named now.
        msg = self._refused(self._HEAD + self._EXTRACT + "| alter\n    xdm.event.id = tmp_x\n"
                            "| alter\n| fields xdm.event.id\n;\n")
        self.assertIn("line 8", msg)
        self.assertIn("'alter' stage has no body", msg)

    def test_empty_call_and_bare_pipe_are_refused_as_malformed(self):
        for stage in ("| call\n", "|\n"):
            with self.subTest(stage=stage):
                self._refused(self._HEAD + self._EXTRACT + stage + self._ASSIGN)

    def test_normal_rule_still_evaluates(self):
        out = _v.evaluate_rule(self._HEAD + self._EXTRACT + self._ASSIGN, self._REC)
        self.assertEqual(out, {"xdm.event.id": "1"})

    def test_block_comment_inside_a_body_is_a_comment(self):
        # 2.15.0 read it as an assignment and stopped with "cannot parse".
        rule = (self._HEAD + self._EXTRACT
                + "| alter\n    /* the id */\n    xdm.event.id = tmp_x\n;\n")
        self.assertEqual(_v.evaluate_rule(rule, self._REC), {"xdm.event.id": "1"})

    def test_slash_star_inside_a_string_is_not_a_comment(self):
        rule = (self._HEAD
                + '| alter\n    tmp_x = arrayindex(regextract(_raw_log, "x=(\\d+)/*"), 0)\n'
                + "| alter\n    xdm.event.id = tmp_x // */\n;\n")
        self.assertEqual(_v.evaluate_rule(rule, {"_raw_log": "x=1/"}), {"xdm.event.id": "1"})

    def test_cli_refuses_the_fixture_with_exit_one(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            sample = Path(d) / "s.jsonl"
            sample.write_text('{"_raw_log": "user=alice"}\n', encoding="utf-8")
            cp = subprocess.run(
                [sys.executable, str(SCRIPTS / "verify_rule.py"),
                 str(FIXTURES / "err035_empty_stage.xql"), str(sample)],
                capture_output=True, text=True, check=False,
            )
        self.assertEqual(cp.returncode, 1, cp.stdout)
        self.assertIn("malformed rule", cp.stderr)
        self.assertIn("line 24", cp.stderr)

    def test_refused_even_with_no_records(self):
        # The refusal is a property of the rule, so it must not depend on
        # the sample having a record to evaluate.
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            rule = Path(d) / "r.xql"
            rule.write_text(self._HEAD + self._EXTRACT + "| alter\n" + self._ASSIGN, encoding="utf-8")
            sample = Path(d) / "s.json"
            sample.write_text("[]", encoding="utf-8")
            cp = subprocess.run(
                [sys.executable, str(SCRIPTS / "verify_rule.py"), str(rule), str(sample)],
                capture_output=True, text=True, check=False,
            )
        self.assertEqual(cp.returncode, 1, cp.stdout + cp.stderr)
        self.assertIn("malformed rule", cp.stderr)

    # An empty alter directly above a line the three backslash readings
    # lex differently. The linter's ERR-035 abstains on it; the verifier's
    # own stage reader does not.
    _NEXT_TO_DOUBTFUL = (
        "[MODEL: dataset=acme_demo_raw]\nfilter _raw_log != null\n| alter\n"
        '| alter tmp_a = split(_raw_log, "\\\\"), xdm.event.type = "a";\n'
    )

    def test_next_to_a_doubtful_line_the_verifier_refuses_where_the_linter_abstains(self):
        # 2.16.0 as first built refused this only when a record reached
        # the stage, without a line, and exited 0 on an empty sample,
        # while its reference page said the verifier abstained here too.
        text = self._NEXT_TO_DOUBTFUL
        lint = _load("lint_rule")
        self.assertIn(4, lint._lexically_doubtful_lines(text))
        self.assertEqual([v for v in lint.lint(text) if v["rule_id"] == "ERR-035"], [])
        self.assertEqual(_v.empty_stages(text), [], "the lexer copy abstains with the linter")
        self.assertEqual(_v.empty_stage_findings(text), [(3, "the 'alter' stage has no body")])
        msg = self._refused(text)
        self.assertIn("line 3", msg)
        self.assertIn("where it abstains and this verifier does not", msg)

    def test_next_to_a_doubtful_line_an_empty_call_is_named_by_neither(self):
        # The stated limit in install-blockers.md: only filter and alter
        # have a reader of their own here, so an empty call stops the
        # verifier as a construct it cannot read, not as an empty stage.
        text = self._NEXT_TO_DOUBTFUL.replace("| alter\n", "| call\n", 1)
        lint = _load("lint_rule")
        self.assertEqual([v for v in lint.lint(text) if v["rule_id"] == "ERR-035"], [])
        self.assertEqual(_v.empty_stage_findings(text), [])
        with self.assertRaises(_v.UnsupportedConstruct):
            _v.evaluate_rule(text, self._REC)
        page = " ".join(read_text("references/install-blockers.md").split())
        self.assertIn("An empty stage of any other kind there is not named by either", page)

    def test_the_refusal_comes_before_any_record_is_evaluated(self):
        # A record the leading filter drops never reached the empty stage,
        # so the refusal used to depend on the sample.
        text = self._NEXT_TO_DOUBTFUL.replace("_raw_log != null", "_raw_log = null")
        with self.assertRaises(_v.MalformedRule):
            _v.evaluate_rule(text, self._REC)

    def test_the_cli_gives_one_answer_with_or_without_records(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            rule = Path(d) / "r.xql"
            rule.write_text(self._NEXT_TO_DOUBTFUL, encoding="utf-8")
            for name, body in (("empty.json", "[]"), ("one.jsonl", '{"_raw_log": "a"}\n')):
                sample = Path(d) / name
                sample.write_text(body, encoding="utf-8")
                cp = subprocess.run(
                    [sys.executable, str(SCRIPTS / "verify_rule.py"), str(rule), str(sample)],
                    capture_output=True, text=True, check=False,
                )
                with self.subTest(sample=name):
                    self.assertEqual(cp.returncode, 1, cp.stdout + cp.stderr)
                    self.assertIn("malformed rule: line 3", cp.stderr)

    def test_multi_block_file_names_the_file_line(self):
        import tempfile
        src = ("[MODEL: dataset=one_raw]\nfilter _raw_log != null\n"
               '| alter xdm.event.id = "one";\n\n'
               "[MODEL: dataset=two_raw]\nfilter _raw_log != null\n"
               "| alter\n    // gone\n"
               '| alter xdm.event.id = "two";\n')
        with tempfile.TemporaryDirectory() as d:
            rule = Path(d) / "r.xql"
            rule.write_text(src, encoding="utf-8")
            sample = Path(d) / "s.jsonl"
            sample.write_text('{"_raw_log": "x"}\n', encoding="utf-8")
            cp = subprocess.run(
                [sys.executable, str(SCRIPTS / "verify_rule.py"), str(rule), str(sample)],
                capture_output=True, text=True, check=False,
            )
        self.assertEqual(cp.returncode, 1, cp.stdout + cp.stderr)
        self.assertIn("error [two_raw]: malformed rule: line 7", cp.stderr)


class TestLintAndVerifyAgreeOnEmptyStages(unittest.TestCase):
    """The empty-stage rule lives twice, in lint_rule.py (ERR-035) and in
    verify_rule.py, because the two CLIs are kept independent. Two copies
    of one rule are only safe while something compares them: a draft of
    the verifier's comment strip skipped the character after ANY
    backslash, newline included, while the linter's did not, so a literal
    ending in a backslash at the end of a line read differently in each.
    This vector runs both on the same texts and requires the same answer.

    What it pins is the verifier's LEXER copy (empty_stages), not the
    verifier's whole refusal: next to a line the backslash readings
    disagree on, the verifier's own stage reader still refuses an empty
    filter or alter that the linter abstains on (pinned in
    TestEmptyStageRefused)."""

    _VECTOR = [
        # adjacent, commented, block-commented, terminal, inline terminal
        "[MODEL: dataset=a_raw]\nfilter _raw_log != null\n| alter\n| alter xdm.event.id = \"a\";\n",
        "[MODEL: dataset=a_raw]\nfilter _raw_log != null\n| alter\n  // x\n| alter xdm.event.id = \"a\";\n",
        "[MODEL: dataset=a_raw]\nfilter _raw_log != null\n| alter /* x\n */\n| alter xdm.event.id = \"a\";\n",
        "[MODEL: dataset=a_raw]\nfilter _raw_log != null\n| alter xdm.event.id = \"a\"\n| alter\n;\n",
        "[MODEL: dataset=a_raw]\nfilter _raw_log != null\n| alter xdm.event.id = \"a\"\n| alter;\n",
        # a literal ending in a backslash at the end of its line
        "[MODEL: dataset=a_raw]\nfilter _raw_log != null\n| alter tmp_a = \"a\\\n| alter\n| alter xdm.event.id = tmp_a;\n",
        # escaped quote, doubled backslash, both followed by an empty stage
        "[MODEL: dataset=a_raw]\nfilter _raw_log != null\n| alter tmp_a = \"a\\\"b\"\n| alter\n| alter xdm.event.id = tmp_a;\n",
        "[MODEL: dataset=a_raw]\nfilter _raw_log != null\n| alter tmp_a = split(_raw_log, \"\\\\\")\n| alter\n| alter xdm.event.id = tmp_a;\n",
        # a line the backslash readings disagree on
        "[MODEL: dataset=a_raw]\nfilter _raw_log != null\n| alter tmp_a = regextract(_raw_log, \"a\\\\\"| alter |\")\n| alter xdm.event.id = tmp_a;\n",
        # '/*' inside a string, '/*' inside a line comment, unclosed block comment
        "[MODEL: dataset=a_raw]\nfilter _raw_log != null\n| alter tmp_a = \"x/*\"\n| alter\n| alter xdm.event.id = tmp_a // */\n;\n",
        "[MODEL: dataset=a_raw]\nfilter _raw_log != null\n// see /* here\n| alter\n| alter xdm.event.id = \"a\";\n",
        "[MODEL: dataset=a_raw]\nfilter _raw_log != null\n| alter\n| alter xdm.event.id = \"a\" /* never closed\n;\n",
        # backticks, a bare pipe, an empty call, the header line, CRLF
        "[MODEL: dataset=a_raw]\nfilter _raw_log != null\n| alter tmp_a = `odd|name`\n| |\nalter xdm.event.id = tmp_a;\n",
        "[MODEL: dataset=a_raw]\ncall\n| alter xdm.event.id = \"a\";\n",
        "[MODEL: dataset=a_raw] alter\n| alter xdm.event.id = \"a\";\n",
        "[MODEL: dataset=a_raw]\r\nfilter _raw_log != null\r\n| alter\r\n| alter xdm.event.id = \"a\";\r\n",
        # silent shapes
        "[RULE: c]\nalter tmp_a = \"a\";\n[MODEL: dataset=a_raw]\ncall c\n| alter xdm.event.id = tmp_a;\n",
        "[CONST]\nFMT = \"%Y\";\n[MODEL: dataset=a_raw]\nfilter _raw_log != null\n| alter xdm.event.id = $FMT;\n",
    ]

    @classmethod
    def setUpClass(cls) -> None:
        cls._lint = _load("lint_rule")

    def _lint_lines(self, text: str) -> list:
        return sorted(v["line"] for v in self._lint.lint(text) if v["rule_id"] == "ERR-035")

    def _verify_lines(self, text: str) -> list:
        return sorted(ln for ln, _what in _v.empty_stages(text))

    def test_the_lexers_agree(self):
        for text in self._VECTOR:
            for esc in ("pairs", "quote", "none"):
                with self.subTest(text=text, escapes=esc):
                    self.assertEqual(
                        list(self._lint._xql_spans(text, esc)),
                        list(_v._xql_spans(text, esc)),
                    )
            with self.subTest(text=text):
                self.assertEqual(self._lint._blank_block_comments(text),
                                 _v._blank_block_comments(text))
                self.assertEqual(self._lint._lexically_doubtful_lines(text),
                                 _v._lexically_doubtful_lines(text))

    def test_the_vector_gets_the_same_answer(self):
        fired = 0
        for text in self._VECTOR:
            with self.subTest(text=text):
                lines = self._lint_lines(text)
                self.assertEqual(lines, self._verify_lines(text))
                fired += bool(lines)
        # The vector must exercise both answers, or agreement is vacuous.
        self.assertGreaterEqual(fired, 10)
        self.assertGreaterEqual(len(self._VECTOR) - fired, 3)

    def test_every_fixture_gets_the_same_answer(self):
        for path in sorted(FIXTURES.glob("*.xql")):
            text = path.read_text(encoding="utf-8")
            with self.subTest(fixture=path.name):
                self.assertEqual(self._lint_lines(text), self._verify_lines(text))

    def test_the_stage_head_sets_are_one_set(self):
        self.assertEqual(set(self._lint._ERR035_STAGE_HEADS), set(_v._STAGE_HEADS))


def _rule(alter_body: str, head: str = "") -> str:
    return (
        "[MODEL: dataset=demo_raw]\n" + head
        + ("filter\n" if not head else "| filter\n")
        + "    _raw_log != null\n"
        "| alter\n" + alter_body + "\n;\n"
    )


class TestEngineParity(unittest.TestCase):
    """2.18.0: the evaluator diverged from the engine silently (reported by
    the pack-building session, 2026-10-31 and 2026-11-08). Each test here
    fails on 2.17.4 except two guards: test_a_column_named_config_is_not_a_stage
    and test_a_null_operand_reads_as_documented."""

    def test_equality_folds_case(self):
        out = _v.evaluate_rule(_rule(
            '    xdm.event.outcome = if(json_extract_scalar(_raw_log, "$.r") = "SUCCESS", '
            'XDM_CONST.OUTCOME_SUCCESS, XDM_CONST.OUTCOME_FAILED)'), {"r": "success"})
        self.assertEqual(out["xdm.event.outcome"], "XDM_CONST.OUTCOME_SUCCESS")

    def test_regex_operators_and_contains_fold_case(self):
        out = _v.evaluate_rule(_rule(
            '    xdm.event.type = if(json_extract_scalar(_raw_log, "$.m") ~= "^SHOW CONF", "a", "b"),\n'
            '    xdm.event.description = if(json_extract_scalar(_raw_log, "$.m") contains "CONFIG", "c", "d")'),
            {"m": "show config"})
        self.assertEqual(out["xdm.event.type"], "a")
        self.assertEqual(out["xdm.event.description"], "c")

    def test_regextract_folds_case(self):
        # An uppercase class does not restrict a capture to uppercase.
        out = _v.evaluate_rule(_rule(
            '    xdm.event.id = arrayindex(regextract(_raw_log, "id=([A-Z]+)"), 0)'),
            {"_raw_log": "id=abc"})
        self.assertEqual(out["xdm.event.id"], "abc")

    def test_config_case_sensitive_true_keeps_the_strict_branch(self):
        body = ('    xdm.event.id = arrayindex(regextract(_raw_log, "id=([A-Z]+)"), 0),\n'
                '    xdm.event.type = if(_raw_log contains "ID=", "hit", "miss"),\n'
                '    xdm.event.description = if(_raw_log ~= "ID=", "hit", "miss"),\n'
                '    xdm.event.original_event_type = if(_raw_log = "ID=ABC", "hit", "miss")')
        rec = {"_raw_log": "id=abc"}
        strict = _v.evaluate_rule(_rule(body, "config case_sensitive = true\n"), rec)
        self.assertIsNone(strict["xdm.event.id"])
        self.assertEqual(strict["xdm.event.type"], "miss")
        self.assertEqual(strict["xdm.event.description"], "miss")
        self.assertEqual(strict["xdm.event.original_event_type"], "miss")
        folded = _v.evaluate_rule(_rule(body, "config case_sensitive = false\n"), rec)
        self.assertEqual(folded["xdm.event.id"], "abc")
        self.assertEqual(folded["xdm.event.original_event_type"], "hit")

    def test_the_case_mode_reaches_into_arrayfilter(self):
        body = '    xdm.event.tags = arrayfilter(split(_raw_log, ","), "@element" = "A")'
        rec = {"_raw_log": "a,A"}
        self.assertEqual(_v.evaluate_rule(_rule(body), rec)["xdm.event.tags"], ["a", "A"])
        strict = _v.evaluate_rule(_rule(body, "config case_sensitive = true\n"), rec)
        self.assertEqual(strict["xdm.event.tags"], ["A"])

    def test_other_config_options_and_head_lines_are_refused(self):
        for head, words in (
            ("config timeframe = 7d\n", "config option"),
            ("call some_rule\n", "before the first filter or alter"),
            ("[RULE: other]\n", "before the first filter or alter"),
        ):
            with self.subTest(head=head):
                with self.assertRaises(_v.UnsupportedConstruct) as cm:
                    _v.evaluate_rule(_rule('    xdm.event.id = "x"', head), {"a": 1})
                self.assertIn(words, str(cm.exception))
                self.assertIn("line 2", str(cm.exception))

    def test_config_after_the_first_stage_is_refused(self):
        rule = ("[MODEL: dataset=demo_raw]\nfilter _raw_log != null\n"
                "| config case_sensitive = true\n| alter\n    xdm.event.id = \"x\"\n;\n")
        with self.assertRaises(_v.UnsupportedConstruct) as cm:
            _v.evaluate_rule(rule, {"a": 1})
        self.assertIn("config after the first", str(cm.exception))

    def test_a_column_named_config_is_not_a_stage(self):
        out = _v.evaluate_rule(
            "[MODEL: dataset=demo_raw]\nfilter _raw_log != null\n| alter\n"
            "    config = json_extract_scalar(_raw_log, \"$.c\")\n"
            "| alter\n    xdm.event.id = config\n;\n", {"c": "v"})
        self.assertEqual(out["xdm.event.id"], "v")

    def test_json_extract_array_element_keeps_its_quotes(self):
        rec = {"urls": ["http://a.example/x", "http://b.example/y"],
               "target": [{"id": "t1", "displayName": "App"}]}
        out = _v.evaluate_rule(_rule(
            '    xdm.target.url = arrayindex(json_extract_array(_raw_log, "$.urls"), 0),\n'
            '    xdm.event.id = json_extract_scalar(_raw_log, "$.urls[0]"),\n'
            '    xdm.target.resource.id = json_extract_scalar(_raw_log, "$.target[0].id"),\n'
            '    xdm.target.resource.name = arrayindex(arraymap(json_extract_array(_raw_log, "$.target"), '
            'json_extract_scalar("@element", "$.displayName")), 0)'), rec)
        self.assertEqual(out["xdm.target.url"], '"http://a.example/x"')
        self.assertEqual(out["xdm.event.id"], "http://a.example/x")
        self.assertEqual(out["xdm.target.resource.id"], "t1")
        self.assertEqual(out["xdm.target.resource.name"], "App")

    def test_numeric_index_past_the_end_is_null_and_a_wildcard_is_refused(self):
        out = _v.evaluate_rule(_rule(
            '    xdm.event.id = json_extract_scalar(_raw_log, "$.urls[5]")'), {"urls": ["a"]})
        self.assertIsNone(out["xdm.event.id"])
        with self.assertRaises(_v.UnsupportedConstruct):
            _v.evaluate_rule(_rule(
                '    xdm.event.id = json_extract_scalar(_raw_log, "$.urls[*]")'), {"urls": ["a"]})

    def test_json_extract_scalar_array_is_decoded(self):
        out = _v.evaluate_rule(_rule(
            '    xdm.event.tags = json_extract_scalar_array(_raw_log, "$.t")'), {"t": ["a", "b"]})
        self.assertEqual(out["xdm.event.tags"], ["a", "b"])
        with self.assertRaises(_v.UnsupportedConstruct):
            _v.evaluate_rule(_rule(
                '    xdm.event.tags = json_extract_scalar_array(_raw_log, "$.t")'), {"t": [{"a": 1}]})

    def test_trim_strips_spaces_and_is_modelled_as_keeping_tabs(self):
        # Spaces were reported stripped. Whether the engine strips tabs and
        # line breaks is not established; they are modelled as kept, and
        # the docstring lists that as not established.
        out = _v.evaluate_rule(_rule(
            '    xdm.event.id = trim(json_extract_scalar(_raw_log, "$.v"))'), {"v": " \tx\n "})
        self.assertEqual(out["xdm.event.id"], "\tx\n")

    def test_negated_regex_operator(self):
        rule = ("[MODEL: dataset=demo_raw]\nfilter json_extract_scalar(_raw_log, \"$.m\") !~= \"^DEBUG\"\n"
                "| alter\n    xdm.event.id = \"kept\"\n;\n")
        self.assertIsNone(_v.evaluate_rule(rule, {"m": "debug: x"}))
        self.assertEqual(_v.evaluate_rule(rule, {"m": "info: x"}), {"xdm.event.id": "kept"})

    def test_replex(self):
        out = _v.evaluate_rule(_rule(
            '    xdm.event.id = replex(json_extract_scalar(_raw_log, "$.v"), "[A-Z]", "_")'),
            {"v": "a-b"})
        self.assertEqual(out["xdm.event.id"], "_-_")
        with self.assertRaises(_v.UnsupportedConstruct):
            _v.evaluate_rule(_rule(
                '    xdm.event.id = replex(json_extract_scalar(_raw_log, "$.v"), "(a)", "$1")'),
                {"v": "a"})

    def test_concat_with_a_null_argument_is_null(self):
        # K57 (2026-11-08 note): the engine nulled the whole concat; this
        # evaluator printed "a=x m=".
        out = _v.evaluate_rule(_rule(
            '    xdm.event.description = concat("a=", json_extract_scalar(_raw_log, "$.a"), '
            '" m=", json_extract_scalar(_raw_log, "$.m"))'), {"a": "x"})
        self.assertIsNone(out["xdm.event.description"])

    def test_the_docstring_no_longer_promises_never_guessing(self):
        doc = " ".join(_v.__doc__.split())
        self.assertNotIn("never silently guessed", doc)
        self.assertIn("config case_sensitive", doc)
        self.assertIn("NOT a proof", doc)
        # What is reasoned or unknown is named, not left implicit.
        for phrase in ("REASONED and not run on a tenant",
                       "a comparison with a null operand",
                       "whether trim strips tabs or line breaks",
                       "a number's formatting"):
            self.assertIn(phrase, doc)

    def test_text_after_the_model_header_is_read_not_dropped(self):
        # 2.18.0 review: the whole header line was blanked, so a config
        # line written after the ']' was ignored and the rule evaluated
        # folded.
        tail = ('filter _raw_log != null\n| alter\n'
                '    xdm.event.id = if("A" = "a", "fold", "strict")\n;\n')
        strict = _v.evaluate_rule(
            "[MODEL: dataset=demo_raw] config case_sensitive = true\n| " + tail, {"a": 1})
        self.assertEqual(strict["xdm.event.id"], "strict")
        same_line = _v.evaluate_rule("[MODEL: dataset=demo_raw] " + tail, {"a": 1})
        self.assertEqual(same_line["xdm.event.id"], "fold")
        with self.assertRaises(_v.UnsupportedConstruct) as cm:
            _v.evaluate_rule("[MODEL: dataset=demo_raw] whatever junk\n" + tail, {"a": 1})
        self.assertIn("line 1", str(cm.exception))

    def test_a_null_operand_reads_as_documented(self):
        # Not established against the engine; pinned so a change to it is
        # deliberate (see the docstring's list).
        out = _v.evaluate_rule(_rule(
            '    xdm.event.id = if(json_extract_scalar(_raw_log, "$.c") != "", "T", "F"),\n'
            '    xdm.event.type = if(json_extract_scalar(_raw_log, "$.c") ~= "x", "T", "F")'),
            {"a": 1})
        self.assertEqual(out["xdm.event.id"], "T")
        self.assertEqual(out["xdm.event.type"], "F")


class TestBundleVersionReporting(unittest.TestCase):
    def test_lint_rule_reports_a_version(self):
        # A pinned worktree silently keeps an author on the version they
        # started from; nothing else in the authoring path surfaces it.
        v = _load("lint_rule").bundle_version()
        self.assertRegex(v, r"^\d+\.\d+\.\d+$", v)


if __name__ == "__main__":
    unittest.main()


class TestCaseFoldIsStatedAsObserved(unittest.TestCase):
    """2.18.1: one ad hoc query of constants on the owner's tenant,
    2026-11-11, folded case for regextract, ~=, =, contains and replex.
    `!=` and `!~=` are REASONED from them; `in` and the reach of `config
    case_sensitive` are not established. Each vendor quote the bundle sets
    against the observation names the page it is on."""

    _RX_CMD = ("https://cortex-docs.paloaltonetworks.com/xql-command-reference-guide/"
               "readme/functions/regextract")
    _RP_CMD = ("https://cortex-docs.paloaltonetworks.com/xql-command-reference-guide/"
               "readme/functions/replex")
    _RX_XDR = ("https://cortex-docs.paloaltonetworks.com/cortex-xdr-3.x/"
               "cortex-xdr-3.x-documentation/cortex-xdr-xql/functions/regextract")

    def _quoted_beside(self, text, quote, url):
        text = " ".join(text.split())
        i = text.index(quote)
        self.assertIn(url, text[i:i + len(quote) + 260], quote)

    def test_the_verifier_docstring(self):
        doc = _v.__doc__
        case = " ".join(doc[doc.index("  * Case."):doc.index("  * End of text.")].split())
        self.assertIn("OBSERVED", case)
        self.assertIn("2026-11-11", case)
        self.assertIn("`=`, `~=`, `contains`, regextract and replex fold case", case)
        self.assertIn("`!=` and `!~=` fold too, which is REASONED", case)
        self._quoted_beside(case, "Regular expression matching is case-sensitive by default", self._RX_CMD)
        self._quoted_beside(case, "By default, regex patterns are case-sensitive", self._RP_CMD)
        flat = " ".join(doc.split())
        self.assertIn("what `in` does with case", flat)
        self.assertIn("what `config case_sensitive = true` reaches", flat)
        self._quoted_beside(doc, "uses RE2 for", self._RX_XDR)

    def test_the_language_page(self):
        page = (bundle_root() / "references" / "xql-language.md").read_text(encoding="utf-8")
        sec = " ".join(page[page.index("### Matching is case-insensitive by default"):
                            page.index("### Case can never qualify a capture")].split())
        self.assertIn("OBSERVED for those five operators", sec)
        self.assertIn("`!=` and `!~=` are not part of it", sec)
        self.assertIn("What `in` does with case is not established", sec)
        self._quoted_beside(sec, "Regular expression matching is case-sensitive by default", self._RX_CMD)
        self._quoted_beside(sec, "By default, regex patterns are case-sensitive", self._RP_CMD)
        re2 = page[page.index("### The regex engine is RE2"):page.index("### Escape a metacharacter once")]
        self._quoted_beside(re2, "uses RE2 for its regular expression implementation", self._RX_XDR)
        self._quoted_beside(re2, "XQL uses the RE2 regular expression implementation", self._RP_CMD)
        self._quoted_beside(re2, "By default, regex patterns are case-sensitive", self._RP_CMD)

    def test_the_folds_the_docs_state(self):
        env = {"s": "Local-IP:192.0.2.1"}

        def ev(expr):
            return _v.Evaluator(env).eval(_v.parse_expr(expr))
        self.assertEqual(ev('regextract(s, "local-ip:(\\S+)")'), ["192.0.2.1"])
        self.assertIs(ev('s ~= "local-ip:"'), True)
        self.assertIs(ev('s = "local-ip:192.0.2.1"'), True)
        self.assertIs(ev('s contains "local-ip"'), True)
        self.assertEqual(ev('replex(s, "local-ip", "X")'), "X:192.0.2.1")
        self.assertIs(ev('s != "local-ip:192.0.2.1"'), False)
        self.assertIs(ev('s !~= "local-ip:"'), False)
        self.assertIs(ev('s in arraycreate("local-ip:192.0.2.1", "z")'), False)
        self.assertIs(ev('s in arraycreate("Local-IP:192.0.2.1", "z")'), True)


class TestRe2AsciiClasses(unittest.TestCase):
    """2.18.1 review (F6): RE2's \\d, \\s and \\w are ASCII; Python's are
    Unicode. The verifier now gives them the ASCII sets, and reads RE2's
    \\x{FEFF} spelling of a code point."""

    def test_ascii_sets(self):
        self.assertEqual(_v._re2_pattern(r"\d\s\w"), "[0-9][\\t\\n\\f\\r ][0-9A-Za-z_]")
        self.assertEqual(_v._re2_pattern(r"[^\s<]"), "[^\\t\\n\\f\\r <]")
        self.assertEqual(_v._re2_pattern(r"\S\D\W"), "[^\\t\\n\\f\\r ][^0-9][^0-9A-Za-z_]")
        self.assertEqual(_v._re2_pattern(r"\x{FEFF}"), "\\U0000FEFF")
        # Not a hex code: left as written, for Python to refuse.
        self.assertEqual(_v._re2_pattern(r"\x{zz}"), r"\x{zz}")

    def test_a_hyphen_after_an_expanded_class_stays_literal(self):
        # 2.18.1 re-review (F12): RE2 reads '-' after a Perl class as a
        # literal. The ASCII expansion ends on one character, which Python
        # read as the start of a range.
        ev = lambda expr, env: _v.Evaluator(env).eval(_v.parse_expr(expr))
        self.assertEqual(ev('regextract(u, "[\\s-x]+")', {"u": "a-b x"}), ["-", " x"])
        self.assertEqual(ev('regextract(u, "[\\w-~]+")', {"u": "a-b`c{d}"}), ["a-b", "c", "d"])
        self.assertEqual(_v._re2_pattern(r"[\s-x]"), "[\\t\\n\\f\\r \\-x]")
        self.assertEqual(_v._re2_pattern(r"[\w-~]"), "[0-9A-Za-z_\\-~]")
        # A '-' last in the class, or already escaped, is unchanged.
        self.assertEqual(_v._re2_pattern(r"[\d-]"), "[0-9-]")
        self.assertEqual(_v._re2_pattern(r"[\d\-]"), "[0-9\\-]")

    def test_a_perl_class_as_a_range_end_is_refused(self):
        # Split review (F23): RE2 refuses `[+-\d]`; expanded, it became the
        # Python range '+'..'0' and matched something else.
        for pattern in (r"[+-\d]", r"[a-\S]", r"x[_-\w]", r"[\.-\d]", r"[]-\d]",
                        r"[--\d]", r"[a-z--\d]", r"[\w--\d]", r"[\x{41}-\d]",
                        r"[\x41-\d]"):
            with self.subTest(pattern=pattern):
                with self.assertRaises(_v.UnsupportedConstruct):
                    _v._re2_pattern(pattern)
        # A '-' first in the class, or escaped, is a literal and is kept.
        self.assertEqual(_v._re2_pattern(r"[-\d]"), "[-0-9]")
        self.assertEqual(_v._re2_pattern(r"[a\-\d]"), "[a\\-0-9]")

    def test_a_dash_after_a_range_or_a_perl_class_is_a_literal(self):
        # Split re-review (F1): the range-end guard refused any Perl class
        # after an unescaped '-'. RE2 reads a '-' after a completed range,
        # or after a Perl class, as a literal, so these are valid and are
        # read as RE2 reads them; only a '-' after a single character opens
        # a range.
        ev = lambda expr, env: _v.Evaluator(env).eval(_v.parse_expr(expr))
        for pattern, value, want in (
            (r"([a-z-\d]+)", "ab-12 x", "ab-12"),
            (r"([0-9-\s]+)", "x1 -2x", "1 -2"),
            (r"([A-F-\d]+)", "AB-12x", "AB-12"),
            (r"([\w-\d]+)", "ab-12 x", "ab-12"),
            (r"([\d-\w]+)", "ab-12 x", "ab-12"),
            (r"([\s-\d]+)", "x1 -2x", "1 -2"),
            (r"([\x{41}-\x{46}-\d]+)", "xAB-12x", "AB-12"),
        ):
            with self.subTest(pattern=pattern):
                got = ev('regextract(u, "%s")' % pattern, {"u": value})
                self.assertEqual(got[0], want)
        # The literal '-' after a Perl class can itself start a range.
        self.assertEqual(_v._re2_pattern(r"[\w--z]"), "[0-9A-Za-z_\\--z]")

    def test_non_ascii_whitespace_and_digits_do_not_match(self):
        ev = lambda expr, env: _v.Evaluator(env).eval(_v.parse_expr(expr))
        self.assertEqual(ev('regextract(u, "a\\s(\\S+)")', {"u": "a\u00a0b a c"}), ["c"])
        self.assertEqual(ev('regextract(u, "(\\d+)")', {"u": "\u0661\u0662 34"}), ["34"])


class TestDollarIsEndOfText(unittest.TestCase):
    """2.18.1 (T2a, 2026-11-11 note): the vendor documents RE2 for XQL
    regular expressions, and RE2 reads `$` as the end of the text only,
    while Python's `$` also matches before a final newline. An unescaped
    `$` outside a character class is compiled as `\\Z`."""

    def _eval(self, expr: str, env: dict):
        return _v.Evaluator(env).eval(_v.parse_expr(expr))

    def test_tilde_equals_does_not_match_before_a_final_newline(self):
        self.assertIs(self._eval('u ~= "x$"', {"u": "x\n"}), False)
        self.assertIs(self._eval('u ~= "x$"', {"u": "x"}), True)
        self.assertIs(self._eval('u !~= "x$"', {"u": "x\n"}), True)
        self.assertIs(self._eval('u !~= "x$"', {"u": "x"}), False)

    def test_the_machine_account_anchor(self):
        self.assertIs(self._eval('u ~= "\\$$"', {"u": "HOST$"}), True)
        self.assertIs(self._eval('u ~= "\\$$"', {"u": "HOST$\n"}), False)

    def test_regextract_and_replex(self):
        self.assertEqual(self._eval('regextract(u, "(\\d+)$")', {"u": "ab12\n"}), [])
        self.assertEqual(self._eval('regextract(u, "(\\d+)$")', {"u": "ab12"}), ["12"])
        self.assertEqual(self._eval('replex(u, "b$", "X")', {"u": "ab\n"}), "ab\n")
        self.assertEqual(self._eval('replex(u, "b$", "X")', {"u": "ab"}), "aX")

    def test_a_dollar_in_a_class_or_escaped_is_a_literal(self):
        self.assertIs(self._eval('u ~= "[$]x"', {"u": "a$x"}), True)
        self.assertIs(self._eval('u ~= "^[^$]+$"', {"u": "a$x"}), False)
        self.assertIs(self._eval('u ~= "\\$x"', {"u": "a$x"}), True)
        self.assertEqual(_v._re2_pattern(r"[$]\$$"), r"[$]\$\Z")
        self.assertEqual(_v._re2_pattern(r"[]$]$"), r"[]$]\Z")

    def test_the_multiline_flag_keeps_end_of_line(self):
        self.assertIs(self._eval('u ~= "(?m)a$"', {"u": "a\nb"}), True)
        self.assertEqual(_v._re2_pattern(r"(?m:a$)b$"), r"(?m:a$)b\Z")
        self.assertEqual(_v._re2_pattern(r"(?i)a$"), r"(?i)a\Z")

    def test_the_docstring_cites_the_vendor(self):
        doc = _v.__doc__ + _v._re2_pattern.__doc__
        self.assertIn("uses RE2 for its regular expression implementation", doc)
        self.assertIn("cortex-docs.paloaltonetworks.com", doc)
        self.assertIn("DOCUMENTED", doc)


class TestPrependCheckRelayForms(unittest.TestCase):
    """2.18.1 (T2b, 2026-11-11 note): the relay prefix was BSD-only, so a
    capture keyed on an RFC 5424 header was never tested against a relay
    that writes one. Each record is now evaluated behind both header
    forms. The BSD form stays MANDATORY, as in 2.18.0; the RFC 5424 form is
    ADVISORY in 2.18.1, reported under its own key and never changing the
    exit code, because the 2.18.0-design Stage 0 reads an RFC 5424 relay's
    host and the anchored Stage 0 is deferred to 2.18.2."""

    _ORIGIN_5424 = "<134>1 2026-06-30T12:00:04Z originhost app 1 - - login ok"
    _ORIGIN_BSD = "<34>Jun 30 12:00:04 originhost sshd[1]: login ok"
    # First match on an RFC 5424 header: survives a BSD relay header, not
    # an RFC 5424 one.
    _FIRST_5424 = (
        "[MODEL: dataset=x_raw]\n"
        "filter\n    _raw_log != null\n"
        "| alter\n"
        '    tmp_host = arrayindex(regextract(_raw_log, '
        '"<\\d{1,3}>\\d\\s+\\d{4}-\\d{2}-\\d{2}T[\\d:.+\\-]+Z?\\s+(\\S+)"), 0)\n'
        "| alter\n"
        "    xdm.observer.name = tmp_host\n;\n"
    )

    def _cli(self, rule: str, lines: list, *extra: str):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            rp = Path(d) / "r.xql"
            rp.write_text(rule, encoding="utf-8")
            sp = Path(d) / "s.jsonl"
            sp.write_text("".join(json.dumps({"_raw_log": ln}) + "\n" for ln in lines),
                          encoding="utf-8")
            return subprocess.run(
                [sys.executable, str(SCRIPTS / "verify_rule.py"), str(rp), str(sp), *extra],
                capture_output=True, text=True, check=False)

    def test_both_header_forms_are_exercised(self):
        forms = dict(_v._RELAY_PREFIXES)
        self.assertEqual(set(forms), {"rfc3164", "rfc5424"})
        self.assertEqual(forms["rfc3164"], _v._RELAY_PREFIX)
        self.assertEqual(forms["rfc5424"],
                         "<13>1 2026-01-01T00:00:00Z relay-host relayd 1 - - ")
        self.assertEqual(_v.prepend_relay(self._ORIGIN_5424, forms["rfc5424"]),
                         forms["rfc5424"] + self._ORIGIN_5424)
        self.assertEqual((_v._MANDATORY_FORM, _v._ADVISORY_FORM), ("rfc3164", "rfc5424"))

    def test_a_difference_behind_the_5424_relay_is_advisory_only(self):
        recs = [{"_raw_log": self._ORIGIN_5424}]
        self.assertEqual(_v.prepend_check(self._FIRST_5424, recs), [])
        self.assertEqual(
            [(d["form"], d["field"], d["direct"], d["relayed"])
             for d in _v.prepend_check_advisory(self._FIRST_5424, recs)],
            [("rfc5424", "xdm.observer.name", "originhost", "relay-host")])

    def test_a_difference_behind_the_bsd_relay_is_mandatory(self):
        diffs = _v.prepend_check(TestPrependCheck._FRAGILE,
                                 [{"_raw_log": TestPrependCheck._LINE}])
        self.assertTrue(diffs)
        self.assertEqual({d["form"] for d in diffs}, {"rfc3164"})

    def test_text_output_reports_each_form(self):
        mandatory, advisory = _v.prepend_check_forms(
            self._FIRST_5424, [{"_raw_log": self._ORIGIN_5424}])
        text = _v._format_prepend_check(mandatory, 1, advisory)
        self.assertRegex(text, r"rfc3164 relay header .*\(MANDATORY\) ---\noutput identical")
        self.assertIn("ADVISORY: the rfc5424 relay header", text)
        self.assertIn("1 difference(s), which do not change the exit code", text)
        self.assertIn("[rfc5424]", text)
        self.assertIn("2.18.2", text)

    def test_the_cli_exit_code_follows_the_bsd_form_only(self):
        for fmt in ("json", "text"):
            with self.subTest(format=fmt):
                cp = self._cli(self._FIRST_5424, [self._ORIGIN_5424],
                               "--prepend-check", "--format", fmt)
                self.assertEqual(cp.returncode, 0, cp.stdout + cp.stderr)
        out = json.loads(self._cli(self._FIRST_5424, [self._ORIGIN_5424],
                                   "--prepend-check").stdout)
        self.assertEqual(out["prepend_check"], [])
        adv = out["prepend_check_advisory"]
        self.assertEqual(adv["form"], "rfc5424")
        self.assertIs(adv["changes_exit_code"], False)
        self.assertEqual([d["relayed"] for d in adv["differences"]], ["relay-host"])
        self.assertIn("deferred to 2.18.2", adv["note"])
        cp = self._cli(TestPrependCheck._FRAGILE, [TestPrependCheck._LINE], "--prepend-check")
        self.assertEqual(cp.returncode, 1, cp.stdout)

    def test_the_page_stage0_passes_the_bsd_form_and_differs_behind_5424(self):
        # What the 2.18.1 note on the page states, pinned: Stage 0 reads the
        # origin behind the BSD relay, and the relay's host behind an RFC
        # 5424 one, which is why that form is advisory.
        page = (bundle_root() / "references" / "syslog-envelope.md").read_text(encoding="utf-8")
        block = next(b for b in re.findall(r"```[^\n]*\n(.*?)```", page, re.S)
                     if b.startswith("filter") and "tmp_syslog_host_raw" in b)
        rule = ("[MODEL: dataset=x_raw]\n" + block
                + "| alter\n    xdm.observer.name = tmp_syslog_host\n;\n")
        recs = [{"_raw_log": self._ORIGIN_5424}, {"_raw_log": self._ORIGIN_BSD}]
        mandatory, advisory = _v.prepend_check_forms(rule, recs)
        self.assertEqual(mandatory, [])
        self.assertEqual([(d["record"], d["field"], d["relayed"]) for d in advisory],
                         [(0, "xdm.observer.name", "relay-host"),
                          (1, "xdm.observer.name", "relay-host")])

    _ADVISORY_ONLY_ERROR = (
        "[MODEL: dataset=x_raw]\n"
        "filter\n    _raw_log != null\n"
        "| alter\n"
        '    tmp_v = arrayindex(regextract(_raw_log, "relayd (\\d+)"), 0),\n'
        '    tmp_h = arrayindex(regextract(_raw_log, "^<\\d{1,3}>\\w{3}\\s+\\d+\\s\\S+\\s(\\S+)"), 0)\n'
        "| alter\n"
        '    tmp_a = arraymap(tmp_v, "@element")\n'
        "| alter\n"
        "    xdm.observer.name = tmp_h,\n"
        "    xdm.event.description = to_string(tmp_a)\n;\n"
    )

    def test_an_error_only_behind_the_5424_relay_is_advisory(self):
        # Split review (F2): the three forms were evaluated in one try, so
        # a construct that failed only on the RFC 5424-relayed text failed
        # the run, skipped that record's BSD comparison and suppressed the
        # no-record-modelled verdict.
        line = "<34>Jun 30 12:00:04 originhost sshd[1]: login ok"
        mandatory, advisory = _v.prepend_check_forms(self._ADVISORY_ONLY_ERROR, [{"_raw_log": line}])
        self.assertEqual([(d["form"], d["field"]) for d in mandatory],
                         [("rfc3164", "xdm.observer.name")])
        self.assertEqual([(d["form"], d["field"], bool(d.get("error"))) for d in advisory],
                         [("rfc5424", None, True)])
        # A rule whose only finding is that advisory error exits 0.
        robust = self._ADVISORY_ONLY_ERROR.replace(
            '"^<\\d{1,3}>\\w{3}\\s+\\d+\\s\\S+\\s(\\S+)"', '"login (\\S+)"')
        cp = self._cli(robust, [line], "--prepend-check")
        self.assertEqual(cp.returncode, 0, cp.stdout + cp.stderr)
        out = json.loads(cp.stdout)
        self.assertEqual(out["prepend_check"], [])
        self.assertEqual([d["form"] for d in out["prepend_check_advisory"]["differences"]], ["rfc5424"])

    def test_a_token_anchored_rule_is_identical_in_both_forms(self):
        mandatory, advisory = _v.prepend_check_forms(
            TestPrependCheck._ROBUST, [{"_raw_log": TestPrependCheck._LINE}])
        self.assertEqual((mandatory, advisory), ([], []))


class TestPrependCheckRefusesEqualEmptiness(unittest.TestCase):
    """2.18.1 (T2c, 2026-11-11 note): --prepend-check exited 0 when every
    record landed on GOCORTEX_UNMODELLED in every arrival form. Equal
    emptiness proves nothing about relay tolerance, so with
    --prepend-check it is reported and exits non-zero when no record is
    modelled in the mandatory comparison, direct or behind the BSD relay;
    the default run is unchanged."""

    _LINE = "<190>Jul 21 08:17:44 rtr01 sshd[123]: Accepted password for alice"

    @staticmethod
    def _rule(token: str) -> str:
        return (
            "[MODEL: dataset=x_raw]\n"
            "filter\n    _raw_log != null\n"
            "| alter\n"
            f'    tmp_t = arrayindex(regextract(_raw_log, "{token}"), 0)\n'
            "| alter\n"
            "    xdm.event.original_event_type = "
            'coalesce(tmp_t, "GOCORTEX_UNMODELLED")\n;\n'
        )

    def _cli(self, rule: str, lines: list, *extra: str):
        return TestPrependCheckRelayForms._cli(self, rule, lines, *extra)

    def test_every_record_on_the_catch_all_is_reported(self):
        diffs = _v.prepend_check(self._rule("NOPE=(\\S+)"),
                                 [{"_raw_log": self._LINE}] * 2)
        self.assertEqual([d["field"] for d in diffs], [_v._UNMODELLED_FIELD])
        self.assertEqual(diffs[0]["records"], 2)
        text = _v._format_prepend_check(diffs, 2)
        self.assertIn("No record was modelled, direct or behind the BSD relay", text)

    def test_every_record_dropped_is_reported(self):
        rule = ("[MODEL: dataset=x_raw]\nfilter\n    _raw_log = \"never\"\n"
                "| alter\n    xdm.event.id = \"a\"\n;\n")
        diffs = _v.prepend_check(rule, [{"_raw_log": self._LINE}])
        self.assertEqual([d["field"] for d in diffs], [_v._UNMODELLED_FIELD])

    def test_one_modelled_record_is_enough(self):
        diffs = _v.prepend_check(self._rule("password for (\\S+)"),
                                 [{"_raw_log": self._LINE}, {"_raw_log": "<13>x"}])
        self.assertEqual(diffs, [])

    def test_a_record_modelled_only_behind_the_5424_relay_does_not_count(self):
        # The verdict is the mandatory comparison's: a record the rule
        # classifies only behind the advisory header is not modelled there.
        rule = self._rule("relayd 1 (-)")
        self.assertEqual([d["field"] for d in _v.prepend_check(rule, [{"_raw_log": self._LINE}])],
                         [_v._UNMODELLED_FIELD])

    def test_the_verdict_text_claims_only_what_was_tested(self):
        diffs = _v.prepend_check(self._rule("NOPE=(\\S+)"), [{"_raw_log": self._LINE}])
        text = _v._format_prepend_check(diffs, 1)
        self.assertNotIn("nothing was extracted", text)
        self.assertIn("--coverage", text)

    def test_a_field_null_in_every_form_still_passes(self):
        # Pinned as the documented limit: no sentinel, nothing extracted.
        rule = ("[MODEL: dataset=x_raw]\nfilter\n    _raw_log != null\n| alter\n"
                '    tmp_u = arrayindex(regextract(_raw_log, "NOPE=(\\S+)"), 0)\n'
                "| alter\n    xdm.source.user.username = tmp_u\n;\n")
        self.assertEqual(_v.prepend_check(rule, [{"_raw_log": self._LINE}]), [])

    def test_a_multi_block_file_without_dataset_notes_rather_than_fails(self):
        import tempfile
        other = self._rule("NOPE=(\\S+)").replace("x_raw", "y_raw")
        good = self._rule("password for (\\S+)")
        with tempfile.TemporaryDirectory() as d:
            rp = Path(d) / "r.xql"
            rp.write_text(good + "\n" + other, encoding="utf-8")
            sp = Path(d) / "s.jsonl"
            sp.write_text(json.dumps({"_raw_log": self._LINE}) + "\n", encoding="utf-8")
            base = [sys.executable, str(SCRIPTS / "verify_rule.py"), str(rp), str(sp), "--prepend-check"]
            cp = subprocess.run(base + ["--format", "text"], capture_output=True, text=True, check=False)
            self.assertEqual(cp.returncode, 0, cp.stdout)
            self.assertIn("note [y_raw]", cp.stdout)
            cp = subprocess.run(base + ["--dataset", "y_raw"], capture_output=True, text=True, check=False)
            self.assertEqual(cp.returncode, 1, cp.stdout)

    def test_a_multi_block_file_no_block_of_which_models_the_sample_fails(self):
        # 2.18.1 re-review (F10): every block's verdict went to a note, so
        # a file that classified nothing exited 0 without --dataset.
        import tempfile
        one = self._rule("NOPE=(\\S+)")
        two = one.replace("x_raw", "y_raw")
        with tempfile.TemporaryDirectory() as d:
            rp = Path(d) / "r.xql"
            rp.write_text(one + "\n" + two, encoding="utf-8")
            sp = Path(d) / "s.jsonl"
            sp.write_text(json.dumps({"_raw_log": self._LINE}) + "\n", encoding="utf-8")
            base = [sys.executable, str(SCRIPTS / "verify_rule.py"), str(rp), str(sp), "--prepend-check"]
            for fmt in ("text", "json"):
                with self.subTest(format=fmt):
                    cp = subprocess.run(base + ["--format", fmt], capture_output=True, text=True, check=False)
                    self.assertEqual(cp.returncode, 1, cp.stdout)
                    self.assertIn("no block of this file models any record", cp.stderr)
            # Without --prepend-check the run is unchanged.
            cp = subprocess.run(base[:-1], capture_output=True, text=True, check=False)
            self.assertEqual(cp.returncode, 0, cp.stderr)

    def test_the_cli_exits_one_with_prepend_check_only(self):
        rule = self._rule("NOPE=(\\S+)")
        cp = self._cli(rule, [self._LINE], "--prepend-check")
        self.assertEqual(cp.returncode, 1, cp.stderr)
        self.assertEqual(json.loads(cp.stdout)["prepend_check"][0]["field"],
                         _v._UNMODELLED_FIELD)
        cp = self._cli(rule, [self._LINE], "--prepend-check", "--format", "text")
        self.assertEqual(cp.returncode, 1, cp.stderr)
        self.assertIn("No record was modelled, direct or behind the BSD relay", cp.stdout)
        cp = self._cli(rule, [self._LINE])
        self.assertEqual(cp.returncode, 0, cp.stderr)


class TestEmptyAssignmentRefused(unittest.TestCase):
    """2.18.1 (T1, 2026-11-11 note): a stray `,,` in an alter stage. The
    splitter dropped the empty item without a word, so the rule printed a
    map byte-identical to the clean rule's. It is refused now, naming the
    line of the comma that closes the empty item."""

    _HEAD = "[MODEL: dataset=acme_demo_raw]\nfilter\n    _raw_log != null\n"
    _REC = {"_raw_log": "x=1 y=2"}

    def _rule(self, body: str) -> str:
        return (self._HEAD + "| alter\n" + body
                + "| alter\n    xdm.event.id = tmp_x\n;\n")

    def _refused(self, rule: str) -> str:
        with self.assertRaises(_v.MalformedRule) as cm:
            _v.evaluate_rule(rule, self._REC)
        return str(cm.exception)

    def test_a_stray_double_comma_is_refused_with_its_line(self):
        msg = self._refused(self._rule(
            '    tmp_x = arrayindex(regextract(_raw_log, "x=(\\d+)"), 0),,\n'
            '    tmp_y = arrayindex(regextract(_raw_log, "y=(\\d+)"), 0)\n'))
        self.assertIn("line 5", msg)
        self.assertIn("empty item", msg)
        self.assertIn("WARN-060", msg)

    def test_the_line_is_that_of_the_closing_comma(self):
        msg = self._refused(self._rule(
            '    tmp_x = arrayindex(regextract(_raw_log, "x=(\\d+)"), 0),\n'
            "    // removed\n"
            "    ,\n"
            '    tmp_y = "a"\n'))
        self.assertIn("line 7", msg)

    def test_the_clean_rule_still_evaluates(self):
        out = _v.evaluate_rule(self._rule(
            '    tmp_x = arrayindex(regextract(_raw_log, "x=(\\d+)"), 0),\n'
            '    tmp_y = "a,,b"\n'), self._REC)
        self.assertEqual(out, {"xdm.event.id": "1"})

    def test_the_splitter_itself_refuses(self):
        with self.assertRaises(_v.MalformedRule):
            _v._split_assignments("a = 1,, b = 2")
        with self.assertRaises(_v.MalformedRule) as cm:
            _v._split_assignments("a = 1,\n ,\n b = 2", line=10)
        self.assertIn("line 11", str(cm.exception))
        self.assertEqual(_v._split_assignments('a = "x,,y", b = f(1, 2)'),
                         ['a = "x,,y"', "b = f(1, 2)"])

    def test_cli_exits_one_with_the_file_line(self):
        import tempfile
        rule = ("[MODEL: dataset=b_raw]\nfilter\n    _raw_log != null\n"
                "| alter\n    xdm.event.id = \"b\"\n;\n\n"
                + (FIXTURES / "warn060_empty_item.xql").read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as d:
            rule_path = Path(d) / "r.xql"
            rule_path.write_text(rule, encoding="utf-8")
            sample = Path(d) / "s.jsonl"
            sample.write_text('{"_raw_log": "user=alice src=10.0.0.1"}\n', encoding="utf-8")
            cp = subprocess.run(
                [sys.executable, str(SCRIPTS / "verify_rule.py"),
                 str(rule_path), str(sample), "--dataset", "acme_demo_raw"],
                capture_output=True, text=True, check=False)
        self.assertEqual(cp.returncode, 1, cp.stdout)
        # The fixture names line 15 of its own file; seven lines precede it.
        self.assertIn("line 22", cp.stderr)
        self.assertIn("empty item", cp.stderr)


class TestEmptyFirstOrLastItemRefused(unittest.TestCase):
    """2.18.1 review (F11, F16): a comma straight after `alter`, or one left
    before the next `|` when a stage's last assignment is deleted, is an
    empty item too, and was dropped without a word."""

    _HEAD = "[MODEL: dataset=acme_demo_raw]\nfilter\n    _raw_log != null\n"

    def test_trailing_and_leading_commas_are_refused_with_their_line(self):
        for body, line in (
            ('| alter\n    tmp_x = "1",\n    tmp_y = "2",\n| alter\n    xdm.event.id = tmp_x\n;\n', 6),
            ('| alter\n    , tmp_x = "1",\n    tmp_y = "2"\n| alter\n    xdm.event.id = tmp_x\n;\n', 5),
            ('| alter\n    tmp_x = "1"\n| alter\n    xdm.event.id = tmp_x,\n;\n', 7),
        ):
            with self.subTest(body=body):
                with self.assertRaises(_v.MalformedRule) as cm:
                    _v.evaluate_rule(self._HEAD + body, {"_raw_log": "x"})
                self.assertIn(f"line {line}", str(cm.exception))

    def test_a_clean_stage_and_a_body_of_commas_alone_are_not_items(self):
        self.assertEqual(_v._empty_item_ends('a = 1,\n b = 2'), [])
        self.assertEqual(_v._empty_item_ends(' , '), [])


def test_a_raw_syslog_corpus_is_wrapped_rather_than_refused(tmp_path):
    """A pack-building sample collector writes `<dataset>.log` as raw lines, and this verifier
    refused it -- so this bundle's tool could not read the file a pack-building tool produces,
    for the source family this bundle documents at greatest length.

    Wrapping is not a convenience. `_raw_log` is what the ingest path presents to a MODEL rule
    for an unparsed source, so a wrapped line is closer to what the rule will actually see than
    a hand-built JSON object is. Reported by a consuming session that had been wrapping the file
    by hand to get an answer.
    """
    rule = tmp_path / "r.xif"
    rule.write_text('[MODEL: dataset = t_raw]\n'
                    'alter tmp_c = arrayindex(regextract(_raw_log, "cmd=(\\S+)"), 0)\n'
                    '| alter xdm.target.process.command_line = tmp_c;\n', encoding="utf-8")
    sample = tmp_path / "t.log"
    sample.write_text("<14>Jun 19 09:51:59 h d[1]: cmd=show\n"
                      "<14>Jun 19 09:52:00 h d[2]: cmd=write\n", encoding="utf-8")
    r = subprocess.run([sys.executable, str(SCRIPTS / "verify_rule.py"),
                        str(rule), str(sample)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert "RAW LINE" in r.stderr, "the wrap must be announced, never silent"
    assert "show" in r.stdout and "write" in r.stdout, \
        f"the rule did not run over the wrapped lines: {r.stdout[:300]}"


def test_a_malformed_json_sample_is_still_refused(tmp_path):
    """The raw-line fallback must not swallow a genuinely broken JSON file. A sample that OPENS
    like JSON and then fails is a typo in a structured sample, not a syslog corpus."""
    rule = tmp_path / "r.xif"
    rule.write_text("[MODEL: dataset = t_raw]\nalter xdm.event.type = \"x\";\n", encoding="utf-8")
    sample = tmp_path / "s.json"
    sample.write_text('{"a": 1\n', encoding="utf-8")
    r = subprocess.run([sys.executable, str(SCRIPTS / "verify_rule.py"),
                        str(rule), str(sample)], capture_output=True, text=True)
    assert r.returncode == 2
    assert "not valid JSON" in r.stderr


class TestObserverCheck(unittest.TestCase):
    """``--observer``: the observer law at runtime (references/hard-rules.md).
    Report-only: per original_event_type, the records where an XTI value
    equals xdm.observer.name or a header host, as supplied and behind a
    relay whose hostname is an address, outside the declared classes. It
    sees what ERR-037 cannot -- a payload token naming the device -- and
    never changes the exit code. Every value is fictional."""

    RULE = (
        "{header}"
        "[MODEL: dataset=probe_raw]\n"
        "filter\n    _raw_log != null\n"
        "| alter\n"
        r'    tmp_host = arrayindex(regextract(_raw_log, "^.*<\d{{1,3}}>[A-Za-z]{{3}}'
        r'\s+\d+\s+[\d:]+\s+(\S+)\s"), 0),' "\n"
        r'    tmp_local = arrayindex(regextract(_raw_log, "local (\S+)"), 0),' "\n"
        r'    tmp_client = arrayindex(regextract(_raw_log, "from (\S+)"), 0),' "\n"
        r'    tmp_evt = arrayindex(regextract(_raw_log, "%(\w+-\d-\w+)"), 0)' "\n"
        "| alter\n"
        "    xdm.observer.name = tmp_host,\n"
        "    xdm.event.original_event_type = tmp_evt,\n"
        "    xdm.source.ipv4 = tmp_client,\n"
        "    xdm.target.ipv4 = tmp_local\n;\n"
    )
    LINES = [
        "<134>Jan 11 10:00:00 192.0.2.10 sshd: %SEC-6-LOGIN local 192.0.2.10 from 203.0.113.5",
        "<134>Jan 11 10:00:01 192.0.2.10 ipsec: %SEC-6-FLOW local 192.0.2.10 from 203.0.113.6",
    ]

    def _rep(self, header: str = "") -> dict:
        records = [{"_raw_log": ln} for ln in self.LINES]
        return _v.observer_check(self.RULE.format(header=header), records)

    def test_a_payload_token_naming_the_device_is_counted(self):
        # ERR-037 cannot see this: tmp_local is a payload token. On the
        # LOGIN it is the O6 leak; on the FLOW it is G3, undeclared here.
        hits = sorted((h["original_event_type"], h["field"], h["state"])
                      for h in self._rep()["hits"] if h["form"] == "direct")
        self.assertEqual(hits, [
            ("SEC-6-FLOW", "xdm.target.ipv4", "outside the declared classes"),
            ("SEC-6-LOGIN", "xdm.target.ipv4", "outside the declared classes")])

    def test_a_declared_class_is_reported_as_declared(self):
        # G3 is for a flow or tunnel record: the device's own interface,
        # named by a payload token, as the tunnel's local end. A login INTO
        # the device is never G3 (O6), so it stays outside.
        header = ("// OBSERVER AS PARTY\n"
                  "//   xdm.target.ipv4       -- gate tmp_is_flow; class SEC-6-FLOW; "
                  "role G3\n\n")
        hits = sorted((h["original_event_type"], h["state"])
                      for h in self._rep(header)["hits"] if h["form"] == "direct")
        self.assertEqual(hits, [("SEC-6-FLOW", "declared"),
                                ("SEC-6-LOGIN", "outside the declared classes")])

    def test_a_description_of_the_class_matches_nothing(self):
        # The class is the event type value, matched exactly.
        header = ("// OBSERVER AS PARTY\n"
                  "//   xdm.target.ipv4       -- gate tmp_is_flow; class tunnel records; "
                  "role G3\n\n")
        states = {h["state"] for h in self._rep(header)["hits"] if h["form"] == "direct"}
        self.assertEqual(states, {"outside the declared classes"})

    def test_the_address_named_relay_form_is_evaluated(self):
        forms = {h["form"] for h in self._rep()["hits"]}
        self.assertIn("address-named relay", forms)
        self.assertTrue(_v._OBSERVER_RELAY_PREFIX.startswith("<190>"))
        self.assertIn("198.51.100.77", _v._OBSERVER_RELAY_PREFIX)

    def test_envelope_hosts_reads_both_header_forms_and_a_relay(self):
        self.assertEqual(_v.envelope_hosts("<134>Jan  1 00:00:00 h1 app: x"), ["h1"])
        self.assertEqual(_v.envelope_hosts("<134>Jan 11 00:00:00.123 2026 h2 app: x"), ["h2"])
        self.assertEqual(_v.envelope_hosts("<134>1 2026-01-11T00:00:00Z h3 app 1 - - x"), ["h3"])
        self.assertEqual(
            _v.envelope_hosts("<190>Jan 11 00:00:05 r1 <134>Jan 11 00:00:00 h4 app: x"),
            ["r1", "h4"])
        self.assertEqual(_v.envelope_hosts("<134>1 2026-01-11T00:00:00Z - app 1 - - x"), [])
        self.assertEqual(_v.envelope_hosts({"not": "text"}), [])

    def test_the_local_xti_copy_matches_the_shared_one(self):
        sys.path.insert(0, str(SCRIPTS))
        import _xti  # noqa: PLC0415
        self.assertEqual(_v._XTI_FIELDS, _xti.XTI_FIELDS)

    def test_report_only_exit_code_and_output(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            rp = Path(d) / "r.xql"
            rp.write_text(self.RULE.format(header=""), encoding="utf-8")
            sp = Path(d) / "s.log"
            sp.write_text("\n".join(self.LINES) + "\n", encoding="utf-8")
            cp = subprocess.run(
                [sys.executable, str(SCRIPTS / "verify_rule.py"), str(rp), str(sp),
                 "--observer", "--format", "text"],
                capture_output=True, text=True, check=False)
        self.assertEqual(cp.returncode, 0, cp.stderr)
        self.assertIn("observer check (report-only)", cp.stdout)
        self.assertIn("[CHECK] direct: SEC-6-LOGIN xdm.target.ipv4", cp.stdout)
