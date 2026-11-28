# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Recipe 18 (2.23.0): the vendor log shapes the profiler reads beside the
generic key/value reading, and the captures the scaffold writes for them.

Each shape is held both ways: a sample in the vendor's own shape is read
field by field, and a near miss built to look like it is left as 2.22.0
read it. Each capture the scaffold writes is proved with VALUES through the
offline evaluator, not a match count.

- a field-identifier list: `SrcIPAddr(1003)=v;` and the dash-glued
  `-IfName=x-MACAddr=y` run (H3C Comware);
- a tight `KEY:value;` list with no space after the colon (Huawei);
- a JSON object carried as a value, `jsonCdr={...}` (AudioCodes ARM);
- a pipe table whose titles sit on rows of their own (AudioCodes Mediant),
  signalling and media title rows interleaved included;
- a `#`-separated file (Dialogic XMS).

The near misses include the review probes of the 2.23.0 round: lines of
another format that end in a `|` or `#` list, word-only pipe logs, a JSON
cell in a CSV row, a year in brackets and a lone dashed pair after an
application's tag.

Every sample is fictional: documentation addresses, example.com names and
made-up users.
"""

from __future__ import annotations

import importlib.util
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


_pl = _load("profile_log")
_sr = _load("scaffold_rule")
_lint = _load("lint_rule")
_verify = _load("verify_rule")


def _ws(text: str, name: str = "sample.log") -> dict:
    return _pl.profile(name, text)


def _fixture(name: str) -> dict:
    return _ws((FIXTURES / name).read_text(encoding="utf-8"), name)


def _fields(ws: dict) -> dict:
    return {f["path"]: f for f in ws["fields"]}


def _records(text: str) -> list:
    return _pl.parse_records(text, _pl.detect_format(text))


def _eval(expr: str, line: str):
    """The expression's value on one line, case folded as regextract is."""
    return _verify.Evaluator({"_raw_log": line}, False).eval(_verify.parse_expr(expr))


def _capture(ws: dict, path: str, line: str):
    fields = [f["path"] for f in ws["fields"]]
    folded = [p.lower() for p in fields]
    expr = _sr._extract_expr(
        ws["detected_format"], path, ws.get("kv_shape"), ws.get("columns") or [],
        pin_case=folded.count(path.lower()) > 1, pipe=bool(ws.get("pipe_table")),
        pipe_sets=(ws.get("pipe_table") or {}).get("title_sets"),
    )
    assert expr is not None, path
    return _eval(expr, line)


def _scaffold(ws: dict) -> str:
    return _sr.scaffold(ws, "Example", "Device", "example_device_raw", 1)


def _errors(rule: str) -> list:
    return [f for f in _lint.lint(rule) if f["severity"] == "error"]


# --------------------------------------------------------------------
# Field-identifier lists
# --------------------------------------------------------------------


class TestFieldIdentifierList(unittest.TestCase):
    """`Name(1003)=value;` and the dash-glued `-Key=value` run."""

    def test_comware7_fixture_reads_every_key_by_its_name(self):
        ws = _fixture("h3c_comware_fieldid.log")
        self.assertEqual(ws["detected_format"], "syslog-3164")
        shape = ws["kv_shape"]
        self.assertEqual((shape["pair"], shape["delimiter"], shape["style"]), ("=", ";", "field-id"))
        self.assertEqual(shape["key_ids"]["SrcIPAddr"], ["1003"])
        f = _fields(ws)
        self.assertEqual(len([p for p in f if p != "_message"]), 43)
        self.assertEqual(f["SrcIPAddr"]["type"], "ip")
        self.assertEqual(f["Event"]["sample"], "(8)Session created")
        self.assertEqual(f["Action"]["sample"], "logging,block-source")
        # A braced value reads whole; the keys inside it are not fields.
        self.assertTrue(f["BehaviorContent"]["sample"].startswith("{Account(1103)=user1001,"))
        self.assertNotIn("Account", f)
        # The dash prelude before the list (`-Context=1;`, `-Chassis=1-Slot=5.1;`).
        self.assertEqual(f["Context"]["sample"], "1")
        self.assertEqual(f["Slot"]["sample"], "5.1")
        # No field keeps its identifier in its name.
        self.assertFalse([p for p in f if "(" in p and p.endswith(")")])

    def test_v5_dash_glued_identifiers(self):
        ws = _fixture("h3c_comware_v5_dash.log")
        self.assertEqual(ws["kv_shape"]["delimiter"], "-")
        f = _fields(ws)
        self.assertEqual(f["srcIPAddr"]["sample"], "192.0.2.90")
        self.assertEqual(f["destPortNum"]["sample"], "9029")
        self.assertEqual(f["Operator"]["sample"], "(8)Data flow created")

    def test_location_run_stops_before_free_text(self):
        recs = _records((FIXTURES / "h3c_comware_location.log").read_text(encoding="utf-8"))
        self.assertEqual(recs[0]["User"], "netops1")
        self.assertEqual(recs[1]["MACAddr"], "0000-5e00-532b")
        self.assertEqual(recs[1]["Username"], "00-00-5e-00-53-2b")
        self.assertEqual(recs[4]["IPv6Addr"], "2001:db8::120")
        self.assertEqual(recs[4]["UserName"], "guest01@example.com")

    def test_bare_bodies_take_the_kv_formats(self):
        body = ("Protocol(1001)=TCP;SrcIPAddr(1003)=192.0.2.10;DstPort(1008)=80;\n"
                "Protocol(1001)=UDP;SrcIPAddr(1003)=192.0.2.11;DstPort(1008)=53;\n")
        ws = _ws(body)
        self.assertEqual(ws["detected_format"], "kv-semicolon")
        self.assertEqual(ws["record_count"], 2)
        dash = ("-protType(1001)=UDP-srcIPAddr(1017)=192.0.2.90-destPortNum(1020)=9029\n"
                "-protType(1001)=TCP-srcIPAddr(1017)=192.0.2.91-destPortNum(1020)=443\n")
        self.assertEqual(_ws(dash)["detected_format"], "kv-dash")

    def test_one_name_under_two_identifiers_is_one_field(self):
        text = ("<190>Nov 27 10:15:02 2026 fw-a %%10NAT/6/NAT_FLOW:Protocol(1001)=UDP;SrcIPAddr(1003)=192.0.2.11;\n"
                "<190>Nov 27 10:15:03 2026 fw-a %%10NAT/6/NAT_FLOW:Protocol(1001)=UDP;SrcIPAddr(1017)=192.0.2.12;\n")
        ws = _ws(text)
        self.assertEqual(ws["kv_shape"]["key_ids"]["SrcIPAddr"], ["1003", "1017"])
        self.assertEqual(_fields(ws)["SrcIPAddr"]["null_rate"], 0.0)

    def test_two_names_sharing_one_identifier_stay_apart(self):
        line = ("<190>Nov 27 10:15:02 2026 fw-a %%10DNS/6/DNS_SERVER:Protocol(1001)=UDP;"
                "DNSServer(1192)=198.51.100.53;DNSServerPort(1192)=53;Schedule=predictor;")
        rec = _records(line)[0]
        self.assertEqual(rec["DNSServer"], "198.51.100.53")
        self.assertEqual(rec["DNSServerPort"], "53")
        self.assertEqual(rec["Schedule"], "predictor")

    def test_semicolon_inside_braces_and_spaces_around_equals(self):
        rec = _records("UserName(1113)=a1;BehaviorContent(1102)={Account(1101)=b,Content(1104)=x;y};"
                       "SrcIPAddr(1003) = 192.0.2.12;")[0]
        self.assertEqual(rec["BehaviorContent"], "{Account(1101)=b,Content(1104)=x;y}")
        self.assertEqual(rec["SrcIPAddr"], "192.0.2.12")

    def test_one_letter_key_after_a_dash_stays_in_the_value(self):
        rec = _records("-IfName=Ten-GigabitEthernet1/0/8-Username=Zone-A=guest-UsernameFormat=fixed")[0]
        self.assertEqual(rec["IfName"], "Ten-GigabitEthernet1/0/8")
        self.assertEqual(rec["Username"], "Zone-A=guest")
        self.assertEqual(rec["UsernameFormat"], "fixed")

    # ---- near misses, left as 2.22.0 read them

    def test_short_identifiers_in_a_url_or_prose_are_not_a_list(self):
        for text in (
            "<14>Nov 27 10:00:01 web01 app: GET /api/item(1)=a;b(2)=c;d(3)=e returned 200 user=alice\n",
            "total(1)=3; avg(2)=1.5; note: computed f(x)=x+1 for user alice\n",
        ):
            ws = _ws(text * 2)
            self.assertNotEqual((ws.get("kv_shape") or {}).get("style"), "field-id", text)
            self.assertNotIn("item", _fields(ws))

    def test_a_generic_line_keeps_its_own_reading(self):
        # Pairs before the identifier keys: the line is generic key=value.
        r = _pl._kv_reading("user=alice src=192.0.2.1 Step(1234)=x Next(5678)=y")
        self.assertEqual(r.style, "")
        self.assertEqual(r.pairs["user"], "alice")
        # Spaced dashes are command-line options, not a glued run.
        self.assertIsNone(_pl._field_id_reading("opts: -Dfoo=bar -Dbaz=qux"))
        self.assertIsNone(_pl._field_id_reading("Step(1)=start; user=alice; src=192.0.2.1"))
        # Prose quoting a run: a value with a space before a glued dash.
        self.assertIsNone(_pl._field_id_reading(
            "notes: Key(ID)=v; with -Context= / -Chassis=-Slot= preludes, braces"))
        self.assertIsNone(_pl._field_id_reading("opts: -Dfoo=bar baz-Dqux=1"))

    def test_a_lone_dashed_pair_after_the_tag(self):
        line = ("<190>Nov 24 16:22:21 2026 sw-a %%10SHELL/5/SHELL_LOGIN: -DevIP=192.0.2.1; "
                "VTY logged in from 192.0.2.26")
        rec = _records(line + "\n" + line + "\n")[0]
        self.assertEqual(rec["DevIP"], "192.0.2.1")           # not "192.0.2.1;"
        # Without the `;` and free text, or after prose, it is not one.
        self.assertIsNone(_pl._field_id_reading("cmd: -Xmx=512m"))
        self.assertIsNone(_pl._field_id_reading("a b -x=1; y"))

    def test_a_year_in_brackets_is_no_identifier(self):
        # The vendor numbers its fields from 1001; a year is not one.
        text = "<14>Nov 27 10:00:01 host01 app: Report(2026)=final; Budget(2025)=closed; see notes\n" * 2
        ws = _ws(text)
        self.assertIsNone(ws.get("kv_shape"))
        self.assertNotIn("Report", _fields(ws))
        for line in ("Revenue(2025)=4.1m;Revenue(2026)=4.6m;",
                     "In (2026) the total(2026)=5; count(2025)=3"):
            self.assertIsNone(_pl._field_id_reading(line), line)
        # The vendor's own identifiers still read, and the capture is the
        # vendor's range only.
        self.assertEqual(_pl._field_id_reading("Protocol(1001)=UDP;DstPort(1213)=53;").pairs,
                         {"Protocol": "UDP", "DstPort": "53"})
        ws = _fixture("h3c_comware_fieldid.log")
        self.assertIsNone(_capture(ws, "Report", "Report(2026)=final;Protocol(1001)=UDP;"))

    def test_a_lone_dashed_pair_needs_a_device_tag(self):
        # After an application's tag it is a command-line option.
        text = ("<30>Nov 28 10:00:00 host01 app[123]: -config=/etc/app.conf; started worker\n"
                "<30>Nov 28 10:00:01 host01 app[123]: -config=/etc/app.conf; reloaded worker\n")
        ws = _ws(text)
        self.assertIsNone(ws.get("kv_shape"))
        self.assertNotIn("config", _fields(ws))
        # After a network device's tag, with or without its type letter.
        for line in ("<190>Nov 24 16:22:21 2026 sw-a %%10SHELL/5/SHELL_LOGIN: -DevIP=192.0.2.1; VTY logged in",
                     "<190>Nov 24 16:22:21 2026 sw-a %%10SHELL/6/SHELL_CMD(l): -Task=vt0; saved",
                     "-DevIP=192.0.2.1; VTY logged in"):
            r = _pl._field_id_reading(line)
            self.assertIsNotNone(r, line)
            self.assertEqual(r.count, 1, line)

    def test_an_unbraced_semicolon_in_a_value_is_named_where_the_capture_cuts(self):
        # The profiler keeps the `;` when a key follows; the capture stops
        # there, and the rule's header says so.
        text = (FIXTURES / "h3c_comware_fieldid.log").read_text(encoding="utf-8").replace(
            "PolicyName(1079)=ips-default", "PolicyName(1079)=ips;default")
        ws = _ws(text)
        line = next(ln for ln in text.splitlines() if "ips;default" in ln)
        self.assertEqual(_pl._envelope_record(line)["PolicyName"], "ips;default")
        self.assertEqual(_capture(ws, "PolicyName", line), "ips")
        self.assertIn("or an unbraced ; is cut there", _scaffold(ws))
        # A braced value holding `;` reads whole on both sides.
        line = "UserName(1113)=a1;BehaviorContent(1102)={Account(1101)=b,Content(1104)=x;y};Protocol(1001)=TCP"
        self.assertEqual(_capture(ws, "BehaviorContent", line), "{Account(1101)=b,Content(1104)=x;y}")

    def test_a_glued_run_after_prose_is_read(self):
        r = _pl._field_id_reading("see -Line=vty0-IPAddr=192.0.2.15-User=a; text")
        self.assertEqual(r.pairs, {"Line": "vty0", "IPAddr": "192.0.2.15", "User": "a"})
        self.assertEqual(r.delim, "-")

    # ---- the scaffold's capture

    def test_capture_escapes_the_identifier_and_reads_either(self):
        ws = _fixture("h3c_comware_fieldid.log")
        rx = _sr._kv_regex("SrcIPAddr", ws["kv_shape"])
        self.assertIn(r"SrcIPAddr(?:\(1\d{3}\))?", rx)
        self.assertFalse(rx.startswith("^"))
        for line, want in (
            ("<190>Nov 27 10:15:02 2026 fw-a %%10NAT/6/NAT_FLOW:Protocol(1001)=UDP;SrcIPAddr(1017)=192.0.2.12;",
             "192.0.2.12"),
            ("SrcZoneName(1025)=Trust;SrcIPAddr(1003)=192.0.2.10;DstPort(1008)=80", "192.0.2.10"),
            ("Protocol(1001)=UDP;SrcIPAddr(1003)=192.0.2.11", "192.0.2.11"),
        ):
            self.assertEqual(_capture(ws, "SrcIPAddr", line), want)

    def test_capture_does_not_match_inside_a_longer_key(self):
        ws = _fixture("h3c_comware_location.log")
        line = "-IfName=Eth1/0/4-srcIPAddr=192.0.2.9-IPAddr=192.0.2.120-UserName=guest01@example.com; ok"
        self.assertEqual(_capture(ws, "IPAddr", line), "192.0.2.120")
        self.assertEqual(_capture(ws, "UserName", line), "guest01@example.com")
        self.assertEqual(_capture(ws, "IfName", line), "Eth1/0/4")

    def test_capture_matches_the_profiler_on_every_fixture_value(self):
        for name in ("h3c_comware_fieldid.log", "h3c_comware_v5_dash.log", "h3c_comware_location.log"):
            text = (FIXTURES / name).read_text(encoding="utf-8")
            ws = _ws(text, name)
            for line in _pl._non_blank_lines(text):
                rec = _pl._envelope_record(line)
                for path, value in rec.items():
                    if path == "_message":
                        continue
                    self.assertEqual(_capture(ws, path, line), value, f"{name} {path}")

    def test_advice_and_header_name_recipe_18(self):
        ws = _fixture("h3c_comware_fieldid.log")
        also = " ".join(ws["recommended_pattern"]["also"])
        self.assertIn("own token (Recipe 18)", also)
        self.assertNotIn("Recipe 17", also)
        rule = _scaffold(ws)
        self.assertIn("carries a vendor key/value shape", rule)
        self.assertNotIn("including one with a quoted delimiter", rule)
        # A generic key/value body keeps Recipe 17's advice.
        line = "<14>Nov 27 10:00:01 host01 app: user=alice src=192.0.2.1 action=login result=ok"
        generic = _ws(line + "\n" + line + "\n")
        self.assertIn("own token (Recipe 17)", " ".join(generic["recommended_pattern"]["also"]))

    def test_scaffold_lints_clean(self):
        for name in ("h3c_comware_fieldid.log", "h3c_comware_v5_dash.log", "h3c_comware_location.log"):
            rule = _scaffold(_fixture(name))
            self.assertEqual(_errors(rule), [], name)
            self.assertIn("Recipe 18", rule)


# --------------------------------------------------------------------
# Tight KEY:value; lists
# --------------------------------------------------------------------


class TestTightColonList(unittest.TestCase):
    """`DEVICEMAC:0000-5e00-5301;USER:alice;...` with no space after `:`."""

    def test_fixture_reads_every_key(self):
        ws = _fixture("huawei_cm_tight_colon.log")
        self.assertEqual(ws["detected_format"], "kv-colon")
        self.assertEqual(ws["kv_shape"]["style"], "tight")
        f = _fields(ws)
        self.assertEqual(len([p for p in f if p != "_message"]), 16)
        self.assertEqual(f["CIB ID"]["sample"], "2148")
        self.assertEqual(f["ACCESS TYPE"]["sample"], "802.1x")
        self.assertEqual(f["RESULT"]["sample"], "Authentication success")
        self.assertEqual(f["IPADDRESS"]["type"], "ip")
        recs = _records((FIXTURES / "huawei_cm_tight_colon.log").read_text(encoding="utf-8"))
        self.assertEqual(recs[1]["IPADDRESS"], "2001:db8::15")

    def test_relayed_and_bare_forms(self):
        text = (FIXTURES / "huawei_cm_tight_colon.log").read_text(encoding="utf-8")
        noyear = text.replace(" 2026 10:", " 10:")
        ws = _ws(noyear)
        self.assertEqual(ws["detected_format"], "syslog-3164")
        self.assertEqual(_fields(ws)["USER"]["sample"], "alice")
        body = "\n".join(ln.split("]:", 1)[1] for ln in text.splitlines()) + "\n"
        self.assertEqual(_ws(body)["record_count"], 4)

    def test_values_holding_colons_and_no_trailing_semicolon(self):
        rec = _records("DEVICEMAC:00:00:5e:00:53:01;USER:alice;PORTALURL:http://portal.example.com:8080/a;"
                       "RESULT:Idle cut")[0]
        self.assertEqual(rec["DEVICEMAC"], "00:00:5e:00:53:01")
        self.assertEqual(rec["PORTALURL"], "http://portal.example.com:8080/a")
        self.assertEqual(rec["RESULT"], "Idle cut")

    # ---- near misses, left as 2.22.0 read them

    def test_near_misses_are_not_read(self):
        for line in (
            "start:10:15:02;end:10:16:40;dur:98",                    # clock times
            "src:192.0.2.1;dst:198.51.100.2;user:alice;act:allow",   # lower case
            "DEVICEMAC:0000-5e00-5301;USER:alice;AUTHID=77;RESULT:ok;ACCESS TYPE:MAC;",  # an = pair
            "servers: a.example.com:443;b.example.com:443;c.example.com:443",
            "Error:disk full; retry later; see:http://example.com/a; note:none",
        ):
            self.assertIsNone(_pl._tight_colon_reading(line), line)
            r = _pl._kv_reading(line)
            self.assertNotEqual(getattr(r, "style", ""), "tight", line)

    def test_the_first_key_follows_the_prelude_bracket(self):
        # An IPv6 relay host: `db8` after `2001:` is no key.
        line = ("<190>Nov 27 10:15:02 2001:db8::10 %%01CM/5/USER_ACCESSRESULT(s)[0]:"
                "DEVICEMAC:0000-5e00-5301;DEVICENAME:SW-ACC-01;USER:alice;RESULT:ok;")
        f = _fields(_ws(line + "\n" + line + "\n"))
        self.assertEqual(f["DEVICEMAC"]["sample"], "0000-5e00-5301")
        self.assertNotIn("db8", f)
        # A bracketed tag between the colon and the first key.
        line = ("<190>Nov 27 2026 10:00:10 SW-ACC-01 %%01CM/5/USER_ACCESSRESULT(s)[10]:"
                "[USER_INFO_AUTHENTICATION]DEVICEMAC:0000-5e00-5301;USER:alice;RESULT:ok")
        rec = _pl._kv_record(line)
        self.assertEqual(rec["DEVICEMAC"], "0000-5e00-5301")
        ws = _fixture("huawei_cm_tight_colon.log")
        self.assertEqual(_capture(ws, "DEVICEMAC", line), "0000-5e00-5301")

    def test_capture_agrees_with_the_reader_on_colons_in_values(self):
        ws = _fixture("huawei_cm_tight_colon.log")
        # A value holding `ldap:mac:`: neither side reads MAC there.
        line = "DEVICENAME:ldap:mac:x1;MAC:0000-5e00-53a1;USER:alice;RESULT:ok"
        self.assertEqual(_pl._kv_record(line)["MAC"], "0000-5e00-53a1")
        self.assertEqual(_capture(ws, "MAC", line), "0000-5e00-53a1")
        # A one-letter segment (`;D:`) is the value continuing on both sides.
        line = "DEVICEMAC:0000-5e00-5301;USER:alice;INTERFACE:C:\\a;D:\\b;RESULT:ok"
        self.assertEqual(_pl._kv_record(line)["INTERFACE"], "C:\\a;D:\\b")
        self.assertEqual(_capture(ws, "INTERFACE", line), "C:\\a;D:\\b")
        # A two-letter key still ends the value.
        line = "DEVICEMAC:0000-5e00-5301;USER:alice;IP:192.0.2.21;RESULT:ok"
        self.assertEqual(_capture(ws, "USER", line), "alice")

    def test_spaced_shape_keeps_the_generic_reading(self):
        line = "DEVICEMAC: 0000-5e00-5301; USER: alice; MAC: 0000-5e00-53a1; RESULT: Idle cut;"
        ws = _ws(line + "\n" + line + "\n")
        self.assertEqual(ws["detected_format"], "kv-colon")
        self.assertNotIn("style", ws["kv_shape"])
        self.assertEqual(_fields(ws)["RESULT"]["sample"], "Idle cut")

    # ---- the scaffold's capture

    def test_capture_matches_the_profiler_on_every_fixture_value(self):
        text = (FIXTURES / "huawei_cm_tight_colon.log").read_text(encoding="utf-8")
        ws = _ws(text)
        for line in _pl._non_blank_lines(text):
            for path, value in _pl._kv_record(line).items():
                self.assertEqual(_capture(ws, path, line), value, path)

    def test_capture_keeps_colons_and_skips_a_longer_key(self):
        ws = _fixture("huawei_cm_tight_colon.log")
        line = "DEVICEMAC:00:00:5e:00:53:01;USER:bob;MAC:00:00:5e:00:53:a2;IPADDRESS:2001:db8::16;RESULT:ok"
        self.assertEqual(_capture(ws, "MAC", line), "00:00:5e:00:53:a2")
        self.assertEqual(_capture(ws, "IPADDRESS", line), "2001:db8::16")
        self.assertEqual(_capture(ws, "RESULT", line), "ok")
        self.assertFalse(_sr._kv_regex("MAC", ws["kv_shape"]).startswith("^"))

    def test_scaffold_lints_clean(self):
        rule = _scaffold(_fixture("huawei_cm_tight_colon.log"))
        self.assertEqual(_errors(rule), [])
        self.assertIn("tight KEY:value;", rule)


# --------------------------------------------------------------------
# A JSON object as a value
# --------------------------------------------------------------------


class TestJsonBody(unittest.TestCase):
    """`jsonCdr={...}`, bare or inside a syslog envelope."""

    def test_fixture_unpacks_the_object(self):
        ws = _fixture("audiocodes_arm_jsoncdr.log")
        self.assertEqual(ws["kv_shape"]["json_body"], "jsonCdr")
        f = _fields(ws)
        self.assertEqual(f["jsonCdr.callId"]["sample"], "7-31337@198.51.100.20")
        self.assertIn("jsonCdr.completeDuration", f)
        self.assertEqual(f["jsonCdr.seq"]["type"], "integer")
        # Keys spelled inside the object's `path` string are no fields.
        for false_key in ("Leg", "Edges", "connSrcNode", "connectionId"):
            self.assertFalse([p for p in f if p.split(".")[-1] == false_key], false_key)

    def test_bare_lines_keep_every_record(self):
        lines = "".join(
            'jsonCdr={"seq":%d,"cdrReportType":"CALL_END","nodeIp":"198.51.100.5","srcUri":"44%02d@example.com"}\n'
            % (i, i) for i in range(1, 4))
        ws = _ws(lines)
        self.assertEqual(ws["detected_format"], "kv")
        self.assertEqual(ws["record_count"], 3)
        self.assertEqual(_fields(ws)["jsonCdr.srcUri"]["null_rate"], 0.0)

    def test_strings_holding_braces_and_escaped_quotes(self):
        rec = _records('jsonCdr={"seq":1,"name":"Alice \\"Ali\\" Smith","text":"a}b{c","nodeIp":"198.51.100.5"}')[0]
        self.assertEqual(rec["jsonCdr"]["text"], "a}b{c")
        self.assertEqual(rec["jsonCdr"]["nodeIp"], "198.51.100.5")

    def test_text_after_the_object_is_still_read(self):
        line = ('<134>Nov 27 10:15:02 arm-01 ARM: jsonCdr={"seq":101,"cdrReportType":"CALL_END",'
                '"nodeIp":"198.51.100.5"} extra=1')
        rec = _records(line + "\n")[0]
        self.assertEqual(rec["jsonCdr"]["seq"], 101)
        self.assertEqual(rec["extra"], "1")

    def test_spaces_around_the_equals(self):
        text = (FIXTURES / "audiocodes_arm_jsoncdr.log").read_text(encoding="utf-8")
        for spaced in ("jsonCdr = {", "jsonCdr= {"):
            variant = text.replace("jsonCdr={", spaced)
            ws = _ws(variant)
            self.assertEqual(ws["kv_shape"]["json_body"], "jsonCdr", spaced)
            f = _fields(ws)
            self.assertFalse([p for p in f if p.split(".")[-1] in ("Leg", "connSrcNode")], spaced)
            line = variant.splitlines()[1]
            self.assertEqual(_capture(ws, "jsonCdr.callId", line), "7-31337@198.51.100.20", spaced)

    def test_two_body_keys_each_read_from_their_own_object(self):
        text = ('jsonCdr={"seq":1,"callId":"a@example.com","nodeIp":"198.51.100.5"}\n'
                'jsonMedia={"seq":2,"callId":"b@example.com","mos":4}\n'
                'jsonCdr={"seq":3,"callId":"c@example.com","nodeIp":"198.51.100.6"}\n')
        ws = _ws(text)
        self.assertEqual(ws["kv_shape"]["json_body"], "jsonCdr")
        self.assertEqual(ws["kv_shape"]["json_bodies"], ["jsonCdr", "jsonMedia"])
        lines = text.splitlines()
        self.assertEqual(_capture(ws, "jsonMedia.callId", lines[1]), "b@example.com")
        self.assertEqual(_capture(ws, "jsonMedia.mos", lines[1]), "4")
        self.assertEqual(_capture(ws, "jsonCdr.callId", lines[2]), "c@example.com")
        # One key: no json_bodies.
        self.assertNotIn("json_bodies", _fixture("audiocodes_arm_jsoncdr.log")["kv_shape"])

    def test_a_dotted_key_and_a_trailing_brace_are_left_to_you(self):
        text = 'jsonCdr={"seq":1,"a.b":"x","nodeIp":"198.51.100.5","q":{"m.n":2}}\n' * 2
        ws = _ws(text)
        self.assertEqual(ws["kv_shape"]["json_dotted_keys"], ["jsonCdr.a.b", "jsonCdr.q.m.n"])
        rule = _scaffold(ws)
        self.assertIn("jsonCdr.a.b                  -- a key of the jsonCdr= JSON object holds a dot", rule)
        self.assertNotIn('"$.a.b"', rule)
        self.assertEqual(_capture(ws, "jsonCdr.nodeIp", text.splitlines()[0]), "198.51.100.5")
        # Text after the object holding a `}`: flagged, and the rule says so.
        fixture = (FIXTURES / "audiocodes_arm_jsoncdr.log").read_text(encoding="utf-8")
        ws = _ws("".join(ln + " trailer={x}\n" for ln in fixture.splitlines()))
        self.assertTrue(ws["kv_shape"]["json_trailing_brace"])
        self.assertIn("(text after the JSON object)", _scaffold(ws))
        clean = _fixture("audiocodes_arm_jsoncdr.log")["kv_shape"]
        self.assertNotIn("json_trailing_brace", clean)
        self.assertNotIn("json_dotted_keys", clean)

    # ---- near misses, left as 2.22.0 read them

    def test_a_json_cell_of_a_delimited_row_keeps_the_row(self):
        csv_text = ('2026-11-28T10:00:00Z,web01,meta={"user":"alice","src":"192.0.2.1","code":200}\n'
                    '2026-11-28T10:00:01Z,web02,meta={"user":"bob","src":"192.0.2.2","code":503}\n')
        self.assertEqual(_pl.detect_format(csv_text), "csv")
        self.assertIn("col_1", _fields(_ws(csv_text, "s.csv")))
        ssv_text = "".join(f'2026-11-28;web0{i};alice;login;meta={{"user":"u{i}","src":"192.0.2.{i}",'
                           f'"code":200}}\n' for i in range(1, 4))
        self.assertEqual(_pl.detect_format(ssv_text), "ssv")
        # A key=value pair before the body keeps the key/value reading.
        kv_text = 'host=web01,meta={"user":"alice","src":"192.0.2.1","code":200}\n' * 2
        self.assertTrue(_pl._json_votes_kv(kv_text.splitlines()[0]))

    def test_near_misses_are_not_unpacked(self):
        for line in (
            'user=alice src=192.0.2.1 payload={"a":1,"b":2}',       # two keys: a value
            "cfg={'seq': 101, 'type': 'CALL_END', 'x': 1} user=alice",  # not JSON
            'jsonCdr={"seq":101,"cdrReportType":"CALL_END","srcUri":"4401@exa',  # truncated
        ):
            self.assertIsNone(_pl._json_body(line), line)
            r = _pl._kv_reading(line)
            self.assertNotEqual(getattr(r, "style", ""), "json", line)

    # ---- the scaffold's capture

    def test_capture_reads_the_key_from_the_object(self):
        ws = _fixture("audiocodes_arm_jsoncdr.log")
        line = (FIXTURES / "audiocodes_arm_jsoncdr.log").read_text(encoding="utf-8").splitlines()[1]
        expr = _sr._extract_expr(ws["detected_format"], "jsonCdr.sipTerminationReasonDesc", ws["kv_shape"])
        self.assertIn("json_extract_scalar(arrayindex(regextract(_raw_log", expr)
        self.assertEqual(_eval(expr, line), "Normal call clearing")
        self.assertEqual(_capture(ws, "jsonCdr.callId", line), "7-31337@198.51.100.20")

    def test_nested_and_array_keys(self):
        text = ('jsonCdr={"seq":1,"qos":{"mos":4.1},"path":[{"Leg":1}],"nodeIp":"198.51.100.5"}\n') * 2
        ws = _ws(text)
        self.assertEqual(str(_capture(ws, "jsonCdr.qos.mos", text.splitlines()[0])), "4.1")
        self.assertIsNone(_sr._extract_expr(ws["detected_format"], "jsonCdr.path[].Leg", ws["kv_shape"]))

    def test_scaffold_lints_clean(self):
        rule = _scaffold(_fixture("audiocodes_arm_jsoncdr.log"))
        self.assertEqual(_errors(rule), [])
        self.assertIn("jsonCdr= carries a JSON object", rule)


# --------------------------------------------------------------------
# Pipe tables with title rows
# --------------------------------------------------------------------


class TestPipeTable(unittest.TestCase):
    """`[S=1201] |CDRReportType |EPTyp |...` title rows, data rows after."""

    def test_bare_table(self):
        ws = _fixture("audiocodes_mediant_cdr.log")
        self.assertEqual(ws["detected_format"], "psv")
        self.assertEqual(ws["record_count"], 2)          # title rows are not records
        self.assertEqual(ws["pipe_table"], {"title_marker": "CDRReportType"})
        self.assertEqual(len(ws["columns"]), 36)
        f = _fields(ws)
        self.assertEqual(f["SourceIp"]["type"], "ip")
        self.assertEqual(f["SIPTermDesc"]["sample"], 'Q.850 ;cause=16 ;text="loc')
        self.assertEqual(f["IPGroup (description)"]["sample"], "1")

    def test_relayed_table_keeps_the_envelope(self):
        ws = _fixture("audiocodes_mediant_cdr_relay.log")
        self.assertEqual(ws["detected_format"], "syslog-3164")
        self.assertIn("pipe_table", ws)
        self.assertNotIn("kv_shape", ws)                 # `;cause=16` is no kv body
        self.assertEqual(ws["record_count"], 2)
        self.assertIn("_message", _fields(ws))

    def test_short_row_and_ipv6_values(self):
        text = ("[S=1] |CDRReportType |EPTyp |SIPCallId |SourceIp |DestIp\n"
                "[S=2] |CALL_END |SBC |8c41@[2001:db8::20] |2001:db8::20 |2001:db8:1::7 |\n"
                "[S=3] |CALL_START |SBC |9f00@198.51.100.22\n")
        recs = _records(text)
        self.assertEqual(recs[0]["SourceIp"], "2001:db8::20")
        self.assertNotIn("DestIp", recs[1])

    def test_customised_titles_holding_spaces(self):
        # The operator may rename a title (`Call Length`); a call-record
        # title row still marks the table.
        text = (FIXTURES / "audiocodes_mediant_cdr.log").read_text(encoding="utf-8").replace(
            "|Durat ", "|Call Length ")
        ws = _ws(text)
        self.assertEqual(ws["detected_format"], "psv")
        self.assertEqual(ws["record_count"], 2)
        self.assertEqual(_fields(ws)["Call Length"]["sample"], "42")

    def test_a_repeated_title_row_marks_a_table_without_a_report_type(self):
        text = "|src|dst|proto|action|\n|192.0.2.1|198.51.100.2|tcp|allow|\n" * 2
        ws = _ws(text)
        self.assertEqual(ws["detected_format"], "psv")
        self.assertEqual(ws["record_count"], 2)
        self.assertEqual(ws["columns"], ["src", "dst", "proto", "action"])

    def test_signalling_and_media_title_rows(self):
        # A stream interleaving signalling and media records carries two
        # title rows; one position is a different column on each kind.
        name = "audiocodes_mediant_cdr_media.log"
        ws = _fixture(name)
        self.assertEqual(ws["detected_format"], "syslog-3164")
        self.assertEqual(ws["record_count"], 4)
        sets = ws["pipe_table"]["title_sets"]
        self.assertEqual([s["titles"][0] for s in sets], ["CDRReportType", "MediaReportType"])
        self.assertEqual([s["report_types"] for s in sets],
                         [["CALL_START", "CALL_END"], ["MEDIA_START", "MEDIA_END"]])
        lines = (FIXTURES / name).read_text(encoding="utf-8").splitlines()
        # Every capture gives the profiler's value on every data row.
        for rec, line in _pl._pipe_table(_pl._non_blank_lines("\n".join(lines))).records:
            for path, value in rec.items():
                self.assertEqual(_capture(ws, path, line), value, f"{path} {line[:60]}")
        # A column of one kind reads null on the other kind and on a title row.
        media_row, call_row, title_row = lines[3], lines[7], lines[0]
        self.assertEqual(_capture(ws, "SourceIp", call_row), "198.51.100.20")
        self.assertIsNone(_capture(ws, "SourceIp", media_row))
        self.assertIsNone(_capture(ws, "SourceIp", title_row))
        self.assertEqual(_capture(ws, "LocalRtpIp", media_row), "192.0.2.50")
        self.assertIsNone(_capture(ws, "LocalRtpIp", call_row))
        # SIPCallId sits at a different position under each title row.
        self.assertEqual(_capture(ws, "SIPCallId", media_row), "8c41d2f07a9b3e15@198.51.100.20")
        self.assertEqual(_capture(ws, "SIPCallId", call_row), "8c41d2f07a9b3e15@198.51.100.20")
        rule = _scaffold(ws)
        self.assertEqual(_errors(rule), [])
        self.assertIn("(CDRReportType, MediaReportType)", rule)
        self.assertIn("the table carries 2 title rows", rule)
        self.assertIn('~= "^(?:CALL_START|CALL_END)$"', rule)
        # One title row: no title_sets, no gate.
        self.assertNotIn("title_sets", _fixture("audiocodes_mediant_cdr.log")["pipe_table"])

    def test_title_rows_the_first_cell_cannot_tell_apart_are_left_to_you(self):
        sets = [{"titles": ["AReportType", "x", "y", "z"], "report_types": ["END"]},
                {"titles": ["BReportType", "z", "y", "x"], "report_types": ["END"]}]
        kind, why = _sr._pipe_set_plan("x", sets)
        self.assertEqual(kind, "todo")
        self.assertEqual(_sr._pipe_set_plan("y", sets)[0], "same")
        self.assertEqual(_sr._pipe_set_plan("_message", sets)[0], "absent")

    # ---- near misses, left as 2.22.0 read them

    def test_near_misses_are_not_tables(self):
        roles = "admin|ops|dev|audit"
        for text in (
            "| name | value | other | more | x |\n| a | 1 | 2 | 3 | 4 |\n| b | 5 | 6 | 7 | 8 |\n",
            "[S=1201] user alice | logged in | from 192.0.2.1 | ok\n"
            "[S=1202] user bob | logged out | from 192.0.2.2 | ok\n",
            "msg=a|b|c|d|e user=alice src=192.0.2.1\nmsg=f|g|h|i|j user=bob src=192.0.2.2\n",
            # A pipe log whose rows are sometimes all words.
            "time|host|user|action|result\n2026-11-28T10:00:00Z|web01|alice|login|success\n"
            "2026-11-28T10:00:01Z|web02|bob|logout|success\n2026-11-28T10:00:03Z|web04|dave|upload|413\n",
            "2026-11-27 10:00:01|INFO|auth|login|alice|success\n2026-11-27 10:00:02|WARN|auth|login|bob|failure\n"
            "2026-11-27 10:00:03|INFO|net|connect|192.0.2.1|443\n",
            "[S=1] |INVITE |alice |bob |trying\n[S=2] |BYE |alice |bob |ok\n[S=4] |ACK |carol |dave |200\n",
            # A row of words that repeats is an event seen twice, not a header.
            "app|login|ok|alice|web\napp|login|fail|bob|3\napp|login|ok|alice|web\n",
            "app|login|ok|alice|web\napp|logout|ok|bob|web\napp|login|ok|alice|web\n",
            # A markdown table of words.
            "| Name | Role | Team | Site |\n|------|------|------|------|\n| alice | admin | ops | lon |\n"
            "| bob | user | dev | par |\n",
            # Lines of another format ending in a `|` list.
            f"user=alice action=login roles=|{roles}|\nuser=bob action=login roles=|{roles}|\n"
            "user=carol action=logout roles=|admin|ops|dev|42|\n",
            f"1,alice,|{roles}|\n2,bob,|{roles}|\n3,carol,|admin|ops|dev|42|\n",
            f"web01;alice;login;OK;|a|b|c|d|\nweb02;bob;logout;OK;|a|b|c|d|\nweb03;carol;login;FAIL;|a|b|c|7|\n",
            "".join(f"{i}\talice\tlogin\t|{roles if i < 3 else 'admin|ops|dev|7'}|\n" for i in range(1, 4)),
            "".join(f"user=u{i};action=login;roles=|{roles if i < 3 else 'admin|ops|dev|7'}|\n" for i in range(1, 4)),
        ):
            self.assertIsNone(_pl._pipe_table(_pl._non_blank_lines(text)), text)
            self.assertNotEqual(_pl.detect_format(text), "psv")

    def test_relayed_near_misses_keep_their_records_and_body(self):
        for text, fields in (
            ("".join(f"<13>Nov 28 10:00:0{i} app01 app: user=u{i} action=login src=192.0.2.{i} result=ok "
                     f"groups=|admin|ops|dev|{'audit' if i < 3 else '7'}|\n" for i in range(1, 4)),
             ("user", "action", "src", "result", "groups")),
            ("<134>Nov 28 10:00:00 fw01 CEF:0|Acme|Firewall|NGFW|Deny|Blocked|High|\n"
             "<134>Nov 28 10:00:01 fw01 CEF:0|Acme|Firewall|NGFW|Allow|Permitted|Low|\n"
             "<134>Nov 28 10:00:02 fw01 CEF:0|Acme|Firewall|5.1|100|Traffic denied|5|src=192.0.2.1 "
             "dst=198.51.100.2 spt=51000 dpt=443 act=deny\n",
             ("src", "dst", "act")),
            ("".join(f"<14>Nov 27 10:00:0{i} host01 Example|Firewall|{verdict}|Blocked|High\n"
                     for i, verdict in ((1, "deny"), (2, "allow"), (3, "deny"))),
             ()),
            ("<13>Nov 28 10:00:00 nss01 nss: 2026-11-28 10:00:00|alice|Allowed|Social|WebApp|GET\n"
             "<13>Nov 28 10:00:01 nss01 nss: 2026-11-28 10:00:01|bob|Blocked|Gambling|Browse|GET\n"
             "<13>Nov 28 10:00:02 nss01 nss: 2026-11-28 10:00:02|carol|Allowed|News|Browse|200\n",
             ()),
        ):
            ws = _ws(text)
            self.assertNotIn("pipe_table", ws, text)
            self.assertEqual(ws["record_count"], 3, text)
            for name in fields:
                self.assertIn(name, _fields(ws), text)

    # ---- the scaffold's capture

    def test_capture_reads_by_position_on_both_arrival_forms(self):
        for name in ("audiocodes_mediant_cdr.log", "audiocodes_mediant_cdr_relay.log"):
            ws = _fixture(name)
            line = (FIXTURES / name).read_text(encoding="utf-8").splitlines()[1]
            self.assertEqual(_capture(ws, "SourceIp", line), "198.51.100.20", name)
            self.assertEqual(_capture(ws, "SIPTrmReason", line), "BYE", name)
            self.assertEqual(_capture(ws, "CDRReportType", line), "CALL_END", name)
        self.assertFalse(_sr._pipe_position_regex(3).startswith("^"))

    def test_scaffold_lints_clean_and_names_the_title_rows(self):
        for name in ("audiocodes_mediant_cdr.log", "audiocodes_mediant_cdr_relay.log"):
            rule = _scaffold(_fixture(name))
            self.assertEqual(_errors(rule), [], name)
            self.assertIn("GOCORTEX_UNMODELLED catch-all, matched", rule)
            self.assertIn("(CDRReportType)", rule)
            # A pipe table is positional: no note calls it key/value pairs.
            self.assertNotIn("payload is key/value pairs", rule)


# --------------------------------------------------------------------
# `#`-separated files
# --------------------------------------------------------------------


class TestHashSeparatedFile(unittest.TestCase):
    """A `sep=#` file with a title row, as a call-record export writes it."""

    def test_fixture(self):
        ws = _fixture("dialogic_xms_cdr.csv")
        self.assertEqual(ws["detected_format"], "hsv")
        self.assertTrue(ws["header"])
        self.assertEqual(len(ws["columns"]), 55)          # the trailing '#' adds none
        self.assertEqual(ws["record_count"], 3)
        f = _fields(ws)
        self.assertEqual(f["callDuration"]["sample"], "42")
        self.assertEqual(f["relReason"]["sample"], "800 Bye")

    def test_variants(self):
        base = ("callId#callerUri#callStartTime#relCode#relReason\n"
                "id-01#<sip:4401@198.51.100.20>;tag=a1#2026-11-27T10:15:02-0500#800#\"800 Bye #2\"\n")
        # A comment before sep=#, and the title repeated where files were joined.
        text = "# exported\nsep=#\n" + base + "sep=#\n" + base
        ws = _ws(text)
        self.assertEqual(ws["detected_format"], "hsv")
        self.assertEqual(ws["record_count"], 2)
        self.assertEqual(_fields(ws)["relReason"]["sample"], "800 Bye #2")

    def test_a_byte_order_mark_and_an_undeclared_file(self):
        text = (FIXTURES / "dialogic_xms_cdr.csv").read_text(encoding="utf-8")
        ws = _ws("\ufeff" + text, "x.csv")
        self.assertEqual(ws["detected_format"], "hsv")
        self.assertEqual(ws["record_count"], 3)
        # Without sep=#: a title row and its data rows, three rows or two.
        undeclared = text.replace("sep=#\n", "", 1)
        self.assertEqual(_pl.detect_format(undeclared), "hsv")
        two = "\n".join(undeclared.splitlines()[:2]) + "\n"
        self.assertEqual(_ws(two, "x.csv")["record_count"], 1)

    def test_the_hsv_rule_names_its_anchor(self):
        rule = _scaffold(_fixture("dialogic_xms_cdr.csv"))
        self.assertIn("Recipe 17's positional cell with # in place of ;", rule)
        self.assertIn("Each opens with ^, as a file row carries no relay header", rule)

    # ---- near misses, left as 2.22.0 read them

    def test_near_misses_are_not_hash_files(self):
        tail = "#a#b#c#d#e#f#g"
        for text in (
            "# Release notes\n# ----\nitem #1 fixed\nitem #2#3 merged\nsee ticket #44\n",
            "# comment one\n# comment two\nalpha#beta#gamma#delta#\none#two#three#four#\n",
            "<14>Nov 27 10:00:01 build01 ci: job #4411 finished for issue #42 (#hotfix) user=alice\n"
            "<14>Nov 27 10:00:02 build01 ci: job #4412 finished for issue #43 (#hotfix) user=bob\n",
            # Lines of another format ending in a `#` list.
            "".join(f"user=u{i} action=login tags={tail}\n" for i in range(1, 4)),
            "".join(f"web0{i};alice;login;OK;{tail}\n" for i in range(1, 4)),
            "".join(f"{i},alice,{tail}\n" for i in range(1, 4)),
            "".join(f"{i}\talice\t{tail}\n" for i in range(1, 4)),
            "".join(f"user=u{i};action=login;tags={tail}\n" for i in range(1, 4)),
            # A banner, and two lines of hashtags.
            "########\n# a#b#c#d#e#f#g#h\n# a#b#c#d#e#f#g#h\n# a#b#c#d#e#f#g#h\n",
            "Loving the #sunset #beach #travel #photo #nature #sky #sea #fun\n"
            "Great #day #with #friends #and #family #at #park #now\n",
        ):
            self.assertNotEqual(_pl.detect_format(text), "hsv", text)

    # ---- the scaffold's capture

    def test_capture_reads_by_position(self):
        ws = _fixture("dialogic_xms_cdr.csv")
        line = (FIXTURES / "dialogic_xms_cdr.csv").read_text(encoding="utf-8").splitlines()[3]
        self.assertEqual(_capture(ws, "callDuration", line), "21")
        self.assertEqual(_capture(ws, "relCode", line), "800")
        self.assertEqual(_capture(ws, "audioRemoteIp", line), "198.51.100.21")

    def test_scaffold_lints_clean(self):
        rule = _scaffold(_fixture("dialogic_xms_cdr.csv"))
        self.assertEqual(_errors(rule), [])
        self.assertIn("A sep=# line and every title row", rule)


if __name__ == "__main__":
    unittest.main()
