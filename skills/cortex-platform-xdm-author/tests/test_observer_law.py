# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""The observer law: ERR-037 and WARN-062, pinned on a probe set.

The fifteen XTI-matched XDM fields carry the parties to the event, never
the device that wrote, relayed or collected the record
(references/hard-rules.md). ERR-037 is a taint check whose semantics are
written down in scripts/lint_rule.py's docstring. This file pins its
verdict on every probe below: each inventory shape the 2.19.0 design
found, a fictional reproduction of the SHAPE of every corpus refusal and
of every corpus question, fresh legitimate and leaking shapes, and the
known limits it declares, which are pinned as silent so that a change in
either direction fails here first.

A heuristic grown by patching one edge case at a time did not converge
in this bundle's previous two releases. If a probe here is wrong, change
the spec in the docstring and hard-rules.md first, then the probe.

Every address, host and value is fictional (RFC 5737 / RFC 2606).
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from _helpers import bundle_root, read_text  # noqa: E402

sys.path.insert(0, str(bundle_root() / "scripts"))

import lint_rule  # noqa: E402
import _xti  # noqa: E402

CODES = ("ERR-037", "WARN-062")

# Stage 0, as the scaffolder and references/syslog-envelope.md write it.
STAGE0 = (
    '    tmp_host_5424 = arrayindex(regextract(_raw_log, "<\\d{1,3}>\\d\\s+'
    '\\d{4}-\\d{2}-\\d{2}T[\\d:.+\\-]+Z?\\s+(\\S+)"), 0),\n'
    '    tmp_host_3164 = arrayindex(regextract(_raw_log, "^.*<\\d{1,3}>'
    '[A-Za-z]{3}\\s+\\d+\\s+[\\d:]+\\s+(\\S+)\\s"), 0),\n'
    '    tmp_client = arrayindex(regextract(_raw_log, "from\\s(\\S+)"), 0),\n'
    '    tmp_evt = arrayindex(regextract(_raw_log, "%(\\w+-\\d-\\w+)"), 0)\n'
    "| alter\n"
    "    tmp_syslog_host_raw = coalesce(tmp_host_5424, tmp_host_3164)\n"
    "| alter\n"
    '    tmp_syslog_host = if(tmp_syslog_host_raw != "-", tmp_syslog_host_raw)\n'
    "| alter\n"
    '    tmp_dev_ip = arrayindex(regextract(tmp_syslog_host, '
    '"^(\\d{1,3}(?:\\.\\d{1,3}){3})$"), 0),\n'
    '    tmp_is_auth = if(tmp_evt ~= "LOGIN", "yes"),\n'
    '    tmp_is_aaa = if(tmp_evt ~= "RADIUS", "yes"),\n'
    '    tmp_is_net = if(tmp_evt ~= "FLOW", "yes")\n'
)


def syslog_rule(drain: str) -> str:
    return (
        "[MODEL: dataset=probe_raw]\n"
        "filter\n    _raw_log != null\n"
        "| alter\n" + STAGE0 +
        "| alter\n"
        "    xdm.observer.name = tmp_syslog_host,\n" + drain + "\n;\n"
    )


def rule(*stages: str) -> str:
    return (
        "[MODEL: dataset=probe_raw]\n"
        "filter\n    _raw_log != null\n"
        + "".join("| alter\n" + s + "\n" for s in stages) + ";\n"
    )


def verdict(source: str) -> list:
    """(code, field) for every ERR-037 / WARN-062 finding, in line order."""
    return [(v["rule_id"], v["message"].split(" ", 1)[0])
            for v in lint_rule.lint(source) if v["rule_id"] in CODES]


E = "ERR-037"
W = "WARN-062"

# name -> (source, expected verdict). The comment on each says which
# inventory item, corpus shape or limit it pins.
PROBES = {
    # ---- leaking: the error tier -------------------------------------
    # Inventory 1: the retired syslog-envelope workaround, ungated.
    "envelope_workaround": (syslog_rule(
        "    xdm.target.ipv4 = tmp_dev_ip,\n"
        "    xdm.target.host.ipv4_addresses = if(tmp_dev_ip != null, "
        "arraycreate(tmp_dev_ip))"),
        [(E, "xdm.target.ipv4"), (E, "xdm.target.host.ipv4_addresses")]),
    # Inventory 1, corpus SR OS shape: a null test of the value is no gate.
    "null_guard_is_not_a_gate": (syslog_rule(
        '    xdm.target.ipv4 = if(tmp_dev_ip != null, tmp_dev_ip, '
        'tmp_is_auth = "yes", "")'),
        [(E, "xdm.target.ipv4")]),
    # Corpus SR OS shape: the IPv6 half, bare.
    "bare_ipv6": (syslog_rule(
        '    xdm.target.ipv6 = arrayindex(regextract(tmp_syslog_host, '
        '"^([0-9A-Fa-f:]+)$"), 0)'),
        [(E, "xdm.target.ipv6")]),
    # Inventory 7, corpus Catalyst / SaaS shape: a fallback, by coalesce.
    "coalesce_fallback": (syslog_rule(
        "    xdm.source.ipv4 = coalesce(tmp_client, tmp_dev_ip)"),
        [(E, "xdm.source.ipv4")]),
    # A fallback, as an if() default, even under a real gate.
    "if_default": (syslog_rule(
        '    xdm.source.ipv4 = if(tmp_is_auth = "yes", tmp_client, tmp_dev_ip)'),
        [(E, "xdm.source.ipv4")]),
    # Inventory 20, corpus Catalyst / SaaS shape: platform columns.
    "platform_bare": (rule(
        "    xdm.source.ipv4 = _final_reporting_device_ip"),
        [(E, "xdm.source.ipv4")]),
    "platform_coalesce": (rule(
        '    tmp_ip = json_extract_scalar(_raw_log, "$.ip")',
        "    xdm.source.ipv4 = coalesce(tmp_ip, _reporting_device_ip)"),
        [(E, "xdm.source.ipv4")]),
    "platform_gated_still_refused": (syslog_rule(
        '    xdm.source.ipv4 = if(tmp_is_aaa = "yes", _reporting_device_ip)'),
        [(E, "xdm.source.ipv4")]),
    "collector_column": (rule(
        "    xdm.intermediate.host.fqdn = _collector_name"),
        [(E, "xdm.intermediate.host.fqdn")]),
    # Inventory 12: an observer-derived name never goes to host.fqdn.
    "fqdn_ungated": (syslog_rule(
        "    xdm.target.host.fqdn = tmp_syslog_host"),
        [(E, "xdm.target.host.fqdn")]),
    "fqdn_gated_still_refused": (syslog_rule(
        '    xdm.source.host.fqdn = if(tmp_is_aaa = "yes", tmp_syslog_host)'),
        [(E, "xdm.source.host.fqdn")]),
    # Inventory 8 and 9: mirrored into both sides.
    "mirror_ungated": (syslog_rule(
        "    xdm.source.ipv4 = tmp_dev_ip,\n"
        "    xdm.target.ipv4 = tmp_dev_ip"),
        [(E, "xdm.source.ipv4"), (E, "xdm.target.ipv4")]),
    "mirror_same_gate": (syslog_rule(
        '    xdm.source.ipv4 = if(tmp_is_net = "yes", tmp_dev_ip),\n'
        '    xdm.target.ipv4 = if(tmp_is_net = "yes", tmp_dev_ip)'),
        [(E, "xdm.source.ipv4"), (E, "xdm.target.ipv4")]),
    # Derived temps, the critic's first measured failure of observer_temps.
    "derived_fallback_temp": (rule(
        STAGE0,
        "    tmp_src = coalesce(tmp_client, tmp_dev_ip)",
        "    xdm.observer.name = tmp_syslog_host,\n"
        "    xdm.source.ipv4 = tmp_src"),
        [(E, "xdm.source.ipv4")]),
    "transitive_chain": (rule(
        STAGE0,
        "    tmp_a = lowercase(tmp_syslog_host)",
        '    tmp_b = arrayindex(regextract(tmp_a, "^(\\d{1,3}(?:\\.\\d{1,3}){3})$"), 0)',
        "    xdm.intermediate.ipv4 = tmp_b"),
        [(E, "xdm.intermediate.ipv4")]),
    # Corpus IOS XR shape: a second capture at the observer's position.
    "same_position_capture": (rule(
        '    tmp_dev = arrayindex(regextract(_raw_log, "\\d+:\\s+(\\S+)\\s+node\\d:"), 0),\n'
        '    tmp_dev_ip = arrayindex(regextract(_raw_log, "\\d+:\\s+'
        '(\\d{1,3}(?:\\.\\d{1,3}){3})\\s+node\\d:"), 0),\n'
        '    tmp_peer = arrayindex(regextract(_raw_log, "server (\\S+)"), 0)',
        "    xdm.observer.name = tmp_dev,\n"
        "    xdm.target.ipv4 = coalesce(tmp_peer, tmp_dev_ip)"),
        [(E, "xdm.target.ipv4")]),
    # Inventory 4: Recipe 5's prepend-tolerant host, with no observer
    # assignment at all, is still the header host.
    "recipe5_host_unassigned": (rule(
        '    tmp_h = arrayindex(regextract(_raw_log, "^.*(?:<\\d{1,3}>)?'
        '[A-Za-z]{3}\\s+\\d+\\s+[\\d:]+\\s+(\\S+)\\s"), 0)',
        "    xdm.target.host.fqdn = tmp_h"),
        [(E, "xdm.target.host.fqdn")]),
    # Corpus Catalyst / HPE shape: the device's id-address into
    # intermediate, O7.
    "observer_uid_into_intermediate": (rule(
        "    tmp_device_ip = parsed -> device_ip",
        "    xdm.observer.unique_identifier = tmp_device_ip,\n"
        "    xdm.intermediate.ipv4 = tmp_device_ip"),
        [(E, "xdm.intermediate.ipv4")]),
    # Inventory 13, walkthrough 01 before 2.19.0: a vendor-literal capture
    # the rule itself names the observer, into intermediate.host.fqdn.
    "wsa_intermediate_fqdn": (rule(
        '    tmp_fqdn = arrayindex(regextract(_raw_log, "\\s(\\S+)\\s+accesslogs:"), 0)',
        "    xdm.observer.name = tmp_fqdn,\n"
        "    xdm.intermediate.host.fqdn = tmp_fqdn"),
        [(E, "xdm.intermediate.host.fqdn")]),
    # O6 / G3: the gate must sit at the ASSIGNMENT, not in a temp.
    "gate_in_temp_only": (rule(
        STAGE0,
        '    tmp_x = if(tmp_is_net = "yes", tmp_dev_ip)',
        "    xdm.observer.name = tmp_syslog_host,\n"
        "    xdm.target.ipv4 = tmp_x"),
        [(E, "xdm.target.ipv4")]),
    # A null test in one or-branch defeats the gate.
    "or_null_guard": (syslog_rule(
        '    xdm.source.ipv4 = if(tmp_is_aaa = "yes" or tmp_dev_ip != null, tmp_dev_ip)'),
        [(E, "xdm.source.ipv4")]),
    # Stage 2 fix, probe p8: a temp that returns only literals but whose
    # condition reads the device's value is a null test of the device in
    # disguise, not a record class, so it is no gate.
    "p8_class_temp_reads_the_device": (syslog_rule(
        '    xdm.target.ipv4 = if(tmp_has_dev = "yes", tmp_dev_ip)').replace(
        "    tmp_is_net = if(", '    tmp_has_dev = if(tmp_dev_ip != null, "yes"),\n'
        "    tmp_is_net = if("),
        [(E, "xdm.target.ipv4")]),
    # Transitively: a temp keyed on such a temp reads the device too.
    "p8_through_a_second_temp": (rule(
        STAGE0,
        '    tmp_has_dev = if(tmp_dev_ip != null, "yes")',
        '    tmp_is_dev = if(tmp_has_dev = "yes", "yes")',
        "    xdm.observer.name = tmp_syslog_host,\n"
        '    xdm.source.ipv4 = if(tmp_is_dev != null, tmp_dev_ip)'),
        [(E, "xdm.source.ipv4")]),
    # A warning-tier column in the condition disqualifies the same way.
    "p8_warning_tier_condition": (rule(
        '    tmp_has_dvc = if(dvc != null, "yes")',
        '    xdm.source.ipv4 = if(tmp_has_dvc = "yes", dvc)'),
        [(W, "xdm.source.ipv4")]),
    # A record-class temp a called [RULE:] defines from the device's value
    # is no gate either.
    "p8_from_a_called_rule": (
        "[RULE: classify]\nalter tmp_has_rd = if(_reporting_device_name != null, \"yes\");\n"
        "[MODEL: dataset=probe_raw]\n"
        "call classify\n"
        "| alter\n" + STAGE0 +
        "| alter\n"
        "    xdm.observer.name = tmp_syslog_host,\n"
        "    xdm.source.ipv4 = if(tmp_has_rd != null, tmp_dev_ip)\n;\n",
        [(E, "xdm.source.ipv4")]),
    # Fix round F15: a called [RULE:]'s class temp is judged with the
    # CALLER's temps, since XQL inlines the rule there, so one that tests
    # the caller's device value is no gate.
    "p8_called_rule_tests_the_caller_s_device": (
        "[RULE: classify]\nalter tmp_has_dev = if(tmp_dev_ip != null, \"yes\");\n"
        "[MODEL: dataset=probe_raw]\n"
        "filter\n    _raw_log != null\n"
        "| alter\n" + STAGE0 +
        "| call classify\n"
        "| alter\n"
        "    xdm.observer.name = tmp_syslog_host,\n"
        "    xdm.source.ipv4 = if(tmp_has_dev != null, tmp_dev_ip)\n;\n",
        [(E, "xdm.source.ipv4")]),
    # ...while a called rule's class temp that tests the record stays one.
    "called_rule_class_on_the_record": (
        "[RULE: classify]\nalter tmp_is_req = if(tmp_evt ~= \"RADIUS\", \"yes\");\n"
        "[MODEL: dataset=probe_raw]\n"
        "filter\n    _raw_log != null\n"
        "| alter\n" + STAGE0 +
        "| call classify\n"
        "| alter\n"
        "    xdm.observer.name = tmp_syslog_host,\n"
        "    xdm.source.ipv4 = if(tmp_is_req != null, tmp_dev_ip)\n;\n",
        []),
    # A condition on a raw column or a capture is not a record-class temp.
    "gate_on_raw_column": (syslog_rule(
        '    xdm.source.ipv4 = if(event_type = "login", tmp_dev_ip)'),
        [(E, "xdm.source.ipv4")]),
    "gate_on_capture_temp": (syslog_rule(
        '    xdm.source.ipv4 = if(tmp_evt = "SYS-5-RADIUS", tmp_dev_ip)'),
        [(E, "xdm.source.ipv4")]),
    # Every one of the fifteen, not only the addresses.
    "hash_field": (syslog_rule(
        "    xdm.target.file.sha256 = tmp_syslog_host"),
        [(E, "xdm.target.file.sha256")]),
    "dns_question": (syslog_rule(
        "    xdm.network.dns.dns_question.name = tmp_syslog_host"),
        [(E, "xdm.network.dns.dns_question.name")]),
    "address_array_member": (syslog_rule(
        "    xdm.target.host.ipv4_addresses = arraycreate(tmp_client, tmp_dev_ip)"),
        [(E, "xdm.target.host.ipv4_addresses")]),
    # Corpus Arista shape: a device-named column on both sides is a
    # mirror, which is an error on the warning tier too.
    "warning_tier_mirror": (rule(
        '    ipv4 = if(dvc ~= "\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}", dvc, null)',
        "    xdm.source.ipv4 = ipv4,\n"
        "    xdm.target.ipv4 = ipv4"),
        [(E, "xdm.source.ipv4"), (E, "xdm.target.ipv4")]),

    # Fix round F2: the HOSTNAME slot holding an address. Upstream
    # CiscoNexusModelingRules_1_3.xif's shape: a BSD header's address-only
    # host capture into xdm.intermediate.ipv4.
    "header_address_bsd_nexus": (rule(
        '    xdm.intermediate.ipv4 = arrayindex(regextract(_raw_log, '
        '"\\w{3}\\s+\\d{1,2}\\s\\d{2}\\:\\d{2}\\:\\d{2}\\s'
        '(\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3})"), 0)'),
        [(E, "xdm.intermediate.ipv4")]),
    "header_address_bsd_pri": (rule(
        '    tmp_h = arrayindex(regextract(_raw_log, "^<\\d+>\\w{3}\\s+\\d+\\s+'
        '[\\d:]+\\s+(\\d{1,3}(?:\\.\\d{1,3}){3})\\s"), 0)',
        "    xdm.target.ipv4 = tmp_h"),
        [(E, "xdm.target.ipv4")]),
    "header_address_5424": (rule(
        '    tmp_h = arrayindex(regextract(_raw_log, "<\\d{1,3}>\\d\\s+\\d{4}-'
        '\\d{2}-\\d{2}T\\S+\\s+(\\d{1,3}(?:\\.\\d{1,3}){3})\\s"), 0)',
        "    xdm.target.ipv4 = tmp_h"),
        [(E, "xdm.target.ipv4")]),
    "header_address_ipv6": (rule(
        '    tmp_h = arrayindex(regextract(_raw_log, "^<\\d+>\\w{3}\\s+\\d+\\s+'
        '[\\d:]+\\s+([0-9A-Fa-f]*:[0-9A-Fa-f:]+)\\s"), 0)',
        "    xdm.target.ipv6 = tmp_h"),
        [(E, "xdm.target.ipv6")]),
    # F9: the header spellings the signature now reads, and a negative
    # arrayindex, which reads the LAST match.
    "header_month_upper_lower": (rule(
        '    tmp_h = arrayindex(regextract(_raw_log, "^[A-Z][a-z]{2}\\s+\\d+\\s+'
        '[\\d:]+\\s+(\\S+)\\s"), 0)',
        "    xdm.target.ipv4 = tmp_h"),
        [(E, "xdm.target.ipv4")]),
    "header_month_alternation": (rule(
        '    tmp_h = arrayindex(regextract(_raw_log, "^(?:Jan|Feb|Mar|Apr|May|Jun|'
        'Jul|Aug|Sep|Oct|Nov|Dec)\\s+\\d+\\s+[\\d:]+\\s+(\\S+)\\s"), 0)',
        "    xdm.target.ipv4 = tmp_h"),
        [(E, "xdm.target.ipv4")]),
    "header_month_three_nonspace": (rule(
        '    tmp_h = arrayindex(regextract(_raw_log, "^\\S{3}\\s+\\d+\\s+'
        '[\\d:]+\\s+(\\S+)\\s"), 0)',
        "    xdm.target.ipv4 = tmp_h"),
        [(E, "xdm.target.ipv4")]),
    "header_clock_plus": (rule(
        '    tmp_h = arrayindex(regextract(_raw_log, "^\\w{3}\\s+\\d+\\s+'
        '\\d+:\\d+:\\d+\\s+(\\S+)\\s"), 0)',
        "    xdm.target.ipv4 = tmp_h"),
        [(E, "xdm.target.ipv4")]),
    "header_iso_escaped_hyphen": (rule(
        '    tmp_h = arrayindex(regextract(_raw_log, "<\\d{1,3}>\\d\\s+\\d{4}\\-'
        '\\d{2}\\-\\d{2}T\\S+\\s+(\\S+)"), 0)',
        "    xdm.target.ipv4 = tmp_h"),
        [(E, "xdm.target.ipv4")]),
    "header_negative_index": (rule(
        '    tmp_h = arrayindex(regextract(_raw_log, "^<\\d+>\\w{3}\\s+\\d+\\s+'
        '[\\d:]+\\s+(\\S+)\\s"), -1)',
        "    xdm.target.ipv4 = tmp_h"),
        [(E, "xdm.target.ipv4")]),
    # F3/F30: incidr() as a function, the device in a value branch whose
    # condition names no record-class temp.
    "incidr_fn_device_value": (syslog_rule(
        '    xdm.source.ipv4 = if(incidr(tmp_client, "10.0.0.0/8"), tmp_dev_ip, tmp_client)'),
        [(E, "xdm.source.ipv4")]),
    # F4/F14: the INNERMOST if() decides; the device as the default of its
    # own if(), even inside a gated branch, is a fallback.
    "innermost_default": (syslog_rule(
        '    xdm.source.ipv4 = if(tmp_is_aaa = "yes", if(tmp_client != null, '
        'tmp_client, tmp_dev_ip))'),
        [(E, "xdm.source.ipv4")]),
    # F5: replace()'s replacement is written into the result, so it
    # carries the value.
    "replace_replacement_carries": (rule(
        STAGE0,
        '    tmp_x = replace(tmp_evt, "LOGIN", tmp_dev_ip)',
        "    xdm.observer.name = tmp_syslog_host,\n"
        "    xdm.target.ipv4 = tmp_x"),
        [(E, "xdm.target.ipv4")]),
    # F8: an alias does not defeat the categorical refusals.
    "platform_alias_gated": (syslog_rule(
        '    xdm.source.ipv4 = if(tmp_is_aaa = "yes", tmp_p)').replace(
        "    tmp_is_net = if(", "    tmp_p = _reporting_device_ip,\n    tmp_is_net = if("),
        [(E, "xdm.source.ipv4")]),
    "mirror_through_two_aliases": (rule(
        STAGE0,
        "    tmp_a = tmp_syslog_host,\n    tmp_b = tmp_syslog_host",
        "    xdm.observer.name = tmp_syslog_host,\n"
        '    xdm.source.host.ipv4_addresses = arraycreate(tmp_client),\n'
        '    xdm.source.ipv4 = if(tmp_is_net = "yes", tmp_a),\n'
        '    xdm.target.ipv4 = if(tmp_is_net = "yes", tmp_b)'),
        [(E, "xdm.source.ipv4"), (E, "xdm.target.ipv4")]),
    # F36: an anchored context makes a different group body the same
    # position (host= is host= whatever the class).
    "same_position_anchored_key": (rule(
        '    tmp_n = arrayindex(regextract(_raw_log, "host=(\\S+)"), 0),\n'
        '    tmp_a = arrayindex(regextract(_raw_log, "host=(\\d{1,3}(?:\\.\\d{1,3}){3})"), 0)',
        "    xdm.observer.name = tmp_n,\n"
        "    xdm.source.ipv4 = tmp_a"),
        [(E, "xdm.source.ipv4")]),

    # ---- legitimate: silent -------------------------------------------
    # G2: the device as the source of a connection it initiates, gated.
    "g2_gated_source": (syslog_rule(
        '    xdm.source.ipv4 = if(tmp_is_aaa = "yes", tmp_dev_ip)'),
        []),
    # A gate on a record-class temp tested for null is still a gate.
    "class_flag_null_test": (syslog_rule(
        '    xdm.source.ipv4 = if(tmp_is_aaa != null, tmp_dev_ip)'),
        []),
    # O6: a login INTO the device names it in target.resource.name and
    # pads target.ipv4.
    "o6_login_into_device": (syslog_rule(
        '    xdm.target.resource.name = if(tmp_is_auth = "yes", tmp_syslog_host),\n'
        '    xdm.target.ipv4 = if(tmp_is_auth = "yes", ""),\n'
        "    xdm.source.ipv4 = tmp_client"),
        []),
    # The observer in observer.* and a non-XTI leaf is outside the law.
    "observer_only": (syslog_rule(
        "    xdm.target.host.hostname = tmp_syslog_host"),
        []),
    # A payload party.
    "payload_party": (syslog_rule(
        "    xdm.source.ipv4 = tmp_client"),
        []),
    # Compared, not used as a value.
    "predicate_only": (syslog_rule(
        "    xdm.source.ipv4 = if(tmp_client != tmp_dev_ip, tmp_client)"),
        []),
    # Recipe 6 as 2.19.0 writes it: the device excluded by arrayfilter.
    "arrayfilter_exclusion": (rule(
        STAGE0,
        '    tmp_ips = regextract(_raw_log, "(\\d{1,3}(?:\\.\\d{1,3}){3})")',
        "    xdm.observer.name = tmp_syslog_host,\n"
        "    xdm.source.ipv4 = arrayindex(arrayfilter(tmp_ips, "
        '"@element" != tmp_dev_ip), 0)'),
        []),
    # _raw_log is never tainted, the critic's second measured failure.
    "raw_log_not_tainted": (syslog_rule(
        '    xdm.source.ipv4 = arrayindex(regextract(_raw_log, "src=(\\S+)"), 0)'),
        []),
    # Statement scope, the critic's third measured failure: a name reused
    # in another statement is another value.
    "statement_scope": (
        "[MODEL: dataset=probe_raw]\n"
        "filter\n    _raw_log != null\n"
        "| alter\n" + STAGE0 +
        "| alter\n    xdm.observer.name = tmp_syslog_host\n;\n"
        "filter\n    _raw_log contains \"x\"\n"
        "| alter\n"
        '    tmp_syslog_host = arrayindex(regextract(_raw_log, "client=(\\S+)"), 0)\n'
        "| alter\n    xdm.source.ipv4 = tmp_syslog_host\n;\n",
        []),
    # The priority and the tag are header fields, but not the host.
    "header_tag_not_host": (rule(
        '    tmp_app = arrayindex(regextract(_raw_log, "<\\d{1,3}>\\d\\s+'
        '\\S+\\s+\\S+\\s+(\\S+)"), 0)',
        "    xdm.source.host.fqdn = tmp_app"),
        []),
    # A device-named column under a record-class gate is not asked about.
    "warning_tier_gated": (syslog_rule(
        '    xdm.source.ipv4 = if(tmp_is_aaa = "yes", dvc)'),
        []),
    # The resident-agent columns are not asked about.
    "resident_agent_column": (rule(
        "    xdm.source.ipv4 = agentIpV4"),
        []),
    # The administered device on an AAA record is a named target.
    "aaa_administered_device": (rule(
        "    xdm.target.ipv4 = dvc_ip"),
        []),
    # A mirror of a party is not this law's business.
    "party_mirror": (rule(
        '    tmp_ip = json_extract_scalar(_raw_log, "$.ip")',
        "    xdm.source.ipv4 = tmp_ip,\n"
        "    xdm.target.ipv4 = tmp_ip"),
        []),

    # F3/F30: incidr() as a function compares; it is never a value.
    "incidr_fn_device_compared": (syslog_rule(
        '    xdm.source.ipv4 = if(incidr(tmp_dev_ip, "10.0.0.0/8"), tmp_client, null)'),
        []),
    "incidr_fn_negated": (syslog_rule(
        '    xdm.source.ipv4 = if(not incidr(tmp_dev_ip, "10.0.0.0/8"), tmp_client)'),
        []),
    "incidr_fn_in_a_gate": (syslog_rule(
        '    xdm.source.ipv4 = if(tmp_is_aaa != null and incidr(tmp_dev_ip, '
        '"10.0.0.0/8"), tmp_dev_ip)'),
        []),
    "incidr_fn_class_temp": (rule(
        STAGE0,
        '    tmp_to_aaa = if(incidr(tmp_client, "192.0.2.0/24"), "yes")',
        "    xdm.observer.name = tmp_syslog_host,\n"
        '    xdm.source.ipv4 = if(tmp_to_aaa = "yes", tmp_dev_ip)'),
        []),
    # F4/F14: a gated value branch nested in an outer default is gated,
    # as its flat spelling is.
    "nested_gate_in_default": (syslog_rule(
        '    xdm.source.ipv4 = if(tmp_is_net = "yes", tmp_client, '
        'if(tmp_is_aaa = "yes", tmp_dev_ip))'),
        []),
    "flat_gate_same_meaning": (syslog_rule(
        '    xdm.source.ipv4 = if(tmp_is_net = "yes", tmp_client, '
        'tmp_is_aaa = "yes", tmp_dev_ip)'),
        []),
    "o6_pad_beside_a_gated_role": (syslog_rule(
        '    xdm.source.ipv4 = if(tmp_is_auth = "yes", tmp_client, '
        'if(tmp_is_aaa = "yes", tmp_dev_ip))'),
        []),
    # F5/F26: a delimiter, a pattern or the text a replace() looks for does
    # not reach the result.
    "split_on_the_host": (rule(
        STAGE0,
        "    tmp_body = arrayindex(split(_raw_log, tmp_syslog_host), 1)",
        '    tmp_cl = arrayindex(regextract(tmp_body, "from (\\S+)"), 0)',
        "    xdm.observer.name = tmp_syslog_host,\n"
        "    xdm.source.ipv4 = tmp_cl"),
        []),
    "replace_out_the_host": (rule(
        STAGE0,
        '    tmp_body = replace(_raw_log, tmp_syslog_host, "")',
        '    tmp_cl = arrayindex(regextract(tmp_body, "from (\\S+)"), 0)',
        "    xdm.observer.name = tmp_syslog_host,\n"
        "    xdm.source.ipv4 = tmp_cl"),
        []),
    "host_in_a_pattern": (rule(
        STAGE0,
        '    tmp_cl = arrayindex(regextract(_raw_log, concat(tmp_syslog_host, '
        '" \\S+ from (\\S+)")), 0)',
        "    xdm.observer.name = tmp_syslog_host,\n"
        "    xdm.source.ipv4 = tmp_cl"),
        []),
    # F5/F35: an ISO date is a header only behind a PRI token or a ^
    # anchor, so an application line that starts with one is not read as
    # a syslog header.
    "iso_led_application_line": (rule(
        '    tmp_c = arrayindex(regextract(_raw_log, "\\d{4}-\\d{2}-\\d{2}T'
        '[\\d:.]+Z\\s+(\\S+)"), 0)',
        "    xdm.source.ipv4 = tmp_c"),
        []),
    # F6: a record-class temp a called [RULE:] defines is a gate.
    "gate_from_called_rule": (
        "[RULE: classify]\nalter tmp_is_aaa_client = if(_raw_log ~= \"AAA client\", \"yes\");\n"
        "[MODEL: dataset=probe_raw]\n"
        "call classify\n"
        "| alter\n" + STAGE0 +
        "| alter\n"
        "    xdm.observer.name = tmp_syslog_host,\n"
        "    xdm.source.ipv4 = if(tmp_is_aaa_client != null, tmp_dev_ip)\n;\n",
        []),
    "gate_from_called_rule_in_the_preamble": (
        "[RULE: classify]\nalter tmp_is_aaa2 = if(_raw_log ~= \"AAA client\", \"yes\");\n"
        "[MODEL: dataset=other_raw]\nfilter _raw_log != null\n| alter\n"
        "    xdm.event.id = \"1\"\n;\n"
        "[MODEL: dataset=probe_raw]\n"
        "call classify\n"
        "| alter\n" + STAGE0 +
        "| alter\n"
        "    xdm.observer.name = tmp_syslog_host,\n"
        "    xdm.source.ipv4 = if(tmp_is_aaa2 != null, tmp_dev_ip)\n;\n",
        []),
    # F7: the field an arrow or json_extract reads is what the value is;
    # the object's own name is not asked about (upstream
    # DropboxEventCollector_1_3.xif's shape).
    "arrow_subfield_of_a_device_named_object": (rule(
        "    xdm.source.ipv4 = origin -> geo_location.ip_address"),
        []),
    "json_subfield_of_a_device_named_object": (rule(
        '    xdm.source.ipv4 = json_extract_scalar(device_ip, "$.client")'),
        []),
    "arrow_subfield_mirror": (rule(
        "    xdm.source.ipv4 = origin -> ip,\n"
        "    xdm.target.ipv4 = origin -> ip"),
        []),
    # F36: a bare-class context does not pin a position, so a party
    # capture that shares only \s(...)\s with the observer's is not it.
    "same_context_unanchored": (rule(
        '    tmp_n = arrayindex(regextract(_raw_log, "\\s(\\S+)\\s"), 0),\n'
        '    tmp_a = arrayindex(regextract(_raw_log, "\\s(\\d{1,3}(?:\\.\\d{1,3}){3})\\s"), 0)',
        "    xdm.observer.name = tmp_n,\n"
        "    xdm.source.ipv4 = tmp_a"),
        []),

    # ---- the warning tier: questions ----------------------------------
    # Corpus CEF shapes (ForeScout, Illusive, ForcepointSWG).
    "cef_dvc_ungated": (rule(
        "    xdm.source.ipv4 = dvc"),
        [(W, "xdm.source.ipv4")]),
    # Corpus Deep Security shape: a raw column written to the observer and
    # to a party field, the resident-agent case the linter cannot see.
    "raw_column_observer_and_party": (rule(
        "    xdm.observer.name = coalesce(hostcol, addrcol),\n"
        "    xdm.source.ipv4 = addrcol"),
        [(W, "xdm.source.ipv4")]),
    "cef_dvc_default": (rule(
        '    xdm.source.ipv4 = if(src != null, src, dvc)'),
        [(W, "xdm.source.ipv4")]),
    # Owner ruling 2026-11-14: any observer value in a host.fqdn field is
    # ERR-037, on either tier.
    "json_leaf_devname": (rule(
        '    xdm.target.host.fqdn = json_extract_scalar(_raw_log, "$.devname")'),
        [(E, "xdm.target.host.fqdn")]),
    "same_structured_field": (rule(
        '    xdm.observer.name = json_extract_scalar(_raw_log, "$.reporter"),\n'
        '    xdm.source.ipv4 = json_extract_scalar(_raw_log, "$.reporter")'),
        [(W, "xdm.source.ipv4")]),

    # ---- known limits, pinned silent ----------------------------------
    # A payload token naming the device is not a taint root (O6, O7): a
    # review judgement, counted at runtime by verify_rule.py --observer.
    "limit_payload_token": (rule(
        STAGE0,
        '    tmp_local = arrayindex(regextract(_raw_log, "local address (\\S+)"), 0)',
        "    xdm.observer.name = tmp_syslog_host,\n"
        "    xdm.target.ipv4 = tmp_local"),
        []),
    # Whether a gate's class is one the law allows is not judged: O6 keeps
    # a login INTO the device out of target.ipv4 under any gate.
    "limit_gate_class_unjudged": (syslog_rule(
        '    xdm.target.ipv4 = if(tmp_is_auth = "yes", tmp_dev_ip)'),
        []),
    # A header capture whose pattern spells no header, not written to the
    # observer, is not recognised.
    "limit_unshaped_header_capture": (rule(
        '    tmp_d = arrayindex(regextract(_raw_log, "\\s([\\w.-]+)\\s"), 1)',
        "    xdm.target.host.fqdn = tmp_d"),
        []),
    # A value set in a called [RULE:] is not followed into the caller.
    "limit_called_rule": (
        "[RULE: obs]\nalter xdm.observer.name = devhost;\n"
        "[MODEL: dataset=probe_raw]\n"
        "call obs\n| alter\n    xdm.source.host.fqdn = devhost\n;\n",
        []),
    # F11: an inline token grab that is not a regextract, written to the
    # observer and repeated into an XTI field, is not recognised; held in a
    # temp it is (root 3).
    "limit_inline_split_grab": (rule(
        '    xdm.observer.name = arrayindex(split(_raw_log, " "), 3),\n'
        '    xdm.target.ipv4 = arrayindex(split(_raw_log, " "), 3)'),
        []),
    # F35: the declared false positive. A record that is not syslog but
    # starts with a BSD timestamp: a party captured right after it reads as
    # the header host.
    "limit_fp_bsd_led_record": (rule(
        '    tmp_c = arrayindex(regextract(_raw_log, "[A-Za-z]{3}\\s+\\d+\\s+'
        '[\\d:]+\\s+(\\S+)"), 0)',
        "    xdm.source.host.fqdn = tmp_c"),
        [(E, "xdm.source.host.fqdn")]),
}

# The owner's ruling of 2026-11-14 on the tier, SPLIT BY CASE: the tier is
# the value's ROOT's, never whether a temp carries it. A vendor
# self-column, or a dataset column the rule writes to xdm.observer.*, is a
# question (WARN-062) only where a resident agent could stand for its host,
# silent where the header declares that field as a resident agent; in a
# host.fqdn field (a), an xdm.intermediate.* field (b) or a mirror (c) it
# is ERR-037, raw, through a temp, gated or declared.
RESIDENT = (
    "// OBSERVER AS PARTY\n"
    "//   xdm.source.ipv4       -- gate tmp_is_host; class FILE_EVENT; role resident agent\n"
    "//   xdm.source.host.hostname -- gate tmp_is_host; class FILE_EVENT; role resident agent\n"
    "//   xdm.source.host.fqdn  -- gate tmp_is_host; class FILE_EVENT; role resident agent\n"
    "//   xdm.target.ipv4       -- gate tmp_is_host; class FILE_EVENT; role resident agent\n"
    "\n"
)
CLASSIFY = '    tmp_is_x = if(_raw_log ~= "X", "yes")'

TIER_PROBES = {
    # (a) a host.fqdn field
    "a_raw": (rule("    xdm.source.host.fqdn = dvchost"),
              [(E, "xdm.source.host.fqdn")]),
    "a_through_a_temp": (rule("    tmp_d = dvchost", "    xdm.source.host.fqdn = tmp_d"),
                         [(E, "xdm.source.host.fqdn")]),
    "a_gated": (rule(CLASSIFY, '    xdm.source.host.fqdn = if(tmp_is_x = "yes", dvchost)'),
                [(E, "xdm.source.host.fqdn")]),
    "a_declared": (RESIDENT + rule("    xdm.source.host.fqdn = dvchost"),
                   [(E, "xdm.source.host.fqdn")]),
    "a_observer_written_column": (rule(
        "    xdm.observer.name = hostcol,\n    xdm.target.host.fqdn = hostcol"),
        [(E, "xdm.target.host.fqdn")]),
    # (b) any xdm.intermediate.* field, XTI-matched or not
    "b_raw": (rule("    xdm.intermediate.ipv4 = dvc"), [(E, "xdm.intermediate.ipv4")]),
    "b_through_a_temp": (rule("    tmp_d = dvc", "    xdm.intermediate.ipv4 = tmp_d"),
                         [(E, "xdm.intermediate.ipv4")]),
    "b_gated": (rule(CLASSIFY, '    xdm.intermediate.ipv4 = if(tmp_is_x = "yes", dvc)'),
                [(E, "xdm.intermediate.ipv4")]),
    "b_hostname_leaf": (rule("    xdm.intermediate.host.hostname = dvchost"),
                        [(E, "xdm.intermediate.host.hostname")]),
    "b_error_root_gated": (syslog_rule(
        '    xdm.intermediate.ipv4 = if(tmp_is_net = "yes", tmp_dev_ip)'),
        [(E, "xdm.intermediate.ipv4")]),
    "b_a_different_hop": (rule("    xdm.intermediate.ipv4 = upstream_proxy_ip"), []),
    # (c) a mirror into both sides
    "c_raw": (rule("    xdm.source.ipv4 = dvc,\n    xdm.target.ipv4 = dvc"),
              [(E, "xdm.source.ipv4"), (E, "xdm.target.ipv4")]),
    "c_through_a_temp": (rule("    tmp_d = dvc",
                              "    xdm.source.ipv4 = tmp_d,\n    xdm.target.ipv4 = tmp_d"),
                         [(E, "xdm.source.ipv4"), (E, "xdm.target.ipv4")]),
    "c_gated": (rule(CLASSIFY,
                     '    xdm.source.ipv4 = if(tmp_is_x = "yes", dvc),\n'
                     '    xdm.target.ipv4 = if(tmp_is_x = "yes", dvc)'),
                [(E, "xdm.source.ipv4"), (E, "xdm.target.ipv4")]),
    "c_declared": (RESIDENT + rule("    xdm.source.ipv4 = dvc,\n    xdm.target.ipv4 = dvc"),
                   [(E, "xdm.source.ipv4"), (E, "xdm.target.ipv4")]),
    # Where a resident agent could stand in an XTI field: a question, or
    # silent if declared.
    "resident_undeclared": (rule("    xdm.source.ipv4 = dvc"), [(W, "xdm.source.ipv4")]),
    "resident_undeclared_through_a_temp": (rule("    tmp_d = dvc", "    xdm.source.ipv4 = tmp_d"),
                                           [(W, "xdm.source.ipv4")]),
    "resident_declared": (RESIDENT + rule("    xdm.source.ipv4 = dvc"), []),
    "resident_declared_elsewhere_only": (RESIDENT + rule("    xdm.target.ipv6 = dvc"),
                                         [(W, "xdm.target.ipv6")]),
    # Pinned silent: source and target host.hostname are out of scope,
    # because XTI does not match them (owner ruling, corrected 2026-11-14).
    # Neither tier judges them, declared or not.
    "hostname_leaf_column_out_of_scope": (rule("    xdm.source.host.hostname = dvchost"), []),
    "hostname_leaf_declared_out_of_scope": (
        RESIDENT + rule("    xdm.source.host.hostname = dvchost"), []),
    "hostname_leaf_observer_column_out_of_scope": (rule(
        "    xdm.observer.name = hostcol,\n    xdm.target.host.hostname = hostcol"), []),
    # The reviewer's inconsistency, resolved by the root: a dataset column
    # written to the observer is the warning tier raw AND through a temp.
    "observer_column_raw": (rule(
        "    xdm.observer.name = reporter_host,\n    xdm.target.ipv4 = reporter_host"),
        [(W, "xdm.target.ipv4")]),
    "observer_column_through_a_temp": (rule(
        "    tmp_r = reporter_host",
        "    xdm.observer.name = tmp_r,\n    xdm.target.ipv4 = tmp_r"),
        [(W, "xdm.target.ipv4")]),
    "observer_json_field_through_a_temp": (rule(
        '    tmp_h = json_extract_scalar(_raw_log, "$.host")',
        "    xdm.observer.name = tmp_h,\n    xdm.source.ipv4 = tmp_h"),
        [(W, "xdm.source.ipv4")]),
    # A column in an XTI field no host stands in.
    "column_in_a_hash": (rule("    xdm.target.file.sha256 = devid"),
                         [(E, "xdm.target.file.sha256")]),
    # The error tier is unchanged: a declaration does not excuse it. A
    # hostname leaf is out of scope on this tier too, as XTI does not
    # match it.
    "error_root_declared_still_refused": (RESIDENT + syslog_rule(
        "    xdm.source.ipv4 = tmp_dev_ip"),
        [(E, "xdm.source.ipv4")]),
    "error_root_in_a_hostname_leaf": (syslog_rule(
        "    xdm.source.host.hostname = tmp_syslog_host"), []),
    # Re-review F1/F13: no resident agent stands in the DNS question or a
    # hash, so BOTH tiers are refused there, gated or not.
    "gated_header_in_dns_question": (syslog_rule(
        '    xdm.network.dns.dns_question.name = if(tmp_is_aaa = "yes", tmp_syslog_host)'),
        [(E, "xdm.network.dns.dns_question.name")]),
    "gated_observer_temp_in_a_hash": (rule(
        '    tmp_n = arrayindex(regextract(_raw_log, "sn=(\\S+)"), 0),\n'
        '    tmp_is_aaa = if(_raw_log ~= "AAA", "yes")',
        "    xdm.observer.unique_identifier = tmp_n,\n"
        '    xdm.target.process.executable.md5 = if(tmp_is_aaa = "yes", tmp_n)'),
        [(E, "xdm.target.process.executable.md5")]),
    # Re-review F12/F5: relay_ip is not an observer column; a relay the
    # record names is a different hop, which O7 allows in intermediate.
    "relay_hop_in_intermediate": (rule("    xdm.intermediate.ipv4 = relay_ip"), []),
    "relay_hop_subfield_in_intermediate": (rule(
        "    xdm.intermediate.ipv4 = dhcp -> relay_ip"), []),
    # Re-review F2/F3/F14: the same record is decided by the record-class
    # temps the gates name, never by spelling; an ungated side meets any
    # gate.
    "mirror_gate_spelled_two_ways": (syslog_rule(
        '    xdm.source.ipv4 = if(tmp_is_aaa = "yes", tmp_dev_ip),\n'
        '    xdm.target.ipv4 = if(tmp_is_aaa != null, tmp_dev_ip)'),
        [(E, "xdm.source.ipv4"), (E, "xdm.target.ipv4")]),
    "mirror_gate_with_an_extra_and_term": (syslog_rule(
        '    xdm.source.ipv4 = if(tmp_is_aaa = "yes", tmp_dev_ip),\n'
        '    xdm.target.ipv4 = if(tmp_is_aaa = "yes" and tmp_is_auth = null, tmp_dev_ip)'),
        [(E, "xdm.source.ipv4"), (E, "xdm.target.ipv4")]),
    "mirror_gate_with_a_nested_null_test": (syslog_rule(
        '    xdm.source.ipv4 = if(tmp_is_aaa = "yes", tmp_syslog_host),\n'
        '    xdm.target.ipv4 = if(tmp_is_aaa = "yes", '
        'if(tmp_syslog_host != null, tmp_syslog_host))'),
        [(E, "xdm.source.ipv4"), (E, "xdm.target.ipv4")]),
    "mirror_declared_ungated_beside_gated": (RESIDENT + rule(
        CLASSIFY,
        "    xdm.source.ipv4 = dvc,\n"
        '    xdm.target.ipv4 = if(tmp_is_x = "yes", dvc)'),
        [(E, "xdm.source.ipv4"), (E, "xdm.target.ipv4")]),
    # Declared false positive (stage 2, p8): a class temp whose condition
    # pairs a real class test with a null test of the device reads the
    # device, so it is no gate. Keep the class test in its own temp.
    "limit_fp_class_and_device_in_one_temp": (syslog_rule(
        '    xdm.source.ipv4 = if(tmp_aaa_dev = "yes", tmp_dev_ip)').replace(
        "    tmp_is_net = if(",
        '    tmp_aaa_dev = if(tmp_evt ~= "RADIUS" and tmp_dev_ip != null, "yes"),\n'
        "    tmp_is_net = if("),
        [(E, "xdm.source.ipv4")]),
    # Declared false positive: one record-class temp tested oppositely
    # cannot hold on one record, but the gate set is the same.
    "limit_fp_opposite_tests_of_one_gate": (syslog_rule(
        '    xdm.source.ipv4 = if(tmp_is_aaa = "yes", tmp_dev_ip),\n'
        '    xdm.target.ipv4 = if(tmp_is_aaa = null, tmp_dev_ip)'),
        [(E, "xdm.source.ipv4"), (E, "xdm.target.ipv4")]),
    "different_gates_are_not_a_mirror": (syslog_rule(
        '    xdm.source.ipv4 = if(tmp_is_aaa = "yes", tmp_dev_ip),\n'
        '    xdm.target.ipv4 = if(tmp_is_net = "yes", tmp_dev_ip)'),
        []),
    # Re-review F8: a [0-9] clock and a lower-case month alternation.
    "header_clock_bracket_digits": (rule(
        '    tmp_h = arrayindex(regextract(_raw_log, "^[A-Za-z]{3}\\s+\\d{1,2}\\s+'
        '[0-9]{2}:[0-9]{2}:[0-9]{2}\\s+(\\S+)\\s"), 0)',
        "    xdm.target.ipv4 = tmp_h"),
        [(E, "xdm.target.ipv4")]),
    "header_month_alternation_lower_case": (rule(
        '    tmp_h = arrayindex(regextract(_raw_log, "^(?:jan|feb|mar|apr|may|jun|'
        'jul|aug|sep|oct|nov|dec)\\s+[0-9]{1,2}\\s+[\\d:]+\\s+(\\S+)\\s"), 0)',
        "    xdm.target.ipv4 = tmp_h"),
        [(E, "xdm.target.ipv4")]),
}
PROBES.update(TIER_PROBES)


def template_party_section(row: str) -> str:
    """The header template's OBSERVER AS PARTY section exactly as shipped,
    prose kept, with its placeholder row replaced by ``row``."""
    text = read_text("assets/modeling_header_template.xql")
    start = text.index("// OBSERVER AS PARTY")
    end = text.index("// NAMED PARTIES")
    section = text[start:end]
    placeholder = [ln for ln in section.splitlines() if "<xti field>" in ln][0]
    return section.replace(placeholder, row) + "\n"


class TestErr037ProbeSet(unittest.TestCase):
    """The verdict on every probe, both directions."""

    def test_every_probe(self):
        for name, (source, expected) in PROBES.items():
            with self.subTest(probe=name):
                self.assertEqual(verdict(source), expected)

    def test_probe_set_covers_every_shape(self):
        shapes = {
            "ungated", "nogate", "coalesce", "default", "platform", "fqdn",
            "mirror", "mirror_ungated", "intermediate", "nothere",
        }
        seen = set()
        for source, _expected in PROBES.values():
            for f in lint_rule._observer_analysis(source.splitlines()):
                seen.add(f["shape"])
        self.assertEqual(shapes - seen, set())

    def test_refusal_is_an_error_and_the_question_a_warning(self):
        vs = [v for v in lint_rule.lint(PROBES["envelope_workaround"][0])
              if v["rule_id"] == E]
        self.assertTrue(vs and all(v["severity"] == "error" for v in vs))
        ws = [v for v in lint_rule.lint(PROBES["cef_dvc_ungated"][0])
              if v["rule_id"] == W]
        self.assertTrue(ws and all(v["severity"] == "warning" for v in ws))
        self.assertIn("question", ws[0]["message"])


class TestOneHeaderTwoReaders(unittest.TestCase):
    """Re-review F4/F15: a declaration written into the template's own
    OBSERVER AS PARTY section, its prose kept, is read by the linter and
    by verify_rule.py alike."""

    ROW = "//   xdm.source.ipv4       -- gate tmp_is_host; class FILE_EVENT; role resident agent"

    def test_the_template_layout_declares(self):
        src = template_party_section(self.ROW) + rule("    xdm.source.ipv4 = dvc")
        self.assertEqual(verdict(src), [])
        self.assertEqual(lint_rule._observer_party_rows(src.splitlines()),
                         {"xdm.source.ipv4": ["resident agent"]})

    def test_the_two_tools_agree(self):
        import verify_rule  # noqa: PLC0415
        headers = [
            template_party_section(self.ROW),
            RESIDENT,
            template_party_section(self.ROW) + "// NAMED PARTIES\n"
            "//   xdm.target.ipv4       -- gate tmp_is_log; class LOG_EVT; party the collector\n",
        ]
        wt = read_text("references/worked-examples/04-trend-micro-vision-one-pattern-d.md")
        headers.append(wt[wt.index("// Trend Micro Vision One"):wt.index("[MODEL:")])
        for header in headers:
            with self.subTest(header=header[:40]):
                lint_fields = {f for f in lint_rule._observer_party_rows(header.splitlines())
                               if f in _xti.XTI_FIELDS}
                self.assertEqual(lint_fields,
                                 set(verify_rule.declared_observer_classes(header)))
        self.assertEqual(verify_rule._HEADER_HEADING_RE.pattern,
                         lint_rule._HEADER_HEADING_RE.pattern)


class TestXtiFieldList(unittest.TestCase):
    """One copy of the fifteen, and the reference pages agree with it."""

    def test_fifteen_distinct_schema_paths(self):
        self.assertEqual(len(_xti.XTI_FIELDS), 15)
        self.assertEqual(len(set(_xti.XTI_FIELDS)), 15)
        import _xdm_schema  # noqa: PLC0415
        schema = _xdm_schema.load_xdm_paths()
        for path in _xti.XTI_FIELDS:
            with self.subTest(path=path):
                self.assertIn(path, schema)

    def test_hard_rules_names_all_fifteen(self):
        text = read_text("references/hard-rules.md")
        law = text[text.index("## The observer law"):]
        law = law[:law.index("\n## ", 3)] if "\n## " in law[3:] else law
        for path in _xti.XTI_FIELDS:
            with self.subTest(path=path):
                self.assertIn(path, law)

    def test_sides_are_subsets(self):
        self.assertLessEqual(set(_xti.XTI_SOURCE_SIDE), set(_xti.XTI_FIELDS))
        self.assertLessEqual(set(_xti.XTI_TARGET_SIDE), set(_xti.XTI_FIELDS))
        self.assertLessEqual(set(_xti.XTI_FQDN_FIELDS), set(_xti.XTI_FIELDS))

    def test_dvc_ip_is_not_an_observer_column(self):
        # The administered device on a TACACS+ record, a named target.
        self.assertFalse(_xti.is_observer_column("dvc_ip"))
        self.assertTrue(_xti.is_observer_column("dvc"))
        self.assertTrue(_xti.is_observer_column("_final_reporting_device_ip"))


class TestKnownLimitsAreDeclared(unittest.TestCase):
    """Every limit the probe set pins silent is written where an author
    reads it: the linter's docstring and the law's page."""

    LIMITS = ("payload token", "[RULE:]", "residency", "oppositely",
              "class test in its own temp")

    def test_docstring_and_page_declare_the_limits(self):
        doc = lint_rule.__doc__
        page = read_text("references/hard-rules.md")
        for phrase in self.LIMITS:
            with self.subTest(limit=phrase):
                self.assertIn(phrase, doc)
                self.assertIn(phrase, page)


class TestStoriesAreNotSatisfiedByTheObserver(unittest.TestCase):
    """An observer value never satisfies AUTHENTICATION or NETWORK, and a
    client-less authentication record may say so instead."""

    AUTH = (
        "[MODEL: dataset=probe_raw]\n"
        "filter\n    _raw_log != null\n"
        "| alter\n" + STAGE0 +
        "| alter\n"
        "    xdm.observer.name = tmp_syslog_host,\n"
        "    xdm.event.tags = arraycreate(XDM_CONST.EVENT_TAG_AUTHENTICATION),\n"
        "    xdm.event.operation = XDM_CONST.OPERATION_TYPE_AUTH_LOGIN,\n"
        "{source}"
        '    xdm.target.resource.name = if(tmp_is_auth = "yes", tmp_syslog_host)\n'
        ";\n"
    )

    def _auth(self, source: str) -> str:
        return self.AUTH.replace("{source}", source)

    def _w42_source(self, source: str) -> list:
        return [v for v in lint_rule.lint(source)
                if v["rule_id"] == "WARN-042" and "xdm.source.ipv4" in v["message"]
                and "is mandatory" in v["message"]]

    def test_observer_fallback_does_not_satisfy_auth(self):
        src = self._auth(
            "    xdm.source.ipv4 = coalesce(tmp_client, tmp_dev_ip),\n")
        found = self._w42_source(src)
        self.assertEqual(len(found), 1)
        self.assertIn("ERR-037", found[0]["message"])

    def test_payload_client_satisfies_auth(self):
        src = self._auth("    xdm.source.ipv4 = tmp_client,\n")
        self.assertEqual(self._w42_source(src), [])

    def test_not_mapped_row_relieves_a_clientless_record(self):
        src = self._auth("")
        self.assertEqual(len(self._w42_source(src)), 1)
        header = (
            "// NOT MAPPED\n"
            "//   xdm.source.ipv4   -- console logins carry no client address\n"
            "\n"
        )
        self.assertEqual(self._w42_source(header + src), [])

    def test_a_template_placeholder_is_not_a_reason(self):
        header = ("// NOT MAPPED\n"
                  "//   xdm.source.ipv4   -- (only on a record with no client) "
                  "<why the record carries none>;\n\n")
        self.assertEqual(len(self._w42_source(header + self._auth(""))), 1)

    def test_a_scaffold_todo_row_is_not_a_reason(self):
        # Fix round F22/F34: the scaffold's own heading is "TODO / NOT
        # MAPPED", and its rows are instructions to map the field.
        header = ("// TODO / NOT MAPPED\n"
                  "//   xdm.source.ipv4              -- NETWORK MANDATORY (map from "
                  "raw): real client source IP from the raw log\n\n")
        self.assertEqual(len(self._w42_source(header + self._auth(""))), 1)
        header = ("// NOT MAPPED\n"
                  "//   xdm.source.ipv4   -- TODO decide what the client is\n\n")
        self.assertEqual(len(self._w42_source(header + self._auth(""))), 1)

    def test_a_reason_may_use_the_word_mandatory(self):
        # Re-review F16: only the scaffold's own TODO rows are refused.
        header = ("// NOT MAPPED\n"
                  "//   xdm.source.ipv4   -- console logins carry no client, so this "
                  "mandatory field stays unmapped\n\n")
        self.assertEqual(self._w42_source(header + self._auth("")), [])

    def test_the_section_keeps_its_prose(self):
        header = ("// NOT MAPPED\n"
                  "// Fields this rule leaves unmapped, with the reason.\n"
                  "//   xdm.source.ipv4   -- console logins carry no client address\n\n")
        self.assertEqual(self._w42_source(header + self._auth("")), [])

    def test_the_section_ends_at_the_next_heading(self):
        header = ("// NOT MAPPED\n"
                  "//   vendor_x          -- vendor classification only\n"
                  "// REVIEW UNMODELLED\n"
                  "//   xdm.source.ipv4   -- not a NOT MAPPED row\n\n")
        self.assertEqual(len(self._w42_source(header + self._auth(""))), 1)

    def test_a_mapped_row_is_not_a_reason(self):
        header = "// MAPPED\n//   from <ip>   -> xdm.source.ipv4\n\n"
        self.assertEqual(len(self._w42_source(header + self._auth(""))), 1)

    def test_an_undeclared_column_does_not_satisfy_auth(self):
        # Owner ruling 2026-11-14 (F17): a value WARN-062 asks about
        # satisfies the story only once the header declares it as a
        # resident agent.
        found = self._w42_source(self._auth("    xdm.source.ipv4 = dvc,\n"))
        self.assertEqual(len(found), 1)
        self.assertIn("WARN-062", found[0]["message"])

    def test_a_declared_resident_agent_satisfies_auth(self):
        src = RESIDENT + self._auth("    xdm.source.ipv4 = dvc,\n")
        self.assertEqual(self._w42_source(src), [])
        self.assertNotIn("WARN-062", [v["rule_id"] for v in lint_rule.lint(src)])

    def test_an_undeclared_column_does_not_satisfy_network(self):
        src = (
            "[MODEL: dataset=probe_raw]\n"
            "filter\n    _raw_log != null\n"
            "| alter\n"
            "    xdm.event.tags = arraycreate(XDM_CONST.EVENT_TAG_NETWORK),\n"
            "    xdm.source.ipv4 = dvc,\n"
            "    xdm.target.ipv4 = dst\n"
            ";\n"
        )
        ids = [(v["rule_id"], v["message"].split(" ", 1)[0]) for v in lint_rule.lint(src)]
        self.assertIn(("WARN-062", "xdm.source.ipv4"), ids)
        self.assertTrue(any(v["rule_id"] == "WARN-043"
                            and "xdm.source.ipv4 is mandatory" in v["message"]
                            for v in lint_rule.lint(src)))

    def test_observer_does_not_satisfy_network(self):
        src = (
            "[MODEL: dataset=probe_raw]\n"
            "filter\n    _raw_log != null\n"
            "| alter\n" + STAGE0 +
            "| alter\n"
            "    xdm.observer.name = tmp_syslog_host,\n"
            "    xdm.event.tags = arraycreate(XDM_CONST.EVENT_TAG_NETWORK),\n"
            "    xdm.target.ipv4 = tmp_dev_ip\n"
            ";\n"
        )
        found = [v for v in lint_rule.lint(src) if v["rule_id"] == "WARN-043"
                 and "xdm.target.ipv4 is mandatory" in v["message"]]
        self.assertEqual(len(found), 1)
        self.assertIn("ERR-037", found[0]["message"])


if __name__ == "__main__":
    unittest.main()
