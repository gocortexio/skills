# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""The XTI tier: WARN-063, pinned on a probe set.

Extended Threat Intelligence (XTI) matches indicators in fifteen XDM
fields and no others (scripts/_xti.py). The tier is VALUE-FLOW: every party
indicator a record carries reaches an XTI field of its family, and a pad
never stands for one (references/xti-mapping.md). WARN-063 judges the two
shapes the rule text shows, and its semantics are written in
scripts/lint_rule.py's docstring before any probe here.

This file pins the verdict on every probe: each field family, pads,
observer values (an observer value never satisfies the tier), the process
create on both sides, normalisation wrappers, fresh legitimate and missing
shapes, and the known limits, pinned silent so that a change in either
direction fails here first. If a probe is wrong, change the spec in the
docstring and the page first, then the probe.

Every address, host and value is fictional (RFC 5737 / RFC 3849 / RFC 2606).
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from _helpers import bundle_root  # noqa: E402

sys.path.insert(0, str(bundle_root() / "scripts"))

import lint_rule  # noqa: E402

W = "WARN-063"
CODES = ("ERR-037", "WARN-062", W)


def rule(*stages: str) -> str:
    return (
        "[MODEL: dataset=probe_raw]\n"
        "filter\n    _raw_log != null\n"
        + "".join("| alter\n" + s + "\n" for s in stages) + ";\n"
    )


EXTRACT = (
    '    tmp_src = json_extract_scalar(_raw_log, "$.src"),\n'
    '    tmp_dst = json_extract_scalar(_raw_log, "$.dst"),\n'
    '    tmp_src6 = json_extract_scalar(_raw_log, "$.src6"),\n'
    '    tmp_hashes = json_extract_scalar(_raw_log, "$.Hashes"),\n'
    '    tmp_eid = json_extract_scalar(_raw_log, "$.eid")'
)


def probe(assign: str, *between: str) -> str:
    return rule(EXTRACT, *between, assign)


def verdict(source: str) -> list:
    """(code, first word of the message) for every finding of the three
    observer and XTI codes, in line order."""
    return [(v["rule_id"], v["message"].split(" ", 1)[0])
            for v in lint_rule.lint(source) if v["rule_id"] in CODES]


def shape(source: str) -> list:
    return [f["shape"] for f in lint_rule._xti_tier_analysis(source.splitlines())]


SHA = '"SHA256=([0-9A-Fa-f]{64})"'
MD5 = '"MD5=([0-9A-Fa-f]{32})"'
HASHES = (
    "    tmp_sha256 = lowercase(arrayindex(regextract(to_string(tmp_hashes), "
    + SHA + "), 0)),\n"
    "    tmp_md5 = lowercase(arrayindex(regextract(to_string(tmp_hashes), "
    + MD5 + "), 0)),\n"
    '    tmp_is_create = if(tmp_eid = "1", "yes")'
)
CREATE = "    xdm.event.operation = XDM_CONST.OPERATION_TYPE_PROCESS_CREATE,\n"
RESIDENT = (
    "// OBSERVER AS PARTY\n"
    "//   xdm.source.ipv4       -- gate tmp_is_host; class FILE_EVENT; role resident agent\n"
    "\n"
)
# The web shape (stage 3): the host a client requested, a URL, a category
# derived from the record, and the ingress answer.
WEB = (
    '    tmp_host = json_extract_scalar(_raw_log, "$.host"),\n'
    '    tmp_url = json_extract_scalar(_raw_log, "$.url"),\n'
    '    tmp_cat = json_extract_scalar(_raw_log, "$.category")'
)
CATEGORY = ("    xdm.network.http.url_category = if(tmp_cat = \"malware\", "
            "XDM_CONST.URL_CATEGORY_MALWARE, XDM_CONST.URL_CATEGORY_UNKNOWN)")
INGRESS = (
    "// NOT MAPPED\n"
    "//   xdm.target.host.fqdn  -- ingress: the Host header names our own site as the client wrote it\n"
    "\n"
)

# name -> (source, expected verdict). The comment on each says what it pins.
PROBES = {
    # ---- the sibling shape: an address XTI cannot see -----------------
    "source_array_only": (probe(
        "    xdm.source.host.ipv4_addresses = arraycreate(tmp_src)"),
        [(W, "xdm.source.host.ipv4_addresses")]),
    "source_array_beside_its_scalar": (probe(
        "    xdm.source.host.ipv4_addresses = arraycreate(tmp_src),\n"
        "    xdm.source.ipv4 = tmp_src"),
        []),
    "public_array_only": (probe(
        "    xdm.source.host.ipv4_public_addresses = arraycreate(tmp_src)"),
        [(W, "xdm.source.host.ipv4_public_addresses")]),
    "ipv6_array_only": (probe(
        "    xdm.source.host.ipv6_addresses = arraycreate(tmp_src6)"),
        [(W, "xdm.source.host.ipv6_addresses")]),
    "target_ipv6_array_only": (probe(
        "    xdm.target.host.ipv6_addresses = arraycreate(tmp_dst)"),
        [(W, "xdm.target.host.ipv6_addresses")]),
    # target.host.ipv4_addresses IS one of the fifteen, so the target's
    # public array is satisfied by it as well as by target.ipv4.
    "target_public_beside_the_xti_array": (probe(
        "    xdm.target.host.ipv4_public_addresses = arraycreate(tmp_dst),\n"
        "    xdm.target.host.ipv4_addresses = arraycreate(tmp_dst)"),
        []),
    "target_xti_array_alone": (probe(
        "    xdm.target.host.ipv4_addresses = arraycreate(tmp_dst)"),
        []),
    # Through a temp and an if(), still one address: a finding.
    "single_through_a_temp": (probe(
        "    xdm.source.host.ipv4_addresses = tmp_arr",
        "    tmp_arr = arraycreate(tmp_src)"),
        [(W, "xdm.source.host.ipv4_addresses")]),
    "single_through_an_if": (probe(
        "    xdm.source.host.ipv4_addresses = if(tmp_src != null, arraycreate(tmp_src), null)"),
        [(W, "xdm.source.host.ipv4_addresses")]),
    # A list or a bare column is a question: an inventory is not a party.
    "list_is_a_question": (probe(
        "    xdm.source.host.ipv4_addresses = arraycreate(tmp_src, tmp_dst)"),
        [(W, "xdm.source.host.ipv4_addresses")]),
    "column_is_a_question": (probe(
        "    xdm.target.host.ipv6_addresses = ip_list"),
        [(W, "xdm.target.host.ipv6_addresses")]),

    # ---- pads never satisfy a carried value ----------------------------
    "scalar_padded_empty": (probe(
        "    xdm.source.host.ipv4_addresses = arraycreate(tmp_src),\n"
        '    xdm.source.ipv4 = ""'),
        [(W, "xdm.source.host.ipv4_addresses")]),
    "scalar_padded_null": (probe(
        "    xdm.source.host.ipv4_addresses = arraycreate(tmp_src),\n"
        "    xdm.source.ipv4 = null"),
        [(W, "xdm.source.host.ipv4_addresses")]),
    "scalar_padded_if_empty": (probe(
        "    xdm.source.host.ipv6_addresses = arraycreate(tmp_src6),\n"
        '    xdm.source.ipv6 = if(tmp_src6 = null, "", "")'),
        [(W, "xdm.source.host.ipv6_addresses")]),
    "scalar_from_a_literal_temp": (probe(
        "    xdm.source.host.ipv4_addresses = arraycreate(tmp_src),\n"
        "    xdm.source.ipv4 = tmp_pad",
        '    tmp_pad = ""'),
        [(W, "xdm.source.host.ipv4_addresses")]),
    # The sibling itself padded carries nothing.
    "sibling_is_a_pad": (probe(
        '    xdm.source.host.ipv4_addresses = arraycreate("")'),
        []),

    # ---- an observer value never satisfies the tier --------------------
    # The scalar from an undeclared, ungated device column (WARN-062)
    # does not count, as WARN-042 / WARN-043 do not count it.
    "scalar_is_an_asked_column": (probe(
        "    xdm.source.host.ipv4_addresses = arraycreate(tmp_src),\n"
        "    xdm.source.ipv4 = dvc"),
        [(W, "xdm.source.host.ipv4_addresses"), ("WARN-062", "xdm.source.ipv4")]),
    # Declared as a resident agent, or gated on a record class, it counts.
    "scalar_is_a_declared_column": (RESIDENT + probe(
        "    xdm.source.host.ipv4_addresses = arraycreate(tmp_src),\n"
        "    xdm.source.ipv4 = dvc"),
        []),
    "scalar_is_a_gated_column": (probe(
        "    xdm.source.host.ipv4_addresses = arraycreate(tmp_src),\n"
        '    xdm.source.ipv4 = if(tmp_is_x = "yes", dvc)',
        '    tmp_is_x = if(_raw_log ~= "X", "yes")'),
        []),
    # The scalar from the platform column (ERR-037) does not count.
    "scalar_is_the_platform_column": (probe(
        "    xdm.source.host.ipv4_addresses = arraycreate(tmp_src),\n"
        "    xdm.source.ipv4 = _reporting_device_ip"),
        [(W, "xdm.source.host.ipv4_addresses"), ("ERR-037", "xdm.source.ipv4")]),
    # A sibling holding the device is not a party indicator: WARN-063 never
    # asks for the device to reach an XTI field.
    "sibling_is_a_device_column": (probe(
        "    xdm.source.host.ipv4_addresses = arraycreate(dvc)"),
        []),
    "sibling_is_the_platform_column": (probe(
        "    xdm.source.host.ipv4_addresses = arraycreate(_final_reporting_device_ip)"),
        []),
    "sibling_is_the_observer_temp": (probe(
        "    xdm.observer.name = tmp_dev,\n"
        "    xdm.source.host.ipv4_addresses = arraycreate(tmp_dev)",
        '    tmp_dev = arrayindex(regextract(_raw_log, "^<\\d+>\\w{3}\\s+\\d+\\s+'
        '[\\d:]+\\s+(\\S+)\\s"), 0)'),
        []),

    # ---- process create: the image hash on both sides (O8) -------------
    "create_source_hash_only": (probe(
        CREATE + "    xdm.source.process.executable.sha256 = tmp_sha256", HASHES),
        [(W, "This")]),
    "create_both_sides": (probe(
        CREATE + "    xdm.source.process.executable.sha256 = tmp_sha256,\n"
        "    xdm.target.process.executable.sha256 = if(tmp_is_create != null, tmp_sha256)",
        HASHES),
        []),
    "create_target_file_hash_also_counts": (probe(
        CREATE + "    xdm.source.process.executable.sha256 = tmp_sha256,\n"
        "    xdm.target.file.sha256 = tmp_sha256", HASHES),
        []),
    "create_md5_unmatched_only": (probe(
        CREATE + "    xdm.source.process.executable.sha256 = tmp_sha256,\n"
        "    xdm.source.process.executable.md5 = tmp_md5,\n"
        "    xdm.target.process.executable.sha256 = tmp_sha256", HASHES),
        [(W, "This")]),
    "create_inside_an_if_chain": (probe(
        "    xdm.event.operation = if(tmp_eid = \"1\", XDM_CONST.OPERATION_TYPE_PROCESS_CREATE,\n"
        "        tmp_eid = \"13\", XDM_CONST.OPERATION_TYPE_REGISTRY_SET_VALUE),\n"
        "    xdm.source.process.executable.sha256 = tmp_sha256", HASHES),
        [(W, "This")]),
    # An actor's hash on a record that is not a process create is never
    # asked for on the target.
    "actor_hash_not_a_create": (probe(
        "    xdm.event.operation = XDM_CONST.OPERATION_TYPE_FILE_WRITE,\n"
        "    xdm.source.process.executable.sha256 = tmp_sha256", HASHES),
        []),
    "actor_hash_no_operation": (probe(
        "    xdm.source.process.executable.sha256 = tmp_sha256", HASHES),
        []),

    # ---- hash length ----------------------------------------------------
    "md5_run_into_sha256": (probe(
        '    xdm.target.file.sha256 = arrayindex(regextract(_raw_log, "md5=([0-9a-f]{32})"), 0)'),
        [(W, "xdm.target.file.sha256")]),
    "sha256_run_into_md5": (probe(
        '    xdm.target.file.md5 = arrayindex(regextract(_raw_log, "h=([0-9a-f]{64})"), 0)'),
        [(W, "xdm.target.file.md5")]),
    "sha1_run_into_sha256": (probe(
        '    xdm.target.process.executable.sha256 = arrayindex(regextract(_raw_log, '
        '"SHA1=([0-9A-F]{40})"), 0)'),
        [(W, "xdm.target.process.executable.sha256")]),
    "imphash_into_md5": (probe(
        '    xdm.target.process.executable.md5 = arrayindex(regextract(_raw_log, '
        '"IMPHASH=([0-9A-F]{32})"), 0)'),
        [(W, "xdm.target.process.executable.md5")]),
    "length_through_a_temp": (probe(
        "    xdm.target.file.sha256 = lowercase(tmp_h)",
        '    tmp_h = arrayindex(regextract(_raw_log, "MD5=([0-9a-f]{32})"), 0)'),
        [(W, "xdm.target.file.sha256")]),
    # F2/F14: whatever the subject, and through arraystring(): the
    # length test reads the pattern only.
    "length_recipe_to_string_subject": (probe(
        "    xdm.target.process.executable.sha256 = tmp_h1",
        "    tmp_h1 = lowercase(arrayindex(regextract(to_string(tmp_hashes), "
        '"SHA1=([0-9A-Fa-f]{40})"), 0))'),
        [(W, "xdm.target.process.executable.sha256")]),
    "length_arrow_subject": (probe(
        '    xdm.target.file.sha256 = arrayindex(regextract(event_data -> Hashes, '
        '"SHA1=([0-9A-F]{40})"), 0)'),
        [(W, "xdm.target.file.sha256")]),
    "length_json_subject": (probe(
        '    xdm.target.file.sha256 = arrayindex(regextract(json_extract_scalar(_raw_log, '
        '"$.h"), "SHA1=([0-9A-F]{40})"), 0)'),
        [(W, "xdm.target.file.sha256")]),
    "length_through_arraystring": (probe(
        '    xdm.target.file.sha256 = arraystring(regextract(tmp_hashes, '
        '"SHA1=([0-9A-F]{40})"), "")'),
        [(W, "xdm.target.file.sha256")]),
    "length_recipe_right": (probe(
        "    xdm.target.process.executable.sha256 = tmp_sha256", HASHES),
        []),
    # F6: a repeated sub-group or a second atom is counted by what it
    # matches: both of these capture 64 characters.
    "length_repeated_group_is_64": (probe(
        '    xdm.target.file.sha256 = arrayindex(regextract(tmp_hashes, '
        '"sha256=((?:[0-9a-f]{2}){32})"), 0)'),
        []),
    "length_two_atoms_are_64": (probe(
        '    xdm.target.file.sha256 = arrayindex(regextract(tmp_hashes, '
        '"sha256=([0-9a-f]{32}[0-9a-f]{32})"), 0)'),
        []),
    "length_repeated_group_is_40": (probe(
        '    xdm.target.file.sha256 = arrayindex(regextract(tmp_hashes, '
        '"sha1=((?:[0-9a-f]{2}){20})"), 0)'),
        [(W, "xdm.target.file.sha256")]),
    "limit_length_alternatives_of_two_widths": (probe(
        '    xdm.target.file.sha256 = arrayindex(regextract(tmp_hashes, '
        '"h=((?:[0-9a-f]{40}|[0-9a-f]{64}))"), 0)'),
        []),
    "right_length": (probe(
        "    xdm.target.file.sha256 = tmp_sha256,\n"
        "    xdm.target.file.md5 = tmp_md5", HASHES),
        []),

    # ---- normalisation: the wrappers keep the value flowing ------------
    "scalar_through_wrappers": (probe(
        "    xdm.source.host.ipv4_addresses = arraycreate(tmp_src),\n"
        "    xdm.source.ipv4 = trim(lowercase(tmp_src))"),
        []),
    "dns_name_with_its_root_dot_trimmed": (probe(
        '    xdm.network.dns.dns_question.name = if(tmp_q = ".", tmp_q, rtrim(tmp_q, "."))',
        '    tmp_q = json_extract_scalar(_raw_log, "$.qname")'),
        []),

    # ---- fresh legitimate shapes ----------------------------------------
    "per_record_family_split": (probe(
        '    xdm.source.ipv4 = if(tmp_src ~= ":", null, tmp_src),\n'
        '    xdm.source.ipv6 = if(tmp_src ~= ":", tmp_src, null),\n'
        '    xdm.source.host.ipv4_addresses = if(tmp_src !~= ":", arraycreate(tmp_src), null),\n'
        '    xdm.source.host.ipv6_addresses = if(tmp_src ~= ":", arraycreate(tmp_src), null)'),
        []),
    "warn038_companion": (probe(
        '    xdm.target.host.hostname = json_extract_scalar(_raw_log, "$.dhost"),\n'
        "    xdm.target.ipv4 = tmp_dst,\n"
        "    xdm.target.host.ipv4_addresses = if(tmp_dst != null, arraycreate(tmp_dst), null)"),
        []),
    "statement_scope": (
        "[MODEL: dataset=probe_raw]\n"
        "filter\n    _raw_log != null\n"
        "| alter\n" + EXTRACT + "\n"
        "| alter\n    xdm.source.ipv4 = tmp_src\n;\n"
        "filter\n    _raw_log != null\n"
        "| alter\n" + EXTRACT + "\n"
        "| alter\n    xdm.source.ipv4 = tmp_src,\n"
        "    xdm.source.host.ipv4_addresses = arraycreate(tmp_src)\n;\n",
        []),

    # ---- fresh missing shapes -------------------------------------------
    # The sender of a mail record, only in an array (upstream Proofpoint's
    # shape), and an attacker address the same way.
    "mail_sender_only_in_an_array": (probe(
        '    xdm.source.host.ipv4_addresses = arraycreate(json_extract_scalar(_raw_log, "$.senderIP"))'),
        [(W, "xdm.source.host.ipv4_addresses")]),
    # The real source only in the array while the scalar holds the device
    # (upstream Forcepoint's shape): the observer discount is what finds it.
    "real_source_beside_the_device": (probe(
        "    xdm.source.ipv4 = dvchost,\n"
        "    xdm.source.host.ipv4_addresses = arraycreate(tmp_src)"),
        [("WARN-062", "xdm.source.ipv4"), (W, "xdm.source.host.ipv4_addresses")]),
    # A statement that writes one side never satisfies the other.
    "other_side_does_not_count": (probe(
        "    xdm.source.host.ipv4_addresses = arraycreate(tmp_src),\n"
        "    xdm.target.ipv4 = tmp_dst"),
        [(W, "xdm.source.host.ipv4_addresses")]),

    # ---- a called [RULE:] is inlined (fix round F5, F11, F16) ----------
    # The rule writes the scalar, the calling statement the array.
    "called_rule_writes_the_scalar": (
        "[RULE: common_fields]\nalter\n"
        '    src = json_extract_scalar(_raw_log, "$.src")\n'
        "| alter\n    xdm.source.ipv4 = src;\n\n"
        "[MODEL: dataset=probe_raw]\nfilter _raw_log != null\n"
        "| call common_fields\n"
        "| alter\n    xdm.source.host.ipv4_addresses = arraycreate(src)\n;\n",
        []),
    # The rule writes the array, the calling statement the scalar.
    "called_rule_writes_the_array": (
        "[RULE: common_fields]\nalter\n"
        '    src = json_extract_scalar(_raw_log, "$.src")\n'
        "| alter\n    xdm.source.host.ipv4_addresses = arraycreate(src);\n\n"
        "[MODEL: dataset=probe_raw]\nfilter _raw_log != null\n"
        "| call common_fields\n"
        '| alter\n    xdm.source.ipv4 = json_extract_scalar(_raw_log, "$.src")\n;\n',
        []),
    # The rule writes the array and no caller writes the scalar: reported
    # at the rule's own line.
    "called_rule_array_alone": (
        "[RULE: common_fields]\nalter\n"
        '    src = json_extract_scalar(_raw_log, "$.src")\n'
        "| alter\n    xdm.source.host.ipv4_addresses = arraycreate(src);\n\n"
        "[MODEL: dataset=probe_raw]\nfilter _raw_log != null\n"
        "| call common_fields\n"
        '| alter\n    xdm.event.type = "x"\n;\n',
        [(W, "xdm.source.host.ipv4_addresses")]),
    # A [RULE:] before the first of several blocks writes the scalar.
    "preamble_rule_writes_the_scalar": (
        "[RULE: common_fields]\nalter\n"
        '    src = json_extract_scalar(_raw_log, "$.src")\n'
        "| alter\n    xdm.source.ipv4 = src;\n\n"
        "[MODEL: dataset=other_raw]\nfilter _raw_log != null\n"
        '| alter\n    xdm.event.type = "y"\n;\n'
        "[MODEL: dataset=probe_raw]\nfilter _raw_log != null\n"
        "| call common_fields\n"
        "| alter\n    xdm.source.host.ipv4_addresses = arraycreate(src)\n;\n",
        []),
    # ...but not from the device, gated or not, since ERR-037 does not
    # judge such a rule.
    "preamble_rule_writes_the_device": (
        "[RULE: common_fields]\nalter\n"
        '    src = json_extract_scalar(_raw_log, "$.src")\n'
        "| alter\n    xdm.source.ipv4 = dvc;\n\n"
        "[MODEL: dataset=other_raw]\nfilter _raw_log != null\n"
        '| alter\n    xdm.event.type = "y"\n;\n'
        "[MODEL: dataset=probe_raw]\nfilter _raw_log != null\n"
        "| call common_fields\n"
        "| alter\n    xdm.source.host.ipv4_addresses = arraycreate(src)\n;\n",
        [(W, "xdm.source.host.ipv4_addresses")]),

    # ---- the web shape: a requested host XTI cannot see (stage 3) -------
    # The host alone, no category: egress or ingress is a question.
    "web_host_alone": (probe(
        "    xdm.network.http.domain = tmp_host", WEB),
        [(W, "xdm.network.http.domain")]),
    "web_host_beside_its_url": (probe(
        "    xdm.network.http.domain = tmp_host,\n"
        "    xdm.network.http.url = tmp_url,\n"
        "    xdm.target.url = tmp_url", WEB),
        [(W, "xdm.network.http.domain")]),
    # A category derived from the record, through an if() chain on a
    # column, or through a temp: a finding, at the host, else the URL.
    "web_host_with_a_category": (probe(
        "    xdm.network.http.domain = tmp_host,\n" + CATEGORY, WEB),
        [(W, "xdm.network.http.domain")]),
    "web_url_with_a_category": (probe(
        "    xdm.network.http.url = tmp_url,\n" + CATEGORY, WEB),
        [(W, "xdm.network.http.url")]),
    "web_target_url_with_a_category": (probe(
        "    xdm.target.url = tmp_url,\n" + CATEGORY, WEB),
        [(W, "xdm.target.url")]),
    "web_category_through_a_temp": (probe(
        "    xdm.network.http.url = tmp_url,\n"
        "    xdm.network.http.url_category = tmp_xcat", WEB,
        '    tmp_xcat = if(tmp_cat = "malware", XDM_CONST.URL_CATEGORY_MALWARE)'),
        [(W, "xdm.network.http.url")]),
    # A pad, or the device, in target.host.fqdn never answers it.
    "web_fqdn_padded": (probe(
        "    xdm.network.http.domain = tmp_host,\n"
        '    xdm.target.host.fqdn = ""', WEB),
        [(W, "xdm.network.http.domain")]),
    "web_fqdn_is_the_device": (probe(
        "    xdm.network.http.domain = tmp_host,\n"
        "    xdm.target.host.fqdn = dvchost", WEB),
        [(W, "xdm.network.http.domain"), ("ERR-037", "xdm.target.host.fqdn")]),
    # A declaration does not answer a statement that pads the field, and a
    # scaffold TODO row is not a reason.
    "web_declared_but_padded": (INGRESS + probe(
        "    xdm.network.http.domain = tmp_host,\n"
        '    xdm.target.host.fqdn = ""', WEB),
        [(W, "xdm.network.http.domain")]),
    "web_todo_row_is_no_answer": (
        "// NOT MAPPED\n//   xdm.target.host.fqdn  -- TODO (map from raw)\n\n" + probe(
            "    xdm.network.http.domain = tmp_host", WEB),
        [(W, "xdm.network.http.domain")]),
    # A called [RULE:] is inlined: its host is judged with the caller.
    "web_called_rule_writes_the_host": (
        "[RULE: web_fields]\nalter\n"
        '    host = json_extract_scalar(_raw_log, "$.host")\n'
        "| alter\n    xdm.network.http.domain = host;\n\n"
        "[MODEL: dataset=probe_raw]\nfilter _raw_log != null\n"
        "| call web_fields\n"
        '| alter\n    xdm.event.type = "x"\n;\n',
        [(W, "xdm.network.http.domain")]),
    "web_called_rule_host_caller_fqdn": (
        "[RULE: web_fields]\nalter\n"
        '    host = json_extract_scalar(_raw_log, "$.host")\n'
        "| alter\n    xdm.network.http.domain = host;\n\n"
        "[MODEL: dataset=probe_raw]\nfilter _raw_log != null\n"
        "| call web_fields\n"
        "| alter\n    xdm.target.host.fqdn = host\n;\n",
        []),
    # The mirror from one temp, gated on egress or on the dotted-name test,
    # and the ingress declaration, all answer it.
    "web_mirror_from_one_temp": (probe(
        "    xdm.network.http.domain = tmp_host,\n"
        "    xdm.target.host.fqdn = tmp_host,\n" + CATEGORY, WEB),
        []),
    "web_mirror_gated_on_egress": (probe(
        "    xdm.network.http.domain = tmp_host,\n"
        "    xdm.target.host.fqdn = if(tmp_is_egress != null, tmp_host)", WEB,
        '    tmp_is_egress = if(_raw_log ~= "dir=out", "yes")'),
        []),
    "web_mirror_of_the_recipe": (probe(
        "    xdm.network.http.url = tmp_url,\n"
        '    xdm.target.host.fqdn = if(tmp_h ~= "[A-Za-z0-9_-]\\.[A-Za-z0-9_-]", tmp_h),\n'
        + CATEGORY, WEB,
        '    tmp_h = arrayindex(regextract(tmp_url, '
        '"^[A-Za-z][A-Za-z0-9+.\\-]*://(?:[^/?#\\s]*@)?([^\\[\\]:/?#@\\s]+)"), 0)'),
        []),
    "web_ingress_declared": (INGRESS + probe(
        "    xdm.network.http.domain = tmp_host", WEB),
        []),
    # A pad, or the device, in the web field is not a requested host.
    "web_host_is_a_pad": (probe(
        '    xdm.network.http.domain = "",\n' + CATEGORY, WEB),
        []),
    "web_host_is_the_device": (probe(
        "    xdm.network.http.domain = devname,\n" + CATEGORY, WEB),
        []),

    # ---- known limits, pinned silent -----------------------------------
    # The intermediate arrays are not judged (measured: most hold the
    # device's own or a configured address, O7).
    "limit_intermediate_array": (probe(
        "    xdm.intermediate.host.ipv4_addresses = arraycreate(tmp_dst)"),
        []),
    # The side is the proxy for the party: another value in the scalar
    # satisfies the sibling.
    "limit_other_value_in_the_scalar": (probe(
        "    xdm.source.host.ipv4_public_addresses = arraycreate(tmp_dst),\n"
        "    xdm.source.ipv4 = tmp_src"),
        []),
    # A process create named by a vendor string is not recognised.
    "limit_vendor_string_create": (probe(
        '    xdm.event.operation = "ProcessCreated",\n'
        "    xdm.source.process.executable.sha256 = tmp_sha256", HASHES),
        []),
    # Hash case is not judged: the linter cannot read case from the text.
    "limit_upper_case_hash": (probe(
        '    xdm.target.file.sha256 = arrayindex(regextract(_raw_log, "SHA256=([0-9A-F]{64})"), 0)'),
        []),
    # A length set by a range is not judged.
    "limit_length_range": (probe(
        '    xdm.target.file.sha256 = arrayindex(regextract(_raw_log, "h=([0-9a-f]{32,64})"), 0)'),
        []),
    # A pad where nothing is carried is not judged.
    "limit_pad_in_an_xti_only_field": (probe(
        '    xdm.target.file.sha256 = "",\n'
        '    xdm.network.dns.dns_question.name = ""'),
        []),
    # The web shape: a URL with no URL category derived from the record is
    # not judged (most are a link the record mentions or a path), nor a
    # category that is only a pad.
    "limit_web_url_without_a_category": (probe(
        "    xdm.network.http.url = tmp_url,\n"
        "    xdm.network.http.method = XDM_CONST.HTTP_METHOD_GET", WEB),
        []),
    "limit_web_url_beside_a_padded_category": (probe(
        "    xdm.network.http.url = tmp_url,\n"
        "    xdm.network.http.url_category = XDM_CONST.URL_CATEGORY_UNKNOWN", WEB),
        []),
    "limit_web_target_url_without_a_category": (probe(
        "    xdm.target.url = tmp_url", WEB),
        []),
    # The SNI and target.domain are not judged: a certificate's name and an
    # account's domain share them.
    "limit_web_server_name": (probe(
        "    xdm.network.tls.server_name = tmp_host,\n" + CATEGORY, WEB),
        []),
    "limit_web_target_domain": (probe(
        "    xdm.target.domain = tmp_host,\n" + CATEGORY, WEB),
        []),
    # The side is the proxy for the party: another carried value in
    # target.host.fqdn satisfies the shape.
    "limit_web_other_value_in_the_fqdn": (probe(
        "    xdm.network.http.domain = tmp_host,\n"
        '    xdm.target.host.fqdn = json_extract_scalar(_raw_log, "$.server")', WEB),
        []),
    # A declared false positive, pinned firing: a URL a mail gateway's
    # filter categorised inside a message reads as a requested host.
    "limit_fp_mail_link_with_a_category": (probe(
        '    xdm.email.subject = json_extract_scalar(_raw_log, "$.subject"),\n'
        "    xdm.network.http.url = tmp_url,\n" + CATEGORY, WEB),
        [(W, "xdm.network.http.url")]),
    # The second declared false positive, pinned firing: navigation in the
    # reporting device's own management interface, categorised, reads as a
    # requested host; its URL names the device and is never mirrored (O7).
    "limit_fp_appliance_ui_navigation": (probe(
        '    xdm.network.http.url = if(tmp_log_type = "uiaudit", tmp_url),\n' + CATEGORY, WEB,
        '    tmp_log_type = json_extract_scalar(_raw_log, "$.log_type")'),
        [(W, "xdm.network.http.url")]),
    # The NOT MAPPED answer covers every statement of the rule.
    "limit_web_declaration_covers_the_rule": (INGRESS + (
        "[MODEL: dataset=probe_raw]\n"
        "filter\n    _raw_log != null\n"
        "| alter\n" + WEB + "\n"
        "| alter\n    xdm.network.http.domain = tmp_host\n;\n"
        "filter\n    _raw_log != null\n"
        "| alter\n" + WEB + "\n"
        "| alter\n    xdm.network.http.url = tmp_url,\n" + CATEGORY + "\n;\n"),
        []),
    # A column the rule leaves unmapped altogether is not seen.
    "limit_unmapped_column": (probe(
        "    xdm.event.id = tmp_eid"),
        []),
}


class TestWarn063ProbeSet(unittest.TestCase):
    """The verdict on every probe, both directions."""

    def test_every_probe(self):
        for name, (source, expected) in PROBES.items():
            with self.subTest(probe=name):
                self.assertEqual(verdict(source), expected)

    def test_probe_set_covers_every_shape(self):
        seen = set()
        for source, _expected in PROBES.values():
            seen.update(shape(source))
        self.assertEqual({"sibling", "inventory", "create", "length", "web", "webhost"}
                         - seen, set())

    def test_the_wording_follows_the_shape(self):
        expect = {
            "source_array_only": "sibling",
            "list_is_a_question": "inventory",
            "column_is_a_question": "inventory",
            "create_source_hash_only": "create",
            "md5_run_into_sha256": "length",
            "web_host_alone": "webhost",
            "web_host_with_a_category": "web",
            "web_url_with_a_category": "web",
        }
        for name, want in expect.items():
            with self.subTest(probe=name):
                self.assertEqual(shape(PROBES[name][0]), [want])
        msg = [v["message"] for v in lint_rule.lint(PROBES["list_is_a_question"][0])
               if v["rule_id"] == W][0]
        self.assertIn("question", msg)
        msg = [v["message"] for v in lint_rule.lint(PROBES["create_source_hash_only"][0])
               if v["rule_id"] == W][0]
        self.assertIn("question", msg)
        # The host alone is a question (egress or ingress); with a category
        # derived from the record it is a finding.
        msg = [v["message"] for v in lint_rule.lint(PROBES["web_host_alone"][0])
               if v["rule_id"] == W][0]
        self.assertIn("question", msg)
        self.assertIn("ingress", msg)
        msg = [v["message"] for v in lint_rule.lint(PROBES["web_url_with_a_category"][0])
               if v["rule_id"] == W][0]
        self.assertNotIn("question", msg)
        self.assertIn("xdm.target.host.fqdn", msg)

    def test_it_is_an_advisory(self):
        vs = [v for v in lint_rule.lint(PROBES["source_array_only"][0]) if v["rule_id"] == W]
        self.assertTrue(vs and all(v["severity"] == "warning" for v in vs))


class TestWalkthrough01RequestedHost(unittest.TestCase):
    """Walkthrough 01 (stage 3), proven with scripts/verify_rule.py: the
    requested host reaches xdm.target.host.fqdn from the temp
    xdm.network.http.domain takes, the destination address reaches
    xdm.target.ipv4, a parent proxy xdm.intermediate.ipv4, and no XTI field
    takes the WSA itself. verify_rule.py cannot lex the walkthrough's
    DOMAIN\\user split, a line whose reading depends on what a backslash
    means (2.18.1), so that one definition is set aside and every other line
    is evaluated as shipped."""

    PAGE = bundle_root() / "references" / "worked-examples" / "01-cisco-wsa-pattern-b.md"
    FIELDS = ("xdm.network.http.domain", "xdm.target.host.fqdn", "xdm.target.ipv4",
              "xdm.target.ipv6", "xdm.intermediate.ipv4", "xdm.target.port")

    @classmethod
    def setUpClass(cls) -> None:
        import re  # noqa: PLC0415
        import verify_rule  # noqa: PLC0415
        cls.v = verify_rule
        text = cls.PAGE.read_text(encoding="utf-8")
        cls.rule = re.search(r"```\n(// Cisco Web Security.*?;)\n```", text, re.S).group(1) + "\n"
        cls.rows = re.search(r"```\n(<142>.*?)\n```", text, re.S).group(1).splitlines()
        cls.cut = re.search(r"    tmp_user_domain = if\(\n.*\n.*\n        null\),\n", cls.rule)
        cls.evaluable = cls.rule[:cls.cut.start()] + cls.rule[cls.cut.end():]

    def _out(self, line: str) -> tuple:
        out = self.v.evaluate_rule(self.evaluable, line)
        return tuple(out.get(f) for f in self.FIELDS)

    def test_only_the_doubtful_domain_split_is_set_aside(self):
        removed = self.cut.group(0)
        self.assertEqual(removed.count("\n"), 4)
        self.assertIn("tmp_user_domain", removed)
        line = self.rule[:self.cut.start()].count("\n") + 3
        self.assertIn(line, self.v._lexically_doubtful_lines(self.rule))
        self.assertNotIn("tmp_req", removed)

    def test_the_sample_rows(self):
        want = [
            # DIRECT: the host, and the address the WSA connected to
            ("updates.example.com", "updates.example.com", "198.51.100.10", None, None, None),
            # blocked: the host it asked for is still the requested host
            ("malware-c2.example.com", "malware-c2.example.com", None, None, None, None),
            # a refused CONNECT: its authority
            ("proxy.example.com", "proxy.example.com", None, None, None, 443),
            # a parent proxy: a different hop; the destination is the literal
            (None, None, "203.0.113.5", None, "192.0.2.30", None),
        ]
        self.assertEqual(len(self.rows), len(want))
        for row, expected in zip(self.rows, want):
            with self.subTest(row=row[:80]):
                self.assertEqual(self._out(row), expected)
                out = self.v.evaluate_rule(self.evaluable, row)
                self.assertIsNone(out.get("xdm.target.host.hostname"))
                self.assertIsNone(out.get("xdm.network.dns.dns_question.name"))
                self.assertEqual(out.get("xdm.observer.name"), "wsa01.acme.local")

    def test_the_old_capture_s_defects(self):
        # Row 1 with its URL replaced, and no connected address, so the
        # host capture alone decides. Until 2.19.0 these gave "user",
        # "[2001", "evil.example.net?x=1", "index.html", "intranet" in the
        # FQDN's place, an address in http.domain, and kept case and dot.
        base = self.rows[0].replace("DIRECT/198.51.100.10", "DIRECT/-")
        url = "http://updates.example.com/firmware.bin"
        table = (
            ("GET", "http://user:pass@files.example.org:8080/x",
             ("files.example.org", "files.example.org", None, None, None, 8080)),
            ("GET", "http://[2001:db8::5]:8080/x",
             (None, None, None, "2001:db8::5", None, 8080)),
            ("GET", "http://evil.example.net?x=1:80",
             ("evil.example.net", "evil.example.net", None, None, None, None)),
            ("GET", "index.html", (None, None, None, None, None, None)),
            ("GET", "http://intranet/home", ("intranet", None, None, None, None, None)),
            ("CONNECT", "203.0.113.5:443", (None, None, "203.0.113.5", None, None, 443)),
            ("GET", "HTTP://Updates.Example.COM/x",
             ("Updates.Example.COM", "Updates.Example.COM", None, None, None, None)),
            ("GET", "http://updates.example.com./x",
             ("updates.example.com", "updates.example.com", None, None, None, None)),
        )
        for method, new_url, expected in table:
            line = base.replace(f"GET {url}", f"{method} {new_url}")
            with self.subTest(url=new_url):
                self.assertNotEqual(line, base)
                self.assertEqual(self._out(line), expected)

    def test_no_xti_field_takes_the_wsa(self):
        rep = self.v.observer_check(self.evaluable, self.rows)
        self.assertEqual(rep["records_checked"], len(self.rows))
        self.assertEqual(rep["hits"], [])

    def test_the_rule_draws_no_web_or_observer_finding(self):
        found = [v["rule_id"] for v in lint_rule.lint(self.rule)
                 if v["rule_id"] in CODES or v["severity"] == "error"]
        self.assertEqual(found, [])


class TestWalkthroughDomainsReachXti(unittest.TestCase):
    """Final review F4 / F6: walkthroughs 04 and 03 sent a dotted party host
    name only to a hostname leaf, which XTI does not read. They now write it
    to the FQDN as well, from the same temp, under Recipe 16's name tests and
    the O10 root-dot guard. Proven with scripts/verify_rule.py; each set
    aside ONE construct the verifier does not evaluate, a tuple `in` in 04's
    filter and `not(...)` in 03, rewritten to its equivalent, and nothing
    else."""

    WT = bundle_root() / "references" / "worked-examples"
    SETS = {
        "04-trend-micro-vision-one-pattern-d.md": (
            "// Trend Micro Vision One",
            'source in ("workbenchAlert", "detections")',
            'source = "workbenchAlert" or source = "detections"'),
        "03-extrahop-revealx-pattern-d-prime.md": (
            "// ExtraHop RevealX -- XDM",
            'and not("@element" -> object_value ~= "^[0-9]{1,3}([.][0-9]{1,3}){3}$")',
            'and "@element" -> object_value !~= "^[0-9]{1,3}([.][0-9]{1,3}){3}$"'),
    }

    def _load(self, name: str):
        import json  # noqa: PLC0415
        import re  # noqa: PLC0415
        import verify_rule  # noqa: PLC0415
        start, old, new = self.SETS[name]
        text = (self.WT / name).read_text(encoding="utf-8")
        rule = re.search(r"```\n(" + re.escape(start) + r".*?;)\n```", text, re.S).group(1)
        record = json.loads(re.search(r"```json\n(.*?)\n```", text, re.S).group(1))
        self.assertEqual(rule.count(old), rule.count("not(") if "not(" in old else 1)
        return verify_rule, rule, rule.replace(old, new), record

    def test_walkthrough_04_writes_the_dhost_to_the_fqdn(self):
        v, rule, evaluable, record = self._load("04-trend-micro-vision-one-pattern-d.md")
        self.assertEqual([f["rule_id"] for f in lint_rule.lint(rule)
                          if f["rule_id"] in CODES or f["severity"] == "error"], [])
        cases = (("malware-c2.example.com", "malware-c2.example.com"),
                 ("malware-c2.example.com.", "malware-c2.example.com"),
                 ("c2host", None), ("203.0.113.9", None), ("0x7f000001", None))
        for dhost, fqdn in cases:
            rec = dict(record, detail=dict(record["detail"], dhost=dhost))
            out = v.evaluate_rule(evaluable, rec)
            with self.subTest(dhost=dhost):
                self.assertEqual(out["xdm.target.host.fqdn"], fqdn)
                self.assertEqual(out["xdm.target.host.hostname"], dhost)
                self.assertIsNone(out.get("xdm.source.host.fqdn"))

    def test_walkthrough_03_writes_participant_names_to_the_fqdn(self):
        import json  # noqa: PLC0415
        v, rule, evaluable, record = self._load("03-extrahop-revealx-pattern-d-prime.md")
        self.assertEqual([f["rule_id"] for f in lint_rule.lint(rule)
                          if f["rule_id"] in CODES or f["severity"] == "error"], [])
        # On the tenant the four nested columns arrive as JSON strings.
        live = {k: (json.dumps(val) if k in ("categories", "participants", "mitre_tactics",
                                             "mitre_techniques") else val)
                for k, val in record.items()}
        out = v.evaluate_rule(evaluable, live)
        self.assertEqual(out["xdm.target.host.fqdn"], "auth-server.acme.local")
        self.assertIsNone(out["xdm.source.host.fqdn"])
        parts = record["participants"]
        parts = [dict(parts[0], hostname="attacker.example.net."), parts[1]]
        out = v.evaluate_rule(evaluable, dict(live, participants=json.dumps(parts)))
        self.assertEqual(out["xdm.source.host.fqdn"], "attacker.example.net")


class TestShippedProbeTotals(unittest.TestCase):
    """Final review F7: the CHANGELOG's lead states the shipped probe sets
    once, and the numbers must reproduce from the PROBES tables here and in
    tests/test_observer_law.py, so a probe added or dropped without the
    lead moving fails."""

    def test_the_lead_reproduces(self):
        import re  # noqa: PLC0415
        import test_observer_law  # noqa: PLC0415
        text = (bundle_root() / "CHANGELOG.md").read_text(encoding="utf-8")
        lead = " ".join(text.split("## 2.19.0", 1)[1].split("STAGE 1 OF 3", 1)[0].split())
        m = re.search(
            r"WARN-063 is pinned on (\d+) probes, (\d+) firing and (\d+) silent, of which "
            r"(\d+) judge the sibling, inventory, create and length shapes \((\d+) firing, "
            r"(\d+) silent, (\d+) of those limits\) and (\d+) the web shape \((\d+) firing, "
            r"(\d+) of those the declared false positives, and (\d+) silent, (\d+) of those "
            r"limits\); the observer law, ERR-037 and WARN-062, is pinned on (\d+) probes, "
            r"(\d+) firing and (\d+) silent", lead)
        self.assertIsNotNone(m, "the lead no longer states the probe totals")
        got = tuple(int(g) for g in m.groups())

        def is_web(name: str) -> bool:
            return "web" in name or name.startswith("limit_fp_")

        def split(names: list) -> tuple:
            fire = [n for n in names if PROBES[n][1]]
            quiet = [n for n in names if not PROBES[n][1]]
            return len(names), len(fire), len(quiet), fire, quiet

        n_all, f_all, s_all, _f, _s = split(list(PROBES))
        n_a, f_a, s_a, _fa, quiet_a = split([n for n in PROBES if not is_web(n)])
        n_w, f_w, s_w, fire_w, quiet_w = split([n for n in PROBES if is_web(n)])
        obs = test_observer_law.PROBES
        obs_fire = sum(1 for _src, want in obs.values() if want)
        want = (n_all, f_all, s_all,
                n_a, f_a, s_a, sum(1 for n in quiet_a if n.startswith("limit")),
                n_w, f_w, sum(1 for n in fire_w if n.startswith("limit_fp_")),
                s_w, sum(1 for n in quiet_w if n.startswith("limit")),
                len(obs), obs_fire, len(obs) - obs_fire)
        self.assertEqual(got, want)


def _page_rows(heading: str) -> list:
    """The cells of every table row under ``heading`` in xti-mapping.md,
    to the next ``## `` heading."""
    rows, inside = [], False
    page = (bundle_root() / "references" / "xti-mapping.md").read_text(encoding="utf-8")
    for line in page.splitlines():
        if line.startswith("## "):
            inside = line.startswith(heading)
            continue
        if inside and line.startswith("| `"):
            rows.append([c.strip() for c in line.strip().strip("|").split("|")])
    return rows


def _ticks(cell: str) -> tuple:
    import re  # noqa: PLC0415
    return tuple(re.findall(r"`([^`]+)`", cell))


class TestXtiMappingTablesInSync(unittest.TestCase):
    """The page's tables are pinned to scripts/_xti.py, to the schema and
    to the two story sets, so neither the list, the families, the siblings
    nor the coverage claim can drift from what the linter enforces."""

    def setUp(self) -> None:
        import _xti  # noqa: PLC0415
        self.xti = _xti
        self.rows = _page_rows("## Mandatory fields")

    def test_the_fifteen_and_their_families(self):
        table = {_ticks(r[0])[0]: (r[1], r[2]) for r in self.rows}
        self.assertEqual(len(self.rows), 15)
        self.assertEqual(set(table), set(self.xti.XTI_FIELDS))
        self.assertEqual(table, self.xti.XTI_FIELD_FAMILY)
        families = [f for f, _p in table.values()]
        self.assertEqual((families.count("ip"), families.count("domain"),
                          families.count("hash")), (7, 4, 4))

    def test_the_schema_types(self):
        import _xdm_schema  # noqa: PLC0415
        schema = _xdm_schema.load_xdm_paths()
        for r in self.rows:
            path = _ticks(r[0])[0]
            want = schema[path]["type"] + (" (Array)" if schema[path]["is_array"] else "")
            with self.subTest(path=path):
                self.assertEqual(r[3], want)

    def test_the_coverage_column_is_the_story_sets(self):
        stories = {"authentication": set(lint_rule._AUTH_MANDATORY),
                   "network": set(lint_rule._NETWORK_MANDATORY)}
        for r in self.rows:
            path = _ticks(r[0])[0]
            claimed = set() if r[4] == "--" else {c.strip() for c in r[4].split(",")}
            actual = {name for name, members in stories.items() if path in members}
            with self.subTest(path=path):
                self.assertEqual(claimed, actual)
        covered = [r for r in self.rows if r[4] != "--"]
        self.assertEqual(len(covered), 4, "four of the fifteen are story fields")

    def test_the_sibling_table_is_the_linter_s(self):
        rows = _page_rows("## Siblings XTI does not read")
        address = {_ticks(r[0])[0]: _ticks(r[1]) for r in rows if r[2] == "address"}
        create = {_ticks(r[0])[0]: _ticks(r[1]) for r in rows if r[2] == "process create"}
        self.assertEqual(len(rows), len(address) + len(create))
        self.assertEqual(address, self.xti.XTI_SIBLINGS)
        self.assertEqual(create, self.xti.XTI_CREATE_SIBLINGS)


class TestNormalisationGuidance(unittest.TestCase):
    """O10: one spelling per indicator. The page's two recipes evaluate as
    it says offline, and its scope sentence, which keeps identity fields
    out of it, cannot silently go."""

    def _eval(self, expr: str, value: str):
        import verify_rule  # noqa: PLC0415
        src = ("[MODEL: dataset=probe_raw]\nfilter\n    _raw_log != null\n"
               "| alter\n    xdm.event.description = " + expr + "\n;\n")
        return verify_rule.evaluate_rule(src, {"v": value})["xdm.event.description"]

    def test_the_root_dot_goes(self):
        v = 'json_extract_scalar(_raw_log, "$.v")'
        expr = f'if({v} = ".", {v}, rtrim({v}, "."))'
        self.assertEqual(self._eval(expr, "www.example.com."), "www.example.com")
        self.assertEqual(self._eval(expr, "www.example.com.."), "www.example.com")
        self.assertEqual(self._eval(expr, "www.example.com"), "www.example.com")

    def test_the_root_zone_stays_the_root(self):
        # F19: rtrim(".", ".") is "", a pad in an XTI field; the guard
        # keeps a priming query's question name as ".".
        v = 'json_extract_scalar(_raw_log, "$.v")'
        self.assertEqual(self._eval(f'rtrim({v}, ".")', "."), "")
        self.assertEqual(self._eval(f'if({v} = ".", {v}, rtrim({v}, "."))', "."), ".")

    def test_ltrim_and_rtrim_with_no_set_strip_spaces_and_tabs(self):
        # F21: as the vendor's function reference documents.
        v = 'json_extract_scalar(_raw_log, "$.v")'
        self.assertEqual(self._eval(f"rtrim({v})", "x \t \t"), "x")
        self.assertEqual(self._eval(f"ltrim({v})", "\t  x"), "x")
        self.assertEqual(self._eval(f"rtrim({v})", "x\n"), "x\n")

    def test_hex_is_lower_cased(self):
        expr = 'lowercase(json_extract_scalar(_raw_log, "$.v"))'
        self.assertEqual(self._eval(expr, "0123ABCDEF"), "0123abcdef")

    def test_the_page_says_it_and_scopes_it(self):
        page = " ".join((bundle_root() / "references" / "xti-mapping.md")
                        .read_text(encoding="utf-8").split())
        for phrase in ('if(<value> = ".", <value>, rtrim(<value>, "."))', "lowercase(<value>)",
                       "Indicator fields only",
                       "do NOT sanitise, normalise, trim or reject an odd value at model time"):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, page)
        auth = " ".join((bundle_root() / "references" / "authentication-mapping.md")
                        .read_text(encoding="utf-8").split())
        self.assertIn("do NOT sanitise, normalise, trim or reject an odd value at model time",
                      auth)


class TestXtiMappingWiring(unittest.TestCase):
    """The page is reached from every place an author or a reader comes to
    the fifteen fields: the card's capability table and reference list, the
    observer law, the story pages whose fields it shares, the tag pages that
    must not grow an XTI tag, the process page that carries O8, the house
    register, the reader index, the workflow, and the tools that report the
    tier."""

    SITES = {
        "SKILL.md": ("references/xti-mapping.md", "WARN-063"),
        "README.md": ("references/xti-mapping.md", "WARN-063"),
        "references/hard-rules.md": ("xti-mapping.md", "WARN-063"),
        "references/network-mapping.md": ("xti-mapping.md",),
        "references/process-mapping.md": ("xti-mapping.md", "WARN-063", "O8"),
        "references/xdm-const.md": ("xti-mapping.md", "no XTI tag"),
        "references/record-classification.md": ("xti-mapping.md", "no XTI tag"),
        "references/house-conventions.md": ("xti-mapping.md", "WARN-063"),
        "references/reading-modelled-data.md": ("xti-mapping.md",),
        "references/workflow.md": ("xti-mapping.md", "WARN-063"),
        "references/worked-examples/09-sysmon-endpoint-multi-eventid.md": (
            "xti-mapping.md", "xdm.target.process.executable.sha256"),
        "references/worked-examples/10-windows-security-4688-process-creation.md": ("O8",),
        "scripts/lint_rule.py": ("references/xti-mapping.md",),
        "scripts/profile_log.py": ("references/xti-mapping.md",),
        "scripts/_xti.py": ("references/xti-mapping.md",),
        "tests/README.md": ("test_xti_tier.py",),
    }

    def test_the_page_exists_with_its_header(self):
        page = bundle_root() / "references" / "xti-mapping.md"
        self.assertTrue(page.is_file())
        self.assertIn("SPDX-License-Identifier: AGPL-3.0-or-later",
                      page.read_text(encoding="utf-8")[:200])

    def test_every_site_wires_the_page(self):
        for rel, needles in self.SITES.items():
            text = " ".join((bundle_root() / rel).read_text(encoding="utf-8").split())
            for needle in needles:
                with self.subTest(site=rel, needle=needle):
                    self.assertIn(needle, text)

    def test_the_card_names_the_page_in_both_places(self):
        card = (bundle_root() / "SKILL.md").read_text(encoding="utf-8")
        table = card.split("| Capability |", 1)[1].split("\n\n", 1)[0]
        refs = card.split("## References (load on demand)", 1)[1].split("\n## ", 1)[0]
        self.assertIn("xti-mapping.md", table)
        self.assertIn("WARN-063", table)
        self.assertIn("xti-mapping.md", refs)


class TestWarn063KnownLimitsAreDeclared(unittest.TestCase):
    """Every limit the probe set pins silent is written where an author
    reads it: the linter's docstring and the tier's page."""

    LIMITS = ("intermediate", "vendor string", "case", "range", "URL category", "server_name",
              "no block calls", "file's header", "unmapped")

    def test_docstring_and_page_declare_the_limits(self):
        doc = [e["description"] for e in lint_rule.code_table() if e["code"] == W][0]
        page = (bundle_root() / "references" / "xti-mapping.md").read_text(encoding="utf-8")
        for phrase in self.LIMITS:
            with self.subTest(limit=phrase):
                self.assertIn(phrase, doc)
                self.assertIn(phrase, page)


if __name__ == "__main__":
    unittest.main()
