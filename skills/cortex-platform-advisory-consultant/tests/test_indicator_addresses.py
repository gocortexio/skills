# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""An observation record carries no indicator address.

The owner ruled on 2026-11-27 that indicator addresses stay out of the records, and on
2026-11-28 that the ones earlier releases had shipped go too. 0.49.1 stripped them from eight
records and added `check_indicator_addresses` to `validate.py`, so drafting cannot reintroduce
one before the gate this bundle passes on publication sees it: that gate reads every address
literal alike and cannot tell a published indicator from an estate address.

Every global address below is ASSEMBLED AT RUN TIME from its parts. Written as a literal it
would be the thing this file exists to keep out, sitting under the test written to keep it out,
and the publication gate would refuse the file. The documentation, private, loopback and
link-local addresses are written plainly, because the rule and the gate both pass them.
"""
import json
import os
import shutil
import subprocess
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import validate as V  # noqa: E402

CORPUS = os.path.join(ROOT, "corpus", "observations", "observations.jsonl")
PATTERNS = os.path.join(ROOT, "corpus", "patterns", "patterns.jsonl")


def v4(*parts):
    return ".".join(str(p) for p in parts)


# A globally routed unicast address, and a global IPv6 one, neither in any special range.
GLOBAL_V4 = v4(11, 22, 33, 44)
GLOBAL_V6 = ":".join(["2a0b", "4567", "", "9"])


def observation(**fields):
    record = {"id": "obs-synthetic-address-fixture", "record_type": "observation",
              "who": {"vendor": "any", "products": ["synthetic"]},
              "how": [{"logic": "synthetic", "markers": []}]}
    record.update(fields)
    return record


def problems_for(record, pattern=False):
    problems = []
    V.check_indicator_addresses(record, "fixture", problems, pattern=pattern)
    return problems


def records():
    with open(CORPUS, "r", encoding="utf-8") as handle:
        for line in handle:
            yield json.loads(line)


def test_the_fixture_addresses_are_what_they_claim_to_be():
    """A fixture that is not global would make every refusal below pass vacuously."""
    assert V.indicator_address(GLOBAL_V4) == GLOBAL_V4
    assert V.indicator_address(GLOBAL_V6) is not None


def test_no_shipped_observation_carries_an_indicator_address():
    """The live assertion: every observation in the corpus, every string in it."""
    found = []
    for record in records():
        found += problems_for(record)
    assert not found, "\n".join(str(p) for p in found)


def test_no_shipped_pattern_carries_an_indicator_address():
    """Every block citing a pattern inherits its markers, so a pattern is read whole too."""
    found = []
    with open(PATTERNS, "r", encoding="utf-8") as handle:
        for line in handle:
            found += problems_for(json.loads(line), pattern=True)
    assert not found, "\n".join(str(p) for p in found)


# --- refused: a global literal anywhere an author writes one -------------------------------

@pytest.mark.parametrize("place", ["marker", "marker list", "escaped regex", "ioc", "field",
                                   "logic", "caveat", "notes", "summary", "ipv6"])
def test_a_global_address_is_refused_wherever_it_is_written(place):
    escaped = GLOBAL_V4.replace(".", "\\.")
    how = {"logic": "synthetic", "markers": []}
    record = observation(how=[how])
    if place == "marker":
        how["markers"] = [{"type": "ip", "match": "equals", "value": GLOBAL_V4}]
    elif place == "marker list":
        how["markers"] = [{"type": "ip", "match": "in", "value": ["192.0.2.1", GLOBAL_V4]}]
    elif place == "escaped regex":
        how["markers"] = [{"type": "command_line", "match": "regex",
                           "value": "(?i)nc\\s+" + escaped + "\\s+39323"}]
    elif place == "ioc":
        how["iocs"] = [{"type": "ipv4", "value": GLOBAL_V4}]
    elif place == "field":
        how["fields"] = [{"xdm": "xdm.target.ipv4", "op": "in", "value": [GLOBAL_V4]}]
    elif place == "logic":
        how["logic"] = "The loader calls home to {}, on port 443.".format(GLOBAL_V4)
    elif place == "caveat":
        how["caveat"] = "The address {} will not survive.".format(GLOBAL_V4)
    elif place == "notes":
        record["notes"] = "The gateway resolved to {}.".format(GLOBAL_V4)
    elif place == "summary":
        record["what"] = {"summary": "Staged from {} over HTTP.".format(GLOBAL_V4)}
    elif place == "ipv6":
        how["iocs"] = [{"type": "ipv6", "value": GLOBAL_V6}]
    problems = problems_for(record)
    assert len(problems) == 1, problems
    assert ("owner's ruling" in problems[0].message
            and "cannot tell a published indicator from an estate address"
            in problems[0].message), problems[0].message


def test_the_problem_names_where_the_address_sits():
    record = observation(how=[{"logic": "x"}, {"logic": "x", "markers": [
        {"type": "ip", "match": "in", "value": ["192.0.2.1", GLOBAL_V4]}]}])
    problems = problems_for(record)
    assert [p.message.split(" ")[0] for p in problems] == ["how[1].markers[0].value[1]"]
    assert GLOBAL_V4 in problems[0].message


def test_a_cue_that_is_not_immediate_does_not_exempt():
    """'Version' three words back is prose about something else, not the literal's label."""
    record = observation(notes="A newer version of the stealer called {}.".format(GLOBAL_V4))
    assert len(problems_for(record)) == 1


def test_a_trailing_hyphen_without_a_letter_does_not_exempt():
    record = observation(notes="Ranges such as {}-{} were scanned.".format(GLOBAL_V4, 9))
    assert len(problems_for(record)) == 1


@pytest.mark.parametrize("text", [
    "relayed through the Tor exit node {}",
    "an ORB node {} proxied the traffic",
    "a {}-hosted panel served the payload",
    "the indicator {}-C2 was named in the report",
])
def test_indicator_phrasing_is_not_read_as_a_version(text):
    """'node' is no version cue, and only a build suffix with a dotted number after it is."""
    assert len(problems_for(observation(notes=text.format(GLOBAL_V4)))) == 1


@pytest.mark.parametrize("token", ["[.]", "(.)", "{.}", "[dot]", "(dot)", " dot ", "[DOT]"])
def test_a_defanged_address_is_refused(token):
    """The corpus copies source defanging verbatim, so a defanged address is read as one."""
    defanged = token.join(GLOBAL_V4.split("."))
    problems = problems_for(observation(how=[{"logic": "C2 at {}.".format(defanged)}]))
    assert [p.message.split(" ")[0] for p in problems] == ["how[0].logic"], problems
    assert GLOBAL_V4 in problems[0].message


def test_a_defanged_ipv6_address_is_refused():
    defanged = GLOBAL_V6.replace(":", "[:]")
    assert len(problems_for(observation(notes="C2 at {}.".format(defanged)))) == 1


def test_a_zero_padded_address_is_refused():
    padded = ".".join("{:03d}".format(int(n)) for n in GLOBAL_V4.split("."))
    problems = problems_for(observation(notes="C2 at {}.".format(padded)))
    assert len(problems) == 1 and GLOBAL_V4 in problems[0].message, problems


@pytest.mark.parametrize("tail", ["(44|45)", "\\d{1,3}", "[0-9]+", ".*"])
def test_an_address_prefix_in_a_regex_marker_is_refused(tail):
    """A regex naming a range of addresses names each of them."""
    escaped = "\\.".join(GLOBAL_V4.split(".")[:3]) + "\\." + tail
    record = observation(how=[{"logic": "x", "markers": [
        {"type": "command_line", "match": "regex", "value": "(?i)nc\\s+" + escaped}]}])
    problems = problems_for(record)
    assert [p.message.split(" ")[0] for p in problems] == ["how[0].markers[0].value"], problems


def test_a_version_branch_in_prose_or_a_literal_marker_is_not_a_prefix():
    """Outside a regex marker, three numbers and an open last place are a version branch."""
    branch = v4(9, 16, 4, "x")
    assert not problems_for(observation(notes="Fixed on the {} branch.".format(branch)))
    record = observation(how=[{"logic": "x", "markers": [
        {"type": "command_line", "match": "contains", "value": branch}]}])
    assert not problems_for(record)


def test_each_version_in_a_list_takes_its_own_cue():
    record = observation(notes="versions {} and {}".format(GLOBAL_V4, GLOBAL_V4))
    assert len(problems_for(record)) == 1


def test_a_pattern_is_refused_like_an_observation():
    """Read with pattern=True, as validate.py's pattern loop reads it: no record_type needed."""
    pattern = {"id": "pat-synthetic", "markers": [
        {"type": "ip", "match": "equals", "value": GLOBAL_V4}]}
    problems = problems_for(pattern, pattern=True)
    assert len(problems) == 1 and "a pattern carries no indicator address" in problems[0].message
    assert not problems_for(pattern)


def test_validate_refuses_an_address_end_to_end(tmp_path):
    """The rule is wired into validate.py's main(), for a record and for a pattern: removing
    either call leaves every unit test above green, so this runs the validator itself."""
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    for part in ("observations", "patterns", "schema"):
        shutil.copytree(os.path.join(ROOT, "corpus", part), str(corpus / part))
    path = corpus / "observations" / "observations.jsonl"
    rows = [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]
    target = next(r for r in rows if r.get("record_type") == "observation")
    target["notes"] = (target.get("notes") or "") + " Staged from {}.".format(GLOBAL_V4)
    path.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    ppath = corpus / "patterns" / "patterns.jsonl"
    prows = [json.loads(l) for l in ppath.read_text(encoding="utf-8").splitlines() if l.strip()]
    prows[0]["caveat"] = (prows[0].get("caveat") or "") + " Seen from {}.".format(GLOBAL_V4)
    ppath.write_text("\n".join(json.dumps(r) for r in prows) + "\n", encoding="utf-8")
    done = subprocess.run([sys.executable, "-B", os.path.join(ROOT, "scripts", "validate.py"),
                           "--corpus", str(corpus)], capture_output=True, text=True,
                          timeout=600, env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
    assert done.returncode == 1, done.stdout[-900:]
    assert "({}): notes carries the address".format(target["id"]) in done.stdout, \
        done.stdout[-1500:]
    assert "({}): caveat carries the address".format(prows[0]["id"]) in done.stdout, \
        done.stdout[-1500:]
    assert done.stdout.count("owner's ruling") == 2, done.stdout[-1500:]


# --- passed: versions, object identifiers and the ranges that are never indicators --------

@pytest.mark.parametrize("text", [
    "EKU extension OID {} carries serverAuth",
    "the device's sysObjectID {} names the model",
    "log line Version: {}",
    "version={}",
])
def test_an_object_identifier_or_punctuated_cue_passes(text):
    number = v4(2, 5, 29, 37)
    assert V.indicator_address(number) is not None, "the fixture must be global to mean anything"
    assert not problems_for(observation(notes=text.format(number)))


@pytest.mark.parametrize("text", [
    "fixed in build {}",
    "analysis compared build {} with the patched one",
    "Endpoint Manager v{} to the fixed release",
    "campaigns moved to V8 {}",
    "firmware {} and later",
    "version {} of the agent",
    "versions {} and earlier",
    "the release {} closes it",
    "builds {} through the next",
    "fixed in {}",
    "a build string of {}-node.28",
])
def test_a_version_shaped_like_an_address_passes(text):
    assert not problems_for(observation(notes=text.format(GLOBAL_V4)))


def test_versions_affected_is_exempt_whole():
    """Where every record names its affected builds and fixed release, with no cue required."""
    record = observation(who={"vendor": "any", "versions_affected":
                              "Before {}R2, and {} to {}".format(GLOBAL_V4, GLOBAL_V4, GLOBAL_V4)})
    assert not problems_for(record)


def test_a_five_part_version_is_not_read_as_an_address():
    assert not problems_for(observation(notes="Shipped as {}.7 in May.".format(GLOBAL_V4)))


@pytest.mark.parametrize("address", [
    "192.0.2.10", "198.51.100.7", "203.0.113.9", "2001:db8::1",
    "10.0.18.42", "172.16.189.130", "192.168.1.1",
    "127.0.0.1", "169.254.169.254", "fe80::1", "::1", "0.0.0.0",
])
def test_documentation_private_loopback_and_link_local_pass(address):
    record = observation(how=[{"logic": "Bound to {}.".format(address), "markers": [
        {"type": "ip", "match": "equals", "value": address}]}])
    assert not problems_for(record), address


def test_an_exposure_record_is_not_read():
    """Generated from catalogues, whose descriptions carry version strings no cue precedes."""
    record = {"id": "exp-synthetic", "record_type": "exposure",
              "what": {"summary": "Allows code execution through {}.".format(GLOBAL_V4)}}
    assert not problems_for(record)


def test_colon_words_and_times_are_not_read_as_ipv6():
    text = ("[System.Net.Dns]::GetHostAddresses at 10:30:00 on 00:1a:2b:3c:4d:5e, "
            "std::string and Foo::Bar")
    assert not problems_for(observation(notes=text))


# --- the strip itself: blocks kept, not deleted --------------------------------------------

STRIPPED = {
    # The block count of each record 0.49.1 stripped. A block whose only test was an address
    # is kept and says so, rather than deleted, so each record keeps the count it had.
    "obs-generic-state-sponsored-ransomware-with-false-criminal-branding": 6,
    "obs-generic-ransomware-built-for-model-and-dataset-artefacts": 2,
    "obs-generic-clearfake-webdav-ordinal-loader-to-amatera-stealer": 12,
    "obs-google-chrome-patch-gap-chain-to-browser-process-injection": 11,
    "obs-langflow-code-validation-endpoint-to-credential-sweep": 2,
    "obs-microsoft-windows-attacker-root-ca-for-local-https-interception": 11,
    "obs-microsoft-windows-sloppyrat-clickfix-chain-and-native-command-set": 21,
    "obs-sangoma-switchvox-pa-sql-injection-exploited": 8,
}


def test_the_stripped_records_keep_every_block():
    held = {r["id"]: len(r.get("how") or []) for r in records() if r["id"] in STRIPPED}
    assert held == STRIPPED


def test_no_stripped_block_keeps_an_address_marker_or_ioc():
    """The strip removed the entry, not only its value: no ipv4 or ipv6 ioc is left in the
    eight records, and the one ip marker they keep is the root-CA record's loopback listener."""
    for record in records():
        if record["id"] not in STRIPPED:
            continue
        for i, how in enumerate(record["how"]):
            for marker in how.get("markers") or []:
                if marker.get("type") == "ip":
                    values = marker["value"] if isinstance(marker["value"], list) \
                        else [marker["value"]]
                    assert all(V.indicator_address(v) is None for v in values), (record["id"], i)
            assert not [x for x in how.get("iocs") or [] if x["type"] in ("ipv4", "ipv6")], \
                (record["id"], i)
