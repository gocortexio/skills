# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""An ordinary English word in a question must not set the answer's whole frame.

0.29.0 gated ambiguous *product* aliases. `class_aliases` is the third alias table and has
no gate, and a false class resolution is worse than a false product one: the product name
is one line of the header, while the class decides which plane the consultation is about.

The defect, reported by a consuming content-pack session on 2026-09-04. Asking about a
mobile in-app integrity sensor -- "an in-app sensor reporting rooted or jailbroken devices"
-- resolved `sensor` to `ot.field_device` and answered a question about consumer handsets
with industrial field instrumentation, six well-formed findings, none of them mobile.

0.30.0 deleted the two class aliases whose ordinary meaning is not the class they point at,
and left the general gate to be built. 0.43.0 builds it: `ambiguous_class_aliases` gates a
class alias by one of three modes -- `upper` (an acronym only in capitals), `refuse_near` (not
beside the words that make it something else) and `require_near` (only beside the words that
make it this class) -- and three more aliases that collide with a name are deleted. Both
halves are held here, with the tripwires for the two words still ungated.
"""
import json
import os
import subprocess
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import query as Q  # noqa: E402

RAW = json.load(open(os.path.join(ROOT, "corpus", "schema", "aliases.json"), encoding="utf-8"))
ALIASES = Q.normalise_alias_keys(RAW)
CLASSES = RAW["class_aliases"]


def run(*args):
    return subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "consult.py")]
                          + list(args) + ["--today", "2026-08-19"],
                          capture_output=True, text=True, cwd=ROOT)


# --- the reported defect --------------------------------------------------------------

REPORTED = ("mobile application integrity: an in-app sensor reporting rooted or jailbroken "
            "devices, emulators, repackaged or tampered applications, sideloaded installs "
            "and certificate pinning failures")


def test_the_reported_question_no_longer_resolves_to_industrial_control():
    """Verbatim from the report. It resolved to ot.field_device on 0.29.0."""
    out = run(REPORTED, "--have", "licel_alice_raw", "--limit", "6").stdout
    resolved = out.split("RESOLVED_TO:")[1].split("\n")[0]
    assert "ot.field_device" not in resolved, resolved
    assert "classes=-" in resolved, resolved
    # Nothing resolving is the honest state here, and the header has to say so rather than
    # leave a reader to infer it from an empty field.
    assert "RESOLUTION: mechanism" in out, out[:400]
    assert "product=0, vendor=0, class=0," in out, out[:600]


@pytest.mark.parametrize("question,wrong_class", [
    ("an in-app sensor reporting rooted devices", "ot.field_device"),
    ("the EDR sensor stopped reporting", "ot.field_device"),
    ("instrumentation added to the binary at build time", "ot.field_device"),
])
def test_a_software_agent_is_not_a_field_instrument(question, wrong_class):
    """In a security question "sensor" is an agent and "instrumentation" is bytecode.

    Both pointed at OT, which is not a near miss: it is a different plane with a different
    threat surface, and the findings that come back are confident and irrelevant.
    """
    assert wrong_class not in Q.resolve(question, ALIASES)["classes"], question


@pytest.mark.parametrize("alias", ["sensor", "instrumentation"])
def test_the_two_removed_aliases_stay_removed(alias):
    assert alias not in CLASSES, alias


@pytest.mark.parametrize("alias", ["field device", "actuator"])
def test_the_class_they_pointed_at_is_still_reachable(alias):
    """Deletion, not gating, so the class has to keep its unambiguous ways in."""
    assert CLASSES.get(alias) == "ot.field_device", alias
    assert "ot.field_device" in Q.resolve(
        "a {} on the plant network".format(alias), ALIASES)["classes"]


# --- the registration gap underneath it -----------------------------------------------

def test_licel_routes_like_every_other_app_shielding_vendor():
    """The reported question returned nothing for Licel while Guardsquare answered.

    Both are RASP vendors and this corpus refuses both as sources on the same
    measurement. Only one of them was in the table, so the difference was a registration
    gap rather than anything about the corpus.
    """
    out = run("Licel Alice mobile in-app integrity", "--limit", "3").stdout
    assert "RESOLUTION: CLASS-LEVEL (inferred)" in out, out[:400]
    assert "CLASS_LEVEL_WARNING:" in out
    assert "classes=app.cicd, dev.library" in out, out[:400]


@pytest.mark.parametrize("question", ["licel", "dexprotector", "Licel DexProtector"])
def test_the_vendor_and_its_shielding_product_reach_the_class(question):
    assert Q.resolve(question, ALIASES)["classes"] == {"dev.library", "app.cicd"}, question


@pytest.mark.parametrize("question", [
    "alice in accounting clicked the link",
    "alice and bob exchanged keys",
    "the alice account was disabled",
])
def test_a_given_name_on_its_own_names_no_product(question):
    """Alice IS a Licel product, and it is also the commonest name in security writing.

    It is registered in product_aliases rather than beside its siblings in class_aliases,
    because product_aliases is the only table with a gate: it resolves within two tokens of
    licel and nowhere else. Putting it in class_aliases would have rebuilt the sensor defect
    in the same release that removes it.
    """
    resolved = Q.resolve(question, ALIASES)
    assert "Alice" not in resolved["products"], (question, resolved["products"])
    assert not resolved["classes"], (question, resolved["classes"])


def test_alice_resolves_when_its_vendor_is_named():
    resolved = Q.resolve("Licel Alice", ALIASES)
    assert resolved["products"] == {"Alice"}
    assert resolved["vendors"] == {"Licel"}
    assert resolved["classes"] == {"dev.library", "app.cicd"}


# --- the general case -----------------------------------------------------------------

@pytest.mark.parametrize("question,wrong_class", [
    ("a relay of phishing mail through the gateway", "ot.protection_relay"),
    ("switch off the service before patching", "network.switch"),
    ("the attacker switches to a second C2", "network.switch"),
    ("context switching between consoles", "network.switch"),
])
def test_known_ungated_class_aliases_are_recorded_as_still_failing(question, wrong_class):
    """These are NOT fixed, and the test says so rather than pretending otherwise.

    `relay` is a mail relay before it is a protective relay, and `switch` is a verb. The gate
    that landed in 0.43.0 covers `ran` and `ad`, which this test held until then and which are
    now asserted the other way below. `relay` and `switch` were left: `network.switch` has no
    route but variants of its own word, so gating it needs its context words chosen first, and
    `relay` was not in the measured set. When either is gated these fail, and the fix is to
    invert them, not to delete them.
    """
    assert wrong_class in Q.resolve(question, ALIASES)["classes"], (
        "{} no longer resolves {} -- if the class-alias gate landed, invert this test"
        .format(question, wrong_class))


GATES = RAW["ambiguous_class_aliases"]


@pytest.mark.parametrize("question,wrong_class", [
    ("the script ran overnight and logged nothing", "telecom.ran"),
    ("a malicious ad served through the network", "identity.directory"),
    ("which event IDs should I watch", "network.firewall"),
    ("block these IPs at the perimeter", "network.firewall"),
    ("limit the blast radius of a compromise", "identity.directory"),
    ("Kubernetes ingress controller exposed", "ot.plc"),
    ("baseboard management controller firmware", "ot.plc"),
    ("Aviatrix Controller", "ot.plc"),
    ("a domain controller was compromised", "ot.plc"),
    ("directory traversal on our web server", "identity.directory"),
    ("Spring Boot actuator heapdump exposed", "ot.field_device"),
    ("EWS mailbox access by a stolen token", "ot.engineering_workstation"),
    ("an exposed API endpoint returning secrets", "endpoint.os"),
    ("Ivanti Endpoint Manager Mobile", "endpoint.os"),
    ("deploy the content pack to our XSIAM tenant", "cloud.identity"),
    ("our detection library is thin", "dev.library"),
    ("log ingestion pipeline dropped events", "app.cicd"),
    ("SOAR workflow approval step", "app.cicd"),
    ("package delivery phishing lure", "dev.library"),
    ("red teams and SOC teams", "app.collaboration"),
    ("Linux PAM module backdoor", "security.pam"),
    ("UDM fields in Google SecOps", "telecom.subscriber"),
    ("routing rules in the mailbox", "network.router"),
    ("a sim of the incident for the tabletop", "telecom.subscriber"),
])
def test_ordinary_words_do_not_set_the_plane(question, wrong_class):
    """Each resolved the wrong class until 0.43.0, and a class decides the plane the whole
    consultation is about. 'Ivanti Endpoint Manager Mobile' reached endpoint.os and made
    ENDPOINT its largest locus, against the standing decision that the mobile management
    plane is MANAGEMENT."""
    assert wrong_class not in Q.resolve(question, ALIASES)["classes"], question


@pytest.mark.parametrize("question,right_class", [
    ("our IDS", "network.firewall"),
    ("Suricata IPS", "network.firewall"),
    ("the RADIUS server", "identity.directory"),
    ("our AD forest", "identity.directory"),
    ("RAN base station intrusion", "telecom.ran"),
    ("SIM swap fraud", "telecom.subscriber"),
    ("a poisoned CI job", "app.cicd"),
    ("an S7 controller on the plant network", "ot.plc"),
    ("PLC controller logic changed", "ot.plc"),
    ("an actuator on the plant network", "ot.field_device"),
    ("unmanaged endpoints on the guest network", "endpoint.os"),
    ("the LDAP directory", "identity.directory"),
    ("our CI/CD pipeline", "app.cicd"),
    ("a malicious npm package", "dev.library"),
])
def test_the_gated_word_still_resolves_where_it_means_the_class(question, right_class):
    """The gate is a refusal in context, not a deletion: in capitals, or beside the words
    that make it the class, the alias still works. `upper` depends on the caller's casing, so
    a consumer that lower-cases its questions loses these routes."""
    assert right_class in Q.resolve(question, ALIASES)["classes"], question


def test_the_mobile_management_plane_does_not_reach_endpoint():
    """The standing decision: app.mdm is MANAGEMENT, and handsets are out of scope."""
    for question in ("Ivanti Endpoint Manager Mobile", "Ivanti EPMM", "our MDM console"):
        assert "endpoint.os" not in Q.resolve(question, ALIASES)["classes"], question


def test_every_gated_class_alias_is_a_real_class_alias_with_a_reason_and_a_known_mode():
    for alias, rule in GATES.items():
        assert Q.normalise(alias) in ALIASES["class_aliases"], alias
        assert rule.get("reason", "").strip(), alias
        assert rule.get("mode") in ("upper", "refuse_near", "require_near"), alias
        if rule["mode"] != "upper":
            assert rule.get("near"), "{} needs its context words".format(alias)


@pytest.mark.parametrize("alias", ["ews", "directory", "teams"])
def test_the_class_aliases_that_collide_with_a_name_stay_removed(alias):
    """EWS is Exchange Web Services as often as an engineering workstation, bare "directory"
    is directory traversal, and "teams" is red teams; each class keeps other routes."""
    assert alias not in CLASSES, alias


def test_a_refused_class_word_is_reported():
    gated = Q.resolve("which event IDs should I watch", ALIASES)["gated"]
    assert any(g.startswith("ids (class network.firewall") for g in gated), gated


@pytest.mark.parametrize("question,wrong_class", [
    ("CIS benchmark hardening", "app.cicd"),
    ("malicious ads served to users", "identity.directory"),
])
def test_a_plural_that_is_another_word_does_not_resolve(question, wrong_class):
    """"ci" took an optional plural and matched CIS; "ad" matched "ads"."""
    assert wrong_class not in Q.resolve(question, ALIASES)["classes"], question


@pytest.mark.parametrize("question,right_class", [
    ("our HMIs", "ot.hmi"), ("the PLCs", "ot.plc"), ("guest VMs", "server.hypervisor"),
])
def test_other_plurals_still_resolve(question, right_class):
    assert right_class in Q.resolve(question, ALIASES)["classes"], question


@pytest.mark.parametrize("question,right_class", [
    ("ADs", "identity.directory"),
    ("the ADs in our forest", "identity.directory"),
    ("cloned SIMs", "telecom.subscriber"),
    ("both RANs", "telecom.ran"),
])
def test_an_acronym_plural_in_capitals_resolves(question, right_class):
    """RES-09 kept "ADs" in capitals as Active Directory, and singular_only took the plural
    away from it along with "ads". `acronym_plural` gives it back, capitals and a lower-case s
    only: "SIMs" and "RANs" had never resolved either."""
    assert right_class in Q.resolve(question, ALIASES)["classes"], question


@pytest.mark.parametrize("question,wrong_class", [
    ("malicious ads served to users", "identity.directory"),
    ("hidden in an NTFS ADS", "identity.directory"),
    ("CMDB CIs", "app.cicd"),
    ("which event IDs should I watch", "network.firewall"),
])
def test_the_plural_that_is_another_word_stays_refused(question, wrong_class):
    """"ads" is an advertisement, ADS an alternate data stream, and "CIs" configuration
    items; `ci` does not take the acronym plural."""
    assert wrong_class not in Q.resolve(question, ALIASES)["classes"], question


def test_the_other_word_is_not_reported_as_a_refusal():
    """"ads" is the word singular_only names, not an acronym written in lower case, so the
    GATED line does not report it."""
    assert not Q.resolve("malicious ads served to users", ALIASES)["gated"]


def test_capitals_are_read_at_the_word_that_matched():
    """The upper gate searched the whole question for the capitals, so one "RAN" admitted
    every lower-case "ran" as well. It now reads the span that matched."""
    raw = "RAN outage after the engineer ran a script"
    tokens = Q.normalise(raw).split()
    spans = Q.raw_token_spans(raw)
    rule = RAW["ambiguous_class_aliases"]["ran"]
    assert Q.class_gate(raw, tokens, (0, 1), "ran", rule, True, spans) is None
    assert Q.class_gate(raw, tokens, (5, 6), "ran", rule, True, spans)
    assert len(spans) == len(tokens)


# --- routes added in 0.43.0 -----------------------------------------------------------

@pytest.mark.parametrize("question", ["Fortinet SD-WAN", "our SD WAN edges", "Palo Alto Prisma SD-WAN"])
def test_sd_wan_reaches_the_wan_edge_class(question):
    """Only "sdwan" was a class alias, so the hyphenated spelling everyone writes reached
    network.router through Cisco's product alias and never the WAN-edge class."""
    assert "network.wan_edge" in Q.resolve(question, ALIASES)["classes"], question


@pytest.mark.parametrize("question", [
    "Siemens S7", "SIMATIC S7 controllers", "an S7 controller on the plant network", "S7 PLCs"])
def test_the_s7_family_reaches_the_plc_class(question):
    """"s7 200" and "simatic s7-200" were aliases and "s7" was not, so the commonest way of
    naming the family resolved the vendor alone and left the control plane absent. The
    last two reach the class through "controller" and "plc", not through an s7 alias."""
    assert "ot.plc" in Q.resolve(question, ALIASES)["classes"], question


@pytest.mark.parametrize("question", ["Samsung Galaxy S7", "a Galaxy S7 edge handset"])
def test_a_handset_model_named_s7_is_not_a_controller(question):
    """A bare "s7" class alias, added and reviewed in 0.43.0, sent "Samsung Galaxy S7" to
    ot.plc: a handset question, which this bundle keeps out of scope, answered from the
    industrial control plane. Class aliases have no gate, so the alias carries its vendor or
    family word instead, "siemens s7" and "simatic s7"."""
    assert "ot.plc" not in Q.resolve(question, ALIASES)["classes"], question
    assert "s7" not in CLASSES, "a bare s7 class alias fires on every product named S7"


def test_ss7_is_still_signalling_and_not_a_controller():
    classes = Q.resolve("SS7 signalling abuse", ALIASES)["classes"]
    assert "telecom.signalling" in classes
    assert "ot.plc" not in classes


# --- network element and the RAN equipment (0.45.0) -----------------------------------
#
# Reported by a consuming content-pack session against 0.44.0: "Huawei network element", the
# vendor's own word for the equipment its pack models, resolved the vendor alone and answered
# with eight LOOSE findings, all one Sangoma Switchvox record reached through the word
# "element" (an XML element in one of its patterns). The session asked for a class alias to
# telecom.ran. That is not taken: a network element is the telecom management model's word
# for any managed node, of whatever class, and the class comes from the equipment named beside
# it. What is taken is a table of phrases that name no class, the BBU and baseband unit routes
# to telecom.ran, gated on RAN context, and Huawei's network management systems by name.

NEUTRAL = RAW["class_neutral_terms"]


@pytest.mark.parametrize("question", [
    "Huawei network element",
    "Huawei network elements",
    "Juniper network element",
    "the network element audit log",
    "SNMP community strings on network elements",
    "optical transport network elements from Ciena",
    "GPON OLT network element",
])
def test_network_element_resolves_no_class(question):
    """Any managed node: a base station, a core function, a router, an optical shelf."""
    classes = Q.resolve(question, ALIASES)["classes"]
    assert not {c for c in classes if c.startswith("telecom.")}, (question, classes)


@pytest.mark.parametrize("question,kept", [
    ("network elements such as routers and switches", {"network.router", "network.switch"}),
    ("Nokia NFM-P manages SR OS network elements", {"network.router", "app.rmm"}),
    ("Huawei eNodeB network element", {"telecom.ran"}),
])
def test_the_equipment_named_beside_it_still_sets_the_class(question, kept):
    classes = Q.resolve(question, ALIASES)["classes"]
    assert kept <= classes, (question, classes)


def test_network_element_is_consumed_and_reported_not_searched():
    """Its second word reached the Switchvox record's opening XML element as free text."""
    resolved = Q.resolve("Huawei network element", ALIASES)
    assert "element" not in resolved["terms"], resolved["terms"]
    assert resolved["class_neutral"] == {"network element"}
    line = [x for x in resolved["resolved_by"] if x.startswith("network element -> ")]
    assert line and line[0].startswith("network element -> no class of its own: "), line
    assert line[0].endswith("-- name the equipment beside it to set one"), line
    assert "network element" in NEUTRAL
    assert "network element" not in CLASSES, "a class alias would set a plane the words do not name"


@pytest.mark.parametrize("question", [
    "Huawei radio access network elements",
    "Huawei eNodeB network element",
    "Huawei network elements managed by U2020",
])
def test_beside_a_class_the_phrase_says_it_has_none_of_its_own(question):
    """Where the equipment named beside it set a class, the line does not ask for one, and it
    never reads "no class" beside a class line as though the two disagreed."""
    resolved = Q.resolve(question, ALIASES)
    assert resolved["classes"], question
    line = [x for x in resolved["resolved_by"] if x.startswith("network element -> ")]
    assert line and "no class of its own" in line[0], line
    assert "name the equipment" not in line[0], line


def test_a_class_neutral_line_is_one_item_and_not_a_class_word():
    """consult.py joins RESOLVED_BY with "; " and own_word_classes() splits on " -> class ", so
    the line carries neither."""
    sys.path.insert(0, os.path.join(ROOT, "scripts"))
    import consult as C  # noqa: E402
    for reason in NEUTRAL.values():
        assert ";" not in reason, reason
    resolved = Q.resolve("Huawei network element BBU", ALIASES)
    assert set(C.own_word_classes(resolved)) == {"telecom.ran"}, C.own_word_classes(resolved)


def test_a_refusal_inside_a_class_neutral_phrase_is_still_reported():
    """The phrase accounts for its words without admitting a meaning for them, so a gated
    alias inside it still prints under GATED. None exists today; this builds one."""
    raw = json.loads(json.dumps(RAW))
    raw["class_aliases"]["element"] = "network.router"
    raw["ambiguous_class_aliases"]["element"] = {"reason": "test", "mode": "require_near",
                                                 "near": ["no such word"]}
    resolved = Q.resolve("Huawei network element", Q.normalise_alias_keys(raw))
    assert any(g.startswith("element (class network.router") for g in resolved["gated"]), \
        resolved["gated"]
    assert "network.router" not in resolved["classes"]


def test_bare_network_element_is_unresolved_and_is_not_offered_as_an_alias_to_add():
    """0.44.0 answered the bare phrase with the eight Switchvox findings and exited 0. It now
    exits 1, as bare "network device" does, and the closing block does not invite adding the
    phrase as an alias, which validate.py would refuse."""
    done = run("network element")
    assert done.returncode == 1, done.stdout[:400]
    assert "RESOLUTION: UNRESOLVED" in done.stdout
    assert "A PHRASE HERE NAMES NO CLASS ON PURPOSE: network element" in done.stdout
    assert "IF THIS IS A TECHNOLOGY THE CORPUS SHOULD KNOW BY NAME" not in done.stdout
    other = run("Zorblax network element").stdout
    assert "A PHRASE HERE NAMES NO CLASS ON PURPOSE" in other
    assert "IF THIS IS A TECHNOLOGY THE CORPUS SHOULD KNOW BY NAME" in other, \
        "a word that reached nothing still gets the advice to add it"


def test_the_unresolved_line_says_the_phrase_was_consumed_not_searched():
    """The RESOLUTION line said no record's prose carried the question's words, when the
    phrase's words were consumed and never searched. A word that was searched is still
    reported as having reached nothing."""
    bare = [x for x in run("network element").stdout.splitlines() if x.startswith("RESOLUTION:")]
    assert bare and "network element names no class and was consumed rather than searched" \
        in bare[0], bare
    assert "carried its words" not in bare[0], bare
    other = [x for x in run("Zorblax network element").stdout.splitlines()
             if x.startswith("RESOLUTION:")]
    assert other and "no record's tags or prose carried its other words either" in other[0], other
    assert "network element names no class" in other[0], other


def test_huawei_network_element_answers_from_the_vendors_exposures_not_from_prose():
    """Until 0.49.0 no observation named Huawei, so this answered from exposures alone. The
    TR-069 mass-exploitation record now lists "Huawei gateways" among its products, a structured
    field, so it is reached at the vendor tier and labelled as an analogy where its block is
    about another vendor's kit. What must still hold is that no finding comes from prose: every
    finding names Huawei in its TECHNOLOGY line, and the free-text tiers stay empty."""
    out = run("Huawei network element").stdout
    tiers = next(x for x in out.splitlines() if x.startswith("MATCH_TIERS:"))
    for free_text in ("tag=0", "pattern=0", "summary=0"):
        assert free_text in tiers, tiers
    technology = [x for x in out.splitlines() if x.startswith("TECHNOLOGY:")]
    assert technology and all("Huawei" in x for x in technology), technology
    assert "switchvox" not in out.lower()


@pytest.mark.parametrize("question", [
    "Huawei BBU", "ZTE BBU", "Huawei baseband unit", "Huawei BBU main control board",
    "Huawei network element BBU", "Huawei BBU battery alarm", "Nokia AirScale BBU",
    "BBU hotel in a centralised RAN", "BBU and RRU at the cell site", "Huawei U2020 and BBU",
    "gNodeB BBU", "Ericsson baseband unit and radio unit", "eNodeB baseband unit",
    "mobile network BBU",
])
def test_the_baseband_unit_reaches_the_ran_class(question):
    assert "telecom.ran" in Q.resolve(question, ALIASES)["classes"], question


@pytest.mark.parametrize("question", ["BBUs in the RAN", "RAN BBU", "the BBU for the RAN"])
def test_ran_in_capitals_sets_the_class_beside_a_bbu_through_its_own_alias(question):
    """RAN is not one of the bbu gate's context words, because lower-case "ran" is the verb.
    Written in capitals it sets telecom.ran through its own `upper` alias, so the class is
    reached and only the bbu line is reported under GATED."""
    resolved = Q.resolve(question, ALIASES)
    assert "telecom.ran" in resolved["classes"], question
    assert "ran -> class telecom.ran" in resolved["resolved_by"], resolved["resolved_by"]


def test_no_require_near_context_word_is_an_acronym_gated_to_capitals():
    """near() compares normalised, lower-cased tokens, so a context word that is also an
    `upper` acronym admits the alias on the ordinary word: 0.45.0 as first built listed "ran"
    for bbu and baseband unit, and "Dell PERC BBU ran a learn cycle" became a CLASS-LEVEL
    radio access answer while GATED refused the same word as an acronym. An `upper` acronym is
    a class alias of its own, so the class it names is reached without it."""
    gates = RAW["ambiguous_class_aliases"]
    upper = {k for k, rule in gates.items() if rule.get("mode") == "upper"}
    plural = {k + "s" for k in upper if gates[k].get("acronym_plural")}
    leaks = sorted((alias, word) for alias, rule in gates.items()
                   if rule.get("mode") == "require_near"
                   for word in rule.get("near") or []
                   if Q.normalise(word) in upper | plural)
    assert not leaks, leaks


@pytest.mark.parametrize("question", [
    "the RAID controller BBU failed", "Dell PERC BBU learn cycle", "replace the UPS BBU",
    "MegaRAID BBU status", "a storage array BBU",
    # Written without any battery or storage word next to BBU: a refuse_near gate built from
    # the first five let every one of these through.
    "Dell iDRAC BBU", "HPE Smart Array BBU", "BBU replaced on the server",
    "the server BBU is degraded", "APC BBU alarm", "Lenovo ThinkSystem BBU",
    "the BBU on our NetApp filer", "Synology NAS BBU", "BBU of the RAID controller",
    "the battery backup unit (BBU)", "MegaRAID SAS 9361 BBU", "the BBU in our APC Smart-UPS",
    "BBU replacement on the PERC H730P Mini", "the server's BBU has failed",
    "on-site BBU replacement",
    # The verb "ran" beside BBU: the first build listed it as RAN context and admitted these.
    "Dell PERC BBU ran a learn cycle", "the BBU ran out of charge", "the RAID BBU ran flat",
    "BBU ran down overnight on the server",
    # Ordinary words once on the context list: oss (open-source software) and a mobile cart.
    "the oss BBU", "mobile BBU cart for the data centre",
])
def test_a_battery_backup_unit_is_not_a_base_station(question):
    """BBU is a battery backup unit on a RAID controller, server or UPS before it is a base
    station's baseband unit, so it resolves only beside RAN context and is reported when not."""
    resolved = Q.resolve(question, ALIASES)
    assert "telecom.ran" not in resolved["classes"], question
    assert any(g.startswith("bbu (class telecom.ran") for g in resolved["gated"]), resolved["gated"]


@pytest.mark.parametrize("question", ["BBU", "the BBU on the cell site", "learn about BBU attacks"])
def test_a_bbu_with_no_ran_word_within_two_words_is_refused_and_reported(question):
    """The cost of the gate, stated: a bare BBU, or one whose RAN word sits three words off,
    resolves no class. Name the vendor or the RAN beside it."""
    resolved = Q.resolve(question, ALIASES)
    assert "telecom.ran" not in resolved["classes"], question
    assert any(g.startswith("bbu (class telecom.ran") for g in resolved["gated"]), resolved["gated"]


@pytest.mark.parametrize("question", [
    "the phone's baseband unit", "iPhone baseband unit firmware", "Samsung Galaxy baseband unit",
    "Snapdragon baseband unit", "Android handset baseband unit exploit",
    "a smartphone baseband unit", "mobile phone baseband unit", "iPhone 5G baseband unit",
    "my phone's baseband unit ran hot",
])
def test_a_handset_baseband_unit_is_not_a_base_station(question):
    """The S7 defect's shape again: a handset question answered from a non-handset plane. A
    handset maker's name and a network generation are not RAN context for this phrase, since
    phones carry both."""
    resolved = Q.resolve(question, ALIASES)
    assert "telecom.ran" not in resolved["classes"], question
    assert "baseband" not in CLASSES


@pytest.mark.parametrize("question", [
    "Huawei RAID BBU", "Huawei OceanStor BBU", "ZTE server BBU", "telecom closet BBU",
    "the hotel BBU failed",
])
def test_known_bbu_false_positives_are_recorded_as_still_failing(question):
    """NOT fixed, and said so. Huawei and ZTE also make servers and storage arrays with
    battery backup units, and "telecom" and "hotel" (a BBU hotel, the pooled baseband units of
    a centralised RAN) are RAN context. When one stops resolving telecom.ran, invert it here."""
    assert "telecom.ran" in Q.resolve(question, ALIASES)["classes"], (
        "{} no longer resolves telecom.ran -- invert this test".format(question))


@pytest.mark.parametrize("question", [
    "Huawei iManager U2000", "Huawei U2020", "Huawei NCE", "Huawei iMaster NCE",
    "iManager U2020", "U2000", "iManager U2000, U2020 or NCE",
])
def test_the_huawei_management_systems_reach_the_management_family(question):
    """The family the generator files product names beginning u2000, imanager or nce under, on
    app.rmm as eSight, NetAct, NSP and TNMS already are. A bare U2020 and iMaster NCE are not
    in that rule and are aliased to the same product by choice."""
    resolved = Q.resolve(question, ALIASES)
    assert "Huawei network management" in resolved["products"], (question, resolved["products"])
    assert resolved["classes"] == {"app.rmm"}, (question, resolved["classes"])


@pytest.mark.parametrize("question", [
    "NetIQ iManager", "Novell iManager eDirectory administration", "Juniper NCE for SRX clusters",
    "NCE",
])
def test_another_vendors_imanager_or_nce_is_not_huawei(question):
    resolved = Q.resolve(question, ALIASES)
    assert "Huawei" not in resolved["vendors"], (question, resolved["vendors"])
    assert resolved["gated"], question


def test_a_keysight_u2000_is_recorded_as_still_resolving_huawei():
    """NOT fixed, and said so. U2000 and U2020 are left ungated by choice, not by measurement:
    gating them would refuse a bare "U2000", and not gating them costs a false Huawei beside
    another vendor's U2000 (Keysight also sells U2000 and U2020 power sensors). Whether to gate
    them is open. If they are gated, invert this test."""
    assert "Huawei" in Q.resolve("Keysight U2000 power sensor", ALIASES)["vendors"], \
        "u2000 no longer resolves Huawei beside another vendor -- invert this test"


@pytest.mark.parametrize("question,vendors", [
    ("Huawei BTS", {"Huawei"}),
    ("Ericsson BTS", {"Ericsson"}),
    ("the BTS documentary", set()),
    ("Nokia BTS", {"Nokia"}),
])
def test_bts_names_nokia_only_beside_nokia(question, vendors):
    """BTS is every vendor's base transceiver station, and a band. Ungated, "Huawei BTS" named
    Nokia as well as Huawei."""
    assert Q.resolve(question, ALIASES)["vendors"] == vendors, question


def test_the_base_transceiver_station_reaches_the_ran_class():
    assert "telecom.ran" in Q.resolve("Huawei base transceiver station", ALIASES)["classes"]


@pytest.mark.parametrize("question", ["Huawei BTS", "Ericsson BTS"])
def test_a_bts_beside_another_vendor_loses_the_class_it_borrowed_from_nokia(question):
    """The gate's cost, stated. Ungated, these reached telecom.ran only because Nokia's BTS
    product carries it; gated, they resolve no class, and "Ericsson BTS" answers UNRESOLVED.
    "base transceiver station" written out is the class alias. If a gated `bts` class alias is
    added, invert this test."""
    assert not Q.resolve(question, ALIASES)["classes"], question
    assert "telecom.ran" in Q.resolve(question.replace("BTS", "base transceiver station"),
                                      ALIASES)["classes"], question


# --- 0.46.0: server.dns -----------------------------------------------------------------------

@pytest.mark.parametrize("question", ["DNS server", "our DNS resolvers", "nameservers",
                                      "domain name server"])
def test_a_dns_server_question_reaches_the_dns_class(question):
    assert "server.dns" in Q.resolve(question, ALIASES)["classes"]


@pytest.mark.parametrize("question", [
    # "name server" was a class alias in 0.46.0 as first built, and normalise() drops the comma.
    "alert on user name, server and source IP for each failed login",
    "match the account name, server name and domain",
    # "bind" is an English word and deliberately no alias.
    "how do I bind a service account to a role",
])
def test_ordinary_words_do_not_set_the_dns_class(question):
    assert "server.dns" not in Q.resolve(question, ALIASES)["classes"]


# --- 0.47.0: second-factor words (K25, 2026-11-08 note) ----------------------------------------
#
# Reported against 0.46.0 on 2026-11-01: "online banking authentication sms remembered devices"
# printed UNMATCHED_TERMS: remembered, sms, although pat-sim-swap-indicators and the helpdesk
# voice-or-SMS pattern are written for it. `sms` is gated, because an SMS is any text message;
# bare `remembered` is an English word and no alias.

REPORTED_SMS = "online banking authentication sms remembered devices"


def test_the_reported_second_factor_question_resolves_its_words():
    resolved = Q.resolve(REPORTED_SMS, ALIASES)
    assert "security.mfa" in resolved["classes"], resolved["classes"]
    assert not {"sms", "remembered", "devices"} & resolved["terms"], resolved["terms"]
    out = run(REPORTED_SMS, "--no-locus-spread", "--limit", "40").stdout
    assert "UNMATCHED_TERMS: none" in out, out[:600]
    assert "PATTERN_ID: pat-sim-swap-indicators" in out, "the text-message factor pattern is not reached"


@pytest.mark.parametrize("question", [
    "SMS one-time passcode", "SMS one-time password", "SMS OTP", "SMS codes for MFA",
    "SMS-based 2FA", "SMS second factor", "MFA by SMS", "SMS verification codes",
    "users still on SMS MFA", "remembered devices",
    "a remembered device skips the second factor",
])
def test_a_text_message_second_factor_reaches_the_mfa_class(question):
    assert "security.mfa" in Q.resolve(question, ALIASES)["classes"], question


@pytest.mark.parametrize("question", [
    "SMS phishing with a link", "smishing over SMS", "bulk SMS marketing gateway",
    "send an SMS alert to the on-call engineer", "the SMS gateway was compromised", "SMS spam",
    "an SMS with a malicious link", "SMS notification of a parcel delivery",
    "SMS forwarding malware on Android", "SMS pumping fraud", "Microsoft SMS site server",
    # The review's shape: a sign-in word beside SMS that is not a second factor. The first
    # build listed code, authentication, login and token as context, and all seven of these
    # set security.mfa, which picks the plane of the whole answer.
    "SMS gateway authentication bypass", "SMS gateway login portal", "Kannel SMS gateway login",
    "SMS gateway login brute force", "phishing SMS login link", "SMS short code marketing campaign",
    "leaked SMS API token",
    # A messaging platform's setting: the second review found `fallback` set the class here.
    "Twilio SMS fallback URL", "configure the SMS fallback URL for the messaging service",
])
def test_a_text_message_of_another_kind_is_not_a_second_factor(question):
    resolved = Q.resolve(question, ALIASES)
    assert "security.mfa" not in resolved["classes"], question
    assert any(g.startswith("sms (class security.mfa") for g in resolved["gated"]), resolved["gated"]


@pytest.mark.parametrize("question", [
    "authentication by SMS", "SMS login codes", "SIM swap to intercept SMS codes",
    "SMS fallback for the authenticator"])
def test_sms_beside_a_general_sign_in_word_is_refused(question):
    """The gate's cost, stated: only words that name a factor admit `sms`, so these do not reach
    security.mfa through it. None did on 0.46.0 either. Write "SMS OTP" or "SMS MFA"."""
    assert "security.mfa" not in Q.resolve(question, ALIASES)["classes"], question


def test_remembered_on_its_own_is_no_alias():
    assert "remembered" not in CLASSES
    assert "security.mfa" not in Q.resolve("we remembered to rotate the keys", ALIASES)["classes"]


@pytest.mark.parametrize("question", ["I remembered device names", "she remembered devices were patched"])
def test_the_verb_before_a_device_is_recorded_as_still_failing(question):
    """NOT fixed, and said so: `remembered device` is an ungated phrase, and the verb meeting the
    noun reads as the trusted-device setting. Over 21,845 sentences of ordinary security prose it
    never fired; these are constructed. If the phrase is gated, invert this test."""
    assert "security.mfa" in Q.resolve(question, ALIASES)["classes"], (
        "{} no longer resolves security.mfa -- invert this test".format(question))


# --- 0.47.0: C2 frameworks (K90, 2026-11-08 note) ----------------------------------------------

@pytest.mark.parametrize("question", [
    "Sliver C2", "Havoc C2", "Mythic C2 framework", "Covenant C2", "PowerShell Empire",
    "Empire framework", "Brute Ratel", "Brute Ratel C4", "Metasploit", "Metasploit Meterpreter",
    "a C2 framework", "C2 frameworks", "command and control framework",
    "post-exploitation framework", "Sliver implants", "Havoc teamserver",
    "Cobalt Strike and Sliver beacons",
])
def test_a_c2_framework_reaches_the_offensive_tool_class(question):
    """Only Cobalt Strike was named before, so "Sliver" and "Havoc C2" resolved nothing."""
    assert "security.offensive_tool" in Q.resolve(question, ALIASES)["classes"], question


@pytest.mark.parametrize("question", [
    "a sliver of hope", "a sliver of the disk", "caused havoc on the network", "havoc in the SOC",
    "a mythic creature", "the mythic status of the exploit", "a restrictive covenant",
    "covenant in the contract", "the Galactic Empire", "a business empire",
    "an empire of shell companies", "the Roman empire",
])
def test_a_framework_name_that_is_an_english_word_needs_a_c2_word_beside_it(question):
    resolved = Q.resolve(question, ALIASES)
    assert "security.offensive_tool" not in resolved["classes"], question
    assert any("(class security.offensive_tool" in g for g in resolved["gated"]), resolved["gated"]


def test_a_framework_with_no_c2_word_within_two_words_is_refused():
    """The gate's cost, stated: `agent` is not a context word, so "Mythic agents" resolves no
    class. Write "Mythic C2"."""
    assert "security.offensive_tool" not in Q.resolve("Mythic agents", ALIASES)["classes"]


def test_asyncrats_class_is_undecided_and_so_it_has_no_alias():
    """AsyncRAT's class is undecided: the corpus already files the commercial RAT family under
    app.rmm and security.offensive_tool among others (pat-dual-use-commercial-remote-access-tool),
    and which of them a bare AsyncRAT question should take is an open decision, so 0.47.0 adds
    no alias for it. This holds on 0.46.0 as well; it records the decision, it is no fix."""
    assert "asyncrat" not in CLASSES


def test_a_framework_question_answers_at_class_level():
    out = run("Havoc C2", "--limit", "3").stdout
    assert "RESOLUTION: CLASS-LEVEL (inferred)" in out, out[:600]
    assert "CLASS_LEVEL_WARNING:" in out


# --- 0.47.0: next-generation firewall and the sector gate (K90, 2026-11-08 note) ----------------

def _matched(out):
    return [line for line in out.splitlines() if line.startswith("FINDINGS:")][0].split(" of ")[1]


@pytest.mark.parametrize("question", ["next-generation firewall", "next generation firewalls",
                                      "Next-Generation Firewall"])
def test_next_generation_firewall_is_the_firewall_class_and_no_sector(question):
    resolved = Q.resolve(question, ALIASES)
    assert resolved["classes"] == {"network.firewall"}, resolved["classes"]
    assert not resolved["sectors"], resolved["sectors"]
    assert not resolved["terms"], resolved["terms"]


def test_next_generation_firewall_answers_as_next_gen_firewall_does():
    """It resolved energy.electric through "generation", led with six energy-sector findings and
    matched 48 loose findings through the leftover word "next"."""
    spelt_out = run("next-generation firewall", "--no-locus-spread", "--limit", "6").stdout
    short = run("next-gen firewall", "--no-locus-spread", "--limit", "6").stdout
    assert "sectors=-" in spelt_out.split("RESOLVED_TO:")[1].split("\n")[0]
    assert _matched(spelt_out) == _matched(short), (_matched(spelt_out), _matched(short))
    assert "sector=sector energy.electric" not in spelt_out


SECTOR_GATES = RAW["ambiguous_sector_aliases"]

#: Gated in the first build of 0.47.0 and returned to ungated after the first review (F21), as on
#: 0.46.0. The compound mode could carry them now; whether to gate them again is an open item.
#: 0.49.0 gated "port" again, as a compound with a number after it ("port 7547") and a list of
#: network compounds, because the transportation sector it set pushed the TR-069 and SIP records
#: out of the carrier answers the release was for.
RETURNED_TO_UNGATED = ("grid", "upstream", "downstream", "mine", "miner", "factory", "plant")


def test_every_sector_gate_is_a_compound_gate_with_its_words():
    """The second review: a sector word names its sector by default and is refused only as one
    half of a tight technical compound. No sector gate is require_near or refuse_near any more."""
    for alias, rule in SECTOR_GATES.items():
        assert Q.normalise(alias) in ALIASES["sector_aliases"], alias
        assert rule.get("reason", "").strip(), alias
        assert rule.get("mode") == "compound", alias
        assert rule.get("before") or rule.get("after"), alias
        assert "admit" not in rule, "{}: the admit list is shared, not per gate".format(alias)
        assert "near" not in rule, alias
    assert not set(RETURNED_TO_UNGATED) & set(SECTOR_GATES), "a returned word is gated again"


def test_one_shared_admit_list_overrides_only_from_directly_before_the_sector_word():
    """The final review (F7-F9): per-gate admit lists drifted, two admit words were dead entries
    in a refuse list, and an admit word anywhere within two words brought back "public key
    generation" and "Linux distribution provider". One list now, of qualifiers written before
    the sector word, and it overrides only an after-compound."""
    admit = RAW["sector_gate_admit"]
    assert isinstance(admit, list) and admit
    for alias, rule in SECTOR_GATES.items():
        for side in ("before", "after"):
            assert not set(rule.get(side) or []) & set(admit), (alias, side)
    for question in ("public key generation", "public key distribution center",
                     "Linux distribution provider", "token generation service provider",
                     "SOC operators use Power BI", "company uses Power BI",
                     "nation-state social engineering campaigns", "security research company"):
        assert not Q.resolve(question, ALIASES)["sectors"], question
    assert "energy.electric" in Q.resolve("public utility server", ALIASES)["sectors"]


def test_utility_and_utilities_refuse_the_same_compounds():
    """F4 (second review): the two lists disagreed, so "a system utility" named the sector while
    "system utilities" did not."""
    one, many = SECTOR_GATES["utility"], SECTOR_GATES["utilities"]
    assert one["before"] == many["before"] and one["after"] == many["after"]


CALLER_SHAPED_SECTORS = [
    ("a chemical factory", ("manufacturing",)),
    ("a chemical plant", ("manufacturing",)),
    ("a civil engineering firm", ("construction",)),
    ("a construction company", ("construction",)),
    ("a construction contractor", ("construction",)),
    ("a container terminal at a port", ("transportation",)),
    ("a copper miner", ("mining",)),
    ("a defence research organisation", ("defence", "education",)),
    ("a distribution company", ("energy.electric",)),
    ("a distribution network operator in the UK", ("energy.electric",)),
    ("a distribution utility", ("energy.electric",)),
    ("a factory", ("manufacturing",)),
    ("a factory OT network", ("manufacturing",)),
    ("a gas pipeline", ("energy.oil_gas",)),
    ("a gas utility", ("energy.oil_gas",)),
    ("a generation plant", ("energy.electric",)),
    ("a global shipping company", ("transportation",)),
    ("a gold miner", ("mining",)),
    ("a health insurer", ("healthcare",)),
    ("a health system", ("healthcare",)),
    ("a health trust", ("healthcare",)),
    ("a hospital and health system", ("healthcare",)),
    ("a large construction firm", ("construction",)),
    ("a large generator", ("energy.electric",)),
    ("a large miner", ("mining",)),
    ("a large utility", ("energy.electric",)),
    ("a lithium miner", ("mining",)),
    ("a manufacturing plant", ("manufacturing",)),
    ("a medical research institute", ("education",)),
    ("a mine", ("mining",)),
    ("a national research laboratory", ("education",)),
    ("a natural gas pipeline company", ("energy.oil_gas",)),
    ("a nuclear generator", ("energy.electric", "energy.nuclear",)),
    ("a plant", ("manufacturing",)),
    ("a port operator", ("transportation",)),
    ("a power company", ("energy.electric",)),
    ("a power generator", ("energy.electric",)),
    ("a power generator in Texas", ("energy.electric",)),
    ("a power plant", ("energy.electric",)),
    ("a power plant operator", ("energy.electric",)),
    ("a power station", ("energy.electric",)),
    ("a public health agency", ("healthcare",)),
    ("a public transport operator", ("transportation",)),
    ("a regional health system running Epic", ("healthcare",)),
    ("a research facility", ("education",)),
    ("a research hospital", ("education", "healthcare",)),
    ("a research university", ("education",)),
    ("a shipping company", ("transportation",)),
    ("a shipping firm", ("transportation",)),
    ("a small utility", ("energy.electric",)),
    ("a transmission company", ("energy.electric",)),
    ("a transmission operator", ("energy.electric",)),
    ("a transmission system operator in Germany", ("energy.electric",)),
    ("a transport company", ("transportation",)),
    ("a university research lab", ("education",)),
    ("a US utility", ("energy.electric",)),
    ("a utilities company", ("energy.electric",)),
    ("a utility", ("energy.electric",)),
    ("a utility company", ("energy.electric",)),
    ("a utility's substation", ("energy.electric",)),
    ("a water and electric utility", ("energy.electric", "water",)),
    ("a wind generator operator", ("energy.electric",)),
    ("academic research", ("education",)),
    ("aerospace engineering firm", ("construction", "defence",)),
    ("air transport", ("transportation",)),
    ("an Australian miner", ("mining",)),
    ("an electricity generator in Spain", ("energy.electric",)),
    ("an engineering consultancy", ("construction",)),
    ("an engineering contractor", ("construction",)),
    ("an engineering firm", ("construction",)),
    ("an independent generator", ("energy.electric",)),
    ("an oil pipeline", ("energy.oil_gas",)),
    ("an upstream operator", ("energy.oil_gas",)),
    ("assembly plant", ("manufacturing",)),
    ("attacks on the grid", ("energy.electric",)),
    ("bottling plant", ("manufacturing",)),
    ("building and construction", ("construction",)),
    ("car factory", ("manufacturing",)),
    ("car plant", ("manufacturing",)),
    ("civil engineering", ("construction",)),
    ("coal generation", ("energy.electric",)),
    ("coal mine", ("mining",)),
    ("coal miner", ("mining",)),
    ("coal power station", ("energy.electric",)),
    ("community health centre", ("healthcare",)),
    ("construction and engineering", ("construction",)),
    ("construction companies", ("construction",)),
    ("construction contractors", ("construction",)),
    ("construction firm", ("construction",)),
    ("construction industry", ("construction",)),
    ("construction sector", ("construction",)),
    ("construction site", ("construction",)),
    ("container port", ("transportation",)),
    ("container shipping", ("transportation",)),
    ("container shipping line", ("transportation",)),
    ("cooperative utility", ("energy.electric",)),
    ("copper mine", ("mining",)),
    ("critical infrastructure such as utilities", ("energy.electric",)),
    ("crude oil pipeline", ("energy.oil_gas",)),
    ("department of health", ("healthcare",)),
    ("distributed generation", ("energy.electric",)),
    ("distribution grid", ("energy.electric",)),
    ("distribution network operator", ("energy.electric",)),
    ("distribution substations", ("energy.electric",)),
    ("distribution system operator", ("energy.electric",)),
    ("distribution utilities", ("energy.electric",)),
    ("downstream fuel retail", ("energy.oil_gas",)),
    ("downstream oil company", ("energy.oil_gas",)),
    ("downstream refining", ("energy.oil_gas",)),
    ("downstream sector", ("energy.oil_gas",)),
    ("electric grid", ("energy.electric",)),
    ("electric power", ("energy.electric",)),
    ("electric transmission", ("energy.electric",)),
    ("electric utilities", ("energy.electric",)),
    ("electric utility", ("energy.electric",)),
    ("electricity distribution", ("energy.electric",)),
    ("electricity distribution network", ("energy.electric",)),
    ("electricity generation", ("energy.electric",)),
    ("electricity generator", ("energy.electric",)),
    ("electricity transmission", ("energy.electric",)),
    ("energy and utilities", ("energy.electric",)),
    ("engineering and construction", ("construction",)),
    ("engineering companies", ("construction",)),
    ("engineering company", ("construction",)),
    ("engineering sector", ("construction",)),
    ("engineering services company", ("construction",)),
    ("factory", ("manufacturing",)),
    ("factory automation", ("manufacturing",)),
    ("factory floor", ("manufacturing",)),
    ("factory in Germany", ("manufacturing",)),
    ("food processing plant", ("manufacturing",)),
    ("FortiGate at a utility", ("energy.electric",)),
    ("Fortinet at a regional power company", ("energy.electric",)),
    ("gas distribution", ("energy.oil_gas",)),
    ("gas pipeline compressor stations", ("energy.oil_gas",)),
    ("gas-fired generation", ("energy.electric",)),
    ("generation and distribution company", ("energy.electric",)),
    ("generation and transmission", ("energy.electric",)),
    ("generation assets", ("energy.electric",)),
    ("generation company", ("energy.electric",)),
    ("generation fleet", ("energy.electric",)),
    ("generation operator", ("energy.electric",)),
    ("generator company", ("energy.electric",)),
    ("generators and network operators", ("energy.electric",)),
    ("global shipping", ("transportation",)),
    ("gold mine", ("mining",)),
    ("grid control centre", ("energy.electric",)),
    ("grid infrastructure", ("energy.electric",)),
    ("grid operator", ("energy.electric",)),
    ("grid substations", ("energy.electric",)),
    ("health agency", ("healthcare",)),
    ("health and finance", ("financial", "healthcare",)),
    ("health and social care", ("healthcare",)),
    ("health authority", ("healthcare",)),
    ("health board in Wales", ("healthcare",)),
    ("health board running Citrix NetScaler", ("healthcare",)),
    ("health care", ("healthcare",)),
    ("health clinics", ("healthcare",)),
    ("health insurance", ("financial", "healthcare",)),
    ("health network", ("healthcare",)),
    ("health plan", ("healthcare",)),
    ("health records", ("healthcare",)),
    ("health research institute", ("education", "healthcare",)),
    ("health sector", ("healthcare",)),
    ("health service provider", ("healthcare",)),
    ("high-voltage transmission lines", ("energy.electric",)),
    ("hydro power", ("energy.electric",)),
    ("hydroelectric generation", ("energy.electric",)),
    ("independent generator in the grid", ("energy.electric",)),
    ("independent power producer", ("energy.electric",)),
    ("integrated upstream and downstream", ("energy.oil_gas",)),
    ("investor-owned utility", ("energy.electric",)),
    ("iron ore miner", ("mining",)),
    ("manufacturing factory", ("manufacturing",)),
    ("maritime and shipping", ("transportation",)),
    ("maritime port", ("transportation",)),
    ("maritime shipping", ("transportation",)),
    ("mass transport", ("transportation",)),
    ("mine operator", ("mining",)),
    ("mine site", ("mining",)),
    ("ministry of health", ("healthcare",)),
    ("municipal utility", ("energy.electric",)),
    ("national grid", ("energy.electric",)),
    ("national health service", ("healthcare",)),
    ("national research laboratory", ("education",)),
    ("natural gas pipeline", ("energy.oil_gas",)),
    ("NHS health board", ("healthcare",)),
    ("nuclear generation", ("energy.electric", "energy.nuclear",)),
    ("nuclear plant", ("energy.nuclear",)),
    ("nuclear power", ("energy.electric", "energy.nuclear",)),
    ("ocean shipping", ("transportation",)),
    ("oil pipeline SCADA", ("energy.oil_gas",)),
    ("open-pit mine", ("mining",)),
    ("OT at a power company", ("energy.electric",)),
    ("OT for power and water", ("energy.electric", "water",)),
    ("our utility runs OSIsoft PI", ("energy.electric",)),
    ("plant floor", ("manufacturing",)),
    ("plant network", ("manufacturing",)),
    ("port authority", ("transportation",)),
    ("port cranes", ("transportation",)),
    ("port facility", ("transportation",)),
    ("port logistics", ("transportation",)),
    ("port of Los Angeles", ("transportation",)),
    ("port of Rotterdam", ("transportation",)),
    ("port terminal", ("transportation",)),
    ("ports and harbours", ("transportation",)),
    ("power and utilities", ("energy.electric",)),
    ("power and water utility", ("energy.electric", "water",)),
    ("power distribution", ("energy.electric",)),
    ("power distribution company", ("energy.electric",)),
    ("power distribution utility", ("energy.electric",)),
    ("power generation", ("energy.electric",)),
    ("power generation company", ("energy.electric",)),
    ("power generation sector", ("energy.electric",)),
    ("power industry", ("energy.electric",)),
    ("power plant", ("energy.electric",)),
    ("power producer", ("energy.electric",)),
    ("power provider", ("energy.electric",)),
    ("power sector", ("energy.electric",)),
    ("power transmission", ("energy.electric",)),
    ("power transmission operator", ("energy.electric",)),
    ("power utilities in Asia", ("energy.electric",)),
    ("power utility", ("energy.electric",)),
    ("process plant", ("manufacturing",)),
    ("public health", ("healthcare",)),
    ("public transport", ("transportation",)),
    ("public utilities", ("energy.electric",)),
    ("public utility", ("energy.electric",)),
    ("rail transport", ("transportation",)),
    ("ransomware at a plant", ("manufacturing",)),
    ("ransomware at a utility", ("energy.electric",)),
    ("regional health authority", ("healthcare",)),
    ("regional utility", ("energy.electric",)),
    ("regulated utilities", ("energy.electric",)),
    ("renewable generation", ("energy.electric",)),
    ("renewable generator", ("energy.electric",)),
    ("research and development firm", ("education",)),
    ("research centre", ("education",)),
    ("research council", ("education", "government",)),
    ("research institute", ("education",)),
    ("research institutes", ("education",)),
    ("research lab", ("education",)),
    ("research organisation", ("education",)),
    ("research universities", ("education",)),
    ("road transport", ("transportation",)),
    ("SCADA at a mine", ("mining",)),
    ("Schneider PLCs at a utility", ("energy.electric",)),
    ("shipping and logistics", ("transportation",)),
    ("shipping firm in Denmark", ("transportation",)),
    ("shipping industry", ("transportation",)),
    ("shipping line", ("transportation",)),
    ("shipping vessels", ("transportation",)),
    ("Siemens PLCs in a power station", ("energy.electric",)),
    ("smart factory", ("manufacturing",)),
    ("smart grid", ("energy.electric",)),
    ("solar generation farm", ("energy.electric",)),
    ("state health department", ("healthcare",)),
    ("steel plant", ("manufacturing",)),
    ("the construction sector", ("construction",)),
    ("the engineering sector", ("construction",)),
    ("the European grid", ("energy.electric",)),
    ("the generator's OT network", ("energy.electric",)),
    ("the grid", ("energy.electric",)),
    ("the health service", ("healthcare",)),
    ("the mine's OT network", ("mining",)),
    ("the plant's DCS", ("manufacturing",)),
    ("the power grid", ("energy.electric",)),
    ("the power sector in Europe", ("energy.electric",)),
    ("the shipping industry", ("transportation",)),
    ("the transmission operator's SCADA", ("energy.electric",)),
    ("the transport authority's network", ("transportation",)),
    ("the utilities industry", ("energy.electric",)),
    ("the utility's OT", ("energy.electric",)),
    ("thermal generation plant", ("energy.electric",)),
    ("transmission and distribution", ("energy.electric",)),
    ("transmission and distribution utility", ("energy.electric",)),
    ("transmission grid", ("energy.electric",)),
    ("transmission network", ("energy.electric",)),
    ("transmission substation", ("energy.electric",)),
    ("transmission system operator", ("energy.electric",)),
    ("transmission utility", ("energy.electric",)),
    ("transport and logistics", ("transportation",)),
    ("transport authority", ("transportation",)),
    ("transport companies", ("transportation",)),
    ("transport for London", ("transportation",)),
    ("Transport for NSW", ("transportation",)),
    ("Transport for Wales", ("transportation",)),
    ("transport operator", ("transportation",)),
    ("transport sector", ("transportation",)),
    ("transport sector in the UK", ("transportation",)),
    ("UK utilities", ("energy.electric",)),
    ("underground mine", ("mining",)),
    ("upstream and downstream operations", ("energy.oil_gas",)),
    ("upstream E&P company", ("energy.oil_gas",)),
    ("upstream oil and gas", ("energy.oil_gas",)),
    ("upstream sector", ("energy.oil_gas",)),
    ("urban transport network", ("transportation",)),
    ("utilities and energy", ("energy.electric",)),
    ("utilities and telecoms", ("communications", "energy.electric",)),
    ("utilities companies in Europe", ("energy.electric",)),
    ("utilities sector", ("energy.electric",)),
    ("utility control centre", ("energy.electric",)),
    ("utility in Texas", ("energy.electric",)),
    ("utility operators", ("energy.electric",)),
    ("utility OT network", ("energy.electric",)),
    ("utility SCADA", ("energy.electric",)),
    ("utility sector", ("energy.electric",)),
    ("utility smart meters", ("energy.electric",)),
    ("water distribution system", ("water",)),
    ("water treatment plant", ("water",)),
    ("water utilities", ("water",)),
    ("water utility", ("water",)),
    ("we are a utility", ("energy.electric",)),
    ("we work in utilities", ("energy.electric",)),
    ("wind and solar power", ("energy.electric",)),
    ("wind generation", ("energy.electric",)),
]

SENTENCE_SHAPED_SECTORS = [
    ("a generation company running Emerson Ovation", ("energy.electric",)),
    ("a generator company connected to the national grid", ("energy.electric",)),
    ("a power and water utility in the Gulf", ("energy.electric", "water",)),
    ("a power station with Siemens SPPA-T3000", ("energy.electric",)),
    ("a shipping operator with ECDIS on board", ("transportation",)),
    ("a small municipal water utility using Rockwell ControlLogix", ("water",)),
    ("a transport company with fleet telematics", ("transportation",)),
    ("a utilities provider with Siemens SICAM", ("energy.electric",)),
    ("a utility provider, what should we detect", ("energy.electric",)),
    ("a utility with Windows servers in the OT network", ("energy.electric",)),
    ("a utility's admin accounts were phished", ("energy.electric",)),
    ("an open-pit mine with autonomous haul trucks", ("mining",)),
    ("As a port operator, what should I detect on Cisco ASA?", ("transportation",)),
    ("as a utility what should I detect on Cisco ASA", ("energy.electric",)),
    ("construction and research", ("construction", "education",)),
    ("customers in power, water and shipping", ("energy.electric", "transportation", "water",)),
    ("customers in utilities and health", ("energy.electric", "healthcare",)),
    ("department of transport", ("transportation",)),
    ("department of transportation", ("transportation",)),
    ("distribution network operator running ABB RTUs", ("energy.electric",)),
    ("electric utility servers", ("energy.electric",)),
    ("embedded generator connected to the DNO", ("energy.electric",)),
    ("generator and transport", ("energy.electric", "transportation",)),
    ("generator company test lab", ("energy.electric",)),
    ("generator fleet data", ("energy.electric",)),
    ("generator operator test regime", ("energy.electric",)),
    ("health and research", ("education", "healthcare",)),
    ("health and transport clients", ("healthcare", "transportation",)),
    ("health and utilities", ("energy.electric", "healthcare",)),
    ("health, research, construction", ("construction", "education", "healthcare",)),
    ("health, transport and utilities", ("energy.electric", "healthcare", "transportation",)),
    ("independent generator data historian", ("energy.electric",)),
    ("oil and gas upstream and midstream pipelines", ("energy.oil_gas",)),
    ("our customers are in health and construction", ("construction", "healthcare",)),
    ("our MSSP clients are in health, transport and utilities", ("energy.electric", "healthcare", "transportation",)),
    ("power company running Schneider Electric SCADA", ("energy.electric",)),
    ("power generator with Windows HMIs", ("energy.electric",)),
    ("power plant DCS on Emerson Ovation", ("energy.electric",)),
    ("power retailer with a customer portal on Salesforce", ("energy.electric",)),
    ("power transmission substations running IEC 61850", ("energy.electric",)),
    ("power utility with Hitachi Energy RTUs", ("energy.electric",)),
    ("power, transport, health, research", ("education", "energy.electric", "healthcare", "transportation",)),
    ("public utility on Oracle Customer Care and Billing", ("energy.electric",)),
    ("regional power provider using OSIsoft PI", ("energy.electric",)),
    ("renewable generation fleet with Siemens Gamesa turbines", ("energy.electric",)),
    ("renewable generator key assets", ("energy.electric",)),
    ("research and development lab at a pharma company", ("education", "healthcare",)),
    ("research and health", ("education", "healthcare",)),
    ("shipping and transport", ("transportation",)),
    ("solar power operator with SMA inverters", ("energy.electric",)),
    ("the generation side of an electric utility", ("energy.electric",)),
    ("the generator's site network", ("energy.electric",)),
    ("the power sector, what should we detect", ("energy.electric",)),
    ("the utilities sector systems", ("energy.electric",)),
    ("the utility and transport sectors", ("energy.electric", "transportation",)),
    ("transport and shipping", ("transportation",)),
    ("transport and utilities", ("energy.electric", "transportation",)),
    ("transport sector, what should we detect", ("transportation",)),
    ("urban transport network running Siemens signalling", ("transportation",)),
    ("utilities control systems", ("energy.electric",)),
    ("utilities host community", ("energy.electric",)),
    ("utilities network operator", ("energy.electric",)),
    ("utilities platform provider", ("energy.electric",)),
    ("utilities sector network", ("energy.electric",)),
    ("utilities software vendor", ("energy.electric",)),
    ("utilities systems integrator", ("energy.electric",)),
    ("utilities, health and transport", ("energy.electric", "healthcare", "transportation",)),
    ("utility and health customers", ("energy.electric", "healthcare",)),
    ("utility billing software", ("energy.electric",)),
    ("utility company with Windows servers", ("energy.electric",)),
    ("utility customer accounts portal", ("energy.electric",)),
    ("utility maintenance crews use tablets", ("energy.electric",)),
    ("utility operator running Linux servers", ("energy.electric",)),
    ("utility OT environment, what should I worry about", ("energy.electric",)),
    ("utility OT servers running Windows", ("energy.electric",)),
    ("utility running Linux SCADA servers", ("energy.electric",)),
    ("water distribution network with Schneider PLCs", ("water",)),
    ("water utilities network", ("water",)),
    ("we are a shipping line running Navis N4", ("transportation",)),
    ("we are a utility, our Windows estate is 5000 hosts", ("energy.electric",)),
    ("we are in health", ("healthcare",)),
    ("we cover power, health and transport", ("energy.electric", "healthcare", "transportation",)),
    ("we operate power substations with SEL relays", ("energy.electric",)),
    ("we run a regional water utility with Siemens PLCs", ("water",)),
    ("we run the grid in our region", ("energy.electric",)),
    ("we serve utilities, healthcare and transport", ("energy.electric", "healthcare", "transportation",)),
    ("we work in health", ("healthcare",)),
    ("we work in transport", ("transportation",)),
    ("we're a power generation company running GE Mark VIe", ("energy.electric",)),
    ("we're in construction", ("construction",)),
    ("we're in research", ("education",)),
    ("we're in shipping", ("transportation",)),
    ("what should a utility worry about with Fortinet", ("energy.electric",)),
    ("wind power farm operator on Vestas SCADA", ("energy.electric",)),
]

KEPT_WRONG_SECTORS = [
    ("a generation plant", ("manufacturing",)),
    ("a power plant", ("manufacturing",)),
    ("a power plant operator", ("manufacturing",)),
    ("gas distribution", ("energy.electric",)),
    ("gas-fired generation", ("energy.oil_gas",)),
    ("nuclear plant", ("manufacturing",)),
    ("power plant", ("manufacturing",)),
    ("power plant DCS on Emerson Ovation", ("manufacturing",)),
    ("thermal generation plant", ("manufacturing",)),
    ("water distribution network with Schneider PLCs", ("energy.electric",)),
    ("water distribution system", ("energy.electric",)),
    ("water treatment plant", ("manufacturing",)),
    ("water utilities", ("energy.electric",)),
    ("water utilities network", ("energy.electric",)),
]


@pytest.mark.parametrize("question,sectors", CALLER_SHAPED_SECTORS)
def test_no_caller_shaped_noun_phrase_loses_the_sector_it_named_on_0_46_0(question, sectors):
    """The builder's 316 noun phrases, written for each gated word. Each names, on 0.46.0, the
    sectors pinned beside it, except where 0.46.0's sector is wrong by vocab.json's own
    definitions: those pin the right sector here and the wrong one in KEPT_WRONG_SECTORS."""
    resolved = Q.resolve(question, ALIASES)["sectors"]
    assert set(sectors) <= resolved, (question, sorted(set(sectors) - resolved))


@pytest.mark.parametrize("question,sectors", SENTENCE_SHAPED_SECTORS)
def test_no_sentence_shaped_sector_question_loses_the_sector_it_named_on_0_46_0(question, sectors):
    """From a second reviewer's sets, written blind of the gate's lists: lists of sectors
    ("health, transport and utilities"), "we're in X", sentences describing an estate ("utility
    running Linux SCADA servers") and the longer caller questions. The first two designs of the
    gate lost each shape; noun phrases alone could not show it."""
    resolved = Q.resolve(question, ALIASES)["sectors"]
    assert set(sectors) <= resolved, (question, sorted(set(sectors) - resolved))


@pytest.mark.parametrize("question,word", [
    # The verifier's measurement on 0.46.0, every one energy.electric, and the TODO's own example.
    ("Linux distribution", "distribution"), ("key distribution center", "distribution"),
    ("Power BI", "power"), ("token generation", "generation"), ("report generator", "generator"),
    ("data transmission", "transmission"), ("utility server", "utility"),
    ("log ingestion pipeline", "pipeline"),
    # The same shape for the other gated words.
    ("the certutil utility", "utility"), ("a command-line utility", "utility"),
    ("the netsh utility", "utility"), ("a system utility", "utility"),
    ("Windows system utilities", "utilities"), ("a static site generator", "generator"),
    ("a Python generator function", "generator"), ("phishing kit generator", "generator"),
    ("transport layer security", "transport"), ("Azure Service Bus transport", "transport"),
    ("log shipping agent", "shipping"), ("social engineering of the helpdesk", "engineering"),
    ("SQL query construction", "construction"), ("vulnerability research", "research"),
    # Any whitespace, a single unspaced hyphen or an underscore joins a compound (final review F6).
    ("Power\nBI dashboards", "power"), ("Power\u00a0BI dashboards", "power"),
    ("Power\tBI dashboards", "power"), ("utility\tserver compromise", "utility"),
    ("Linux\ndistribution packages", "distribution"), ("Power_BI", "power"),
    ("token_generation", "generation"), ("Power-BI", "power"),
    ("security research lab", "research"), ("health check endpoint", "health"),
    ("check system health", "health"), ("Azure Service Health alerts", "health"),
    ("service health dashboard", "health"),
    ("finance Power BI dashboard", "power"), ("distribution list abuse in Exchange", "distribution"),
    ("transmission error on the serial link", "transmission"), ("research tool for OSINT", "research"),
])
def test_a_sector_word_in_a_technical_compound_names_no_sector(question, word):
    resolved = Q.resolve(question, ALIASES)
    sector = ALIASES["sector_aliases"][word]
    assert sector not in resolved["sectors"], (question, resolved["sectors"])
    assert any(g.startswith("{} (sector {}".format(word, sector)) for g in resolved["gated"]), \
        resolved["gated"]


@pytest.mark.parametrize("question,sector", [
    # A window of one: an estate word two words off is no compound.
    ("utility running Linux SCADA servers", "energy.electric"),
    ("a utility with Windows servers in the OT network", "energy.electric"),
    # The side matters: system after health is a health system, before it is system health.
    ("a health system", "healthcare"),
    # An admit word within two words overrides a refusal.
    ("public utility server", "energy.electric"), ("utilities sector network", "energy.electric"),
    ("generator company test lab", "energy.electric"),
    # Bare, and in "we're in X".
    ("we are a utility", "energy.electric"), ("we're in construction", "construction"),
    # A comma is no compound, though normalise() drops it: a list of sectors stays a list.
    ("medical devices, engineering, software, solar energy", "construction"),
    # A spaced ASCII dash is a separator, as an em dash is (final review F5).
    ("We are a utility - servers run Windows 2019", "energy.electric"),
    ("We are a utility -- servers run Windows 2019", "energy.electric"),
    ("We're in research -- tools include Jupyter", "education"),
    ("We are in shipping - logs go to Splunk", "transportation"),
    ("We work in health - checks on our Citrix are overdue", "healthcare"),
    ("we are in transport - layer 2 switches are Cisco", "transportation"),
    # Function words and estate nouns are no compound halves (final review F1, F2, F4).
    ("Our research network runs on Cisco ASA, what to detect?", "education"),
    ("We do research on Linux HPC clusters, what to detect?", "education"),
    ("What should we detect in power on Palo Alto firewalls?", "energy.electric"),
    ("utilities accounts in Okta -- what to detect?", "energy.electric"),
    ("research data platform on AWS, threats?", "education"),
    ("We are one of the UK network utilities", "energy.electric"),
    ("patient health monitoring systems", "healthcare"),
    ("We specialise in construction of bridges and run Fortinet, threats?", "construction"),
])
def test_a_sector_word_outside_a_tight_compound_names_its_sector(question, sector):
    assert sector in Q.resolve(question, ALIASES)["sectors"], question


def test_a_refused_sector_word_is_free_text_and_no_refused_meaning():
    """It was refused as no name, so it is searched as a word and refuses no record. That has a
    cost: the word reaches prose as a free-text term, so a question it was the only sector of can
    turn from no answer into a mechanism answer of findings reached by words."""
    resolved = Q.resolve("Linux distribution", ALIASES)
    assert "distribution" in resolved["terms"], resolved["terms"]
    assert not resolved["refused_meanings"], resolved["refused_meanings"]


def test_a_sector_refusal_is_told_to_write_the_sector_out():
    """F22: the GATED line gave the product remedy for every refusal."""
    sector_only = Q.resolve("Linux distribution", ALIASES)["gated"]
    assert Q.gated_remedy(sector_only).startswith("Write the sector out"), Q.gated_remedy(sector_only)
    assert "Name the technology" not in Q.gated_remedy(sector_only)
    product_only = Q.resolve("which event IDs should I watch", ALIASES)["gated"]
    assert Q.gated_remedy(product_only) == "Name the technology if one of these is what you meant."
    both = set(sector_only) | set(product_only)
    assert "Name the technology" in Q.gated_remedy(both) and "Write the sector out" in Q.gated_remedy(both)
    gated = [l for l in run("Linux distribution").stdout.splitlines() if l.startswith("GATED:")]
    assert gated and "Write the sector out" in gated[0] and "Name the technology" not in gated[0], gated


@pytest.mark.parametrize("question,wrong", KEPT_WRONG_SECTORS)
def test_0_46_0s_wrong_sectors_are_kept_on_purpose_and_recorded_as_still_failing(question, wrong):
    """0.46.0's output, wrong by vocab.json's definitions and kept on purpose by this release: a
    utility plant also names manufacturing (OPEN, the private TODO's F27 entry), and a sector word
    beside another sector's noun names its own sector too (gas or water distribution and water
    utilities name electricity, gas-fired generation names oil and gas; OPEN beside it). The right
    sector is pinned in the sets above. When one is fixed, invert it here."""
    assert set(wrong) <= Q.resolve(question, ALIASES)["sectors"], (
        "{} no longer resolves {} -- invert this test".format(question, wrong))


@pytest.mark.parametrize("question,sector", [
    # Ungated by choice: most of this corpus's uses of `communications` name the sector, and
    # `water` and `gas` were not measured misfiring in a question.
    ("C2 communications", "communications"), ("high water mark", "water"),
    ("gas fees on ethereum", "energy.oil_gas"),
    # Returned to ungated (F21), so their technical phrases name a sector as on 0.46.0.
    ("upstream ISP outage", "energy.oil_gas"),
    ("upstream dependency compromise", "energy.oil_gas"), ("grid computing cluster", "energy.electric"),
    ("factory reset", "manufacturing"), ("mine the logs", "mining"),
    ("a crypto miner on the server", "mining"), ("the attacker plants a web shell", "manufacturing"),
    # A gated word outside a listed compound names its sector, technical or not.
    ("a utility to dump LSASS", "energy.electric"), ("utility host in the DMZ", "energy.electric"),
    ("UPS and generator alarms in the server room", "energy.electric"),
    ("open port for transmission", "energy.electric"),
    # Removed from the compound lists as function words or estate nouns (final review), so these
    # technical phrases name a sector as on 0.46.0.
    ("power state", "energy.electric"), ("health state", "healthcare"),
    ("public research", "education"), ("network health monitoring", "healthcare"),
    ("safe by construction", "construction"), ("a power user", "energy.electric"),
    ("power off the guest VMs", "energy.electric"), ("software distribution point", "energy.electric"),
    ("distribution group", "energy.electric"),
    # Separators, not joins: a slash, a full stop, an en dash or a spaced dash.
    ("Power/BI dashboards", "energy.electric"), ("Power.BI", "energy.electric"),
    ("Power - BI", "energy.electric"),
])
def test_known_false_sectors_are_recorded_as_still_failing(question, sector):
    """NOT fixed, and said so: each resolves the sector though it does not name one. If one stops,
    invert it here."""
    assert sector in Q.resolve(question, ALIASES)["sectors"], (
        "{} no longer resolves {} -- invert this test".format(question, sector))


# --- 0.47.0 final review: two more blind caller sets and their adversarial companions -----------
#
# Each names, on 0.46.0, the sectors pinned beside it, except where 0.46.0's sector is wrong by
# vocab.json (KEPT_WRONG_BLIND) or is "power" refused inside "Power BI", which K90 refuses.

BLIND_SENTENCE_SECTORS = [
    ("aerospace engineering contractor", ("construction", "defence",)),
    ("Autodesk and other engineering software at engineering firms", ("construction",)),
    ("battery power storage operator using Tesla Megapack", ("energy.electric",)),
    ("car factory OT with Fanuc robots, what to detect?", ("manufacturing",)),
    ("construction industry ransomware", ("construction",)),
    ("construction of new homes", ("construction",)),
    ("construction phase project servers on Procore, what to detect?", ("construction",)),
    ("construction sector VPN appliances, threats?", ("construction",)),
    ("container shipping operator with Citrix NetScaler.", ("transportation",)),
    ("diesel generation on remote islands", ("energy.electric",)),
    ("distribution groups of our field crews", ("energy.electric",)),
    ("distribution points on the low-voltage network", ("energy.electric",)),
    ("distribution utility", ("energy.electric",)),
    ("downstream pipeline integrity", ("energy.oil_gas",)),
    ("downstream refinery running Yokogawa DCS, what to worry about?", ("energy.oil_gas",)),
    ("electricity generator SCADA network on Windows 2012, what to worry about?", ("energy.electric",)),
    ("energy and utilities", ("energy.electric",)),
    ("engineering company", ("construction",)),
    ("engineering laptops run Windows 11 with Fortinet VPN, threats?", ("construction",)),
    ("engineering sector VPN appliances, threats?", ("construction",)),
    ("engineering software like Autodesk and Bentley runs on Windows, what to worry about?", ("construction",)),
    ("engineering teams at our contractor use Okta, what to watch?", ("construction",)),
    ("engineering work on bridges and tunnels", ("construction",)),
    ("every transport mode, from rail to road", ("transportation",)),
    ("generation company with gas turbines", ("energy.electric",)),
    ("generation of clean energy from offshore wind", ("energy.electric",)),
    ("generation of low-carbon electricity", ("energy.electric",)),
    ("generation SCADA with GE iFIX, what has hit it?", ("energy.electric",)),
    ("generation service operations on Siemens, what to worry about?", ("energy.electric",)),
    ("generation step-up transformers at our plants", ("energy.electric",)),
    ("Generator ICS with ABB controllers, what has hit them?", ("energy.electric",)),
    ("genetic health tests sold online", ("healthcare",)),
    ("government research agency running VMware vCenter.", ("education", "government",)),
    ("grid control centre running GE XA/21, threats?", ("energy.electric",)),
    ("grid operator", ("energy.electric",)),
    ("health alerts to GPs", ("healthcare",)),
    ("health API gateway for FHIR runs on Apigee, threats?", ("healthcare",)),
    ("health events like outbreaks", ("healthcare",)),
    ("health insurance company", ("financial", "healthcare",)),
    ("health reporting systems on Windows Server, threats?", ("healthcare",)),
    ("health reports for patients", ("healthcare",)),
    ("health service users on Okta, what to watch?", ("healthcare",)),
    ("health statistics office on Microsoft 365, what to watch?", ("healthcare",)),
    ("health system using Epic", ("healthcare",)),
    ("health, transport and utilities", ("energy.electric", "healthcare", "transportation",)),
    ("health-board network", ("healthcare",)),
    ("health. Check our VPN exposure", ("healthcare",)),
    ("independent power generator", ("energy.electric",)),
    ("infrastructure engineering for motorways", ("construction",)),
    ("iron ore miner Active Directory, what to worry about?", ("mining",)),
    ("load generation balance in the control room", ("energy.electric",)),
    ("mining company", ("mining",)),
    ("national health service", ("healthcare",)),
    ("network utilities such as gas and electricity distributors", ("energy.electric", "energy.oil_gas",)),
    ("nuclear power operator", ("energy.electric", "energy.nuclear",)),
    ("on-site generation at our campus uses Caterpillar controllers, threats?", ("energy.electric",)),
    ("Our app health service runs on Azure, threats?", ("healthcare",)),
    ("Our distribution servers for the DNO run Windows, threats?", ("energy.electric",)),
    ("Our engineering consultancy uses Citrix and Microsoft 365.", ("construction",)),
    ("Our engineering estate is Windows 10 with Citrix, threats?", ("construction",)),
    ("Our power management system from ABB runs on Windows, what to detect?", ("energy.electric",)),
    ("our research computing cluster runs Slurm", ("education",)),
    ("Our research information system is Elsevier Pure on Windows, threats?", ("education",)),
    ("Our research is hosted on AWS, what should we build?", ("education",)),
    ("Our research labs use Palo Alto, threats?", ("education",)),
    ("Our research network runs on Cisco ASA, what to detect?", ("education",)),
    ("our research projects on vaccines", ("education",)),
    ("Our research staff sign in with Okta, what to watch?", ("education",)),
    ("our research staff use Jupyter notebooks", ("education",)),
    ("Our utility servers run Windows Server 2019, what should we detect?", ("energy.electric",)),
    ("our utility's server estate", ("energy.electric",)),
    ("owned by construction group Bechtel", ("construction",)),
    ("patient health monitoring systems", ("healthcare",)),
    ("patient health status in the EHR", ("healthcare",)),
    ("pipeline construction projects in Alberta", ("construction",)),
    ("population health dashboards for commissioners", ("healthcare",)),
    ("port authority network uses Cisco ASA; what to worry about?", ("transportation",)),
    ("power distribution utility SCADA on ABB, what to detect?", ("energy.electric",)),
    ("power network running Cisco IOS XE edge routers, what to worry about?", ("energy.electric",)),
    ("Power on the island depends on one diesel plant", ("energy.electric",)),
    ("power platform for the plant runs on Siemens, threats?", ("energy.electric",)),
    ("Power sector OT security priorities", ("energy.electric",)),
    ("power station historian on OSIsoft PI, what has happened before?", ("energy.electric",)),
    ("power supply for the whole region comes from our hydro dams", ("energy.electric",)),
    ("power users across the grid company use Citrix, threats?", ("energy.electric",)),
    ("power utility power plant", ("energy.electric",)),
    ("Protect our research labs from APTs", ("education",)),
    ("public health agency using Microsoft Exchange.", ("healthcare",)),
    ("rail transport operator with Ivanti Connect Secure.", ("transportation",)),
    ("railway engineering works over the weekend", ("construction",)),
    ("regulated transmission rates and tariffs", ("energy.electric",)),
    ("remote health monitoring devices running Android, what to detect?", ("healthcare",)),
    ("remote health monitoring wearables for patients", ("healthcare",)),
    ("research data management platform on NetApp, what to worry about?", ("education",)),
    ("research information systems at universities", ("education",)),
    ("Research is our core business", ("education",)),
    ("research projects hosted on Azure, what to detect?", ("education",)),
    ("research teams at universities", ("education",)),
    ("research teams use Jupyter on AWS, what should we worry about?", ("education",)),
    ("research-intensive university", ("education",)),
    ("shipping", ("transportation",)),
    ("shipping agents and freight forwarders", ("transportation",)),
    ("shipping agents in our port use Citrix, threats?", ("transportation",)),
    ("shipping container terminal on Navis N4, threats?", ("transportation",)),
    ("shipping containers carrying refrigerated cargo", ("transportation",)),
    ("shipping status updates for our cargo", ("transportation",)),
    ("standby generators at our substations", ("energy.electric",)),
    ("The construction firm's VPN is SonicWall.", ("construction",)),
    ("the construction phase of a new motorway", ("construction",)),
    ("The plant's historian is OSIsoft PI.", ("manufacturing",)),
    ("The shipping company's servers run VMware ESXi.", ("transportation",)),
    ("The transport authority's VPN is Pulse Secure.", ("transportation",)),
    ("the utility managers at our company", ("energy.electric",)),
    ("theft of engineering documentation from our design office", ("construction",)),
    ("theft of research data from universities", ("education",)),
    ("This research hospital runs Epic and Citrix, threats?", ("education", "healthcare",)),
    ("Threats to generator step-up transformers", ("energy.electric",)),
    ("Transmission network substations with SEL relays, what to worry about?", ("energy.electric",)),
    ("transmission of bulk energy across states", ("energy.electric",)),
    ("transmission sites behind a Fortinet VPN, what to detect?", ("energy.electric",)),
    ("transmission utility", ("energy.electric",)),
    ("transport agents and freight forwarders", ("transportation",)),
    ("transport agents use Microsoft 365, what to detect?", ("transportation",)),
    ("transport authority ticketing servers on Windows, what to worry about?", ("transportation",)),
    ("transport ministry", ("transportation",)),
    ("transport security agency running Fortinet, threats?", ("transportation",)),
    ("transport security for airports and ports", ("transportation",)),
    ("transport security regulation for rail operators", ("transportation",)),
    ("transport, layer 2 switches from Cisco", ("transportation",)),
    ("Utilities company running Ivanti EPMM -- what is the history?", ("energy.electric",)),
    ("utilities servers on VMware ESXi, what to worry about?", ("energy.electric",)),
    ("utilities systems on Windows 2016, what to worry about?", ("energy.electric",)),
    ("utility accounts for field crews are in Azure AD, threats?", ("energy.electric",)),
    ("utility accounts for our customers were breached", ("energy.electric",)),
    ("utility apps for customer billing on iOS and Android, threats?", ("energy.electric",)),
    ("utility billing systems on SAP, what should we detect?", ("energy.electric",)),
    ("utility programs for demand response", ("energy.electric",)),
    ("utility SCADA systems", ("energy.electric",)),
    ("water distribution systems with Rockwell controllers, what to worry about?", ("water",)),
    ("We are a network utilities business running Fortinet, threats?", ("energy.electric",)),
    ("We are a power company running Active Directory and Palo Alto firewalls, what should we worry about?", ("energy.electric",)),
    ("We are a power company running Siemens SICAM RTUs, what should we worry about?", ("energy.electric",)),
    ("we are a POWER utility", ("energy.electric",)),
    ("we are a research organisation", ("education",)),
    ("We are a shipping agent in Rotterdam", ("transportation",)),
    ("We are a shipping agent using Microsoft 365, what to detect?", ("transportation",)),
    ("We are a utility\n- servers run Windows 2019", ("energy.electric",)),
    ("We are a utility -  - servers run Windows 2019", ("energy.electric",)),
    ("We are a utility - servers run Windows 2019", ("energy.electric",)),
    ("We are a utility -- servers run Windows 2019", ("energy.electric",)),
    ("We are a utility -servers run Windows 2019", ("energy.electric",)),
    ("We are a utility and use Cisco ASA", ("energy.electric",)),
    ("We are a utility \u2014 servers run Windows 2019", ("energy.electric",)),
    ("We are a utility, servers run Windows 2019", ("energy.electric",)),
    ("We are a utility- servers run Windows 2019", ("energy.electric",)),
    ("We are a utility.  Servers run Windows 2019", ("energy.electric",)),
    ("We are a utility: servers run Windows 2019", ("energy.electric",)),
    ("We are a utility; servers run Windows 2019", ("energy.electric",)),
    ("We are a water utility using Rockwell PLCs, threats?", ("water",)),
    ("We are an engineering firm in power -- users are on Okta", ("construction", "energy.electric",)),
    ("We are building new generation projects in Texas", ("energy.electric",)),
    ("We are in construction -- management uses SAP", ("construction",)),
    ("We are in shipping - logs go to Splunk", ("transportation",)),
    ("We are in transport", ("transportation",)),
    ("we are in transport - layer 2 switches are Cisco", ("transportation",)),
    ("We are one of the UK network utilities", ("energy.electric",)),
    ("We conduct research on vaccines", ("education",)),
    ("We do research on Linux HPC clusters, what to detect?", ("education",)),
    ("We keep the power on for two million homes", ("energy.electric",)),
    ("We operate a copper mine with Rockwell PLCs; what to worry about?", ("mining",)),
    ("We provide core utilities such as water and power", ("energy.electric", "water",)),
    ("we run a generation service for the national market", ("energy.electric",)),
    ("We sell power on the wholesale market", ("energy.electric",)),
    ("We specialise in construction of bridges and run Fortinet, threats?", ("construction",)),
    ("We specialise in the construction of hospitals", ("construction", "healthcare",)),
    ("We track shipping containers with IoT sensors", ("transportation",)),
    ("We use utility SCADA from Schneider, what to worry about?", ("energy.electric",)),
    ("We work in health - checks on our Citrix are overdue", ("healthcare",)),
    ("We're a research institute running Citrix NetScaler.", ("education",)),
    ("We're a shipping firm", ("transportation",)),
    ("We're a utility running Power BI", ("energy.electric",)),
    ("We're an upstream oil and gas company with Emerson DeltaV; threats?", ("energy.oil_gas",)),
    ("We're in electricity generation with Siemens S7 controllers.", ("energy.electric",)),
    ("We're in research -- tools include Jupyter", ("education",)),
    ("What has hit Citrix NetScaler at a utility?", ("energy.electric",)),
    ("What should a utility worry about", ("energy.electric",)),
    ("What should we detect in power on Palo Alto firewalls?", ("energy.electric",)),
    ("What should we worry about with Citrix in health settings?", ("healthcare",)),
    ("What threats hit Fortinet in research?", ("education",)),
]

KEPT_WRONG_BLIND = [
    ("generation company with gas turbines", ("energy.oil_gas",)),
    ("generation step-up transformers at our plants", ("manufacturing",)),
    ("Power on the island depends on one diesel plant", ("manufacturing",)),
    ("power utility power plant", ("manufacturing",)),
    ("water distribution systems with Rockwell controllers, what to worry about?", ("energy.electric",)),
]


@pytest.mark.parametrize("question,sectors", BLIND_SENTENCE_SECTORS)
def test_no_blind_caller_sentence_loses_the_sector_it_named_on_0_46_0(question, sectors):
    resolved = Q.resolve(question, ALIASES)["sectors"]
    assert set(sectors) <= resolved, (question, sorted(set(sectors) - resolved))


@pytest.mark.parametrize("question,wrong", KEPT_WRONG_BLIND)
def test_0_46_0s_wrong_sectors_on_the_blind_sets_are_kept_on_purpose(question, wrong):
    """As KEPT_WRONG_SECTORS: a power plant also naming manufacturing, water distribution naming
    electricity, gas turbines naming oil and gas. Invert when fixed."""
    assert set(wrong) <= Q.resolve(question, ALIASES)["sectors"], question


@pytest.mark.parametrize("question", ["pipeline operator historian on OSIsoft PI",
                                      "Pipeline company Active Directory", "pipeline sector VPN appliances"])
def test_a_bare_pipeline_is_the_ci_cd_class_and_names_no_sector(question):
    """F3 (final review), predating 0.47.0: `pipeline` is a class alias for app.cicd, resolved and
    consumed before sectors, so its sector gate acts only where the class gate refuses the word
    (beside log, ingestion and similar). An OPEN item; when the class gate is changed, invert."""
    resolved = Q.resolve(question, ALIASES)
    assert "app.cicd" in resolved["classes"] and "energy.oil_gas" not in resolved["sectors"], question


@pytest.mark.parametrize("question", [
    "port scan from the internet", "C2 communications over port 443", "terminal server port 3389",
    "port 7547 TR-069", "SIP on port 5060", "open port on the SBC", "port forwarding on the CPE",
])
def test_a_network_port_names_no_transportation_sector(question):
    """Recorded as still failing until 0.49.0, which gated "port" as a compound: a number after it
    or a network word beside it makes it a port, and a port of call is still a place."""
    assert "transportation" not in Q.resolve(question, ALIASES)["sectors"], question
