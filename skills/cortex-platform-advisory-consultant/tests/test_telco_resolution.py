# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Carrier equipment resolves by name (0.49.0).

The owner handed over 39 carrier product lines under 13 vendor names, as a caller would write them.
Before 0.49.0 only one of them, Huawei NetEngine, resolved a product by name. 21 resolved no
class at all, and three resolved the wrong one:
- "AD-WAN" read as Active Directory;
- "AAA Server" was read as a directory service only, although Alepo's is a subscriber AAA;
- "Photonic Service Switch" read as a switch.

Each question below is the owner's line verbatim, the vendor and the product line joined.
It must resolve the vendor, the product, and a first class the owner ruled on 2026-11-27:
- carrier voice is telecom.voice;
- carrier billing and BSS is telecom.bss;
- optical transport keeps the network.wan_edge precedent;
- packet transport and OLTs keep network.router;
- an ACS is app.rmm;
- a carrier AAA is telecom.subscriber with identity.directory.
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

#: (question, vendor, a product it must resolve, classes it must include, classes it must not)
LINES = [
    ("Ribbon Communications Core Session Border Controllers (SBC 5400, SBC 7000 & SBC SWe)",
     "Ribbon Communications", "SBC Core", {"telecom.voice"}, set()),
    ("Ribbon Communications C20 Call Session Controller (Virtual C20)",
     "Ribbon Communications", "C20 Call Session Controller", {"telecom.voice"}, set()),
    ("Ribbon Communications PSX Centralized Policy & Routing Server",
     "Ribbon Communications", "PSX Policy and Routing Server", {"telecom.voice"}, {"network.router"}),
    ("Huawei 5G RAN (BladeAAU & LampSite)", "Huawei", "Huawei 5G RAN", {"telecom.ran"}, set()),
    ("Huawei SmartAX MA5800", "Huawei", "SmartAX MA5800", {"network.router"}, set()),
    ("Huawei NetEngine 8000 & OptiXtrans Series", "Huawei", "OptiXtrans",
     {"network.router", "network.wan_edge"}, set()),
    ("Nokia AirScale Radio Access", "Nokia", "Single RAN", {"telecom.ran"}, set()),
    ("Nokia 7750 Service Router (SR)", "Nokia", "SR OS", {"network.router"}, set()),
    ("Nokia 1830 Photonic Service Switch (PSS) & Lightspan", "Nokia", "1830 PSS",
     {"network.wan_edge", "network.router"}, {"network.switch"}),
    ("UTStarcom SkyFlux Converged Packet Transport (SPN & UAR Series)", "UTStarcom", "SkyFlux",
     {"network.router"}, set()),
    ("UTStarcom NetRing NG-PTN", "UTStarcom", "NetRing NG-PTN", {"network.router"}, set()),
    ("UTStarcom SyncRing & SOO Station", "UTStarcom", "SOO Station", {"app.rmm", "network.router"}, set()),
    ("Tejas Networks TJ1400 Ultra-Converged Broadband", "Tejas Networks", "TJ1400", {"network.router"}, set()),
    ("Tejas Networks TJ1600 DWDM / OTN Platform", "Tejas Networks", "TJ1600", {"network.wan_edge"}, set()),
    ("Tejas Networks WavePlexus 4G/5G RAN (Massive MIMO Radios & Baseband)", "Tejas Networks",
     "WavePlexus RAN", {"telecom.ran"}, set()),
    ("Dialogic (Enghouse Networks) PowerMedia XMS (Extended Media Server)", "Dialogic", "PowerMedia XMS",
     {"telecom.voice"}, set()),
    ("Dialogic (Enghouse Networks) BorderNet SBC & Diameter Signaling", "Dialogic", "BorderNet SBC",
     {"telecom.voice", "telecom.signalling"}, set()),
    ("Dialogic (Enghouse Networks) ControlSwitch System & I-Gate 4000 Media Gateways", "Dialogic",
     "ControlSwitch", {"telecom.voice"}, set()),
    ("Friendly Technologies Friendly Unified Device Management (UDM)", "Friendly Technologies",
     "Friendly UDM", {"app.rmm"}, {"telecom.subscriber"}),
    ("Friendly Technologies Friendly One-IoT Device Management", "Friendly Technologies",
     "One-IoT Device Management", {"app.rmm"}, set()),
    ("Friendly Technologies Friendly Wi-Fi Management+", "Friendly Technologies", "Wi-Fi Management+",
     {"app.rmm"}, set()),
    ("ECI Telecom (Ribbon) Apollo Optical Networking (9400 / 9600 Series)", "ECI Telecom", "Apollo",
     {"network.wan_edge"}, set()),
    ("ECI Telecom (Ribbon) NPT (Network Packet Transport)", "ECI Telecom", "NPT", {"network.router"}, set()),
    ("ECI Telecom (Ribbon) Muse Multilayer Automation Platform", "ECI Telecom", "Muse", {"app.rmm"}, set()),
    ("AudioCodes Mediant Session Border Controllers (Hardware & Cloud VE)", "AudioCodes", "Mediant SBC",
     {"telecom.voice"}, set()),
    ("AudioCodes AudioCodes Live Platform", "AudioCodes", "Live Platform", {"app.msp"}, set()),
    ("AudioCodes Mediant & MediaPack Media Gateways", "AudioCodes", "Mediant and MediaPack media gateways",
     {"telecom.voice"}, set()),
    ("H3C CR19000 Core Router Series", "H3C", "CR19000", {"network.router"}, set()),
    ("H3C CR16000 Cloud Service Router Series", "H3C", "CR16000", {"network.router"}, set()),
    ("H3C S12500R Switch Router & AD-WAN", "H3C", "AD-WAN", {"network.wan_edge", "network.switch"},
     {"identity.directory"}),
    ("Alepo AAA Server", "Alepo", "AAA Server", {"telecom.subscriber", "identity.directory"}, set()),
    ("Alepo Converged Policy Control (PCRF / 5G PCF)", "Alepo", "Converged Policy Control",
     {"telecom.core"}, set()),
    ("Alepo Digital BSS", "Alepo", "Digital BSS", {"telecom.bss"}, set()),
    ("Comviva mobiquity Pay", "Comviva", "mobiquity Pay", {"app.middleware"}, set()),
    ("Comviva MobiLytix (Marketing Studio & Rewards)", "Comviva", "MobiLytix", {"telecom.bss"}, set()),
    ("Comviva BlueMarble BSS & UNO Messaging", "Comviva", "BlueMarble BSS", {"telecom.bss", "telecom.core"}, set()),
    ("ZTE ZXA10 C600", "ZTE", "ZXA10 OLT", {"network.router"}, set()),
    ("ZTE UniSite+ 5G RAN & QCell", "ZTE", "UniSite and QCell 5G RAN", {"telecom.ran"}, set()),
    ("ZTE ZXR10 M6000-S & ZXONE 9700", "ZTE", "ZXR10 M6000", {"network.router", "network.wan_edge"}, set()),
]


def test_the_list_is_the_owners_thirty_nine_lines():
    assert len(LINES) == 39


@pytest.mark.parametrize("question,vendor,product,must,must_not", LINES, ids=[l[0][:48] for l in LINES])
def test_each_carrier_line_resolves_by_name(question, vendor, product, must, must_not):
    r = Q.resolve(question, ALIASES)
    assert vendor in r["vendors"], (question, r["vendors"])
    assert product in r["products"], (question, r["products"])
    assert must <= r["classes"], (question, r["classes"])
    assert not (must_not & r["classes"]), (question, r["classes"])


@pytest.mark.parametrize("question", ["we run a PSX at home", "a PSX controller for games"])
def test_psx_alone_is_not_ribbons(question):
    assert not Q.resolve(question, ALIASES)["products"]


@pytest.mark.parametrize("question,cls", [
    ("5G UDM and AUSF", "telecom.subscriber"),
    ("UDM subscriber data in the 5G core", "telecom.subscriber"),
])
def test_bare_udm_is_still_the_subscriber_database(question, cls):
    assert cls in Q.resolve(question, ALIASES)["classes"]


def test_ad_wan_is_not_active_directory_but_ad_still_is():
    assert "identity.directory" not in Q.resolve("H3C AD-WAN controller", ALIASES)["classes"]
    assert "identity.directory" in Q.resolve("AD domain controllers", ALIASES)["classes"]


def test_a_routing_policy_still_reads_as_a_router():
    assert "network.router" in Q.resolve("BGP routing policy on our edge routers", ALIASES)["classes"]


def consult(question):
    return subprocess.run([sys.executable, "-B", os.path.join(ROOT, "scripts", "consult.py"),
                           "--limit", "8", "--today", "2026-11-27", question],
                          capture_output=True, text=True, cwd=ROOT,
                          env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1")).stdout


def shown(out):
    """The records an answer shows, each once, in the order it first shows them."""
    ids = [x.split(": ", 1)[1] for x in out.splitlines() if x.startswith("RECORD_ID: ")]
    return list(dict.fromkeys(ids))


# --- 0.49.0's own review: each carrier word that first resolved with an IT sense now refuses it.
# Every question below is one a reviewer ran against the release as first built and found
# resolving a carrier vendor, product or class it does not mean.
@pytest.mark.parametrize("question", [
    "malicious Office ribbon customisation", "our live platform was breached", "CVE-2024-7750",
    "disable SIP on macOS", "GrimResource malicious MSC files", "IMS Connect on z/OS",
    "IMs between staff", "ELF .bss section", "BSS colouring on 802.11ax",
    "malicious PCF controls in Power Apps", "AWS Storage Gateway SGW",
    "we switch on CDR for inbound attachments", "map our STP topology and root bridges",
    "Skinny SCCP phones", "SBCs running Raspbian in our IoT lab", "Genetec Media Gateway",
    "WPAD proxy auto-configuration server spoofing", "policy routing server for our SD-WAN",
    "OCPP EV charger charging function", "AD WAN link replication between domain controllers",
    "hospital billing system", "Cisco ACS TACACS server", "CPE strings from the NVD",
    "SPN scanning for Kerberoastable accounts", "asterisk in an IAM policy", "EPC RFID tags",
    "Apollo GraphQL router exposed", "Alibaba Cloud ECI elastic container instance",
    "Hanwha Qcells solar", "UniSite",
])
def test_an_it_sense_of_a_carrier_word_resolves_no_carrier_answer(question):
    r = Q.resolve(question, ALIASES)
    carrier_vendors = {"Ribbon Communications", "ECI Telecom", "AudioCodes", "Nokia", "ZTE", "H3C",
                       "Dialogic", "Friendly Technologies", "Alepo", "Comviva", "Tejas Networks",
                       "UTStarcom"}
    assert not (r["vendors"] & carrier_vendors), (question, r["vendors"])
    assert not any(c.startswith("telecom.") for c in r["classes"]), (question, r["classes"])
    assert "app.rmm" not in r["classes"] or "proxy" not in question.lower(), (question, r["classes"])


@pytest.mark.parametrize("question,cls", [
    ("SIP trunk toll fraud", "telecom.voice"), ("SIP flood against our VoIP platform", "telecom.voice"),
    ("MSC server in the mobile core", "telecom.core"), ("our IMS core", "telecom.voice"),
    ("5G PCF and AMF", "telecom.core"), ("MME SGW PGW", "telecom.core"),
    ("stealing CDRs from the softswitch", "telecom.bss"), ("CDR theft", "telecom.bss"),
    ("SS7 STP filtering", "telecom.signalling"), ("our SBCs", "telecom.voice"),
    ("TR-069 auto configuration server", "app.rmm"), ("5G charging function", "telecom.bss"),
    ("telecom billing system breach", "telecom.bss"), ("Friendly Technologies ACS", "app.rmm"),
    ("CPE fleet bricked", "network.router"), ("sim swap fraud", "telecom.subscriber"),
    ("IRSF", "telecom.voice"), ("route leak", "network.router"),
    ("SPN slicing packet network", "network.router"), ("MNO", "telecom.signalling"),
    ("SS7 firewall", "telecom.signalling"), ("carrier AAA", "telecom.subscriber"),
    ("home subscriber server", "telecom.subscriber"), ("EPC core", "telecom.core"),
    ("telephone exchange", "telecom.voice"), ("Asterisk PBX", "app.collaboration"),
])
def test_the_carrier_sense_still_resolves(question, cls):
    assert cls in Q.resolve(question, ALIASES)["classes"], question


@pytest.mark.parametrize("question,absent", [
    ("SS7 firewall", "network.firewall"), ("security edge protection proxy", "network.proxy"),
    ("port 7547 TR-069", None), ("optical transport", None),
])
def test_a_carrier_phrase_claims_the_words_another_meaning_would_take(question, absent):
    r = Q.resolve(question, ALIASES)
    if absent:
        assert absent not in r["classes"], (question, r["classes"])
    else:
        assert "transportation" not in r["sectors"], (question, r["sectors"])


def test_a_port_is_still_a_place_where_no_number_follows():
    for question in ("port of Rotterdam", "maritime port ransomware", "port authority"):
        assert "transportation" in Q.resolve(question, ALIASES)["sectors"], question


@pytest.mark.parametrize("question,record", [
    ("SMSC", "obs-generic-sms-capture-implant-on-operator-smsc"),
    ("our softswitch", "obs-linknat-vos-softswitch-cdr-theft-malware"),
    ("lawful intercept system", "obs-generic-lawful-intercept-capability-abused"),
    ("TR-069 ACS", "obs-generic-isp-cpe-fleet-bricked-by-destructive-firmware"),
    ("session border controller", "obs-ribbon-edgemarc-sbc-botnet-exploitation"),
    ("SIM swap", "obs-generic-carrier-internal-tool-abuse-for-sim-swap"),
    ("BGP hijack", "obs-generic-bgp-hijack-to-impersonate-a-service"),
    ("port 7547 TR-069 exploitation", "obs-generic-cpe-management-protocol-mass-exploitation"),
])
def test_the_element_a_class_word_names_leads_its_class(question, record):
    """The phrase a class alias consumed refines the order within its class (0.49.0). Before,
    "SMSC" set telecom.core and ranked the SMSC implant 26th, below every other core record."""
    assert record in shown(consult(question))[:3], (question, shown(consult(question)))


def test_a_vendor_no_observation_names_answers_at_its_lines_classes():
    out = consult("UTStarcom")
    line = [x for x in out.splitlines() if x.startswith("CLASSES_FROM_VENDOR:")]
    assert line and line[0].startswith("CLASSES_FROM_VENDOR: network.router - derived from the "
                                       "product lines"), line
    assert shown(out), out[:600]


def test_carrier_equipment_implies_the_carrier_sector_and_an_enterprise_vendor_does_not():
    assert "communications" in Q.resolve("Huawei SmartAX MA5800", ALIASES)["sectors"]
    assert "communications" in Q.resolve("Alepo AAA Server", ALIASES)["sectors"]
    assert not Q.resolve("Huawei", ALIASES)["sectors"]
    assert not Q.resolve("AudioCodes Mediant SBC", ALIASES)["sectors"]


def _run(question, *extra):
    result = subprocess.run([sys.executable, "-B", os.path.join(ROOT, "scripts", "consult.py"),
                             "--limit", "8", "--today", "2026-11-27", question, *extra],
                            capture_output=True, text=True, cwd=ROOT,
                            env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
    return result.returncode, result.stdout


def _line(out, key):
    return next((x for x in out.splitlines() if x.startswith(key + ":")), "")


# --- 0.49.0's final code review: each engine change held to what it says it does --------------

@pytest.mark.parametrize("question", ["iPhone phishing", "iOS ransomware"])
def test_a_handset_question_keeps_the_answer_its_tags_give(question):
    """The handset guard holds back observations reached only in loose prose. A tag is a curated
    word, so these keep the mechanism answer 0.48.1 gave them."""
    code, out = _run(question)
    assert code == 0 and _line(out, "RESOLUTION").startswith("RESOLUTION: mechanism"), out[:400]


def test_a_handset_question_reached_only_in_loose_prose_is_refused_and_says_what_it_held():
    code, out = _run("iOS banking apps")
    resolution = _line(out, "RESOLUTION")
    assert code == 1 and "out of scope as a handset" in resolution, resolution
    assert "held back with the question" in resolution, resolution
    assert "no observation's tags or prose carried" not in resolution, resolution


def test_a_refused_class_word_does_not_reach_a_telecom_record_through_its_tags():
    code, out = _run("IBM IMS mainframe")
    assert not shown(out), shown(out)


def test_a_plural_class_word_restates_its_class_and_refines_nothing():
    _, one = _run("Palo Alto firewall", "--no-locus-spread")
    _, many = _run("Palo Alto firewalls", "--no-locus-spread")
    assert shown(one) == shown(many)
    assert "refined_by=firewalls" not in many


@pytest.mark.parametrize("question", ["ZTE", "Ericsson"])
def test_a_vendor_a_record_names_derives_no_classes_from_its_lines(question):
    """Named inside a generic record's products, so the corpus does hold something under it."""
    _, out = _run(question)
    assert "derived from the product lines" not in out, _line(out, "CLASSES_FROM_VENDOR")


@pytest.mark.parametrize("question", ["GE Mark VIe", "Thales"])
def test_one_line_or_no_reach_derives_nothing(question):
    code, out = _run(question)
    assert code == 1 and "derived from the product lines" not in out, out[:400]


def test_a_family_parent_answers_at_its_members_lines():
    _, out = _run("Enghouse Networks")
    assert _line(out, "CLASSES_FROM_VENDOR").startswith(
        "CLASSES_FROM_VENDOR: telecom.voice - derived from the product lines"), out[:400]


def test_every_line_citing_line_derived_classes_says_where_they_came_from():
    _, out = _run("UTStarcom")
    assert "the vendor's own records" not in out, [
        x for x in out.splitlines() if "the vendor's own records" in x][:3]
    assert "which the alias table gives the vendor's product lines" in out


@pytest.mark.parametrize("question", ["port:5060 SIP", "port=443 open", "port #22 exposed"])
def test_a_port_written_with_punctuation_names_no_sector(question):
    assert "transportation" not in Q.resolve(question, ALIASES)["sectors"], question


def test_the_validator_refuses_an_after_number_outside_the_compound_mode():
    import validate as V
    table = json.loads(json.dumps(RAW))
    table["ambiguous_sector_aliases"]["port"]["after_number"] = "yes"
    problems = []
    V.check_aliases(table, {}, problems)
    assert any("after_number" in p.message for p in problems), [p.message for p in problems]


# --- 0.50.0: the nine aliases the second telecommunications round added -----------------------
#
# Each question was tried against the table before the aliases landed, and resolves now as it
# did then; the gated ones are the senses each gate exists for.

#: (question, classes it must resolve, products it must resolve, the RESOLVED_BY lines)
ROUND2_ADMITTED = [
    ("Our RIPE NCC Access account", {"cloud.saas", "network.router"}, {"RIPE NCC Access"},
     {"ripe ncc access -> product RIPE NCC Access (names no vendor)"}),
    ("account takeover at our regional internet registry", {"cloud.saas", "network.router"},
     set(), {"regional internet registry -> class network.router, cloud.saas"}),
    ("someone changed our route origin authorisations", {"network.router"},
     {"RPKI route origin authorisations"},
     {"route origin authorisation -> product RPKI route origin authorisations (names no vendor)"}),
    ("route origin authorization changes", {"network.router"},
     {"RPKI route origin authorisations"},
     {"route origin authorization -> product RPKI route origin authorisations (names no vendor)"}),
    ("carpet bombing DDoS against our prefixes", {"network.router"},
     {"operator peering and transit edge routers"},
     {"carpet bombing -> product operator peering and transit edge routers (names no vendor)"}),
    ("DVRs and cameras on subscriber lines", {"facility.surveillance"}, set(),
     {"cameras -> class facility.surveillance", "dvr -> class facility.surveillance"}),
    ("digital video recorders and IP cameras", {"facility.surveillance"}, set(),
     {"digital video recorder -> class facility.surveillance",
      "ip camera -> class facility.surveillance"}),
    ("network video recorder", {"facility.surveillance"}, set(),
     {"network video recorder -> class facility.surveillance"}),
    ("SMS blaster in a car", {"telecom.ran"}, set(), {"sms blaster -> class telecom.ran"}),
]


@pytest.mark.parametrize("question,classes,products,resolved_by", ROUND2_ADMITTED)
def test_a_round2_alias_resolves_what_it_names(question, classes, products, resolved_by):
    resolved = Q.resolve(question, ALIASES)
    assert set(resolved["classes"]) == classes, (question, resolved["classes"])
    assert set(resolved["products"]) == products, (question, resolved["products"])
    assert set(resolved["resolved_by"]) == resolved_by, (question, resolved["resolved_by"])
    assert not resolved["gated"], (question, resolved["gated"])


#: (question, the alias its gate refuses, the GATED line's reason)
ROUND2_GATED = [
    ("cable DVR service for subscribers", "dvr",
     "class facility.surveillance: none of the words that make it this class sits within two "
     "words of it"),
    ("our digital video recorder service for pay TV", "digital video recorder",
     "class facility.surveillance: none of the words that make it this class sits within two "
     "words of it"),
    ("SMS blaster marketing software", "sms blaster",
     "class telecom.ran: beside 'marketing', where it means something else"),
]


@pytest.mark.parametrize("question,alias,reason", ROUND2_GATED)
def test_a_round2_gate_resolves_nothing_and_names_itself(question, alias, reason):
    """A pay-TV recorder is a subscriber set-top or a network recording service, not a
    surveillance recorder, and bulk SMS marketing software is sold as an SMS blaster."""
    resolved = Q.resolve(question, ALIASES)
    assert not resolved["classes"] and not resolved["products"], (question, resolved["classes"])
    assert "{} ({})".format(alias, reason) in resolved["gated"], (question, resolved["gated"])


@pytest.mark.parametrize("word", ["marketing", "promotional", "software", "SaaS", "CRM"])
def test_sms_blaster_is_refused_beside_each_word_the_changelog_names(word):
    """The 0.50.0 entry says the alias is refused beside marketing, promotional, software,
    SaaS or CRM. SaaS is a class alias of its own, so that question still reaches cloud.saas;
    what the gate holds is that none reaches the radio access class."""
    resolved = Q.resolve("SMS blaster {}".format(word), ALIASES)
    assert "telecom.ran" not in resolved["classes"], (word, resolved["classes"])
    assert ("sms blaster (class telecom.ran: beside '{}', where it means something else)"
            .format(word.lower())) in resolved["gated"], (word, resolved["gated"])


@pytest.mark.parametrize("question,alias", [
    ("CCTV DVR", "dvr"), ("surveillance DVR", "dvr"), ("DVR camera", "dvr"),
    ("NVR and DVR", "dvr"), ("IP camera DVR", "dvr"),
    ("digital video recorder CCTV", "digital video recorder")])
def test_a_dvr_beside_a_surveillance_word_is_a_surveillance_recorder(question, alias):
    """The other side of the gate: within two words of a camera or surveillance word, the
    recorder is the surveillance class, as the 0.50.0 entry says. The recorder's own alias must
    resolve it: every neighbour here but "surveillance" resolves the class by itself, so the
    class alone held nothing, and five of six passed with the DVR aliases deleted."""
    resolved = Q.resolve(question, ALIASES)
    assert "facility.surveillance" in resolved["classes"], question
    assert "{} -> class facility.surveillance".format(alias) in resolved["resolved_by"], \
        (question, resolved["resolved_by"])
    assert not any(g.startswith(("dvr ", "digital video recorder ")) for g in resolved["gated"])


@pytest.mark.parametrize("question", ["DVR", "cable DVR", "set-top box DVR",
                                      "cloud DVR for IPTV subscribers", "digital video recorder"])
def test_a_dvr_with_no_surveillance_word_resolves_no_class(question):
    resolved = Q.resolve(question, ALIASES)
    assert "facility.surveillance" not in resolved["classes"], question
    assert any(g.startswith(("dvr (", "digital video recorder (")) for g in resolved["gated"]), \
        resolved["gated"]

