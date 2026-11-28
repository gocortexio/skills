# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: GoCortexIO
"""Shared XTI and observer-identity vocabulary.

One copy of the fifteen XDM fields Extended Threat Intelligence matches
against, and of the names this bundle treats as the identity of the device
that wrote, relayed or collected a record (the observer). The linter
(ERR-037, WARN-062), the anchor index, the profiler and the scaffolder read
these, so they cannot drift apart. verify_rule.py keeps its own copy of
XTI_FIELDS, so that CLI stays independent of the others, and a test pins the
copy to this one. The law they serve is the OBSERVER LAW in
references/hard-rules.md; the XTI tier (WARN-063) is in
references/xti-mapping.md, whose tables a test pins to this file.

Public surface:

    XTI_FIELDS              the fifteen XTI-matched XDM paths, in doc order
    XTI_FIELD_FAMILY        each of the fifteen -> (family, party)
    XTI_SIBLINGS            address fields XTI does not read -> its fields
    XTI_CREATE_SIBLINGS     the source image hashes, on a process create
    XTI_HASH_LENGTH         hex length of each XTI hash field
    XTI_SOURCE_SIDE         the source-side members, for the mirror rule
    XTI_TARGET_SIDE         the target-side members, for the mirror rule
    XTI_FQDN_FIELDS         the three *.host.fqdn members
    RESIDENT_CAPABLE_FIELDS where a resident agent may stand for its host
    INTERMEDIATE_PREFIX     xdm.intermediate., which the device never takes
    OBSERVER_SINKS          xdm.observer.name, xdm.observer.unique_identifier
    PLATFORM_OBSERVER_RE    the platform reporting-device / collector columns
    OBSERVER_COLUMNS        vendor columns that name the reporting device
    AMBIGUOUS_OBSERVER_COLUMNS  those that may also name a party
    OBSERVER_ID_COLUMNS     those that carry a device id, not an address
    RESIDENT_AGENT_COLUMNS  columns naming the endpoint a sensor runs on
    normalise_column        (name) -> the key OBSERVER_COLUMNS is written in
    is_observer_column      (name) -> bool, a vendor column or a platform one
    never_seed_into_xti     (name) -> bool, an observer or resident-agent column
    observer_home           (name) -> the xdm.observer.* leaf it belongs in

Python 3.9+ stdlib only.
"""

from __future__ import annotations

import re

# The XDM fields XTI reads, as the vendor's "XTI indicator rules" page
# names them (references/hard-rules.md cites it). Only the XDM column of
# that page is used; its raw "event field" column is ignored.
XTI_FIELDS = (
    "xdm.source.ipv4",
    "xdm.source.ipv6",
    "xdm.target.ipv4",
    "xdm.target.ipv6",
    "xdm.intermediate.ipv4",
    "xdm.intermediate.ipv6",
    "xdm.target.host.ipv4_addresses",
    "xdm.source.host.fqdn",
    "xdm.target.host.fqdn",
    "xdm.intermediate.host.fqdn",
    "xdm.network.dns.dns_question.name",
    "xdm.target.file.sha256",
    "xdm.target.file.md5",
    "xdm.target.process.executable.sha256",
    "xdm.target.process.executable.md5",
)

# The XTI tier (references/xti-mapping.md): each field's indicator family
# and the party it names. XTI matches a family whichever side carries it,
# so the tier asks only that a carried value reach a field of its family.
XTI_FIELD_FAMILY = {
    "xdm.source.ipv4": ("ip", "source"),
    "xdm.source.ipv6": ("ip", "source"),
    "xdm.target.ipv4": ("ip", "target"),
    "xdm.target.ipv6": ("ip", "target"),
    "xdm.intermediate.ipv4": ("ip", "intermediate"),
    "xdm.intermediate.ipv6": ("ip", "intermediate"),
    "xdm.target.host.ipv4_addresses": ("ip", "target"),
    "xdm.source.host.fqdn": ("domain", "source"),
    "xdm.target.host.fqdn": ("domain", "target"),
    "xdm.intermediate.host.fqdn": ("domain", "intermediate"),
    "xdm.network.dns.dns_question.name": ("domain", "dns"),
    "xdm.target.file.sha256": ("hash", "target.file"),
    "xdm.target.file.md5": ("hash", "target.file"),
    "xdm.target.process.executable.sha256": ("hash", "target.process"),
    "xdm.target.process.executable.md5": ("hash", "target.process"),
}

# Address fields XTI does NOT read, each with the XTI field(s) of the same
# party and family that carry the value XTI sees (WARN-063's sibling
# shape). A value written only to the left-hand field is invisible to XTI.
# The xdm.intermediate.host.* arrays are deliberately absent: measured over
# the upstream corpus, the address in one is most often the reporting
# device's own or a configured one (O7), so asking for xdm.intermediate.ipv4
# would ask for the wrong thing.
XTI_SIBLINGS = {
    "xdm.source.host.ipv4_addresses": ("xdm.source.ipv4",),
    "xdm.source.host.ipv4_public_addresses": ("xdm.source.ipv4",),
    "xdm.source.host.ipv6_addresses": ("xdm.source.ipv6",),
    "xdm.source.host.ipv6_public_addresses": ("xdm.source.ipv6",),
    "xdm.target.host.ipv4_public_addresses": (
        "xdm.target.ipv4", "xdm.target.host.ipv4_addresses"),
    "xdm.target.host.ipv6_addresses": ("xdm.target.ipv6",),
    "xdm.target.host.ipv6_public_addresses": ("xdm.target.ipv6",),
}

# On a process-create record the bundle maps the created process on the
# source side and ALSO writes its image hash to the target side, because
# XTI reads process hashes on the target only (owner decision O8,
# 2026-11-11). Either XTI hash field of the same algorithm carries it.
XTI_CREATE_SIBLINGS = {
    "xdm.source.process.executable.sha256": (
        "xdm.target.process.executable.sha256", "xdm.target.file.sha256"),
    "xdm.source.process.executable.md5": (
        "xdm.target.process.executable.md5", "xdm.target.file.md5"),
}

# The hex length a value in each XTI hash field has.
XTI_HASH_LENGTH = {
    "xdm.target.file.sha256": 64,
    "xdm.target.file.md5": 32,
    "xdm.target.process.executable.sha256": 64,
    "xdm.target.process.executable.md5": 32,
}

XTI_SOURCE_SIDE = (
    "xdm.source.ipv4",
    "xdm.source.ipv6",
    "xdm.source.host.fqdn",
)

XTI_TARGET_SIDE = (
    "xdm.target.ipv4",
    "xdm.target.ipv6",
    "xdm.target.host.fqdn",
    "xdm.target.host.ipv4_addresses",
)

XTI_FQDN_FIELDS = (
    "xdm.source.host.fqdn",
    "xdm.target.host.fqdn",
    "xdm.intermediate.host.fqdn",
)

# The fields where an agent RESIDENT on the host it reports about could
# legitimately stand for that host (owner ruling 2026-11-14, split by
# case): a vendor self-column or a dataset column the rule writes to the
# observer is a QUESTION here (WARN-062), silent where the header declares
# the field under OBSERVER AS PARTY with role "resident agent". Everywhere
# else nothing excuses it: any *.host.fqdn, any xdm.intermediate.* field
# (O7), a mirror into both sides, and the XTI fields no host stands for
# (the DNS question and the hashes) are ERR-037. Source and target
# host.hostname are NOT XTI-matched, so neither tier judges them (owner
# ruling, corrected 2026-11-14).
RESIDENT_CAPABLE_FIELDS = (
    "xdm.source.ipv4",
    "xdm.source.ipv6",
    "xdm.target.ipv4",
    "xdm.target.ipv6",
    "xdm.target.host.ipv4_addresses",
)

INTERMEDIATE_PREFIX = "xdm.intermediate."

# Whatever a rule writes here is, by the rule's own statement, the device.
OBSERVER_SINKS = (
    "xdm.observer.name",
    "xdm.observer.unique_identifier",
)

# Columns the platform stamps with the device that delivered the record
# to the broker or collector, and the collector itself. Never a party.
PLATFORM_OBSERVER_RE = re.compile(
    r"^_(?:final_)?reporting_device_\w+$|^_collector_\w+$", re.IGNORECASE
)

# Vendor columns whose name, in their vendor's own convention, denotes the
# device that WROTE or RELAYED the record: the CEF device keys, FortiGate's
# devname and devid, and the generic device, management and reporting
# addresses. The owner's list of 2026-11-11 (dvc, dvchost,
# devname, devid, device_ip, management_ip, origin, mdevice,
# reporting_device_ip, deviceip) plus deviceexternalid, device_ip_address and
# unifideviceip. Written in the normalised form below. Several are a PARTY
# for some vendor: an agent resident on the host it reports about stands for
# that host on host-scoped events (upstream TrendMicroDeepSecurity.xif reads
# dvc as "the IPv4 address of the agent"), and origin and device_ip name the
# client in some feeds. They are the WARNING tier of the observer law (owner
# ruling 2026-11-14): the linter asks about them (WARN-062) in an address
# field a resident agent could stand in, and refuses them (ERR-037) in a host
# FQDN, an intermediate field, a mirror, the DNS question and the hashes. The
# scaffolder routes them to xdm.observer.* or lists them, never seeding them
# into a party field. relay_ip is NOT here: a relay the record names is a
# different hop, which O7 allows in xdm.intermediate.*. dvc_ip is
# deliberately absent: on a TACACS+ or AAA record it is the administered
# device, a named target (references/authentication-mapping.md), and so
# are access_device and auth_device, the user's and the approving device
# on a Duo record.
OBSERVER_COLUMNS = frozenset({
    "dvc",
    "dvchost",
    "deviceexternalid",
    "devname",
    "devid",
    "device_ip",
    "device_ip_address",
    "deviceip",
    "management_ip",
    "reporting_device_ip",
    "mdevice",
    "origin",
    "unifideviceip",
})

# Columns naming the endpoint an on-host sensor RUNS ON: its agent address
# and its device name. On a host-scoped record that host is the party
# (the resident-agent carve-out), and in the corpus these columns are a
# party far more often than an observer (upstream SentinelOne agentIpV4,
# Microsoft Defender DeviceName, Graph deviceDnsName), so the linter does
# not ask about them. The scaffolder and the anchor index still never seed
# one into an XTI field, because only the record class decides, and the
# scaffold cannot see it.
RESIDENT_AGENT_COLUMNS = frozenset({
    "agentipv4",
    "agentipv6",
    "devicename",
    "devicednsname",
})

# Columns whose name is ambiguous across vendors: each MAY name the device
# that wrote or relayed the record, and each names a party in some feed
# (origin and device_ip are the client in upstream IBMSecurityVerify,
# DropboxEventCollector and Portnox; relay_ip, which is not on the observer
# list, names a different hop such as a DHCP or mail relay). The scaffolder
# never routes one, it asks; the author checks what it names.
AMBIGUOUS_OBSERVER_COLUMNS = frozenset({"origin", "device_ip", "relay_ip"})

# Where each one goes instead. A name goes to xdm.observer.name; a stable
# serial or device id to xdm.observer.unique_identifier; an address to
# xdm.observer.name only where the record carries no name for the device,
# because the observer family has no address leaf (ERR-020 refuses
# xdm.observer.ipv4). An address never goes to unique_identifier.
OBSERVER_ID_COLUMNS = frozenset({"deviceexternalid", "devid"})
_OBSERVER_ID_COLUMNS = OBSERVER_ID_COLUMNS
_OBSERVER_NAME_COLUMNS = frozenset({"dvchost", "devname", "mdevice"})

_PUNCT_RE = re.compile(r"[^a-z0-9]+")


def normalise_column(name: object) -> str:
    """Lower-case, strip a leading ``@`` or ``tmp_``, collapse every other
    run of punctuation to one underscore. ``deviceExternalId`` and
    ``device-external-id`` both normalise, but differently, so the list
    carries the spelling each vendor uses."""
    s = "" if name is None else str(name).strip().lower()
    if s.startswith("@"):
        s = s[1:]
    s = _PUNCT_RE.sub("_", s).strip("_")
    if s.startswith("tmp_"):
        s = s[4:]
    return s


def is_observer_column(name: object) -> bool:
    """A platform reporting-device or collector column, or a vendor column
    on OBSERVER_COLUMNS."""
    raw = "" if name is None else str(name).strip()
    if PLATFORM_OBSERVER_RE.match(raw):
        return True
    return normalise_column(raw) in OBSERVER_COLUMNS


def never_seed_into_xti(name: object) -> bool:
    """A column no tool may seed into an XTI field on its own: an observer
    column, or a resident agent's, whose role only the record class
    decides."""
    return is_observer_column(name) or (
        normalise_column(name) in RESIDENT_AGENT_COLUMNS)


def observer_home(name: object) -> str:
    """The xdm.observer.* leaf a column on the list belongs in."""
    key = normalise_column(name)
    if key in _OBSERVER_ID_COLUMNS:
        return "xdm.observer.unique_identifier"
    return "xdm.observer.name"


def observer_home_is_name_field(name: object) -> bool:
    """True when the column is a NAME for the device, not an address or an
    id, so it may take xdm.observer.name even where another column already
    does."""
    return normalise_column(name) in _OBSERVER_NAME_COLUMNS
