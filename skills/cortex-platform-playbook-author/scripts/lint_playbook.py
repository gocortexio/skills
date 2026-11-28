#!/usr/bin/env python3
# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""lint_playbook.py <playbook.yml> [playbook.yml ...]
   lint_playbook.py --list-codes
   lint_playbook.py <playbook.yml> --json

Structural, vocabulary and dataflow checks for a playbook, entirely offline.

Three families of check:

  Structure and graph -- the schema's required keys, the task id contract, and
  the reachability properties the platform assumes: no orphan, no dangling
  branch target, no condition whose declared label has nowhere to go. These
  mirror the demisto-sdk PB validators, which are pure graph reasoning and so
  need no tenant and no third-party package.

  Catalogue -- every command, automation and argument resolved against the
  shipped index. A deprecated command is an ERROR here, not a warning.

  Dataflow -- every context reference traced to an upstream task that writes
  it, a declared playbook input, or a server-provided root. This is the check
  that separates a playbook which parses from one that can actually run: a
  reference to a path nothing produces does not fail at author time, it fails
  silently at execution with an empty value.

Exits 0 when clean, 1 when any error-severity finding fires. Warnings and
info never change the exit code.
"""

from __future__ import annotations

import argparse
import collections
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import _index  # noqa: E402
import _pbyaml  # noqa: E402

CODES = {
    "ERR-001": "required top-level key missing (schema)",
    "ERR-002": "required task key missing (schema)",
    "ERR-003": "taskid does not equal task.id (demisto-sdk PB109)",
    "ERR-004": "task id field does not equal its map key (PB108)",
    "ERR-005": "task has no previous task (PB103)",
    "ERR-006": "branch points at a task that does not exist",
    "ERR-007": "task unreachable from starttaskid (PB101)",
    "ERR-008": "condition label declared with no matching branch (PB122)",
    "ERR-009": "condition task has no branches at all",
    "ERR-010": "'#default#' is the only branch, so the condition decides nothing (PB126)",
    "ERR-011": "command is not in the index",
    "ERR-012": "command is deprecated",
    "ERR-013": "automation script is not in the index",
    "ERR-014": "required argument not supplied",
    "ERR-015": "context reference resolves to nothing upstream",
    "ERR-016": "declared input is never used by any task (PB118 / PB119)",
    "ERR-017": "reference to an input the playbook does not declare",
    "ERR-018": "file uses YAML anchors or aliases",
    "ERR-019": "task view is not parseable position JSON",
    "ERR-020": "starttaskid names a task that does not exist",
    "ERR-021": "duplicate taskid across tasks",
    "ERR-022": "task type is not in the schema enum",
    "ERR-023": "automation script is deprecated",
    "ERR-025": "task declares an errorPath but has no '#error#' branch",
    "WARN-001": "argument is not documented for this command",
    "WARN-002": "branch key has no matching condition label",
    "WARN-003": "hardcoded integration instance name (PB106)",
    "WARN-004": "edge does not point downward in the layout",
    "WARN-005": "condition or filter operator is not in the corpus vocabulary",
    "WARN-006": "transformer is not in the corpus vocabulary",
    "WARN-007": "context resolves only via the standard indicator model",
    "WARN-008": "DeleteContext with all=yes discards the whole context (PB105)",
    "WARN-009": "no test playbook declared (PB133)",
    "WARN-010": "context may come from a producer whose outputs are not documented here "
                "-- a Builtin, a sub-playbook, or a deprecated or unshipped command",
    "WARN-011": "sub-playbook is not resolvable here; if it is absent from the tenant too, "
                "the upload can bring the server down rather than be refused",
    "WARN-012": "two or more tasks are drawn at the same position",
    "WARN-013": "input has no default that resolves to anything, so it takes the "
                "platform's sentinel for its shape unless a caller supplies it",
    "WARN-014": "issue-side field name cannot be verified offline, so binding to it is "
                "a claim about the tenant rather than about this file",
    "WARN-015": "playbook declares an output that no task in it produces, so it promises "
                "a context path it does not deliver",
    "WARN-016": "command exists but its arguments and outputs are not in the shipped "
                "index, so nothing here can check them",
    "WARN-017": "issue field name carries an XDM path that has not been flattened, so it "
                "names nothing on any issue",
    "WARN-018": "issue field name is an alert_fields address key or xdmsourceipv6, "
                "the kind of name seen not to resolve on one pack's issues",
    "WARN-019": "condition task declares an error route; a condition's error route was seen "
                "not to be taken (one tenant, one run)",
    "ERR-024": "data-collection task has no form, which the platform refuses at upload",
}

# ---------------------------------------------------------------- the laws
#
# Every code above enforces exactly one law, and the mapping is declared here
# rather than implied. An exception the gate cannot check is not a control,
# which was learned the hard way. The same thing pointed the other way is what
# this table is for -- a law nobody can find in the list reads as a law the
# linter does not know about, and a code that belongs to no law is a check
# nobody decided to make.
#
# LAWS_UNENFORCED is not a gap to be closed. Those are the laws no offline check
# can reach, and saying so is the point: a register that listed only what it
# enforces would quietly redefine the rules as "whatever the linter does". It
# said "those two" while listing three, which is the drift this register exists
# to prevent, happening to the register itself.

LAWS = {
    "P1":  ("Never use a deprecated command or automation.",
            ("ERR-012", "ERR-023")),
    "P2":  ("Never invent a name. Every command, automation and argument "
            "resolves through the index or it does not get written.",
            ("ERR-011", "ERR-013", "WARN-001", "WARN-016")),
    "P3":  ("Never read context that nothing upstream produces.",
            ("ERR-015", "WARN-007", "WARN-010", "WARN-011")),
    "P4":  ("Never promise an output the playbook does not produce.",
            ("WARN-015",)),
    "P5":  ("The inputs declared and the inputs used are the same set.",
            ("ERR-016", "ERR-017")),
    "P6":  ("Every input carries a default that resolves to something.",
            ("WARN-013",)),
    "P7":  ("An issue-side field name is the XDM name flattened; the derivation is "
            "reliable and the presence on any given issue is not.",
            ("WARN-014", "WARN-017", "WARN-018")),
    "P8":  ("Every required argument is supplied.",
            ("ERR-014",)),
    "P9":  ("Task identifiers are machine-written and agree three ways: the map "
            "key, the id, and the taskid.",
            ("ERR-002", "ERR-003", "ERR-004", "ERR-021")),
    "P10": ("The graph is connected and every outcome lands somewhere.",
            ("ERR-005", "ERR-006", "ERR-007", "ERR-008", "ERR-009", "ERR-010",
             "ERR-020", "ERR-025", "WARN-002", "WARN-019")),
    "P11": ("The file is schema-valid and machine-written throughout.",
            ("ERR-001", "ERR-018", "ERR-019", "ERR-022", "ERR-024")),
    "P12": ("Operators come from the platform's vocabulary, not from memory.",
            ("WARN-005", "WARN-006")),
    "P13": ("Never hardcode an integration instance name.",
            ("WARN-003",)),
    "P14": ("Never destroy the whole context.",
            ("WARN-008",)),
    "P15": ("The drawn graph reads downward and no two tasks share a position.",
            ("WARN-004", "WARN-012")),
    "P16": ("A playbook declares its test.",
            ("WARN-009",)),
}

LAWS_UNENFORCED = {
    "P17": ("British English in every comment and description.",
            "No check. Spelling is not decidable from a word list without "
            "flagging vendor strings, command names and context paths, all of "
            "which are American by origin and must stay verbatim."),
    "P19": ("An enrichment that can return nothing gets a branch for the case where "
            "it does, and the empty branch is wired somewhere explicit.",
            "No check, and one was built before that was concluded. It fired on a "
            "known-bad control and stayed silent on a known-good one, and was still "
            "refused by three independent reviews. Two reasons, either sufficient. "
            "First, the rule as stated fired on 8 to 10 per cent of the corpus against "
            "the 2.9 per cent its prototype measured, because the prototype carried "
            "three narrowings its own description did not; the shipped rule would have "
            "been the broad one. Second and fatally, it could only verify that a "
            "condition EXISTED, never that it GATED: a condition testing the right path "
            "and routing BOTH branches onward to the consumer satisfies it while the "
            "defect stays completely intact. The remediation its message demanded was "
            "reachable by an edit that changed no runtime behaviour, which is the same "
            "shape as binding an input to a guessed field to silence WARN-013. A check "
            "whose fix can be faked is worse than none, because it manufactures the "
            "confidence it was supposed to earn. See references/context-and-dataflow.md "
            "for the idiom the corpus actually uses."),
    "P20": ("A new playbook ships with its write gate closed, and every run records "
            "the configuration it was given as its first act.",
            "No check. Both halves need a tenant. Reported from a live run: a family "
            "that shipped closed was wrong four times and cost nothing, and one that "
            "did not wrote wrong data to twenty real issues on its first live run. The "
            "two halves are ONE law because the gate fails in both directions -- shipped "
            "closed, opened by an operator, then silently re-closed by a deploy that "
            "reset the input, the playbook reports a clean finish on every run while "
            "writing nothing. Recording the configuration is the only thing that tells "
            "that apart from a queue with nothing in it."),
    "P21": ("A branch is untested until the run history shows it executed.",
            "No check, and no offline check could reach it: this bundle reads files and "
            "the evidence is in a tenant's dataset. A playbook with hundreds of green "
            "runs behind it was found to have 37 tasks and 17 branches that had never "
            "executed once, and the first execution of one of them failed instantly and "
            "stopped the playbook. Same argument as P19 and as ERR-025: a path the graph "
            "declares and never walks is a promise nobody has tested."),
    "P22": ("A guard asserts what CHANGED, not that nothing was destroyed.",
            "No check. Whether a guard tests the right property is semantics, not "
            "structure, and the shape that fails is a guard that runs and passes. Ask "
            "what a NO-OP would do: a guard reading 'is the repaired text non-empty' "
            "passes for a transformer that stripped nothing exactly as happily as for "
            "one that worked, and the no-op is the more expensive failure because it "
            "writes the unchanged value back and reports success. This is the same "
            "defect as a condition that tests the right path and routes both branches "
            "onward, which is why P19's check was refused. Phrase the guard against "
            "the intended OUTCOME and not against the mechanism: test that the thing "
            "which was supposed to go is gone, because its absence is the only "
            "available proof. Measured over three runs of one playbook, the weak "
            "guard answered 'safe' every time -- correct on all three and useless on "
            "two. A guard can be right on every run it has ever seen and still be "
            "watching the wrong thing."),
    "P23": ("Every item a drain READS is marked before the run ends, on every path, unless the "
            "read itself was refused or its verdict has not yet SETTLED: a source it reads is "
            "still behind, or the event is younger than the age its settle rule waits for, the "
            "time-based form of a lag that a source's latest timestamp cannot show.",
            "No check, and it is worth saying why this one cannot have one. It is a DATAFLOW "
            "property, not a graph property: the playbook that lost 20 of 150 items was "
            "perfectly connected and every terminal was reachable. What was missing is that one "
            "terminal path had nothing on it that MARKED, and marking is what removes an item "
            "from the population the next run reads. An unmarked item is therefore read again, "
            "and because a drain reads in a fixed order it keeps its place: oldest first it is "
            "served FIRST every run, newest first it holds one of the newest places while older "
            "items age out unreviewed. Either way the stuck set grows until the slice is entirely "
            "stuck while every run still reports success. Deciding whether a path marks needs to "
            "know which write changes the field the read filters on, which is semantics. There are "
            "two exceptions. A REFUSED read is probably transient and is right to stop and retry. "
            "And an item whose verdict has not yet SETTLED -- a source it reads is still behind, or "
            "the event is younger than the age its settle rule waits for, the time-based form of a "
            "lag that a source's latest timestamp cannot show -- is data in transit: marked as "
            "final, a match still on its way is frozen as not found. Such an item may stay "
            "selectable until it settles, or be decided at once with what could not yet be seen "
            "recorded in its marker; the drain page offers both and mandates neither. The age half "
            "is OBSERVED once: two cases crossed their age boundaries on age alone, unmarked by "
            "every run before and marked by the first run after. The source-behind half is "
            "REASONED: late data has been observed, but no item has yet been seen held by a "
            "lagging source alone. Outside those two, an EMPTY read whose verdict has settled, a "
            "CAPPED read and a brake are persistent, and treating any of them as try-again-later "
            "is a permanent block. See references/drain-playbooks.md."),
    "P24": ("A comparison that can fault runs in a regular task with an error route; the "
            "condition that consumes it tests only whether that task's key is there.",
            "No check, because what faults is the VALUE, not the file: `isAfter` against text that "
            "is not a date failed at run time, and the same task would pass on a date (reasoned, "
            "not run). The linter sees "
            "only the symptom of an author believing a condition is protected, an error route "
            "declared on one (WARN-019, under P10). Observed on one tenant on 2026-10-31: a "
            "condition whose operand failed showed Task Error and stopped the run despite "
            "continueonerror, errorPath and an #error# branch, while a regular task with the same "
            "comparison as a filter took its #error# route. See references/task-types.md."),
    "P18": ("Read the finished playbook as a reviewer before shipping it.",
            "No check, and there cannot be one. Every check in this bundle is "
            "structural: a playbook can satisfy every code, resolve every "
            "reference, and still be the wrong response to the alert. This law "
            "is the one that catches that, and only a person or a judge can "
            "apply it."),
}


# The Cortex Platform trigger roots. Separate from the XSOAR `incident` / `alert`
# because only these carry a field set that no offline check can enumerate.
ISSUE_ROOTS = ("issue", "issues")

# WARN-018. Issue-side names of the kind seen not to resolve, from the
# address table in references/platform-issue-context.md. Reported by the
# pack-building session from nine issues raised by one pack's correlations on one
# tenant, so this records an observation and not a property of the platform, and it
# is a warning for that reason.
#
# The four keys are the address keys a correlation writes in `alert_fields`. A
# release that bound issue.action_remote_ip.[0] stopped every IPv4 run at its guard.
# The other three were not observed either way, and are listed because they are the
# same kind of name, not because each was seen failing. The set is the four
# keys and no wider: `action_` alone is not the test, because nothing observed here
# rules out an `action_` field on some other issue, and the index lists
# core-get-issues taking action_local_port and action_remote_port as arguments and
# returning Core.Issue.action_file_macro_sha256.
#
# xdmsourceipv6 is what the derivation predicts for xdm.source.ipv6, and it was
# absent on all four IPv6 issues although the query emitted the path and Local IPv6
# mapped it. Without this, WARN-014 called it "very likely right".
#
# Like WARN-014 and WARN-017, it reads a binding written as context (an input
# default, a task argument's value, an operand). A name inside a ${...}
# interpolation in a plain string is not read; on_text below records only inputs.
ADDRESS_ALERT_KEYS = frozenset((
    "action_local_ip", "action_remote_ip", "action_local_ip_v6", "action_remote_ip_v6"))
UNFILLED_ISSUE_FIELDS = frozenset(("xdmsourceipv6",))


def issue_field_name(accessor, root):
    """The field an issue accessor names, as written.

    Takes the WHOLE accessor rather than its first segment. The mistake worth
    catching is an XDM path left unflattened -- `xdm.source.host.ipv4_addresses`
    where the issue carries `xdmsourcehostipv4addresses` -- and reading only the
    first segment reduces that to `xdm` and reports it as a well-formed name.
    A non-XDM accessor still yields its first segment, which is the field.
    """
    text = (accessor or "").strip()
    if not text and "." in root:
        text = root.split(".", 1)[1]
    parts = [seg for seg in text.split(".") if seg and not seg.startswith("[")]
    if not parts:
        return ""
    return ".".join(parts) if parts[0].lower().startswith("xdm") else parts[0]


def issue_field_note(field):
    """Classify an issue-side field name and say what is actually known about it.

    Measured on a tenant 2026-09-01: an issue carries the XDM field name with its
    dots and underscores stripped and lower-cased, so `xdm.source.host.ipv4_addresses`
    arrives as `xdmsourcehostipv4addresses`. GoCortexIO content models to XDM, so
    for content authored here the issue-side name is DERIVED rather than guessed,
    and this bundle's older claim that no name is confirmable offline was too
    strong for the XDM case.

    What is derivable is the NAME. Whether any given field is populated on any
    given issue is still a property of the tenant and the correlation rule's
    mapping, so a guard on the value is still required either way.

    An address is the exception the derivation does not cover. On one pack's
    correlation issues, on one tenant, the caller the queries emitted only under
    xdm.source appeared under the issue's target fields, and two names that look
    right were seen not to resolve: see ADDRESS_ALERT_KEYS and UNFILLED_ISSUE_FIELDS
    (WARN-018). Which address key filled which field was not seen, because those
    rules map one address under both the Local and the Remote keys.

    Returns (code, message-tail).
    """
    lowered = field.lower()
    if lowered.startswith("xdm") and ("." in field or "_" in field):
        tail = ("carries an XDM path that has not been flattened. An issue field is the "
                "XDM name with dots and underscores removed and lower-cased, so "
                "xdm.source.host.ipv4_addresses is xdmsourcehostipv4addresses. As written "
                "this names nothing on any issue and will resolve empty")
        flattened = lowered.replace(".", "").replace("_", "")
        if flattened in UNFILLED_ISSUE_FIELDS:
            tail += (f". Flattened, this is {flattened}, which was absent on the issues "
                     f"observed; see WARN-018 before binding it")
        return ("WARN-017", tail)
    if lowered in ADDRESS_ALERT_KEYS:
        return ("WARN-018",
                "is a correlation's alert_fields address key. On one pack's issues, on "
                "one tenant, issue.action_remote_ip.[0] did not resolve on the issue "
                "root, and the caller those rules mapped under the address keys appeared "
                "under xdmtargetipv4 and xdmtargetipv6. Bind an issue field read off a "
                "real issue, and read the rule's alert_fields only to learn which party "
                "it put on which side (see references/platform-issue-context.md)")
    if lowered in UNFILLED_ISSUE_FIELDS:
        return ("WARN-018",
                "was absent on all four IPv6 issues observed, raised by one pack's "
                "correlations on one tenant, although those rules' queries emitted "
                "xdm.source.ipv6 and mapped it to Local IPv6. On those issues the address "
                "appeared under xdmtargetipv6 (see references/platform-issue-context.md)")
    if lowered.startswith("xdm"):
        return ("WARN-014",
                "is an XDM-derived issue field. The NAME is derivable and is very likely "
                "right; whether it is POPULATED depends on the tenant and the correlation "
                "rule's mapping, so keep the guard on the value")
    return ("WARN-014",
            "is not an XDM-derived name. GoCortexIO content models to XDM, so an issue "
            "field here is normally the XDM name flattened -- check this against a real "
            "issue before relying on it. A rule's alert_fields key names an alert column, "
            "and the issue field it fills need not share its name, so the mapping tells "
            "you which party a field holds, not its issue-side name")

TASK_TYPES = {"regular", "playbook", "condition", "start", "title", "section",
              "standard", "collection"}
REQUIRED_TOP = ("id", "version", "name", "description", "starttaskid", "view", "tasks")
REQUIRED_TASK = ("id", "taskid", "type", "task", "view")
INDICATOR_ROOTS = {"DBotScore", "File", "IP", "URL", "Domain", "Account", "Endpoint",
                   "Email", "CVE", "Process", "Host", "InfoFile", "Cryptocurrency",
                   "Indicator", "Indicators"}


def _branch_key(value):
    """Normalise a branch key or condition label for comparison.

    Two traps meet here. YAML 1.1 resolves an unquoted ``yes`` to the boolean
    true, so a branch written ``yes:`` arrives as ``True`` while the condition
    label beside it is the string ``Yes``; and the corpus spells the same
    branch ``yes``, ``Yes`` and ``YES`` across different playbooks. Comparing
    the raw values reports a mismatch that does not exist.
    """
    if value is True:
        return "yes"
    if value is False:
        return "no"
    text = str(value).strip()
    return text if text.startswith("#") else text.lower()


class Findings:
    def __init__(self):
        self.items = []

    def add(self, severity, code, message, task=None):
        self.items.append({"severity": severity, "code": code,
                           "message": message, "task": task})

    def err(self, code, message, task=None):
        self.add("ERROR", code, message, task)

    def warn(self, code, message, task=None):
        self.add("WARN", code, message, task)

    @property
    def errors(self):
        return [i for i in self.items if i["severity"] == "ERROR"]

    @property
    def warnings(self):
        return [i for i in self.items if i["severity"] == "WARN"]


_DT_RE = re.compile(r"\$\{([^}]+)\}")
_PATH_HEAD_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.\- ]*")


def _dt_paths(text):
    """Extract the context paths a ``${...}`` expression reads.

    Transformation syntax is rich -- filters, indices, comparisons -- so this
    takes only the leading path of each expression and stops at the first
    character that starts an operation. Conservative on purpose: a path this
    misses costs a check, whereas a path it invents costs a false error on
    somebody's working playbook.
    """
    out = []
    for expr in _DT_RE.findall(text or ""):
        expr = expr.strip()
        if expr.startswith("."):
            continue
        head = _PATH_HEAD_RE.match(expr)
        if head:
            path = head.group(0).strip()
            if path:
                out.append(path)
    return out


def _clean_root(root):
    """Normalise a ``complex.root`` value to a bare context path.

    A root is occasionally written as a full expression rather than a path.
    Unwrap it so the reference is checked against what it actually reads.
    """
    text = str(root).strip()
    if "${" in text:
        paths = _dt_paths(text)
        return paths[0] if paths else None
    return text


def _default_resolves_empty(value):
    """True when an input's default resolves to the empty string at run time.

    Judged on the PAYLOAD, never on the wrapper. ``{}`` and ``{"simple": ""}`` are the
    same empty string to the platform, and only the first looks empty to a truth test,
    so a check written as ``if value`` passes ``{simple: ''}``, ``{complex: {}}`` and
    ``{complex: {root: ''}}`` while believing it has checked them. That a wrapper has
    a key in it says nothing about what the platform resolves.

    A literal ``0`` or ``false`` is a REAL default and must pass. Both are falsy in
    Python, so a truth test refuses them and blocks correct content: a lookahead of
    zero minutes is a legitimate window and the author is left with no way to comply.
    ``str()`` first, so they read as the literals they are rather than as blanks.
    """
    if value is None or value == "" or value == {} or value == []:
        return True
    if isinstance(value, dict):
        if "simple" in value:
            payload = value["simple"]
            return payload is None or not str(payload).strip()
        # `ctx` is the spec-level shorthand; it reaches a playbook only if something
        # wrote one straight into the YAML, which is exactly when nobody is looking.
        for wrapper in ("complex", "ctx"):
            if wrapper in value:
                node = value[wrapper]
                if isinstance(node, str):
                    return not node.strip()
                if not isinstance(node, dict) or not node:
                    return True
                # An accessor is optional -- a root-only reference is legal. A root is not.
                return not str(node.get("root", "")).strip()
    return False


def _input_key(rest, declared):
    """The declared input that a path under ``inputs.`` names.

    An input that holds an object is read through its fields, so
    ``inputs.File.EntryID`` reads the input ``File``: the field is not part of
    the key. Taking the whole remainder as the key raised ERR-017 on 11 corpus
    references that read a declared input correctly, and on 298 more once
    operands were walked, and it reported the input itself unused (ERR-016).
    The longest declared key that is the whole remainder, or a dotted prefix of
    it, wins. With none, the first segment is the input named.
    """
    rest = (rest or "").strip()
    if not rest or rest in declared:
        return rest
    best = max((k for k in declared if rest.startswith(k + ".")), key=len, default=None)
    return best if best else rest.split(".")[0].strip()


#: A DT selector or an index starts here, and the path an operand reads is what comes before it:
#: ``File(val.Malicious).SHA256`` reads ``File``. Not _PATH_HEAD_RE, which stops at an apostrophe,
#: and an apostrophe is legal in a path: "Excluding Asset's Certificate values.Answers.0" is a
#: corpus operand.
_SELECTOR_RE = re.compile(r"[(\[]")


def _walk_complex(node, on_ref, on_text=None, on_operand=None, _scope=None, _side=None):
    """Visit every context reference in a subtree.

    Three forms count. The ``complex`` mapping is the structured one, but an
    argument just as often carries ``${inputs.Name}`` inside a ``simple``
    string, and a checker that only reads the structured form concludes that
    half the declared inputs are unused.

    The third is the OPERAND: a condition clause, a filter clause, a loop's exit
    condition or a transformer argument written
    ``{value: {simple: <path>}, iscontext: true}``. Until 0.21.0 nothing walked
    it, so an input read only by an operand was reported unused, and an operand
    naming nothing, or naming an undeclared input, was silent. With this walk and
    ``_input_key`` beside it, ERR-016 across the upstream checkout measured for
    0.21.0 fell from 644 to 232: 412 findings were false, inputs read only by an operand or only
    through one of their fields. A ``${...}`` operand is left to ``on_text`` as
    before, which marks inputs used and resolves nothing.

    One position is not a context read. The LEFT operand of a FILTER is read
    against the item being filtered: the corpus writes it as the item's full path
    with the root as prefix, as the root itself, or as a bare field of the item
    (``brand`` under root ``modules``), and never as ``.``. It is reported with
    ``relative=True`` and the caller resolves nothing on it, because resolving it
    as a root raised 108 false ERR-015 across the corpus and newly failed 12
    playbooks. The cost is stated rather than hidden: a typo in a filter's left
    operand is not caught. A filter's right operand, a condition, a loop's exit
    condition and a transformer argument have no item, and are absolute reads.
    That rule is read from the corpus's shape, not from a platform document; no
    upstream document describes ``iscontext``.
    """
    if isinstance(node, dict):
        if on_operand is not None and node.get("iscontext") is True:
            value = node.get("value")
            simple = value.get("simple") if isinstance(value, dict) else None
            if isinstance(simple, str) and simple.strip() and "${" not in simple:
                on_operand(simple.strip(), _scope == "filters" and _side == "left")
        for key, value in node.items():
            scope, side = _scope, _side
            if key == "complex":
                scope, side = None, None
            elif key in ("filters", "transformers", "conditions", "builtincondition"):
                scope, side = key, None
            elif key in ("left", "right") and _scope == "filters" and _side is None:
                side = key
            if key == "complex" and isinstance(value, dict) and value.get("root") is not None:
                on_ref(value)
            elif isinstance(value, str) and on_text is not None and "${" in value:
                on_text(value)
            _walk_complex(value, on_ref, on_text, on_operand, scope, side)
    elif isinstance(node, list):
        for value in node:
            if isinstance(value, str) and on_text is not None and "${" in value:
                on_text(value)
            _walk_complex(value, on_ref, on_text, on_operand, _scope, _side)


def _walk_operators(node, on_op, in_transform=False, in_filter=False):
    if isinstance(node, dict):
        for key, value in node.items():
            nxt_t = in_transform or key == "transformers"
            nxt_f = in_filter or key == "filters"
            if key == "operator" and isinstance(value, str):
                on_op(value, "transformer" if in_transform
                      else "filter" if in_filter else "condition")
            _walk_operators(value, on_op, nxt_t, nxt_f)
    elif isinstance(node, list):
        for value in node:
            _walk_operators(value, on_op, in_transform, in_filter)


def lint(path, playbook_names=None):
    """Lint one playbook file. Returns (findings, stats)."""
    f = Findings()
    raw = Path(path).read_text(encoding="utf-8")
    if re.search(r"(?m)(^|\s)&[A-Za-z0-9_]+\s*$", raw) or re.search(r"(?m):\s\*[A-Za-z0-9_]+\s*$", raw):
        f.err("ERR-018", "file uses YAML anchors or aliases; no shipped playbook does, "
                         "and the editor will not round-trip them")
    try:
        pb = _pbyaml.load(raw)
    except _pbyaml.PlaybookYamlError as exc:
        f.err("ERR-001", f"cannot parse: {exc}")
        return f, {}
    if not isinstance(pb, dict):
        f.err("ERR-001", "top level is not a mapping")
        return f, {}

    for key in REQUIRED_TOP:
        if key not in pb:
            f.err("ERR-001", f"missing required top-level key {key!r}")
    tasks = pb.get("tasks")
    if not isinstance(tasks, dict):
        f.err("ERR-001", "'tasks' is not a mapping")
        return f, {}
    tasks = {str(k): v for k, v in tasks.items() if isinstance(v, dict)}
    start = str(pb.get("starttaskid"))
    if start not in tasks:
        f.err("ERR-020", f"starttaskid {start!r} names no task")
    #: The tasks a run reaches first: the start task and whatever it points at. WARN-008 is
    #: skipped here, because its stated consequence needs a prior task to have produced something.
    first_tasks = {start} | {
        str(x)
        for v in ((tasks.get(start) or {}).get("nexttasks") or {}).values()
        for x in (v or [])
    }

    if not pb.get("tests"):
        f.warn("WARN-009", "no 'tests' entry; content validation expects a test playbook "
                           "or an explicit 'No test'")

    # ---- per-task structure
    seen_taskids = {}
    for tid, task in sorted(tasks.items()):
        if task.get("type") == "collection":
            # Measured on a tenant 2026-09-01: the platform rejects the whole upload
            # with "does not have form defined (100302)". Not a warning -- the file
            # cannot be imported at all, so it is the same class as a schema error.
            form = task.get("form")
            if not isinstance(form, dict) or not (form.get("questions") or []):
                f.err("ERR-024", "data-collection task has no form with questions; the "
                                 "platform refuses the upload with 'does not have form "
                                 "defined (100302)'", tid)

        for key in REQUIRED_TASK:
            if key not in task:
                f.err("ERR-002", f"missing required key {key!r}", tid)
        ttype = task.get("type")
        if ttype not in TASK_TYPES:
            f.err("ERR-022", f"task type {ttype!r} is not one of {sorted(TASK_TYPES)}", tid)
        inner = task.get("task") if isinstance(task.get("task"), dict) else {}
        if task.get("taskid") != inner.get("id"):
            f.err("ERR-003", f"taskid {task.get('taskid')!r} does not equal "
                             f"task.id {inner.get('id')!r}", tid)
        if str(task.get("id")) != tid:
            f.err("ERR-004", f"id field is {task.get('id')!r} but the map key is {tid!r}", tid)
        if task.get("taskid") in seen_taskids:
            f.err("ERR-021", f"taskid duplicated with task {seen_taskids[task['taskid']]}", tid)
        elif task.get("taskid"):
            seen_taskids[task["taskid"]] = tid

    # ---- graph
    reached = set()
    for tid, task in tasks.items():
        for branch, targets in (task.get("nexttasks") or {}).items():
            for target in (targets or []):
                target = str(target)
                if target not in tasks:
                    f.err("ERR-006", f"branch {branch!r} points at missing task {target!r}", tid)
                else:
                    reached.add(target)
    for tid in sorted(tasks):
        if tid != start and tid not in reached:
            f.err("ERR-005", "task has no previous task", tid)

    seen, stack = set(), [start]
    while stack:
        cur = stack.pop()
        if cur in seen or cur not in tasks:
            continue
        seen.add(cur)
        for targets in (tasks[cur].get("nexttasks") or {}).values():
            stack.extend(str(t) for t in (targets or []))
    for tid in sorted(set(tasks) - seen):
        f.err("ERR-007", "task is unreachable from starttaskid", tid)

    reserved = set(_index.load_operators()["reserved_branch_keys"])
    for tid, task in sorted(tasks.items()):
        if task.get("type") != "condition":
            continue
        raw_branches = list(task.get("nexttasks") or {})
        branches = {_branch_key(b) for b in raw_branches}
        labels = {_branch_key(c.get("label")) for c in (task.get("conditions") or [])
                  if isinstance(c, dict) and c.get("label") is not None}
        # A condition was seen not to take #error# (WARN-019), so it does not count as a branch
        # the condition can select: {#default#, #error#} still decides nothing.
        deciding = branches - {"#error#"}
        if not deciding:
            f.err("ERR-009", "condition task has no branches it can take"
                  + (" ('#error#' is not taken on a condition)" if branches else ""), tid)
            continue
        if deciding == {"#default#"}:
            f.err("ERR-010", "'#default#' is the only branch, so the condition "
                             "cannot select anything", tid)
        for label in sorted(labels - branches):
            f.err("ERR-008", f"condition label {label!r} has no matching branch", tid)
        if labels:
            for branch in sorted(branches - labels - reserved):
                f.warn("WARN-002", f"branch {branch!r} has no matching condition label", tid)

    # ---- a declared error path has to exist
    #
    # `continueonerrortype: errorPath` says "on failure, take the #error# branch". A task that
    # declares it and carries no #error# branch declares an outcome that lands nowhere. That is
    # ERR-008's defect one key over -- ERR-008 reads condition LABELS, and nothing read this one,
    # so the shape emitted, validated and installed.
    #
    # Measured over the declared corpus before this shipped: 25,627 tasks in 1,636 playbooks, of
    # which 949 set continueonerror and only 64 set errorPath. 57 of those 64 carry the branch;
    # 7 do not. Firing on 7 tasks in 25,627 is why this is an error rather than a warning -- it is
    # rare, it is always wrong, and the 885 tasks that continue on error WITHOUT declaring a path
    # are not touched by it. Continuing on error is the common shape and stays clean.
    #
    # On a CONDITION the defect is the same and so is the severity, but the fix is not: a
    # condition was seen not to take #error# (WARN-019 below), so building the branch would wire
    # a route the platform does not take. The advice there is to drop errorPath and follow P24.
    for tid, task in sorted(tasks.items()):
        if task.get("continueonerrortype") != "errorPath":
            continue
        branches = {_branch_key(b) for b in (task.get("nexttasks") or {})}
        if "#error#" in branches:
            continue
        if task.get("type") == "condition":
            f.err("ERR-025", "condition declares continueonerrortype 'errorPath' but has no "
                             "'#error#' branch, so the error path it declares lands nowhere. Do "
                             "not build the branch, a condition was seen not to take it: remove "
                             "errorPath and run any comparison that can fault in a regular task "
                             "(P24)", tid)
        else:
            f.err("ERR-025", "task declares continueonerrortype 'errorPath' but has no "
                             "'#error#' branch, so the error path it declares lands nowhere",
                  tid)

    # ---- a condition's error route is not taken
    #
    # Observed on one tenant on 2026-10-31, in one run of a pack session's probe: a condition
    # carrying continueonerror, continueonerrortype errorPath and an #error# branch, whose
    # `isAfter` operand was text that is not a date, showed Task Error and the run STOPPED there.
    # Neither #error# nor #default# was taken. A regular task carrying the same comparison as a
    # filter, with continueonerror and errorPath, took its #error# route. The upload accepts the
    # branch. Other operators, a scripted condition, and continueonerror alone (72 corpus tasks,
    # not flagged) were not probed; firing on a scripted condition is the cautious reading.
    #
    # Measured over the top-level corpus glob (1,636 playbooks): 5,907 condition tasks, none
    # naming errorPath and none carrying an #error# branch, so this fires on nothing shipped. A
    # warning, not an error, on one observation. A condition declaring errorPath with no branch
    # is ALSO ERR-025 above, so the gate that refused it before this code still does.
    for tid, task in sorted(tasks.items()):
        if task.get("type") != "condition":
            continue
        branches = {_branch_key(b) for b in (task.get("nexttasks") or {})}
        declared = [what for what, present in (
            ("continueonerrortype 'errorPath'", task.get("continueonerrortype") == "errorPath"),
            ("an '#error#' branch", "#error#" in branches)) if present]
        if declared:
            f.warn("WARN-019", f"condition declares {' and '.join(declared)}. A condition's error "
                               "route was seen not to be taken: one whose isAfter operand faulted "
                               "stopped the run there with its route unused (one tenant, one "
                               "run). Run a comparison that can fault in a regular task with "
                               "continueonerror, errorPath and an '#error#' branch, write a key "
                               "only when it held, and test that key here with isNotEmpty or "
                               "isEmpty (P24)", tid)

    # ---- catalogue and dataflow
    ops = _index.load_operators()
    known_cond = set(ops["condition_operators"]) | set(ops["filter_operators"])
    known_transform = set(ops["transformers"])
    generic_args = _index.generic_arguments()
    produced, builtin_unknown = set(), False

    for tid, task in sorted(tasks.items()):
        inner = task.get("task") if isinstance(task.get("task"), dict) else {}
        args = task.get("scriptarguments") or {}
        brand, command = _index.split_script(inner.get("script"))
        sname = inner.get("scriptName")
        pname = inner.get("playbookName")
        if not pname and task.get("type") == "playbook" and inner.get("playbookId"):
            # 271 corpus `playbook` tasks name the child by playbookId alone. Read only by
            # playbookName, they were not producers at all, so every read of the child's output
            # was ERR-015 rather than the WARN-010 an unresolvable sub-playbook gets.
            pname = inner.get("playbookId")
        # A 'script' field without the ||| separator names an automation, not an
        # integration command. Both forms are current in shipped content, and
        # resolving the bare form against the command index reports every 'Set'
        # task in the estate as an unknown command.
        if command and "|||" not in str(inner.get("script")):
            if not sname:
                sname = command
            command = None

        if command:
            builtin = _index.get_builtin(command)
            record = _index.get_command(command)
            if builtin and (brand == "Builtin" or not record):
                if not builtin.get("open_args"):
                    declared = set(builtin.get("args") or []) | generic_args
                    for arg in sorted(args):
                        if arg not in declared:
                            f.warn("WARN-001", f"Builtin {command!r} has no documented "
                                               f"argument {arg!r}", tid)
                produced.update(builtin.get("outputs") or [])
                if builtin.get("outputs_unknown"):
                    builtin_unknown = True
            elif record:
                if record.get("d"):
                    repl = record.get("x")
                    tail = (f"; use {repl!r} instead" if repl else
                            "; no replacement is derivable, check the vendor documentation")
                    f.err("ERR-012", f"command {command!r} is deprecated{tail}", tid)
                    # ERR-012 condemns the whole call, so the argument and output
                    # checks are skipped rather than piled on top. The index also
                    # stops carrying detail for a deprecated command, and without
                    # this the missing detail read as "no documented argument" and
                    # fired WARN-001 on every argument of every deprecated call --
                    # 2,266 findings across the corpus, all of them noise attached
                    # to an error that already says do not use this.
                    builtin_unknown = True
                elif record.get("thin"):
                    # The index proves this command exists but carries no
                    # arguments or outputs for it, because no playbook anywhere
                    # has ever called its brand. Reading the absent fields would
                    # turn "not shipped" into "not documented" and fire WARN-001
                    # on every argument, so the argument checks are skipped and
                    # the command counts as an unresolvable producer -- the same
                    # treatment an undocumented Builtin already gets.
                    builtin_unknown = True
                    f.warn("WARN-016", f"command {command!r} exists but its arguments and "
                                       f"outputs are not in the shipped index; re-derive "
                                       f"with tools/build_assets.py to check them", tid)
                else:
                    declared = set(record.get("a") or {}) | generic_args
                    for arg in sorted(args):
                        if arg not in declared:
                            f.warn("WARN-001", f"command {command!r} has no documented "
                                               f"argument {arg!r}", tid)
                    for arg in sorted(_index.required_arguments(command)):
                        if arg not in args:
                            f.err("ERR-014", f"command {command!r} requires argument {arg!r}", tid)
                    produced.update(o.split("(")[0] for o in (record.get("o") or []))
            else:
                f.err("ERR-011", f"command {command!r} is not in the index", tid)

        if sname:
            record = _index.get_script(sname)
            if not record:
                f.err("ERR-013", f"automation {sname!r} is not in the index", tid)
            else:
                if record.get("d"):
                    f.err("ERR-023", f"automation {sname!r} is deprecated", tid)
                declared = set(record.get("a") or {}) | generic_args
                for arg in sorted(args):
                    if arg not in declared:
                        f.warn("WARN-001", f"automation {sname!r} has no documented "
                                           f"argument {arg!r}", tid)
                produced.update(o.split("(")[0] for o in (record.get("o") or []))
            if sname == "DeleteContext" and str(args.get("all", {}).get("simple", "")).lower() == "yes":
                # NOT in first position. The warning exists because all=yes discards every PRIOR
                # task's output, and a first task has none from its own call to discard -- so
                # firing there reports a consequence that cannot happen. What a first task does
                # find was left by an earlier run or, in a sub-playbook, an earlier call: a
                # sub-playbook's context persists for the whole run, and clearing that residue is
                # the point -- with subplaybook=auto, without which the upstream script deletes from
                # the GLOBAL context. See references/context-and-dataflow.md. A drain MUST clear context
                # first: a selector that subtracts judged items from what is in context computes
                # "everything present minus everything judged" rather than "everything this run read
                # minus everything judged", and a read command appends, so a hand-started run marks
                # records it never read.
                # Measured before the exception shipped: 36 corpus uses of DeleteContext all=yes,
                # of which 18 are first-position -- attested, not invented. See
                # references/drain-playbooks.md.
                if tid not in first_tasks:
                    f.warn("WARN-008", "DeleteContext with all=yes discards every prior "
                                       "task's output", tid)

        if pname:
            if playbook_names and str(pname) in playbook_names:
                produced.update(playbook_names[str(pname)])
            else:
                # Measured on a tenant 2026-09-01, by bisection: a 52-task playbook
                # carrying this warning panicked the server on upload with a nil
                # pointer dereference in playbook.go, and the identical file with
                # this one task replaced uploaded cleanly. One controlled
                # observation on one tenant, so the code stays a warning -- a
                # sub-playbook this bundle cannot see may still be present there,
                # and refusing every unresolvable reference would block correct
                # content. But the consequence is worse than an unverified output
                # and the message now says so.
                f.warn("WARN-011", f"sub-playbook {pname!r} is not resolvable here, so its "
                                   f"outputs cannot be verified. If it is also absent from the "
                                   f"target tenant, the upload has been observed to panic the "
                                   f"server rather than fail validation -- confirm it exists "
                                   f"there before shipping a playbook that calls it", tid)
                builtin_unknown = True

        # Context a task writes without declaring an output.
        # A Set-family automation writes whatever its 'key' argument names, so
        # the path exists only in that argument's value; a data-collection task
        # writes its answers under its form's title. Neither is visible in
        # any output declaration, and a checker blind to them reports a large
        # slice of perfectly good content as referencing nothing.
        if sname in ("Set", "SetAndHandleEmpty", "SetGridField"):
            key_arg = args.get("key")
            if isinstance(key_arg, dict):
                literal = key_arg.get("simple")
                if isinstance(literal, str) and literal.strip():
                    produced.add(literal.strip().split(".")[0])
                    produced.add(literal.strip())
        if sname == "SetMultipleValues":
            # SetMultipleValues has no 'key' argument, which is what this used to read. It writes
            # each comma-separated name in 'keys', under 'parent' when one is given (the index
            # records its arguments as delimiter, keys, parent and values).
            keys_arg, parent_arg = args.get("keys"), args.get("parent")
            parent = parent_arg.get("simple") if isinstance(parent_arg, dict) else None
            parent = parent.strip() if isinstance(parent, str) and "${" not in parent else ""
            if isinstance(keys_arg, dict) and isinstance(keys_arg.get("simple"), str):
                for name_ in keys_arg["simple"].split(","):
                    name_ = name_.strip()
                    if name_ and "${" not in name_:
                        full = f"{parent}.{name_}" if parent else name_
                        produced.add(full)
                        produced.add(full.split(".")[0])
        extend = args.get("extend-context")
        if isinstance(extend, dict) and isinstance(extend.get("simple"), str):
            # `extend-context` copies part of a command's raw response into context, as
            # `Key=path`, several joined by `::`. 394 corpus tasks carry it, and the keys it
            # writes are in no output declaration.
            for pair in extend["simple"].split("::"):
                name_ = pair.split("=", 1)[0].strip()
                if "=" in pair and name_ and "${" not in name_:
                    produced.add(name_)
                    produced.add(name_.split(".")[0])
        if task.get("type") == "collection":
            label = str(inner.get("name") or "").strip()
            if label:
                produced.add(label)
                produced.add(label + ".Answers")
        form = task.get("form")
        if isinstance(form, dict) and form.get("questions"):
            # Answers are stored under the form's TITLE. Measured over the 0.21.0 upstream checkout:
            # of the 277 form tasks whose title differs from the task name, the playbook reads
            # `<title>.Answers` for 227 and `<task name>.Answers` for 5, so both are kept as
            # producers. The scaffolder writes the spec's form title when one is given, so reading
            # only the name made the self-gate refuse a correct read of an author's own form.
            title = str(form.get("title") or "").strip()
            if title:
                produced.add(title)
                produced.add(title + ".Answers")
        for declared in (task.get("results") or []):
            if isinstance(declared, str) and declared.strip():
                produced.add(declared.strip())

        using = args.get("using")
        if isinstance(using, dict) and isinstance(using.get("simple"), str):
            if "${" not in using["simple"] and using["simple"]:
                f.warn("WARN-003", f"hardcoded instance name {using['simple']!r}; bind it to "
                                   f"a playbook input instead", tid)

        def on_op(name, kind, _tid=tid):
            pool = known_transform if kind == "transformer" else known_cond
            if name not in pool:
                code = "WARN-006" if kind == "transformer" else "WARN-005"
                f.warn(code, f"{kind} {name!r} does not appear in the corpus vocabulary", _tid)
        _walk_operators(task, on_op)

    prefixes = set()
    for path_ in produced:
        parts = str(path_).split(".")
        for i in range(1, len(parts) + 1):
            prefixes.add(".".join(parts[:i]))


    input_defs = {str(i.get("key")).strip(): i for i in (pb.get("inputs") or [])
                  if isinstance(i, dict) and i.get("key")}
    declared_inputs = set(input_defs)
    server = _index.server_roots()

    # A playbook's declared OUTPUTS are a promise to whatever calls it, and until
    # now nothing checked them. ERR-015 covers a reference a task READS; there was
    # no check at all on a path the playbook says it WRITES, so a playbook could
    # promise three context paths, deliver one, and lint clean. Two independent
    # authoring runs hit it, one of them declaring a path that nothing among the
    # 13,749 catalogued commands and 1,438 automations produces.
    #
    # It is the same "a name with nothing behind it" failure the bundle already
    # documents one layer down, and for a retrieval playbook -- whose entire
    # purpose IS its outputs -- it is the one most worth having.
    #
    # A WARN rather than an ERROR, and skipped entirely where an unresolvable
    # sub-playbook or an undocumented Builtin is in play, because then the linter
    # cannot prove absence. Same reasoning that downgrades ERR-015 to WARN-010.
    if not builtin_unknown:
        for out in (pb.get("outputs") or []):
            if not isinstance(out, dict):
                continue
            path_ = str(out.get("contextPath") or "").strip()
            if not path_:
                continue
            head_ = path_.split(".")[0]
            # `prefixes` holds every prefix of every produced path, so `path_ in
            # prefixes` already means "some task produces this path or something
            # under it". Testing the HEAD as well, as the reference resolver does,
            # is wrong here and made the check inert: one produced
            # `CrowdStrike.Detection.ID` puts `CrowdStrike` in prefixes and every
            # output under that root passes, which is how the first version of
            # this check found nothing in a playbook that declares a path no
            # catalogued command produces.
            if path_ in prefixes:
                continue
            if head_ in server or head_ in INDICATOR_ROOTS:
                continue
            f.warn("WARN-015", f"declares output {path_!r}, which no task in this "
                               f"playbook produces")
    used_inputs, ref_count = set(), 0
    seen_issue_fields = set()

    for tid, task in sorted(tasks.items()):
        def on_text(text, _tid=tid):
            """A ${...} reference inside a plain string still reads context."""
            nonlocal ref_count
            for path_ in _dt_paths(text):
                ref_count += 1
                head_ = path_.split(".")[0]
                if head_ in ("inputs", "Inputs"):
                    key = path_.split(".", 1)[1].strip() if "." in path_ else ""
                    key = _input_key(key, declared_inputs)
                    if key:
                        used_inputs.add(key)
                    continue
                if path_ in declared_inputs:
                    used_inputs.add(path_)

        def on_ref(node, _tid=tid):
            nonlocal ref_count
            ref_count += 1
            root = _clean_root(node.get("root"))
            if not root:
                return
            head = root.split(".")[0]
            if head in ("inputs", "Inputs"):
                key = root.split(".", 1)[1] if "." in root else str(node.get("accessor") or "")
                key = _input_key(key, declared_inputs)
                if key:
                    used_inputs.add(key)
                    if key not in declared_inputs:
                        f.err("ERR-017", f"references input {key!r}, which the playbook "
                                         f"does not declare", _tid)
                return
            if root in declared_inputs:
                used_inputs.add(root)
                return
            if head in ISSUE_ROOTS:
                # A reference resolves on its ROOT, and `issue` is a server root, so
                # `issue.anything_at_all.[0]` resolves and always will. The accessor
                # names a field only a tenant can confirm, and one that does not exist
                # resolves to blank rather than refusing -- which is how a 32-task
                # playbook shipped as a silent no-op from its first task to its last.
                #
                # This cannot be a check. It is a statement, and it exists because the
                # alternative is worse than saying nothing: binding an input to a
                # guessed name SILENCES WARN-013, so without this the tooling rewards
                # the guess and tells the author the input is now safe.
                accessor = str(node.get("accessor") or "").strip()
                field = issue_field_name(accessor, root)
                if field and field not in seen_issue_fields:
                    seen_issue_fields.add(field)
                    code, tail = issue_field_note(field)
                    f.warn(code, f"binding reads issue field {field!r}, which {tail}", _tid)
                return
            if head in server or root in prefixes or head in prefixes:
                return
            if head in INDICATOR_ROOTS:
                f.warn("WARN-007", f"{root!r} resolves only via the standard indicator "
                                   f"model, not an upstream task in this playbook", _tid)
                return
            if builtin_unknown:
                f.warn("WARN-010", f"{root!r} is produced by no upstream task; it may come "
                                   f"from a Builtin, a sub-playbook, or a command whose "
                                   f"outputs this index does not carry", _tid)
                return
            f.err("ERR-015", f"{root!r} is produced by no upstream task, declared input "
                             f"or server root", _tid)

        def on_operand(path_, relative, _tid=tid):
            """An operand written {value: {simple: path}, iscontext: true}."""
            if path_.startswith("."):
                return
            path_ = _SELECTOR_RE.split(path_, 1)[0].rstrip(". ")
            if not path_:
                return
            if path_.split(".")[0].strip() in ("inputs", "Inputs"):
                # An input is read wherever the operand sits. On a filter's left it appears only
                # under a root that is itself an input (1,364 corpus operands, none under any
                # other root), and it reads that input either way.
                on_ref({"root": path_})
                return
            if relative:
                # Read against the item being filtered. Nothing offline knows an item's
                # fields, so nothing is resolved here and nothing is refused.
                return
            on_ref({"root": path_})
        _walk_complex(task, on_ref, on_text, on_operand)

    for key in sorted(declared_inputs - used_inputs):
        f.err("ERR-016", f"declared input {key!r} is never used by any task")

    # An input with no default resolves to a sentinel, not to an error, and WHICH
    # sentinel depends on the input's shape. A string resolves to the empty string:
    # spliced into a ${...} interpolation it makes a query argument syntactically
    # invalid rather than merely incomplete, and the failure surfaces at the
    # integration as a parse error naming a line the author never wrote. A datetime
    # resolves to the Go zero-time 0001-01-01T00:00:00Z, which is non-empty, parses,
    # and produces no error at all -- so that case cannot be caught downstream by
    # testing the value for emptiness, which is why this check is raised on the
    # DEFAULT being absent rather than on any property of the resolved value.
    # `required` does not save it: required is enforced on a caller passing inputs,
    # and a playbook triggered
    # by an issue has no caller. Bind the default to the trigger instead --
    # {"ctx": "issue.user_name.[0]"} -- or give it a literal. No issue-side name is
    # confirmable offline, which is what WARN-014 says; the binding is still right.
    for key in sorted(declared_inputs):
        spec = input_defs.get(key) or {}
        value = spec.get("value")
        if isinstance(value, dict) and isinstance(value.get("complex"), dict):
            node = value["complex"]
            root = _clean_root(node.get("root")) or ""
            if root.split(".")[0] in ISSUE_ROOTS:
                accessor = str(node.get("accessor") or "").strip()
                field = issue_field_name(accessor, root)
                if field and field not in seen_issue_fields:
                    seen_issue_fields.add(field)
                    code, tail = issue_field_note(field)
                    f.warn(code, f"input {key!r} defaults to issue field {field!r}, "
                                 f"which {tail}")

    for key in sorted(used_inputs & declared_inputs):
        spec = input_defs.get(key) or {}
        if not _default_resolves_empty(spec.get("value")):
            continue
        f.warn("WARN-013", f"input {key!r} has no default that resolves to anything, "
                           f"so it takes the platform's sentinel for its shape "
                           f"unless a caller supplies it -- the empty string for a "
                           f"string, the zero-time 0001-01-01T00:00:00Z for a "
                           f"datetime, which is non-empty and parses; "
                           f"a playbook started from an issue has no caller")

    # ---- layout
    positions = {}
    for tid, task in sorted(tasks.items()):
        view = task.get("view")
        try:
            pos = json.loads(view)["position"]
            positions[tid] = (pos["x"], pos["y"])
        except Exception:
            f.err("ERR-019", "view is not parseable position JSON", tid)
    backward = 0
    for tid, task in tasks.items():
        for targets in (task.get("nexttasks") or {}).values():
            for target in (targets or []):
                target = str(target)
                if tid in positions and target in positions:
                    if positions[target][1] <= positions[tid][1]:
                        backward += 1
    if backward:
        f.warn("WARN-004", f"{backward} edge(s) do not point downward; the corpus is "
                           f"99.9 per cent forward-flowing, so this reads as a tangle")
    overlapping = collections.defaultdict(list)
    for tid, point in positions.items():
        overlapping[point].append(tid)
    for point, ids in sorted(overlapping.items()):
        if len(ids) > 1:
            f.warn("WARN-012", f"tasks {sorted(ids)} are all drawn at {point}; a task "
                               f"stacked on another is invisible, not merely untidy")

    return f, {"tasks": len(tasks), "inputs": len(declared_inputs),
               "context_refs": ref_count}


def main(argv):
    ap = argparse.ArgumentParser(description="Lint a Cortex XSOAR / XSIAM playbook.")
    ap.add_argument("paths", nargs="*", help="playbook YAML files")
    ap.add_argument("--json", action="store_true", help="JSON on stdout")
    ap.add_argument("--list-codes", action="store_true", help="list check codes")
    ap.add_argument("--laws", action="store_true",
                    help="print the law register and what enforces each law")
    args = ap.parse_args(argv[1:])

    if args.list_codes:
        for code in sorted(CODES):
            print(f"{code}  {CODES[code]}")
        return 0
    if args.laws:
        width = max(len(v[0]) for v in LAWS.values())
        for law in sorted(LAWS, key=lambda k: int(k[1:])):
            statement, codes = LAWS[law]
            print(f"{law:<4} {statement:<{width}}  {', '.join(codes)}")
        print()
        for law in sorted(LAWS_UNENFORCED, key=lambda k: int(k[1:])):
            statement, why = LAWS_UNENFORCED[law]
            print(f"{law:<4} {statement}")
            print(f"     NOT ENFORCED. {why}")
        return 0
    if not args.paths:
        ap.print_help()
        return 1

    exit_code, payload = 0, []
    for path in args.paths:
        findings, stats = lint(path)
        payload.append({"file": path, "stats": stats, "findings": findings.items})
        if findings.errors:
            exit_code = 1
        if args.json:
            continue
        print("=" * 68)
        print(f"LINT {path}")
        print("=" * 68)
        if stats:
            print(f"tasks: {stats['tasks']}   inputs: {stats['inputs']}   "
                  f"context references: {stats['context_refs']}")
        for item in findings.items:
            where = f" task {item['task']}" if item["task"] else ""
            print(f"  [{item['severity']:5}] {item['code']:<9}{where:>9}  {item['message']}")
        n_err, n_warn = len(findings.errors), len(findings.warnings)
        tag = "[OK]" if not n_err else "[FAIL]"
        print(f"\n{tag} {n_err} error(s), {n_warn} warning(s)\n")
    if args.json:
        print(json.dumps(payload, indent=1))
    return exit_code


if __name__ == "__main__":
    sys.exit(main(sys.argv))
