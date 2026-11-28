# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Shared loaders for the shipped assets.

Keeps asset paths, the gzip handling and the resolution rules in one place so
the lookup, lint and scaffold scripts cannot drift apart on what counts as a
real command or a deprecated one.
"""

from __future__ import annotations

import gzip
import json
from pathlib import Path

_CACHE = {}


def bundle_root():
    """Walk upward from this file to the directory holding SKILL.md."""
    here = Path(__file__).resolve().parent
    for candidate in (here, *here.parents):
        if (candidate / "SKILL.md").is_file():
            return candidate
    return here.parent


def _asset(name):
    return bundle_root() / "assets" / name


def _expand(index):
    """Expand the compact on-disk index into the shape callers expect.

    The shipped index is stored compactly, and every reader outside this
    function sees the same records it always saw. Two transforms are undone
    here and nowhere else:

    ``a``  a list of argument names, with the required and array names carried
           separately in ``r`` and ``arr``. Most arguments are neither -- 27 per
           cent are required and 9 per cent are arrays -- so storing a flag pair
           per argument spent most of its bytes saying "no" twice.
    ``o``  outputs factored by their common parent, ``{"CheckPhish.URL":
           ["url", "status"]}`` rather than the full paths repeated.

    A record marked ``thin`` carries no ``a`` or ``o`` at all. See
    ``references/command-index.md`` for which commands those are and why.
    """
    for section in ("commands", "scripts"):
        for record in index.get(section, {}).values():
            # A false flag is omitted on disk and restored here. Callers have
            # always been able to read record["d"] directly, and the compaction
            # is not a licence to change what a record looks like in memory.
            record["d"] = bool(record.get("d"))
            args = record.get("a")
            if isinstance(args, list):
                required = set(record.pop("r", ()) or ())
                arrays = set(record.pop("arr", ()) or ())
                record["a"] = {
                    name: {"r": name in required, "arr": name in arrays}
                    for name in args
                }
            outputs = record.get("o")
            if isinstance(outputs, dict):
                flat = []
                for parent, leaves in outputs.items():
                    flat.extend(f"{parent}.{leaf}" if parent else leaf
                                for leaf in leaves)
                record["o"] = sorted(flat)
    return index


def load_index():
    """The integration command and automation script index."""
    if "index" not in _CACHE:
        with gzip.open(_asset("command_index.json.gz"), "rb") as fh:
            raw = json.loads(fh.read().decode("utf-8"))
        _CACHE["index"] = _expand(raw) if raw.get("_meta", {}).get(
            "schema_version", 1) >= 2 else raw
    return _CACHE["index"]


def is_thin(name):
    """True when the index knows the command EXISTS but carries no detail.

    The shipped index keeps full arguments and outputs for every brand any real
    playbook has ever called, and existence only for the rest. A thin record
    still proves the command is real, which is the property that stops an
    invented name; it cannot answer what the command takes or returns. Checks
    that would read those fields must skip a thin record rather than conclude
    the command takes nothing and returns nothing.
    """
    record = get_command(name)
    return bool(record and record.get("thin"))


def load_builtins():
    """Server-side Builtin commands, generic arguments and server roots."""
    if "builtins" not in _CACHE:
        _CACHE["builtins"] = json.loads(
            _asset("builtin_commands.json").read_text(encoding="utf-8"))
    return _CACHE["builtins"]


def load_operators():
    """Condition / filter / transformer vocabularies and reserved branch keys."""
    if "operators" not in _CACHE:
        _CACHE["operators"] = json.loads(
            _asset("operators.json").read_text(encoding="utf-8"))
    return _CACHE["operators"]


def load_task_defaults():
    """Per-task-type emission defaults and the layout geometry."""
    if "defaults" not in _CACHE:
        _CACHE["defaults"] = json.loads(
            _asset("task_defaults.json").read_text(encoding="utf-8"))
    return _CACHE["defaults"]


# ------------------------------------------------------------- resolution

def split_script(script):
    """Split a task's ``script`` field into (brand, command).

    An empty brand means the task runs whichever enabled integration provides
    the command, which is the portable form and the one to prefer.
    """
    if script is None:
        return None, None
    text = str(script)
    if "|||" not in text:
        return None, text
    brand, _, command = text.partition("|||")
    return brand, command


def get_command(name):
    """Return the index record for an integration command, or None."""
    return load_index()["commands"].get(name)


def get_script(name):
    """Return the index record for an automation script, or None."""
    return load_index()["scripts"].get(name)


def get_builtin(name):
    """Return the record for a Builtin server command, or None."""
    return load_builtins()["commands"].get(name)


def is_deprecated(name):
    """True when every brand providing the command has deprecated it.

    A command deprecated by one brand but live in another is not deprecated:
    the task does not name a brand, so the live one can serve it.
    """
    rec = get_command(name)
    return bool(rec and rec.get("d"))


def replacement_for(name):
    """The live command that supersedes a deprecated one, where derivable.

    Derived at build time by token overlap within the same brand, which is
    how vendors actually rename: xdr-isolate-endpoint became
    xdr-endpoint-isolate, the same words in a different order. Returns None
    when no confident successor exists, which is not the same as there being
    none -- check the vendor documentation before concluding that.
    """
    rec = get_command(name)
    return rec.get("x") if rec else None


def live_commands(prefix=None):
    """Every non-deprecated command, optionally filtered by prefix."""
    out = []
    for name, rec in load_index()["commands"].items():
        if rec.get("d"):
            continue
        if prefix and not name.startswith(prefix):
            continue
        out.append(name)
    return sorted(out)


def generic_arguments():
    """Arguments the server accepts on any command."""
    return set(load_builtins()["generic_arguments"]["names"])


def server_roots():
    """Context roots the server provides with no task producing them."""
    return set(load_builtins()["server_context_roots"]["names"])


def outputs_of(name):
    """Output context paths for a command, script or Builtin."""
    rec = get_command(name)
    if rec:
        return list(rec.get("o") or [])
    rec = get_script(name)
    if rec:
        return list(rec.get("o") or [])
    rec = get_builtin(name)
    if rec:
        return list(rec.get("outputs") or [])
    return []


def arguments_of(name):
    """Declared argument names for a command, script or Builtin."""
    rec = get_command(name) or get_script(name)
    if rec:
        return set(rec.get("a") or {})
    rec = get_builtin(name)
    if rec:
        return set(rec.get("args") or [])
    return set()


def required_arguments(name):
    """Required argument names, only where the command has a single brand.

    Across brands the union is meaningless: the generic ``file`` reputation
    command is provided by 85 integrations, and one of them marking an
    argument required does not make it required of the command. Returns an
    empty set rather than a misleading one in that case.
    """
    rec = get_command(name)
    if not rec:
        rec = get_script(name)
        if not rec:
            return set()
        return {a for a, m in (rec.get("a") or {}).items() if m.get("r")}
    if len(set(rec.get("b") or [])) != 1:
        return set()
    if rec.get("thin"):
        return set()
    return {a for a, m in (rec.get("a") or {}).items() if m.get("r")}
