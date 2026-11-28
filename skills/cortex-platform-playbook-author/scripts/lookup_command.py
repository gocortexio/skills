#!/usr/bin/env python3
# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""lookup_command.py <command> [command ...]
   lookup_command.py --search <substring>       (find a command by name)
   lookup_command.py --brand <text>             (every command of each brand whose
                                                 recorded name contains the text)
   lookup_command.py --produces <context.path>  (what writes this context path)
   lookup_command.py --script <name>            (an automation script)

Resolve a command against the shipped index before writing a task that calls
it. Returns the brands that provide it, its arguments (marking the required
ones), and the context paths it writes, so a task can be wired to real
argument names and its downstream references can be checked.

Deprecated commands are EXCLUDED from search and brand listings, and a direct
lookup of one is reported as an error naming the live replacement where the
index carries it. This is deliberate: a deprecated command still resolves and
still runs, so nothing downstream fails loudly, and the name is usually only
a word-order away from the live one -- xdr-isolate-endpoint against
xdr-endpoint-isolate. Guessing from memory picks the wrong one about as often
as the right one.

JSON on stdout with --json. Exit 0 when every lookup resolved to a live
command, 1 when one did not.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import _index  # noqa: E402


def _describe(name):
    rec = _index.get_command(name)
    if rec:
        args = rec.get("a") or {}
        required = sorted(_index.required_arguments(name))
        multi = len(set(rec.get("b") or [])) > 1
        return {
            "name": name,
            "kind": "command",
            "deprecated": bool(rec.get("d")),
            "replacement": rec.get("x"),
            "brands": sorted(set(rec.get("b") or [])),
            "required_arguments": required,
            "required_unknown": multi,
            "arguments": sorted(args),
            "array_arguments": sorted(a for a, m in args.items() if m.get("arr")),
            "outputs": sorted(rec.get("o") or []),
            "detail_shipped": not rec.get("thin"),
        }
    rec = _index.get_builtin(name)
    if rec:
        return {
            "name": name, "kind": "builtin", "deprecated": False,
            "brands": ["Builtin"],
            "required_arguments": [], "required_unknown": False,
            "arguments": sorted(rec.get("args") or []),
            "open_arguments": bool(rec.get("open_args")),
            "outputs": sorted(rec.get("outputs") or []),
            "outputs_unknown": bool(rec.get("outputs_unknown")),
        }
    rec = _index.get_script(name)
    if rec:
        args = rec.get("a") or {}
        return {
            "name": name, "kind": "script", "deprecated": bool(rec.get("d")),
            "brands": [], "required_arguments": sorted(_index.required_arguments(name)),
            "required_unknown": False, "arguments": sorted(args),
            "array_arguments": sorted(a for a, m in args.items() if m.get("arr")),
            "outputs": sorted(rec.get("o") or []),
        }
    return None


def _near(name, limit=8):
    idx = _index.load_index()
    parts = [p for p in name.replace("_", "-").split("-") if p]
    scored = []
    for cand, rec in idx["commands"].items():
        if rec.get("d"):
            continue
        hits = sum(1 for p in parts if p in cand)
        if hits:
            scored.append((hits, -len(cand), cand))
    scored.sort(reverse=True)
    return [c for _, _, c in scored[:limit]]


def _print_human(info, name):
    if info is None:
        print(f"[FAIL] {name}: not in the index")
        near = _near(name)
        if near:
            print(f"       nearest live commands: {', '.join(near)}")
        return False
    if info["deprecated"]:
        print(f"[FAIL] {name}: DEPRECATED, do not use it")
        if info.get("replacement"):
            print(f"       live replacement: {info['replacement']}")
        else:
            print("       no replacement derivable; check the vendor documentation")
        return False
    print(f"[OK] {name}  ({info['kind']})")
    if info["brands"]:
        shown = ", ".join(info["brands"][:4])
        more = f" (+{len(info['brands'])-4} more)" if len(info["brands"]) > 4 else ""
        print(f"     brands:   {shown}{more}")
    if info.get("open_arguments"):
        print("     arguments: OPEN (incident / alert / indicator field names)")
    if info["required_arguments"]:
        print(f"     required: {', '.join(info['required_arguments'])}")
    elif info.get("required_unknown"):
        print("     required: not determinable (many brands provide this command;"
              " check the brand you intend to run)")
    args = info["arguments"]
    if args:
        shown = ", ".join(args[:16])
        more = f" ... (+{len(args)-16} more)" if len(args) > 16 else ""
        print(f"     arguments: {shown}{more}")
    if info.get("detail_shipped") is False:
        # Existence is confirmed and that is the half that matters: the name is
        # real. Saying nothing here would read as "takes nothing, returns
        # nothing", which is the silent-wrong-answer this bundle polices.
        print("     arguments: NOT SHIPPED for this brand -- the index confirms the command")
        print("                exists but carries no detail for it. Re-derive with")
        print("                tools/build_assets.py --content, or read the vendor YAML.")
        print("     outputs:  NOT SHIPPED (same reason)")
        return True
    outs = info["outputs"]
    if outs:
        shown = ", ".join(outs[:12])
        more = f" ... (+{len(outs)-12} more)" if len(outs) > 12 else ""
        print(f"     outputs:  {shown}{more}")
    elif info.get("outputs_unknown"):
        print("     outputs:  not documented for this Builtin; it may still write context")
    else:
        print("     outputs:  none (writes no context)")
    return True


def main(argv):
    ap = argparse.ArgumentParser(
        description="Resolve commands against the shipped index.")
    ap.add_argument("names", nargs="*", help="command names to resolve")
    ap.add_argument("--search", help="find live commands whose name contains this")
    ap.add_argument("--brand", help="list every live command of each brand whose "
                    "recorded name contains this, case-insensitively; take "
                    "the name from a direct lookup's brands: line")
    ap.add_argument("--produces", help="which commands write this context path")
    ap.add_argument("--script", action="append", default=[],
                    help="resolve an automation script by name")
    ap.add_argument("--json", action="store_true", help="JSON on stdout")
    args = ap.parse_args(argv[1:])

    if args.search:
        idx = _index.load_index()
        hits = sorted(n for n, r in idx["commands"].items()
                      if args.search.lower() in n.lower() and not r.get("d"))
        if args.json:
            print(json.dumps({"search": args.search, "commands": hits}, indent=1))
        else:
            print(f"[OK] {len(hits)} live command(s) matching {args.search!r}")
            for h in hits[:60]:
                print(f"     {h}")
            if len(hits) > 60:
                print(f"     ... and {len(hits)-60} more")
        return 0

    if args.brand:
        idx = _index.load_index()
        hits = sorted(n for n, r in idx["commands"].items()
                      if not r.get("d")
                      and any(args.brand.lower() in b.lower() for b in (r.get("b") or [])))
        if args.json:
            print(json.dumps({"brand": args.brand, "commands": hits}, indent=1))
        else:
            print(f"[OK] {len(hits)} live command(s) for brand matching {args.brand!r}")
            for h in hits:
                print(f"     {h}")
        return 0

    if args.produces:
        idx = _index.load_index()
        want = args.produces
        hits = []
        for n, r in idx["commands"].items():
            if r.get("d"):
                continue
            for o in (r.get("o") or []):
                if o == want or o.startswith(want + "."):
                    hits.append(n)
                    break
        for n, r in idx["scripts"].items():
            for o in (r.get("o") or []):
                if o == want or o.startswith(want + "."):
                    hits.append(n)
                    break
        hits = sorted(set(hits))
        if args.json:
            print(json.dumps({"produces": want, "written_by": hits}, indent=1))
        else:
            print(f"[OK] {len(hits)} live producer(s) of {want!r}")
            for h in hits[:40]:
                print(f"     {h}")
            if len(hits) > 40:
                print(f"     ... and {len(hits)-40} more")
        return 0

    targets = list(args.names) + list(args.script)
    if not targets:
        ap.print_help()
        return 1

    results, failed = [], False
    for name in targets:
        info = _describe(name)
        results.append(info or {"name": name, "found": False})
        if args.json:
            if info is None:
                results[-1]["nearest"] = _near(name)
        else:
            if not _print_human(info, name):
                failed = True
            print()
    if args.json:
        print(json.dumps(results, indent=1))
        failed = any(r.get("found") is False or r.get("deprecated") for r in results)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
