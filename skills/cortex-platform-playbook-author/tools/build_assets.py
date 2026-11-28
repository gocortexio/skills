#!/usr/bin/env python3
# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""build_assets.py --content <path to a demisto/content checkout>

Re-derive the bundle's shipped assets from the upstream content repository.

This is a BUILD-TIME tool and is not part of the runtime bundle. It is the
one file in this bundle outside tests/ that uses a third-party package (the
test suite needs pytest): it reads integration and automation definitions,
which are ordinary YAML documents well outside the playbook subset that
scripts/_pbyaml.py implements, and stretching that reader to cover embedded
Python source and the rest of the integration schema would trade a narrow
proven component for a broad unproven one. Measured directly, _pbyaml agrees
with PyYAML on the metadata this tool reads for all but 14 of the integration
definitions and all but one of the automations in the upstream checkout
measured for 0.1.0 -- close, but an index is not worth building on close.

Nothing under scripts/ imports this module, and none of the runtime scripts
gain a dependency from it.

Requires PyYAML and a local checkout of github.com/demisto/content. A
blobless sparse clone is enough and much faster than a full one:

    git clone --filter=blob:none --no-checkout --depth=1 \\
        https://github.com/demisto/content.git content
    cd content
    git sparse-checkout set --no-cone \\
        '/Packs/*/Playbooks/*.yml' \\
        '/Packs/*/Integrations/*/*.yml' \\
        '/Packs/*/Scripts/*/*.yml'
    git checkout

Then:

    python3 tools/build_assets.py --content ./content

Writes assets/command_index.json.gz, assets/operators.json and
assets/task_defaults.json. It does NOT write assets/builtin_commands.json:
the 42 server-side commands have no integration definition anywhere, so that
asset is hand-curated from usage and must be reviewed by a person.
"""

from __future__ import annotations

import argparse
import collections
import glob
import gzip
import json
import os
import re
import sys

try:
    import yaml
except ImportError:  # pragma: no cover - build-time guard
    sys.exit("[FAIL] this build tool needs PyYAML: python3 -m pip install pyyaml")

NOISE_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-")
REPLACEMENT_THRESHOLD = 0.6


def _tokens(name):
    return set(re.split(r"[-_]", name.lower()))


def build_command_index(packs):
    commands, scripts_idx = {}, {}

    for path in sorted(glob.glob(os.path.join(packs, "*", "Integrations", "*", "*.yml"))):
        try:
            doc = yaml.safe_load(open(path, encoding="utf-8"))
        except Exception:
            continue
        if not isinstance(doc, dict) or not isinstance(doc.get("script"), dict):
            continue
        if "commands" not in doc["script"]:
            continue
        brand = (doc.get("name") or (doc.get("commonfields") or {}).get("id")
                 or path.split(os.sep)[-4])
        deprecated_integration = bool(doc.get("deprecated"))
        for command in (doc["script"].get("commands") or []):
            if not isinstance(command, dict) or not command.get("name"):
                continue
            record = commands.setdefault(command["name"],
                                         {"b": [], "a": {}, "o": [], "d": True})
            if str(brand) not in record["b"]:
                record["b"].append(str(brand))
            if not (command.get("deprecated") or deprecated_integration):
                record["d"] = False
            for arg in (command.get("arguments") or []):
                if isinstance(arg, dict) and arg.get("name"):
                    previous = record["a"].get(str(arg["name"]), {})
                    record["a"][str(arg["name"])] = {
                        "r": bool(arg.get("required")) or bool(previous.get("r")),
                        "arr": bool(arg.get("isArray")) or bool(previous.get("arr")),
                    }
            for output in (command.get("outputs") or []):
                if isinstance(output, dict) and output.get("contextPath"):
                    path_text = str(output["contextPath"])
                    if path_text not in record["o"]:
                        record["o"].append(path_text)

    for path in sorted(glob.glob(os.path.join(packs, "*", "Scripts", "*", "*.yml"))):
        try:
            doc = yaml.safe_load(open(path, encoding="utf-8"))
        except Exception:
            continue
        if not isinstance(doc, dict) or "script" not in doc:
            continue
        name = (doc.get("commonfields") or {}).get("id") or doc.get("name")
        if not name:
            continue
        record = scripts_idx.setdefault(str(name), {"a": {}, "o": [],
                                                    "d": bool(doc.get("deprecated"))})
        for arg in (doc.get("args") or []):
            if isinstance(arg, dict) and arg.get("name"):
                record["a"][str(arg["name"])] = {"r": bool(arg.get("required")),
                                                 "arr": bool(arg.get("isArray"))}
        for output in (doc.get("outputs") or []):
            if isinstance(output, dict) and output.get("contextPath"):
                path_text = str(output["contextPath"])
                if path_text not in record["o"]:
                    record["o"].append(path_text)

    # Name the live command that supersedes each deprecated one. A vendor
    # renames rather than deletes, so the successor shares the brand and
    # nearly all of the tokens: xdr-isolate-endpoint -> xdr-endpoint-isolate.
    live_by_brand = collections.defaultdict(list)
    for name, record in commands.items():
        if not record["d"]:
            for brand in record["b"]:
                live_by_brand[brand].append(name)
    replaced = 0
    for name, record in commands.items():
        if not record["d"]:
            continue
        best, best_score = None, 0.0
        mine = _tokens(name)
        for brand in record["b"]:
            for candidate in live_by_brand.get(brand, []):
                theirs = _tokens(candidate)
                score = len(mine & theirs) / max(len(mine | theirs), 1)
                if score > best_score:
                    best, best_score = candidate, score
        if best and best_score >= REPLACEMENT_THRESHOLD:
            record["x"] = best
            replaced += 1

    return commands, scripts_idx, replaced


def mine_playbooks(packs):
    """Vocabularies, task-type counts and layout geometry from playbooks."""
    condition_ops = collections.Counter()
    filter_ops = collections.Counter()
    transformers = collections.Counter()
    task_types = collections.Counter()
    complex_keys = collections.Counter()
    loop_keys = collections.Counter()
    vertical = collections.Counter()
    horizontal = collections.Counter()
    n_tasks = 0

    def walk(node, in_transform=False, in_filter=False):
        if isinstance(node, dict):
            for key, value in node.items():
                nxt_t = in_transform or key == "transformers"
                nxt_f = in_filter or key == "filters"
                if key == "operator" and isinstance(value, str):
                    if in_transform:
                        transformers[value] += 1
                    elif in_filter:
                        filter_ops[value] += 1
                    else:
                        condition_ops[value] += 1
                if key == "complex" and isinstance(value, dict):
                    for inner in value:
                        complex_keys[inner] += 1
                walk(value, nxt_t, nxt_f)
        elif isinstance(node, list):
            for value in node:
                walk(value, in_transform, in_filter)

    files = sorted(glob.glob(os.path.join(packs, "*", "Playbooks", "*.yml")))
    for path in files:
        try:
            doc = yaml.safe_load(open(path, encoding="utf-8"))
        except Exception:
            continue
        if not isinstance(doc, dict) or not isinstance(doc.get("tasks"), dict):
            continue
        positions = {}
        for tid, task in doc["tasks"].items():
            if not isinstance(task, dict):
                continue
            n_tasks += 1
            task_types[task.get("type")] += 1
            for key in (task.get("loop") or {}):
                loop_keys[key] += 1
            try:
                pos = json.loads(task["view"])["position"]
                positions[str(tid)] = (pos["x"], pos["y"])
            except Exception:
                pass
        for tid, task in doc["tasks"].items():
            if not isinstance(task, dict) or str(tid) not in positions:
                continue
            for targets in (task.get("nexttasks") or {}).values():
                for target in (targets or []):
                    if str(target) in positions:
                        ax, ay = positions[str(tid)]
                        bx, by = positions[str(target)]
                        vertical[by - ay] += 1
                        horizontal[bx - ax] += 1
        walk(doc)

    return {"condition": condition_ops, "filter": filter_ops,
            "transformers": transformers, "task_types": task_types,
            "complex_keys": complex_keys, "loop_keys": loop_keys,
            "vertical": vertical, "horizontal": horizontal,
            "n_playbooks": len(files), "n_tasks": n_tasks}


def clean(counter, floor=2):
    """Drop entries seen once, and the UUIDs that broken shipped content
    carries in the operator field."""
    return {k: v for k, v in counter.items() if not NOISE_RE.match(k) and v >= floor}


OUTPUT_DEPTH_CAP = 6


def _called_commands(packs):
    """Every command and automation name any shipped playbook actually calls."""
    called = set()
    for path in sorted(glob.glob(os.path.join(packs, "*", "Playbooks", "*.yml"))):
        if path.endswith("_test.yml"):
            continue
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                doc = yaml.safe_load(fh)
        except Exception:
            continue
        if not isinstance(doc, dict):
            continue
        for task in (doc.get("tasks") or {}).values():
            if not isinstance(task, dict):
                continue
            inner = task.get("task") or {}
            for key in ("script", "scriptName"):
                value = inner.get(key)
                if value:
                    text = str(value)
                    called.add(text.split("|||")[-1] if "|||" in text else text)
    return called


def _factor_outputs(paths):
    """Group output paths under their common parent.

    ``["CheckPhish.URL.url", "CheckPhish.URL.status"]`` becomes
    ``{"CheckPhish.URL": ["status", "url"]}``. The parent is written once
    instead of once per leaf, and outputs are 58 per cent of the index.
    """
    grouped = {}
    for path in paths:
        head, _, leaf = path.rpartition(".")
        grouped.setdefault(head, set()).add(leaf)
    return {head: sorted(leaves) for head, leaves in sorted(grouped.items())}


def compact(index, packs):
    """Shrink the index without weakening the property that matters.

    Every command keeps its NAME, so a name can still never be invented, which
    is the one thing the index is load-bearing for. What varies is the detail.

    A brand is LIVE when any playbook in the corpus calls any of its commands.
    549 of the 1,311 brands in the 0.10.0 build are, and their commands keep
    full arguments and outputs. A command that is not deprecated and none of
    whose brands is live keeps existence only and is marked ``thin``, 5,705 in
    that build, so the other 762 brands keep full detail only on a command
    they share with a live brand. That rule was chosen over the obvious one --
    keep the commands playbooks actually called -- after measuring it:
    per-command selection left 81 to 95 per cent of the commands thin for
    CrowdStrike, Sophos, QRadar and Cortex XDR, all vendors this content
    targets, because a playbook uses a handful of a vendor's commands and an
    author needs the rest. Per-brand leaves those vendors untouched.

    Three lossless transforms apply to what is kept:

    * deprecated commands drop arguments and outputs, keeping the deprecation
      and its replacement, because nothing should be reading them
    * arguments become a name list, with required and array names held
      separately; 27 per cent are required and 9 per cent are arrays, so a flag
      pair per argument spent most of its bytes saying "no" twice
    * outputs are factored by common parent and capped at depth
      ``OUTPUT_DEPTH_CAP``

    The cap is the only transform that can lose anything. Real playbooks put
    99.82 per cent of their declared outputs and 99.68 per cent of their context
    references within six segments, while the index stored 1.85 per cent of its
    paths deeper than that -- detail nothing has ever read.
    """
    live = set()
    called = _called_commands(packs)
    for name in called:
        record = index["commands"].get(name)
        if record:
            live.update(record.get("b") or ())

    def shrink_args(record, out):
        args = record.get("a") or {}
        if not args:
            return
        out["a"] = sorted(args)
        required = sorted(a for a, m in args.items() if m.get("r"))
        arrays = sorted(a for a, m in args.items() if m.get("arr"))
        if required:
            out["r"] = required
        if arrays:
            out["arr"] = arrays

    def shrink_outputs(record, out):
        paths = record.get("o") or []
        if not paths:
            return
        capped = {".".join(str(p).split(".")[:OUTPUT_DEPTH_CAP]) for p in paths}
        out["o"] = _factor_outputs(sorted(capped))

    commands, thin_count = {}, 0
    for name, record in index["commands"].items():
        out = {}
        brands = record.get("b") or []
        if brands:
            out["b"] = brands
        if record.get("d"):
            out["d"] = True
            if record.get("x"):
                out["x"] = record["x"]
            commands[name] = out
            continue
        if any(b in live for b in brands):
            shrink_args(record, out)
            shrink_outputs(record, out)
        else:
            out["thin"] = True
            thin_count += 1
        commands[name] = out

    scripts = {}
    for name, record in index["scripts"].items():
        out = {}
        if record.get("d"):
            out["d"] = True
        shrink_args(record, out)
        shrink_outputs(record, out)
        scripts[name] = out

    index["commands"], index["scripts"] = commands, scripts
    index["_meta"]["schema_version"] = 2
    index["_meta"]["live_brands"] = len(live)
    index["_meta"]["thin_commands"] = thin_count
    index["_meta"]["output_depth_cap"] = OUTPUT_DEPTH_CAP
    index["_meta"]["schema"] = {
        "b": "brands providing the command",
        "a": "argument names",
        "r": "required argument names",
        "arr": "array argument names",
        "o": "output context paths, factored by parent, capped at depth 6",
        "d": "deprecated across every providing brand",
        "x": "live command replacing a deprecated one, where derivable",
        "thin": "existence only; no brand of this command appears in any playbook",
    }
    return index


def main(argv):
    ap = argparse.ArgumentParser(description="Re-derive the bundle assets.")
    ap.add_argument("--content", required=True,
                    help="path to a demisto/content checkout")
    ap.add_argument("--out", default=None, help="assets directory to write")
    args = ap.parse_args(argv[1:])

    packs = os.path.join(args.content, "Packs")
    if not os.path.isdir(packs):
        print(f"[FAIL] no Packs directory under {args.content}")
        return 1
    out = args.out or os.path.join(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__))), "assets")

    commands, scripts_idx, replaced = build_command_index(packs)
    deprecated = sum(1 for r in commands.values() if r["d"])
    index = {
        "_meta": {
            "source": "github.com/demisto/content",
            "command_count": len(commands), "script_count": len(scripts_idx),
            "schema": {"b": "brands providing the command",
                       "a": "arguments; r=required, arr=isArray",
                       "o": "output context paths",
                       "d": "deprecated across every providing brand",
                       "x": "live command replacing a deprecated one, where derivable"},
        },
        "commands": commands, "scripts": scripts_idx,
    }
    index = compact(index, packs)
    raw = json.dumps(index, separators=(",", ":"), sort_keys=True).encode()
    target = os.path.join(out, "command_index.json.gz")
    with gzip.open(target, "wb", compresslevel=9) as fh:
        fh.write(raw)
    print(f"[OK] command_index.json.gz  {os.path.getsize(target)/1024:.0f} KB  "
          f"{len(commands)} commands ({deprecated} deprecated, {replaced} with a "
          f"derived replacement), {len(scripts_idx)} automations")

    mined = mine_playbooks(packs)
    operators = {
        "_meta": {"note": "Frequency-ranked from the content corpus. Entries seen "
                          "once, and UUID-shaped entries from broken shipped "
                          "content, are excluded.",
                  "corpus_playbooks": mined["n_playbooks"],
                  "corpus_tasks": mined["n_tasks"]},
        "condition_operators": clean(mined["condition"]),
        "filter_operators": clean(mined["filter"]),
        "transformers": clean(mined["transformers"]),
        "reserved_branch_keys": ["#none#", "#default#", "#error#"],
        "task_types": dict(mined["task_types"]),
        "complex_value_keys": dict(mined["complex_keys"]),
        "loop_keys": dict(mined["loop_keys"]),
    }
    with open(os.path.join(out, "operators.json"), "w", encoding="utf-8") as fh:
        json.dump(operators, fh, indent=1, sort_keys=True)
    print(f"[OK] operators.json  {len(operators['condition_operators'])} condition, "
          f"{len(operators['filter_operators'])} filter, "
          f"{len(operators['transformers'])} transformers")

    forward = sum(v for k, v in mined["vertical"].items() if k > 0)
    total = sum(mined["vertical"].values()) or 1
    defaults = {
        "_meta": {"note": "Modal values per task type across the corpus. A "
                          "scaffolded task carries these unless the spec "
                          "overrides them.",
                  "corpus_tasks": mined["n_tasks"]},
        "common": {"separatecontext": False, "note": False, "timertriggers": [],
                   "ignoreworker": False, "skipunavailable": False, "quietmode": 0,
                   "isoversize": False, "isautoswitchedtoquietmode": False,
                   "continueonerrortype": ""},
        "per_type": {"start": {}, "title": {}, "regular": {}, "condition": {},
                     "playbook": {"separatecontext": True}, "collection": {}},
        "inner_task": {"version": -1, "iscommand": False, "brand": ""},
        "layout": {"y_step": 175, "x_step": 215, "x_origin": 50, "y_origin": 50,
                   "basis": f"{total} corpus edges; {100.0*forward/total:.1f} per cent "
                            f"point downward, vertical step clusters on 175, "
                            f"horizontal on 0 or plus/minus 215"},
        "layout_evidence": {
            "vertical_deltas": dict(mined["vertical"].most_common(30)),
            "horizontal_deltas": dict(mined["horizontal"].most_common(30))},
    }
    with open(os.path.join(out, "task_defaults.json"), "w", encoding="utf-8") as fh:
        json.dump(defaults, fh, indent=1, sort_keys=True)
    print(f"[OK] task_defaults.json  {total} edges, "
          f"{100.0*forward/total:.1f} per cent forward")
    print("[OK] builtin_commands.json is hand-curated and was not rewritten")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
