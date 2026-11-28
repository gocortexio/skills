<!--
SPDX-FileCopyrightText: GoCortexIO
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Worked example: malware response on an endpoint

One walkthrough from a described workflow to a lint-clean file. The spec is [assets/example_spec.json](../assets/example_spec.json); running it reproduces the playbook exactly.

## Step 1: establish the shape

The scenario is the download-then-beacon sequence: a file arrives from a destination with no history, executes, and the host then starts communicating with a second destination that also has no history. It maps to MITRE ATT&CK T1105 (Ingress Tool Transfer) and T1071 (Application Layer Protocol).

That gives the response its two enrichment legs -- the file and the destination -- and the decision between them. Written as a task list before any YAML:

```
triage      -> is Cortex XDR available, resolve the endpoint
enrich      -> reputation of the file, reputation of the destination (parallel)
decide      -> malicious?
contain     -> block the hash, then isolate (gated on an input)
close       -> as malicious, or as benign
```

Two things fix the rest of the shape: the first task reads a hostname, and the last task closes an incident.

## Step 2: resolve every command first

Before drafting. This is where the errors are.

```sh
python3 scripts/lookup_command.py xdr-isolate-endpoint
```

```
[FAIL] xdr-isolate-endpoint: DEPRECATED, do not use it
       live replacement: xdr-endpoint-isolate
```

The command that comes to mind first is the dead one. The live one is the same three words in a different order.

```sh
python3 scripts/lookup_command.py xdr-endpoint-isolate xdr-blocklist-files
```

```
[OK] xdr-endpoint-isolate  (command)
     brands:   Cortex XDR - IR
     required: endpoint_id
     outputs:  PaloAltoNetworksXDR.Isolation.endpoint_id

[OK] xdr-blocklist-files  (command)
     brands:   Cortex XDR - IR
     required: hash_list
     outputs:  PaloAltoNetworksXDR.blocklist.added_hashes, ...
```

`hash_list`, not `hashes`. `endpoint_id` comes from `Endpoint.ID`, which `xdr-get-endpoints` declares as an output -- so the resolve-the-endpoint task has to come before the isolate task, and that ordering is now forced by the data rather than by preference.

## Step 3: write the spec

The spec carries the decisions and nothing mechanical. A representative task:

```json
{"id": "10", "type": "regular", "name": "Block the file hash",
 "description": "Adds the hash to the Cortex XDR block list across the estate.",
 "command": "xdr-blocklist-files",
 "args": {"hash_list": {"ctx": "inputs.FileSHA256"},
          "comment": {"simple": "Blocked by the Malware Response playbook"}},
 "next": {"#none#": ["11"]}}
```

No identifiers, no position, no boilerplate. Those are derived.

Save the spec beside the playbook it generates, as `playbook-<Name>.spec.json` next to `playbook-<Name>.yml`, and commit both. The spec is the source; the YAML is the build artefact, and the two are meaningless apart. From here on the spec is the file you edit -- change a task there and re-scaffold, rather than hand-editing the YAML. Because identifiers are UUIDv5 over the playbook id and task id rather than random, a re-scaffold after an edit yields a diff a reviewer can read, instead of one in which every task identifier has changed and the real edit is buried.

Isolation is gated on an `AutoIsolate` input rather than run unconditionally, because isolating an endpoint is disruptive to whoever is using it. The false branch goes to a manual task instead, so the playbook always reaches a human when it has not been given permission to act alone.

## Step 4: scaffold

```sh
python3 scripts/scaffold_playbook.py assets/example_spec.json -o playbook-Malware_Response_Download_Then_Beacon.yml
```

```
[OK] 21 tasks, 8 context references, 0 error(s), 0 warning(s)
```

The scaffolder derives UUIDv5 identifiers (with `taskid` equal to `task.id`), applies the per-type boilerplate, lays the graph out at 175 pixels per layer and 215 per column, and self-gates through the linter before writing.

Had the spec named the deprecated command, nothing would have been written:

```
[FAIL] refusing to scaffold:
  - task 12: command 'xdr-isolate-endpoint' is deprecated, use 'xdr-endpoint-isolate' instead
```

## Step 5: read it back

The linter says the playbook is well-formed and every reference resolves. It does not say the playbook is right. Reading this one back raises things no check could:

- The verdict tests `DBotScore.Score` without distinguishing which leg scored. Either the file or the destination scoring 3 triggers containment. That is deliberate here, and it is a decision a reviewer should see rather than infer.
- Nothing unisolates. A playbook that can isolate should say who reverses it.
- The benign path closes the incident. On a real deployment that may be too decisive for an automated verdict.

None of those are lint findings. They are the reason step 7 of the workflow exists.

## Resulting shape

```
0  start
1  title      Triage
2  condition  Is Cortex XDR - IR enabled?      yes -> 3      no -> 21
3  regular    Resolve the endpoint
4  condition  Endpoint resolved?               yes -> 5      default -> 21
5  title      Enrich indicators                -> 6 and 7 in parallel
6  regular    Reputation of the delivered file
7  regular    Reputation of the new destination
8  condition  Malicious verdict?               yes -> 9      default -> 18
9  title      Contain
10 regular    Block the file hash
11 condition  Is automatic isolation approved? yes -> 12     default -> 13
12 regular    Isolate the endpoint
13 regular    Analyst decision (manual)
14 title      Close as malicious
15 regular    Raise the incident severity
16 regular    Close the investigation
18 title      Close as benign
19 regular    Close as a false positive
20 title      Done
21 title      Done - prerequisites unmet
```

Both terminal paths land on a title with no successor, which is how a playbook ends. Every task is reachable, no branch dangles, and all four declared inputs are read by some task.
