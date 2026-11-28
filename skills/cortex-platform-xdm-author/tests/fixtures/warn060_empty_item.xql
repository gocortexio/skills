// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Fixture: WARN-060, an empty item between two top-level commas -- a stray
// ',,' left in the middle of an alter stage. Reported by the pack-building
// session (2026-11-11): it linted exit 0 with no code, and verify_rule.py
// dropped the empty item, so its output was byte-identical to the clean
// file's. That the platform refuses it is REASONED, not observed, so the
// linter warns; verify_rule.py refuses the rule, naming line 15.

[MODEL: dataset=acme_demo_raw]
filter _raw_log != null
| alter
    tmp_user = arrayindex(regextract(_raw_log, "user=(\S+)"), 0),
    tmp_src = arrayindex(regextract(_raw_log, "src=(\S+)"), 0),,
    tmp_note = "a,,b"
| alter
    xdm.source.user.username = tmp_user,
    xdm.source.ipv4 = tmp_src,
    xdm.event.description = tmp_note
;
