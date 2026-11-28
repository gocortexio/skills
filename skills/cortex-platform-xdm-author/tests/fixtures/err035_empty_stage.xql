// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Fixture: a MODEL rule with an alter stage that has no body.
// lint_rule.py should raise ERR-035 at the empty stage, with error
// severity so the exit code is 1, and verify_rule.py should refuse it
// with exit 1 rather than evaluate it as a no-op.
//
// The shape is the case the pack-building session reported. The stage's
// only assignment was deleted and its keyword left behind, directly above
// the next stage, whose own comment block follows. On screen the bare
// keyword reads as the header of that commented stage. The pack uploaded
// without error, the rule was never applied, and the platform kept
// serving the version installed before it.
//
// ALERT / EVENT FIELD MAPPING
//   user= token -> xdm.source.user.username

[MODEL: dataset=acme_demo_raw]
filter
    _raw_log != null
| alter
    tmp_user = arrayindex(regextract(_raw_log, "user=(\S+)"), 0)
| alter
| alter
    // The account sits in the user= token. The event type is fixed for
    // every record this dataset carries.
    xdm.source.user.username = tmp_user,
    xdm.event.type = "audit"
;
