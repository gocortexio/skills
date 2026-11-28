// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Fixture: ERR-036, `contains "$"` -- a bare one-character dollar
// literal as the right operand of contains -- in a MODEL rule. Reported
// by the pack-building session: two packs' modelling rules carrying this
// shape installed and then raised the health error "unable to resolve
// operator CONTAINS ... right operator must be string" at each shared
// recompile. The machine-account test is written `~= "\$$"` instead.

[MODEL: dataset=acme_demo_raw]
filter _raw_log != null
| alter
    tmp_user = json_extract_scalar(_raw_log, "$.user")
| alter
    xdm.source.user.username = tmp_user,
    xdm.source.user.user_type = if(
        tmp_user contains "$", XDM_CONST.USER_TYPE_MACHINE_ACCOUNT,
        XDM_CONST.USER_TYPE_REGULAR)
;
