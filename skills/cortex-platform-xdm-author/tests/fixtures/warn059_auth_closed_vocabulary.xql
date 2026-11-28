// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Fixture: one MODEL block holding two statements. The first models an
// authentication event (EVENT_TAG_AUTHENTICATION) and writes the
// source's own words into the two optional fields whose vocabulary is a
// closed list on an authentication event, so lint_rule.py should raise
// exactly two WARN-059: one for xdm.event.operation_sub_type and one for
// xdm.source.host.device_category. The second statement models command
// execution in the same block and writes its own label into
// xdm.event.operation_sub_type, which is that statement's vocabulary to
// choose, so it raises nothing. Advisory only -- the exit code stays 0.
// Every value here is invented.

[MODEL: dataset=acme_badge_raw]
filter
    kind = "badge_login"
| alter
    tmp_method = json_extract_scalar(_raw_log, "$.method"),
    tmp_device = json_extract_scalar(_raw_log, "$.device")
| alter
    xdm.event.tags = arraycreate(XDM_CONST.EVENT_TAG_AUTHENTICATION),
    xdm.event.operation_sub_type = if(
        tmp_method = "badge", "keycard",
        tmp_method = "eye",   "retina_scan",
        tmp_method = "pw",    "password"),
    xdm.source.host.device_category = if(
        tmp_device = "kiosk", "Workstation",
        tmp_device = "phone", "Mobile",
        null);

filter
    kind = "shell_command"
| alter
    xdm.event.operation = XDM_CONST.OPERATION_TYPE_EXECUTION,
    xdm.event.operation_sub_type = "interactive_shell";
