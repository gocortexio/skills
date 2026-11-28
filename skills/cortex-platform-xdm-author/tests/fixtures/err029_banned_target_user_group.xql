// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later
// Fixture: ERR-029 assignment to xdm.target.user.group, a Boolean the
// upstream schema lists and the tenant's data model rule editor refuses
// as "not part of the selected data model". ERR-029 must fire once, on the
// Boolean, and never on xdm.target.user.groups, the String array beside it.

[MODEL: dataset=acme_identity_raw]
filter _raw_log != null
| alter
    tmp_grp_name = json_extract_scalar(_raw_log, "$.group.name")
| alter
    xdm.target.user.group = if(tmp_grp_name != null, true, null),
    xdm.target.user.groups = if(tmp_grp_name != null, arraycreate(tmp_grp_name), null)
;
