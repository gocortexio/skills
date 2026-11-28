// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Fixture: WARN-061, an RFC 5424 host capture whose timestamp class after
// the date's 'T' admits no Z. The form references/syslog-envelope.md taught
// until 2.18.1. RFC 5424 allows a timestamp stamped in UTC with a trailing
// Z, and on such a record the class stops before the Z, the \s+ after it
// cannot match, and the host comes back null. The fix is `Z?` after the
// class.

[MODEL: dataset=acme_demo_raw]
filter _raw_log != null
| alter
    tmp_host_5424 = arrayindex(regextract(_raw_log, "<\d{1,3}>\d\s+\d{4}-\d{2}-\d{2}T[\d:.+\-]+\s+(\S+)"), 0)
| alter
    xdm.observer.name = tmp_host_5424
;
