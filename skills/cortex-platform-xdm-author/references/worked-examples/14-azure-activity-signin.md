<!--
SPDX-FileCopyrightText: GoCortexIO
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Walkthrough 14 -- Azure Activity + Entra ID sign-in

Vendor / product: Microsoft / Azure. Dataset: `microsoft_azure_raw`, JSON.

What this walkthrough shows: two Azure record shapes through one rule -- the
Azure Activity log (management plane: `operationName`, `resultType`) and the
Entra ID (Azure AD) sign-in (`userPrincipalName`, `status.errorCode`). Both map
on the cloud model from [cloud-mapping.md](../cloud-mapping.md): the Activity
verb is derived from the `operationName` suffix (`/write` -> UPDATE, `/delete`
-> DELETE, `/read` -> READ, `/action` -> EXECUTION); a sign-in is the
AUTHENTICATION story on a cloud plane. Classified per record with a catch-all.

## The full rule

```
[MODEL: dataset = microsoft_azure_raw]
filter
    _raw_log != null
| alter
    tmp_op        = json_extract_scalar(_raw_log, "$.operationName"),
    tmp_result    = json_extract_scalar(_raw_log, "$.resultType"),
    tmp_category  = json_extract_scalar(_raw_log, "$.category"),
    tmp_caller    = json_extract_scalar(_raw_log, "$.caller"),
    tmp_caller_ip = json_extract_scalar(_raw_log, "$.callerIpAddress"),
    tmp_resource  = json_extract_scalar(_raw_log, "$.resourceId"),
    tmp_upn       = json_extract_scalar(_raw_log, "$.userPrincipalName"),
    tmp_signin_ip = json_extract_scalar(_raw_log, "$.ipAddress"),
    tmp_app       = json_extract_scalar(_raw_log, "$.appDisplayName"),
    tmp_client    = json_extract_scalar(_raw_log, "$.clientAppUsed"),
    tmp_signin_err = json_extract_scalar(_raw_log, "$.status.errorCode")
| alter
    tmp_op_provider = arrayindex(regextract(to_string(tmp_op), "^([^/]+)/"), 0),
    tmp_user = coalesce(tmp_caller, tmp_upn),
    tmp_ip = coalesce(tmp_caller_ip, tmp_signin_ip),
    tmp_is_signin = if(tmp_upn != null, "y")
| alter
    xdm.event.type = coalesce(tmp_category, tmp_op_provider, "azure"),
    xdm.event.original_event_type = coalesce(tmp_op, if(tmp_is_signin = "y", "Sign-in activity"), "GOCORTEX_UNMODELLED"),
    xdm.event.operation = if(
        tmp_op ~= "/write$", XDM_CONST.OPERATION_TYPE_UPDATE,
        tmp_op ~= "/delete$", XDM_CONST.OPERATION_TYPE_DELETE,
        tmp_op ~= "/read$", XDM_CONST.OPERATION_TYPE_READ,
        tmp_op ~= "/action$", XDM_CONST.OPERATION_TYPE_EXECUTION,
        tmp_is_signin = "y", XDM_CONST.OPERATION_TYPE_AUTH_LOGIN),
    xdm.event.tags = if(
        tmp_is_signin = "y", arraycreate(XDM_CONST.EVENT_TAG_AUTHENTICATION, XDM_CONST.EVENT_TAG_CLOUD),
        tmp_op != null, arraycreate(XDM_CONST.EVENT_TAG_CLOUD),
        null),
    xdm.event.outcome = if(
        tmp_result = "Success", XDM_CONST.OUTCOME_SUCCESS,
        tmp_result ~= "^(Failure|Failed)", XDM_CONST.OUTCOME_FAILED,
        tmp_is_signin = "y" and tmp_signin_err = "0", XDM_CONST.OUTCOME_SUCCESS,
        tmp_is_signin = "y" and tmp_signin_err != null, XDM_CONST.OUTCOME_FAILED),
    xdm.event.outcome_reason = if(tmp_is_signin = "y" and tmp_signin_err != "0", tmp_signin_err),
    xdm.event.description = concat(
        coalesce(tmp_op, "sign-in"), " by ", coalesce(tmp_user, "?"),
        if(tmp_resource != null, concat(" on ", tmp_resource), "")),
    xdm.source.cloud.provider = XDM_CONST.CLOUD_PROVIDER_AZURE,
    xdm.source.ipv4 = if(tmp_ip ~= "^\d+\.\d+\.\d+\.\d+$", tmp_ip, null),
    xdm.source.ipv6 = if(to_string(tmp_ip) ~= ":", tmp_ip, null),
    xdm.source.port = to_integer(0),
    xdm.target.ipv4 = coalesce("", ""),
    xdm.target.port = to_integer(0),
    xdm.target.resource.name = if(tmp_is_signin = "y", coalesce(tmp_app, tmp_resource)),
    xdm.network.ip_protocol = XDM_CONST.IP_PROTOCOL_TCP,
    xdm.source.user.username = tmp_user,
    // Identity mirror (recommended tier): same derivations, appended beside user.* -- never instead of it.
    xdm.source.identity.username = tmp_user,
    xdm.source.user.upn = if(
        tmp_user contains "@", tmp_user,
        tmp_user != null, concat(tmp_user, "@azure")),
    xdm.source.identity.upn = if(
        tmp_user contains "@", tmp_user,
        tmp_user != null, concat(tmp_user, "@azure")),
    xdm.source.user.identity_type = if(
        tmp_user != null, XDM_CONST.IDENTITY_TYPE_USER,
        XDM_CONST.IDENTITY_TYPE_UNKNOWN),
    xdm.source.identity.identity_type = if(
        tmp_user != null, XDM_CONST.IDENTITY_TYPE_USER,
        XDM_CONST.IDENTITY_TYPE_UNKNOWN),
    xdm.source.user.user_type = if(
        lowercase(to_string(tmp_user)) ~= "^svc[-_.]|service", XDM_CONST.USER_TYPE_SERVICE_ACCOUNT,
        XDM_CONST.USER_TYPE_REGULAR),
    xdm.source.identity.user_type = if(
        lowercase(to_string(tmp_user)) ~= "^svc[-_.]|service", XDM_CONST.USER_TYPE_SERVICE_ACCOUNT,
        XDM_CONST.USER_TYPE_REGULAR),
    xdm.auth.service = if(tmp_is_signin = "y", "IDP"),
    xdm.network.http.browser = if(tmp_is_signin = "y", tmp_client),
    xdm.observer.vendor = "Microsoft",
    xdm.observer.product = "Azure"
;
// REVIEW UNMODELLED -- list records this rule could not classify and
// grow it to cover them:
//   datamodel dataset = microsoft_azure_raw
//   | filter xdm.event.original_event_type = "GOCORTEX_UNMODELLED"
//   | fields xdm.event.original_event_type, microsoft_azure_raw._raw_log
//
// RAISE SKILL ISSUES -- report a mis-mapping (include the REVIEW
// UNMODELLED output above): https://github.com/gocortexio/skills/issues
```

## Key decisions worth copying

- The verb from the operationName suffix. Azure encodes the verb as the last
  segment of `Provider/type/<verb>`: `/write` -> UPDATE (a first write is not
  distinguished from an update, so UPDATE is the safe generic), `/delete` ->
  DELETE, `/read` -> READ, `/action` -> EXECUTION. The provider prefix
  (`Microsoft.Compute`) becomes the source-service label.
- Two shapes, one rule. A record with `operationName` is a management event
  (CLOUD); a record with `userPrincipalName` is a sign-in (AUTHENTICATION +
  CLOUD, auth mandatory set padded). The `tmp_is_signin` discriminator drives
  type / tags / operation / outcome; an unrecognised record hits the catch-all.
- Outcome per shape. Activity uses `resultType` (`Success` / `Failure`; `Start`
  and `Accepted` are in-progress and get no outcome). A sign-in uses
  `status.errorCode`: `0` is success, any other code is FAILED for that
  record -- which is not always a failed attempt. 50074
  (`UserStrongAuthClientAuthNRequiredInterrupt`, the MFA interrupt) was
  reported written on the way to a sign-in that then succeeded in the same
  flow, and 53003 (`BlockedByConditionalAccess`) is a block Entra applies
  after the first factor, so the password was right (REASONED). The code
  therefore goes into `xdm.event.outcome_reason` as written: normalised to a
  word such as `mfa_failure` it would make the interrupt read as a failed
  MFA, and dropped it would let a failed-logon count over the model count
  every MFA prompt (REASONED). Which codes a detection counts is the
  detection's decision.
- Shared identity / address. `coalesce(caller, userPrincipalName)` and
  `coalesce(callerIpAddress, ipAddress)` unify the two shapes onto one drain,
  and the IPv4 map is gated on a dotted-quad shape.
- Cloud entity. `provider = CLOUD_PROVIDER_AZURE`; `cloud.service`
  (CLOUD_SERVICE_TYPE) is not set. The raw provider prefix already surfaces in
  `xdm.event.type` (the `coalesce(tmp_category, tmp_op_provider, ...)` fallback),
  so it is not routed to `xdm.source.cloud.source_type` -- a banned XCloud asset
  field (lint ERR-029). See [banned-fields.md](../banned-fields.md).

## NOT MAPPED, with reasons

```
NOT MAPPED
  properties.* -- per-operation free-form detail (request body, SKU, ...); map a
                  specific field only when it has a worked XDM target
  conditionalAccessStatus / riskState / riskDetail (sign-in) -- Entra risk
                  posture; revisit under an auth-risk mapping, not a core field.
                  On the Graph sign-in collector's dataset riskState and
                  riskDetail read "none" on every collected row, alerted
                  sign-ins included, and Microsoft documents that the record
                  is updated afterwards (OBSERVED). So the collector keeps a
                  snapshot from before risk is computed, and the fields
                  cannot show an admin's decision (REASONED, and REASONED
                  for this export too)
  deviceDetail.deviceId / displayName (sign-in) -- filled only for a device
                  registered with Entra, so two unregistered devices compare
                  equal, empty with empty; displayName is chosen by whoever
                  registers the device. Never fall back to the address
  id / originalRequestId (sign-in) -- the REQUEST id, the key an alert
                  joins on; see "Joining a sign-in to an alert" below
  correlationId -- groups a sign-in FLOW, so it is the wrong key to an alert;
                  see below
  tenantId -- the directory; add to a cloud field when a source spans tenants
  cloud.service (CLOUD_SERVICE_TYPE) -- not completable; raw provider already in
                  xdm.event.type (never xdm.source.cloud.source_type, a banned field)
```

## Joining a sign-in to an alert

A Microsoft Graph identity alert joins to its sign-ins by REQUEST id, never
by correlation id (OBSERVED in sample shapes and a lab run, reported by the
pack-building session on 2026-11-08):

- The sign-in `id` is the request id that the alert's evidence names
  (`cloudLogonRequestEvidence.requestId`), and it equals the Office 365
  audit record's `IntraSystemId`.
- `correlationId` groups a whole sign-in flow and equals the Office 365
  `InterSystemsId`. Several sign-ins share it, so it is the wrong key to an
  alert.
- `originalRequestId` was empty on interactive rows. Match on `id` OR
  `originalRequestId`, and record which one matched.
- The session id sits inside the Office 365 `DeviceProperties` /
  `ExtendedProperties` JSON text, which is a string column, not an array (see
  [parser-idioms.md](../parser-idioms.md), ERR-018).
- MFA shows as the Office 365 step `SAS:ProcessAuth`, and as the Entra
  `status.additionalDetails` value "MFA requirement satisfied by claim in the
  token".
- Sign-ins matched by request id sit within seconds of the alert's activity
  time (`firstActivityDateTime`), so `_time` is the event's own time on the
  native collectors. A collector that stamps `_time` at receipt does not
  have this property.

A model that maps none of these leaves them in the raw record (here, inside
`_raw_log`); a reader joining the alert dataset to the sign-in dataset
compares two rules' decisions, see
[reading-modelled-data.md](../reading-modelled-data.md).

## Checklist

```
[ ] only filter is _raw_log != null (nothing dropped)
[ ] Activity verb DERIVED from the operationName suffix; sign-in -> AUTH_LOGIN
[ ] sign-in tagged AUTHENTICATION + CLOUD, auth mandatory set padded
[ ] outcome: resultType for Activity, status.errorCode==0 for sign-in; the code kept in outcome_reason
[ ] shared caller/upn and callerIpAddress/ipAddress via coalesce
[ ] cloud.provider = AZURE; cloud.service omitted; raw provider in event.type (not source_type)
[ ] unknown record -> GOCORTEX_UNMODELLED; proven with verify_rule.py
```
