# Operations

## Configuration

The platform holds every endpoint at HTTP 503 until the configure call
succeeds, and re-arms the gate on each restart. The configure surface is
gated by the runtime to the app's owners and admins at enclave level, so
the application cannot omit that check.

```bash
privasys apps configure <app-id> \
  --set tenant=acme \
  --set pack_ref=example-saas \
  --set callback_url=https://acme.example.com/hooks/availability \
  --set maintenance_lead_time=86400 \
  --set raw_retention_days=90
```

| Field | Meaning |
| --- | --- |
| `tenant` | the customer this instance watches for. One instance serves one tenant. |
| `pack_ref` / `pack` | a service model baked into the image, or one delivered inline. |
| `callback_url` | where alerts are delivered. Its host joins the outbound allowlist. |
| `callback_hosts` | extra hosts this instance may contact. |
| `maintenance_lead_time` | notice a planned window needs to leave agreed service time. Default 86400. |
| `raw_retention_days` | kept for compatibility; since v0.2.0 readings are not kept one by one, and the trace ages by itself (a day row goes after a year). |
| `platform_clock` | runs the instance as the platform's clock monitor instead. Only the platform's own instance sets it; see [platform-clock.md](platform-clock.md). |

## Environment

| Variable | Meaning |
| --- | --- |
| `PORT` | injected by the platform. Required; there is no fallback, because a hard-coded port collides with a co-located app. |
| `MONITOR_DATA_DIR` | the sealed volume. Default `/data`. |
| `MONITOR_NAME`, `MONITOR_VANTAGE` | instance and observation-point names, which appear in checkpoints and readings. |
| `MONITOR_OIDC_ISSUER`, `MONITOR_OIDC_AUDIENCE` | token verification. Default `https://privasys.id` / `privasys-platform`. The audience may be a comma-separated list; a token for another platform audience (`privasys-platform-test`) has only its own `<audience>:` roles honoured, read as `privasys-platform:` roles. Unset, a monitor whose platform clock names a test control plane (`api.developer.test.privasys.org`, or the legacy `api-test.developer.privasys.org`) accepts `privasys-platform-test` only, never `privasys-platform`; every other monitor keeps the default. A platform clock naming a control plane on neither list (only `api.developer.privasys.org` is production) accepts no token at all. Whatever `MONITOR_OIDC_AUDIENCE` says, the platform clock alone decides what `GET /api/v1/public/sign-in` tells the support page: the control plane, and the client and audience: `privasys-platform-test` for both on test (the monitor's origin must be registered on that client at privasys.id), client `privasys-platform` and no explicit audience otherwise. |
| `MONITOR_CHECKPOINT_INTERVAL` | how often a quiet monitor anchors itself. Default 6h. |
| `MONITOR_READING_WINDOW` | since v0.2.0 the round is always five minutes, one bit of every check's trace. Leave it unset; any value but `5m` is refused at start. |
| `MONITOR_ROLLUP_LAG` | how long after a round ends it is committed, so a reading taken at the end of the round has landed. Default 45s, above the default 30 s journey timeout; the committer runs every 15 seconds. |
| `MONITOR_DEV_AUTH`, `MONITOR_SELF_CONFIGURE`, `MONITOR_PACK` | development only. Refused when the platform's container credentials are present. |

## Credentials

```bash
privasys apps action <app-id> put_secret \
  --arg name=example_password \
  --arg value='…' \
  --arg hosts='["api.acme.example.com"]' \
  --arg description='the dedicated monitoring account'
```

The value is sealed to this build's measurement and is never returned by
any endpoint. What comes back is the record: the binding and a keyed
fingerprint, which is how an operator confirms a rotation changed
something without the value being readable.

Rotation is the same call with a new value. Destruction destroys the
key, so the value is unrecoverable from that moment while the record of
it stays:

```bash
curl -H "$AUTH" -X DELETE https://…/api/v1/secrets/example_password
```

Bind a credential to a host or a subtree (`.example.com`), never to
everything; the vault refuses that outright. The binding is what stops a
repointed monitor exfiltrating the account it was given.

## Roles

Roles come from the identity provider's token. The built-in model:

| Role | Identity-provider role | May |
| --- | --- | --- |
| owner | `monitoring:owner` | everything, including retention and instance settings |
| editor | `monitoring:editor` | edit the model, manage credentials, respond, report |
| responder | `monitoring:responder` | run checks, run incidents, declare maintenance, read the record |
| auditor | `monitoring:auditor` | read the record, the anchors and the reports |
| viewer | `monitoring:viewer` | read the record and the anchors |

Anonymous callers reach the public status surface and nothing else.

## Day-to-day

**Watch what it is doing.** `GET /api/v1/status` (or the `status` tool)
gives the lifecycle state, the ledger root and version, each service's
current indicator, the last checkpoint, and the outbound allowlist this
instance is confined to.

**Run a check by hand** while diagnosing something:

```bash
privasys apps action <app-id> run_check --arg monitor=<monitor-id>
```

The reading is recorded and visible, and marked manual, so it never
enters the availability series. Pressing that button during an incident
cannot change what the month's report says.

**Declare maintenance before it starts.** The answer tells you at once
whether the window will leave the agreed service time and why:

```json
{"excluded": true, "lead_time": 604800,
 "lead_time_text": "declared 7 days ahead, so it leaves the agreed service time"}
```

Finding that out from next month's report is finding out too late.

**Work the platform announces** needs no declaration. An enclave upgrade
(30 minutes) or a deploy of one app (10 minutes) reaches the monitor in the
control plane's app list, and goes on the app's record as a window. During any
window checks go on and are recorded, but nobody is notified and no incident
opens. A component still down when it ends is notified then. The downtime
counts, unless the window had the agreed notice. However often work is
announced, an outage that has lasted 2 hours is notified, unless the app's team
declared a window of its own that covers it.

An alert that would go out on an app list older than 90 seconds waits for a
fresh one, at most 3 minutes (10 just after the monitor started). A control
plane that does not answer never keeps an outage quiet for longer.

**Run an incident.** Detection opens one automatically with the
triggering readings attached; updates are signed transactions and are
what the status page renders. Resolution needs a message, like every
other change.

**Issue a report** at the end of the period, with proofs:

```bash
privasys apps action <app-id> report \
  --arg window=calendar_month --arg previous=true --arg include_proofs=true
```

Keep it, and keep the checkpoints. See [auditing.md](auditing.md).

## Alert receivers

Verify the signature before acting on the body:

```
X-Privasys-Signature: ed25519=<base64 over the canonical body>
X-Privasys-Key-Id:    <the key in /.well-known/privasys-monitor.json>
X-Privasys-Delivery-Id: <stable across retries; deduplicate on it>
```

The body carries `ledger_root` and `ledger_version`, so an alert is a
pointer to evidence rather than a claim: ask the monitor for that
version and you are handed the readings that caused it.

[`tools/verify-webhook.mjs`](../tools/verify-webhook.mjs) is a worked
example of the check, and is what CI runs against a real delivery. Verify
the bytes that arrived: the signature covers them exactly, so
re-serialising the body before checking makes the check meaningless.

Delivery is retried with a widening gap and then given up on. Every
attempt is recorded, so "you never told us" and "you told us six hours
late" both have answers.

## Restarts and redeploys

A restart is not a reconfiguration. On boot the process restores its
configuration from the sealed volume, lifts the platform's configure
gate itself, and republishes the attested extensions, which live in the
manager's memory rather than on the volume.

The boot is written into the record with the gap since the last one,
because coverage is reported beside availability and a monitor that was
not running did not see a service that was up. Expect a redeploy to show
up as a coverage gap in that period's report. That is the system working.

## Storage

`/data` holds the sealed key material, the credential vault and the
ledger. It is a LUKS2 volume whose key is released only to an approved
measurement, so `container_storage=true` is required: without it the
signing key changes on every deploy and no previously issued evidence
verifies against the new one.

What is on the volume:

| Path | What |
| --- | --- |
| `keys/` | the sealed key material |
| `secrets/` | the instance's credential vault |
| `records/` | the one database of the process, which holds the one ledger: the instance's rows and every app's |
| `tenants/<app-id>/` | an app's credential vault, desk and on-call state |
| `accounts/` | each account's rota and desk defaults |
| `mail/` | the mail credential |

What the ledger keeps for an app is its configuration, its incidents, alerts, maintenance windows and reports, and its trace (`app_hours`): a row per check per period, with a bit for every five-minute round, aged from hours to four hours after a day, to days after 30 days, and deleted after a year. Readings are not kept one by one. The cost model (`MONITOR_COSTMODEL=10,100,1000 go test ./internal/tenancy -run TestCostModel -v`) measures what that costs: a day adds about 14 KB per app to what is kept, and a year at its steady state keeps about 260 KB per app, through the SQL layer and the tree.

The ledger's own history is reclaimed after each scheduled checkpoint, behind the newest checkpoint that meets two conditions: the continuity from every earlier checkpoint to it is kept, and it has been published for a full checkpoint interval. Before it removes anything, a reclaim computes the continuity segment for each pair of consecutive checkpoints not yet covered (the roots of every version between the two), checks that each folds from one checkpoint's head to the next, and writes them beside the checkpoints; if any of that fails, nothing is reclaimed and the error is logged. What a reclaim removes is the superseded tree nodes and values and the roots behind the checkpoint. What it keeps is the current state, every checkpoint, and the continuity between every pair of them, which `GET /api/v1/proofs/continuity` serves, and `GET /api/v1/public/proofs/continuity?from=<version>` serves to anyone (it holds only signed checkpoints and the roots between them, like the public checkpoints), and costs 32 bytes for each version between two checkpoints: with one commit a round, about 72 versions and 2.3 KiB for the whole instance for six hours between scheduled checkpoints. Each reclaim that removes anything is logged and recorded as a `storage_reclaimed` runtime event. Only the instance reclaims: the ledger is its own. See [auditing.md](auditing.md) for what that means for proofs.

### Upgrading to v0.2.0

The first start of v0.2.0 converts the records of the version before into the one ledger, before it serves anything, and then removes them (see [architecture](architecture.md#converting-the-records-of-earlier-versions)). The log says `converting the records of an earlier version into the ledger`, then `converted a record into the ledger` and `removed a converted record` for each, with its rows, the old record's final version and root, and how long it took.

From v0.1.43 (dev): the records are spaces of `records/`. Each is converted, checked, removed from `records/` and compacted at once, so the space it used is given back during the start. The old `record/` directories a move from v0.1.40 left behind are removed with their record.

From v0.1.40.x (production): each record is a database of its own, `record/ledger` and `tenants/<app-id>/record/ledger`, most of it unreclaimed history. The conversion reads only what it needs (each check's minute and hour rows over the last year, its reading rows since its last minute row, the incidents, the configuration and the rest of what is copied), along each table's key or index, a page at a time; it never copies an old ledger. Each record's directory is removed as soon as its conversion is checked, so the volume is never much fuller than it was: what is written is small next to what is removed. Before each record the free space is checked: 256 MiB and a tenth of the record's size must be free. Without that, the conversion stops before that record, the monitor does not start, and the error says how much is free and how much is needed: grow the volume and start again. A stop part way is resumed on the next start: the record it stopped in is converted again from the start, the ones before are done. A record counts as converted only once its row in `predecessors` is committed, the last write of its conversion; a start finding the rows of a conversion that never got there removes them first, and the old record is removed only after its row exists and what it keeps is checked again. So a stop at any point never leaves a record half converted.

The conversion runs before the monitor answers its readiness check, so a large one can outlast the runtime's start deadline (180 seconds): the runtime ends that start, and the next one resumes. Production's upgrade on 2026-12-08 took two starts, six records in the first and three in the second. Nothing needs doing; the log shows the second `converting the records of an earlier version into the ledger` naming fewer records. To check the conversion against a checkpoint you hold from the old record, see `GET /api/v1/apps/<app>/proofs/predecessors` in [auditing.md](auditing.md).

What to check after it: `GET /api/v1/events` of each app has a `conversion` event naming the old record's final version and root; the status page says, for the converted period, that its figures are the monitor's computation from the earlier version's data. The old record's final checkpoint is kept in the ledger (`predecessors`), signed when it was converted, so the conversion can be checked against evidence held from the old record.

A rollback to v0.1.40 or v0.1.43 after the conversion finds no record to open: the old records are gone. It is not a way back; restore the volume's snapshot from before the upgrade instead, and know that the anchor (below) refuses a ledger behind a checkpoint it holds, once the control plane serves it.

### The anchor endpoint

Every checkpoint the monitor signs is published to the control plane, and on start the monitor reads back the latest and refuses to run, and pages the monitor app's leads, if its ledger is behind it or holds another checkpoint at its version. Once the control plane has accepted one checkpoint, the ledger records it (a runtime event of kind `anchor`), and from then on any failure to read the anchor at start refuses the start and pages. The control plane is only reached over https: a `management_url` that is not https is refused at configure.

Until the control plane serves it (it does from the release that adds the anchor; the operator grants the monitor app the `monitor-anchor` right), the monitor runs without rollback protection. While every call answers 404, the monitor logs `ROLLBACK PROTECTION IS NOT ACTIVE` at error level, adds `rollback_protection` to every `open descriptors` line, keeps its checkpoints queued, and runs. The status page says so too.

**A fork refused by the anchor halts signing.** When the control plane answers 409 to a checkpoint (it holds a different one for that version, or a later one), the monitor logs `THE ANCHOR REFUSED A CHECKPOINT AS A FORK`, pages, and signs no checkpoint at all until an operator acts: evidence that needs a new checkpoint is refused meanwhile, and monitoring carries on. The halt survives restarts. To clear it, find out why two histories exist first; then restart the monitor with `MONITOR_ANCHOR_CLEAR_HALT` set to the version of the refused checkpoint (the log line and the start's error give it). The clearing is recorded as a runtime event of kind `anchor_halt_cleared`. Remove the variable afterwards.

What the control plane needs to serve:

- `POST /api/v1/platform/monitor/checkpoints`, as an attested app (the `appIdentityGate` headers) holding a new platform right (`monitor-anchor`). Body: `{"instance": "<name>", "checkpoint": <signed checkpoint>, "public_key": "<base64 Ed25519>"}`. The control plane checks that the checkpoint verifies under the key, and that the key's SHA-256 is the value the calling app's attested certificate carries under OID `1.3.6.1.4.1.65230.5.4.1` (it reads it in its own attestation of the app, as `GET /api/v1/apps/{id}/attest` does). It keeps, per app and instance, every checkpoint with its version, root, head, the key's SHA-256 and when it was received. Answers: 201 for a new checkpoint; 200 when the identical checkpoint is already held; 409 when another checkpoint is held for the same version (a fork) or the version is lower than the latest held (a rollback). It never replaces a checkpoint it holds.
- `GET /api/v1/platform/monitor/checkpoints/latest?instance=<name>`, same authentication: `{"anchor": {"checkpoint": <signed checkpoint>, "key_sha256": "<hex>", "received_at": <unix>}}`, or `{"anchor": null}` when none is held. 404 is read as "no anchor service".
- `GET /api/v1/monitor/{app_id}/anchor`, public and CORS-enabled like the other public routes: the same document for the latest checkpoint of that app's monitor, for the status page and `monitor-verify --anchor`.

The control plane keeps every checkpoint it accepted for the life of the monitor app, and deletes them with the app. It refuses a new checkpoint of an instance within 30 seconds of the last one it holds (429, with `Retry-After`), so a monitor publishing in a loop cannot grow the record without bound; the monitor keeps such a checkpoint queued and tries again a minute later, which drains a backlog faster than the one checkpoint a round adds to it.

**The control plane is the rollback witness, and the only one.** There is no public witness of the checkpoints (Bertrand's decision, 2026-12-07); anyone who wants one can keep the checkpoints the anchor and the monitor's attested certificate publish. What a dishonest control plane can do is limited: it can serve an older anchor than it holds, or none, so a reader or a starting monitor misses a rollback; it cannot make anyone accept a checkpoint the monitor did not sign, because every reader verifies the signature, and the key against the monitor's attested certificate.

## Troubleshooting

**Everything answers 503.** The configure gate has not been lifted.
`GET /health` reports the state and any configuration failure. After a
restart or an in-place redeploy the monitor lifts the gate itself once
it has restored its configuration from its volume; the log says
`could not lift the configure gate` when the manager refused that call.
Up to v0.1.2 it always did, with `401 expected Bearer
PRIVASYS_CONTAINER_TOKEN` (the token went in the wrong header); from
v0.1.3 it sends the token the way the manager expects, and a configure
call from the owner lifts the gate on any version.

**Readings are `error` with class `policy`.** The monitor could not take
a reading: a credential is missing, a credential is bound to a different
host than the step targets, or the step's host is not on the outbound
allowlist. The detail says which. These cost coverage and are never
charged to the watched service.

**A check fails with class `policy`: "an app's attested check checks that app only", or "goes to the app's own address".** An attested step names another app, or a host other than the one the control plane gives the app. An app's attested checks check that app, at its own address, only.

**The zero-config check fails with class `attestation`.** The app's attested certificate did not verify, or does not carry the build the control plane names for it (`GET /api/v1/apps/{id}/resolve`). The detail gives both values. The monitor reads the build again before it counts a mismatch, so a redeploy in progress is not a failure; a build nobody deployed is. A check that says the control plane named no build is the monitor's own error, and costs coverage only.

**The monitor does not start, with `REFUSING TO RUN`.** Its ledger is behind the latest checkpoint it published to the control plane, or holds another checkpoint at that version: it was started on an older copy of its storage. Find out why before anything else; carrying on would sign a second history for versions the anchor already holds one for. The monitor app's leads are paged when this happens.

The same line, with `the anchor cannot be read now`, means the control plane held this ledger's checkpoints before and the monitor could not read them back. Before refusing, the start asks again for up to 100 seconds (`could not read the anchor; asking again before refusing the start`), because a runtime still busy after a host roll can take a minute to answer. A refusal after that means the runtime or the control plane stayed unreachable for the whole start. While the monitor refuses, it may not be able to page either, for the same reason. The runtime starts it again: check the next start's `rollback protection`. An anchor that answers with a checkpoint the ledger is behind or beside is never asked again: that start refuses at once.

After a start that restored its configuration from the volume, the configure gate, the attested extensions and the clock key are published again in the background until they land (`lifted the configure gate and published the extensions after asking again`), so a slow runtime at start does not leave the certificate without them.

**The monitor does not start: not enough free space to convert.** See [Upgrading to v0.2.0](#upgrading-to-v020): grow the volume and start again; the records already converted stay converted.

**A journey fails at an assertion.** The reading names the step and the
assertion, and the capture shows what the service actually returned,
with credentials redacted.

**Objectives are all `indeterminate`.** Coverage is below the service's
floor. The report enumerates the gaps; look for restarts in
`GET /api/v1/events`.

**The status page shows a component with grey bars.** No readings exist
for those days. A day nobody watched is drawn as unknown rather than as
a good day, deliberately.
