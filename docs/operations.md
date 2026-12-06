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
| `raw_retention_days` | how long individual readings are kept. Default 90. |
| `platform_clock` | runs the instance as the platform's clock monitor instead. Only the platform's own instance sets it; see [platform-clock.md](platform-clock.md). |

## Environment

| Variable | Meaning |
| --- | --- |
| `PORT` | injected by the platform. Required; there is no fallback, because a hard-coded port collides with a co-located app. |
| `MONITOR_DATA_DIR` | the sealed volume. Default `/data`. |
| `MONITOR_NAME`, `MONITOR_VANTAGE` | instance and observation-point names, which appear in checkpoints and readings. |
| `MONITOR_OIDC_ISSUER`, `MONITOR_OIDC_AUDIENCE` | token verification. Default `https://privasys.id` / `privasys-platform`. The audience may be a comma-separated list; a token for another platform audience (`privasys-platform-test`) has only its own `<audience>:` roles honoured, read as `privasys-platform:` roles. Unset, a monitor whose platform clock names a test control plane (`api.developer.test.privasys.org`, or the legacy `api-test.developer.privasys.org`) accepts `privasys-platform-test` only, never `privasys-platform`; every other monitor keeps the default. A platform clock naming a control plane on neither list (only `api.developer.privasys.org` is production) accepts no token at all. Whatever `MONITOR_OIDC_AUDIENCE` says, the platform clock alone decides what `GET /api/v1/public/sign-in` tells the support page: the control plane, and the client and audience: `privasys-platform-test` for both on test (the monitor's origin must be registered on that client at privasys.id), client `privasys-platform` and no explicit audience otherwise. |
| `MONITOR_CHECKPOINT_INTERVAL` | how often a quiet monitor anchors itself. Default 6h. |
| `MONITOR_READING_WINDOW` | how much of the readings one ledger transaction commits. Whole minutes, at least one, dividing an hour (1m, 2m, 3m, 4m, 5m, 6m, 10m, 12m, 15m, 20m, 30m, 1h); anything else is refused at start. Default 5m: twelve versions an hour per app, and a figure is provable about a minute after its window closes. |
| `MONITOR_ROLLUP_LAG` | how long after a window closes the folder commits it, so a reading taken at the end of the window has landed. Default 45s, above the default 30 s journey timeout; the fold runs every 15 seconds. |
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
| `records/` | the one database every record lives in, the instance's and each app's, each in a space of its own |
| `tenants/<app-id>/` | an app's credential vault, desk and on-call state |
| `accounts/` | each account's rota and desk defaults |
| `mail/` | the mail credential |

Up to v0.1.40 each record had a database of its own, at `record/ledger` and `tenants/<app-id>/record/ledger`. The first start of a later version copies each of them into `records/` when the record is first opened, the instance's before anything else and the apps' as the host starts. For each record it copies every key in batches of at most 4 MiB, checks that the copy holds the same keys and values and opens at the same root and version, and then writes a marker for that record in the shared database. The marker says the record was moved, and records the root and version the record had then. On every later start, while the old directory is still there, the monitor reads it (read-only, as during the copy) and checks that it is still at that version and root; see "A record is refused after a rollback" below. A copy interrupted by a stop has no marker, so it is wiped and done again on the next start. The log line `moved a record into the shared record database` gives each record's root, version and size. Copying a 30 MiB record took about half a second on a development machine, so eight such records add a few seconds to that first start, before the server listens.

After the move the volume holds both: `records/` with every record, and each old `record/ledger` and `tenants/<app-id>/record/ledger` exactly as it was at the upgrade. The old directories are only read, never changed, renamed or deleted. Removing them is for a later release. Removing an app deletes its old directory with the rest of its own.

To roll back to v0.1.40, deploy it: it opens the old directories, which hold each record as it was when the new version first started, and it does not look at `records/`. Everything recorded after the upgrade is not in them, so those apps' histories go back to the upgrade, and v0.1.40 carries on from the version each record had then.

Once the new version has published a checkpoint for a record, rolling back to v0.1.40 re-issues versions the new version already signed: v0.1.40 writes those versions again with different contents, and signs and publishes checkpoints for them with different roots. Two signed checkpoints for the same version with different roots is equivocation, and an auditor who holds both will rightly treat it as such. So a rollback to v0.1.40 after the first checkpoint of the new version needs the platform owner's go, and a note in the record saying when it was done, why, and from which version. A rollback before that first checkpoint re-issues nothing.

Rolling forward again after a rollback does not simply carry on: any record the rollback wrote to is refused, as below.

Raw readings are kept for `raw_retention_days` (90 by default) and then removed in whole hours, every six hours, under a signed prune mark. Only readings whose window is committed are removed. What stays is each hour's aggregate, and each window's commitment with all its minutes.

The ledger's own history is reclaimed after each scheduled checkpoint, behind the newest checkpoint that meets two conditions: the continuity from every earlier checkpoint to it is kept, and it has been published for a full checkpoint interval. Before it removes anything, a reclaim computes the continuity segment for each pair of consecutive checkpoints not yet covered (the roots of every version between the two), checks that each folds from one checkpoint's head to the next, and writes them beside the checkpoints; if any of that fails, nothing is reclaimed and the error is logged. What a reclaim removes is the superseded tree nodes and values and the roots behind the checkpoint. What it keeps is the current state, every checkpoint, and the continuity between every pair of them, which `GET /api/v1/proofs/continuity` serves and costs 32 bytes for each version between two checkpoints: with five minute windows, about 72 versions and 2.3 KiB per app for six hours between scheduled checkpoints. Each reclaim that removes anything is logged and recorded as a `storage_reclaimed` runtime event. See [auditing.md](auditing.md) for what that means for proofs.

### A record is refused after a rollback

On every start, each record whose old directory is still there is checked against its marker. If the old database is no longer at the version and root the marker recorded at the move, a rollback wrote to it, and the record now has two histories after the move: the one in `records/` and the one in the old directory. The monitor does not choose between them. Carrying on from `records/` would sign a second, different set of checkpoints for the versions the rollback already signed, and would silently drop what the rollback recorded.

So the record is refused, and the error names both sides: the version and root at the move, from the marker, and the version and root the old directory is at now. For an app, the log line starts `REFUSED an app's record`, with the app id, and that app is not opened and not monitored; the instance's own record and every other app carry on as usual. If the instance's own record is refused, the monitor does not start, and the error is the reason.

Recovery is a deliberate step by an operator, one record at a time, and nothing does it automatically. There are two ways out:

1. Keep the new history. Remove the record's old directory (`tenants/<app-id>/record/ledger` for an app, `record/ledger` for the instance) and restart. The record carries on from `records/`. What the rollback recorded for it is dropped, and the checkpoints the rollback published remain as a second history for those versions.
2. Take the old history. Delete the record's space in `records/`, with its marker, and restart. The next start copies the old directory in again, as at the first upgrade, and the record carries on from what the rollback wrote. What the new version recorded for it before the rollback is dropped, and its published checkpoints remain as the second history. There is no command for this yet; a later tool could delete one record's space. Until then the only way is to delete `records/` as a whole before the start, which does it for every record and so only suits a volume where every record still has its old directory.

Either way, write in the record which way was taken and why.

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

**A journey fails at an assertion.** The reading names the step and the
assertion, and the capture shows what the service actually returned,
with credentials redacted.

**Objectives are all `indeterminate`.** Coverage is below the service's
floor. The report enumerates the gaps; look for restarts in
`GET /api/v1/events`.

**The status page shows a component with grey bars.** No readings exist
for those days. A day nobody watched is drawn as unknown rather than as
a good day, deliberately.
