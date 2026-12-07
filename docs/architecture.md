# Architecture

One process, one sealed volume, one authenticated record. Everything the
service knows is a row in that record, and every change to it is a
signed transaction.

## The shape of it

```
                     ┌──────────────────────────────────────────┐
   customer's        │  confidential VM (enclave-os-virtual)    │
   service           │                                          │
      ▲              │   ┌────────────┐    ┌─────────────────┐  │
      │  journeys    │   │ scheduler  │───▶│ journey engine  │  │
      └──────────────┼───│  (probe)   │    │ credentials +   │  │
                     │   └────────────┘    │ egress rules    │  │
                     │         │           └─────────────────┘  │
                     │         ▼                                │
   status page  ◀────┼──  ┌─────────┐   ┌──────────────────┐    │
   explorer     ◀────┼──  │  core   │──▶│ immutable-ledger │    │
   REST + tools ◀────┼──  │         │   │  + sqlledger     │    │
                     │    └─────────┘   └──────────────────┘    │
   callback     ◀────┼──  signed alerts        │                │
                     │                    /data (LUKS2)         │
                     └──────────────────────────────────────────┘
```

## Boot order, and why it is that order

The sealed volume is opened first, because the signing key and the credentials live there and nothing can be attested without them. The ledger is opened next, and the records of an earlier version, if any, are converted into it before anything else reads it. The configuration a previous boot wrote is restored from it. Then the process lifts the platform's configure gate for itself and republishes its attested extensions. It reads back the latest checkpoint it anchored at the control plane and refuses to run if its ledger is behind it or forked from it. Only then does it write the boot down, including the gap since the last one, and start the rounds.

That last step is not bookkeeping. Coverage is reported beside
availability precisely so a monitor that was not running cannot certify
uptime, and a gap in the readings is otherwise indistinguishable from a
quiet period.

## Storage

[`immutable-ledger`](https://github.com/Privasys/immutable-ledger) with
the history chain enabled, over Pebble, on the LUKS2 volume.

- Every row is a ledger entry, so one 32-byte root attests the whole
  record and any row can be returned with an inclusion proof. Readings
  are not kept one by one: once a five-minute round is over, one commit
  records what it saw for every app and check (see below).
- The SQL layer is embedded with no network listener: the application is
  the only policy boundary in front of its data.
- The history chain writes one reserved leaf per commit whose value
  binds the previous head and root, so the live root commits to the
  entire root lineage. Rewriting history between two anchors and staying
  consistent with the current head is a preimage attack.
- The commitment key is derived from the sealed master secret. Deriving
  rather than delivering removes a class of "the monitor came back but
  cannot open its own record" failures on an unattended restart; the
  volume is the confidentiality boundary either way.

Checkpoints are the one thing that does not live in the tree, and
cannot: a checkpoint states the root at a version, and writing it as a
row would advance the version past the one it states. They live beside
the ledger in their own keyspace, and the chain carries its own
integrity by naming its predecessor.

### One ledger for the instance and every app

Since v0.2.0 there is one ledger for the instance and every app it watches, in the one Pebble database of the process at `/data/records`, under the space `l/` followed by 16 zero bytes and `/`. Every table's first column is `app`, and it leads every primary key: an app's rows are its own, and the instance's own rows have the empty app. Each app's monitor works through a scoped view of the ledger, which refuses any statement that does not name its app (`app = '<id>'` in the statement, or the app's id as the `app` value of an INSERT), so a query that forgot to filter by app fails instead of reading another app's rows. The guard parses each statement with the parser the SQL engine itself uses, so comments, double-quoted strings and every other piece of syntax are read as the engine reads them, and checks the parsed statement: exactly one statement; a SELECT, UPDATE or DELETE on one named table (no join, comma list, subquery, derived table, WITH or UNION) whose WHERE clause is a conjunction holding `app` = '<the app>' as one of its top terms, with no OR, XOR or NOT; an UPDATE that does not set `app`; an INSERT of one row whose `app` value is the app's, with no ON DUPLICATE KEY UPDATE; or BEGIN, COMMIT, ROLLBACK and SHOW TABLES. The few ways around a view (the unscoped store, the backend keyspaces beside the ledger, and the verified read of a row) are listed in `internal/store/allowlist_test.go`, which fails when a new use appears. An app's inclusion proof is its row and its path in the one tree, which shows nothing of another app's rows.

What an app's view does show of the ledger as a whole: its version and root (in every proof and in the attested certificate), the number of the last transaction across the ledger and the last round committed (in every checkpoint's summary), and so, over time, roughly how much the ledger as a whole changes. None of it names another app or says anything about one. The privacy text says so.

One ledger rather than one per app is what makes one commit a round possible, and one checkpoint, one anchor and one reclaim for the whole instance. The database has one 64 MiB block cache, a 32 MiB memtable (two at most while one is written out), one write-ahead log, and at most 256 table files open, whatever the number of apps.

Up to v0.1.43 each record had a ledger of its own: in a space of this database (`i/` for the instance, `t/<app id>/` for an app) from v0.1.41, and in a database of its own (`record/ledger`, `tenants/<app-id>/record/ledger`) before that. Those records are converted into the one ledger once, at the upgrade (see [Converting the records of earlier versions](#converting-the-records-of-earlier-versions)).

## Transactions

Every state change goes through one function. It validates the envelope,
writes the transaction row ahead of its effects, applies them, and
commits, all inside one SQL transaction, so the whole action is a single
ledger commit and adds exactly one link to the lineage chain.

The envelope is the git-style commit message: kind, tenant, service,
author (subject, display name, acting role), timestamp, a required
message under 72 characters, and typed links to earlier work. The
envelope and the write set are hashed together into the transaction id,
so a change and the reason for it are one object and neither can be
substituted.

## Rounds: one commit every five minutes, for everything

A reading is not a ledger row. A tick of the scheduler runs detection over its readings at once, and what they change is a ledger transaction as before: a monitor or component that changes state, an incident that opens or closes, an alert. The detection counters (how many identical readings in a row) are working state, kept beside the ledger in a keyspace of its own, keyed by app. Then each reading goes to the round it was taken in, in memory.

The monitor runs in rounds of five minutes. Once a round is over and the commit lag has passed (`MONITOR_ROLLUP_LAG`, 45 seconds by default), the round committer makes one ledger commit for every app and check at once:

1. It updates each check's row of `app_hours` for the current hour: the round's two bits (`done`: a reading of the service was taken; `ok`: none of the round's readings was down), its entry (when in the round the check ran, its verdict, the slowest attempt, its failure class), the counts and the latency statistics.
2. It closes the rows of an hour that has ended: their entries go, the bitmaps, counts and statistics stay.
3. It ages what is due (below).
4. It inserts the round's own row in `rounds`: the round's time by the trusted clock, the time it was committed, what the commit wrote, merged and deleted, and the platform clock's reading of every enclave and vault in the round. The fleet positions the clock produced are written in the same commit.

A check that did not run in a round has its `done` bit clear and a reason counted in its row: switched off, not due in this round (its interval is longer), no reading by the round's commit, a reading the monitor could not take (an error), the monitor was stopping, the monitor was not running (no round was committed then: a round that ended before the process started is never committed as one with no reading), or the check did not exist yet (only for rounds before the check was first configured). So an omitted check is never confused with a failure nobody recorded. Every closed row accounts for every round of its period: done, or counted under a reason.

A round is down when any reading in it was down. A check that runs more often than once a round therefore rounds a short outage up to the round, and never hides one. The zero-config check runs once a round.

The round's commit carries no transaction envelope: it is the monitor's own bookkeeping, its row in `rounds` says what it is, and every row it writes is the attested monitor's word under the next signed checkpoint. A reading that arrives after its round was committed has already moved detection, and is left out of the trace. As the monitor stops, the round in progress is committed as it stands.

### Ageing

| Age | One row covers | Holds |
| --- | --- | --- |
| current hour | 1 hour, updated every round | bitmaps, counts, the individual entries |
| up to a day | 1 hour | bitmaps (12 bits), counts, latency statistics |
| up to 30 days | 4 hours | bitmaps (48 bits), counts, latency statistics |
| up to a year | 1 day | bitmaps (288 bits), counts, latency statistics |
| beyond a year | deleted | |

A merge inserts the merged row and deletes its sources in the same commit, so the ledger records the merge itself. The bitmaps are concatenated bit for bit, so every round stays individually visible for a year, and availability is computed to the five minutes at every age. Counts add up. The latency statistics of a merged row are derived: the median is the attempt-weighted median of the sources' medians, the 95th percentile the attempt-weighted 95th percentile of theirs, the maximum is exact.

A merge refuses sources that leave part of the target unaccounted for, unless the gap is explained round by round: a round the monitor did not commit (its `rounds` row says so) was not run, and a round before the check was first configured was not configured. A gap nothing explains (an hour row missing while the monitor was running, or any gap in history converted from an earlier version) is refused: the rows are kept as they are, the refusal is logged and pages the monitor app's leads, and the ageing moves on to the periods after it. A refused row still goes once it is a year old, like every other row. A period merged from converted rows and recorded ones names its source as the version followed by ", in part". The `rounds` rows age the same way: a closed hour's rounds become one hour row, and so on.

`app_hours` has no index besides its key, (app, check, period start): an index entry costs about as much as the row's tree nodes, every read is of one app's rows, and the ageing finds what is due at the start of each check's own range of the key.

The figures every page draws and every report cites are stretches of rounds in the same state, read from the bitmaps (one interval per stretch, clipped to the period asked for). A round with no reading is a gap in coverage, never time the service was up.

## The journey engine

A journey is an ordered list of steps executed under one timeout, with
cleanup steps that run whether or not the rest succeeded.

Templating has three namespaces and no expressions: `vars.x` for values
extracted earlier, `secrets.x` for credentials, `gen.x` for a generated
uuid or timestamp. A monitoring journey that needs a programming
language is a journey nobody can read in a dispute, and every construct
added there is one more way for a credential to end up somewhere it was
not meant to go.

The engine draws one distinction the rest of the system depends on. A
failure of the watched service is downtime; a failure of the monitor
itself is an error, and is charged to coverage instead.

## Credentials

A credential is encrypted under a per-entry key held in a keyring that
is itself encrypted under a key derived from the sealed master secret.
It is bound at creation to a host or subtree, and the vault refuses to
hand it over for a request anywhere else, so the rule is enforced below
the caller rather than by it.

Redaction happens on the way out. Every secret value used in a journey
is registered with a redactor, captures pass through it before they can
be stored, and the engine then asserts its own output no longer contains
any of them. A leak turns the reading into an error with no captures
rather than writing a credential into the record.

## Egress

The enclave runtime does not filter outbound traffic today, so the
application does. The allowlist is rebuilt from the monitor definitions
and the declared callbacks, both of which are signed transactions, and a
request to anything else is refused in the dialler and recorded.
Redirects are refused unless a step opts in, and every hop is checked.

This is app-enforced, not kernel-enforced, and the docs say so.

## The HTTP surface

- **Public**, no token: the status page, the Statuspage-shaped JSON, the
  Atom feed, the well-known document with the signing key, and the
  evidence endpoint behind the uptime bars. A status page behind a login
  is not a status page.
- **Authenticated**: the REST API and the manifest's tools, resolved
  against the built-in role model from the identity provider's token.
- **Configure**: gated by the runtime to the app's owners and admins, at
  enclave level, so the application cannot omit the check.

## One monitor per app

The shared platform instance also runs a monitor for each app the platform hosts, under `tenants/<app-id>/`. Each has its own rows in the instance's ledger (see [Storage](#one-ledger-for-the-instance-and-every-app)), its own credential vault under its own key, and its own outbound allowlist. Only the process, the signing key, the ledger and a limit on concurrent journeys are shared. A query that forgot to filter by app is refused by the app's view of the ledger, a report is about one app, and removing an app deletes its rows in one commit and its directory.

Every authenticated route is also served under `/api/v1/apps/{app}/`
for that app's monitor, with the tools under the same prefix. The caller
is resolved against that app from the platform token's roles:

| Token role | Role here |
| --- | --- |
| `privasys-platform:admin` | platform admin, on every app |
| `privasys-platform:app:<hex>:owner`, `:admin`, `:support-admin` | app admin |
| `privasys-platform:app:<hex>:support-member` | app member |
| `privasys-platform:app:<hex>:viewer`, `:support-viewer` | app viewer |

`<hex>` is the app id in lower-case hex without dashes. A role on one
app grants nothing on another or on the instance's own record, and the
instance's own roles grant nothing on an app. The caller is resolved
before the monitor says whether the app is watched, so a stranger learns
nothing about which apps are.

`POST /api/v1/apps/{app}/enable` creates an app's monitor (the app's
admins or a platform admin); `DELETE /api/v1/apps/{app}` removes it and
everything it held (platform admins only); `GET /api/v1/apps` lists them
for the platform admins.

Every five minutes the instance reads the platform's app list from the control plane (`GET /api/v1/platform/apps`, as an attested app holding the `app-status` right). Each app with a monitor gets a zero-config status: a service named after the app, private until its team makes it public, one component, and an attested check of `https://<app host>/readiness` once a round. The check is the app's own: an app's attested step can only check that app, at the hostname the control plane gives it, so a team cannot point the monitor's attestation credentials anywhere else. It opens an RA-TLS connection to the app in challenge mode, has the attestation server verify the quote, and requires the app's certificate to carry, under OID `1.3.6.1.4.1.65230.4.2`, the build the control plane names for the app (`GET /api/v1/apps/{id}/resolve`). A wrong build is a failed check, of class `attestation`; the build is read again once before a mismatch counts, in case the app was just redeployed. The readiness request is then made in that session, and any answer below 500 counts as up. Nothing from the handshake is kept. A control plane that names no build is the monitor's own error, which costs coverage and never counts as downtime. The check follows the app's address if it moves. An app missing from two complete listings in a row is gone, and its monitor is removed with everything it held.

An app's public status page is `/apps/{app}/`, with its data under
`/api/v1/public/apps/{app}/` and `/api/v2/apps/{app}/`. Until the app's
team makes a service public, every one of those answers 404, the same
as for an app with no monitor. The manifest declares these routes as
`surfaces`, so they are served in the clear and the declaration is part
of the measured image.

The status page and the explorer are served from inside the measured
image. A vanity domain in front of this is a redirect, never a proxy:
the point is that the page a reader runs comes from the build whose
measurement is in the certificate.

## On-call

Each app's monitor pages its team when a component goes down. A page goes
to whoever is on call and whoever asked to be told at that hour, then to
every responder, then to the app's leads, and last to the leads of the
monitor app itself, who run the platform. Each level has the team's
chosen time to take it.

A page in the wallet is a form. The wallet offers its buttons only after
this monitor confirms, over an attested channel, that it has that exact
form open, and an answer counts only as a token the identity provider
signed for that form and that person. Every send, failure, answer and
escalation is kept on the page's record.

What people choose (channels, address, hours, dates away) is personal
data, so it lives in `oncall.json` in the app's directory rather than in
the append-only ledger, and each person can remove their own.

Mail goes through Microsoft Graph, authenticated by a two-year certificate
generated on the sealed volume. Only its public half leaves, at
`/api/v1/public/mail-certificate`. The monitor app's leads are warned 60
and 30 days before it expires.

## Attested extensions

| OID | Value |
| --- | --- |
| `1.3.6.1.4.1.65230.4.2` | the workload image digest, measured by the platform |
| `1.3.6.1.4.1.65230.5.4.1` | SHA-256 of the report signing public key |
| `1.3.6.1.4.1.65230.5.4.2` | the live ledger root |

The ledger root is the root of the one ledger that holds the instance and every app, so a handshake pins the state of every app at once.

A reader takes the signing key from this certificate, never from a plain HTTP fetch: the key's bytes may come from anywhere (`/.well-known/privasys-monitor.json` serves them), and they are used only once their SHA-256 equals the value under `1.3.6.1.4.1.65230.5.4.1`, or the fingerprint the anchor holds. The status page asks the control plane of its own host for both (`/api/v1/apps/{monitor app}/attest`, which reads the certificate in an attestation of its own, and the anchor below); `monitor-verify` makes the RA-TLS handshake itself (`--attest`), or reads the anchor (`--anchor`).

## The anchor

Each signed checkpoint is published to the control plane, in the background and in order; those signed before the anchor is known, or while it answers 404, are queued. On start, the monitor reads back the latest checkpoint the control plane holds for it and refuses to run, and pages its team, when its ledger is behind it (a restore of an older copy of its storage) or holds a different checkpoint at that version (a fork). The control plane refuses a second, different checkpoint for a version it already holds; when it refuses one, the monitor stops signing checkpoints, ledger-wide, until an operator clears the halt.

The first time the control plane accepts a checkpoint, or the start finds that it already holds one, the ledger records it ("anchor seen"). From then on, any failure to read the anchor back at start (no control plane, 404, a network error, 5xx, a timeout) refuses the start and pages: an attacker who can make the anchor unreachable cannot thereby switch the check off. The control plane is only ever reached over https, and a configuration restored from the volume is checked for that again at every start.

What the monitor cannot catch on its own: a volume restored to a copy from before "anchor seen" was written, started while the anchor cannot be read. It then has no record that an anchor exists, and runs. The readers catch it: the status page and `monitor-verify chain --anchor` compare the monitor's latest checkpoint with the one the control plane holds, and fail when the anchor is ahead of the monitor or holds another checkpoint at the same version.

**Until the control plane serves the endpoint, v0.2.0 runs without rollback protection.** The endpoint is specified in [operations](operations.md#the-anchor-endpoint). Until then every call answers 404: the monitor logs at error level that rollback protection is not active, says so in every census line (`rollback_protection` in the `open descriptors` line), queues its checkpoints, and runs. The status page's attestation panel says "Rollback protection: not active (no anchor service)".

There is no public witness: anyone who connects sees the live root in the attested certificate and can keep it, and a customer who wants a public record keeps one.

## Converting the records of earlier versions

At the upgrade to v0.2.0 the records of earlier versions are converted into the one ledger once, before anything is watched, a record at a time: the instance's first, then each app's.

- A record of v0.1.41 to v0.1.43 is a space of `/data/records`; one of v0.1.40 is a database of its own. The old ledger is opened. Its last signed checkpoint is verified under the monitor's key, and the old ledger's history is checked to extend it; then it is kept in `predecessors` byte for byte, with the old root and version. A second checkpoint, made at the conversion and labelled so, covers what the old record wrote after its last one. Every other checkpoint the old record kept, and every continuity segment between them (v0.1.40.2 and later keep them), is kept too, byte for byte, in `predecessor_history`, so a holder of any older checkpoint of the old record can still prove that its final one extends theirs after the old directory is gone. The root of the last checkpoint must still be in the old ledger; a record whose ledger no longer holds it is not converted. A v0.1.40 directory a move to v0.1.43 left behind is kept the same way, in a row of its own. Right before an old record is removed, all of this is checked again against what it still holds.
- The readings it kept (minute rows, the minutes its windows committed, its reading rows, the log of the readings of v0.1.41 and later) become the app's `app_hours` rows, hour by hour up to the hour v0.2.0 first started in, merged to the width their age calls for. A round is done when a minute in it read the service, and up when none of its minutes was down. An hour kept only as an hour row is turned into rounds by its counts: as many done rounds as it had readings, up to twelve, and of those as many down as its share of down readings justifies, rounded up, so an outage is never smaller than its counts say; the down rounds are placed first, since which they were cannot be told. A round the record says nothing about is counted as not known. Such rows name the version they came from (`source`): they are the monitor's computation from that version's data, not readings this version committed, and the status page and the API say so for that period.
- The configuration, incidents, maintenance windows, alerts and their deliveries, reports, states, credentials' metadata, runtime events and the platform clock's tables are copied as rows of the app, and so are the transactions that carried them. The per-reading and fold transactions, the old tree, its history and its readings are not copied: a production volume of v0.1.40 is mostly unreclaimed history.
- What was written is read back and compared, the converted rows byte for byte and the copied rows by count, and only then is the old record removed: its directory, or its space (compacted at once, so the disk is given back), and the directory a move from v0.1.40 left behind.

A record is converted only with room for it (256 MiB and a tenth of its size free); without it, the conversion stops before that record and the monitor does not start, the records before it converted and removed. A stop part way is resumed: what a conversion that did not finish wrote is removed, and the record is done again. The record's row in `predecessors` is the last thing written, and says it is done.

They live in the manager's memory rather than on the volume, so they are
republished at every boot and after every configure.

## What is deliberately not here

- **Quorum across vantage points.** Designed for (every reading records
  the vantage it came from) and not built. One instance cannot
  distinguish a failure of the watched service from a failure of the
  path to it, and this build says so rather than implying otherwise.
- **A wire protocol into the SQL layer.** The application is the policy
  boundary; a listener would put one somewhere else.

## The browser leg

A monitor with `engine: browser` does not drive a page itself. It sends
the journey to
[container-app-browser](https://github.com/Privasys/container-app-browser),
a renderer in its own enclave with its own measurement, no vault and no
volume, and gets back what the page did: per-step outcomes, the
document's rendered text, screenshots where the journey asked for them,
console errors and the subresources that failed to load.

The split is not tidiness. A journey renders whatever the watched
service returns, which on a bad day is whatever an attacker put there,
and Chromium is a large attack surface to put beside a credential vault
and an availability record. Keeping it in a separate enclave means a
compromised page has nothing to find.

What crosses the gap is one request carrying resolved values and one
response carrying observations. Before that request is sent, the
renderer's certificate is checked for the workload image digest the
owner pinned at OID `1.3.6.1.4.1.65230.4.2`, so the question "which
build am I handing this credential to" is answered by a hardware quote
rather than by a hostname. The renderer, for its part, requires a shared
token: attestation says which build is on one end, the token says which
caller is on the other.

This is deterministic attestation. The quote binds a certificate that is
renewed daily, so what it establishes is that the key was generated
inside a genuine enclave running that measurement within the renewal
window. Challenge-response freshness needs a nonce in the ClientHello
and a TLS stack that carries one; that is a later upgrade, and the docs
say so rather than implying more.

**The judging stays here.** The renderer reports; this service decides.
Every visual judgement is arithmetic over the returned image: how much
of it is not background, and how many bits of a perceptual hash differ
from an approved baseline. Both are integers, both are re-derivable by
anyone holding the image, and neither needs the renderer to be trusted
about anything except what it saw. That is what keeps a report
recomputable, and it is why no model is asked whether a page looks
right.
