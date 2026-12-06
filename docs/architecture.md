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

The sealed volume is opened first, because the signing key and the
credentials live there and nothing can be attested without them. The
record is opened next, and the configuration a previous boot wrote is
restored from it. Then the process lifts the platform's configure gate
for itself and republishes its attested extensions. Only then does it
write the boot down, including the gap since the last one.

That last step is not bookkeeping. Coverage is reported beside
availability precisely so a monitor that was not running cannot certify
uptime, and a gap in the readings is otherwise indistinguishable from a
quiet period.

## Storage

[`immutable-ledger`](https://github.com/Privasys/immutable-ledger) with
the history chain enabled, over Pebble, on the LUKS2 volume.

- Every row is a ledger entry, so one 32-byte root attests the whole
  record and any row can be returned with an inclusion proof. Raw
  readings are the exception: they sit beside the ledger and are
  committed a window at a time, every five minutes by default (see
  below).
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

### One database, one space per record

Every record in the process, the instance's own and each app's, lives in one Pebble database at `/data/records`. Each record has a space of its own in it: every key it writes is stored under a fixed-length prefix, `t/` followed by the 16 bytes of the app's id and `/` for an app, and `i/`, 16 zero bytes and `/` for the instance. The ledger never sees the prefix. It talks to a backend that adds the prefix to every key it writes or reads, stops every scan at the end of its space (an open-ended scan included), and takes the prefix off every key it returns. So each record keeps its own ledger, commitment key, history chain, SQL layer and root, and its roots, proofs and audits are byte for byte what they would be in a database of its own. The tests replay the same work into both and compare them.

One database rather than one per record is a matter of scale. Each database had 8 file descriptors, a memtable of up to 4 MiB, an 8 MiB block cache and 6 goroutines of its own, and with the platform's limit of 1024 descriptors a monitor stopped at about 93 apps. The shared database has one 64 MiB block cache, a 32 MiB memtable (two at most while one is written out), one write-ahead log, and at most 256 table files open, whatever the number of apps. It is not split into shards: one write-ahead log lets concurrent commits share a sync, and a shard would only add back descriptors and goroutines.

Before this, each record had a database of its own, at `record/ledger` for the instance and `tenants/<app-id>/record/ledger` for an app. A record found there is moved into its space when it is first opened, as described in [operations](operations.md#storage).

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

## Readings and the hours that commit them

A reading is not a ledger row. Since v0.1.41 a tick of the scheduler appends its readings to a raw log: a plain keyspace (prefix `R`) of the same Pebble store the ledger uses, on the same sealed volume, outside every prefix the ledger, its SQL layer and the checkpoints use. The readings and the detection counters they move (how many identical readings in a row) are one atomic write batch, so a crash leaves both or neither. The log adds no file and no descriptor: an app costs the descriptors its store already costs, whether the store is its own or shared with other apps.

What the readings change is still a ledger transaction. A monitor or component that changes state, an incident that opens or closes, an alert: each is one commit, written under the same hold of the store as the readings that caused it, naming them. Those are rare, and they are what an audit asks about. A reading that changes nothing costs the ledger nothing.

Readings are committed in windows: five minutes by default (`MONITOR_READING_WINDOW`; whole minutes, at least one, dividing an hour, so windows tile every hour). Once a window has closed and the commit lag has passed (`MONITOR_ROLLUP_LAG`, 45 seconds by default), the scheduler's next fold, every 15 seconds, commits it in one transaction. For every check that took readings in it, the transaction writes a `reading_windows` row: the number of readings and the SHA-256 Merkle root over them, in the tree of RFC 9162, and the window's minute buckets, compactly. Each leaf is the canonical JSON of one reading, and the leaves are in the order the readings were taken, then by id. The hour bucket (counts, latency percentiles, the verdict) stays the long-lived aggregate: it is folded from the hour's minutes in the transaction of the hour's last window. Minutes of the window still open are computed from the log when they are read, by the same arithmetic. An app with more checks than one transaction holds commits its window in several parts, the last carrying the watermark.

One check on a sixty second interval therefore costs twelve versions an hour, where v0.1.40 cost 120, and every figure on the status page is provable within about a minute of its window closing. Keeping every minute in every window costs about 3 KiB an hour per check. The window can be set from one minute (sixty versions an hour a check) to an hour (one).

A reading that arrives after its window was committed (a journey whose timeout runs past the lag) is kept under its own tag and left out of the window, so the window's root and every other reading's proof stay valid.

Readings recorded by v0.1.40 and earlier are `samples` rows, and their minutes `buckets` rows. Both stay, readable and provable as rows. Every read joins them with the log for times before the log began, so the history does not restart at the upgrade.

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

The shared platform instance also runs a monitor for each app the platform hosts, under `tenants/<app-id>/`. Each has its own record, opened under a commitment key derived for that app alone, its own credential vault under its own key, and its own outbound allowlist. Only the process, the signing key, the storage database the records live in (each in a space of its own, see [Storage](#storage)) and a limit on concurrent journeys are shared. A query that forgot to filter by app has nothing else in its ledger to leak, a report is about one app, and removing an app is removing its space from the database and its directory.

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

Every five minutes the instance reads the platform's app list from the
control plane (`GET /api/v1/platform/apps`, as an attested app holding
the `app-status` right). Each app with a monitor gets a zero-config
status: a service named after the app, private until its team makes it
public, one component, and a check that fetches
`https://<app host>/readiness` every minute. The runtime lets that GET
through the gateway with no sealed session and it reaches the app
itself, so any answer below 500, even a 404 from an app with no such
route, counts as up. The check follows the app's address if it moves.
An app missing from two complete listings in a row is gone, and its
monitor is removed with everything it held.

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

On an instance that also hosts apps' monitors (below), the ledger root
extension is instead SHA-256 over the sorted lines `<tenant> <root>
<version>`, one per record, the instance's own included and joined by
newlines. A handshake then pins the state of every record at once; each
app's own root comes from that app's checkpoints.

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
