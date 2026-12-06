# Auditing the record

Four checks, in increasing order of how much they establish and
decreasing order of how much they require. The last one needs no key at
all, which is why it is the one an auditor actually runs.

Everything here runs against files. `monitor-verify` ships inside the
same image as the service, so an operator can hand a counterparty a
binary that checks the evidence rather than an invitation to trust it.

## Getting the key

```bash
curl -H "$AUTH" https://…/api/v1/checkpoints/key > key.json
```

Or, without a token, from the well-known document, which also names the
measurement the key is bound to:

```bash
curl https://…/.well-known/privasys-monitor.json | jq .signing_key > key.json
```

The same key's SHA-256 is published on the RA-TLS leaf certificate at
OID `1.3.6.1.4.1.65230.5.4.1`. A client that verified the certificate
therefore knows which build holds the key behind everything below.

## One row: `bundle`

```bash
curl -H "$AUTH" "https://…/api/v1/proofs/buckets/$MONITOR/60/$START" > bundle.json
monitor-verify bundle bundle.json --key key.json
```

Three things are established: the inclusion proof folds to the claimed
root, the service signed the bundle, and the state it was read at is the
state a signed checkpoint attests. Editing any field of the bundle
breaks the second check; editing the proof breaks the first.

The evidence endpoint behind the status page is anonymous, so a reader
with no account can do the same thing:

```bash
curl "https://…/api/v1/public/evidence/bucket?monitor=$MONITOR&width=60&start=$START"
```

That is what the status page itself does when a reader clicks a bar. The
arithmetic runs in the browser; the page is only the messenger.

Minutes are ledger rows only up to v0.1.40. For a later minute the same endpoints answer with the bundle of the hour's commitment row (`reading_hours`, keyed by check and hour), whose statement says so. That row holds the minutes of any hour that was not uniformly up, and the root over the hour's readings. An hour that was all up has no minutes kept: its hour bucket is the evidence, and each of its readings can be proven as below.

## One reading: `reading`

```bash
curl -H "$AUTH" "https://…/api/v1/proofs/readings/$READING" > reading.json
monitor-verify reading reading.json --key key.json
```

Since v0.1.41 a reading is not a ledger row of its own. Readings are kept in a raw log beside the ledger, and once an hour closes one transaction commits, for each check, the hour's aggregate and a SHA-256 Merkle root over that hour's readings. So a single reading is proven through its hour's commitment, not as its own ledger row. The evidence has two parts, and both are checked offline:

1. The path. `leaf` is the reading's canonical JSON (base64): object members sorted by key, no whitespace, the shortest form of every number. Its leaf hash is `SHA-256(0x00 ‖ leaf)`, and each hash in `path` is a sibling on the way up, combined as `SHA-256(0x01 ‖ left ‖ right)`. The tree is the one RFC 9162 defines (the same as RFC 6962): a tree of `count` leaves splits at the largest power of two below `count`, and `index` is the reading's position among that check's readings of the hour, ordered by the time they were taken and then by id. Folding the leaf up the path, with the verification algorithm of RFC 9162 section 2.1.3.2, must give `merkle_root`. Any implementation of the RFC can do this step.
2. The commitment. `hour` is an ordinary evidence bundle for the `reading_hours` row of that check and hour. Its row must hold the same `merkle_root`, `reading_count` equal to `count`, and `scheme` equal to `rfc9162-sha256/canonical-json/v1`. The bundle is then checked like any other: the inclusion proof folds to the root it names, the monitor signed it, and that root is the state a signed checkpoint attests.

`monitor-verify reading` runs every step and also checks that the `reading` shown is the leaf committed and was taken inside the hour. What this establishes is the same as for a row: the reading is part of the state the checkpoint attests. As for any bundle, the link from the root to the row's values is the monitor's signature over the bundle, because the ledger's value commitments are keyed and the key stays in the enclave; the path from the reading to the root needs no key and no trust at all.

A reading is provable once its hour is committed, a minute and a half after the hour ends. Before that the endpoint says when to ask again. A reading recorded after its hour was committed (a journey whose timeout ran past that point) is kept and shown but is not part of any commitment, and the endpoint says so. A reading recorded by v0.1.40 or earlier is a row: the same endpoint returns its row bundle as `ledger_row`, and `GET /api/v1/proofs/samples/{id}` still returns that bundle directly. For such a reading `monitor-verify reading` checks that the row is the reading named and belongs to the check named in `monitor_id`, that the `reading` shown is exactly what the row holds (derived from the row the way the monitor derives it), and that the file does not also carry an hour's commitment (`leaf`, `path`, `merkle_root`, `hour` and the rest): a reading is proven one way or the other, never both.

## The anchors: `chain`

```bash
curl -H "$AUTH" "https://…/api/v1/checkpoints?limit=1000" > chain.json
monitor-verify chain chain.json --key key.json
```

Every checkpoint is signed, and every one names the version and root of
the one before it. A service that served two histories has to have
signed both, and the fork appears as a link that does not match.

Checkpoints are what a customer holds outside the system that produced
them. Keep them. A record restored from an older copy of its own storage
is a consistent history, just not the current one, and the only thing
that catches it is a checkpoint the customer already had. A customer's
own receipt of a checkpoint also bounds the enclave's clock claim
against their own, which is the answer to "the timestamps are the
enclave's assertion".

## The history: `lineage`

```bash
FROM=$(jq '[.checkpoints[].checkpoint.version] | min' chain.json)
TO=$(jq   '[.checkpoints[].checkpoint.version] | max' chain.json)
curl -H "$AUTH" "https://…/api/v1/audit/roots?from=$FROM&to=$TO" > roots.json

jq -n --slurpfile c chain.json --slurpfile r roots.json --argjson f "$FROM" --argjson t "$TO" '{
  from: ($c[0].checkpoints[] | select(.checkpoint.version == $f)),
  to:   ($c[0].checkpoints[] | select(.checkpoint.version == $t)),
  roots: $r[0].roots }' > lineage.json

monitor-verify lineage lineage.json --key key.json
```

Every commit extends a hash chain over the root sequence, and the chain
head is itself a leaf, so the live root commits to the entire history
behind it. Given two anchors and the roots between them, all of which
are public, the earlier head folds forward with a pure function and has
to arrive at the later one:

```
head_v = SHA-256("immutable-ledger:history:v1" ‖ head_{v-1} ‖ root_{v-1} ‖ v)
```

A record that was rewritten in between cannot reach the anchored head:
doing so is a preimage attack. The fold needs no commitment key and no
access to the service, which is what makes it a third party's check
rather than the operator's.

## The report: `report`

```bash
curl -H "$AUTH" -X POST https://…/api/v1/reports \
  -d '{"window":"calendar_month","previous":true,"include_proofs":true}' \
  | jq .report > report.json

monitor-verify report report.json --key key.json
```

This is the one that matters, because it does not check that a number
was signed. It recomputes the number.

| Check | What it establishes |
| --- | --- |
| signature | the document is the one the service signed, evidence included |
| evidence commitment | the bundled readings hash to what the report committed to |
| recorded row | the report is a row in the authenticated state, with its proof |
| document | the numbers match the bytes the ledger row holds |
| anchor | that state is one a signed checkpoint attests |
| agreed service time, downtime, availability, user-weighted availability, coverage | each recomputed from the readings and compared |
| objectives | each verdict reproduced, including an indeterminate one |
| declared outages | **no interval the readings show as down is missing from the report** |

The last row is the one to read twice. A supplier who edits a report to
hide an outage fails the signature and the arithmetic; a supplier who
swaps the evidence for a friendlier set fails the commitment and the
arithmetic in the other direction. Both are exercised in CI on every
push, in both directions, and the build fails if either tampered
document verifies.

## What a checkpoint says

A checkpoint signs the version, the root and the history head of the record, which bind its whole state. It also carries a short summary for people reading it: the number of the last transaction (transactions are never deleted, so this is how many there are), and how many monitors are switched on, incidents and reports there are. From v0.1.37 it no longer counts the readings: that count read the whole history with the record locked. Older checkpoints, which have the count, still verify.

A checkpoint is issued every six hours and when the monitor stops. A stop has eight seconds; the stop itself is always recorded, and the checkpoint of an app whose turn comes after that time waits for the next one.

## Audit and then prune

Readings are kept for the retention window, 90 days unless configured otherwise, and then removed in whole hours, under a signed transaction that says so: a `prune_marks` row with scope `readings`, the time range and the number removed. A pruned interval reads as "pruned under this policy", which is a different statement from "no such interval". Only hours whose commitment is in the ledger are removed. What stays is what the arithmetic used: every hour's aggregate and its commitment (root and count), and the minutes of every hour that was not uniformly up, so a report over a period older than the window recomputes exactly as it did. After the window a single reading can no longer be produced, so it can no longer be proven; its hour's root still shows how many readings there were and that the record has not been altered since. Readings recorded as ledger rows before v0.1.41 are removed the same way, as before.

Reclaiming the ledger's own history is a second step, and it only runs behind a checkpoint that has been published for a full checkpoint interval (six hours by default). A checkpoint is signed and published when it is issued: on the public checkpoint chain, in every bundle and every report. Once it has been published for a full checkpoint interval, the next scheduled checkpoint has followed it and anyone who keeps the chain has had that time to fetch it and the roots behind it. The rule is about time: the monitor does not know, and does not claim, that anyone outside actually holds the checkpoint. After each scheduled checkpoint the monitor reclaims behind the newest checkpoint published for that long, logs what it removed, and records a `storage_reclaimed` runtime event naming the version, the checkpoint and the number of records.

What goes is what that checkpoint stands in for: the tree nodes and values that earlier versions superseded, and the roots of the versions before it. From then on:

- the current state, every proof at or after that checkpoint, and every reading's proof through its hour are unchanged;
- the checkpoint chain is unchanged, and `monitor-verify chain` checks all of it;
- `monitor-verify lineage` folds from that checkpoint, or any later one, to the present;
- proofs at versions before that checkpoint, and the roots behind it (`/api/v1/audit/roots` for that range), are no longer served, as the design intends.

An auditor who wants to fold the lineage across a stretch should fetch the roots within a checkpoint interval of the checkpoint that ends it, or keep the checkpoints and fold from the last one they hold. The audit cadence therefore bounds how long the detail survives, which is the trade being made and is worth stating to whoever asks.
