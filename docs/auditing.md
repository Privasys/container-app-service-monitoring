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

### A minute, from v0.1.41

Hours are ledger rows, and so are the minutes recorded up to v0.1.40: their bundles are unchanged, and a report issued before v0.1.41 verifies as it always did. A later minute is not a row of its own. It is proven by the row that holds it, and the bundle names the minute in its `bucket` field:

| The minute | The row the bundle proves |
| --- | --- |
| in a committed window | the window's commitment (`reading_windows`, keyed by check and window start), which keeps every minute of the window |
| in the window still open, cited by a report | the report (`reports`), whose row commits to the exact evidence its arithmetic used |

Readings are committed in windows, five minutes long by default (`MONITOR_READING_WINDOW`; whole minutes, at least one, dividing an hour). A window is committed once it has closed and the commit lag has passed (`MONITOR_ROLLUP_LAG`, 45 seconds by default), on the scheduler's next fold, which runs every 15 seconds. So a minute is provable through its window within about a minute after the window ends, at most about six and a half minutes after it was read. Every window row keeps all of its minutes, up or down, so every minute the status page draws is checkable once its window is committed, and stays so after the readings themselves have passed their retention.

`monitor-verify bundle` runs a fourth check, `interval`: it finds the named minute in the proven row (in the window's kept minutes, whose window must contain it, or in the report's evidence, which must also hash to the report's `evidence_hash`) and requires the start, width, check, counts, latencies and verdict all to be equal. Editing the `bucket` field breaks that check and the signature; claiming the row absent breaks the inclusion proof; editing the row breaks the signature. The status page runs the same check in the reader's browser, and also requires the minute proven to be the figure the page drew.

What a report row proves is narrower than what a committed window proves. It shows the minute as the monitor stated it in that report, signed and anchored, not that the minute follows from committed readings: in a window still open there are none yet. Once the window is committed, its own row holds the minute and the readings, and the endpoints prove the minute through the window from then on. The bundle for a minute in an open window comes from the newest report that cites it, which may not be the report you hold; `monitor-verify report` checks the proofs attached to the report you hold against that report's own evidence.

A minute held by neither row is not committed yet, and the endpoints answer with when it will be, never with an absence proof: the authenticated endpoint with an error naming the time, the public one with HTTP 409 and `committed_by`, a Unix time. An hour that is not committed is answered the same way. A minute in a committed window in which the check took no readings is an error that says so. The public uptime document carries `committed_until` (the end of the last committed window), `window_seconds` and `commit_lag_seconds`, so the status page only offers checks for committed figures and, for a bar whose figures are all in the open window, says from when they are checkable.

A report issued with `include_proofs` attaches these bundles for the minutes inside its outages, and `monitor-verify report` checks each one and that it proves a minute the report's evidence holds.

## One reading: `reading`

```bash
curl -H "$AUTH" "https://…/api/v1/proofs/readings/$READING" > reading.json
monitor-verify reading reading.json --key key.json
```

Since v0.1.41 a reading is not a ledger row of its own. Readings are kept in a raw log beside the ledger, and once a window closes one transaction commits, for each check, a SHA-256 Merkle root over that window's readings and their count. So a single reading is proven through its window's commitment, not as its own ledger row. The evidence has two parts, and both are checked offline:

1. The path. `leaf` is the reading's canonical JSON (base64): object members sorted by key, no whitespace, the shortest form of every number. Its leaf hash is `SHA-256(0x00 ‖ leaf)`, and each hash in `path` is a sibling on the way up, combined as `SHA-256(0x01 ‖ left ‖ right)`. The tree is the one RFC 9162 defines (the same as RFC 6962): a tree of `count` leaves splits at the largest power of two below `count`, and `index` is the reading's position among that check's readings of the window, ordered by the time they were taken and then by id. Folding the leaf up the path, with the verification algorithm of RFC 9162 section 2.1.3.2, must give `merkle_root`. Any implementation of the RFC can do this step.
2. The commitment. `window` is an ordinary evidence bundle for the `reading_windows` row of that check and window. Its row must hold the same `window_start` and `width_seconds` as the evidence's `window_start` and `window_width`, the same `merkle_root`, `reading_count` equal to `count`, and `scheme` equal to `rfc9162-sha256/canonical-json/v1`. The bundle is then checked like any other: the inclusion proof folds to the root it names, the monitor signed it, and that root is the state a signed checkpoint attests.

`monitor-verify reading` runs every step and also checks that the `reading` shown is the leaf committed and was taken inside the window. What this establishes is the same as for a row: the reading is part of the state the checkpoint attests. As for any bundle, the link from the root to the row's values is the monitor's signature over the bundle, because the ledger's value commitments are keyed and the key stays in the enclave; the path from the reading to the root needs no key and no trust at all.

A reading is provable once its window is committed. Before that the endpoint says when. A reading recorded after its window was committed (a journey whose timeout ran past the lag) is kept and shown but is not part of any commitment, and the endpoint says so. A reading recorded by v0.1.40 or earlier is a row: the same endpoint returns its row bundle as `ledger_row`, and `GET /api/v1/proofs/samples/{id}` still returns that bundle directly. For such a reading `monitor-verify reading` checks that the row is the reading named and belongs to the check named in `monitor_id`, that the `reading` shown is exactly what the row holds (derived from the row the way the monitor derives it), and that the file does not also carry a window's commitment (`leaf`, `path`, `merkle_root`, `window` and the rest): a reading is proven one way or the other, never both.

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
| interval proofs | with `include_proofs`, each minute inside an outage is proven by the row that holds it, and is one the evidence cites |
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

Readings are kept for the retention window, 90 days unless configured otherwise, and then removed in whole hours, under a signed transaction that says so: a `prune_marks` row with scope `readings`, the time range and the number removed. A pruned interval reads as "pruned under this policy", which is a different statement from "no such interval". Only readings whose window is committed are removed. What stays is what the arithmetic used: every hour's aggregate, and every window's commitment (root and count) with all its minutes, so a report over a period older than the retention window recomputes exactly as it did. After the retention window a single reading can no longer be produced, so it can no longer be proven; its window's root still shows how many readings there were and that the record has not been altered since. Readings recorded as ledger rows before v0.1.41 are removed the same way, as before.

Reclaiming the ledger's own history is a second step, and two conditions hold before it removes anything behind a checkpoint. First, the continuity from every earlier checkpoint to that one is kept (below): this is what lets anyone who holds an earlier checkpoint prove the later ones extend it after the roots between them are gone, and it does not depend on anyone outside having fetched anything. If the continuity cannot be computed, does not fold, or cannot be written, nothing is reclaimed. Second, the checkpoint has been published for a full checkpoint interval (six hours by default), so the next scheduled checkpoint has already followed it. After each scheduled checkpoint the monitor reclaims behind the newest checkpoint that meets both, logs what it removed, and records a `storage_reclaimed` runtime event naming the version, the checkpoint and the number of records.

What goes is the tree nodes and values that earlier versions superseded, and the roots of the versions before that checkpoint. From then on:

- the current state, every proof at or after that checkpoint, and every reading's proof through its window are unchanged;
- the checkpoint chain is unchanged, and `monitor-verify chain` checks all of it;
- the continuity between every pair of checkpoints is kept and served, and `monitor-verify continuity` checks it from any checkpoint to any later one;
- `monitor-verify lineage` folds from that checkpoint, or any later one, to the present;
- proofs at versions before that checkpoint, and the roots behind it (`/api/v1/audit/roots` for that range), are no longer served, as the design intends.

## Continuity across reclaimed history: `continuity`

The continuity proof shows that a newer checkpoint extends an older one: the history the newer checkpoint signs is the older checkpoint's history, unrewritten, followed by what came after. An auditor who last saw any checkpoint, however long ago and however many reclaims since, can check that the current checkpoint extends theirs.

```bash
# The checkpoint you hold, as the monitor signed it (an entry of /api/v1/checkpoints).
curl -H "$AUTH" "https://…/api/v1/proofs/continuity?from=$HELD_VERSION" > continuity.json
monitor-verify continuity continuity.json --key key.json --from held.json
```

`to` may be given as well; without it the run ends at the latest checkpoint. Both must be versions of checkpoints. A very long run (more than 200,000 versions) is refused with the checkpoint to ask up to first; the parts chain at the checkpoints.

The answer holds every checkpoint from `from` to `to`, in version order, and one segment for each consecutive pair. A segment between checkpoints A (version a) and B (version b) holds the roots of every version strictly between them, a+1 to b-1. The monitor keeps the segment for each pair before it reclaims the history behind B, beside the checkpoints, where no reclaim reaches; it costs 32 bytes for each version between the two checkpoints, plus 8. Segments for pairs whose history is not reclaimed yet are computed from the ledger when asked for, and checked the same way.

`monitor-verify continuity` checks, with nothing but the file and the public key:

1. with `--from`, the run starts at the checkpoint you hold: the same instance, version, root and head;
2. every checkpoint is signed by the key, all by the same instance, in strictly increasing version order, and each names the one before it when it names a predecessor;
3. for each pair, starting from A's head and A's root, it applies the link above once for each version up to b, taking the segment's roots in order, and the result must be exactly the head B signs. The segment must name A's and B's versions and hold exactly b - a - 1 roots.

Why this is a consistency proof: B's head is the end of a hash chain over every root before b, and A's head is the same chain up to a. The fold starts from A's head and A's root, so it reaches B's head only if B's history contains A's state at version a and everything A's head commits to before it. A B whose history differs from A's at or before a, or a segment with any root changed, dropped, added or reordered, folds to a different head; making it reach B's head anyway would need a SHA-256 preimage. This establishes what an RFC 9162 consistency proof establishes, that the older state is a prefix of the newer history, for a hash chain rather than a Merkle tree, so the proof grows with the number of versions between two checkpoints rather than with its logarithm.

What it rests on: the fold itself needs no key and no trust in the segment. What ties each head to its checkpoint's root is the monitor's signature over the checkpoint; inside the ledger the head is a leaf of the tree, so the root commits to it, but that leaf is keyed and can only be checked with the commitment key. Two signed checkpoints for the same version with different roots are equivocation whatever the continuity says, and `monitor-verify chain` looks for them.
