# Auditing the record

Four checks, in increasing order of how much they establish and
decreasing order of how much they require. The last one needs no key at
all, which is why it is the one an auditor actually runs.

Everything here runs against files. `monitor-verify` ships inside the
same image as the service, so an operator can hand a counterparty a
binary that checks the evidence rather than an invitation to trust it.

## Results and exit codes

Every check `monitor-verify` runs is printed as PASS, FAIL or OPEN, followed by a `result:` line.

- PASS: established.
- FAIL: refuted. The run exits 1, whatever else it found.
- OPEN: neither established nor refuted by the file alone. Today the one OPEN check is a bundle read at a later version than the checkpoint it carries (the monitor signs at most one checkpoint a round): you settle it with a checkpoint you hold for that version. A run with no failure and at least one OPEN check exits 2. With `--allow-open` it exits 0, and still prints OPEN: an OPEN check is never shown or counted as a pass.
- A run where everything passed exits 0.
- A command line the tool could not run (no command or file, an unknown command, or a flag it could not read) exits 64. It verified nothing, so it is never confused with a result, OPEN included.

## Getting the key

The key's bytes can come from anywhere, the monitor included:

```bash
curl -H "$AUTH" https://…/api/v1/checkpoints/key > key.json
curl https://…/.well-known/privasys-monitor.json | jq .signing_key > key.json
```

What makes it the monitor's key is not where it came from. Its SHA-256 is published on the monitor's RA-TLS leaf certificate at OID `1.3.6.1.4.1.65230.5.4.1`, next to the measurement of the build that holds it, and the anchor at the control plane holds the same fingerprint with every checkpoint. `monitor-verify` uses a key only once one of them confirms it:

```bash
# The monitor's attested certificate, read in an RA-TLS handshake of your own:
monitor-verify bundle bundle.json --key key.json --attest monitoring.apps.privasys.org --app-id "$MONITOR_APP" --control-plane https://api.developer.privasys.org --attestation-server https://as.example --attestation-token "$AS_TOKEN"
# The anchor the control plane holds for the monitor:
monitor-verify bundle bundle.json --key key.json --anchor "https://api.developer.privasys.org/api/v1/monitor/$MONITOR_APP/anchor"
# A fingerprint you obtained yourself:
monitor-verify bundle bundle.json --key key.json --key-sha256 "$FINGERPRINT"
```

Without one of those it refuses to run; `--unconfirmed-key` runs the other checks and reports the key itself as not confirmed. Any app can put any value in its own part of its certificate, so a fingerprint there means nothing alone: `--attest` also requires the certificate to carry the monitor's app id (OID `1.3.6.1.4.1.65230.4.1`) and its build (OID `1.3.6.1.4.1.65230.4.2`, given with `--image-digest` or read from the control plane's resolve with `--control-plane`), which the runtime sets and a container cannot, and it refuses to run, with "quote not verified", without an attestation server to verify the quote. `--anchor` is https only. The status page does the same in the reader's browser, and the monitor does not tell it which app to check: the page takes the app from its own hostname, by a fixed list (`<name>.apps.privasys.org` for production, `<name>.apps.test.privasys.org` and the earlier `<name>.apps-test.privasys.org` for the test platform), asks that control plane's resolve which app serves it, and requires the hostname resolved to be the page's own. It then reads that app's certificate as the control plane attested it (`/api/v1/apps/{app}/attest`), and requires its app id, its current build and the key's fingerprint. An anchor that names another key is a failure. It checks no signature with a key it could not confirm, and says why.

## One row: `bundle`

```bash
curl -H "$AUTH" "https://…/api/v1/proofs/buckets/$MONITOR/300/$START" > bundle.json
monitor-verify bundle bundle.json --key key.json
```

Three things are established: the inclusion proof folds to the claimed
root, the service signed the bundle, and the state it was read at is the
state a signed checkpoint attests. Editing any field of the bundle
breaks the second check; editing the proof breaks the first.

The evidence endpoint behind the status page is anonymous, so a reader
with no account can do the same thing:

```bash
curl "https://…/api/v1/public/evidence/bucket?monitor=$MONITOR&width=300&start=$START"
```

That is what the status page itself does when a reader clicks a bar. The
arithmetic runs in the browser; the page is only the messenger.

### An interval of the trace, from v0.2.0

Since v0.2.0 every figure is a stretch of five-minute rounds in the same state, and it is proven by the check's row of `app_hours` for the period that holds it: an hour for the last day, four hours for the last 30 days, a day for the last year. The bundle proves that row and names the stretch in its `bucket` field (`start` and `width` in whole rounds, `up` or `down` the number of rounds, `verdict` up or down, and `source` when the row was converted from an earlier version).

`monitor-verify bundle` runs a fourth check, `interval`: it decodes the row's two bitmaps (`done_bits` and `ok_bits`, one bit per round of the period, the first round in the lowest bit of the first byte) and requires every round of the stretch to be done, and up or down as the stretch says, with the counts equal to its rounds and the row the check's own. Editing the `bucket` field breaks that check and the signature; claiming the row absent breaks the inclusion proof; editing the row breaks the signature. The status page runs the same check in the reader's browser, and also requires the stretch proven to be the figure the page drew.

The bits are never thinned as the rows age: a merge concatenates them, so a round of eleven months ago is proven by its day row exactly as a round of this morning is by its hour row. What ages is the detail: the individual entries go once their hour has closed, and the latency statistics of a merged row are derived from its sources'. A reader can check a recent merge while its sources are still within the history the ledger keeps (the merge's commit deletes them and inserts the merged row, so the version before it still holds them); an older merged row is the attested monitor's computation, recorded in the ledger under a signed checkpoint.

A round is committed once it has ended and the commit lag has passed (`MONITOR_ROLLUP_LAG`, 45 seconds by default), on the committer's next tick, every 15 seconds. A figure in a round not committed yet is answered with when it will be, never with an absence proof: the authenticated endpoint with an error naming the time, the public one with HTTP 409 and `committed_by`. The public uptime document carries `committed_until` (the end of the last committed round), `window_seconds` (300) and `commit_lag_seconds`, so the status page only offers checks for committed figures.

A stretch of a converted period carries `source`: the monitor's computation from an earlier version's data, not readings this version committed. Its availability is approximate. Where the earlier version kept minutes, each round is as exact as its minutes; where it kept only an hour's counts, the hour gets as many done rounds as it had readings (up to twelve) and as many down rounds as its share of down readings justifies, rounded up and placed at the hour's start, so an outage is never smaller than the counts say, but its position in the hour is not known. The status page says so for that period. The old record's last signed checkpoint is kept in `predecessors` exactly as it was signed, after the monitor checked it verifies and that the old ledger's history extends it, with the old root and version and a checkpoint made at the conversion, labelled so, over what the old record wrote after it. Evidence you hold from the old record, and the conversion itself, can be checked against them. Every checkpoint the old record signed, and the continuity segments between them, are kept as well (`predecessor_history`, byte for byte as the old record kept them), so a checkpoint of the old record you hold from long ago can still be connected to its final one once the old directory is gone. `GET /api/v1/public/proofs/predecessors?from=<version>` serves them for the instance's records, and `GET /api/v1/apps/<app>/proofs/predecessors?from=<version>` for an app's, with the permission of its other proofs: each record's last checkpoint, the checkpoint signed at the conversion, and, from the old record's checkpoint at version `from`, its continuity to the last, which `monitor-verify continuity` checks with `--from` the checkpoint you hold. The status page says so for that period.

A report keeps the stretches its arithmetic used in its own row, so they stay provable after the trace has aged past them. A report issued with `include_proofs` attaches the bundles of the stretches inside its outages, and `monitor-verify report` checks each one and that it proves a stretch the report's evidence holds.

Evidence issued by earlier versions verifies as it did: hours and the minutes recorded up to v0.1.40 are proven as their own rows, and a minute of v0.1.41 to v0.1.43 by its window's commitment (`reading_windows`) or a report that cites it.

## One reading of v0.1.41 to v0.1.43: `reading`

Since v0.2.0 readings are not kept one by one, and the endpoints that proved one answer that they are not; a round is proven through its row (above). Evidence of a reading issued by v0.1.41 to v0.1.43 still verifies offline, as follows.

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

A checkpoint signs the version, the root and the history head of the ledger, which bind its whole state: since v0.2.0 the instance's and every app's rows at once. Evidence carries the latest checkpoint when it covers the state read or is less than a round old, and only otherwise makes the monitor sign one, so asking for evidence signs at most one checkpoint a round. Reports are anchored the same way. A bundle read at a later version than its checkpoint says so (a report carries the reason in `evidence.note`), and you compare it with a checkpoint you hold: `monitor-verify` marks that check OPEN, neither a pass nor a failure. While signing is halted, reports and evidence are still served, against the latest checkpoint, with a note saying signing is halted. The public evidence endpoint proves the checks of public services only. Its short summary says nothing about any app: the number of the last transaction across the ledger, the last round committed, the vantage, and where the commitment key came from. Older checkpoints, which counted an app's monitors, incidents and reports, still verify.

A checkpoint is issued every six hours and when the monitor stops. Each is published to the control plane's anchor (see [architecture](architecture.md#the-anchor)), so that a monitor restored from an older copy of its storage refuses to run rather than sign a second history.

**The readers' side.** A monitor restored from an old copy of its storage while the anchor is unreachable can start without noticing. So readers check too: the status page, and `monitor-verify chain chain.json --key key.json --anchor <url>`, compare the newest checkpoint the monitor serves with the one the anchor holds, and fail when the anchor is ahead or holds another checkpoint at that version.

**Rollback protection is not active yet.** The control plane does not serve the anchor endpoint, so v0.2.0 runs without it: nothing outside the monitor holds its checkpoints, and a monitor restored from an older copy of its storage would not notice. The monitor says so in its logs, and the status page says "Rollback protection: not active (no anchor service)". Until the control plane serves the endpoint, the protection against a rollback is the checkpoints you hold yourself: a checkpoint you received, for a version the monitor later signs differently, is equivocation, and `monitor-verify chain` finds it.

## Audit and then prune

Since v0.2.0 there is no reading to prune: the readings are not kept one by one, and the trace ages instead (an hour row a day, four-hour rows a month, day rows a year, then gone, each step in a round's commit that the ledger records). Every round stays individually visible in the bits until its day row goes after a year. A report over a period older than that keeps the stretches it used in its own row, so it recomputes exactly as it did.

Reclaiming the ledger's own history is a second step, and two conditions hold before it removes anything behind a checkpoint. First, the continuity from every earlier checkpoint to that one is kept (below): this is what lets anyone who holds an earlier checkpoint prove the later ones extend it after the roots between them are gone, and it does not depend on anyone outside having fetched anything. If the continuity cannot be computed, does not fold, or cannot be written, nothing is reclaimed. Second, the checkpoint has been published for a full checkpoint interval (six hours by default), so the next scheduled checkpoint has already followed it. After each scheduled checkpoint the monitor reclaims behind the newest checkpoint that meets both, logs what it removed, and records a `storage_reclaimed` runtime event naming the version, the checkpoint and the number of records.

What goes is the tree nodes and values that earlier versions superseded, and the roots of the versions before that checkpoint. From then on:

- the current state and every proof at or after that checkpoint are unchanged;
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
