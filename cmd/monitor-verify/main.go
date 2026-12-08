// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

// Command monitor-verify checks a monitor's evidence without the
// monitor.
//
// It ships inside the same image so an operator can hand a counterparty
// a binary that checks the record rather than an invitation to trust
// it. Nothing here contacts anything: every subcommand reads files and
// a public key.
//
//	monitor-verify bundle   evidence.json  --key key.json
//	monitor-verify reading  reading.json   --key key.json
//	monitor-verify chain    chain.json     --key key.json
//	monitor-verify lineage  lineage.json
//	monitor-verify continuity continuity.json --key key.json [--from held.json]
//	monitor-verify report   report.json    --key key.json
//
// The one that matters most is `report`. It does not check that a
// number was signed; it recomputes the number from the readings the
// document carries and requires the two to agree, and it looks for
// downtime in the evidence that the report failed to declare. A signed
// wrong answer fails here.
package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	ledger "github.com/Privasys/immutable-ledger/ledger"

	"github.com/Privasys/container-app-service-monitoring/internal/availability"
	"github.com/Privasys/container-app-service-monitoring/internal/checkpoint"
	"github.com/Privasys/container-app-service-monitoring/internal/core"
	"github.com/Privasys/container-app-service-monitoring/internal/model"
)

// Exit codes.
const (
	exitPass = 0
	exitFail = 1
	// exitOpen is a run with no failure and at least one open check: a
	// check that neither passed nor failed, which the reader settles with
	// a checkpoint they hold. --allow-open turns it into exitPass.
	exitOpen = 2
	// exitUsage is a command line the tool could not run: no command or
	// file, an unknown command, or a flag it could not read. It verified
	// nothing, so it must never be mistaken for a result (EX_USAGE).
	exitUsage = 64
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

// run is the command, with its arguments and where it writes, so the exit
// codes can be tested.
func run(args []string, stdout, stderr io.Writer) int {
	if len(args) < 2 {
		usage()
		return exitUsage
	}
	command, path := args[0], args[1]
	switch command {
	case "bundle", "reading", "chain", "lineage", "continuity", "report":
	default:
		usage()
		return exitUsage
	}

	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(stderr)
	keyPath := flags.String("key", "", "a key document from GET /api/v1/checkpoints/key")
	pubKey := flags.String("public-key", "", "the base64 verification key, instead of --key")
	quiet := flags.Bool("quiet", false, "print nothing; report the result in the exit status")
	heldPath := flags.String("from", "", "continuity: a signed checkpoint you already hold, which the run must start from")
	attest := flags.String("attest", "", "confirm the key against the monitor's attested certificate: its host[:port]")
	asURL := flags.String("attestation-server", "", "with --attest: the attestation server that verifies the quote")
	asToken := flags.String("attestation-token", "", "with --attest: a token for the attestation server")
	debug := flags.Bool("allow-debug-images", false, "with --attest: accept a monitor on a development image")
	appID := flags.String("app-id", "", "with --attest: the monitor's app id, which its certificate must carry (OID 1.3.6.1.4.1.65230.4.1)")
	digest := flags.String("image-digest", "", "with --attest: the monitor's build digest, hex, which its certificate must carry (OID 1.3.6.1.4.1.65230.4.2); read from --control-plane when not given")
	controlPlane := flags.String("control-plane", "", "with --attest: the control plane (https) to read the monitor app's build from")
	anchorURL := flags.String("anchor", "", "confirm the key against the anchor the control plane holds for the monitor: its URL")
	keySHA := flags.String("key-sha256", "", "confirm the key against a fingerprint you obtained yourself, hex")
	unconfirmed := flags.Bool("unconfirmed-key", false, "use the key without confirming it, and say so")
	allowOpen := flags.Bool("allow-open", false, "exit 0, not 2, when no check failed and some are OPEN; they are still printed as OPEN")
	if err := flags.Parse(args[2:]); err != nil {
		return exitUsage
	}
	fail := func(err error) int {
		if !*quiet {
			fmt.Fprintln(stderr, "error:", err)
		}
		return exitFail
	}

	pub, err := loadKey(*keyPath, *pubKey)
	if err != nil && command != "lineage" {
		return fail(err)
	}
	var keyCheck check
	if command != "lineage" {
		keyCheck, err = confirmKey(pub, keySources{
			Attest: *attest, AttestationServer: *asURL, AttestationToken: *asToken, AllowDebug: *debug,
			AppID: *appID, ImageDigest: *digest, ControlPlane: *controlPlane,
			Anchor: *anchorURL, Fingerprint: *keySHA, Unconfirmed: *unconfirmed,
		})
		if err != nil {
			return fail(err)
		}
	}

	var checks []check
	switch command {
	case "bundle":
		checks, err = verifyBundle(path, pub)
	case "reading":
		checks, err = verifyReading(path, pub)
	case "chain":
		checks, err = verifyChain(path, pub)
	case "lineage":
		checks, err = verifyLineage(path, pub)
	case "continuity":
		checks, err = verifyContinuity(path, *heldPath, pub)
	case "report":
		checks, err = verifyReport(path, pub)
	default:
		usage()
		return exitUsage
	}
	if err != nil {
		return fail(err)
	}
	if command != "lineage" {
		checks = append([]check{keyCheck}, checks...)
	}
	// With an anchor, a chain is also compared with it: the newest
	// checkpoint the monitor served must not be behind the anchor's, nor
	// another at the same version.
	if command == "chain" && *anchorURL != "" {
		if newest, err := newestOf(path); err != nil {
			checks = append(checks, fault("anchor", err.Error()))
		} else {
			checks = append(checks, anchorCheck(newest, *anchorURL, pub))
		}
	}

	return summarise(checks, *quiet, *allowOpen, stdout)
}

// summarise prints each check (PASS, OPEN or FAIL) and the result, and
// returns the exit code: 1 when any check failed; otherwise 2 when any is
// open, unless open checks are allowed, when it is 0; otherwise 0. An open
// check is never printed or counted as a pass.
func summarise(checks []check, quiet, allowOpen bool, w io.Writer) int {
	failed, opened := 0, 0
	for _, c := range checks {
		mark := "PASS"
		switch {
		case c.open:
			opened++
			mark = "OPEN"
		case !c.ok:
			failed++
			mark = "FAIL"
		}
		if !quiet {
			fmt.Fprintf(w, "%s  %s: %s\n", mark, c.name, c.detail)
		}
	}
	result, code := "PASS", exitPass
	switch {
	case failed > 0:
		result, code = "FAIL", exitFail
	case opened > 0:
		result, code = "OPEN", exitOpen
		if allowOpen {
			code = exitPass
		}
	}
	if !quiet {
		fmt.Fprintf(w, "result: %s (%d checks: %d failed, %d open)\n", result, len(checks), failed, opened)
	}
	return code
}

func usage() {
	fmt.Fprintln(os.Stderr, strings.TrimSpace(`
monitor-verify checks a Privasys service monitor's evidence offline.

  monitor-verify bundle  <evidence.json> --key <key.json>
  monitor-verify reading <reading.json>  --key <key.json>
  monitor-verify chain   <chain.json>    --key <key.json>
  monitor-verify lineage <lineage.json>
  monitor-verify continuity <continuity.json> --key <key.json> [--from <checkpoint.json>]
  monitor-verify report  <report.json>   --key <key.json>

The key is used only once it is confirmed, by one of:
  --attest <host[:port]> --app-id ID (--image-digest HEX | --control-plane URL)
           --attestation-server URL [--attestation-token T]
      the SHA-256 the monitor's attested certificate carries (OID 1.3.6.1.4.1.65230.5.4.1),
      in a certificate whose quote verifies and which carries the monitor's own app id
      and build, which the runtime sets and an app cannot
  --anchor <https url> the fingerprint the control plane's anchor holds for the monitor
  --key-sha256 <hex>  a fingerprint you obtained yourself
  --unconfirmed-key   use it anyway; the result says the key is not confirmed
`))
}

type check struct {
	name   string
	detail string
	ok     bool
	// open is a check that neither passes nor fails: a bundle read at a
	// later version than the checkpoint it carries, which the reader settles
	// with a checkpoint they hold.
	open bool
}

// open is neither a pass nor a failure: ok is false, and open says why.
func open(name, detail string) check { return check{name: name, detail: detail, open: true} }

// failed reports whether a check failed: not passed, and not open.
func (c check) failed() bool { return !c.ok && !c.open }

// anchorOutcome checks a bundle against the checkpoint it carries. A bundle
// read after the checkpoint is not anchored at its version: the monitor
// signs at most one checkpoint a round, so that is open, not a failure. A
// bundle read before its checkpoint, or at its version with another root, is
// a failure.
func anchorOutcome(b *model.EvidenceBundle, pub ed25519.PublicKey) check {
	if b.Checkpoint == nil {
		return fault("anchor", "the bundle carries no checkpoint")
	}
	if err := checkpoint.VerifyCheckpoint(pub, b.Checkpoint); err != nil {
		return fault("anchor", err.Error())
	}
	cp := b.Checkpoint.Checkpoint
	if b.Version > cp.Version {
		return open("anchor", fmt.Sprintf("read at version %d, after the checkpoint at version %d it carries: compare it with a checkpoint you hold for version %d", b.Version, cp.Version, b.Version))
	}
	if err := checkpoint.VerifyBundleAgainstCheckpoint(b, &cp); err != nil {
		return fault("anchor", err.Error())
	}
	return pass("anchor", fmt.Sprintf("version %d is the state the checkpoint attests", b.Version))
}

func pass(name, detail string) check { return check{name: name, detail: detail, ok: true} }
func fault(name, detail string) check {
	return check{name: name, detail: detail, ok: false}
}

func loadKey(keyPath, inline string) (ed25519.PublicKey, error) {
	if inline != "" {
		return checkpoint.ParsePublicKey(inline)
	}
	if keyPath == "" {
		return nil, fmt.Errorf("a verification key is required (--key or --public-key)")
	}
	raw, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, err
	}
	var doc struct {
		PublicKey string `json:"public_key"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("key document: %w", err)
	}
	return checkpoint.ParsePublicKey(doc.PublicKey)
}

func readJSON(path string, into any) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, into)
}

// -- bundle ----------------------------------------------------------------

func verifyBundle(path string, pub ed25519.PublicKey) ([]check, error) {
	var bundle model.EvidenceBundle
	if err := readJSON(path, &bundle); err != nil {
		return nil, err
	}
	return bundleChecks(&bundle, pub), nil
}

// bundleChecks verifies one row's bundle: its proof, its signature and its
// anchor.
func bundleChecks(b *model.EvidenceBundle, pub ed25519.PublicKey) []check {
	bundle := *b
	var checks []check

	if err := checkpoint.VerifyBundleProof(&bundle); err != nil {
		checks = append(checks, fault("inclusion proof", err.Error()))
	} else {
		checks = append(checks, pass("inclusion proof",
			fmt.Sprintf("folds to root %s and shows the entry %s",
				short(bundle.Root), presence(bundle.Present))))
	}

	if err := checkpoint.VerifyBundleSignature(pub, &bundle); err != nil {
		checks = append(checks, fault("signature", err.Error()))
	} else {
		checks = append(checks, pass("signature", "signed by key "+short(bundle.KeyID)))
	}

	if bundle.Bucket != nil {
		if err := checkpoint.VerifyBundleBucket(&bundle); err != nil {
			checks = append(checks, fault("interval", err.Error()))
		} else {
			checks = append(checks, pass("interval",
				fmt.Sprintf("the %s row holds the %ds interval of %s beginning %d with these figures",
					bundle.Table, bundle.Bucket.Width, bundle.Bucket.MonitorID, bundle.Bucket.Start)))
		}
	}

	checks = append(checks, anchorOutcome(&bundle, pub))
	return checks
}

// -- reading ---------------------------------------------------------------

// verifyReading checks one reading's evidence. A reading in the raw log is a
// leaf of its window's tree: the path folds it to a root, and that root is a
// row of the ledger whose bundle is checked like any other. A reading from
// before v0.1.41 is a row itself.
func verifyReading(path string, pub ed25519.PublicKey) ([]check, error) {
	var ev model.ReadingEvidence
	if err := readJSON(path, &ev); err != nil {
		return nil, err
	}
	if ev.LedgerRow != nil {
		if err := checkpoint.VerifyReadingRow(&ev); err != nil {
			return []check{fault("reading", err.Error())}, nil
		}
		detail := ev.ReadingID + " of " + ev.MonitorID + " is a ledger row of its own"
		if ev.Reading != nil {
			detail += ", and the reading shown is exactly that row"
		}
		return append([]check{pass("reading", detail)}, bundleChecks(ev.LedgerRow, pub)...), nil
	}

	var checks []check
	if err := checkpoint.VerifyReadingPath(&ev); err != nil {
		checks = append(checks, fault("reading path", err.Error()))
	} else {
		checks = append(checks, pass("reading path",
			fmt.Sprintf("leaf %d of %d folds to the window's root %s", ev.Index, ev.Count, short(ev.MerkleRoot))))
	}
	if err := checkpoint.VerifyReadingCommitment(&ev); err != nil {
		return append(checks, fault("commitment", err.Error())), nil
	}
	checks = append(checks, pass("commitment",
		fmt.Sprintf("the ledger row for %s over the %ds window beginning %d holds that root and that count",
			ev.MonitorID, ev.WindowWidth, ev.WindowStart)))
	return append(checks, bundleChecks(ev.Window, pub)...), nil
}

func presence(present bool) string {
	if present {
		return "present"
	}
	return "absent"
}

// -- chain -----------------------------------------------------------------

func verifyChain(path string, pub ed25519.PublicKey) ([]check, error) {
	var doc struct {
		Checkpoints []*model.SignedCheckpoint `json:"checkpoints"`
	}
	if err := readJSON(path, &doc); err != nil {
		return nil, err
	}
	if len(doc.Checkpoints) == 0 {
		return nil, fmt.Errorf("the document holds no checkpoints")
	}
	chain := append([]*model.SignedCheckpoint(nil), doc.Checkpoints...)
	sort.Slice(chain, func(i, j int) bool {
		return chain[i].Checkpoint.Version < chain[j].Checkpoint.Version
	})

	var checks []check
	bad := 0
	for _, signed := range chain {
		if err := checkpoint.VerifyCheckpoint(pub, signed); err != nil {
			bad++
			checks = append(checks, fault(fmt.Sprintf("checkpoint %d", signed.Checkpoint.Version), err.Error()))
		}
	}
	if bad == 0 {
		checks = append(checks, pass("signatures",
			fmt.Sprintf("%d checkpoints, all signed by key %s", len(chain), short(chain[0].KeyID))))
	}

	// Each link names the one before it. A monitor that served two
	// histories has to have signed both, and the fork shows up here as a
	// link that does not match.
	broken := 0
	for i := 1; i < len(chain); i++ {
		prev, cur := chain[i-1].Checkpoint, chain[i].Checkpoint
		if cur.Previous == nil {
			broken++
			checks = append(checks, fault(fmt.Sprintf("link at %d", cur.Version),
				"the checkpoint names no predecessor"))
			continue
		}
		if cur.Previous.Version != prev.Version || cur.Previous.Root != prev.Root {
			broken++
			checks = append(checks, fault(fmt.Sprintf("link at %d", cur.Version),
				fmt.Sprintf("names version %d root %s, the previous checkpoint is version %d root %s",
					cur.Previous.Version, short(cur.Previous.Root), prev.Version, short(prev.Root))))
		}
	}
	if broken == 0 && len(chain) > 1 {
		checks = append(checks, pass("chain", "every checkpoint names the one before it"))
	}
	return checks, nil
}

// -- lineage ---------------------------------------------------------------

// verifyLineage is the check an auditor actually runs, because it needs
// no key at all. Two anchors and the public roots between them are
// folded forward with a pure function, and the result has to arrive at
// the later anchor's head. A record that was rewritten in between
// cannot reach it: doing so would be a preimage attack.
func verifyLineage(path string, pub ed25519.PublicKey) ([]check, error) {
	var doc model.Lineage
	if err := readJSON(path, &doc); err != nil {
		return nil, err
	}
	if doc.From == nil || doc.To == nil {
		return nil, fmt.Errorf("the document needs a from and a to anchor")
	}
	var checks []check

	if pub != nil {
		bad := false
		for name, anchor := range map[string]*model.SignedCheckpoint{"from": doc.From, "to": doc.To} {
			if err := checkpoint.VerifyCheckpoint(pub, anchor); err != nil {
				checks = append(checks, fault("anchor "+name, err.Error()))
				bad = true
			}
		}
		if !bad {
			checks = append(checks, pass("anchors", "both anchors are signed"))
		}
	}

	head, err := parseHash(doc.From.Checkpoint.Head)
	if err != nil {
		return nil, fmt.Errorf("the from anchor carries no lineage head: %w", err)
	}
	root, err := parseHash(doc.From.Checkpoint.Root)
	if err != nil {
		return nil, err
	}

	roots := append([]model.RootAt(nil), doc.Roots...)
	sort.Slice(roots, func(i, j int) bool { return roots[i].Version < roots[j].Version })

	version := doc.From.Checkpoint.Version
	for _, entry := range roots {
		if entry.Version != version+1 {
			return append(checks, fault("lineage",
				fmt.Sprintf("the roots skip from version %d to %d", version, entry.Version))), nil
		}
		head = ledger.HistoryLink(head, root, entry.Version)
		root, err = parseHash(entry.Root)
		if err != nil {
			return nil, err
		}
		version = entry.Version
	}

	if version != doc.To.Checkpoint.Version {
		return append(checks, fault("lineage",
			fmt.Sprintf("the roots end at version %d, the anchor is at %d",
				version, doc.To.Checkpoint.Version))), nil
	}
	want, err := parseHash(doc.To.Checkpoint.Head)
	if err != nil {
		return nil, fmt.Errorf("the to anchor carries no lineage head: %w", err)
	}
	if head != want {
		return append(checks, fault("lineage",
			fmt.Sprintf("the roots fold to %s, the anchor claims %s",
				short(hex.EncodeToString(head[:])), short(doc.To.Checkpoint.Head)))), nil
	}
	return append(checks, pass("lineage",
		fmt.Sprintf("%d roots fold from version %d to the head anchored at %d",
			len(roots), doc.From.Checkpoint.Version, doc.To.Checkpoint.Version))), nil
}

// -- continuity ------------------------------------------------------------

// verifyContinuity checks that the last checkpoint of a run extends the
// first, through every checkpoint between, from the roots kept between
// each pair. It needs no access to the monitor and works across history
// the monitor has reclaimed. With --from, the run must start at the
// checkpoint the auditor already holds.
func verifyContinuity(path, heldPath string, pub ed25519.PublicKey) ([]check, error) {
	var doc model.Continuity
	if err := readJSON(path, &doc); err != nil {
		return nil, err
	}
	var checks []check
	if heldPath != "" {
		var held model.SignedCheckpoint
		if err := readJSON(heldPath, &held); err != nil {
			return nil, err
		}
		if err := checkpoint.VerifyCheckpoint(pub, &held); err != nil {
			return append(checks, fault("held checkpoint", err.Error())), nil
		}
		if len(doc.Checkpoints) == 0 || doc.Checkpoints[0] == nil ||
			!checkpoint.SameCheckpoint(&held.Checkpoint, &doc.Checkpoints[0].Checkpoint) {
			return append(checks, fault("held checkpoint",
				fmt.Sprintf("the run does not start at the checkpoint you hold (version %d, root %s)",
					held.Checkpoint.Version, short(held.Checkpoint.Root)))), nil
		}
		checks = append(checks, pass("held checkpoint",
			fmt.Sprintf("the run starts at the checkpoint you hold, version %d", held.Checkpoint.Version)))
	}
	last, err := checkpoint.VerifyContinuity(pub, &doc)
	if err != nil {
		return append(checks, fault("continuity", err.Error())), nil
	}
	roots := 0
	for _, s := range doc.Segments {
		roots += len(s.Roots)
	}
	first := doc.Checkpoints[0].Checkpoint
	return append(checks, pass("continuity",
		fmt.Sprintf("%d signed checkpoints, each extending the one before: %d roots fold from version %d (root %s) to version %d (root %s)",
			len(doc.Checkpoints), roots, first.Version, short(first.Root), last.Checkpoint.Version, short(last.Checkpoint.Root)))), nil
}

func parseHash(encoded string) (ledger.Hash, error) {
	var out ledger.Hash
	raw, err := hex.DecodeString(encoded)
	if err != nil {
		return out, err
	}
	if len(raw) != 32 {
		return out, fmt.Errorf("expected 32 bytes, got %d", len(raw))
	}
	copy(out[:], raw)
	return out, nil
}

// -- report ----------------------------------------------------------------

// verifyReport recomputes the document rather than checking that it was
// signed.
//
// Five things are established, and the last two are the ones a supplier
// cannot talk their way around: the arithmetic in the report is what
// its own readings imply, and there is no downtime in those readings
// that the report failed to declare.
func verifyReport(path string, pub ed25519.PublicKey) ([]check, error) {
	var report model.Report
	if err := readJSON(path, &report); err != nil {
		return nil, err
	}
	if report.Evidence == nil {
		return nil, fmt.Errorf("the report carries no evidence; ask for it with the evidence attached")
	}
	var checks []check

	if err := core.VerifyReportSignature(pub, &report); err != nil {
		checks = append(checks, fault("signature", err.Error()))
	} else {
		checks = append(checks, pass("signature", "signed by key "+short(report.KeyID)))
	}

	// The evidence hash binds the readings to the row the ledger holds,
	// so a friendlier set cannot be substituted after the fact.
	recomputed := core.EvidenceHash(report.Evidence.Buckets)
	if recomputed != report.Evidence.EvidenceHash {
		checks = append(checks, fault("evidence commitment",
			fmt.Sprintf("the readings hash to %s, the report commits to %s",
				short(recomputed), short(report.Evidence.EvidenceHash))))
	} else {
		checks = append(checks, pass("evidence commitment",
			fmt.Sprintf("%d folded intervals hash to the committed value", len(report.Evidence.Buckets))))
	}

	// The report row is in the ledger, and the document is the bytes
	// that row commits to.
	rowChecks, row := verifyReportRow(&report, pub)
	checks = append(checks, rowChecks...)
	if row != nil {
		if hash, ok := row["evidence_hash"].(string); ok && hash != report.Evidence.EvidenceHash {
			checks = append(checks, fault("row commitment",
				"the recorded row commits to a different set of readings"))
		}
	}

	// The proofs of the intervals inside the outages: each verifies, and
	// each proves an interval the report's evidence holds.
	if checks2 := intervalProofs(&report, pub); len(checks2) > 0 {
		checks = append(checks, checks2...)
	}

	// The arithmetic, recomputed.
	out, err := recompute(&report)
	if err != nil {
		return append(checks, fault("arithmetic", err.Error())), nil
	}
	checks = append(checks, compare("agreed service time", out.AST.Net, report.AST.Net)...)
	checks = append(checks, compare("downtime", out.Downtime.Seconds, report.Downtime.Seconds)...)
	checks = append(checks, compare("availability", out.Results.AvailabilityPPM,
		report.Results.AvailabilityPPM)...)
	checks = append(checks, compare("user-weighted availability", out.Results.UserAvailabilityPPM,
		report.Results.UserAvailabilityPPM)...)
	checks = append(checks, compare("coverage", out.Results.CoveragePPM, report.Results.CoveragePPM)...)

	for _, want := range report.Objectives {
		found := false
		for _, got := range out.Objectives {
			if got.ID != want.ID {
				continue
			}
			found = true
			if got.Result != want.Result || got.AchievedPPM != want.AchievedPPM {
				checks = append(checks, fault("objective "+want.Name,
					fmt.Sprintf("the report says %s at %s, the evidence gives %s at %s",
						want.Result, availability.FormatPPM(want.AchievedPPM),
						got.Result, availability.FormatPPM(got.AchievedPPM))))
			} else {
				checks = append(checks, pass("objective "+want.Name,
					fmt.Sprintf("%s at %s", got.Result, availability.FormatPPM(got.AchievedPPM))))
			}
		}
		if !found {
			checks = append(checks, fault("objective "+want.Name, "not reproducible from the evidence"))
		}
	}

	// Undeclared downtime. This is the check that matters in an
	// argument: every interval the readings show as down has to appear
	// in the report as an outage.
	checks = append(checks, undeclared(&report, out)...)
	return checks, nil
}

func verifyReportRow(report *model.Report, pub ed25519.PublicKey) ([]check, map[string]any) {
	var checks []check
	var row map[string]any
	for i := range report.Evidence.Proofs {
		bundle := report.Evidence.Proofs[i]
		if bundle.Table != "reports" || bundle.Bucket != nil {
			continue
		}
		if err := checkpoint.VerifyBundleProof(&bundle); err != nil {
			return append(checks, fault("recorded row", err.Error())), nil
		}
		if err := checkpoint.VerifyBundleSignature(pub, &bundle); err != nil {
			return append(checks, fault("recorded row", err.Error())), nil
		}
		row = bundle.Row
		checks = append(checks, pass("recorded row",
			fmt.Sprintf("the report is a row in the state rooted at %s", short(bundle.Root))))

		// The document minus its evidence and signature is what the row
		// carries, so the numbers cannot have been edited after the
		// record was written.
		body, err := core.ReportCoreBytes(report)
		if err == nil {
			if stored, ok := row["document"]; ok {
				if !sameDocument(stored, body) {
					checks = append(checks, fault("document",
						"the document does not match the one recorded in the ledger"))
				} else {
					checks = append(checks, pass("document",
						"matches the document recorded in the ledger"))
				}
			}
		}
		checks = append(checks, anchorOutcome(&bundle, pub))
		return checks, row
	}
	return append(checks, fault("recorded row", "the report carries no proof of its own row")), nil
}

// sameDocument compares the stored column against the canonical bytes.
// The column arrives from JSON as a base64 string or as text depending
// on the route it took, so both are accepted and compared as bytes.
func sameDocument(stored any, want []byte) bool {
	switch v := stored.(type) {
	case string:
		if v == string(want) {
			return true
		}
		if decoded, err := decodeBase64(v); err == nil {
			return string(decoded) == string(want)
		}
	}
	return false
}

func recompute(report *model.Report) (availability.Output, error) {
	byComponent := map[string][]model.Bucket{}
	for _, b := range report.Evidence.Buckets {
		byComponent[b.ComponentID] = append(byComponent[b.ComponentID], b)
	}
	in := availability.Input{
		Period: report.Period, Scheduled: report.AST.Intervals,
		Exclusions: report.Exclusions,
	}
	// The coverage floor is not carried on the report as a field; it is
	// implied by the objective results, so the recomputation applies the
	// same rule by reading it back from an indeterminate verdict.
	in.CoverageFloorPPM = impliedFloor(report)
	for _, c := range report.Components {
		in.Components = append(in.Components, availability.ComponentInput{
			ID: c.ComponentID, Name: c.Name, UserWeight: c.UserWeight,
			Rollup: c.Rollup, Buckets: byComponent[c.ComponentID],
		})
	}
	for _, o := range report.Objectives {
		in.Objectives = append(in.Objectives, model.Objective{
			ID: o.ID, Name: o.Name, Metric: o.Metric,
			TargetPPM: o.TargetPPM, Window: o.Window,
		})
	}
	return availability.Compute(in)
}

// impliedFloor recovers the coverage floor the report was evaluated
// against. A report that declared an objective indeterminate for
// coverage states the floor in the reason; otherwise the floor cannot
// have bitten, and zero reproduces the same verdicts.
func impliedFloor(report *model.Report) int64 {
	for _, o := range report.Objectives {
		if o.Result != model.ObjectiveIndeterminate {
			continue
		}
		if idx := strings.Index(o.Reason, "below the "); idx >= 0 {
			var whole, frac int64
			if _, err := fmt.Sscanf(o.Reason[idx+len("below the "):], "%d.%d%%", &whole, &frac); err == nil {
				return whole*10000 + frac*10
			}
		}
	}
	return 0
}

func compare(name string, got, want int64) []check {
	if got == want {
		return []check{pass(name, fmt.Sprintf("%d, recomputed from the evidence", want))}
	}
	return []check{fault(name, fmt.Sprintf("the report says %d, the evidence gives %d", want, got))}
}

// undeclared looks for downtime in the readings that the report did not
// declare as an outage.
func undeclared(report *model.Report, out availability.Output) []check {
	declared := map[string][]model.Interval{}
	for _, o := range report.Outages {
		declared[o.ComponentID] = append(declared[o.ComponentID],
			model.Interval{From: o.From, To: o.To})
	}
	var missing int64
	for _, o := range out.Outages {
		remainder := availability.Subtract(
			[]model.Interval{{From: o.From, To: o.To}}, declared[o.ComponentID])
		missing += availability.Total(remainder)
	}
	if missing > 0 {
		return []check{fault("declared outages",
			fmt.Sprintf("the evidence shows %d seconds of downtime the report does not declare", missing))}
	}
	return []check{pass("declared outages",
		"every interval the evidence shows as down is declared in the report")}
}

func short(s string) string {
	if len(s) <= 16 {
		return s
	}
	return s[:16] + "..."
}

func decodeBase64(s string) ([]byte, error) {
	return base64.StdEncoding.DecodeString(s)
}

// intervalProofs checks the proofs a report attaches for the intervals
// inside its outages.
func intervalProofs(report *model.Report, pub ed25519.PublicKey) []check {
	n := 0
	openProof := ""
	for i := range report.Evidence.Proofs {
		bundle := report.Evidence.Proofs[i]
		if bundle.Table == "reports" && bundle.Bucket == nil {
			continue
		}
		n++
		interval := checkpoint.BucketOf(&bundle)
		for _, c := range bundleChecks(&bundle, pub) {
			if c.failed() {
				return []check{fault("interval proofs", fmt.Sprintf("proof %d: %s: %s", i, c.name, c.detail))}
			}
			if c.open {
				openProof = fmt.Sprintf("proof %d: %s: %s", i, c.name, c.detail)
			}
		}
		if interval == nil || !provesACited(*interval, report.Evidence.Buckets) {
			return []check{fault("interval proofs", fmt.Sprintf("proof %d proves an interval the evidence does not hold", i))}
		}
	}
	if n == 0 {
		return nil
	}
	if openProof != "" {
		return []check{open("interval proofs", fmt.Sprintf("%d intervals inside the outages are in the rows that hold them, and at least one is read after its checkpoint (%s)", n, openProof))}
	}
	return []check{pass("interval proofs", fmt.Sprintf("%d intervals inside the outages are proven by the rows that hold them", n))}
}

// provesACited says whether a proven interval is one the evidence cites, or
// holds one. A report's evidence is cut to its period, so an interval at
// either end can start or stop inside a round, while its proof is of whole
// rounds: rounds proven down are down for every second inside them. The
// proof must still be of the same check, component, service and source, in
// the same state.
func provesACited(proven model.Bucket, cited []model.Bucket) bool {
	for _, c := range cited {
		if c == proven {
			return true
		}
		if c.MonitorID == proven.MonitorID && c.ComponentID == proven.ComponentID &&
			c.ServiceID == proven.ServiceID && c.Source == proven.Source &&
			c.Verdict == proven.Verdict && c.Width > 0 && proven.Width > 0 &&
			c.Start >= proven.Start && c.Start+c.Width <= proven.Start+proven.Width {
			return true
		}
	}
	return false
}

// newestOf reads the newest checkpoint of a chain document.
func newestOf(path string) (*model.SignedCheckpoint, error) {
	var doc struct {
		Checkpoints []*model.SignedCheckpoint `json:"checkpoints"`
	}
	if err := readJSON(path, &doc); err != nil {
		return nil, err
	}
	var newest *model.SignedCheckpoint
	for _, c := range doc.Checkpoints {
		if c != nil && (newest == nil || c.Checkpoint.Version > newest.Checkpoint.Version) {
			newest = c
		}
	}
	if newest == nil {
		return nil, errors.New("the chain holds no checkpoint")
	}
	return newest, nil
}
