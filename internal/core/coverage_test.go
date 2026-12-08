package core_test

import (
	"strings"
	"testing"

	"github.com/Privasys/container-app-service-monitoring/internal/model"
)

// A check whose readings are all errors, or that takes none, loses coverage
// round after round; one real reading, up or down, ends the run. On
// 2026-12-08 every attested check of v0.2.0 recorded errors for six hours and
// nothing said so.
func TestACheckThatTakesNoReadingIsCountedUntilItDoes(t *testing.T) {
	h := newHarness(t)
	h.record(5, model.VerdictUp)
	if got := h.rounds.CoverageLosses(1); len(got) != 0 {
		t.Fatalf("a check taking readings has lost coverage: %+v", got)
	}

	h.record(15, model.VerdictError)
	got := h.rounds.CoverageLosses(3)
	if len(got) != 1 || got[0].Check != h.monitor.ID || got[0].Rounds < 3 {
		t.Fatalf("three rounds of errors: %+v", got)
	}
	if !strings.Contains(got[0].Reason, "every reading was an error") {
		t.Fatalf("the reason: %q", got[0].Reason)
	}

	// Rounds with no reading at all count the same.
	h.now += 15 * 60
	h.commitRounds((h.now / 300) * 300)
	got = h.rounds.CoverageLosses(3)
	if len(got) != 1 || got[0].Rounds < 6 || !strings.Contains(got[0].Reason, "no reading") {
		t.Fatalf("rounds with no reading after the errors: %+v", got)
	}

	// A reading that the service is down is a reading: coverage is back.
	h.record(5, model.VerdictDown)
	if got := h.rounds.CoverageLosses(1); len(got) != 0 {
		t.Fatalf("a check reading again still counts as lost: %+v", got)
	}
}

// A lost check that is switched off ends its run, so the page about it
// closes: switching a check off is not watching by choice.
func TestSwitchingALostCheckOffEndsItsRun(t *testing.T) {
	h := newHarness(t)
	h.record(15, model.VerdictError)
	if got := h.rounds.CoverageLosses(3); len(got) != 1 {
		t.Fatalf("three rounds of errors: %+v", got)
	}
	if _, err := h.mon.SetMonitorEnabled(h.owner, h.monitor.ID, false, "switch it off"); err != nil {
		t.Fatal(err)
	}
	h.now += 10 * 60
	h.commitRounds((h.now / 300) * 300)
	if got := h.rounds.CoverageLosses(1); len(got) != 0 {
		t.Fatalf("a check switched off still counts as lost: %+v", got)
	}
}
