// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"
)

func quietLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func withFallback(t *testing.T, mail func(ctx context.Context, to, subject, body string) error) string {
	t.Helper()
	old := refusalFallback
	t.Cleanup(func() { refusalFallback = old })
	refusalFallback.dir, refusalFallback.mail = t.TempDir(), mail
	return refusalFallback.dir
}

// A refusal that cannot read its team still pages the kept leads, by wallet
// and by email.
func TestRefusalPagesTheKeptLeads(t *testing.T) {
	var mailed []string
	dir := withFallback(t, func(_ context.Context, to, subject, body string) error {
		if subject == "" || body == "" {
			t.Fatal("an empty email")
		}
		mailed = append(mailed, to)
		return nil
	})
	if err := saveRefusalContacts(dir, refusalContacts{Subs: []string{"a", "b"}, Emails: []string{"a@x"}, SavedAt: time.Now().Unix()}); err != nil {
		t.Fatal(err)
	}
	var notified []string
	n := pageFallback(context.Background(), quietLog(), func(_ context.Context, sub string) error {
		notified = append(notified, sub)
		return nil
	}, errors.New("anchor unreadable"))
	if n != 3 || len(notified) != 2 || len(mailed) != 1 || mailed[0] != "a@x" {
		t.Fatalf("reached %d, wallet %v, email %v", n, notified, mailed)
	}
}

// When the platform cannot be reached at all, the email still goes.
func TestRefusalEmailsWhenTheWalletCannotBeReached(t *testing.T) {
	mailed := 0
	dir := withFallback(t, func(context.Context, string, string, string) error { mailed++; return nil })
	_ = saveRefusalContacts(dir, refusalContacts{Subs: []string{"a"}, Emails: []string{"a@x"}})
	n := pageFallback(context.Background(), quietLog(), func(context.Context, string) error {
		return errors.New("egress-header-identity: deadline exceeded")
	}, errors.New("anchor unreadable"))
	if n != 1 || mailed != 1 {
		t.Fatalf("reached %d, emails %d", n, mailed)
	}
	// Before the configuration is restored there is no wallet route at all.
	if n := pageFallback(context.Background(), quietLog(), nil, errors.New("early")); n != 1 {
		t.Fatalf("reached %d with no platform", n)
	}
}

// An empty read never replaces a kept list.
func TestAnEmptyListIsNotKept(t *testing.T) {
	dir := withFallback(t, nil)
	_ = saveRefusalContacts(dir, refusalContacts{Subs: []string{"a"}})
	if err := saveRefusalContacts(dir, refusalContacts{}); err == nil {
		t.Fatal("an empty list was kept")
	}
	c, err := loadRefusalContacts(dir)
	if err != nil || len(c.Subs) != 1 {
		t.Fatalf("kept %+v, %v", c, err)
	}
}

// With nothing kept, the refusal says nobody was reached, and does not fail.
func TestNothingKept(t *testing.T) {
	withFallback(t, func(context.Context, string, string, string) error { return nil })
	if n := pageFallback(context.Background(), quietLog(), nil, errors.New("x")); n != 0 {
		t.Fatalf("reached %d", n)
	}
}

// The leads are read and kept at once.
func TestLeadsAreKeptAtStart(t *testing.T) {
	dir := withFallback(t, nil)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		keepRefusalContacts(ctx, quietLog(), func(context.Context) ([]string, error) { return []string{"lead"}, nil }, nil, time.Hour)
		close(done)
	}()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if c, err := loadRefusalContacts(dir); err == nil && len(c.Subs) == 1 && c.Subs[0] == "lead" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the leads were not kept")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
}

func TestTheEmailCarriesOnlyTheErrorsFirstLine(t *testing.T) {
	long := errors.New(strings.Repeat("a", 400) + "\nsecond line")
	if got := firstLine(long, 300); len([]rune(got)) != 301 || strings.Contains(got, "second") {
		t.Fatalf("got %d runes: %q", len([]rune(got)), got[len(got)-10:])
	}
	if got := firstLine(errors.New("short\nmore"), 300); got != "short" {
		t.Fatalf("got %q", got)
	}
}
