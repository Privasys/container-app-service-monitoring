// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Privasys/container-app-service-monitoring/internal/tenancy"
)

// Who to page when the monitor refuses to run.
//
// A refusal is paged to the monitor app's leads, read from the control plane.
// When that read is what fails (the attested call that proves the monitor's
// identity times out), a refusal would reach nobody. So the leads, with the
// email each set for on-call, are kept on the sealed volume whenever they are
// read, and a refusal that cannot read them pages the last known ones: by
// wallet, through the platform, if it answers, and by email, which goes out
// on the monitor's own mail credential, not through the platform.

const refusalContactsFile = "oncall-fallback.json"

// refusalContacts is the last known list of whom to page.
type refusalContacts struct {
	Subs    []string `json:"subs"`
	Emails  []string `json:"emails"`
	SavedAt int64    `json:"saved_at"`
}

// refusalFallback is set once at start, before anything can refuse.
var refusalFallback struct {
	dir  string
	mail func(ctx context.Context, to, subject, body string) error
}

func loadRefusalContacts(dir string) (refusalContacts, error) {
	var c refusalContacts
	raw, err := os.ReadFile(filepath.Join(dir, refusalContactsFile))
	if err != nil {
		return c, err
	}
	err = json.Unmarshal(raw, &c)
	return c, err
}

func saveRefusalContacts(dir string, c refusalContacts) error {
	if len(c.Subs) == 0 && len(c.Emails) == 0 {
		// An empty list never replaces a known one.
		return errors.New("no lead to keep")
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return err
	}
	path := filepath.Join(dir, refusalContactsFile)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// leadEmails is the on-call email each lead set, in any of the monitor's own
// app desks.
func leadEmails(host *tenancy.Host, subs []string) []string {
	if host == nil {
		return nil
	}
	var out []string
	for _, sub := range subs {
		for _, t := range host.List() {
			if t.OnCall == nil {
				continue
			}
			if to := t.OnCall.Preference(sub).Email; to != "" {
				out = append(out, to)
				break
			}
		}
	}
	return out
}

// keepRefusalContacts reads the leads now and keeps them, then again every
// interval, until ctx ends.
func keepRefusalContacts(ctx context.Context, log *slog.Logger, read func(context.Context) ([]string, error),
	host *tenancy.Host, interval time.Duration) {
	keep := func() {
		callCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
		subs, err := read(callCtx)
		cancel()
		if err != nil {
			log.Warn("could not read the leads to keep for a refusal", "error", err)
			return
		}
		c := refusalContacts{Subs: subs, Emails: leadEmails(host, subs), SavedAt: time.Now().Unix()}
		if err := saveRefusalContacts(refusalFallback.dir, c); err != nil {
			log.Warn("could not keep the leads for a refusal", "error", err)
		}
	}
	keep()
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			keep()
		}
	}
}

// pageFallback pages the last known leads, reporting how many were reached.
func pageFallback(ctx context.Context, log *slog.Logger, notify func(ctx context.Context, sub string) error, reason error) int {
	if refusalFallback.dir == "" {
		log.Error("nobody can be paged about the refusal: no list of leads is kept")
		return 0
	}
	c, err := loadRefusalContacts(refusalFallback.dir)
	if err != nil {
		log.Error("nobody can be paged about the refusal: the kept list of leads cannot be read", "error", err)
		return 0
	}
	reached := 0
	if notify != nil {
		for _, sub := range c.Subs {
			if err := notify(ctx, sub); err == nil {
				reached++
			} else {
				log.Error("could not page a kept lead about the refusal", "sub", sub, "error", err)
			}
		}
	}
	if refusalFallback.mail != nil {
		subject := "The platform monitor refused to run"
		body := fmt.Sprintf("The platform monitor stopped or halted signing, and could not read its team from the control plane to page it.\n\nWhat failed: %s\n\nRead its logs; the platform restarts it, and a refusal that lasts needs a person.", firstLine(reason, 300))
		for _, to := range c.Emails {
			if err := refusalFallback.mail(ctx, to, subject, body); err == nil {
				reached++
			} else {
				log.Error("could not email a kept lead about the refusal", "error", err)
			}
		}
	}
	if reached == 0 {
		log.Error("nobody could be paged about the refusal", "kept_leads", len(c.Subs), "kept_emails", len(c.Emails))
	} else {
		log.Warn("paged the last known leads about the refusal", "reached", reached, "kept_since", time.Unix(c.SavedAt, 0).UTC())
	}
	return reached
}

// firstLine is the first line of an error, at most max characters, so a long
// or wrapped error carries no more than its summary into an email.
func firstLine(err error, max int) string {
	if err == nil {
		return "no reason given"
	}
	s, _, _ := strings.Cut(err.Error(), "\n")
	if r := []rune(s); len(r) > max {
		s = string(r[:max]) + "…"
	}
	return s
}
