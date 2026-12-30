// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package fleet

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Privasys/container-app-service-monitoring/internal/clock"
	"github.com/Privasys/container-app-service-monitoring/internal/oncall"
)

// Key and credential expiry.
//
// A key in the vaults ends on a date. The control plane renews an app's key
// and a machine's data key about 30 days before the end, so a key still due
// within keyWarnBefore was not renewed: the renewal failed, or is switched
// off for that kind of app (WASM apps, for now). An image pull credential is
// never renewed: the app's owner must register a new one. The control plane lists, for every app and machine,
// what it holds and when each ends. The monitor keeps the last dates it read
// on its own sealed volume, so that it still pages when the control plane
// does not answer, or after the monitor restarts while it does not.
//
// It pages the platform's on-call for every key or credential that ends
// within keyWarnBefore, or that the platform says exists without an end; the
// page turns urgent within keyUrgentBefore of the end. Ending pages:
//   - a deleted app's go with it, but a list of no apps at all is not taken
//     as every app deleted;
//   - a stopped app whose key ended over stoppedAfterEnd ago is let go, as
//     the control plane lets it go;
//   - a machine that left the list may only have changed state or address,
//     so it is kept until its key's end has passed, or, with no known end,
//     for keyLongest after it was last read: no vault key lives longer.
const (
	keyExpiryKey    = prefix + "key-expiry:"
	keyWarnBefore   = 25 * 24 * time.Hour
	keyUrgentBefore = 7 * 24 * time.Hour
	stoppedAfterEnd = 14 * 24 * time.Hour
	keyLongest      = 90 * 24 * time.Hour
	keyFile         = "key-expiry.json"
)

// What a record is about.
const (
	kindApp     = "app"
	kindEnclave = "enclave"
	kindPull    = "pull"
)

// keyRecord is what the monitor last read about one key or credential.
type keyRecord struct {
	// Kind is kindApp, kindEnclave or kindPull.
	Kind string `json:"kind"`
	ID   string `json:"id"`
	Name string `json:"name"`
	// ExpiresAt is when it ends; zero when the platform did not say.
	ExpiresAt time.Time `json:"expires_at,omitzero"`
	// Stopped is set for an app the platform has no active deployment of.
	Stopped bool `json:"stopped,omitempty"`
	// Unlisted is set for a machine the list no longer names.
	Unlisted bool `json:"unlisted,omitempty"`
	// ReadAt is when the platform last said this.
	ReadAt time.Time `json:"read_at"`
}

// KeyDates is the record of the keys' ends, kept in a file.
type KeyDates struct {
	path string
	mu   sync.Mutex
	recs map[string]keyRecord
	// ended says why a page ends that is not a recovery.
	ended map[string]string
}

// LoadKeyDates opens the record in dir. A record that cannot be read starts
// empty, and says so: the next lists fill it again.
func LoadKeyDates(dir string) (*KeyDates, error) {
	k := &KeyDates{path: filepath.Join(dir, keyFile), recs: map[string]keyRecord{}, ended: map[string]string{}}
	raw, err := os.ReadFile(k.path)
	if errors.Is(err, fs.ErrNotExist) {
		return k, nil
	}
	if err != nil {
		return k, err
	}
	if err := json.Unmarshal(raw, &k.recs); err != nil {
		k.recs = map[string]keyRecord{}
		return k, fmt.Errorf("the key dates cannot be read: %w", err)
	}
	if k.recs == nil {
		// A file that says null.
		k.recs = map[string]keyRecord{}
	}
	return k, nil
}

func (k *KeyDates) save() error {
	raw, err := json.Marshal(k.recs)
	if err != nil {
		return err
	}
	tmp := k.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, k.path)
}

// parseEnd reads an end date. One that cannot be read is not known.
func parseEnd(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}
	}
	return t.UTC()
}

// set records rec under key, and reports whether the record must be saved:
// a page would read differently, or the read time kept on disk is a day old,
// which the 90 days of an unlisted machine count from.
func (k *KeyDates) set(key string, rec keyRecord) bool {
	old, had := k.recs[key]
	k.recs[key] = rec
	return !had || !sameRecord(old, rec) || rec.ReadAt.Sub(old.ReadAt) >= 24*time.Hour
}

// drop forgets key, and reports whether it was known.
func (k *KeyDates) drop(key string) bool {
	_, had := k.recs[key]
	delete(k.recs, key)
	return had
}

// readApps takes in a list of apps that was read: their vault keys and
// image pull credentials. It reports whether the record changed, and
// whether an empty list left the kept app dates as they were.
func (k *KeyDates) readApps(apps []clock.App, now time.Time) (changed, keptOnEmpty bool, err error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	listed := map[string]bool{}
	for _, a := range apps {
		listed[a.ID] = true
		stopped := !a.Deployed
		for _, it := range []struct {
			kind string
			has  *bool
			end  string
		}{{kindApp, a.VaultKey, a.VaultKeyExpiresAt}, {kindPull, a.PullCredential, a.PullCredentialExpiresAt}} {
			key := it.kind + ":" + a.ID
			switch {
			case it.has == nil:
				// An older control plane: it says nothing either way.
			case !*it.has:
				if k.drop(key) {
					changed = true
				}
			default:
				rec := keyRecord{Kind: it.kind, ID: a.ID, Name: appName(a), ExpiresAt: parseEnd(it.end), Stopped: stopped, ReadAt: now}
				if k.set(key, rec) {
					changed = true
				}
			}
		}
	}
	if len(apps) == 0 {
		// No apps at all is no proof that every app was deleted.
		for _, rec := range k.recs {
			if rec.Kind != kindEnclave {
				keptOnEmpty = true
				break
			}
		}
	} else {
		for key, rec := range k.recs {
			if rec.Kind != kindEnclave && !listed[rec.ID] {
				delete(k.recs, key)
				k.ended[keyExpiryKey+key] = "The app is not on the platform any more."
				changed = true
			}
		}
	}
	if changed {
		err = k.save()
	}
	return changed, keptOnEmpty, err
}

// readEnclaves takes in a list of machines that was read.
func (k *KeyDates) readEnclaves(enclaves []clock.Enclave, now time.Time) (bool, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	changed := false
	listed := map[string]bool{}
	for _, e := range enclaves {
		key := kindEnclave + ":" + e.ID
		listed[key] = true
		switch {
		case e.DataKey == nil:
		case !*e.DataKey:
			if k.drop(key) {
				changed = true
			}
		default:
			if k.set(key, keyRecord{Kind: kindEnclave, ID: e.ID, Name: e.Name, ExpiresAt: parseEnd(e.DataKeyExpiresAt), ReadAt: now}) {
				changed = true
			}
		}
	}
	for key, rec := range k.recs {
		if rec.Kind != kindEnclave || listed[key] {
			continue
		}
		switch {
		case !rec.ExpiresAt.IsZero() && now.After(rec.ExpiresAt):
			delete(k.recs, key)
			k.ended[keyExpiryKey+key] = "The machine left the platform's list and its key has ended."
			changed = true
		case rec.ExpiresAt.IsZero() && now.Sub(rec.ReadAt) > keyLongest:
			delete(k.recs, key)
			k.ended[keyExpiryKey+key] = "The machine left the platform's list longer ago than any vault key lives."
			changed = true
		case !rec.Unlisted:
			rec.Unlisted = true
			k.recs[key] = rec
			changed = true
		}
	}
	if !changed {
		return false, nil
	}
	return true, k.save()
}

// sameRecord compares what a page says, not when it was read.
func sameRecord(a, b keyRecord) bool {
	return a.Kind == b.Kind && a.Name == b.Name && a.ExpiresAt.Equal(b.ExpiresAt) &&
		a.Stopped == b.Stopped && a.Unlisted == b.Unlisted
}

// urgentSuffix marks the key of a page once it has turned urgent. The first page
// is not changed in place: a page already sent stays as it was sent.
const urgentSuffix = ":urgent"

// problems are the pages the record calls for at now.
func (k *KeyDates) problems(now time.Time) []problem {
	k.mu.Lock()
	defer k.mu.Unlock()
	keys := make([]string, 0, len(k.recs))
	for key := range k.recs {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var out []problem
	for _, key := range keys {
		rec := k.recs[key]
		left := rec.ExpiresAt.Sub(now)
		known := !rec.ExpiresAt.IsZero()
		if known && left >= keyWarnBefore {
			continue
		}
		if known && rec.Stopped && -left > stoppedAfterEnd {
			// The control plane lets go of a stopped app's ended key.
			k.ended[keyExpiryKey+key] = "The app is stopped and its key ended over 14 days ago; the platform lets it go."
			continue
		}
		what, advice := describeKey(rec)
		n := oncall.Notice{Key: keyExpiryKey + key, Subject: rec.Name, Advice: advice}
		switch {
		case !known:
			n.Title = what + " has no known end"
			n.Detail = "the platform says it exists, but not when it ends"
		case left <= 0:
			n.Title = what + " has ended"
			n.Detail = "it ended on " + rec.ExpiresAt.Format("2 January 2006")
		default:
			n.Title = what + " ends soon"
			n.Detail = fmt.Sprintf("it ends on %s, in %d days", rec.ExpiresAt.Format("2 January 2006"), int(left.Hours()/24))
		}
		if known && left < keyUrgentBefore {
			k.ended[n.Key] = "It is now an urgent page: the end is close."
			n.Key += urgentSuffix
			n.Urgent = true
		}
		out = append(out, problem{Notice: n})
	}
	return out
}

// describeKey names what a record is about, and what to do.
func describeKey(rec keyRecord) (what, advice string) {
	switch rec.Kind {
	case kindPull:
		return "An app's image pull credential",
			"Nothing renews it: the app's owner must register a new one, or the app's image cannot be pulled again, and it cannot be redeployed or restarted."
	case kindEnclave:
		advice = "The control plane renews a machine's data key about 30 days before its end, so this one's renewal has failed. Find out why, and have it renewed before it ends: the data it opens cannot be read after."
		if rec.Unlisted {
			advice += " The machine is not in the platform's list any more; its key is kept until its end has passed."
		}
		return "A machine's vault key", advice
	}
	advice = "It was not renewed: the control plane renews an app's key about 30 days before its end, so the renewal failed, or is switched off for this kind of app. Find out which, and have it renewed before it ends: the data it opens cannot be read after."
	if rec.Stopped {
		advice += " The app is not running now."
	}
	return "An app's vault key", advice
}

// clearEnded forgets the reasons no open page used.
func (k *KeyDates) clearEnded() {
	k.mu.Lock()
	defer k.mu.Unlock()
	clear(k.ended)
}

// endedWhy says why the page at key ends without a recovery, once, or "".
func (k *KeyDates) endedWhy(key string) string {
	k.mu.Lock()
	defer k.mu.Unlock()
	why := k.ended[key]
	if why == "" {
		// An urgent page ends for the same reasons as the first one.
		why = k.ended[strings.TrimSuffix(key, urgentSuffix)]
		if why == "It is now an urgent page: the end is close." {
			why = ""
		}
	}
	delete(k.ended, key)
	return why
}
