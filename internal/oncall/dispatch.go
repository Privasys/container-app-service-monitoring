// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package oncall

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/Privasys/container-app-service-monitoring/internal/core"
)

// Wallet puts things in front of a person through the platform.
type Wallet interface {
	// Form sends a decision the person answers in their wallet.
	Form(ctx context.Context, sub, form string) (status string, err error)
	// Message sends a notice that needs no answer.
	Message(ctx context.Context, sub, title, body string) (status string, err error)
}

// Mailer sends one plain-text email.
type Mailer func(ctx context.Context, to, subject, body string) error

// TeamSource lists the app's team as the control plane knows it.
type TeamSource func(ctx context.Context) ([]Member, error)

// Dispatcher runs one app's paging.
type Dispatcher struct {
	Store   *Store
	AppID   string
	AppName func() string
	Team    TeamSource
	// Platform lists the platform operators' team, the last level of a page.
	Platform TeamSource
	// Account is the store of the account the app belongs to (account.go):
	// its rota when the app has none, and people's account-wide channels.
	Account func() *Store
	Wallet  Wallet
	Mail    Mailer
	// Callback is the path on the monitor's host a form's answer comes to.
	Callback string
	// ConsoleURL is where a person can see the incident.
	ConsoleURL string
	Log        *slog.Logger
	Now        func() time.Time

	alerts chan core.Alert

	// sending is held while a page is put in front of people and while a page
	// ends. A page that ends during a send waits for it, so everyone the send
	// reached is told it is over, and no send starts on a page that ended.
	sending sync.Mutex
}

// deliveryTimeout bounds each call made while sending holds: a stuck one
// must not stall the end of a page, and with it the fleet and the alert queue.
const deliveryTimeout = 20 * time.Second

func (d *Dispatcher) now() time.Time {
	if d.Now != nil {
		return d.Now()
	}
	return time.Now()
}

func (d *Dispatcher) name() string {
	if d.AppName != nil {
		if n := d.AppName(); n != "" {
			return n
		}
	}
	return "Your app"
}

// HandleAlert takes an alert from the monitor. It never blocks: the
// scheduler that raised it has readings to take.
func (d *Dispatcher) HandleAlert(a core.Alert) {
	if a.Event != core.EventComponentDown && a.Event != core.EventComponentUp {
		return
	}
	select {
	case d.queue() <- a:
	default:
		d.Log.Error("the paging queue is full; an alert was not paged", "alert", a.ID)
	}
}

func (d *Dispatcher) queue() chan core.Alert {
	if d.alerts == nil {
		d.alerts = make(chan core.Alert, 64)
	}
	return d.alerts
}

// Prepare readies the dispatcher before alerts can arrive.
func (d *Dispatcher) Prepare() { d.queue() }

// tickEvery is how often unanswered pages are looked at.
const tickEvery = 30 * time.Second

// Run pages until ctx ends.
func (d *Dispatcher) Run(ctx context.Context) {
	tick := time.NewTicker(tickEvery)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case a := <-d.queue():
			d.process(ctx, a)
		case <-tick.C:
			d.Tick(ctx)
		}
	}
}

func (d *Dispatcher) process(ctx context.Context, a core.Alert) {
	str := func(k string) string { s, _ := a.Payload[k].(string); return s }
	if a.Event == core.EventComponentDown {
		d.OpenOutage(ctx, str("incident_id"), str("component_id"), str("component"), str("detail"), str("error_class"))
		return
	}
	d.Resolve(ctx, str("component_id"))
}

// Open starts paging for an outage, unless one is already open for the
// component.
func (d *Dispatcher) Open(ctx context.Context, incidentID, componentID, component, detail string) {
	d.OpenOutage(ctx, incidentID, componentID, component, detail, "")
}

// OpenOutage is Open knowing the failure's class. A failed attestation, or
// a certificate that does not chain, is not only an app that is not
// loaded: something else may be answering at the app's address, and the
// page says so.
func (d *Dispatcher) OpenOutage(ctx context.Context, incidentID, componentID, component, detail, class string) {
	page := Page{IncidentID: incidentID, ComponentID: componentID, Component: component, Detail: detail}
	if identityFailure(class, detail) {
		page.Title = d.name() + ": its attestation failed"
		page.Advice = "The app's address did not prove it runs the app's build. It may not be loaded, or something else may be answering there: tell Security."
	}
	d.open(ctx, page)
}

// identityFailure reports a reading whose failure is about who answered,
// not whether anything did.
func identityFailure(class, detail string) bool {
	return class == "attestation" || class == "connect" && strings.Contains(detail, "RA-TLS")
}

// Notice is something to page about that is not an outage of the app.
type Notice struct {
	// Key names it: one page per key at a time.
	Key     string
	Title   string
	Subject string
	Detail  string
	Advice  string
	Urgent  bool
}

// OpenNotice starts paging for a notice, unless a page for it is open.
func (d *Dispatcher) OpenNotice(ctx context.Context, n Notice) {
	d.open(ctx, Page{ComponentID: n.Key, Component: n.Subject, Detail: n.Detail,
		Title: n.Title, Advice: n.Advice, Urgent: n.Urgent})
}

// Unresolved lists the keys beginning with prefix that have a page which did
// not end: open, taken, or tried on everybody with no answer.
func (d *Dispatcher) Unresolved(prefix string) []string {
	d.Store.mu.Lock()
	defer d.Store.mu.Unlock()
	var out []string
	for _, p := range d.Store.st.Pages {
		if p.State != PageResolved && strings.HasPrefix(p.ComponentID, prefix) {
			out = append(out, p.ComponentID)
		}
	}
	return out
}

func (d *Dispatcher) open(ctx context.Context, page Page) {
	now := d.now()
	d.Store.mu.Lock()
	for _, p := range d.Store.st.Pages {
		if p.ComponentID == page.ComponentID && (p.State == PageOpen || p.State == PageTaken) {
			d.Store.mu.Unlock()
			return
		}
	}
	id, err := newID()
	if err != nil {
		d.Store.mu.Unlock()
		d.Log.Error("could not open a page", "error", err)
		return
	}
	page.ID, page.State, page.Level = id, PageOpen, LevelOnCall
	if page.Urgent {
		// Everybody is told now, so what is left to wait for is the last level.
		page.Level = LevelLeads
	}
	page.OpenedAt, page.LevelAt, page.Forms = now.Unix(), now.Unix(), map[string]Sent{}
	page.log(now.Unix(), "opened", "", page.Detail)
	d.Store.st.Pages = append(d.Store.st.Pages, &page)
	d.Store.pruneLocked()
	d.saveOrLog()
	d.Store.mu.Unlock()
	d.sendLevel(ctx, id)
}

// saveOrLog must be called with the store locked.
func (d *Dispatcher) saveOrLog() {
	if err := d.Store.saveLocked(); err != nil {
		d.Log.Error("could not save the on-call state", "error", err)
	}
}

func (d *Dispatcher) pageLocked(id string) *Page {
	for _, p := range d.Store.st.Pages {
		if p.ID == id {
			return p
		}
	}
	return nil
}

// sendLevel puts the page in front of its current level. A level that
// reaches nobody moves straight on: nobody to tell is not a reason to wait.
func (d *Dispatcher) sendLevel(ctx context.Context, pageID string) {
	tctx, cancel := context.WithTimeout(ctx, deliveryTimeout)
	team, err := d.Team(tctx)
	cancel()
	if err != nil {
		// Without the list nobody can be told. The next tick tries again,
		// and the attempt is on the page's record.
		d.Store.mu.Lock()
		if p := d.pageLocked(pageID); p != nil {
			p.log(d.now().Unix(), "team_unavailable", "", err.Error())
			d.saveOrLog()
		}
		d.Store.mu.Unlock()
		d.Log.Error("could not read the app's team", "app", d.AppID, "error", err)
		return
	}
	d.sending.Lock()
	defer d.sending.Unlock()
	for {
		now := d.now()
		d.Store.mu.Lock()
		p := d.pageLocked(pageID)
		if p == nil || p.State != PageOpen {
			d.Store.mu.Unlock()
			return
		}
		level, snapshot := p.Level, *p
		prefs := d.Store.prefsLocked()
		plan := d.Store.st.Plan
		d.Store.mu.Unlock()
		plan, prefs = Effective(plan, prefs, d.accountStore())

		people := Recipients(level, team, plan, prefs, now)
		if snapshot.Urgent && level == LevelLeads {
			people = everybody(team, plan, prefs, now)
		}
		if level == LevelPlatform {
			people = d.platformLeads(ctx, pageID)
		}
		delivered := 0
		for _, m := range people {
			pref, ok := prefs[m.Sub]
			if !ok {
				pref = DefaultPreference(m.Sub)
			}
			if d.deliver(ctx, &snapshot, m, pref, level) {
				delivered++
			}
		}
		if delivered > 0 {
			return
		}
		if !d.advance(pageID, "nobody_reached") {
			return
		}
	}
}

// everybody is who the levels before the platform's reach, together.
func everybody(team []Member, plan Plan, prefs map[string]Preference, now time.Time) []Member {
	var out []Member
	seen := map[string]bool{}
	for _, level := range []int{LevelOnCall, LevelTeam, LevelLeads} {
		for _, m := range Recipients(level, team, plan, prefs, now) {
			if !seen[m.Sub] {
				seen[m.Sub] = true
				out = append(out, m)
			}
		}
	}
	return out
}

// platformLeads is who the last level reaches. Without them the page ends
// as exhausted, and its record says why.
func (d *Dispatcher) platformLeads(ctx context.Context, pageID string) []Member {
	if d.Platform == nil {
		return nil
	}
	tctx, cancel := context.WithTimeout(ctx, deliveryTimeout)
	team, err := d.Platform(tctx)
	cancel()
	if err != nil {
		d.note(pageID, "team_unavailable", "", err.Error())
		return nil
	}
	var out []Member
	for _, m := range team {
		if m.Lead() {
			out = append(out, m)
		}
	}
	return out
}

// deliver sends the page to one person by each channel they chose and
// reports whether any of them went.
func (d *Dispatcher) deliver(ctx context.Context, p *Page, m Member, pref Preference, level int) bool {
	ok := false
	if pref.Wallet && d.Wallet != nil {
		formID, err := newID()
		if err == nil {
			var form string
			form, err = d.buildForm(formID, p)
			if err == nil {
				// The form is recorded before it goes. A send that fails
				// on the way back (a timeout, a gateway error) may still
				// have reached the phone, and the wallet shows a form only
				// once this monitor confirms it has it open.
				sum := sha256.Sum256([]byte(form))
				d.record(p.ID, func(pg *Page) {
					if pg.Forms == nil {
						pg.Forms = map[string]Sent{}
					}
					pg.Forms[formID] = Sent{Sub: m.Sub, Level: level, Digest: hex.EncodeToString(sum[:])}
				})
				var status string
				fctx, cancel := context.WithTimeout(ctx, deliveryTimeout)
				status, err = d.Wallet.Form(fctx, m.Sub, form)
				cancel()
				if err == nil && status != "sent" {
					err = fmt.Errorf("the platform answered %q", status)
				}
				if err != nil {
					// Nobody knows whether it went, and even a plain "no
					// push target" leaves it listed in the wallet's inbox:
					// it stays answerable, but does not count as reaching
					// this person.
					d.record(p.ID, func(pg *Page) {
						if s, kept := pg.Forms[formID]; kept {
							s.Unconfirmed = true
							pg.Forms[formID] = s
						}
					})
				} else {
					d.note(p.ID, "wallet_sent", m.Sub, "")
					ok = true
				}
			}
		}
		if err != nil {
			d.note(p.ID, "wallet_failed", m.Sub, err.Error())
		}
	}
	if pref.Email != "" && d.Mail != nil {
		subject, body := d.pageEmail(p)
		mctx, cancel := context.WithTimeout(ctx, deliveryTimeout)
		err := d.Mail(mctx, pref.Email, subject, body)
		cancel()
		if err != nil {
			d.note(p.ID, "email_failed", m.Sub, err.Error())
		} else {
			d.note(p.ID, "email_sent", m.Sub, "")
			ok = true
		}
	}
	return ok
}

func (d *Dispatcher) record(pageID string, change func(*Page)) {
	d.Store.mu.Lock()
	defer d.Store.mu.Unlock()
	if p := d.pageLocked(pageID); p != nil {
		change(p)
		d.saveOrLog()
	}
}

func (d *Dispatcher) note(pageID, what, sub, detail string) {
	at := d.now().Unix()
	d.record(pageID, func(p *Page) { p.log(at, what, sub, detail) })
}

// advance moves a page to its next level, reporting whether there is one.
func (d *Dispatcher) advance(pageID, why string) bool {
	now := d.now().Unix()
	d.Store.mu.Lock()
	defer d.Store.mu.Unlock()
	p := d.pageLocked(pageID)
	if p == nil || p.State != PageOpen {
		return false
	}
	p.log(now, why, "", "")
	if p.Level+1 >= levelCount {
		p.State = PageExhausted
		p.ClosedAt = now
		p.log(now, "exhausted", "", "every level was tried and nobody took it")
		d.saveOrLog()
		d.Log.Error("nobody took a page", "app", d.AppID, "page", p.ID)
		return false
	}
	p.Level++
	p.LevelAt = now
	p.log(now, "escalated", "", "")
	d.saveOrLog()
	return true
}

// Tick escalates the pages whose level has had its time.
func (d *Dispatcher) Tick(ctx context.Context) {
	now := d.now()
	ack := d.EffectivePlan().Ack()
	d.Store.mu.Lock()
	var due []string
	for _, p := range d.Store.st.Pages {
		if p.State == PageOpen && now.Sub(time.Unix(p.LevelAt, 0)) >= ack {
			due = append(due, p.ID)
		}
	}
	again, remind := d.repeatUrgentLocked(now)
	d.Store.mu.Unlock()
	for _, id := range again {
		d.sendLevel(ctx, id)
	}
	for _, p := range remind {
		d.remind(ctx, p)
	}
	for _, id := range due {
		if d.advance(id, "no_answer") {
			d.sendLevel(ctx, id)
		}
	}
}

const (
	// repeatEvery is how soon an urgent page nobody took is sent again, and
	// remindEvery how often whoever took one is told it still stands.
	repeatEvery = time.Hour
	remindEvery = 24 * time.Hour
)

// repeatUrgentLocked reopens the urgent pages that ended with nobody taking
// them, and the outages of the app that are still going on, and lists the
// taken ones due a reminder. Neither may end in silence while it stands: an
// app down for hours with nobody told is the failure paging exists for.
func (d *Dispatcher) repeatUrgentLocked(now time.Time) (again []string, remind []Page) {
	for _, p := range d.Store.st.Pages {
		if !p.standing() {
			continue
		}
		switch p.State {
		case PageExhausted:
			if now.Sub(time.Unix(p.ClosedAt, 0)) >= repeatEvery {
				p.State, p.Level, p.LevelAt, p.ClosedAt = PageOpen, LevelLeads, now.Unix(), 0
				p.log(now.Unix(), "repeated", "", "")
				again = append(again, p.ID)
			}
		case PageTaken:
			if now.Sub(time.Unix(max(p.TakenAt, p.RemindedAt), 0)) >= remindEvery {
				p.RemindedAt = now.Unix()
				p.log(now.Unix(), "reminded", p.TakenBy, "")
				remind = append(remind, *p)
			}
		}
	}
	if len(again)+len(remind) > 0 {
		d.saveOrLog()
	}
	return again, remind
}

// remind tells whoever took an urgent page that its cause still stands.
func (d *Dispatcher) remind(ctx context.Context, p Page) {
	title := clip("Still there: "+p.Title, 180)
	body := p.Component
	if p.Advice != "" {
		body += ". " + p.Advice
	}
	if d.Wallet != nil {
		if _, err := d.Wallet.Message(ctx, p.TakenBy, title, body); err != nil {
			d.note(p.ID, "wallet_failed", p.TakenBy, err.Error())
		}
	}
	if pref := d.Preference(p.TakenBy); pref.Email != "" && d.Mail != nil {
		if err := d.Mail(ctx, pref.Email, title, body+d.consoleLine()); err != nil {
			d.note(p.ID, "email_failed", p.TakenBy, err.Error())
		}
	}
}

// ErrNoForm is an answer to a form this app did not send, or sent to
// somebody else.
var ErrNoForm = errors.New("no such form for this person")

// Answer records a person's answer to a form they were sent. digest is
// the one their signed answer commits to.
func (d *Dispatcher) Answer(ctx context.Context, formID, sub, digest, action string) error {
	now := d.now().Unix()
	d.Store.mu.Lock()
	var page *Page
	var sent Sent
	for _, p := range d.Store.st.Pages {
		if s, ok := p.Forms[formID]; ok {
			page, sent = p, s
			break
		}
	}
	if page == nil || sent.Sub != sub || sent.Digest != digest {
		d.Store.mu.Unlock()
		return ErrNoForm
	}
	escalate := false
	switch action {
	case ActionTake:
		if page.takeable() {
			page.State, page.TakenBy, page.TakenAt, page.ClosedAt = PageTaken, sub, now, 0
			page.log(now, "taken", sub, "")
		}
	case ActionDecline:
		sent.Declined = true
		page.Forms[formID] = sent
		page.log(now, "declined", sub, "")
		escalate = page.State == PageOpen && allDeclined(page)
	default:
		d.Store.mu.Unlock()
		return fmt.Errorf("unknown action %q", action)
	}
	id := page.ID
	d.saveOrLog()
	d.Store.mu.Unlock()
	if escalate && d.advance(id, "all_declined") {
		d.sendLevel(ctx, id)
	}
	return nil
}

// takeable reports whether a form about the page can still be answered. An
// urgent one can after everybody was tried: its danger is still there.
func (p *Page) takeable() bool {
	return p.State == PageOpen || p.standing() && p.State == PageExhausted
}

func allDeclined(p *Page) bool {
	any := false
	for _, s := range p.Forms {
		if s.Level != p.Level || s.Unconfirmed {
			continue
		}
		any = true
		if !s.Declined {
			return false
		}
	}
	return any
}

// Take lets a signed-in team member take a page from the portal.
func (d *Dispatcher) Take(pageID, sub string) error {
	now := d.now().Unix()
	d.Store.mu.Lock()
	defer d.Store.mu.Unlock()
	p := d.pageLocked(pageID)
	if p == nil {
		return errors.New("no such page")
	}
	if p.State != PageOpen && p.State != PageExhausted {
		return errors.New("this page is already " + p.State)
	}
	p.State, p.TakenBy, p.TakenAt, p.ClosedAt = PageTaken, sub, now, 0
	p.log(now, "taken", sub, "from the portal")
	return d.Store.saveLocked()
}

// Resolve closes the component's page and tells whoever was paged.
func (d *Dispatcher) Resolve(ctx context.Context, componentID string) {
	d.resolve(ctx, componentID, "")
}

// Unwatch closes a notice whose subject is gone rather than well, saying why.
func (d *Dispatcher) Unwatch(ctx context.Context, key, why string) { d.resolve(ctx, key, why) }

func (d *Dispatcher) resolve(ctx context.Context, componentID, gone string) {
	d.sending.Lock()
	defer d.sending.Unlock()
	now := d.now().Unix()
	d.Store.mu.Lock()
	var page *Page
	for _, p := range d.Store.st.Pages {
		if p.ComponentID == componentID && (p.State == PageOpen || p.State == PageTaken || p.State == PageExhausted) {
			page = p
		}
	}
	if page == nil {
		d.Store.mu.Unlock()
		return
	}
	page.State, page.ClosedAt = PageResolved, now
	// The record says how the page ended, whether or not anybody was told.
	if gone != "" {
		page.log(now, "unwatched", "", gone)
	} else {
		page.log(now, "resolved", "", "")
	}
	told := map[string]bool{}
	for _, s := range page.Forms {
		told[s.Sub] = true
	}
	component, id, notice := page.Component, page.ID, page.Title
	prefs := d.Store.prefsLocked()
	d.saveOrLog()
	d.Store.mu.Unlock()
	prefs = d.mergedPrefs(prefs)

	title := fmt.Sprintf("%s has recovered", d.name())
	body := fmt.Sprintf("%s is answering again.", component)
	if notice != "" {
		title, body = clip("Over: "+notice, 180), component
	}
	if gone != "" {
		title, body = clip("No longer watched: "+component, 180), gone
	}
	for sub := range told {
		if d.Wallet == nil {
			break
		}
		mctx, cancel := context.WithTimeout(ctx, deliveryTimeout)
		_, err := d.Wallet.Message(mctx, sub, title, body)
		cancel()
		if err != nil {
			d.note(id, "wallet_failed", sub, err.Error())
		}
	}
	for sub, p := range prefs {
		if p.Email == "" || d.Mail == nil || !told[sub] {
			continue
		}
		mctx, cancel := context.WithTimeout(ctx, deliveryTimeout)
		err := d.Mail(mctx, p.Email, title, body+d.consoleLine())
		cancel()
		if err != nil {
			d.note(id, "email_failed", sub, err.Error())
		}
	}
}

// Test sends one harmless notice by each channel the person chose, so
// they can see that it reaches them before an outage does.
func (d *Dispatcher) Test(ctx context.Context, sub string) map[string]string {
	pref := d.Preference(sub)
	out := map[string]string{}
	title := "Test alert from " + d.name()
	body := "This is a test. Alerts for this app will reach you here."
	if pref.Wallet {
		switch {
		case d.Wallet == nil:
			out["wallet"] = "not available"
		default:
			status, err := d.Wallet.Message(ctx, sub, title, body)
			if err != nil {
				status = err.Error()
			}
			out["wallet"] = status
		}
	}
	if pref.Email != "" {
		switch {
		case d.Mail == nil:
			out["email"] = "not available"
		default:
			if err := d.Mail(ctx, pref.Email, title, body); err != nil {
				out["email"] = err.Error()
			} else {
				out["email"] = "sent"
			}
		}
	}
	return out
}

// Form actions.
const (
	ActionTake    = "take"
	ActionDecline = "decline"
)

// buildForm composes the decision the wallet draws, within the wallet's
// limits on length.
func (d *Dispatcher) buildForm(formID string, p *Page) (string, error) {
	fields := []map[string]string{
		{"label": "App", "value": clip(d.name(), 200)},
		{"label": "Component", "value": clip(p.Component, 200)},
		{"label": "Since", "value": time.Unix(p.OpenedAt, 0).UTC().Format("2 Jan 15:04 UTC")},
	}
	if p.Detail != "" {
		fields = append(fields, map[string]string{"label": "What failed", "value": clip(p.Detail, 200)})
	}
	title, text := d.name()+" is down", "Will you take this incident? Declining passes it on."
	if p.Title != "" {
		title = p.Title
	}
	if p.Advice != "" {
		// The wallet refuses a text block over 600 characters, or with
		// control characters: the advice gives way, the question stays.
		text = clip(p.Advice, formTextMax-1-len([]rune(text))) + " " + text
	}
	raw, err := json.Marshal(map[string]any{
		"v": 1, "id": formID, "title": clip(title, 80),
		"blocks": []any{
			map[string]any{"type": "text", "text": text},
			map[string]any{"type": "fields", "items": fields},
		},
		"actions": []map[string]string{
			{"id": ActionTake, "kind": "accept"},
			{"id": ActionDecline, "kind": "decline"},
		},
		"callback": d.Callback,
	})
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func (d *Dispatcher) pageEmail(p *Page) (subject, body string) {
	subject = clip(d.name()+" is down: "+p.Component, 180)
	var b strings.Builder
	if p.Title != "" {
		subject = clip(p.Title+": "+p.Component, 180)
		fmt.Fprintf(&b, "%s.\n\n", p.Title)
		if p.Advice != "" {
			fmt.Fprintf(&b, "%s\n\n", p.Advice)
		}
	} else {
		fmt.Fprintf(&b, "%s has stopped answering.\n\n", d.name())
	}
	fmt.Fprintf(&b, "Component: %s\nSince: %s\n", p.Component, time.Unix(p.OpenedAt, 0).UTC().Format(time.RFC1123))
	if p.Detail != "" {
		fmt.Fprintf(&b, "What failed: %s\n", p.Detail)
	}
	b.WriteString("\nTake it in your Privasys Wallet or in the portal, or it passes to the next person.")
	b.WriteString(d.consoleLine())
	return subject, b.String()
}

func (d *Dispatcher) consoleLine() string {
	if d.ConsoleURL == "" {
		return ""
	}
	return "\n\n" + d.ConsoleURL
}

// formTextMax is the longest text block the wallet shows.
const formTextMax = 600

// clip shortens text to n characters and removes what the wallet refuses:
// control characters and the invisible ones that can disguise text.
func clip(s string, n int) string {
	out := make([]rune, 0, len(s))
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == 0xad || r == 0x61c || r == 0xfeff ||
			(r >= 0x200b && r <= 0x200f) || (r >= 0x202a && r <= 0x202e) || (r >= 0x2060 && r <= 0x2069) {
			out = append(out, ' ')
			continue
		}
		out = append(out, r)
	}
	if len(out) > n {
		out = append(out[:n-1], '…')
	}
	return string(out)
}

func newID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// FormOpen reports whether this app is waiting on the answer to exactly
// this form. The wallet asks before it offers the buttons, over a channel
// it attested, so a form the platform made up is never answerable.
func (d *Dispatcher) FormOpen(formID, digest string) bool {
	d.Store.mu.Lock()
	defer d.Store.mu.Unlock()
	for _, p := range d.Store.st.Pages {
		s, ok := p.Forms[formID]
		if ok {
			return p.takeable() && !s.Declined && s.Digest == digest
		}
	}
	return false
}

// standing reports a page whose cause does not go away by being ignored:
// an urgent notice, or an outage of the app. One nobody took is sent again,
// and stays answerable, until it is resolved.
func (p *Page) standing() bool {
	return p.Urgent || p.IncidentID != ""
}
