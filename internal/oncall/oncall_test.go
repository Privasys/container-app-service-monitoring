// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package oncall

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

var monday9 = time.Date(2026, 11, 16, 9, 0, 0, 0, time.UTC) // a Monday

func subs(ms []Member) string {
	out := []string{}
	for _, m := range ms {
		out = append(out, m.Sub)
	}
	return strings.Join(out, ",")
}

func TestScheduleWindows(t *testing.T) {
	p := Preference{Timezone: "Europe/Paris", Weekly: []Weekly{
		{Days: []int{1}, From: "09:00", To: "17:00"},
		{Days: []int{5}, From: "22:00", To: "06:00"},
	}}
	cases := []struct {
		at   time.Time
		want bool
	}{
		{monday9, true},                                         // 10:00 in Paris
		{monday9.Add(7 * time.Hour), true},                      // 17:00 UTC is 18:00 in Paris: no
		{time.Date(2026, 11, 20, 21, 30, 0, 0, time.UTC), true}, // Friday 22:30 Paris
		{time.Date(2026, 11, 21, 4, 0, 0, 0, time.UTC), true},   // Saturday 05:00 Paris
		{time.Date(2026, 11, 21, 6, 0, 0, 0, time.UTC), false},  // Saturday 07:00 Paris
		{time.Date(2026, 11, 17, 10, 0, 0, 0, time.UTC), false}, // Tuesday
	}
	cases[1].want = false
	for i, c := range cases {
		if got := p.InSchedule(c.at); got != c.want {
			t.Errorf("case %d (%v): %v", i, c.at, got)
		}
	}
}

func TestRotationAndOverrides(t *testing.T) {
	plan := Plan{Rotation: []string{"a", "b", "c"}, PeriodDays: 7, StartAt: monday9.Unix()}
	for weeks, want := range map[int]string{0: "a", 1: "b", 2: "c", 3: "a", -1: "c"} {
		at := monday9.Add(time.Duration(weeks) * 7 * 24 * time.Hour).Add(time.Hour)
		if got := plan.OnCall(at); got != want {
			t.Errorf("week %d: %q, want %q", weeks, got, want)
		}
	}
	plan.Overrides = []Override{{Sub: "z", From: monday9.Unix(), To: monday9.Add(time.Hour).Unix()}}
	if got := plan.OnCall(monday9); got != "z" {
		t.Fatalf("override: %q", got)
	}
	if got := plan.OnCall(monday9.Add(time.Hour)); got != "a" {
		t.Fatalf("after the override: %q", got)
	}
}

func TestWhoEachLevelReaches(t *testing.T) {
	team := []Member{
		{Sub: "owner", Role: RoleOwner}, {Sub: "member", Role: RoleSupportMember},
		{Sub: "always", Role: RoleSupportMember}, {Sub: "away", Role: RoleSupportAdmin},
		{Sub: "viewer", Role: RoleViewer},
	}
	plan := Plan{Rotation: []string{"member"}, PeriodDays: 7, StartAt: monday9.Unix()}
	prefs := map[string]Preference{
		"always": {Sub: "always", Wallet: true, When: WhenAlways},
		"away":   {Sub: "away", Wallet: true, When: WhenAlways, Away: []DateRange{{From: "2026-11-16", To: "2026-11-20"}}},
	}
	for level, want := range map[int]string{
		LevelOnCall: "always,member",
		LevelTeam:   "always,member,owner",
		LevelLeads:  "away,owner",
	} {
		if got := subs(Recipients(level, team, plan, prefs, monday9)); got != want {
			t.Errorf("level %d: %q, want %q", level, got, want)
		}
	}
}

func TestPreferencesAreChecked(t *testing.T) {
	good := Preference{Sub: "a", Wallet: true, When: WhenOnCall}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Preference){
		"no channel":  func(p *Preference) { p.Wallet = false },
		"bad email":   func(p *Preference) { p.Email = "not-an-address" },
		"header":      func(p *Preference) { p.Email = "a@b.org, c@d.org" },
		"bad when":    func(p *Preference) { p.When = "sometimes" },
		"bad zone":    func(p *Preference) { p.Timezone = "Mars/Olympus" },
		"empty sched": func(p *Preference) { p.When = WhenSchedule },
		"bad away":    func(p *Preference) { p.Away = []DateRange{{From: "2026-12-02", To: "2026-12-01"}} },
	} {
		p := good
		change(&p)
		if p.Validate() == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

type fakeWallet struct {
	mu       sync.Mutex
	forms    map[string][]string
	messages []string
	fail     map[string]bool
	// broken delivers the form, then answers with an error, like a
	// gateway that times out after the push went.
	broken map[string]bool
	// onForm runs after a form is taken, outside the lock.
	onForm func(sub string)
}

func (f *fakeWallet) Form(_ context.Context, sub, form string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail[sub] {
		return "no-push-target", nil
	}
	if f.forms == nil {
		f.forms = map[string][]string{}
	}
	f.forms[sub] = append(f.forms[sub], form)
	if f.broken[sub] {
		return "", errors.New("POST /api/v1/notify answered 502")
	}
	if hook := f.onForm; hook != nil {
		f.mu.Unlock()
		hook(sub)
		f.mu.Lock()
	}
	return "sent", nil
}

func (f *fakeWallet) Message(_ context.Context, sub, title, _ string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.messages = append(f.messages, sub+":"+title)
	return "sent", nil
}

type harness struct {
	d      *Dispatcher
	wallet *fakeWallet
	mails  []string
	now    time.Time
}

func newHarness(t *testing.T, plan Plan, prefs ...Preference) *harness {
	t.Helper()
	st, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{wallet: &fakeWallet{}, now: monday9}
	if err := st.SetPlan(plan); err != nil {
		t.Fatal(err)
	}
	for _, p := range prefs {
		if _, err := st.SetPreference(p, h.now); err != nil {
			t.Fatal(err)
		}
	}
	h.d = &Dispatcher{
		Store: st, AppID: "app", AppName: func() string { return "Checkout" },
		Team: func(context.Context) ([]Member, error) {
			return []Member{{Sub: "ada", Role: RoleSupportMember}, {Sub: "bo", Role: RoleSupportMember}, {Sub: "lead", Role: RoleOwner}}, nil
		},
		Wallet: h.wallet, Callback: "/api/v1/apps/app/oncall/answer",
		Mail: func(_ context.Context, to, subject, _ string) error {
			h.mails = append(h.mails, to+":"+subject)
			return nil
		},
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return h.now },
	}
	return h
}

func formOf(t *testing.T, raw string) (id, digest string) {
	t.Helper()
	var f struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal([]byte(raw), &f); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(raw))
	return f.ID, hex.EncodeToString(sum[:])
}

func TestAPageEscalatesUntilSomeoneTakesIt(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, Plan{Rotation: []string{"ada"}, PeriodDays: 7, StartAt: monday9.Unix(), AckMinutes: 5},
		Preference{Sub: "ada", Wallet: true, Email: "ada@example.org", When: WhenOnCall})
	h.d.Open(ctx, "inc1", "cmp", "App", "the connection was refused")
	if n := len(h.wallet.forms["ada"]); n != 1 || len(h.wallet.forms["bo"]) != 0 {
		t.Fatalf("level 0 should reach ada only: %v", h.wallet.forms)
	}
	if len(h.mails) != 1 || !strings.HasPrefix(h.mails[0], "ada@example.org:Checkout is down") {
		t.Fatalf("mails: %v", h.mails)
	}
	// A second alert for the same outage does not page again.
	h.d.Open(ctx, "inc1", "cmp", "App", "")
	if n := len(h.wallet.forms["ada"]); n != 1 {
		t.Fatalf("paged twice: %d", n)
	}

	h.now = h.now.Add(4 * time.Minute)
	h.d.Tick(ctx)
	if len(h.wallet.forms["bo"]) != 0 {
		t.Fatal("escalated before its time")
	}
	h.now = h.now.Add(time.Minute)
	h.d.Tick(ctx)
	if len(h.wallet.forms["bo"]) != 1 || len(h.wallet.forms["lead"]) != 1 {
		t.Fatalf("level 1 should reach the whole team: %v", h.wallet.forms)
	}

	// Bo takes it; nothing escalates any more.
	id, digest := formOf(t, h.wallet.forms["bo"][0])
	if err := h.d.Answer(ctx, id, "ada", digest, ActionTake); !errors.Is(err, ErrNoForm) {
		t.Fatalf("someone else's form was answered: %v", err)
	}
	if err := h.d.Answer(ctx, id, "bo", "wrong", ActionTake); !errors.Is(err, ErrNoForm) {
		t.Fatalf("a changed form was answered: %v", err)
	}
	if err := h.d.Answer(ctx, id, "bo", digest, ActionTake); err != nil {
		t.Fatal(err)
	}
	h.now = h.now.Add(time.Hour)
	h.d.Tick(ctx)
	if len(h.wallet.forms["lead"]) != 1 {
		t.Fatal("a taken page escalated")
	}
	page := h.d.Store.Pages(1)[0]
	if page.State != PageTaken || page.TakenBy != "bo" {
		t.Fatalf("page: %+v", page)
	}

	// Recovery closes it and tells those who were paged.
	h.d.Resolve(ctx, "cmp")
	if page := h.d.Store.Pages(1)[0]; page.State != PageResolved {
		t.Fatalf("page: %+v", page)
	}
	if len(h.wallet.messages) != 3 {
		t.Fatalf("recovery notices: %v", h.wallet.messages)
	}
}

func TestDecliningPassesItOnAtOnceAndAnUnreachablePersonIsSkipped(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, Plan{Rotation: []string{"ada"}, PeriodDays: 7, StartAt: monday9.Unix()})
	h.d.Open(ctx, "inc", "cmp", "App", "")
	id, digest := formOf(t, h.wallet.forms["ada"][0])
	if err := h.d.Answer(ctx, id, "ada", digest, ActionDecline); err != nil {
		t.Fatal(err)
	}
	if len(h.wallet.forms["bo"]) != 1 {
		t.Fatalf("declining should reach the team at once: %v", h.wallet.forms)
	}

	// Nobody on call and no wallet for anyone: every level is tried and
	// the page says so rather than waiting.
	h2 := newHarness(t, Plan{})
	h2.wallet.fail = map[string]bool{"ada": true, "bo": true, "lead": true}
	h2.d.Open(ctx, "inc", "cmp", "App", "")
	page := h2.d.Store.Pages(1)[0]
	if page.State != PageExhausted {
		t.Fatalf("page: %+v", page)
	}
	saw := strings.Builder{}
	for _, e := range page.History {
		saw.WriteString(e.What + " ")
	}
	for _, want := range []string{"nobody_reached", "wallet_failed", "exhausted"} {
		if !strings.Contains(saw.String(), want) {
			t.Fatalf("the record lacks %s: %s", want, saw.String())
		}
	}
}

func TestThePlatformTeamIsTheLastLevel(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, Plan{AckMinutes: 5})
	h.d.Platform = func(context.Context) ([]Member, error) {
		return []Member{{Sub: "operator", Role: RoleOwner}, {Sub: "reader", Role: RoleViewer}}, nil
	}
	h.d.Open(ctx, "inc", "cmp", "App", "")
	if len(h.wallet.forms["operator"]) != 0 {
		t.Fatal("the platform team was paged before the app's own team had its turn")
	}
	// With nobody on call the page starts at the team; the leads come next.
	h.now = h.now.Add(5 * time.Minute)
	h.d.Tick(ctx)
	if len(h.wallet.forms["operator"]) != 0 {
		t.Fatal("the platform team was paged before the app's leads had their turn")
	}
	h.now = h.now.Add(5 * time.Minute)
	h.d.Tick(ctx)
	if len(h.wallet.forms["operator"]) != 1 || len(h.wallet.forms["reader"]) != 0 {
		t.Fatalf("the last level should reach the platform's leads: %v", h.wallet.forms)
	}
	id, digest := formOf(t, h.wallet.forms["operator"][0])
	if err := h.d.Answer(ctx, id, "operator", digest, ActionTake); err != nil {
		t.Fatal(err)
	}
	if p := h.d.Store.Pages(1)[0]; p.State != PageTaken || p.TakenBy != "operator" {
		t.Fatalf("page: %+v", p)
	}
}

func TestTheFormStaysInsideTheWalletsVocabulary(t *testing.T) {
	h := newHarness(t, Plan{})
	long := strings.Repeat("x", 500) + "‮\nend"
	raw, err := h.d.buildForm("form1", &Page{Component: long, Detail: long, OpenedAt: monday9.Unix()})
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > 3<<10 {
		t.Fatalf("the form is %d bytes", len(raw))
	}
	if strings.ContainsRune(raw, '‮') || strings.Contains(raw, `\n`) {
		t.Fatal("the form carries a character the wallet refuses")
	}
	var f struct {
		Actions []struct{ ID, Kind string } `json:"actions"`
	}
	if err := json.Unmarshal([]byte(raw), &f); err != nil || len(f.Actions) != 2 || f.Actions[0].Kind != "accept" {
		t.Fatalf("actions: %v %+v", err, f)
	}
}

func TestChoicesSurviveARestartAndCanBeForgotten(t *testing.T) {
	dir := t.TempDir()
	st, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.SetPreference(Preference{Sub: "ada", Wallet: true, Email: "ada@example.org", When: WhenAlways}, monday9); err != nil {
		t.Fatal(err)
	}
	again, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if again.Preference("ada").Email != "ada@example.org" {
		t.Fatal("the choice was lost")
	}
	if err := again.ForgetPreference("ada"); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "oncall.json"))
	if strings.Contains(string(raw), "ada@example.org") {
		t.Fatal("the address survived being forgotten")
	}
	if got := again.Preference("ada"); got.When != WhenOnCall || got.Email != "" {
		t.Fatalf("default: %+v", got)
	}
}

func TestAnUrgentNoticeReachesEverybodyAtOnceAndSaysWhatItIs(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, Plan{Rotation: []string{"ada"}, PeriodDays: 7, StartAt: monday9.Unix(), AckMinutes: 5},
		Preference{Sub: "ada", Wallet: true, Email: "ada@example.org", When: WhenOnCall})
	n := Notice{Key: "fleet:group:g:margin", Title: "One vault from losing keys", Subject: "group g",
		Detail: "2 of 4 answer, 2 needed", Advice: "Do not touch the remaining ones.", Urgent: true}
	h.d.OpenNotice(ctx, n)
	for _, sub := range []string{"ada", "bo", "lead"} {
		if len(h.wallet.forms[sub]) != 1 {
			t.Fatalf("%s got %d forms", sub, len(h.wallet.forms[sub]))
		}
	}
	form := h.wallet.forms["ada"][0]
	if !strings.Contains(form, n.Title) || !strings.Contains(form, n.Advice) || strings.Contains(form, "is down") {
		t.Fatalf("form: %s", form)
	}
	if len(h.mails) != 1 || h.mails[0] != "ada@example.org:One vault from losing keys: group g" {
		t.Fatalf("mails: %v", h.mails)
	}
	if got := h.d.Unresolved("fleet:"); len(got) != 1 || got[0] != n.Key {
		t.Fatalf("unresolved: %v", got)
	}
	h.d.Resolve(ctx, n.Key)
	if len(h.d.Unresolved("fleet:")) != 0 || len(h.wallet.messages) != 3 ||
		!strings.HasSuffix(h.wallet.messages[0], ":Over: "+n.Title) {
		t.Fatalf("messages: %v", h.wallet.messages)
	}
}

func TestAnUrgentNoticeDoesNotEndInSilence(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, Plan{AckMinutes: 5})
	h.d.OpenNotice(ctx, Notice{Key: "fleet:g", Title: "Vault keys cannot be read", Subject: "g", Urgent: true})
	h.d.OpenNotice(ctx, Notice{Key: "fleet:m", Title: "A platform enclave needs attention", Subject: "m"})
	count := func() int { return len(h.wallet.forms["bo"]) }
	pass := func(d time.Duration) {
		for end := h.now.Add(d); h.now.Before(end); {
			h.now = h.now.Add(5 * time.Minute)
			h.d.Tick(ctx)
		}
	}
	pass(30 * time.Minute)
	first := count()
	pass(time.Hour)
	if count() != first+1 {
		t.Fatalf("an hour later %d forms, want %d: the urgent page again and not the other", count(), first+1)
	}
	id, digest := formOf(t, h.wallet.forms["bo"][count()-1])
	if !h.d.FormOpen(id, digest) {
		t.Fatal("an urgent form closed before its cause did")
	}
	if err := h.d.Answer(ctx, id, "bo", digest, ActionTake); err != nil {
		t.Fatal(err)
	}
	taken := count()
	pass(23 * time.Hour)
	if count() != taken || len(h.wallet.messages) != 0 {
		t.Fatalf("a taken page was sent again: %d, %v", count()-taken, h.wallet.messages)
	}
	pass(2 * time.Hour)
	if len(h.wallet.messages) != 1 || h.wallet.messages[0] != "bo:Still there: Vault keys cannot be read" {
		t.Fatalf("reminders: %v", h.wallet.messages)
	}
	h.d.Unwatch(ctx, "fleet:g", "No live key is recorded on it.")
	for _, p := range h.d.Store.Pages(0) {
		if last := p.History[len(p.History)-1]; p.ComponentID == "fleet:g" && (last.What != "unwatched" || last.Detail == "") {
			t.Fatalf("the record does not say how the page ended: %+v", last)
		}
	}
	if last := h.wallet.messages[len(h.wallet.messages)-1]; !strings.HasSuffix(last, ":No longer watched: g") {
		t.Fatalf("message at the end: %s", last)
	}
}

func TestAFullRecordKeepsWhatPeopleDid(t *testing.T) {
	p := &Page{}
	p.log(1, "opened", "", "")
	p.log(2, "declined", "ada", "")
	for i := range 300 {
		p.log(int64(3+i), "repeated", "", "")
	}
	p.log(400, "unwatched", "", "gone")
	if len(p.History) != maxHistory || p.History[0].What != "opened" || p.History[1].What != "declined" ||
		p.History[len(p.History)-1].What != "unwatched" {
		t.Fatalf("kept %d entries: first %+v, second %+v, last %+v", len(p.History), p.History[0], p.History[1], p.History[len(p.History)-1])
	}
}

// A page saved before any form went out comes back from disk without its
// forms. Sending one after a restart must record it, not crash: the crash
// came after the send, so every restart paged the same people again.
func TestAPageReadBackWithNoFormsCanStillSend(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, Plan{Rotation: []string{"ada"}, PeriodDays: 7, StartAt: monday9.Unix(), AckMinutes: 5})
	h.wallet.fail = map[string]bool{"ada": true, "bo": true, "lead": true}
	h.d.Open(ctx, "inc1", "cmp", "App", "the connection was refused")
	if len(h.wallet.forms) != 0 {
		t.Fatalf("nobody has a push target, but forms went: %v", h.wallet.forms)
	}
	// Put it back where production had it: open, waiting on its first level.
	h.d.Store.mu.Lock()
	h.d.Store.st.Pages[0].State, h.d.Store.st.Pages[0].Level = PageOpen, LevelOnCall
	if err := h.d.Store.saveLocked(); err != nil {
		t.Fatal(err)
	}
	h.d.Store.mu.Unlock()

	st, err := OpenStore(filepath.Dir(h.d.Store.path))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.SetPreference(Preference{Sub: "lead", Wallet: true, When: WhenAlways}, h.now); err != nil {
		t.Fatal(err)
	}
	h.d.Store = st
	h.wallet.fail = nil
	h.d.sendLevel(ctx, st.st.Pages[0].ID)
	sent := 0
	for _, f := range h.wallet.forms {
		sent += len(f)
	}
	if n := len(h.wallet.forms["lead"]); n != 1 {
		t.Fatalf("lead should have one form: %d", n)
	}
	// Forms the platform refused stay listed, unconfirmed.
	confirmed := 0
	for _, f := range st.st.Pages[0].Forms {
		if !f.Unconfirmed {
			confirmed++
		}
	}
	if confirmed != sent {
		t.Fatalf("%d forms went, %d recorded as sent", sent, confirmed)
	}
}

// A page that recovers while its next level is being sent waits for the
// send: nobody gets a form after it ended, and everyone who got one is told
// it is over.
func TestAPageResolvedDuringASendTellsEveryoneItReached(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, Plan{Rotation: []string{"ada"}, PeriodDays: 7, StartAt: monday9.Unix(), AckMinutes: 5})
	h.d.Open(ctx, "inc", "cmp", "App", "")
	h.now = h.now.Add(5 * time.Minute)

	var once sync.Once
	done := make(chan struct{})
	h.wallet.onForm = func(string) {
		once.Do(func() {
			go func() { h.d.Resolve(ctx, "cmp"); close(done) }()
			time.Sleep(100 * time.Millisecond) // the recovery arrives mid-send
		})
	}
	h.d.Tick(ctx)
	<-done

	page := h.d.Store.Pages(1)[0]
	if page.State != PageResolved {
		t.Fatalf("page: %+v", page)
	}
	ended := false
	for _, e := range page.History {
		if e.What == "resolved" {
			ended = true
		}
		if ended && e.What == "wallet_sent" {
			t.Fatalf("a form went out after the page ended: %+v", page.History)
		}
	}
	h.wallet.mu.Lock()
	defer h.wallet.mu.Unlock()
	told := map[string]bool{}
	for _, m := range h.wallet.messages {
		told[strings.SplitN(m, ":", 2)[0]] = true
	}
	for sub := range h.wallet.forms {
		if !told[sub] {
			t.Errorf("%s got a form but was not told it is over: %v", sub, h.wallet.messages)
		}
	}
}

func TestAFormThatMayHaveArrivedCanStillBeAnswered(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, Plan{Rotation: []string{"ada"}, PeriodDays: 7, StartAt: monday9.Unix(), AckMinutes: 5},
		Preference{Sub: "ada", Wallet: true, When: WhenOnCall})
	h.wallet.broken = map[string]bool{"ada": true}
	h.d.Open(ctx, "inc1", "cmp", "App", "the connection was refused")
	// Nobody is known to be reached, so it escalates as before.
	if len(h.wallet.forms["ada"]) == 0 || len(h.wallet.forms["bo"]) == 0 {
		t.Fatalf("forms: %v", h.wallet.forms)
	}
	id, digest := formOf(t, h.wallet.forms["ada"][0])
	if !h.d.FormOpen(id, digest) {
		t.Fatal("a form whose send answered an error is not confirmed to the wallet that got it")
	}
	if err := h.d.Answer(ctx, id, "ada", digest, ActionTake); err != nil {
		t.Fatal(err)
	}
}

func TestAFormWithNoPushTargetStaysAnswerableButUnconfirmed(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, Plan{Rotation: []string{"ada"}, PeriodDays: 7, StartAt: monday9.Unix(), AckMinutes: 5},
		Preference{Sub: "ada", Wallet: true, When: WhenOnCall})
	h.wallet.fail = map[string]bool{"ada": true}
	h.d.Open(ctx, "inc1", "cmp", "App", "the connection was refused")
	found := false
	for _, p := range h.d.Store.st.Pages {
		for _, f := range p.Forms {
			if f.Sub == "ada" {
				found = true
				if !f.Unconfirmed {
					t.Fatalf("a send with no push target counts as reaching ada: %+v", f)
				}
			}
		}
	}
	if !found {
		t.Fatal("the platform lists the form in ada's inbox, but the monitor forgot it")
	}
}

func TestALongAdviceStillFitsTheWalletsTextBlock(t *testing.T) {
	h := newHarness(t, Plan{})
	p := &Page{Component: "c", Advice: strings.Repeat("a\x01", 500), OpenedAt: monday9.Unix()}
	raw, err := h.d.buildForm("id", p)
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Blocks []struct {
			Text string `json:"text"`
		} `json:"blocks"`
	}
	if err := json.Unmarshal([]byte(raw), &f); err != nil {
		t.Fatal(err)
	}
	text := f.Blocks[0].Text
	if n := len([]rune(text)); n > formTextMax {
		t.Fatalf("text block is %d characters", n)
	}
	if strings.ContainsRune(text, 0x01) || !strings.HasSuffix(text, "Declining passes it on.") {
		t.Fatalf("text block: %q", text)
	}
}

func TestAnOutageNobodyTookIsSentAgainEveryHour(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, Plan{AckMinutes: 5})
	h.d.Open(ctx, "inc1", "cmp", "App", "the app answered 503 in an attested session")
	count := func() int { return len(h.wallet.forms["lead"]) }
	pass := func(d time.Duration) {
		for end := h.now.Add(d); h.now.Before(end); {
			h.now = h.now.Add(5 * time.Minute)
			h.d.Tick(ctx)
		}
	}
	pass(30 * time.Minute)
	first := count()
	if first == 0 {
		t.Fatal("the outage reached nobody")
	}
	pass(time.Hour)
	if count() <= first {
		t.Fatalf("an hour after nobody took it, the outage was not sent again: %d forms", count())
	}
	id, digest := formOf(t, h.wallet.forms["lead"][count()-1])
	if !h.d.FormOpen(id, digest) {
		t.Fatal("the outage's form closed while the app is still down")
	}
	h.d.Resolve(ctx, "cmp")
	after := count()
	pass(3 * time.Hour)
	if count() != after {
		t.Fatal("a resolved outage was sent again")
	}
}

func TestAFailedAttestationSaysItMayNotBeTheApp(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, Plan{Rotation: []string{"ada"}, PeriodDays: 7, StartAt: monday9.Unix(), AckMinutes: 5},
		Preference{Sub: "ada", Wallet: true, When: WhenOnCall})
	h.d.OpenOutage(ctx, "inc1", "cmp", "App",
		"the app's attestation did not verify: expected OID 1.3.6.1.4.1.65230.4.2 (Workload Code Digest) not found in certificate", "attestation")
	if len(h.wallet.forms["ada"]) == 0 {
		t.Fatal("nobody was paged")
	}
	form := h.wallet.forms["ada"][0]
	if !strings.Contains(form, "its attestation failed") || !strings.Contains(form, "tell Security") {
		t.Fatalf("the form does not set a failed attestation apart: %s", form)
	}
	if !identityFailure("connect", "TLS connect: RA-TLS: certificate chain does not reach a trusted root") {
		t.Fatal("a certificate that does not chain is not set apart")
	}
	if identityFailure("connect", "dial tcp: connection refused") || identityFailure("status", "") {
		t.Fatal("an ordinary outage is set apart")
	}
}
