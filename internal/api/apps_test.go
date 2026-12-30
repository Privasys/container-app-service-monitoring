// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package api

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Privasys/container-app-service-monitoring/internal/auth"
	"github.com/Privasys/container-app-service-monitoring/internal/checkpoint"
	"github.com/Privasys/container-app-service-monitoring/internal/core"
	"github.com/Privasys/container-app-service-monitoring/internal/journey"
	"github.com/Privasys/container-app-service-monitoring/internal/keys"
	"github.com/Privasys/container-app-service-monitoring/internal/model"
	"github.com/Privasys/container-app-service-monitoring/internal/oncall"
	"github.com/Privasys/container-app-service-monitoring/internal/probe"
	"github.com/Privasys/container-app-service-monitoring/internal/secrets"
	"github.com/Privasys/container-app-service-monitoring/internal/store"
	"github.com/Privasys/container-app-service-monitoring/internal/tenancy"
	"github.com/Privasys/container-app-service-monitoring/internal/tickets"
)

const (
	appA = "0f2c1d9e-3b4a-4c5d-8e6f-7a8b9c0d1e2f"
	appB = "11111111-2222-4333-8444-555555555555"
	keyA = "0f2c1d9e3b4a4c5d8e6f7a8b9c0d1e2f"
	keyB = "11111111222243338444555555555555"
)

func newAppServer(t *testing.T) (*httptest.Server, *tenancy.Host, *int) {
	t.Helper()
	srv, host, changed, _ := buildAppServer(t)
	return srv, host, changed
}

func newOnCallServer(t *testing.T) (*httptest.Server, *tenancy.Host, *Server) {
	t.Helper()
	srv, host, _, s := buildAppServer(t)
	return srv, host, s
}

func buildAppServer(t *testing.T) (*httptest.Server, *tenancy.Host, *int, *Server) {
	t.Helper()
	dir := t.TempDir()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	material, err := keys.Load(filepath.Join(dir, "keys"))
	if err != nil {
		t.Fatal(err)
	}
	vault, err := secrets.Open(filepath.Join(dir, "secrets"), material.Master)
	if err != nil {
		t.Fatal(err)
	}
	ck, source, err := material.CommitmentKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	records, err := store.OpenShared(filepath.Join(dir, "records"), nil)
	if err != nil {
		t.Fatal(err)
	}
	st, err := records.Open(store.LedgerSpace(), "", ck)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Migrate(); err != nil {
		t.Fatal(err)
	}
	mon := core.New(st, material, vault, journey.NewAllowlist(), core.Options{
		Name: "test", Vantage: "test", CommitmentSource: source,
	})
	if _, err := mon.Configure(auth.System("privasys-platform"), core.ConfigureRequest{Tenant: "privasys-platform"}, ""); err != nil {
		t.Fatal(err)
	}
	roles, err := auth.NewDefaultModel()
	if err != nil {
		t.Fatal(err)
	}
	appRoles, err := auth.NewAppModel()
	if err != nil {
		t.Fatal(err)
	}
	host := tenancy.New(tenancy.Options{
		Dir: filepath.Join(dir, "tenants"), Ledger: st, Rounds: core.NewRounds(st, nil, nil), Material: material,
		Base: core.Options{Name: "test", Vantage: "test"},
	}, log)
	ctx, cancel := context.WithCancel(context.Background())
	if err := host.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); host.Close(time.Time{}); records.Close(time.Time{}) })

	s := NewServer(log, mon, auth.DevVerifier{}, roles, probe.New(mon, log))
	s.Tenants, s.AppRoles = host, appRoles
	appRoles.AccountOf = func(tenant string) string {
		if a, ok := host.AccountOf(tenant); ok {
			return a.ID
		}
		return ""
	}
	changed := 0
	s.TenantsChanged = func() { changed++ }
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	return srv, host, &changed, s
}

func call(t *testing.T, srv *httptest.Server, method, path, token string) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest(method, srv.URL+path, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var body map[string]any
	_ = json.NewDecoder(res.Body).Decode(&body)
	return res.StatusCode, body
}

func token(sub string, roles ...string) string {
	t := "dev:" + sub + ":" + sub + ":"
	for i, r := range roles {
		if i > 0 {
			t += ","
		}
		t += r
	}
	return t
}

func TestAppRoutesServeEachAppItsOwnMonitor(t *testing.T) {
	srv, host, changed := newAppServer(t)
	ownerA := token("ada", "privasys-platform:app:"+keyA+":owner")
	memberA := token("bo", "privasys-platform:app:"+keyA+":support-member")
	ownerB := token("cy", "privasys-platform:app:"+keyB+":owner")
	admin := token("privasys", auth.OIDCPlatformAdmin)

	// Before monitoring is enabled the app's own team is told so; a
	// stranger is refused before learning anything about the app.
	if code, _ := call(t, srv, "GET", "/api/v1/apps/"+appA+"/services", ownerA); code != http.StatusNotFound {
		t.Fatalf("an app without a monitor answered %d", code)
	}
	if code, _ := call(t, srv, "GET", "/api/v1/apps/"+appA+"/services", ownerB); code != http.StatusUnauthorized {
		t.Fatalf("another app's owner got %d on app A", code)
	}
	if code, _ := call(t, srv, "GET", "/api/v1/apps/not-an-app/services", admin); code != http.StatusBadRequest {
		t.Fatalf("a malformed app id answered %d", code)
	}

	// A support member may not turn monitoring on; the owner may.
	if code, _ := call(t, srv, "POST", "/api/v1/apps/"+appA+"/enable", memberA); code != http.StatusForbidden {
		t.Fatalf("a member enabled monitoring: %d", code)
	}
	code, body := call(t, srv, "POST", "/api/v1/apps/"+appA+"/enable", ownerA)
	if code != http.StatusOK || body["created"] != true || body["app"] != appA {
		t.Fatalf("enable: %d %v", code, body)
	}
	if code, body := call(t, srv, "POST", "/api/v1/apps/"+appA+"/enable", ownerA); code != http.StatusOK || body["created"] != false {
		t.Fatalf("enabling twice: %d %v", code, body)
	}
	if *changed != 1 {
		t.Fatalf("the attested summary should be republished once, was %d times", *changed)
	}
	if _, body := call(t, srv, "POST", "/api/v1/apps/"+appB+"/enable", ownerB); body["created"] != true {
		t.Fatalf("enable B: %v", body)
	}

	// What app A's team adds is visible to app A only.
	a, err := host.Get(appA)
	if err != nil {
		t.Fatal(err)
	}
	p := auth.System(a.ID)
	p.Grant(auth.PermModel)
	if _, _, err := a.Mon.UpsertService(p, model.Service{Name: "Checkout", Timezone: "UTC"}, "Add the service"); err != nil {
		t.Fatal(err)
	}
	count := func(path, tok string) int {
		code, body := call(t, srv, "GET", path, tok)
		if code != http.StatusOK {
			t.Fatalf("%s: %d %v", path, code, body)
		}
		list, _ := body["services"].([]any)
		return len(list)
	}
	if n := count("/api/v1/apps/"+appA+"/services", memberA); n != 1 {
		t.Fatalf("app A's member sees %d services", n)
	}
	if n := count("/api/v1/apps/"+appB+"/services", ownerB); n != 0 {
		t.Fatalf("app B sees app A's services: %d", n)
	}
	if n := count("/api/v1/apps/"+appB+"/services", admin); n != 0 {
		t.Fatalf("the platform admin reading app B sees %d services", n)
	}

	// The caller is resolved per app.
	if code, body := call(t, srv, "GET", "/api/v1/apps/"+appA+"/me", memberA); code != http.StatusOK || body["acting"] != auth.RoleAppMember {
		t.Fatalf("me: %d %v", code, body)
	}

	// Only a platform admin lists the apps or removes one.
	if code, _ := call(t, srv, "GET", "/api/v1/apps", ownerA); code != http.StatusUnauthorized {
		t.Fatalf("an app owner listed every app: %d", code)
	}
	if code, body := call(t, srv, "GET", "/api/v1/apps", admin); code != http.StatusOK || len(body["apps"].([]any)) != 2 {
		t.Fatalf("list: %d %v", code, body)
	}
	if code, _ := call(t, srv, "DELETE", "/api/v1/apps/"+appA, ownerA); code != http.StatusForbidden {
		t.Fatalf("an app owner erased the app's history: %d", code)
	}
	if code, _ := call(t, srv, "DELETE", "/api/v1/apps/"+appA, admin); code != http.StatusNoContent {
		t.Fatalf("remove: %d", code)
	}
	if code, _ := call(t, srv, "GET", "/api/v1/apps/"+appA+"/services", ownerA); code != http.StatusNotFound {
		t.Fatalf("a removed app still answers: %d", code)
	}

	// The instance's own routes are unchanged, and app roles do not
	// reach them.
	if code, _ := call(t, srv, "GET", "/api/v1/services", ownerB); code != http.StatusUnauthorized {
		t.Fatalf("an app owner reached the instance's own record: %d", code)
	}
}

func TestAnAppsPublicPageAnswersOnlyOnceItsTeamMakesItPublic(t *testing.T) {
	srv, host, _ := newAppServer(t)
	a, err := host.Ensure(appA)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.EnsureStatus(tenancy.App{ID: appA, Name: "checkout", Hostname: "checkout.apps.example"}); err != nil {
		t.Fatal(err)
	}
	get := func(path string) int {
		res, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	paths := []string{
		"/apps/" + appA + "/",
		"/apps/" + appA + "/status.js",
		"/api/v1/public/apps/" + appA + "/status",
		"/api/v1/public/apps/" + appA + "/checkpoints",
		"/api/v2/apps/" + appA + "/summary.json",
	}
	// Private by default: indistinguishable from an app with no monitor.
	for _, p := range paths {
		if code := get(p); code != http.StatusNotFound {
			t.Fatalf("%s answered %d while the app's status is private", p, code)
		}
	}
	if code := get("/api/v1/public/apps/" + appB + "/status"); code != http.StatusNotFound {
		t.Fatalf("an app with no monitor answered %d", code)
	}

	// The team makes it public.
	p := auth.System(a.ID)
	p.Grant(auth.PermModel)
	svc, _ := a.Mon.Service(tenancy.StatusServiceID)
	svc.Visibility = model.VisibilityPublic
	if _, _, err := a.Mon.UpsertService(p, *svc, "Publish the status page"); err != nil {
		t.Fatal(err)
	}
	for _, p := range paths {
		if code := get(p); code != http.StatusOK {
			t.Fatalf("%s answered %d once public", p, code)
		}
	}
	code, body := call(t, srv, "GET", "/api/v1/public/apps/"+appA+"/status", "")
	if code != http.StatusOK || body["service"] == nil {
		t.Fatalf("status: %d %v", code, body)
	}
	if res, _ := http.Get(srv.URL + "/apps/" + appA); res != nil && res.Request.URL.Path != "/apps/"+appA+"/" {
		t.Fatalf("the page without a trailing slash did not move to it: %s", res.Request.URL.Path)
	}
}

func TestTheTokenRidesXAppAuthOverASealedSession(t *testing.T) {
	srv, host, _ := newAppServer(t)
	if _, err := host.Ensure(appA); err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest("GET", srv.URL+"/api/v1/apps/"+appA+"/me", nil)
	// What the runtime hands the app inside a sealed session.
	req.Header.Set("Authorization", "PrivasysSession 0123456789abcdef")
	req.Header.Set("X-App-Auth", token("ada", "privasys-platform:app:"+keyA+":owner"))
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("a sealed-session call with X-App-Auth answered %d", res.StatusCode)
	}
}

func TestTheTokenRidesAuthorizationOverASealedSession(t *testing.T) {
	srv, host, _ := newAppServer(t)
	if _, err := host.Ensure(appA); err != nil {
		t.Fatal(err)
	}
	get := func(auth string) int {
		req, _ := http.NewRequest("GET", srv.URL+"/api/v1/apps/"+appA+"/me", nil)
		req.Header.Set("Authorization", auth)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	// Version 2 seals the caller's headers, and the runtime hands the app
	// the caller's own Authorization.
	if code := get("Bearer " + token("ada", "privasys-platform:app:"+keyA+":owner")); code != http.StatusOK {
		t.Fatalf("a sealed-session call with Authorization answered %d", code)
	}
	// Version 1 replaces the caller's Authorization with the session's, so a
	// downgraded call reaches the app with no token and is refused.
	if code := get("PrivasysSession 0123456789abcdef"); code != http.StatusUnauthorized {
		t.Fatalf("a call with only the session's Authorization answered %d", code)
	}
}

// The accounts the directory tests use: the monitor's own, and a customer.
const (
	homeApp    = "99999999-8888-4777-8666-555555555555"
	ourAccount = "aaaaaaaa-0000-4000-8000-000000000001"
	customer   = "bbbbbbbb-0000-4000-8000-000000000002"
)

// directoryServer hosts two apps: A, ours and listed, and B, a customer's
// and not listed. Both publish their status page.
func directoryServer(t *testing.T, listB bool) (*httptest.Server, *tenancy.Host) {
	t.Helper()
	srv, host, _, s := buildAppServer(t)
	s.HomeApp = homeApp
	s.OnCallAccounts = oncall.NewAccounts(t.TempDir())
	s.SupportAccounts = tickets.NewAccounts(t.TempDir())
	for _, id := range []string{appA, appB} {
		tn, err := host.Ensure(id)
		if err != nil {
			t.Fatal(err)
		}
		tn.Tickets.Account = func() *tickets.Defaults {
			a, ok := host.AccountOf(id)
			if !ok {
				return nil
			}
			d, _ := s.SupportAccounts.Get(a.ID)
			return d
		}
		host.Sync(directoryApps(listB), true)
		p := auth.System(tn.ID)
		p.Grant(auth.PermModel)
		svc, _ := tn.Mon.Service(tenancy.StatusServiceID)
		svc.Visibility = model.VisibilityPublic
		if _, _, err := tn.Mon.UpsertService(p, *svc, "Publish"); err != nil {
			t.Fatal(err)
		}
	}
	return srv, host
}

func directoryApps(listB bool) []tenancy.App {
	return []tenancy.App{
		{ID: homeApp, Name: "platform-monitoring", Hostname: "platform-monitoring.apps.example",
			AccountID: ourAccount, AccountSlug: "privasys", AccountName: "Privasys"},
		{ID: appA, Name: "checkout", DisplayName: "Checkout", Hostname: "checkout.apps.example",
			AccountID: ourAccount, AccountSlug: "privasys", AccountName: "Privasys", Listed: true},
		{ID: appB, Name: "ledger", DisplayName: "Ledger", Hostname: "ledger.apps.example",
			AccountID: customer, AccountSlug: "acme", AccountName: "Acme", Listed: listB},
	}
}

func listed(t *testing.T, srv *httptest.Server, path string) (int, []string) {
	t.Helper()
	code, body := call(t, srv, "GET", path, "")
	pages := []string{}
	apps, _ := body["apps"].([]any)
	for _, a := range apps {
		pages = append(pages, a.(map[string]any)["page"].(string))
	}
	return code, pages
}

func TestTheHomePageListsOnlyItsOwnAccountsListedApps(t *testing.T) {
	srv, _ := directoryServer(t, true)
	// The customer listed B, but in their own directory, not ours.
	if _, pages := listed(t, srv, "/api/v1/public/apps"); len(pages) != 1 || pages[0] != "/@/privasys/checkout/" {
		t.Fatalf("home directory: %v", pages)
	}
	if _, pages := listed(t, srv, "/api/v1/public/accounts/@acme/apps"); len(pages) != 1 || pages[0] != "/@/acme/ledger/" {
		t.Fatalf("acme directory: %v", pages)
	}
	if code, _ := listed(t, srv, "/api/v1/public/accounts/@nobody/apps"); code != http.StatusNotFound {
		t.Fatalf("an unknown account answered %d", code)
	}
}

func TestAnUnlistedAppIsInNoDirectoryButKeepsItsPage(t *testing.T) {
	srv, _ := directoryServer(t, false)
	if _, pages := listed(t, srv, "/api/v1/public/accounts/@acme/apps"); len(pages) != 0 {
		t.Fatalf("an unlisted app was listed: %v", pages)
	}
	for _, path := range []string{"/@/acme/ledger/", "/@acme/ledger/", "/api/v1/public/apps/ledger/status"} {
		if res, err := http.Get(srv.URL + path); err != nil || res.StatusCode != http.StatusOK {
			t.Fatalf("%s: %v %v", path, res.StatusCode, err)
		}
	}
	// An app answers only under its own account's address.
	for _, path := range []string{"/@/privasys/ledger/", "/@privasys/ledger/"} {
		if res, _ := http.Get(srv.URL + path); res.StatusCode != http.StatusNotFound {
			t.Fatalf("%s: another account's address answered %d", path, res.StatusCode)
		}
	}
}

func TestAnAppsOldAddressTakesTheReaderToItsAccountsPage(t *testing.T) {
	srv, _ := directoryServer(t, false)
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for path, want := range map[string]string{
		"/apps/ledger/":       "/@/acme/ledger/",
		"/apps/" + appB + "/": "/@/acme/ledger/",
		"/@/acme":             "/@/acme/",
		"/@/acme/ledger":      "/@/acme/ledger/",
		"/@acme":              "/@acme/",
		"/@acme/ledger":       "/@acme/ledger/",
	} {
		res, err := client.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusMovedPermanently || res.Header.Get("Location") != want {
			t.Fatalf("%s: %d to %q", path, res.StatusCode, res.Header.Get("Location"))
		}
	}
	// A first segment without the @ is never an account.
	if res, _ := client.Get(srv.URL + "/acme/"); res.StatusCode != http.StatusNotFound {
		t.Fatalf("/acme/ answered %d", res.StatusCode)
	}
	// The account's pages answer at /@/<account>/, the address the runtime
	// serves in the clear, and at the older /@<account>/.
	for _, path := range []string{"/@/acme/", "/@acme/"} {
		if res, _ := client.Get(srv.URL + path); res.StatusCode != http.StatusOK {
			t.Fatalf("%s answered %d", path, res.StatusCode)
		}
	}
	if res, _ := client.Get(srv.URL + "/@/@acme/"); res.StatusCode != http.StatusNotFound {
		t.Fatalf("/@/@acme/ answered %d", res.StatusCode)
	}
}

func TestAnAppsPublicPageAnswersAtItsPlatformName(t *testing.T) {
	srv, host, _ := newAppServer(t)
	a, err := host.Ensure(appA)
	if err != nil {
		t.Fatal(err)
	}
	// An account with no short name keeps its apps at their own address.
	host.Sync([]tenancy.App{{ID: appA, Name: "checkout", Hostname: "checkout.apps.example"}}, true)
	p := auth.System(a.ID)
	p.Grant(auth.PermModel)
	svc, _ := a.Mon.Service(tenancy.StatusServiceID)
	svc.Visibility = model.VisibilityPublic
	if _, _, err := a.Mon.UpsertService(p, *svc, "Publish"); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/apps/checkout/", "/apps/checkout/status.js", "/api/v1/public/apps/checkout/status", "/api/v2/apps/checkout/summary.json"} {
		res, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusOK {
			t.Fatalf("%s answered %d", path, res.StatusCode)
		}
	}
}

func TestAnyoneSignedInMayAskForTheListingToBeReadAgain(t *testing.T) {
	srv, _, _ := newAppServer(t)
	path := "/api/v1/apps/" + appA + "/refresh-listing"
	if code, _ := call(t, srv, "POST", path, ""); code != http.StatusUnauthorized {
		t.Fatalf("without a token: %d", code)
	}
	if code, _ := call(t, srv, "POST", path, token("stranger")); code != http.StatusAccepted {
		t.Fatalf("a signed-in stranger: %d", code)
	}
}

func TestAnAccountRoleCountsForEveryAppOfThatAccountOnly(t *testing.T) {
	srv, _ := directoryServer(t, false)
	ourKey := strings.ReplaceAll(ourAccount, "-", "")
	customerKey := strings.ReplaceAll(customer, "-", "")
	settings := "/api/v1/apps/" + appA + "/support/settings"
	// An admin of the account that holds app A manages its support.
	if code, body := call(t, srv, "GET", settings, token("ada", "privasys-platform:account:"+ourKey+":admin")); code != http.StatusOK || body["can_manage"] != true {
		t.Fatalf("account admin: %d %v", code, body)
	}
	// A member of that account sees it but does not manage it.
	if code, body := call(t, srv, "GET", settings, token("bob", "privasys-platform:account:"+ourKey+":member")); code != http.StatusOK || body["can_manage"] == true {
		t.Fatalf("account member: %d %v", code, body)
	}
	// An admin of another account gets nothing on app A.
	if code, _ := call(t, srv, "GET", settings, token("eve", "privasys-platform:account:"+customerKey+":admin")); code == http.StatusOK {
		t.Fatalf("another account's admin was let in")
	}
}

func TestAnAccountsRotaIsItsAdminsToChange(t *testing.T) {
	srv, _ := directoryServer(t, false)
	base := "/api/v1/accounts/" + ourAccount + "/oncall"
	ourKey := strings.ReplaceAll(ourAccount, "-", "")
	admin := token("ada", "privasys-platform:account:"+ourKey+":admin")
	member := token("bob", "privasys-platform:account:"+ourKey+":member")
	stranger := token("eve", "privasys-platform:account:"+strings.ReplaceAll(customer, "-", "")+":admin")

	if code, _ := send(t, srv, "POST", base+"/plan", admin, map[string]any{"rotation": []string{"ada", "bob"}, "period_days": 7}); code != http.StatusOK {
		t.Fatalf("admin set plan: %d", code)
	}
	code, body := call(t, srv, "GET", base, member)
	if code != http.StatusOK || body["can_manage"] == true {
		t.Fatalf("member overview: %d %v", code, body)
	}
	if code, _ := send(t, srv, "POST", base+"/plan", member, map[string]any{"rotation": []string{"bob"}, "period_days": 1}); code != http.StatusForbidden {
		t.Fatalf("member changed the plan: %d", code)
	}
	if code, _ := send(t, srv, "POST", base+"/me", member, map[string]any{"wallet": true, "when": "always"}); code != http.StatusOK {
		t.Fatalf("member set their channels: %d", code)
	}
	if code, _ := call(t, srv, "GET", base, stranger); code != http.StatusNotFound {
		t.Fatalf("another account's admin: %d", code)
	}
}

func TestAnAccountsSupportSettingsCoverItsApps(t *testing.T) {
	srv, _ := directoryServer(t, false)
	path := "/api/v1/accounts/" + ourAccount + "/support/settings"
	ourKey := strings.ReplaceAll(ourAccount, "-", "")
	admin := token("ada", "privasys-platform:account:"+ourKey+":admin")
	member := token("bob", "privasys-platform:account:"+ourKey+":member")
	stranger := token("eve", "privasys-platform:account:"+strings.ReplaceAll(customer, "-", "")+":admin")

	if code, _ := call(t, srv, "GET", "/api/v1/public/apps/"+appA+"/support", ""); code != http.StatusNotFound {
		t.Fatalf("a closed desk is public: %d", code)
	}
	cfg := tickets.DefaultSettings()
	cfg.Intake = tickets.IntakePublic
	if code, _ := send(t, srv, "POST", path, member, cfg); code != http.StatusForbidden {
		t.Fatalf("a member changed the account's settings: %d", code)
	}
	if code, _ := send(t, srv, "POST", path, admin, cfg); code != http.StatusOK {
		t.Fatalf("admin set the account's settings: %d", code)
	}
	if code, body := call(t, srv, "GET", path, member); code != http.StatusOK || body["set"] != true || body["can_manage"] == true {
		t.Fatalf("member read: %d %v", code, body)
	}
	if code, _ := call(t, srv, "GET", path, stranger); code != http.StatusNotFound {
		t.Fatalf("another account's admin: %d", code)
	}
	if code, _ := call(t, srv, "GET", "/api/v1/public/apps/"+appA+"/support", ""); code != http.StatusOK {
		t.Fatalf("the app did not take the account's public desk: %d", code)
	}
}

// The status page confirms its signing key with the control plane that
// hosts its hostname, so its policy lets it reach that one control plane;
// under any other host, and on every other page, it reaches nothing but its
// own origin.
func TestTheStatusPageMayReachOnlyItsOwnControlPlane(t *testing.T) {
	srv, _, _ := newAppServer(t)
	get := func(path, host string) *http.Response {
		req, err := http.NewRequest("GET", srv.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = host
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { resp.Body.Close() })
		return resp
	}
	connect := func(path, host string) string {
		policy := get(path, host).Header.Get("Content-Security-Policy")
		for _, part := range strings.Split(policy, ";") {
			if p := strings.TrimSpace(part); strings.HasPrefix(p, "connect-src ") {
				return p
			}
		}
		t.Fatalf("%s at %s has no connect-src: %q", path, host, policy)
		return ""
	}
	for host, want := range map[string]string{
		"platform-monitoring.apps.privasys.org":           "connect-src 'self' https://api.developer.privasys.org",
		"Platform-Monitoring.apps.privasys.org:443":       "connect-src 'self' https://api.developer.privasys.org",
		"platform-monitoring.apps.test.privasys.org":      "connect-src 'self' https://api.developer.test.privasys.org",
		"platform-monitoring.apps-test.privasys.org":      "connect-src 'self' https://api.developer.test.privasys.org",
		"status.privasys.org":                             "connect-src 'self'",
		"apps.privasys.org":                               "connect-src 'self'",
		"a.b.apps.privasys.org":                           "connect-src 'self'",
		"platform-monitoring.apps.privasys.org.evil.test": "connect-src 'self'",
	} {
		if got := connect("/status", host); got != want {
			t.Errorf("the status page at %s: %q, want %q", host, got, want)
		}
	}
	if got := connect("/explorer", "platform-monitoring.apps.privasys.org"); got != "connect-src 'self'" {
		t.Errorf("the explorer reaches beyond its own origin: %q", got)
	}

	// The page's own meta tag carries the same policy as the header, for
	// each host, so the page is right where a proxy drops the header.
	for _, host := range []string{"platform-monitoring.apps.privasys.org", "platform-monitoring.apps.test.privasys.org", "status.privasys.org"} {
		resp := get("/status", host)
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		tag := `<meta http-equiv="Content-Security-Policy" content="` + resp.Header.Get("Content-Security-Policy") + `">`
		if strings.Count(string(body), "Content-Security-Policy") != 1 || !strings.Contains(string(body), tag) {
			t.Errorf("the page's meta policy at %s is not its header's %q", host, tag)
		}
	}

	// The well-known document names the app hostname only when the request
	// came to one.
	hostOf := func(host string) any {
		var body map[string]any
		if err := json.NewDecoder(get("/.well-known/privasys-monitor.json", host).Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		return body["app_hostname"]
	}
	if got := hostOf("platform-monitoring.apps.privasys.org:443"); got != "platform-monitoring.apps.privasys.org" {
		t.Errorf("the app hostname is %v", got)
	}
	if got := hostOf("status.privasys.org"); got != nil {
		t.Errorf("a custom domain is named as the app hostname: %v", got)
	}
}

// The continuity between the instance's checkpoints is public, like the
// checkpoints: a reader holding an earlier one checks the history reclaimed
// behind it with no account.
func TestTheInstancesContinuityIsPublic(t *testing.T) {
	srv, _, _, s := buildAppServer(t)
	first, err := s.mon.IssueCheckpoint("test")
	if err != nil {
		t.Fatal(err)
	}
	p := auth.System("privasys-platform")
	p.Grant(auth.PermModel)
	if _, _, err := s.mon.UpsertService(p, model.Service{Name: "Example", Timezone: "UTC"}, "a change between the two"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.mon.IssueCheckpoint("test"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.Get(srv.URL + "/api/v1/public/proofs/continuity?from=" + strconv.FormatUint(first.Checkpoint.Version, 10))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var proof model.Continuity
	if err := json.NewDecoder(resp.Body).Decode(&proof); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("the public continuity proof: %d %v", resp.StatusCode, err)
	}
	if len(proof.Checkpoints) < 2 || proof.Checkpoints[0].Checkpoint.Version != first.Checkpoint.Version {
		t.Fatalf("the proof does not start at the checkpoint asked for: %+v", proof)
	}
	if _, err := checkpoint.VerifyContinuity(s.mon.PublicKey(), &proof); err != nil {
		t.Fatalf("the public proof does not verify: %v", err)
	}
	resp2, err := http.Get(srv.URL + "/api/v1/public/proofs/continuity?from=999999")
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusBadRequest && resp2.StatusCode != http.StatusNotFound {
		t.Fatalf("a checkpoint the monitor never issued: %d", resp2.StatusCode)
	}
}

// Anyone may ask for the public continuity proof, so one answer is bounded,
// and a range backwards is refused.
func TestAPublicContinuityProofIsBounded(t *testing.T) {
	srv, _, _, s := buildAppServer(t)
	first, err := s.mon.IssueCheckpoint("test")
	if err != nil {
		t.Fatal(err)
	}
	v := first.Checkpoint.Version
	for _, q := range []string{
		"from=" + strconv.FormatUint(v, 10) + "&to=" + strconv.FormatUint(v+maxPublicContinuity+1, 10),
		"from=" + strconv.FormatUint(v+1, 10) + "&to=" + strconv.FormatUint(v, 10),
	} {
		resp, err := http.Get(srv.URL + "/api/v1/public/proofs/continuity?" + q)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", q, resp.StatusCode)
		}
	}
}
