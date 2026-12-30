// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

// Command monitor watches a customer's service from inside a
// confidential VM.
//
// The order of boot matters and is worth reading once. The sealed
// volume is opened first, because the signing key and the credentials
// live there and nothing can be attested without them. The record is
// opened next, and the configuration a previous boot wrote is restored
// from it, which is what lets the process lift the platform's configure
// gate for itself instead of waiting for somebody to re-type a
// configuration that was never lost. Then the boot is written down,
// including the gap since the last one: a monitor that was not running
// did not see a service that was up, and the coverage figure in every
// report depends on that being recorded rather than assumed.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	// The zone database is compiled in. Agreed service time is expressed
	// in the customer's own timezone, and a monitor that cannot resolve
	// "Europe/Paris" cannot compute the denominator of the availability
	// formula.
	_ "time/tzdata"

	"github.com/Privasys/container-app-service-monitoring/internal/anchor"
	"github.com/Privasys/container-app-service-monitoring/internal/api"
	"github.com/Privasys/container-app-service-monitoring/internal/auth"
	"github.com/Privasys/container-app-service-monitoring/internal/clock"
	"github.com/Privasys/container-app-service-monitoring/internal/clock/timesource"
	"github.com/Privasys/container-app-service-monitoring/internal/config"
	"github.com/Privasys/container-app-service-monitoring/internal/convert"
	"github.com/Privasys/container-app-service-monitoring/internal/core"
	"github.com/Privasys/container-app-service-monitoring/internal/fdcount"
	"github.com/Privasys/container-app-service-monitoring/internal/fleet"
	"github.com/Privasys/container-app-service-monitoring/internal/journey"
	"github.com/Privasys/container-app-service-monitoring/internal/keys"
	"github.com/Privasys/container-app-service-monitoring/internal/mail"
	"github.com/Privasys/container-app-service-monitoring/internal/model"
	"github.com/Privasys/container-app-service-monitoring/internal/oncall"
	"github.com/Privasys/container-app-service-monitoring/internal/pack"
	"github.com/Privasys/container-app-service-monitoring/internal/platform"
	"github.com/Privasys/container-app-service-monitoring/internal/probe"
	"github.com/Privasys/container-app-service-monitoring/internal/secrets"
	"github.com/Privasys/container-app-service-monitoring/internal/store"
	"github.com/Privasys/container-app-service-monitoring/internal/tenancy"
	"github.com/Privasys/container-app-service-monitoring/internal/tickets"
	"github.com/Privasys/container-app-service-monitoring/internal/webhook"
)

// version is stamped at build time.
var version = "dev"

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if err := run(log); err != nil {
		log.Error("the monitor stopped", "error", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	log.Info("starting", "version", version, "name", cfg.Name, "vantage", cfg.Vantage,
		"data_dir", cfg.DataDir, "port", cfg.Port, "on_platform", cfg.OnPlatform())

	material, err := keys.Load(filepath.Join(cfg.DataDir, "keys"))
	if err != nil {
		return err
	}
	vault, err := secrets.Open(filepath.Join(cfg.DataDir, "secrets"), material.Master)
	if err != nil {
		return err
	}

	// The commitment key is derived from the sealed master secret. The
	// volume is the confidentiality boundary here, and deriving rather
	// than delivering removes a whole class of "the monitor came back
	// but cannot open its own record" failures on an unattended restart.
	ck, source, err := material.CommitmentKey(nil)
	if err != nil {
		return err
	}
	// One ledger holds the instance and every app it watches, in the one
	// storage database of the process. The database closes once, after
	// everything (defers run last first), within what is left of the stop's
	// deadline.
	records, err := store.OpenShared(filepath.Join(cfg.DataDir, "records"), log)
	if err != nil {
		return err
	}
	var stopDeadline atomic.Int64
	defer func() {
		var by time.Time
		if n := stopDeadline.Load(); n != 0 {
			by = time.Unix(0, n)
		}
		if err := records.Close(by); err != nil {
			log.Error("could not close the record database", "error", err)
		}
	}()
	st, err := records.Open(store.LedgerSpace(), "", ck)
	if err != nil {
		return err
	}
	defer st.Close()
	if err := st.Migrate(); err != nil {
		return err
	}
	// The records of earlier versions are converted into the ledger once,
	// before anything watches anything: v0.1.43's shared records, and
	// v0.1.40's databases of their own. Each is checked and then removed.
	if err := convert.Run(convert.Options{
		DataDir: cfg.DataDir, Records: records, Ledger: st, Material: material,
		Instance: cfg.Name, ImageDigest: cfg.ImageDigest, Log: log,
	}); err != nil {
		return fmt.Errorf("the records of the earlier version could not be converted, and the monitor does not run half converted: %w", err)
	}
	rounds := core.NewRounds(st, nil, log)
	rounds.Lag = cfg.RollupLag
	// Every checkpoint signed is anchored at the control plane. Those
	// signed before the anchor is known (see below) queue.
	publisher := anchor.NewPublisher(log)
	published := publisher.Add

	egress := journey.NewAllowlist()
	openEgress := !cfg.OnPlatform() && cfg.DevAuth
	if openEgress {
		// A developer's target is whatever they just started. Inside an
		// enclave the platform credentials are present and this branch is
		// unreachable, so the allowlist is always closed where it counts.
		egress.Open()
		log.Warn("the outbound allowlist is open; this is a development mode and is refused on the platform")
	}

	mon := core.New(st, material, vault, egress, core.Options{
		Name: cfg.Name, Vantage: cfg.Vantage, ImageDigest: cfg.ImageDigest,
		DataDir:            cfg.DataDir,
		CheckpointInterval: cfg.CheckpointInterval, CommitmentSource: source,
		CommitLag: cfg.RollupLag, Rounds: rounds, Published: published,
	})
	rounds.Register(mon)

	manager := platform.NewManager(cfg.ManagerURL, cfg.ContainerName, cfg.ContainerToken)
	roles, err := auth.NewDefaultModel()
	if err != nil {
		return err
	}
	jwks := auth.NewJWKSVerifier(cfg.Issuer, cfg.Audience).WithRoleNamespace(auth.PlatformNamespace)
	if strings.TrimSpace(os.Getenv("MONITOR_OIDC_AUDIENCE")) == "" {
		jwks.WithAudiences(func() []string { return platformAudiences(mon) })
	}
	var verifier auth.Verifier = jwks
	if cfg.DevAuth {
		verifier = auth.DevVerifier{}
		log.Warn("development authentication is enabled; tokens are not verified against the identity provider")
	}

	scheduler := probe.New(mon, log)
	scheduler.CheckpointInterval = cfg.CheckpointInterval

	sender := webhook.New(mon, material.Signer, material.KeyID, egress, log)
	mon.SetHooks(core.Hooks{OnAlert: sender.Enqueue})

	// The platform clock. Every instance can derive its key; only one
	// configured for it ever turns it on.
	clockKey, err := material.ClockKey()
	if err != nil {
		return err
	}
	egressID := clock.NewEgressIdentity(cfg.ManagerURL, cfg.ContainerToken)
	clockSvc := clock.NewService(mon, clock.NewSigner(clockKey), timesource.New(),
		clock.RATLSFactory(egressID), log)
	// A round's row records its time by the trusted clock, on the instance
	// that runs it.
	rounds.Trusted = clockSvc.TrustedMs

	// One monitor per app, beside the instance's own. Each opens its own
	// record under its own key; nothing here runs until Start.
	appRoles, err := auth.NewAppModel()
	if err != nil {
		return err
	}
	// republish is set once the context exists; the host calls it after
	// removing the monitor of an app the platform deleted.
	republish := func() {}

	// The mail credential is generated on the sealed volume once. Mail
	// starts working when its public certificate is on the registration;
	// until then each attempt is recorded as failed and the wallet still
	// reaches people.
	mailCred, err := mail.LoadCredential(filepath.Join(cfg.DataDir, "mail"), time.Now())
	if err != nil {
		return err
	}
	mailSender := &mail.Sender{TenantID: cfg.MailTenant, ClientID: cfg.MailClient, Credential: mailCred}
	// A refusal that cannot read whom to page pages the last known leads.
	refusalFallback.dir = cfg.DataDir
	if mailCred != nil && cfg.MailFrom != "" {
		refusalFallback.mail = func(ctx context.Context, to, subject, body string) error {
			return mailSender.Send(ctx, cfg.MailFrom, to, subject, body)
		}
	}
	// platformAPI is set once the configuration is restored, before any
	// app's monitor opens.
	var platformAPI *clock.Platform
	// A merge of a check's trace that its rows refuse (a gap nothing
	// explains) is kept as it is and pages the monitor app's leads.
	rounds.OnRefused = func(app, check string, start, width int64) {
		log.Error("a check's trace has a gap nothing explains; its rows are kept as they are and age out in a year",
			"app", app, "check", check, "period_start", start, "width", width)
		pageRefusal(context.Background(), log, platformAPI, cfg.AppID)
	}
	// The zero-config check of every app is attested: the build it must run
	// comes from the control plane, the quote is verified with the clock's
	// attestation server.
	attester := &clock.AttestedChecker{
		Credentials: clockSvc.AttestationCredentials,
		Resolve: func(ctx context.Context, appID string) (*clock.Resolution, error) {
			if platformAPI == nil {
				return nil, errors.New("no control plane is configured")
			}
			return platformAPI.Resolve(ctx, appID)
		},
	}
	hostRef := new(*tenancy.Host)
	// Each account's rota and its people's account-wide alert channels, on
	// the sealed volume beside the apps' own.
	onCallAccounts := oncall.NewAccounts(filepath.Join(cfg.DataDir, "accounts"))
	// Each account's desk defaults, in the same account directories.
	supportAccounts := tickets.NewAccounts(filepath.Join(cfg.DataDir, "accounts"))
	host := tenancy.New(tenancy.Options{
		Dir: filepath.Join(cfg.DataDir, "tenants"), Ledger: st, Rounds: rounds, Material: material,
		Base: core.Options{
			Name: cfg.Name, Vantage: cfg.Vantage, ImageDigest: cfg.ImageDigest,
			CheckpointInterval: cfg.CheckpointInterval, CommitmentSource: source,
			CommitLag: cfg.RollupLag, Published: published,
		},
		PackDir: cfg.PackDir, OpenEgress: openEgress,
		Configure: func(t *tenancy.Tenant) {
			t.Scheduler.CheckpointInterval = cfg.CheckpointInterval
			wireSupport(t, log, hostRef, supportAccounts)
			wireOnCall(t, log, hostRef, onCallAccounts, platformAPI, mon, cfg.AppID, func(ctx context.Context, to, subject, body string) error {
				return mailSender.Send(ctx, cfg.MailFrom, to, subject, body)
			})
		},
		Changed:  func() { republish() },
		IsSelf:   tenancy.ResolvesToLoopback,
		Attester: attester,
	}, log)

	*hostRef = host
	// A role on an app's account counts for the app: the account the
	// platform's app list names.
	appRoles.AccountOf = func(tenant string) string {
		if a, ok := host.AccountOf(tenant); ok {
			return a.ID
		}
		return ""
	}

	server := api.NewServer(log, mon, verifier, roles, scheduler)
	server.SignIn = func() api.SignIn { return platformSignIn(mon) }
	server.MailCert = &api.MailCertificate{
		Certificate: string(mailCred.CertificatePEM()), Thumbprint: mailCred.Thumbprint(),
		NotAfter: mailCred.NotAfter().UTC().Format(time.RFC3339),
	}
	if cfg.AppID != "" && !cfg.DevAuth {
		server.FormAnswers = auth.NewJWKSVerifier(cfg.Issuer, "app-form:"+cfg.AppID)
	}
	// A ticket reaches someone the way their alerts do: their wallet, and
	// their email address if they gave the app one.
	server.TicketNotice = func(ctx context.Context, t *tenancy.Tenant, sub, subject, body string) {
		if t.OnCall == nil {
			return
		}
		pref := t.OnCall.Preference(sub)
		if pref.Wallet && t.OnCall.Wallet != nil {
			if _, err := t.OnCall.Wallet.Message(ctx, sub, subject, body); err != nil {
				log.Error("could not send a ticket notice to a wallet", "app", t.ID, "error", err)
			}
		}
		if pref.Email != "" {
			if err := mailSender.Send(ctx, cfg.SupportMailFrom, pref.Email, subject, body); err != nil {
				log.Error("could not email a ticket notice", "app", t.ID, "error", err)
			}
		}
	}
	server.Version = version
	server.PackDir = cfg.PackDir
	server.Manifest = readManifest(log)
	server.Clock = clockSvc
	server.Tenants = host
	server.OnCallAccounts = onCallAccounts
	server.SupportAccounts = supportAccounts
	server.HomeApp = cfg.AppID
	server.AppRoles = appRoles

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	republish = func() { publishExtensions(ctx, log, manager, mon, material, host) }
	server.TenantsChanged = republish

	server.Configure = func(document []byte) (any, error) {
		var req core.ConfigureRequest
		if len(document) > 0 {
			if err := json.Unmarshal(document, &req); err != nil {
				return nil, fmt.Errorf("configure: %w", err)
			}
		}
		if pc := req.PlatformClock; pc != nil && pc.AllowDebugImages && platformOf(pc.ManagementURL) != testPlatform {
			return nil, errors.New("configure: allow_debug_images is accepted on the test platform only")
		}
		result, err := mon.Configure(auth.System(req.Tenant), req, cfg.PackDir)
		if err != nil {
			return nil, err
		}
		clockSvc.Apply(platformClock(log, mon))
		publishExtensions(ctx, log, manager, mon, material, host)
		publishClockKey(ctx, log, manager, clockSvc)
		// Start watching what was just configured, rather than at the
		// scheduler's next reload: that delay would be a coverage gap in
		// the first period, and one we caused.
		scheduler.Reload()
		return result, nil
	}

	// Self-recovery. The configuration is on the volume; the gate is the
	// runtime's and re-arms on every restart, so the process lifts it
	// itself rather than looking configuration-less to its owner.
	if _, restored, err := mon.LoadConfig(); err != nil {
		return err
	} else if restored {
		log.Info("restored the configuration from the sealed volume")
		clockSvc.Apply(platformClock(log, mon))
		restoreAtStart(ctx, log, manager, mon, material, host, clockSvc)
	} else if cfg.SelfConfigure {
		if err := selfConfigure(mon, cfg); err != nil {
			return err
		}
		log.Info("self-configured for development")
	}

	if pc := mon.PlatformClockConfig(); pc != nil && pc.ManagementURL != "" && egressID != nil {
		platformAPI = clock.NewPlatform(pc.ManagementURL, clock.IdentityFrom(egressID), time.Now)
		attester.AllowDebugImages = platformClock(log, mon).AllowDebugImages
	}
	// The anchor: the ledger must not be behind, or beside, the latest
	// checkpoint it published to the control plane. If it is, or if the
	// anchor was seen before and cannot be read now, the monitor does not
	// run, and its team is told.
	if err := startAnchor(ctx, log, mon, material, platformAPI, publisher, cfg); err != nil {
		pageRefusal(ctx, log, platformAPI, cfg.AppID)
		return err
	}

	recordBoot(log, mon)

	go scheduler.Run(ctx)
	go sender.Run(ctx)
	go rounds.Run(ctx)
	if err := host.Start(ctx); err != nil {
		return err
	}
	if len(host.List()) > 0 {
		publishExtensions(ctx, log, manager, mon, material, host)
	}
	startAppSync(ctx, log, host, platformAPI)
	if platformAPI != nil && cfg.AppID != "" {
		watcher := &fleet.Watcher{Fleet: clockSvc.Survey, Log: log, Pager: func() fleet.Pager {
			t, err := host.Get(cfg.AppID)
			if err != nil || t.OnCall == nil {
				return nil
			}
			return t.OnCall
		}}
		// A check with no reading in three rounds in a row pages the
		// monitor app's on-call, once for all of them.
		watcher.Coverage = func() []core.CoverageLoss { return rounds.CoverageLosses(coverageLossRounds) }
		// AI usage the platform served and could not bill pages the same
		// people.
		watcher.Unbilled = func(ctx context.Context) (int64, int64, error) {
			var out struct {
				Last24h *int64 `json:"last_24h"`
				Total   *int64 `json:"total"`
			}
			callCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
			defer cancel()
			if _, err := platformAPI.Call(callCtx, http.MethodGet, "/api/v1/platform/ai-unpriced", nil, &out); err != nil {
				return 0, 0, err
			}
			if out.Last24h == nil || out.Total == nil {
				return 0, 0, errors.New("the control plane's unbilled count has no last_24h or total")
			}
			return *out.Last24h, *out.Total, nil
		}
		// A watched app the platform has not got running pages the same
		// people, from the platform's own record of the load. Every app is
		// read, so that a host whose apps are all missing pages even when
		// none of them is watched.
		watcher.Apps = func(ctx context.Context) ([]clock.App, error) {
			callCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
			defer cancel()
			apps, _, err := platformAPI.Apps(callCtx)
			return apps, err
		}
		watcher.Watched = func(id string) bool {
			_, err := host.Get(id)
			return err == nil
		}
		// The vault keys' ends, kept on the sealed volume so that a key close
		// to its end pages while the control plane does not answer.
		keyDates, err := fleet.LoadKeyDates(cfg.DataDir)
		if err != nil {
			log.Error("the kept key dates could not be read; the next lists fill them again", "error", err)
		}
		watcher.Keys = keyDates
		go watcher.Run(ctx)
	}
	if platformAPI != nil && cfg.AppID != "" {
		// Keep the leads for a refusal that cannot read them.
		go keepRefusalContacts(ctx, log, func(ctx context.Context) ([]string, error) {
			team, err := teamOf(platformAPI, cfg.AppID)(ctx)
			if err != nil {
				return nil, err
			}
			var subs []string
			for _, m := range team {
				if m.Lead() {
					subs = append(subs, m.Sub)
				}
			}
			return subs, nil
		}, host, 6*time.Hour)
		go watchMailCertificate(ctx, log, filepath.Join(cfg.DataDir, "mail"), mailCred, host, platformAPI, cfg.AppID,
			func(ctx context.Context, to, subject, body string) error {
				return mailSender.Send(ctx, cfg.MailFrom, to, subject, body)
			})
	}

	go countDescriptors(ctx, log)

	srv := &http.Server{
		Addr:              net.JoinHostPort("", fmt.Sprint(cfg.Port)),
		Handler:           server.Handler(),
		ReadHeaderTimeout: 15 * time.Second,
		// A client that keeps a connection open and sends nothing, or sends
		// its request slowly, must not hold a descriptor for ever.
		IdleTimeout: 2 * time.Minute,
		ReadTimeout: time.Minute,
	}
	// stopped closes once everything that writes to the record has
	// stopped. The record is closed (deferred above) only after it: the
	// server returns from ListenAndServe as soon as shutdown begins, not
	// when it ends.
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		<-ctx.Done()
		// The platform kills the process 10 seconds after it asks it to stop.
		stopBy := time.Now().Add(8 * time.Second)
		stopDeadline.Store(stopBy.UnixNano())
		shutdown, cancel := context.WithDeadline(context.Background(), stopBy)
		defer cancel()
		// The clock first: no new background polls, the ones in flight
		// cancelled and waited for, and nothing it writes after this.
		clockSvc.Shutdown()
		_ = mon.RecordRuntimeEvent(model.EventShutdown, "the monitor is stopping")
		_ = srv.Shutdown(shutdown)
		// The apps' monitors after the server: a request still in
		// flight may be writing to one of them.
		host.Close(stopBy)
		// The round in progress is committed as it stands: every check
		// that has not run in it yet says it was not run because the
		// monitor was stopping. Then the ledger is anchored, once.
		if _, err := rounds.Flush(); err != nil {
			log.Error("could not commit the round in progress on shutdown", "error", err)
		}
		if _, err := mon.IssueCheckpoint(core.ReasonScheduled); err != nil {
			log.Error("could not anchor the state on shutdown", "error", err)
		}
	}()

	log.Info("listening", "port", cfg.Port)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	<-stopped
	return nil
}

// publishExtensions republishes the attested extensions.
//
// They live in the manager's memory, not on the volume, so they are
// gone after a restart even though the key and the record are not. A
// client that verifies the certificate to learn which key signed the
// evidence has to find the extension there every time.
//
// The ledger root is the root of the one ledger that holds the instance
// and every app, so a handshake pins all of them at once.
func publishExtensions(ctx context.Context, log *slog.Logger, manager *platform.Manager,
	mon *core.Monitor, material *keys.Material, host *tenancy.Host) bool {
	if manager == nil {
		return true
	}
	ok := true
	if err := manager.PublishSigningKey(ctx, material.PublicKey()); err != nil {
		log.Error("could not publish the signing key", "error", err)
		ok = false
	} else {
		// For information: what the hop to the in-enclave manager negotiates.
		log.Info("key exchange to the manager", "group", manager.Group())
	}
	lineage, err := mon.Lineage(auth.System(mon.Config().Tenant))
	if err != nil || lineage == nil {
		return ok
	}
	// One ledger holds the instance and every app, so its root pins all of
	// them at once.
	if err := manager.PublishRoot(ctx, lineage.Root); err != nil {
		log.Error("could not publish the ledger root", "error", err)
		ok = false
	}
	return ok
}

// restoreAtStart lifts the configure gate and publishes the attested
// extensions and the clock key, for a configuration restored from the
// volume. A runtime still busy after a restart can time these out
// (2026-12-11, after a host roll), and nothing else would publish them
// until the next change: what failed is tried again in the background, all
// of it, until it lands. Every call is idempotent.
func restoreAtStart(ctx context.Context, log *slog.Logger, manager *platform.Manager,
	mon *core.Monitor, material *keys.Material, host *tenancy.Host, clockSvc *clock.Service) {
	if manager == nil {
		return
	}
	once := func() bool {
		ok := true
		if err := manager.ConfigComplete(ctx); err != nil {
			log.Error("could not lift the configure gate", "error", err)
			ok = false
		}
		ok = publishExtensions(ctx, log, manager, mon, material, host) && ok
		return publishClockKey(ctx, log, manager, clockSvc) && ok
	}
	if once() {
		return
	}
	go func() {
		pause := 15 * time.Second
		for tries := 2; ; tries++ {
			select {
			case <-ctx.Done():
				return
			case <-time.After(pause):
			}
			if once() {
				log.Info("lifted the configure gate and published the extensions after asking again", "tries", tries)
				return
			}
			pause = min(pause*2, 5*time.Minute)
		}
	}()
}

// appSyncInterval is how often the apps' monitors are brought in line
// with the platform's app list: each app's zero-config check follows its
// address, and a deleted app's monitor goes.
const appSyncInterval = 5 * time.Minute

// startAppSync runs the app sync against the control plane the platform
// clock is configured with, as this attested app. Off the platform, or on
// an instance without the platform clock, there is no control plane to
// ask and the apps' monitors keep what they have.
func startAppSync(ctx context.Context, log *slog.Logger, host *tenancy.Host, platformAPI *clock.Platform) {
	if platformAPI == nil {
		log.Info("the apps' monitors are not synced with the platform: no control plane is configured")
		return
	}
	source := func(ctx context.Context) ([]tenancy.App, bool, error) {
		apps, complete, err := platformAPI.Apps(ctx)
		if err != nil {
			return nil, false, err
		}
		out := make([]tenancy.App, 0, len(apps))
		for _, a := range apps {
			var planned *tenancy.PlannedWork
			if w := a.PlannedWork; w != nil {
				planned = &tenancy.PlannedWork{ID: w.ID, StartsAt: w.StartsAt, EndsAt: w.EndsAt}
			}
			out = append(out, tenancy.App{
				ID: a.ID, Name: a.Name, DisplayName: a.DisplayName,
				AppType: a.AppType, Hostname: a.Hostname, Deployed: a.Deployed,
				AccountID: a.AccountID, AccountSlug: a.AccountSlug, AccountName: a.AccountName,
				Listed: a.Listed, Planned: planned,
			})
		}
		return out, complete, nil
	}
	go host.RunSync(ctx, source, appSyncInterval)
}

// walletNotices puts pages and notices in front of people through the
// platform, as this attested app.
type walletNotices struct{ platform *clock.Platform }

func (w walletNotices) Form(ctx context.Context, sub, form string) (string, error) {
	return w.platform.Notify(ctx, sub, "app-form", map[string]string{"kind": "request", "form": form})
}

// Message sends a notice. The wallet writes its own words for a notice, so
// the title and body are for the channels that can carry them.
func (w walletNotices) Message(ctx context.Context, sub, _, _ string) (string, error) {
	return w.platform.Notify(ctx, sub, "app-message", map[string]string{"kind": "response", "path": "/"})
}

// wireSupport gives an app's desk its account's defaults: the account the
// platform's app list names now, so an app moved to another account follows it.
func wireSupport(t *tenancy.Tenant, log *slog.Logger, host **tenancy.Host, accounts *tickets.Accounts) {
	if t.Tickets == nil {
		return
	}
	id := t.ID
	t.Tickets.Account = func() *tickets.Defaults {
		if *host == nil {
			return nil
		}
		a, ok := (*host).AccountOf(id)
		if !ok {
			return nil
		}
		d, err := accounts.Get(a.ID)
		if err != nil {
			log.Error("could not open an account's support settings", "account", a.ID, "error", err)
			return nil
		}
		return d
	}
}

// wireOnCall gives an app's monitor its paging.
func wireOnCall(t *tenancy.Tenant, log *slog.Logger, host **tenancy.Host, accounts *oncall.Accounts, platformAPI *clock.Platform,
	mon *core.Monitor, monitorAppID string, send oncall.Mailer) {
	store, err := oncall.OpenStore(t.Dir())
	if err != nil {
		log.Error("could not open an app's on-call data", "app", t.ID, "error", err)
		return
	}
	id := t.ID
	d := &oncall.Dispatcher{
		Store: store, AppID: id, Mail: send, Log: log.With("app", id),
		Callback:   "/api/v1/apps/" + id + "/oncall/answer",
		ConsoleURL: consoleURL(mon, id),
		AppName: func() string {
			if *host == nil {
				return ""
			}
			a, _ := (*host).KnownApp(id)
			if a.DisplayName != "" {
				return a.DisplayName
			}
			return a.Name
		},
		Team: teamOf(platformAPI, id),
		// The rota of the account the app belongs to, as the platform's app
		// list names it now: an app moved to another account follows it.
		Account: func() *oncall.Store {
			if *host == nil {
				return nil
			}
			a, ok := (*host).AccountOf(id)
			if !ok {
				return nil
			}
			s, err := accounts.Get(a.ID)
			if err != nil {
				log.Error("could not open an account's on-call data", "account", a.ID, "error", err)
				return nil
			}
			return s
		},
	}
	// The monitor app's own team runs the platform: the last people a page
	// reaches when nobody on the app's team took it.
	if monitorAppID != "" {
		d.Platform = teamOf(platformAPI, monitorAppID)
	}
	if platformAPI != nil {
		d.Wallet = walletNotices{platform: platformAPI}
	}
	d.Prepare()
	t.OnCall = d
}

// teamOf reads an app's team from the control plane.
func teamOf(platformAPI *clock.Platform, appID string) oncall.TeamSource {
	return func(ctx context.Context) ([]oncall.Member, error) {
		if platformAPI == nil {
			return nil, errors.New("no control plane is configured")
		}
		team, err := platformAPI.Team(ctx, appID)
		if err != nil {
			return nil, err
		}
		out := make([]oncall.Member, 0, len(team))
		for _, m := range team {
			out = append(out, oncall.Member{Sub: m.Sub, Name: m.Name, Role: m.Role})
		}
		return out, nil
	}
}

// watchMailCertificate tells the monitor app's leads when the mail
// certificate nears its end, 60 and then 30 days ahead. A warning counts as
// given only once it reached someone, so a failed one is tried again.
func watchMailCertificate(ctx context.Context, log *slog.Logger, dir string, cred *mail.Credential,
	host *tenancy.Host, platformAPI *clock.Platform, monitorAppID string, send oncall.Mailer) {
	check := func() {
		warned, err := mail.LoadWarned(dir)
		if err != nil {
			log.Error("could not read the mail certificate warnings", "error", err)
			return
		}
		days, due := mail.DueWarning(cred.NotAfter(), time.Now(), warned)
		if !due {
			return
		}
		log.Warn("the mail certificate is nearing its end", "not_after", cred.NotAfter(), "warning_days", days)
		team, err := teamOf(platformAPI, monitorAppID)(ctx)
		if err != nil {
			log.Error("could not read who to warn about the mail certificate", "error", err)
			return
		}
		subject := fmt.Sprintf("The monitor's mail certificate expires within %d days", days)
		body := fmt.Sprintf("It expires on %s. Upload a new certificate to the app registration before then, or alert emails will stop.",
			cred.NotAfter().UTC().Format(time.DateOnly))
		reached := false
		for _, m := range team {
			if !m.Lead() {
				continue
			}
			for _, t := range host.List() {
				if t.OnCall == nil {
					continue
				}
				if to := t.OnCall.Preference(m.Sub).Email; to != "" {
					if err := send(ctx, to, subject, body); err != nil {
						log.Error("could not email a mail certificate warning", "error", err)
					} else {
						reached = true
					}
					break
				}
			}
			if platformAPI != nil {
				if status, err := platformAPI.Notify(ctx, m.Sub, "app-message", map[string]string{"kind": "reminder", "path": "/"}); err == nil && status == "sent" {
					reached = true
				}
			}
		}
		if !reached {
			log.Error("nobody could be told about the mail certificate")
			return
		}
		if err := mail.SaveWarned(dir, append(warned, days)); err != nil {
			log.Error("could not record the mail certificate warning", "error", err)
		}
	}
	first := time.NewTimer(10 * time.Minute)
	defer first.Stop()
	daily := time.NewTicker(24 * time.Hour)
	defer daily.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-first.C:
			check()
		case <-daily.C:
			check()
		}
	}
}

// platformAudiences are the sign-in audiences of the platform this
// monitor serves, read off its configured control plane: the test
// platform's monitor accepts "privasys-platform-test" only, never the
// production audience. None (the configured default) for production or
// before configuration, while the runtime still holds every request.
func platformAudiences(mon *core.Monitor) []string {
	pc := mon.PlatformClockConfig()
	if pc == nil {
		return nil
	}
	return audiencesFor(pc.ManagementURL)
}

// audiencesFor is the sign-in audiences of the platform whose control
// plane is at managementURL: none (the configured default) unless it is
// one of the test platform's.
func audiencesFor(managementURL string) []string {
	switch platformOf(managementURL) {
	case testPlatform:
		return []string{testPlatformAudience}
	case productionPlatform:
		return nil
	default:
		// A control plane on neither list: accept no one rather than
		// guess production.
		return []string{}
	}
}

// testPlatformAudience is the test platform's sign-in audience, and the
// namespace of its roles.
const testPlatformAudience = "privasys-platform-test"

// testPlatformClient is the test platform's sign-in client at
// privasys.id. Every test front's origin is registered on it.
const testPlatformClient = "privasys-platform-test"

type platformKind int

const (
	unknownPlatform platformKind = iota
	productionPlatform
	testPlatform
)

// platformOf names the platform whose control plane is at managementURL,
// by exact host name: a near miss is neither.
func platformOf(managementURL string) platformKind {
	u, err := url.Parse(managementURL)
	if err != nil {
		return unknownPlatform
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	switch {
	case testControlPlanes[host]:
		return testPlatform
	case host == productionControlPlane:
		return productionPlatform
	}
	return unknownPlatform
}

// productionControlPlane is the production platform's control-plane host.
const productionControlPlane = "api.developer.privasys.org"

// onTestPlatform reports whether managementURL is a test control plane.
func onTestPlatform(managementURL string) bool {
	return platformOf(managementURL) == testPlatform
}

// platformSignIn is how the site's pages sign people in: the test
// platform's control plane, client and audience on a test monitor, production's
// otherwise.
func platformSignIn(mon *core.Monitor) api.SignIn {
	pc := mon.PlatformClockConfig()
	if pc == nil {
		return api.ProductionSignIn
	}
	return testSignIn(pc.ManagementURL)
}

// testSignIn is the sign-in for the platform whose control plane is at
// managementURL.
func testSignIn(managementURL string) api.SignIn {
	if !onTestPlatform(managementURL) {
		return api.ProductionSignIn
	}
	// The test platform has its own client, so the sign-in frame never
	// hands a test session to a production page or the other way round.
	return api.SignIn{APIBase: "https://api.developer.test.privasys.org", ClientID: testPlatformClient, Audience: testPlatformAudience}
}

// testControlPlanes are the test platform's control-plane hosts, by name:
// a near miss is production. The legacy api-test name stays: a monitor
// configured with it must not fall back to the production audience.
var testControlPlanes = map[string]bool{
	"api.developer.test.privasys.org": true,
	"api-test.developer.privasys.org": true,
}

// consoleURL is the app's Status tab in the portal of this environment.
func consoleURL(mon *core.Monitor, appID string) string {
	pc := mon.PlatformClockConfig()
	if pc == nil {
		return ""
	}
	portal := "https://developer.privasys.org"
	if onTestPlatform(pc.ManagementURL) {
		portal = "https://developer.test.privasys.org"
	}
	return portal + "/dashboard/apps/" + appID + "/?tab=status"
}

// publishClockKey commits the platform clock's key to the leaf
// certificate, on an instance running the platform clock only. The
// platform reads it there before handing the key to the runtimes.
func publishClockKey(ctx context.Context, log *slog.Logger, manager *platform.Manager, svc *clock.Service) bool {
	if manager == nil || !svc.Enabled() {
		return true
	}
	if err := manager.PublishClockKey(ctx, svc.Signer().PublicKey()); err != nil {
		log.Error("could not publish the clock key", "error", err)
		return false
	}
	return true
}

// recordBoot writes the boot down, with the gap since the last one.
//
// This is the honesty the coverage figure rests on. A monitor that was
// not running did not observe a service that was up, and a gap in the
// readings is otherwise indistinguishable from a quiet period.
func recordBoot(log *slog.Logger, mon *core.Monitor) {
	detail := "the monitor started"
	if last, err := mon.LastBoot(); err == nil && last != nil {
		gap := mon.Now() - last.At
		if gap > 0 {
			detail = fmt.Sprintf("the monitor started after %s away", humanDuration(gap))
		}
	}
	if err := mon.RecordRuntimeEvent(model.EventBoot, detail); err != nil {
		log.Error("could not record the boot", "error", err)
	}
}

func humanDuration(seconds int64) string {
	switch {
	case seconds >= 86400:
		return fmt.Sprintf("%d days", seconds/86400)
	case seconds >= 3600:
		return fmt.Sprintf("%d hours", seconds/3600)
	case seconds >= 60:
		return fmt.Sprintf("%d minutes", seconds/60)
	default:
		return fmt.Sprintf("%d seconds", seconds)
	}
}

// selfConfigure brings a development instance up without a configure
// call. The platform credentials switch it off, so it cannot be reached
// inside an enclave.
func selfConfigure(mon *core.Monitor, cfg *config.Config) error {
	req := core.ConfigureRequest{Tenant: "dev"}
	if cfg.Pack != "" {
		if raw, err := os.ReadFile(cfg.Pack); err == nil {
			if _, err := pack.Parse(raw); err != nil {
				return err
			}
			req.Pack = raw
		} else {
			req.PackRef = cfg.Pack
		}
	}
	_, err := mon.Configure(auth.System("dev"), req, cfg.PackDir)
	return err
}

// readManifest loads the app manifest baked into the image, which is
// what the platform reads to learn the tool surface and the configure
// gate.
func readManifest(log *slog.Logger) []byte {
	for _, path := range []string{"/privasys.json", "privasys.json"} {
		if raw, err := os.ReadFile(path); err == nil {
			return raw
		}
	}
	log.Warn("no app manifest was found; the tool surface will not be advertised")
	return nil
}

// countDescriptors logs the open descriptors every ten minutes, by kind
// and by where each socket leads, so a leak shows hours before the process
// runs out. Past 70% of the limit it is a warning.
func countDescriptors(ctx context.Context, log *slog.Logger) {
	tick := time.NewTicker(10 * time.Minute)
	defer tick.Stop()
	for {
		c, err := fdcount.Take()
		if err == nil {
			level := slog.LevelInfo
			if c.Limit > 0 && c.Total*10 >= c.Limit*7 {
				level = slog.LevelWarn
			}
			log.Log(ctx, level, "open descriptors", "total", c.Total, "limit", c.Limit,
				"sockets", c.Sockets, "files", c.Files, "other", c.Other, "top", c.Top(8),
				"rollback_protection", anchorState.Load())
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// anchorState is whether rollback protection is active, for the census
// lines: it is said every ten minutes, not only at the start.
var anchorState atomic.Value

func init() { anchorState.Store(string(anchor.StateNoPlane)) }

// anchorStartRetry is how long a start keeps asking for an anchor it saw
// before and cannot read, before it refuses. After a host roll the runtime
// can take a minute or more to answer (2026-12-11), and a start that refuses
// waits minutes for the runtime to try again. The runtime gives a start 180
// seconds; the calls before this one can take 45 of them when the runtime is
// slow, and the last read up to 20 more, so this stays under the deadline.
const anchorStartRetry = 100 * time.Second

// startAnchor checks the ledger against its anchor, deals with a signing
// halt, and starts publishing.
//
// Before the control plane has ever accepted a checkpoint, a missing anchor
// service lets the monitor run without rollback protection, logged at error
// level and said in every census line. Once it has, any failure to read the
// anchor back refuses the start. A signing halt (the anchor refused a
// checkpoint as a fork) stays until an operator names the refused version in
// MONITOR_ANCHOR_CLEAR_HALT.
func startAnchor(ctx context.Context, log *slog.Logger, mon *core.Monitor, material *keys.Material,
	platformAPI *clock.Platform, publisher *anchor.Publisher, cfg *config.Config) error {
	var store anchor.Store
	if platformAPI != nil {
		// The configuration restored from the volume is checked again: the
		// anchor is only ever read over https.
		h, err := anchor.NewHTTP(mon.PlatformClockConfig().ManagementURL, platformAPI.Call)
		if err != nil {
			return err
		}
		store = h
	}
	seen, err := mon.AnchorSeen()
	if err != nil {
		return err
	}
	version, err := mon.Version()
	if err != nil {
		return err
	}
	state, rec, err := anchor.Start(ctx, anchor.StartOptions{
		Store: store, Instance: cfg.Name, Seen: seen != nil, Log: log,
		Local:   anchor.Local{Version: version, CheckpointAt: mon.CheckpointAt, PublicKey: material.PublicKey()},
		Retry:   anchorStartRetry,
		Attempt: 20 * time.Second,
	})
	anchorState.Store(string(state))
	if err != nil {
		log.Error("REFUSING TO RUN: the ledger cannot be checked against the checkpoint it published", "error", err)
		return err
	}
	log.Log(ctx, map[bool]slog.Level{true: slog.LevelInfo, false: slog.LevelError}[state == anchor.StateActive],
		"rollback protection", "state", string(state))
	// The anchor already holds one of this ledger's checkpoints: from now on
	// the start does not run without reading it back.
	if rec != nil && seen == nil {
		if err := mon.RecordAnchorSeen(rec.Checkpoint.Checkpoint.Version); err != nil {
			return err
		}
		seen = &core.AnchorSeen{Version: rec.Checkpoint.Checkpoint.Version}
	}

	halt, err := mon.Halt()
	if err != nil {
		return err
	}
	if halt != nil {
		if clear := os.Getenv("MONITOR_ANCHOR_CLEAR_HALT"); clear != "" && clear == fmt.Sprint(halt.Version) {
			if err := mon.ClearHalt(halt.Version); err != nil {
				return err
			}
			log.Warn("an operator cleared the signing halt", "version", halt.Version, "root", halt.Root)
		} else {
			anchorState.Store(string(anchor.StateSigningHalted))
			log.Error("SIGNING IS HALTED: the anchor refused a checkpoint as a fork; no checkpoint is signed until an operator clears it (see docs/operations.md)",
				"version", halt.Version, "root", halt.Root, "reason", halt.Reason)
			pageRefusal(ctx, log, platformAPI, cfg.AppID)
		}
	}
	if store == nil {
		return nil
	}
	recorded := seen != nil
	publisher.Configure(store, cfg.Name, material.PublicKey(),
		func(sc *model.SignedCheckpoint, ferr error) {
			anchorState.Store(string(anchor.StateSigningHalted))
			if err := mon.HaltSigning(sc, ferr.Error()); err != nil {
				log.Error("could not halt signing after the anchor refused a checkpoint", "error", err)
			}
			pageRefusal(ctx, log, platformAPI, cfg.AppID)
		},
		func(sc *model.SignedCheckpoint) {
			if !recorded {
				if err := mon.RecordAnchorSeen(sc.Checkpoint.Version); err != nil {
					log.Error("could not record that the anchor holds the checkpoints", "error", err)
					return
				}
				recorded = true
			}
			if anchorState.Load() != string(anchor.StateSigningHalted) {
				anchorState.Store(string(anchor.StateActive))
			}
		})
	go publisher.Run(ctx)
	return nil
}

// pageRefusal tells the monitor app's leads, through their wallets, that the
// monitor refused its own ledger.
func pageRefusal(_ context.Context, log *slog.Logger, platformAPI *clock.Platform, monitorAppID string) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if platformAPI == nil || monitorAppID == "" {
		// Before the configuration is restored there is no control plane to
		// ask, and no wallet to reach: only the kept emails.
		pageFallback(ctx, log, nil, errors.New("the monitor refused before its configuration was restored"))
		return
	}
	team, err := teamOf(platformAPI, monitorAppID)(ctx)
	if err != nil {
		log.Error("could not read who to page about the refused ledger; paging the last known leads", "error", err)
		pageFallback(ctx, log, func(ctx context.Context, sub string) error {
			_, err := platformAPI.Notify(ctx, sub, "app-message", map[string]string{"kind": "reminder", "path": "/"})
			return err
		}, err)
		return
	}
	for _, m := range team {
		if !m.Lead() {
			continue
		}
		if _, err := platformAPI.Notify(ctx, m.Sub, "app-message", map[string]string{"kind": "reminder", "path": "/"}); err != nil {
			log.Error("could not page a lead about the refused ledger", "sub", m.Sub, "error", err)
		}
	}
}

// platformClock is the clock's configuration as the process applies it:
// development images are accepted on the test platform only, whatever a
// configuration restored from the volume says, and the value is logged.
func platformClock(log *slog.Logger, mon *core.Monitor) *core.PlatformClock {
	pc := mon.PlatformClockConfig()
	if pc == nil {
		return nil
	}
	out := *pc
	if out.AllowDebugImages && platformOf(out.ManagementURL) != testPlatform {
		log.Error("allow_debug_images is set for a platform that is not the test platform; it is ignored", "management_url", out.ManagementURL)
		out.AllowDebugImages = false
	}
	kind := map[platformKind]string{productionPlatform: "production", testPlatform: "test", unknownPlatform: "unknown"}[platformOf(out.ManagementURL)]
	log.Info("attestation policy", "platform", kind, "allow_debug_images", out.AllowDebugImages, "management_url", out.ManagementURL)
	return &out
}

// coverageLossRounds is how many rounds in a row a check may take no reading
// before the operators are paged.
const coverageLossRounds = 3
