// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package clock

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Privasys/container-app-service-monitoring/internal/core"
	"github.com/Privasys/container-app-service-monitoring/internal/model"
)

// The platform control plane, as the clock uses it.
//
// The monitor calls it as an attested app, not as a person: every
// request carries an identity certificate minted for this container by
// the measured enclave manager, and a hardware quote binding that
// certificate to a fresh challenge. The control plane verifies the
// quote, reads the app id the manager stamped on the certificate, and
// checks that this app holds the platform right the endpoint needs. No
// token or password is configured anywhere.

// Enclave is one runtime of the fleet as the control plane lists it: an
// enclave (kind "enclave", or no kind from an older control plane) or a
// member of the active vault constellation (kind "vault", with no manager
// hostname). Every runtime is reached directly at GatewayHost:Port.
type Enclave struct {
	ID          string `json:"id"`
	Kind        string `json:"kind,omitempty"`
	Name        string `json:"name"`
	TeeType     string `json:"tee_type"`
	MgrHostname string `json:"mgr_hostname"`
	GatewayHost string `json:"gateway_host"`
	Port        int    `json:"port"`
	// ClockConfigVersion is the clock config version the runtime
	// acknowledged to the control plane (0: never).
	ClockConfigVersion int64  `json:"clock_config_version"`
	Quarantined        bool   `json:"quarantined"`
	QuarantineReason   string `json:"quarantine_reason,omitempty"`
	// PlannedWork is work the platform announced on the host. Nil when there
	// is none.
	PlannedWork *PlannedWork `json:"planned_work,omitempty"`
	// OSReleaseTag is the runtime release the control plane recorded for
	// the enclave, empty when none is.
	OSReleaseTag string `json:"os_release_tag,omitempty"`
	// KeyHealth is the manager's key health as the control plane last read
	// it. Nil from a control plane older than the field.
	KeyHealth *KeyHealth `json:"key_health,omitempty"`
	// InsightsHealth is the runtime's last hour of usage-insights health as
	// the control plane last read it. Nil from a control plane without it.
	InsightsHealth *InsightsHealth `json:"insights_health,omitempty"`
	// DataKey says whether the machine's data key is in the vaults, and
	// DataKeyExpiresAt when that key ends (RFC 3339, empty when its age is
	// not known). DataKey is nil from a control plane older than the field.
	DataKey          *bool  `json:"data_key,omitempty"`
	DataKeyExpiresAt string `json:"data_key_expires_at,omitempty"`
	// DataKeyGeneration is the generation of the data key in use, as the
	// control plane records it (digits; empty when unknown). It can lag
	// behind after a renewal whose answer was lost.
	DataKeyGeneration string `json:"data_key_generation,omitempty"`

	// ClockConfigCurrent is the version of the clock config the control
	// plane has set now, from the list this entry came in, and
	// ClockConfigKnown whether that list said at all (a control plane
	// older than the field does not).
	ClockConfigCurrent int64 `json:"-"`
	ClockConfigKnown   bool  `json:"-"`
}

// ClockArmed reports whether the runtime acknowledged the current clock
// config, so it holds this monitor's key and runs the clock: the only
// runtimes the monitor may quarantine. One that never took the config (a
// build without the clock routes, or one the push has not reached) has
// no clock to be wrong, and cannot answer a poll: holding it to the clock
// would take it out of service for being what it is. A list that does
// not say (an older control plane) arms nothing.
func (e Enclave) ClockArmed() bool {
	return e.ClockConfigKnown && e.ClockConfigCurrent > 0 && e.ClockConfigVersion >= e.ClockConfigCurrent
}

// ClockNeverConfigured reports whether the control plane says the runtime
// never acknowledged any clock config.
func (e Enclave) ClockNeverConfigured() bool {
	return e.ClockConfigKnown && e.ClockConfigVersion == 0
}

// IsVault reports whether the runtime is a vault: polled directly at its
// own address, and never quarantined (callers reach a vault directly, not
// through a gateway), only alerted on.
func (e Enclave) IsVault() bool {
	return strings.EqualFold(e.Kind, model.ClockKindVault)
}

// KindOrDefault is the runtime's kind, "enclave" when the control plane
// named none.
func (e Enclave) KindOrDefault() string {
	if e.IsVault() {
		return model.ClockKindVault
	}
	return model.ClockKindEnclave
}

// IsSGX reports whether the enclave runs the SGX runtime, whose clock
// endpoint lives on its core rather than on a manager API. Every vault
// does.
func (e Enclave) IsSGX() bool {
	return e.IsVault() || strings.EqualFold(e.TeeType, "sgx") || strings.EqualFold(e.TeeType, "mini")
}

// PollPath is where the enclave's runtime takes a floor.
func (e Enclave) PollPath() string {
	if e.IsSGX() {
		return "/clock/poll"
	}
	return "/api/v1/clock/poll"
}

// IdentitySource mints the attested-app headers for one call: the
// identity certificate (DER), and a quote proving it for the challenge.
type IdentitySource func(ctx context.Context, challenge []byte) (certDER, quote []byte, err error)

// Platform is the control-plane client.
type Platform struct {
	baseURL  string
	identity IdentitySource
	now      func() time.Time
	hc       *http.Client
}

// NewPlatform returns a client. now is the clock the challenge
// timestamp is taken from, which should be the trusted one: the control
// plane refuses a challenge more than a few minutes from its own time.
func NewPlatform(baseURL string, identity IdentitySource, now func() time.Time) *Platform {
	return &Platform{
		baseURL:  strings.TrimRight(baseURL, "/"),
		identity: identity, now: now,
		hc: &http.Client{Timeout: 20 * time.Second},
	}
}

// ErrNoIdentity means the monitor is not running on the platform, so it
// has no attested identity to call the control plane with.
var ErrNoIdentity = errors.New("clock: no attested app identity is available (not running on the platform)")

// challenge is 32 bytes: the Unix seconds, big-endian, then randomness.
func (p *Platform) challenge() ([]byte, error) {
	c := make([]byte, 32)
	binary.BigEndian.PutUint64(c[:8], uint64(p.now().Unix()))
	if _, err := rand.Read(c[8:]); err != nil {
		return nil, err
	}
	return c, nil
}

func (p *Platform) do(ctx context.Context, method, path string, body any, out any) (int, error) {
	if p.identity == nil {
		return 0, ErrNoIdentity
	}
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, p.baseURL+path, rdr)
	if err != nil {
		return 0, err
	}
	challenge, err := p.challenge()
	if err != nil {
		return 0, err
	}
	cert, quote, err := p.identity(ctx, challenge)
	if err != nil {
		return 0, fmt.Errorf("clock: attested identity: %w", err)
	}
	req.Header.Set("X-Privasys-App-Identity", base64.StdEncoding.EncodeToString(cert))
	req.Header.Set("X-Privasys-App-Challenge", base64.StdEncoding.EncodeToString(challenge))
	req.Header.Set("X-Privasys-App-Evidence", base64.StdEncoding.EncodeToString(quote))
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := p.hc.Do(req)
	if err != nil {
		return 0, fmt.Errorf("clock: %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode/100 != 2 {
		return resp.StatusCode, fmt.Errorf("clock: %s %s answered %d: %s",
			method, path, resp.StatusCode, truncate(strings.TrimSpace(string(raw)), 300))
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			return resp.StatusCode, fmt.Errorf("clock: %s %s: %w", method, path, err)
		}
	}
	return resp.StatusCode, nil
}

// VaultGroup is a vault constellation that still holds live keys, and which
// of its members the control plane gets an attested answer from.
type VaultGroup struct {
	ID        string        `json:"id"`
	Name      string        `json:"name"`
	Needed    int           `json:"needed"`
	Total     int           `json:"total"`
	Answering int           `json:"answering"`
	CheckedAt time.Time     `json:"checked_at"`
	Members   []VaultMember `json:"members"`
}

// VaultMember is one member of a group. ID is the one the enclave list uses.
type VaultMember struct {
	ID           string     `json:"id"`
	Name         string     `json:"name"`
	Answering    bool       `json:"answering"`
	FailingSince *time.Time `json:"failing_since,omitempty"`
	Reason       string     `json:"reason,omitempty"`
	// Lost is set by an operator who declared the member gone.
	Lost bool `json:"lost,omitempty"`
}

// Listing is the platform's answer about its fleet.
type Listing struct {
	Enclaves []Enclave
	// Groups is nil when the control plane did not say (one older than the
	// field, or one whose check could not run), and empty when there is none.
	Groups []VaultGroup
}

// Enclaves lists the active enclaves, each stamped with the current clock
// config version the list carries, and the vault groups.
func (p *Platform) Enclaves(ctx context.Context) (Listing, error) {
	var out struct {
		Current  *int64       `json:"clock_config_current_version"`
		Enclaves []Enclave    `json:"enclaves"`
		Groups   []VaultGroup `json:"vault_groups"`
	}
	if _, err := p.do(ctx, http.MethodGet, "/api/v1/platform/enclaves", nil, &out); err != nil {
		return Listing{}, err
	}
	if out.Current != nil {
		for i := range out.Enclaves {
			out.Enclaves[i].ClockConfigCurrent = *out.Current
			out.Enclaves[i].ClockConfigKnown = true
		}
	}
	return Listing{Enclaves: out.Enclaves, Groups: out.Groups}, nil
}

// quarantineBody is what a quarantine or a release carries.
type quarantineBody struct {
	Reason   string         `json:"reason"`
	Evidence map[string]any `json:"evidence,omitempty"`
}

// Quarantine asks the platform to stop serving an enclave's apps.
func (p *Platform) Quarantine(ctx context.Context, enclaveID, reason string, evidence map[string]any) (int, error) {
	return p.do(ctx, http.MethodPost, "/api/v1/platform/enclaves/"+url.PathEscape(enclaveID)+"/quarantine",
		quarantineBody{Reason: reason, Evidence: evidence}, nil)
}

// Release asks the platform to serve an enclave's apps again.
func (p *Platform) Release(ctx context.Context, enclaveID, reason string, evidence map[string]any) (int, error) {
	return p.do(ctx, http.MethodDelete, "/api/v1/platform/enclaves/"+url.PathEscape(enclaveID)+"/quarantine",
		quarantineBody{Reason: reason, Evidence: evidence}, nil)
}

// AttestationCredentials returns the attestation server the platform
// verifies quotes with, and a short-lived token for it. The monitor
// uses them to have each runtime's quote checked, with no secret of its
// own configured.
func (p *Platform) AttestationCredentials(ctx context.Context) (server, token string, expires time.Time, err error) {
	var out struct {
		AttestationToken          string `json:"attestation_token"`
		AttestationTokenExpiresAt int64  `json:"attestation_token_expires_at"`
		Constellation             struct {
			AttestationServer string `json:"attestation_server"`
		} `json:"constellation"`
	}
	if _, err = p.do(ctx, http.MethodGet, "/api/v1/keyvaults/operated", nil, &out); err != nil {
		return "", "", time.Time{}, err
	}
	if out.AttestationToken == "" || out.Constellation.AttestationServer == "" {
		return "", "", time.Time{}, errors.New("clock: the platform returned no attestation server or token")
	}
	if out.AttestationTokenExpiresAt > 0 {
		expires = time.Unix(out.AttestationTokenExpiresAt, 0)
	}
	return out.Constellation.AttestationServer, out.AttestationToken, expires, nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// App is one app as the control plane lists it to the monitor: where it
// is served and whether it is deployed. Nothing about its owners.
type App struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	DisplayName    string `json:"display_name"`
	AppType        string `json:"app_type"`
	Hostname       string `json:"hostname"`
	Deployed       bool   `json:"deployed"`
	ContainerState string `json:"container_state,omitempty"`
	// EnclaveID is the host the app's active deployment runs on. It is for
	// paging only, and never shown on any public or team-facing surface.
	EnclaveID string `json:"enclave_id,omitempty"`
	// The account the app belongs to, and whether its team lists it in
	// that account's directory.
	AccountID   string `json:"account_id,omitempty"`
	AccountSlug string `json:"account_slug,omitempty"`
	AccountName string `json:"account_name,omitempty"`
	Listed      bool   `json:"listed"`
	// PlannedWork is the work the platform is doing on the app now, or on
	// the host it runs on. Nil when there is none.
	PlannedWork *PlannedWork `json:"planned_work,omitempty"`
	// VaultKey says whether the app has a key in the vaults, and
	// VaultKeyExpiresAt when it ends (RFC 3339, empty when its age is not
	// known). VaultKey is nil from a control plane older than the field.
	VaultKey          *bool  `json:"vault_key,omitempty"`
	VaultKeyExpiresAt string `json:"vault_key_expires_at,omitempty"`
	// PullCredential says whether the app's image is pulled with a
	// credential of its own, and PullCredentialExpiresAt when that ends,
	// the same way. Nothing renews it: the app's owner registers a new one.
	PullCredential          *bool  `json:"pull_credential,omitempty"`
	PullCredentialExpiresAt string `json:"pull_credential_expires_at,omitempty"`
}

// PlannedWork is work the platform announced before it began.
type PlannedWork struct {
	ID       string    `json:"id"`
	StartsAt time.Time `json:"starts_at"`
	EndsAt   time.Time `json:"ends_at"`
}

// Covers reports whether the work is going on at now. Work longer than the
// platform would plan is ignored, not believed.
func (w *PlannedWork) Covers(now time.Time) bool {
	return w != nil && w.ID != "" && w.EndsAt.Sub(w.StartsAt) <= core.PlannedMax &&
		!now.Before(w.StartsAt) && now.Before(w.EndsAt)
}

// Apps lists every app on the platform (the app-status right). complete
// reports whether the control plane vouched for the list being the whole
// set, which is what lets a missing app be taken as deleted.
func (p *Platform) Apps(ctx context.Context) (apps []App, complete bool, err error) {
	var out struct {
		Apps     []App `json:"apps"`
		Complete bool  `json:"complete"`
	}
	if _, err := p.do(ctx, http.MethodGet, "/api/v1/platform/apps", nil, &out); err != nil {
		return nil, false, err
	}
	return out.Apps, out.Complete, nil
}

// TeamMember is one person on an app's team.
type TeamMember struct {
	Sub  string `json:"sub"`
	Name string `json:"name"`
	Role string `json:"role"`
}

// Team lists one app's team and support team (the app-status right).
func (p *Platform) Team(ctx context.Context, appID string) ([]TeamMember, error) {
	var out struct {
		Members []TeamMember `json:"members"`
	}
	if _, err := p.do(ctx, http.MethodGet, "/api/v1/platform/apps/"+url.PathEscape(appID)+"/team", nil, &out); err != nil {
		return nil, err
	}
	return out.Members, nil
}

// Notify asks the platform to put a notification in front of a person. It
// reports what the platform did: "sent", or "no-push-target" for someone
// with no wallet to reach.
func (p *Platform) Notify(ctx context.Context, sub, kind string, payload any) (string, error) {
	var out struct {
		Status string `json:"status"`
	}
	body := map[string]any{"sub": sub, "type": kind, "payload": payload}
	if _, err := p.do(ctx, http.MethodPost, "/api/v1/notify", body, &out); err != nil {
		return "", err
	}
	return out.Status, nil
}

// Call makes an authenticated call to the control plane as this attested
// app, and returns the status code: for the anchor of the checkpoints.
func (p *Platform) Call(ctx context.Context, method, path string, body, out any) (int, error) {
	return p.do(ctx, method, path, body, out)
}
