// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package journey

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"time"

	"github.com/Privasys/container-app-service-monitoring/internal/model"
)

// attestedTimeout bounds an attested step when the monitor sets none.
const attestedTimeout = 20 * time.Second

// attested runs an attested step: the app answers, below 500, in a session
// whose quote verified and whose build is the one the platform names.
func (e *Engine) attested(ctx context.Context, s *model.Step, sr model.StepResult, begin time.Time) (model.StepResult, *stepFailure) {
	finish := func() { sr.DurationMs = int(e.now().Sub(begin) / time.Millisecond) }
	fail := func(class, detail string) (model.StepResult, *stepFailure) {
		finish()
		sr.OK = false
		sr.Detail = detail
		return sr, &stepFailure{class: class, detail: detail}
	}
	u, err := url.Parse(s.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return fail(model.ErrClassPolicy, "an attested step needs an https URL")
	}
	if e.Egress != nil {
		if err := e.Egress.Check(u.Host); err != nil {
			return fail(model.ErrClassPolicy, err.Error())
		}
	}
	if e.Attester == nil {
		return fail(model.ErrClassPolicy, "this monitor has no attestation verifier, so it cannot check the app's build")
	}
	timeout := attestedTimeout
	if dl, ok := ctx.Deadline(); ok {
		if left := time.Until(dl); left < timeout {
			timeout = left
		}
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	if u.RawQuery != "" {
		path += "?" + u.RawQuery
	}
	got, err := e.Attester.Attest(ctx, s.App, u.Host, path, timeout)
	if err != nil {
		var ae *AttestError
		if errors.As(err, &ae) {
			return fail(ae.Class, ae.Detail)
		}
		return fail(model.ErrClassConnect, err.Error())
	}
	status := got.Status
	sr.Status = status
	noteGroup(&sr, got.Group, true)
	finish()
	expect := s.ExpectStatus
	if len(expect) == 0 && status >= 500 {
		return fail(model.ErrClassStatus, fmt.Sprintf("the app answered %d in an attested session", status))
	}
	if len(expect) > 0 && !contains(expect, status) {
		return fail(model.ErrClassStatus, fmt.Sprintf("the app answered %d in an attested session, expected %s", status, statusList(expect)))
	}
	sr.OK = true
	return sr, nil
}
