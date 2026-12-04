// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

package probe

import (
	"net/http"
	"strings"
	"testing"
)

// The unauthenticated catalogue probe runs on the bare transport. Against
// a 2026-07-28 server it must speak that revision, required _meta
// included, or a conformant server refuses it with HTTP 400 and an open
// catalogue goes unreported. The stateless fake serves its tools to anyone
// and refuses requests without _meta, as the revision requires.
func TestUnauthenticatedToolsSpeaksStateless(t *testing.T) {
	f := specFinding(t, statelessOpts{}, "auth.unauthenticated_tools")
	if strings.Contains(f.Detail, "HTTP 400") {
		t.Fatalf("the probe was refused as malformed, so the exposure went unseen: %s %q", f.Status, f.Detail)
	}
	if f.Status == Pass || f.Status == Info || f.Status == Skip {
		t.Fatalf("an open stateless catalogue was not reported: %s %q", f.Status, f.Detail)
	}
}

// protectedStateless is a 2026-07-28 server behind the full fake's
// authorization: protected resource metadata, an authorization server and
// a token gate in front of the stateless fake.
func protectedStateless(t *testing.T) *fakeServer {
	t.Helper()
	f := newFakeServer(t)
	f.q.mcp = statelessFake(t, statelessOpts{}).Config.Handler
	return f
}

// A server on 2026-07-28 that accepts a made-up token is the Critical
// finding auth.rejects_garbage exists for. The probe used to send
// initialize, which that revision removed, so the server answered 404 and
// the acceptance was reported as an odd status.
func TestRejectsGarbageOnStateless(t *testing.T) {
	f := protectedStateless(t)
	f.q.garbageStatus = http.StatusOK
	s, fs := run(t, f, ccCreds(), nil)
	if !s.Stateless() {
		t.Fatalf("the run did not detect the stateless revision")
	}
	expect(t, fs, "auth.rejects_garbage", Fail, "accepted a made-up bearer token")
	if fs["auth.rejects_garbage"].Severity != Critical {
		t.Errorf("severity %s", fs["auth.rejects_garbage"].Severity)
	}

	_, fs = run(t, protectedStateless(t), ccCreds(), nil)
	expect(t, fs, "auth.rejects_garbage", Pass, "401")
}

// The same for a token minted for another resource.
func TestWrongAudienceOnStateless(t *testing.T) {
	f := protectedStateless(t)
	f.q.wrongAudience = "aud-other-resource"
	f.q.wrongAudienceAccepted = true
	cr := ccCreds()
	cr.WrongAudienceToken = "aud-other-resource"
	_, fs := run(t, f, cr, nil)
	expect(t, fs, "auth.wrong_audience", Fail, "accepted a token issued for a different resource")
}

// The statelessness probe opens two fresh connections of its own. On a
// protected server they must carry the operator's credentials, or the
// first request is refused and the check never runs.
func TestStatelessnessCarriesCredentials(t *testing.T) {
	_, fs := run(t, protectedStateless(t), ccCreds(), nil)
	if st := fs["resilience.stateless"].Status; st != Pass {
		t.Fatalf("resilience.stateless: %s %q", st, fs["resilience.stateless"].Detail)
	}
}
