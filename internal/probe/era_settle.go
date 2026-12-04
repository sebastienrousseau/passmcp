// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

package probe

import (
	"context"
	"errors"
	"net/http"

	"satellion.com/passmcp"
	"satellion.com/passmcp/transport"
)

// settleEra decides which generation the server speaks, before anything
// depends on the answer. It is credential-free and costs one request.
//
// Under the handshake revisions the era was implicit: initialize either
// worked or it did not. The stateless revision removed initialize, so a
// diagnostic that opens with one learns nothing from a server that speaks
// it — the refusal is about the missing method, not about authorization.
//
// A protected server challenges that request like any other, so a 401 or
// 403 defers the decision: it is settled again once the auth phase holds a
// token, on the operator's client, before anything depends on it. Reading
// the challenge as "not stateless" sent initialize to every protected
// 2026-07-28 server, which refused it, and the run stopped there.
func (s *Session) settleEra(ctx context.Context) {
	if s.Era != nil || s.Opts.SkipEraCheck {
		return
	}
	tr, phase := s.Bare, "discovery"
	if s.eraDeferred {
		s.eraDeferred = false
		if h, ok := s.Client.HTTP(); ok {
			tr, phase = h, "auth"
		}
	}
	if disc, ok := statelessProbe(ctx, s, tr, phase); ok {
		s.Era = &passmcp.Negotiation{
			Era: passmcp.EraStateless, Version: passmcp.StatelessVersions[0], Discovered: disc,
			Reason: "it answered a stateless request",
		}
		return
	}
	if s.eraDeferred {
		return
	}
	s.Era = &passmcp.Negotiation{Era: passmcp.EraSession, Reason: "it did not answer a stateless request"}
}

// isAuthChallenge reports a refusal for missing or insufficient
// credentials.
func isAuthChallenge(err error) bool {
	var he *transport.HTTPStatusError
	return errors.As(err, &he) &&
		(he.StatusCode == http.StatusUnauthorized || he.StatusCode == http.StatusForbidden)
}
