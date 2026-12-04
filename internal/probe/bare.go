// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

package probe

import (
	"encoding/json"

	"satellion.com/passmcp"
	"satellion.com/passmcp/transport"
)

// The bare transport carries the probes that must not hold the operator's
// credentials: a made-up token, another resource's token, no token at all
// (ADR-0001). It is built before the run knows which revision the server
// speaks, and statelessProbe puts its dialect back after asking. So against
// a 2026-07-28 server those probes went out without the _meta the revision
// requires, as an initialize it removed, and a conformant server refused
// them as malformed (HTTP 400) or unknown (HTTP 404) before ever looking at
// the credential. A refusal for the wrong reason reads as "not accepted"
// and hides exactly what the probe exists to catch.

// bareDialect switches the bare transport to the revision the server
// speaks for the length of one probe, and returns what restores it.
func bareDialect(s *Session) (restore func()) {
	tr := s.Bare
	prev := tr.Dialect()
	if !s.Stateless() {
		return func() {}
	}
	caps, _ := json.Marshal(struct{}{})
	tr.SetDialect(&transport.Stateless{
		ProtocolVersion: passmcp.StatelessVersions[0],
		ClientInfo:      transport.Implementation{Name: "passmcp", Version: s.Opts.Version},
		Capabilities:    caps,
	})
	return func() { tr.SetDialect(prev) }
}

// bareAuthRequest is the request a credential probe sends: one every
// server answers when it accepts the credential. On a handshake revision
// that is initialize; on the stateless revision, which removed initialize,
// it is server/discover.
func bareAuthRequest(s *Session, id int64) *transport.Request {
	if s.Stateless() {
		return &transport.Request{JSONRPC: "2.0", ID: &id, Method: "server/discover", Params: json.RawMessage(`{}`)}
	}
	return &transport.Request{JSONRPC: "2.0", ID: &id, Method: "initialize", Params: initParams(s)}
}
