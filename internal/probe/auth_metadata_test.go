// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

package probe

import "testing"

// RFC 9207 under the 2026-07-28 authorization specification: an
// authorization server SHOULD put iss in its authorization responses and
// MUST advertise authorization_response_iss_parameter_supported when it
// does. A SHOULD, so its absence is a warning.
func TestIssParameterAdvertised(t *testing.T) {
	f := newFakeServer(t)
	_, fs := run(t, f, ccCreds(), nil)
	expect(t, fs, "discovery.as.iss", Warn, "not advertised")

	f = newFakeServer(t)
	f.q.asExtra = map[string]any{"authorization_response_iss_parameter_supported": true}
	_, fs = run(t, f, ccCreds(), nil)
	expect(t, fs, "discovery.as.iss", Pass, "true")

	// No authorization endpoint, no authorization response: nothing for
	// iss to travel in.
	f = newFakeServer(t)
	f.q.asExtra = map[string]any{"authorization_endpoint": ""}
	_, fs = run(t, f, ccCreds(), nil)
	expect(t, fs, "discovery.as.iss", Skip, "no authorization_endpoint")
}

// Dynamic Client Registration is deprecated by 2026-07-28 in favour of
// Client ID Metadata Documents. Offered alone it still works, so it is a
// warning; offered beside CIMD it is backwards compatibility and passes.
func TestDynamicRegistrationAloneIsDeprecated(t *testing.T) {
	f := newFakeServer(t)
	_, fs := run(t, f, ccCreds(), nil)
	expect(t, fs, "discovery.registration", Warn, "deprecates")

	f = newFakeServer(t)
	f.q.asCIMD = true
	_, fs = run(t, f, ccCreds(), nil)
	expect(t, fs, "discovery.registration", Pass, "dynamic registration also available")
}
