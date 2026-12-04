// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

package passmcp

import (
	"errors"
	"testing"

	"satellion.com/passmcp/auth"
)

// RFC 9207 under the 2026-07-28 authorization specification: the iss on
// the redirect is compared with the issuer the code was requested from by
// simple string comparison, with no normalisation of any kind before it.
// "https://as.example" and "https://as.example/" are different issuers.
func TestCheckIssuerIsExact(t *testing.T) {
	result := func(issuer string, advertised bool) *ConnectResult {
		return &ConnectResult{Discovery: &Discovery{Server: &auth.ServerMetadata{
			Issuer: issuer, AuthorizationResponseIssParameterSupported: advertised,
		}}}
	}
	c := &Client{}
	cases := []struct {
		name     string
		issuer   string
		adv      bool
		iss      string
		mismatch bool
	}{
		{"identical", "https://as.example/tenant", true, "https://as.example/tenant", false},
		{"trailing slash added", "https://as.example/tenant", true, "https://as.example/tenant/", true},
		{"trailing slash removed", "https://as.example/", true, "https://as.example", true},
		{"case differs", "https://as.example", true, "https://AS.example", true},
		{"other issuer", "https://as.example", false, "https://evil.example", true},
		{"absent but advertised", "https://as.example", true, "", true},
		{"absent and not advertised", "https://as.example", false, "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := c.checkIssuer(result(tc.issuer, tc.adv), tc.iss)
			if got := errors.Is(err, ErrIssuerMismatch); got != tc.mismatch {
				t.Fatalf("checkIssuer(%q, %q) = %v, want mismatch=%v", tc.issuer, tc.iss, err, tc.mismatch)
			}
		})
	}
}
