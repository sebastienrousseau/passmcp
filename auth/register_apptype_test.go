// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

package auth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// The 2026-07-28 client-registration specification: a client MUST specify
// an appropriate application_type during dynamic registration, because
// omitting it defaults to "web" under OpenID Connect and the server then
// applies web redirect rules to a native client's loopback redirect.
func TestDynamicRegistrationSendsApplicationType(t *testing.T) {
	cases := []struct {
		name     string
		metadata ClientMetadata
		want     string
	}{
		{"loopback redirect is native", ClientMetadata{RedirectURIs: []string{"http://127.0.0.1:8765/callback"}}, "native"},
		{"localhost redirect is native", ClientMetadata{RedirectURIs: []string{"http://localhost/cb"}}, "native"},
		{"ipv6 loopback is native", ClientMetadata{RedirectURIs: []string{"http://[::1]:9000/cb"}}, "native"},
		{"private scheme is native", ClientMetadata{RedirectURIs: []string{"com.example.app:/cb"}}, "native"},
		{"https redirect is web", ClientMetadata{RedirectURIs: []string{"https://app.example/cb"}}, "web"},
		{"mixed is web", ClientMetadata{RedirectURIs: []string{"http://127.0.0.1/cb", "https://app.example/cb"}}, "web"},
		{"no redirect is web", ClientMetadata{GrantTypes: []string{"client_credentials"}}, "web"},
		{"explicit value is kept", ClientMetadata{ApplicationType: "native", RedirectURIs: []string{"https://app.example/cb"}}, "native"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got map[string]any
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewDecoder(r.Body).Decode(&got)
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write([]byte(`{"client_id":"c1"}`))
			}))
			defer srv.Close()
			r := &Registrar{Client: srv.Client()}
			if _, err := r.dynamicRegister(context.Background(), srv.URL, RegistrationOptions{Metadata: tc.metadata}); err != nil {
				t.Fatal(err)
			}
			if got["application_type"] != tc.want {
				t.Fatalf("application_type = %v, want %q", got["application_type"], tc.want)
			}
		})
	}
}
