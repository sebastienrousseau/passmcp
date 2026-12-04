// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

package probe

import (
	"net/http"
	"strings"
	"testing"
)

// specFinding runs a stateless diagnostic against a fake tuned by o and
// returns the finding with the given id.
func specFinding(t *testing.T, o statelessOpts, id string) Finding {
	t.Helper()
	s := runStateless(t, statelessFake(t, o), nil)
	f, ok := findingByID(s, id)
	if !ok {
		t.Fatalf("%s is missing", id)
	}
	return f
}

// The 2026-07-28 basic protocol: a request missing a required _meta field
// MUST be rejected with -32602, and over HTTP with status 400.
func TestMetaRequired(t *testing.T) {
	cases := []struct {
		name   string
		o      statelessOpts
		status Status
		want   string
	}{
		{"conformant", statelessOpts{}, Pass, "-32602"},
		{"answers anyway", statelessOpts{metaLenient: true}, Fail, "assumed capabilities"},
		{"wrong code", statelessOpts{metaCode: -32600}, Fail, "-32600"},
		{"wrong status", statelessOpts{metaStatus: http.StatusOK}, Warn, "HTTP 200"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := specFinding(t, tc.o, "protocol.meta_required")
			if f.Status != tc.status || !strings.Contains(f.Detail, tc.want) {
				t.Fatalf("got %s %q, want %s containing %q", f.Status, f.Detail, tc.status, tc.want)
			}
		})
	}
}

// Every 2026-07-28 result carries resultType; a client must treat an
// unrecognised value as invalid.
func TestResultType(t *testing.T) {
	cases := []struct {
		name   string
		rt     string
		status Status
		sev    Severity
		want   string
	}{
		{"complete", "", Pass, "", `"complete"`},
		{"absent", "omit", Fail, Minor, "no resultType"},
		{"unknown", "finished", Fail, Major, `"finished"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := specFinding(t, statelessOpts{discoverResultType: tc.rt}, "protocol.result_type")
			if f.Status != tc.status || f.Severity != tc.sev || !strings.Contains(f.Detail, tc.want) {
				t.Fatalf("got %s/%s %q, want %s/%s containing %q", f.Status, f.Severity, f.Detail, tc.status, tc.sev, tc.want)
			}
		})
	}
}

// Both checks are about the stateless envelope, so on a handshake revision
// they are named and skipped rather than left out.
func TestSpecRequestChecksSkipOnHandshake(t *testing.T) {
	_, fs := run(t, newFakeServer(t), ccCreds(), nil)
	for _, id := range []string{"protocol.meta_required", "protocol.result_type"} {
		if f, ok := fs[id]; !ok || f.Status != Skip {
			t.Errorf("%s = %+v, want skip", id, f)
		}
	}
}
