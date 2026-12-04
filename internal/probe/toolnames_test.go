// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

package probe

import (
	"strings"
	"testing"
)

// The tools page of the 2026-07-28 specification: a name SHOULD be 1 to
// 128 characters of A-Z, a-z, 0-9, _, - and . — a SHOULD, so a warning.
func TestToolNames(t *testing.T) {
	cases := []struct {
		name   string
		tool   string
		status Status
		want   string
	}{
		{"conformant", "t0.lookup_v2-beta", Pass, "within 1-128"},
		{"space", "t0 lookup", Warn, `contains ' '`},
		{"comma", "t0,lookup", Warn, `contains ','`},
		{"non-ascii", "t0_été", Warn, `contains 'é'`},
		{"too long", "t" + strings.Repeat("a", 128), Warn, "129 characters"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := specFinding(t, statelessOpts{toolName: tc.tool}, "catalog.tools.names")
			if f.Status != tc.status || !strings.Contains(f.Detail, tc.want) {
				t.Fatalf("got %s %q, want %s containing %q", f.Status, f.Detail, tc.status, tc.want)
			}
		})
	}
}

func TestToolNameProblemEmpty(t *testing.T) {
	if got := toolNameProblem(""); got != "empty" {
		t.Fatalf("toolNameProblem(\"\") = %q", got)
	}
}
