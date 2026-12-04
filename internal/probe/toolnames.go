// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

package probe

import (
	"fmt"
	"sort"

	"satellion.com/passmcp"
)

// maxToolName is the longest tool name the specification recommends.
const maxToolName = 128

// toolNameChar reports whether r is one of the characters the
// specification says a tool name should be limited to: ASCII letters,
// digits, underscore, hyphen and dot.
func toolNameChar(r rune) bool {
	return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' ||
		r == '_' || r == '-' || r == '.'
}

// toolNameProblem says what is wrong with name, or "" when nothing is.
func toolNameProblem(name string) string {
	switch {
	case name == "":
		return "empty"
	case len(name) > maxToolName:
		return fmt.Sprintf("%d characters", len(name))
	}
	for _, r := range name {
		if !toolNameChar(r) {
			return fmt.Sprintf("contains %q", r)
		}
	}
	return ""
}

// checkToolNames is the catalog.tools.names verdict. The tools page of the
// specification says a name SHOULD be 1 to 128 characters drawn from
// A-Z, a-z, 0-9, _, - and . — the set every client, gateway and model
// provider can carry unchanged. A name outside it is renamed, rejected or
// silently dropped somewhere between this server and a model, and which one
// depends on the client.
func checkToolNames(s *Session, tools []passmcp.Tool) Finding {
	c := s.check("catalog.tools.names", "Tool names use the recommended characters and length")
	var bad []string
	for _, t := range tools {
		if p := toolNameProblem(t.Name); p != "" {
			bad = append(bad, fmt.Sprintf("%q (%s)", truncate(t.Name, 64), p))
		}
	}
	if len(bad) == 0 {
		return c.pass(fmt.Sprintf("all %d within 1-%d characters of A-Z a-z 0-9 _ - .", len(tools), maxToolName))
	}
	sort.Strings(bad)
	return c.ev(bad...).warn(
		fmt.Sprintf("%s outside the recommended form: %s", plural(len(bad), "tool name"), list(bad)),
		"name tools with 1 to 128 characters from A-Z, a-z, 0-9, underscore, hyphen and dot. Clients and model providers that cannot carry other characters rename or drop the tool, so an agent may never see it under the name the server answers to")
}
