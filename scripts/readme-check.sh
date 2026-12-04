#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
# SPDX-License-Identifier: GPL-3.0-only
#
# Fail unless README.md follows the portfolio README template (AGENTS.md
# §7.3): a centred plain-text h1, the template's second-level headings in
# the template's order, no unresolved {{UPPER_SNAKE_CASE}} variable outside
# code, and the family's badge row: seven shields.io badges in the family's
# order, all for-the-badge, the toolchain badge naming go.mod's floor,
# followed by the demo block showing .github/demo.gif (§7.1.1), and every
# message the Troubleshooting table quotes still in the source. The
# heading list is the template's; update both together.
#
#   scripts/readme-check.sh [README.md]
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
readme="${1:-README.md}"
[ -f "${readme}" ] || { echo "readme-check: ${readme} not found" >&2; exit 1; }

project=$(sed -n 's|^<h1 align="center">\([^<]*\)</h1>$|\1|p' "${readme}" | head -1)
[ -n "${project}" ] || { echo "readme-check: no centred plain-text <h1 align=\"center\">name</h1>" >&2; exit 1; }

expected=$(cat <<LIST
Contents
Install
Requirements
Quick Start
The ${project} ecosystem
Capabilities at a glance
Ecosystem comparison
Benchmarks
Features
Configuration
Examples
When not to use ${project}
Development
Security
Documentation
Stability guarantees
License
LIST
)

# Second-level headings and template tokens, both outside fenced code.
outside_code=$(awk '/^[[:space:]]*(```|~~~)/ { fence = !fence; next } !fence' "${readme}")
actual=$(sed -n 's/^## //p' <<<"${outside_code}")
if [ "${actual}" != "${expected}" ]; then
  echo "readme-check: second-level headings differ from the template:" >&2
  diff <(echo "${expected}") <(echo "${actual}") >&2 || true
  exit 1
fi

# Inline code is content too: strip it before looking for variables.
# shellcheck disable=SC2001,SC2016 # a regex substitution with literal backticks
tokens=$(sed 's/`[^`]*`//g' <<<"${outside_code}" | grep -oE '\{\{ *[A-Z][A-Z0-9_]* *\}\}' || true)
[ -z "${tokens}" ] || { echo "readme-check: unresolved template variables: ${tokens}" >&2; exit 1; }

# The badge row: every shields.io image, in order, by its alt text.
badges=$(grep -o '<img src="https://img.shields.io/[^"]*" alt="[^"]*"' "${readme}" || true)
alts=$(grep -o 'alt="[^"]*"' <<<"${badges}" | cut -d'"' -f2 || true)
floor=$(sed -n 's/^go \([0-9.]*\)$/\1/p' go.mod)
expected_alts=$(cat <<LIST
Build
Coverage
Release
Docs
OpenSSF Scorecard
License: $(sed -n 's/^license: //p' CITATION.cff)
Go ${floor}+
LIST
)
if [ "${alts}" != "${expected_alts}" ]; then
  echo "readme-check: the badge row differs from the family's seven badges:" >&2
  diff <(echo "${expected_alts}") <(echo "${alts}") >&2 || true
  exit 1
fi
if grep -v 'style=for-the-badge' <<<"${badges}" >&2; then
  echo "readme-check: every badge must be style=for-the-badge" >&2
  exit 1
fi
grep -q "img.shields.io/badge/go-${floor}%2B-" <<<"${badges}" || {
  echo "readme-check: the toolchain badge does not state go.mod's floor, ${floor}" >&2
  exit 1
}

# The visual demo (AGENTS.md §7.1.1): the template's demo block directly
# under the badge row, with alt text, pointing at a GIF that is committed.
demo_block='^  <img src="\.github/demo\.gif" alt="[^"][^"]*" width="100%" />$'
demo_line=$(grep -n "${demo_block}" "${readme}" | head -1 | cut -d: -f1 || true)
last_badge=$(grep -n '<img src="https://img.shields.io/' "${readme}" | tail -1 | cut -d: -f1 || true)
contents=$(grep -n '^## Contents$' "${readme}" | head -1 | cut -d: -f1 || true)
if [ -z "${demo_line}" ] || [ -z "${last_badge}" ] || [ -z "${contents}" ] ||
  [ "${demo_line}" -lt "${last_badge}" ] || [ "${demo_line}" -gt "${contents}" ]; then
  echo "readme-check: no demo block under the badge row:" >&2
  echo '  <img src=".github/demo.gif" alt="what the demo shows" width="100%" />' >&2
  exit 1
fi
[ -f .github/demo.gif ] || { echo "readme-check: .github/demo.gif is missing; run make demo" >&2; exit 1; }

# The Troubleshooting table quotes what passmcp prints, so a reader can
# search for it. Every backtick-quoted message in its Error Message column
# must appear verbatim in a tracked, non-test .go file outside testdata. A
# row quotes the fixed text of a message, never an example built from a
# format string: `unknown setting`, not `unknown setting "rsp"`, which
# would match nothing. There is no ignore list; a row that cannot be
# matched is reworded to the real text.
bt='`'
messages=$(awk '
  /^### Troubleshooting$/ { in_table = 1; next }
  in_table && /^#/ { exit }
  in_table && /^\| `/ { split($0, cols, " \\| "); print cols[1] }
' "${readme}" | grep -oE "${bt}[^${bt}]+${bt}" | tr -d "${bt}" || true)
[ -n "${messages}" ] || { echo "readme-check: no quoted messages found in the Troubleshooting table" >&2; exit 1; }
missing=0
while IFS= read -r message; do
  if ! git grep -qF -e "${message}" -- '*.go' ':!:*_test.go' ':!:**/testdata/**'; then
    echo "readme-check: Troubleshooting quotes \"${message}\", which no non-test .go file contains" >&2
    missing=1
  fi
done <<<"${messages}"
[ "${missing}" -eq 0 ] || exit 1

echo "readme-check: ${readme} follows the template (${project})"
