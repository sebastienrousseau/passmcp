// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

package probe

import (
	"fmt"
	"time"

	"satellion.com/passmcp/spec/controls"
)

type check struct {
	s     *Session
	f     Finding
	from  int
	start time.Time
}

func (s *Session) check(id, title string) *check {
	return &check{s: s, f: Finding{ID: id, Title: title}, from: s.Opts.Recorder.Count(), start: time.Now()}
}

func (c *check) done(st Status, sev Severity, detail, advice string) Finding {
	c.f.Status, c.f.Severity, c.f.Detail, c.f.Advice = st, sev, oneLine(detail), advice
	c.f.DocURL = DocURL(c.f.ID)
	c.f.Controls = controls.For(c.f.ID)
	c.f.Duration = Millis(time.Since(c.start))
	if to := c.s.Opts.Recorder.Count(); to > c.from {
		if to-c.from == 1 {
			c.f.Evidence = append(c.f.Evidence, fmt.Sprintf("req#%d", to))
		} else {
			c.f.Evidence = append(c.f.Evidence, fmt.Sprintf("req#%d-%d", c.from+1, to))
		}
	}
	return enforceEvidence(c.f)
}

func (c *check) pass(detail string) Finding                  { return c.done(Pass, "", detail, "") }
func (c *check) info(detail string) Finding                  { return c.done(Info, "", detail, "") }
func (c *check) skip(reason string) Finding                  { return c.done(Skip, "", reason, "") }
func (c *check) warn(detail, advice string) Finding          { return c.done(Warn, Minor, detail, advice) }
func (c *check) fail(sev Severity, d, advice string) Finding { return c.done(Fail, sev, d, advice) }
func (c *check) ev(items ...string) *check                   { c.f.Evidence = append(c.f.Evidence, items...); return c }
