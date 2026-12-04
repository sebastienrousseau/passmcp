// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

package probe

import (
	"encoding/json"
	"fmt"
	"net/http"

	"satellion.com/passmcp/transport"
)

// Two rules of the 2026-07-28 revision about the envelope of every
// exchange rather than about any one method.
//
// A request carries its protocol version and the client's capabilities in
// params._meta, and one missing either is malformed: the server MUST answer
// -32602, and over HTTP with status 400. A server that answers anyway is
// guessing at capabilities the client never declared, which is the
// connection state the revision removed, put back by assumption.
//
// A result carries resultType. Clients read an absent one as "complete" so
// that older servers keep working, and MUST treat a value they do not
// recognise as invalid. The first is a server that has not moved to the
// revision it claims; the second is a server every conforming client
// rejects.

// metaRequiredVersion is the version the malformed request claims: the
// one the run negotiated, so the only thing wrong with it is the missing
// field.
func metaRequiredVersion(s *Session) string {
	if s.Era != nil && s.Era.Version != "" {
		return s.Era.Version
	}
	return transport.V20260728
}

// probeMetaRequired is the protocol.meta_required verdict: a request whose
// _meta lacks clientCapabilities is refused with -32602 and HTTP 400.
func probeMetaRequired(s *Session, raw rawProbe, live string) Finding {
	c := s.check("protocol.meta_required", "A request without its required _meta is rejected")
	if !s.Stateless() {
		return c.skip("_meta carries the protocol version and capabilities only on the stateless revision; the handshake revisions negotiate them once")
	}
	version := metaRequiredVersion(s)
	params, _ := json.Marshal(map[string]any{
		"_meta": map[string]any{transport.MetaProtocolVersion: version},
	})
	id := s.nextID()
	rep, err := raw("missing _meta field", rawSend{
		Request:     &transport.Request{JSONRPC: "2.0", ID: &id, Method: live, Params: params},
		SkipDialect: true,
		// The routing headers stay correct, so the one thing wrong with the
		// request is the missing field. Without them a server could answer
		// -32020 for the header and the probe would learn nothing about
		// _meta.
		Headers: map[string]string{
			transport.HeaderMethod:          live,
			transport.HeaderProtocolVersion: version,
		},
	})
	return metaRequiredVerdict(c, rep, err)
}

// metaRequiredVerdict grades the reply to the malformed request.
func metaRequiredVerdict(c *check, rep rawReply, err error) Finding {
	const advice = "reject a request whose _meta lacks " + transport.MetaProtocolVersion +
		" or " + transport.MetaClientCapabilities + " with JSON-RPC -32602 (Invalid params) and, over HTTP, status 400"
	switch {
	case err != nil:
		return c.warn("request failed: "+err.Error(), "")
	case rep.Response == nil && rep.HTTP && rep.Status == http.StatusBadRequest:
		return c.warn("HTTP 400 with no JSON-RPC error in the body", advice)
	case rep.Response == nil:
		return c.fail(Minor, "no JSON-RPC answer to a request missing "+transport.MetaClientCapabilities, advice)
	case rep.Response.Error == nil:
		return c.fail(Minor, "answered a request that declared no "+transport.MetaClientCapabilities+
			": the server assumed capabilities the client never sent", advice)
	case rep.Response.Error.Code != -32602:
		return c.fail(Minor, fmt.Sprintf("JSON-RPC error %d (%s); -32602 expected",
			rep.Response.Error.Code, truncate(rep.Response.Error.Message, 80)), advice)
	case rep.HTTP && rep.Status != http.StatusBadRequest:
		return c.warn(fmt.Sprintf("-32602 with HTTP %d; the Streamable HTTP binding requires 400", rep.Status), advice)
	default:
		return c.pass("-32602 for a request missing " + transport.MetaClientCapabilities)
	}
}

// knownResultTypes are the values a client can act on: the two the base
// protocol defines, and the one the Tasks extension adds.
var knownResultTypes = map[string]bool{
	transport.ResultComplete:      true,
	transport.ResultInputRequired: true,
	"task":                        true,
}

// probeResultType is the protocol.result_type verdict: a result says what
// kind of result it is, in a value a client recognises.
func probeResultType(s *Session, raw rawProbe, live string, liveParams any) Finding {
	c := s.check("protocol.result_type", "Results carry a resultType")
	if !s.Stateless() {
		return c.skip("resultType was added by the stateless revision; earlier results do not carry one")
	}
	id := s.nextID()
	rep, err := raw("result type", rawSend{
		Request: &transport.Request{JSONRPC: "2.0", ID: &id, Method: live, Params: liveJSON(liveParams)},
	})
	if err != nil || rep.Response == nil || rep.Response.Error != nil || len(rep.Response.Result) == 0 {
		// protocol.ping already reports a liveness call that fails.
		return c.skip(live + " did not return a result to read")
	}
	var r struct {
		ResultType *string `json:"resultType"`
	}
	if json.Unmarshal(rep.Response.Result, &r) != nil {
		return c.fail(Minor, live+" result is not a JSON object", "return a JSON object as every result")
	}
	switch {
	case r.ResultType == nil:
		return c.fail(Minor, live+" result carries no resultType",
			`include "resultType":"complete" in every result. Clients fall back to reading an absent value as complete, but the revision requires it, and an absent one is how an older server looks`)
	case !knownResultTypes[*r.ResultType]:
		return c.ev(truncate(*r.ResultType, 80)).fail(Major,
			fmt.Sprintf("%s result has resultType %q, which no revision defines", live, truncate(*r.ResultType, 80)),
			`use "complete", or "input_required" for a result that needs client input. A conforming client must treat any other value as invalid, so it rejects this result`)
	default:
		return c.pass(fmt.Sprintf("%s result has resultType %q", live, *r.ResultType))
	}
}
