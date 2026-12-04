// SPDX-FileCopyrightText: 2026 Sebastien Rousseau <sebastienrousseau@users.noreply.github.com>
// SPDX-License-Identifier: GPL-3.0-only

package probe

import (
	"errors"
	"strings"

	"satellion.com/passmcp/auth"
)

// metadataFailure explains why no authorization server produced usable
// metadata: the detail, the advice and the reason the run is blocked. A
// refusal, a document that names another issuer and a document that is
// missing are three different problems, and the operator needs to be told
// which one happened.
func metadataFailure(errs []error) (detail, advice, blocked string) {
	if pe := firstPolicyError(errs); pe != nil {
		return pe.Error(),
			"the server named an authorization server passmcp will not talk to; fix the metadata, or re-run with --insecure-allow-http-auth / --insecure-allow-private-hosts if you trust this endpoint",
			"the authorization server this resource names was refused as unsafe"
	}
	var mm *auth.IssuerMismatchError
	for _, err := range errs {
		if errors.As(err, &mm) {
			return mm.Error(),
				"serve metadata whose issuer is exactly the URL listed in authorization_servers (RFC 8414 §3.3), or list the issuer the metadata names",
				"the authorization server metadata names another issuer"
		}
	}
	msgs := make([]string, len(errs))
	for i, err := range errs {
		msgs[i] = err.Error()
	}
	return "no authorization server published metadata: " + strings.Join(msgs, "; "),
		"serve /.well-known/oauth-authorization-server or /.well-known/openid-configuration",
		"authorization server metadata is not discoverable"
}

// serverMetadataFindings checks what the authorization server metadata
// offers a client: PKCE, grant types and a way to register.
func serverMetadataFindings(s *Session, md *auth.ServerMetadata) []Finding {
	var out []Finding
	c := s.check("discovery.as.pkce", "PKCE S256 advertised")
	switch {
	case len(md.CodeChallengeMethodsSupported) == 0:
		out = append(out, c.warn("code_challenge_methods_supported is absent", "advertise S256; MCP clients must use PKCE"))
	case contains(md.CodeChallengeMethodsSupported, "S256"):
		out = append(out, c.pass("S256"))
	default:
		out = append(out, c.fail(Major, "S256 not supported: "+strings.Join(md.CodeChallengeMethodsSupported, ","), "support S256"))
	}
	c = s.check("discovery.as.grants", "Grant types advertised")
	if len(md.GrantTypesSupported) == 0 {
		out = append(out, c.info("grant_types_supported absent (defaults apply)"))
	} else {
		out = append(out, c.info(strings.Join(md.GrantTypesSupported, ", ")))
	}
	out = append(out, issParameterFinding(s, md))
	c = s.check("discovery.registration", "Client registration path")
	switch {
	case md.ClientIDMetadataDocumentSupported:
		out = append(out, c.pass("client ID metadata documents supported"+dcrNote(md)))
	case md.RegistrationEndpoint != "":
		// Deprecated by 2026-07-28 (client-registration, PR #2858) and kept
		// until at least the first revision on or after 2027-07-28. Still a
		// working path, so a warning rather than a failure.
		out = append(out, c.warn("only dynamic client registration is offered, at "+md.RegistrationEndpoint+", which 2026-07-28 deprecates in favour of Client ID Metadata Documents",
			"advertise client_id_metadata_document_supported: true and accept HTTPS client ids that point at a metadata document. Dynamic registration stays in the specification for at least twelve months, so keep it for older clients while adding the replacement"))
	default:
		out = append(out, c.warn("neither CIMD nor dynamic registration offered", "agents will need pre-registered client ids; passmcp uses --client-id"))
	}
	return out
}

// issParameterFinding is the discovery.as.iss verdict. RFC 9207 puts the
// issuer in the authorization response so a client that talks to several
// authorization servers can tell which one a code came from; without it,
// a malicious server can have a code from an honest one redeemed at its own
// token endpoint (a mix-up attack). The 2026-07-28 authorization
// specification says an authorization server SHOULD include iss, and MUST
// advertise authorization_response_iss_parameter_supported when it does.
func issParameterFinding(s *Session, md *auth.ServerMetadata) Finding {
	c := s.check("discovery.as.iss", "Authorization responses carry iss (RFC 9207)")
	switch {
	case md.AuthorizationEndpoint == "":
		return c.skip("no authorization_endpoint, so there is no authorization response to carry iss")
	case md.AuthorizationResponseIssParameterSupported:
		return c.pass("authorization_response_iss_parameter_supported: true")
	default:
		return c.warn("authorization_response_iss_parameter_supported is not advertised, so a client cannot tell which authorization server an authorization code came from",
			"include iss in every authorization response, error responses too, and advertise authorization_response_iss_parameter_supported: true (RFC 9207). A client connected to several MCP servers is otherwise open to a mix-up attack, where one authorization server has another's code redeemed at its own token endpoint")
	}
}

// dcrNote mentions dynamic registration when CIMD is the headline.
func dcrNote(md *auth.ServerMetadata) string {
	if md.RegistrationEndpoint != "" {
		return " (dynamic registration also available)"
	}
	return ""
}
