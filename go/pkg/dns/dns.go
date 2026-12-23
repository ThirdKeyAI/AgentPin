// Package dns implements DNS TXT cross-verification at _agentpin.{domain}
// (v0.3.0).
//
// Wire format mirrors SchemaPin's _schemapin record exactly with the version
// tag changed:
//
//	_agentpin.example.com.  3600  IN  TXT  "v=agentpin1; kid=acme-2026-04; fp=sha256:a1b2c3..."
//
// Semantics:
//   - Absent record       -> no effect (DNS TXT is purely additive)
//   - Present matching    -> verification succeeds
//   - Present mismatching / malformed -> hard failure
//
// Mismatch is fail-closed because a publisher who *intentionally* published
// a TXT record has signaled DNS is part of their trust chain.
package dns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"

	"github.com/ThirdKeyAi/agentpin/go/pkg/jwk"
	"github.com/ThirdKeyAi/agentpin/go/pkg/types"
)

const (
	version  = "agentpin1"
	fpPrefix = "sha256:"
)

// TxtRecord is a parsed `_agentpin.{domain}` TXT record.
type TxtRecord struct {
	Version     string
	Kid         string // empty when unspecified
	Fingerprint string // lower-case, "sha256:<hex>"
}

// ParseTxtRecord parses a raw TXT record value such as
// "v=agentpin1; kid=acme-2026-04; fp=sha256:abcd1234".
//
// Whitespace around ';' and '=' is tolerated. Field order is not significant.
// Unknown fields are ignored for forward compatibility. Returns an error if
// the record is missing the required v or fp fields, the version is not
// agentpin1, or the fingerprint is malformed.
func ParseTxtRecord(value string) (*TxtRecord, error) {
	var ver, kid, fp string

	for _, raw := range strings.Split(value, ";") {
		part := strings.TrimSpace(raw)
		if part == "" {
			continue
		}
		eq := strings.IndexByte(part, '=')
		if eq < 0 {
			return nil, types.NewVerificationError(
				types.ErrDiscoveryInvalid,
				fmt.Sprintf("DNS TXT field missing '=': %s", part),
			)
		}
		k := strings.ToLower(strings.TrimSpace(part[:eq]))
		v := strings.TrimSpace(part[eq+1:])
		switch k {
		case "v":
			ver = v
		case "kid":
			kid = v
		case "fp":
			fp = strings.ToLower(v)
		default:
			// Forward-compat: ignore unknown fields.
		}
	}

	if ver == "" {
		return nil, types.NewVerificationError(
			types.ErrDiscoveryInvalid,
			"DNS TXT record missing required 'v' field",
		)
	}
	if ver != version {
		return nil, types.NewVerificationError(
			types.ErrDiscoveryInvalid,
			fmt.Sprintf("DNS TXT unsupported version: %s", ver),
		)
	}
	if fp == "" {
		return nil, types.NewVerificationError(
			types.ErrDiscoveryInvalid,
			"DNS TXT record missing required 'fp' field",
		)
	}
	if !strings.HasPrefix(fp, fpPrefix) {
		return nil, types.NewVerificationError(
			types.ErrDiscoveryInvalid,
			fmt.Sprintf("DNS TXT 'fp' must be sha256:<hex>: %s", fp),
		)
	}
	return &TxtRecord{Version: ver, Kid: kid, Fingerprint: fp}, nil
}

func normalizedThumbprint(k *types.JWK) string {
	computed := strings.ToLower(jwk.JWKThumbprint(k))
	if !strings.HasPrefix(computed, fpPrefix) {
		computed = fpPrefix + computed
	}
	return computed
}

// MatchDnsKeys cross-checks a parsed TXT record against a discovery document
// and returns the kid of every key whose thumbprint equals the TXT fp (and
// whose kid equals the TXT kid, when the record carries one). The slice is
// never empty on success; a mismatch is a typed VerificationError.
//
// Only the returned keys are DNS-anchored. The discovery document is
// unsigned, so anyone able to serve it can keep the matching key and append
// another. To accept a credential on the strength of the DNS record, use
// VerifyDnsSigningKey.
func MatchDnsKeys(discovery *types.DiscoveryDocument, txt *TxtRecord) ([]string, error) {
	if discovery == nil || txt == nil {
		return nil, types.NewVerificationError(
			types.ErrDiscoveryInvalid,
			"verify_dns_match: nil discovery or TXT",
		)
	}
	target := strings.ToLower(txt.Fingerprint)
	var matched []string
	for i := range discovery.PublicKeys {
		k := &discovery.PublicKeys[i]
		if normalizedThumbprint(k) != target {
			continue
		}
		if txt.Kid != "" && k.Kid != txt.Kid {
			continue
		}
		matched = append(matched, k.Kid)
	}
	if len(matched) == 0 {
		return nil, types.NewVerificationError(
			types.ErrDiscoveryInvalid,
			fmt.Sprintf("DNS TXT fingerprint %s does not match any key in the discovery document", target),
		)
	}
	return matched, nil
}

// VerifyDnsMatch reports whether the TXT record matches at least one key in
// the discovery document. Returns nil on success or a typed
// VerificationError on mismatch.
//
// A nil result anchors only the matching key, not the document: it does NOT
// mean a credential signed by some other key in the document is
// DNS-verified. Use MatchDnsKeys to learn which keys matched, or
// VerifyDnsSigningKey to check a credential's signing key.
func VerifyDnsMatch(discovery *types.DiscoveryDocument, txt *TxtRecord) error {
	_, err := MatchDnsKeys(discovery, txt)
	return err
}

// VerifyDnsSigningKey requires that the key which signed a credential is the
// DNS-anchored one. signingKid is the kid from the credential's JWT header.
// It succeeds only when the discovery document has a key with that kid and
// every key with that kid has the thumbprint published in the TXT record.
func VerifyDnsSigningKey(discovery *types.DiscoveryDocument, txt *TxtRecord, signingKid string) error {
	if _, err := MatchDnsKeys(discovery, txt); err != nil {
		return err
	}
	target := strings.ToLower(txt.Fingerprint)
	anchored := txt.Kid == "" || txt.Kid == signingKid
	found := false
	for i := range discovery.PublicKeys {
		k := &discovery.PublicKeys[i]
		if k.Kid != signingKid {
			continue
		}
		found = true
		if normalizedThumbprint(k) != target {
			anchored = false
		}
	}
	if !found || !anchored {
		return types.NewVerificationError(
			types.ErrDiscoveryInvalid,
			fmt.Sprintf("signing key '%s' is not the key anchored by the DNS TXT record", signingKid),
		)
	}
	return nil
}

// SelectTxtRecord chooses the AgentPin record among the TXT values published
// at one name. Every value is parsed and the first that parses is returned.
// Unrelated TXT data is skipped; a value that is recognizably an AgentPin
// record but malformed is an error.
//
// (nil, nil) means no AgentPin record was published: the cross-check did not
// run, which is not a pass.
func SelectTxtRecord(values []string) (*TxtRecord, error) {
	var malformed error
	for _, value := range values {
		record, err := ParseTxtRecord(value)
		if err == nil {
			return record, nil
		}
		compact := strings.ToLower(strings.Join(strings.Fields(value), ""))
		if malformed == nil && strings.Contains(compact, "v=agentpin") {
			malformed = err
		}
	}
	return nil, malformed
}

// TxtRecordName returns the DNS lookup name for an AgentPin domain
// ("_agentpin.{domain}", trailing dot stripped).
func TxtRecordName(domain string) string {
	return "_agentpin." + strings.TrimRight(domain, ".")
}

// LookupTxt performs the DNS TXT lookup at _agentpin.{domain} via the given
// resolver (use net.DefaultResolver for the system resolver).
//
// Returns (nil, nil) when no _agentpin record exists for the domain (or the
// resolver reports NXDOMAIN / no answer). In that case the cross-check did
// not run: treat the domain as unauthenticated by DNS, not as verified.
// Returns a parse error when the record exists but is malformed.
//
// When the resolver returns multiple TXT records at the same name, each is
// parsed and the first that parses is used (see SelectTxtRecord).
func LookupTxt(ctx context.Context, resolver *net.Resolver, domain string) (*TxtRecord, error) {
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	name := TxtRecordName(domain)
	records, err := resolver.LookupTXT(ctx, name)
	if err != nil {
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && (dnsErr.IsNotFound || dnsErr.Err == "no such host") {
			return nil, nil
		}
		return nil, types.NewVerificationError(
			types.ErrDiscoveryFetchFailed,
			fmt.Sprintf("DNS TXT lookup failed for %s: %s", name, err),
		)
	}
	return SelectTxtRecord(records)
}
