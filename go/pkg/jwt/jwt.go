// Package jwt implements ES256-only JWT encoding, decoding, and verification
// for AgentPin credentials.
//
// SECURITY: This package is intentionally NOT a general-purpose JWT library.
// It rejects every algorithm except ES256 and every type except
// "agentpin-credential+jwt" up front, before any signature work happens. It
// uses Go stdlib crypto/ecdsa directly so there is no third-party JWT
// dependency with permissive `alg` defaults.
//
// Wire compatibility: signatures are DER-encoded ECDSA bytes, base64url-no-pad
// encoded. This matches the Rust SDK (signature.to_der().as_bytes()), the
// JavaScript SDK, and the Python SDK — it differs from RFC 7515 ES256, which
// would use raw r||s. AgentPin spec uses DER for cross-language uniformity
// across native ECDSA libraries. Do not change this without coordinating
// every SDK simultaneously.
package jwt

import (
	"bytes"
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/ThirdKeyAi/agentpin/go/pkg/crypto"
	"github.com/ThirdKeyAi/agentpin/go/pkg/types"
)

const (
	// RequiredAlg is the only signature algorithm AgentPin accepts.
	RequiredAlg = "ES256"
	// RequiredTyp is the only token type AgentPin credentials may carry.
	RequiredTyp = "agentpin-credential+jwt"
)

// Base64URLEncode encodes data with the unpadded base64url alphabet.
func Base64URLEncode(data []byte) string {
	return base64.RawURLEncoding.EncodeToString(data)
}

// Base64URLDecode decodes an unpadded base64url string. Decoding is strict:
// padding, line breaks and non-zero trailing bits are rejected, so each
// byte string has exactly one accepted encoding.
func Base64URLDecode(s string) ([]byte, error) {
	if strings.ContainsAny(s, "\r\n") {
		return nil, errors.New("base64url: line breaks are not allowed")
	}
	return base64.RawURLEncoding.Strict().DecodeString(s)
}

// MaxDelegationChainLen is the largest delegation_chain a credential may
// carry (spec §4.3 caps max_delegation_depth at 3). Longer chains are
// rejected at parse time, before any attester document is resolved.
const MaxDelegationChainLen = 3

// knownKeys are the member names the header and payload decoders match,
// at any nesting depth (claims, cnf, delegation attestations, constraints).
var knownKeys = []string{
	"alg", "typ", "kid",
	"iss", "sub", "aud", "iat", "exp", "nbf", "jti", "agentpin_version",
	"capabilities", "constraints", "delegation_chain", "nonce", "cnf", "jkt",
	"domain", "role", "agent_id", "attestation",
	"allowed_domains", "denied_domains", "rate_limit", "data_classification_max",
	"ip_allowlist", "valid_hours", "start", "end", "timezone",
}

// exactKeys decodes a JSON object into a map of its member names exactly as
// written. encoding/json matches struct fields case-insensitively and lets
// the last duplicate win, so a token could carry "EXP" or a second "exp"
// that other SDKs ignore or read differently. Duplicate names and names
// that differ from a known member only by case are rejected at every
// nesting depth.
func exactKeys(data []byte) (map[string]json.RawMessage, error) {
	return exactKeysAt(data, 0)
}

func exactKeysAt(data []byte, depth int) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return nil, errors.New("not a JSON object")
	}
	out := make(map[string]json.RawMessage)
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, ok := tok.(string)
		if !ok {
			return nil, errors.New("not a JSON object")
		}
		if _, dup := out[key]; dup {
			return nil, fmt.Errorf("duplicate member %q", key)
		}
		for _, k := range knownKeys {
			if key != k && strings.EqualFold(key, k) {
				return nil, fmt.Errorf("member %q is a case variant of %q", key, k)
			}
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, err
		}
		if err := checkNested(raw, depth); err != nil {
			return nil, err
		}
		out[key] = raw
	}
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("trailing data after JSON object")
	}
	return out, nil
}

// maxNesting bounds the recursion of checkNested.
const maxNesting = 16

// checkNested applies the exactKeys rules to objects inside raw.
func checkNested(raw json.RawMessage, depth int) error {
	trimmed := bytes.TrimLeft(raw, " \t\r\n")
	if len(trimmed) == 0 {
		return nil
	}
	switch trimmed[0] {
	case '{':
		if depth >= maxNesting {
			return errors.New("JSON nested too deeply")
		}
		_, err := exactKeysAt(raw, depth+1)
		return err
	case '[':
		if depth >= maxNesting {
			return errors.New("JSON nested too deeply")
		}
		var items []json.RawMessage
		if err := json.Unmarshal(raw, &items); err != nil {
			return err
		}
		for _, it := range items {
			if err := checkNested(it, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

// EncodeJWT serializes header + payload, signs the "<header>.<payload>"
// signing input with priv, and returns the compact JWT string. The header's
// alg/typ fields are NOT overridden — the caller is responsible for setting
// them to ES256 / agentpin-credential+jwt; the verifier will reject anything
// else.
func EncodeJWT(header *types.JWTHeader, payload *types.JWTPayload, priv *ecdsa.PrivateKey) (string, error) {
	hb, err := json.Marshal(header)
	if err != nil {
		return "", fmt.Errorf("marshal header: %w", err)
	}
	pb, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("marshal payload: %w", err)
	}
	signingInput := Base64URLEncode(hb) + "." + Base64URLEncode(pb)

	sigB64, err := crypto.SignBytes(priv, []byte(signingInput))
	if err != nil {
		return "", err
	}
	// crypto.SignBytes uses standard base64; convert raw DER to base64url.
	derSig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil {
		return "", fmt.Errorf("internal: re-decode signature: %w", err)
	}
	return signingInput + "." + Base64URLEncode(derSig), nil
}

// DecodeJWTUnverified parses and validates only the JWT shape, alg, and typ.
// It does NOT verify the signature — callers must call VerifyJWT for that.
//
// Returns the parsed header, payload, and the raw base64url signature
// segment. Rejects anything other than ES256 / agentpin-credential+jwt with
// a descriptive error.
func DecodeJWTUnverified(jwt string) (*types.JWTHeader, *types.JWTPayload, string, error) {
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		return nil, nil, "", errors.New("JWT must have 3 parts")
	}

	hb, err := Base64URLDecode(parts[0])
	if err != nil {
		return nil, nil, "", fmt.Errorf("decode header: %w", err)
	}
	pb, err := Base64URLDecode(parts[1])
	if err != nil {
		return nil, nil, "", fmt.Errorf("decode payload: %w", err)
	}

	if _, err := exactKeys(hb); err != nil {
		return nil, nil, "", fmt.Errorf("invalid JWT header: %w", err)
	}
	var header types.JWTHeader
	if err := json.Unmarshal(hb, &header); err != nil {
		return nil, nil, "", fmt.Errorf("invalid JWT header: %w", err)
	}
	// SECURITY: reject any algorithm except ES256 BEFORE verifying.
	if header.Alg != RequiredAlg {
		return nil, nil, "", fmt.Errorf("algorithm '%s' rejected, must be '%s'", header.Alg, RequiredAlg)
	}
	if header.Typ != RequiredTyp {
		return nil, nil, "", fmt.Errorf("token type '%s' rejected, must be '%s'", header.Typ, RequiredTyp)
	}

	// Payload shape: a JSON object whose claims have the right types;
	// anything else is a malformed credential (AP-5, AP-18).
	raw, err := exactKeys(pb)
	if err != nil {
		return nil, nil, "", &MalformedCredentialError{Reason: "invalid JWT payload: " + err.Error()}
	}
	var payload types.JWTPayload
	if err := json.Unmarshal(pb, &payload); err != nil {
		return nil, nil, "", &MalformedCredentialError{Reason: "invalid JWT payload: " + err.Error()}
	}
	_, payload.AudPresent = raw["aud"]
	for _, required := range []string{"iss", "sub", "iat", "exp", "jti", "agentpin_version", "capabilities"} {
		if _, ok := raw[required]; !ok {
			return nil, nil, "", &MalformedCredentialError{Reason: "missing claim " + required}
		}
	}
	if err := ValidateClaims(&payload); err != nil {
		return nil, nil, "", err
	}

	return &header, &payload, parts[2], nil
}

// MalformedCredentialError reports a JWT whose claims are missing, mistyped
// or inconsistent (AP-5, AP-14, AP-18). Verifiers map it to
// MALFORMED_CREDENTIAL.
type MalformedCredentialError struct{ Reason string }

func (e *MalformedCredentialError) Error() string { return "malformed credential: " + e.Reason }

// CredentialVersion is the protocol version a credential's agentpin_version
// claim must carry.
const CredentialVersion = "0.1"

// ValidateClaims checks claim values the decoder cannot express as types:
// non-empty identifiers, non-negative timestamps, exp > iat, a supported
// protocol version.
func ValidateClaims(p *types.JWTPayload) error {
	switch {
	case p.Iss == "":
		return &MalformedCredentialError{Reason: "iss is empty"}
	case p.Sub == "":
		return &MalformedCredentialError{Reason: "sub is empty"}
	case p.Jti == "":
		return &MalformedCredentialError{Reason: "jti is empty"}
	case p.Iat < 0 || p.Exp < 0:
		return &MalformedCredentialError{Reason: "iat and exp must be non-negative"}
	case p.Exp <= p.Iat:
		return &MalformedCredentialError{Reason: "exp must be greater than iat"}
	case p.Nbf != nil && *p.Nbf < 0:
		return &MalformedCredentialError{Reason: "nbf must be non-negative"}
	case p.Cnf != nil && !validJkt(p.Cnf.Jkt):
		return &MalformedCredentialError{Reason: "cnf.jkt must be a base64url SHA-256 JWK thumbprint"}
	case p.AgentpinVersion != CredentialVersion:
		return &MalformedCredentialError{Reason: "unsupported agentpin_version '" + p.AgentpinVersion + "'"}
	case len(p.DelegationChain) > MaxDelegationChainLen:
		return &MalformedCredentialError{Reason: fmt.Sprintf("delegation_chain has more than %d entries", MaxDelegationChainLen)}
	case p.Capabilities == nil:
		return &MalformedCredentialError{Reason: "capabilities must be an array"}
	}
	return nil
}

// validJkt reports whether s is a base64url SHA-256 thumbprint: 43
// characters decoding to 32 bytes.
func validJkt(s string) bool {
	if len(s) != 43 {
		return false
	}
	b, err := Base64URLDecode(s)
	return err == nil && len(b) == 32
}

// VerifyJWT verifies a JWT signature with pub. Returns the decoded header
// and payload on success.
func VerifyJWT(jwt string, pub *ecdsa.PublicKey) (*types.JWTHeader, *types.JWTPayload, error) {
	header, payload, sigB64URL, err := DecodeJWTUnverified(jwt)
	if err != nil {
		return nil, nil, err
	}
	parts := strings.Split(jwt, ".")
	signingInput := parts[0] + "." + parts[1]

	sig, err := Base64URLDecode(sigB64URL)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid signature encoding: %w", err)
	}
	// Convert DER bytes back to standard base64 for crypto.VerifyBytes.
	stdSig := base64.StdEncoding.EncodeToString(sig)
	ok, err := crypto.VerifyBytes(pub, []byte(signingInput), stdSig)
	if err != nil {
		return nil, nil, fmt.Errorf("verify signature: %w", err)
	}
	if !ok {
		return nil, nil, errors.New("signature verification failed")
	}
	return header, payload, nil
}
