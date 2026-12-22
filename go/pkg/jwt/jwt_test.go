package jwt

import (
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/ThirdKeyAi/agentpin/go/pkg/crypto"
	"github.com/ThirdKeyAi/agentpin/go/pkg/types"
)

func makeKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	kp, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	priv, err := crypto.LoadPrivateKey(kp.PrivateKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

func makeTestJWT(t *testing.T, priv *ecdsa.PrivateKey, kid string) (string, *types.JWTHeader, *types.JWTPayload) {
	t.Helper()
	header := &types.JWTHeader{Alg: RequiredAlg, Typ: RequiredTyp, Kid: kid}
	payload := &types.JWTPayload{
		Iss:             "example.com",
		Sub:             "urn:agentpin:example.com:agent",
		Aud:             "verifier.com",
		Iat:             1738300800,
		Exp:             1738304400,
		Jti:             "test-jti-001",
		AgentpinVersion: "0.1",
		Capabilities:    []types.Capability{"read:data"},
	}
	jwt, err := EncodeJWT(header, payload, priv)
	if err != nil {
		t.Fatal(err)
	}
	return jwt, header, payload
}

func TestJWTEncodeDecodeRoundTrip(t *testing.T) {
	priv := makeKey(t)
	pub := &priv.PublicKey
	jwt, _, _ := makeTestJWT(t, priv, "k")
	header, payload, err := VerifyJWT(jwt, pub)
	if err != nil {
		t.Fatal(err)
	}
	if header.Alg != RequiredAlg {
		t.Fatalf("alg: %s", header.Alg)
	}
	if payload.Iss != "example.com" {
		t.Fatalf("iss: %s", payload.Iss)
	}
}

func TestJWTWrongKeyRejected(t *testing.T) {
	p1 := makeKey(t)
	p2 := makeKey(t)
	jwt, _, _ := makeTestJWT(t, p1, "k")
	if _, _, err := VerifyJWT(jwt, &p2.PublicKey); err == nil {
		t.Fatal("wrong key should fail")
	}
}

// craftBadAlgJWT manually crafts a JWT with the given header alg/typ values
// to test that DecodeJWTUnverified rejects each one before any signature work.
func craftBadAlgJWT(alg, typ string) string {
	hdr, _ := json.Marshal(types.JWTHeader{Alg: alg, Typ: typ, Kid: "k"})
	pld, _ := json.Marshal(types.JWTPayload{Iss: "e.com", Sub: "s", Iat: 1, Exp: 2, Jti: "j"})
	hb := base64.RawURLEncoding.EncodeToString(hdr)
	pb := base64.RawURLEncoding.EncodeToString(pld)
	return hb + "." + pb + ".sig"
}

func TestJWTAlgorithmRejectionNone(t *testing.T) {
	_, _, _, err := DecodeJWTUnverified(craftBadAlgJWT("none", RequiredTyp))
	if err == nil {
		t.Fatal("alg=none must be rejected")
	}
	if !strings.Contains(err.Error(), "rejected") {
		t.Fatalf("error should mention rejection, got: %v", err)
	}
}

func TestJWTAlgorithmRejectionHS256(t *testing.T) {
	if _, _, _, err := DecodeJWTUnverified(craftBadAlgJWT("HS256", RequiredTyp)); err == nil {
		t.Fatal("alg=HS256 must be rejected")
	}
}

func TestJWTAlgorithmRejectionRS256(t *testing.T) {
	if _, _, _, err := DecodeJWTUnverified(craftBadAlgJWT("RS256", RequiredTyp)); err == nil {
		t.Fatal("alg=RS256 must be rejected")
	}
}

func TestJWTAlgorithmRejectionES384(t *testing.T) {
	if _, _, _, err := DecodeJWTUnverified(craftBadAlgJWT("ES384", RequiredTyp)); err == nil {
		t.Fatal("alg=ES384 must be rejected")
	}
}

func TestJWTAlgorithmRejectionEmpty(t *testing.T) {
	if _, _, _, err := DecodeJWTUnverified(craftBadAlgJWT("", RequiredTyp)); err == nil {
		t.Fatal("alg='' must be rejected")
	}
}

func TestJWTWrongTypRejected(t *testing.T) {
	if _, _, _, err := DecodeJWTUnverified(craftBadAlgJWT(RequiredAlg, "JWT")); err == nil {
		t.Fatal("typ=JWT must be rejected")
	}
}

func TestJWTMalformedRejected(t *testing.T) {
	if _, _, _, err := DecodeJWTUnverified("not.a.jwt.token"); err == nil {
		t.Fatal("4-part jwt should be rejected")
	}
	if _, _, _, err := DecodeJWTUnverified("only-one-part"); err == nil {
		t.Fatal("1-part jwt should be rejected")
	}
}

func TestBase64URLEncode(t *testing.T) {
	if got := Base64URLEncode([]byte("hello")); got != "aGVsbG8" {
		t.Fatalf("Base64URLEncode = %q", got)
	}
	dec, err := Base64URLDecode("aGVsbG8")
	if err != nil || string(dec) != "hello" {
		t.Fatalf("Base64URLDecode roundtrip failed: %v %s", err, dec)
	}
}

func rawJWT(payload string) string {
	header := Base64URLEncode([]byte(`{"alg":"ES256","typ":"agentpin-credential+jwt","kid":"k"}`))
	return header + "." + Base64URLEncode([]byte(payload)) + ".sig"
}

// AP-5 / AP-14 / AP-18: missing, mistyped, negative or inconsistent claims
// are MalformedCredentialError, not silently zero-valued.
func TestClaimValidation(t *testing.T) {
	base := `"iss":"example.com","sub":"urn:agentpin:example.com:a","jti":"j","agentpin_version":"0.1","capabilities":[]`
	cases := []string{
		`{` + base + `,"iat":1}`,
		`{` + base + `,"iat":1,"exp":"never"}`,
		`{` + base + `,"iat":1,"exp":{}}`,
		`{` + base + `,"iat":-9223372036854775808,"exp":4102444800}`,
		`{` + base + `,"iat":10,"exp":10}`,
		`{` + base + `,"iat":10,"exp":5}`,
		`{` + base + `,"iat":1,"exp":2,"nbf":-1}`,
		`{"iss":"","sub":"s","jti":"j","agentpin_version":"0.1","capabilities":[],"iat":1,"exp":2}`,
		`{"iss":"example.com","sub":"s","jti":"j","agentpin_version":"0.2","capabilities":[],"iat":1,"exp":2}`,
		`{"iss":"example.com","sub":"s","jti":"j","agentpin_version":"0.1","capabilities":"read:*","iat":1,"exp":2}`,
		`null`,
		`[]`,
	}
	for _, payload := range cases {
		_, _, _, err := DecodeJWTUnverified(rawJWT(payload))
		var mce *MalformedCredentialError
		if err == nil || !errors.As(err, &mce) {
			t.Errorf("payload %s: got %v, want MalformedCredentialError", payload, err)
		}
	}
	if _, _, _, err := DecodeJWTUnverified(rawJWT(`{` + base + `,"iat":1,"exp":2}`)); err != nil {
		t.Fatalf("valid payload rejected: %v", err)
	}
}

func TestCnfJktValidation(t *testing.T) {
	priv := makeKey(t)
	_, header, payload := makeTestJWT(t, priv, "k1")
	for jkt, ok := range map[string]bool{
		"poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U":  true,
		"poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0":   false, // 42 chars
		"poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U=": false, // padded
		"poqkLGiymh+W0uP6PZFw-dvez3QJT5SolqXBCW38r0U":  false, // not base64url
		"": false,
	} {
		p := *payload
		p.Cnf = &types.Confirmation{Jkt: jkt}
		if err := ValidateClaims(&p); (err == nil) != ok {
			t.Errorf("%q: %v", jkt, err)
		}
		jwt, err := EncodeJWT(header, &p, priv)
		if err != nil {
			t.Fatal(err)
		}
		_, decoded, _, err := DecodeJWTUnverified(jwt)
		if (err == nil) != ok {
			t.Errorf("decode %q: %v", jkt, err)
		}
		if ok && decoded.Cnf.Jkt != jkt {
			t.Errorf("cnf round trip %q", decoded.Cnf.Jkt)
		}
	}
	// cnf is omitted when absent.
	b, _ := json.Marshal(payload)
	if strings.Contains(string(b), "cnf") {
		t.Fatal("cnf serialized when absent")
	}
}

// rawJWT builds an unsigned-looking token from literal header and payload
// JSON; DecodeJWTUnverified never checks the signature.
func rawToken(header, payload string) string {
	return Base64URLEncode([]byte(header)) + "." + Base64URLEncode([]byte(payload)) + ".AAAA"
}

const (
	okHeader  = `{"alg":"ES256","typ":"agentpin-credential+jwt","kid":"k"}`
	okPayload = `{"iss":"example.com","sub":"urn:agentpin:example.com:agent","iat":1738300800,"exp":1738304400,"jti":"j","agentpin_version":"0.1","capabilities":["read:data"]`
)

func TestDecodeRejectsCaseVariantAndDuplicateKeys(t *testing.T) {
	if _, _, _, err := DecodeJWTUnverified(rawToken(okHeader, okPayload+"}")); err != nil {
		t.Fatalf("baseline token rejected: %v", err)
	}
	payloads := map[string]string{
		"case-variant claim":    okPayload + `,"EXP":9999999999}`,
		"duplicate claim":       okPayload + `,"exp":9999999999}`,
		"case-variant aud":      okPayload + `,"Aud":"*"}`,
		"nested case variant":   okPayload + `,"cnf":{"JKT":"x"}}`,
		"nested duplicate":      okPayload + `,"constraints":{"rate_limit":"1/hour","rate_limit":"9/hour"}}`,
		"trailing data":         okPayload + `}{}`,
		"payload not an object": `[1]`,
	}
	for name, p := range payloads {
		_, _, _, err := DecodeJWTUnverified(rawToken(okHeader, p))
		var mce *MalformedCredentialError
		if !errors.As(err, &mce) {
			t.Errorf("%s: want MalformedCredentialError, got %v", name, err)
		}
	}
	headers := []string{
		`{"alg":"ES256","typ":"agentpin-credential+jwt","kid":"k","ALG":"none"}`,
		`{"alg":"ES256","typ":"agentpin-credential+jwt","kid":"k","kid":"other"}`,
		`{"Alg":"ES256","typ":"agentpin-credential+jwt","kid":"k"}`,
	}
	for _, h := range headers {
		if _, _, _, err := DecodeJWTUnverified(rawToken(h, okPayload+"}")); err == nil {
			t.Errorf("header %s accepted", h)
		}
	}
}

func TestDecodeTracksAudPresence(t *testing.T) {
	_, p, _, err := DecodeJWTUnverified(rawToken(okHeader, okPayload+`,"aud":""}`))
	if err != nil || !p.AudPresent || p.Aud != "" {
		t.Fatalf("empty aud: %+v, %v", p, err)
	}
	_, p, _, err = DecodeJWTUnverified(rawToken(okHeader, okPayload+"}"))
	if err != nil || p.AudPresent {
		t.Fatalf("absent aud: %+v, %v", p, err)
	}
}

func TestDecodeCapsDelegationChainLength(t *testing.T) {
	att := `{"domain":"maker.example","role":"maker","agent_id":"a","kid":"k","attestation":"s"}`
	chain := func(n int) string {
		return okPayload + `,"delegation_chain":[` + strings.TrimSuffix(strings.Repeat(att+",", n), ",") + `]}`
	}
	if _, _, _, err := DecodeJWTUnverified(rawToken(okHeader, chain(MaxDelegationChainLen))); err != nil {
		t.Fatalf("chain of %d rejected: %v", MaxDelegationChainLen, err)
	}
	_, _, _, err := DecodeJWTUnverified(rawToken(okHeader, chain(MaxDelegationChainLen+1)))
	var mce *MalformedCredentialError
	if !errors.As(err, &mce) {
		t.Fatalf("over-long chain: want MalformedCredentialError, got %v", err)
	}
}

func TestBase64URLDecodeIsStrict(t *testing.T) {
	if b, err := Base64URLDecode("AQ"); err != nil || len(b) != 1 || b[0] != 1 {
		t.Fatalf("canonical input: %v %v", b, err)
	}
	// Padding, non-zero trailing bits and embedded line breaks all name the
	// same bytes under a lenient decoder.
	for _, s := range []string{"AQ==", "AR", "A\nQ", "A\rQ"} {
		if _, err := Base64URLDecode(s); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
}
