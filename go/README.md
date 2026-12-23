# AgentPin Go SDK

[![Go Reference](https://pkg.go.dev/badge/github.com/ThirdKeyAi/agentpin/go.svg)](https://pkg.go.dev/github.com/ThirdKeyAi/agentpin/go)

Go implementation of the AgentPin domain-anchored cryptographic identity
protocol for AI agents. Wire-compatible with the
[Rust](../crates/agentpin), [JavaScript](../javascript), and
[Python](../python) SDKs.

Part of the ThirdKey trust stack: [SchemaPin](https://schemapin.org) →
**AgentPin** → [Symbiont](https://symbiont.dev).

## Install

```bash
# Library
go get github.com/ThirdKeyAi/agentpin/go

# CLI
go install github.com/ThirdKeyAi/agentpin/go/cmd/agentpin@latest
```

Requires Go 1.26+ (the IDNA dependency `golang.org/x/net` v0.60 sets the floor).

## Quick start

```go
package main

import (
	"fmt"
	"log"

	"github.com/ThirdKeyAi/agentpin/go/pkg/credential"
	"github.com/ThirdKeyAi/agentpin/go/pkg/crypto"
	"github.com/ThirdKeyAi/agentpin/go/pkg/discovery"
	"github.com/ThirdKeyAi/agentpin/go/pkg/jwk"
	"github.com/ThirdKeyAi/agentpin/go/pkg/pinning"
	"github.com/ThirdKeyAi/agentpin/go/pkg/types"
	"github.com/ThirdKeyAi/agentpin/go/pkg/verification"
)

func main() {
	// 1. Generate a keypair.
	kp, err := crypto.GenerateKeyPair()
	if err != nil {
		log.Fatal(err)
	}
	priv, _ := crypto.LoadPrivateKey(kp.PrivateKeyPEM)
	pub, _ := crypto.LoadPublicKey(kp.PublicKeyPEM)

	// 2. Build a discovery document.
	disc := discovery.BuildDiscoveryDocument(
		"example.com",
		types.EntityMaker,
		[]types.JWK{jwk.VerifyingKeyToJWK(pub, "example-2026-01")},
		[]types.AgentDeclaration{
			{
				AgentID:      "urn:agentpin:example.com:my-agent",
				Name:         "My Agent",
				Capabilities: []types.Capability{"read:data"},
				Status:       types.AgentActive,
			},
		},
		2, // max_delegation_depth
		"2026-01-15T00:00:00Z",
	)

	// 3. Issue a credential.
	cred, err := credential.IssueCredential(
		priv, "example-2026-01",
		"example.com", "urn:agentpin:example.com:my-agent",
		"verifier.com",
		[]types.Capability{"read:data"},
		nil, nil,
		3600, // ttl_secs
	)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("credential:", cred[:60], "...")

	// 4. Verify it offline.
	pinStore := pinning.NewKeyPinStore()
	result := verification.VerifyCredentialOffline(
		cred, &disc, nil, pinStore,
		"verifier.com",
		verification.DefaultVerifierConfig(),
	)
	if !result.Valid {
		log.Fatalf("verify failed: %s", result.ErrorMessage)
	}
	fmt.Println("verified agent:", result.AgentID)
}
```

## CLI

The `agentpin` CLI mirrors the Rust binary:

```bash
agentpin keygen --domain example.com --kid example-2026-01 --output-dir ./keys
agentpin issue \
  --private-key ./keys/example-2026-01.private.pem \
  --kid example-2026-01 \
  --issuer example.com \
  --agent-id urn:agentpin:example.com:my-agent \
  --capabilities read:data,write:report \
  --ttl 3600
agentpin verify \
  --credential <jwt-string-or-path> \
  --discovery ./discovery.json \
  --offline
agentpin bundle \
  --discovery ./d1.json --discovery ./d2.json \
  --output trust-bundle.json

# Web Bot Auth
agentpin wba keygen --name crawler-2026-11 --output-dir ./keys   # prints the keyid
agentpin wba directory --key ./keys/crawler-2026-11.ed25519.pem
agentpin wba sign --key ./keys/crawler-2026-11.ed25519.pem \
  --signature-agent https://example.com/.well-known/http-message-signatures-directory \
  --url https://shop.example/products
agentpin issue ... --wba-jkt <keyid>   # bind the credential to the WBA key (cnf.jkt)
```

## Language API reference

| Function (Go)                                           | Rust equivalent                                | Purpose                              |
|---------------------------------------------------------|------------------------------------------------|--------------------------------------|
| `crypto.GenerateKeyPair`                                | `agentpin::crypto::generate_key_pair`          | New ECDSA P-256 keypair (PEM)        |
| `crypto.SignData` / `VerifySignature`                   | `sign_data` / `verify_signature`               | DER-signature over arbitrary bytes   |
| `crypto.GenerateKeyID`                                  | `generate_key_id`                              | SHA-256 hex of SPKI DER              |
| `jwk.PEMToJWK` / `JWKToPEM`                             | `jwk::pem_to_jwk` / `jwk_to_pem`               | PEM ↔ JWK conversion                 |
| `jwk.JWKThumbprint`                                     | `jwk_thumbprint`                               | RFC 7638 thumbprint                  |
| `jwt.EncodeJWT` / `VerifyJWT` / `DecodeJWTUnverified`   | `jwt::encode_jwt` / `verify_jwt`               | ES256-only JWT (rejects all else)    |
| `discovery.BuildDiscoveryDocument`                      | `discovery::build_discovery_document`          | Build `.well-known/agent-identity`   |
| `discovery.FetchDiscoveryDocument`                      | `discovery::fetch_discovery_document` (fetch)  | HTTPS fetch (no redirects)           |
| `credential.IssueCredential`                            | `credential::issue_credential`                 | Issue agent credential JWT           |
| `verification.VerifyCredentialOffline`                  | `verification::verify_credential_offline`      | 12-step offline verifier             |
| `verification.VerifyCredentialWithResolver`             | `verification::verify_credential_with_resolver`| Verify via DiscoveryResolver         |
| `revocation.BuildRevocationDocument` / `CheckRevocation`| `revocation::*`                                | Build / query revocations            |
| `pinning.KeyPinStore`                                   | `pinning::KeyPinStore`                         | TOFU key pin store                   |
| `delegation.CreateAttestation` / `VerifyAttestation`    | `delegation::*`                                | Maker→deployer attestation chain     |
| `mutual.CreateChallenge` / `VerifyResponse`             | `mutual::*`                                    | 128-bit nonce challenge / response   |
| `nonce.InMemoryStore`                                   | `nonce::InMemoryNonceStore`                    | Replay-protection nonce store        |
| `bundle.NewTrustBundle`                                 | `types::bundle::TrustBundle::new`              | Offline trust-bundle builder         |
| `resolver.{WellKnown,LocalFile,TrustBundle,Chain}Resolver` | `resolver::*`                              | Pluggable discovery resolution       |
| `a2a.BuildAndSignAgentCard` / `VerifyAgentpinExtension` | `a2a::A2aAgentCardBuilder` / `verify_agentpin_extension` | (v0.3) Sign + verify A2A AgentCards |
| `dns.ParseTxtRecord` / `VerifyDnsMatch` / `VerifyDnsSigningKey` / `LookupTxt` | `dns::parse_txt_record` / `verify_dns_match` / `verify_dns_signing_key` / `fetch_dns_txt` | (v0.3) DNS TXT cross-verification |
| `resolver.LocalAgentCardStore`                          | `resolver_local::LocalAgentCardStore`          | (v0.3) Push-registered AgentCard store |
| `resolver.A2aAgentCardResolver`                         | `resolver_a2a::A2aAgentCardResolver`           | (v0.3) `.well-known/agent-card.json` fetcher |
| `types.AllowedDomainsHelper`                            | `types::discovery::AllowedDomains`             | (v0.3) Cross-protocol allow-list helpers |
| `httpsig.Sign` / `Verify` / `ParseSignatures`           | `httpsig::sign` / `verify` / `parse_signatures`| (v0.4) RFC 9421 HTTP Message Signatures |
| `wba.SignRequest` / `VerifyRequest`                     | `wba::sign_request` / `verify_request`         | (v0.4) Web Bot Auth signing and verification |
| `wba.CachingDirectoryResolver`                          | `resolver_wba::CachingDirectoryResolver`       | (v0.4) Hardened key directory fetching |
| `wba.SignDirectoryResponse` / `VerifyDirectoryResponse` | `wba::sign_directory_response` / `verify_directory_response` | (v0.4) Signed key directories |
| `wba.VerifyBoundRequest` / `CheckBinding`               | `wba::verify_bound_request` / `check_binding`  | (v0.4) Bind WBA to an AgentPin credential |
| `credential.IssueBoundCredential`                       | `credential::issue_bound_credential`           | (v0.4) Credential with `cnf.jkt` |

## Security guarantees

- **ES256 only.** `jwt.DecodeJWTUnverified` rejects every algorithm except
  `ES256` and every typ except `agentpin-credential+jwt` *before* any
  signature work. There is no third-party JWT dependency with permissive
  `alg` defaults — we use `crypto/ecdsa` directly.
- **Wire compatibility.** Discovery documents, credentials, revocation lists,
  and trust bundles round-trip byte-identically across the Rust, JavaScript,
  Python, and Go SDKs. This is asserted by cross-language interop tests in
  `pkg/verification/cross_language_test.go`.
- **TOFU key pinning.** Verification fail-closes on key change unless the
  caller explicitly trusts the rotation via `KeyPinStore.AddKey`. A new key
  is a `KEY_PIN_MISMATCH` even when the discovery document still lists a
  pinned key: the document is unsigned, so that proves nothing. Set
  `VerifierConfig.AllowUnsignedRotation` (CLI: `agentpin verify
  --allow-unsigned-rotation`) to accept such rotations, only when you trust
  how the document is delivered.
- **Key-bound credentials.** `VerifyCredentialOffline` and
  `VerifyCredentialWithResolver` do not check possession of a `cnf.jkt`
  key; a key-bound credential is only proven by `wba.VerifyBoundRequest`.
- **Public addresses only.** Discovery, revocation, AgentCard and key
  directory fetches refuse hosts that resolve to loopback, private or
  link-local addresses, and single-label names such as `localhost` are not
  valid domains (`domain.NormalizeWithOptions` allows them for tests). A
  client with its own `Transport` opts out for the first three;
  `DirectoryFetchOptions.AllowNonPublic` / `AllowInsecureHTTP` for
  directories. The zero `DirectoryFetchOptions{}` is the hardened default.
- **Strict token parsing.** Duplicate members, members that differ from a
  known claim only by case, padded or non-canonical base64url and a
  `delegation_chain` longer than 3 are rejected at parse time.
- **Fail-closed revocation.** When a resolver returns an error fetching a
  revocation document, verification rejects the credential rather than
  proceeding without revocation data. `A2aAgentCardResolver` and a
  resolver-anchored `LocalAgentCardStore` return the issuer's revocation
  document and take key expiry and agent status from its authoritative
  discovery document; thumbprint-anchored and unanchored stores have no
  such source and should be paired with another resolver in a
  `ChainResolver`.
- **(v0.3) AgentCard canonicalisation.** The `a2a.BuildAndSignAgentCard` /
  `a2a.VerifyAgentpinExtension` pair uses sorted-key compact JSON with the
  `agentpin` field cleared as the signing input — byte-identical to the
  other three SDKs. AgentCards signed in any SDK verify in Go.
- **(v0.3) DNS TXT fail-closed.** When a `_agentpin.{domain}` TXT record is
  present, `dns.VerifyDnsMatch` rejects mismatches with `DISCOVERY_INVALID`.
  A match anchors only the matching key: use `dns.VerifyDnsSigningKey` to
  require that a credential's signing `kid` is that key (the discovery
  document is unsigned, so another key can be appended to it). An absent
  record (`LookupTxt` returns `nil, nil`) means the check did not run, not
  that it passed.

## v0.3 quick reference

```go
// Sign an A2A AgentCard
card, _ := a2a.BuildAndSignAgentCard(
    "https://example.com/agent", &declaration,
    privateKeyPEM, "example-2026-05",
    "https://example.com/.well-known/agent-identity.json",
    a2a.BuildOptions{Streaming: true},
)

// Verify (extension signature only)
_ = a2a.VerifyAgentpinExtension(&card)

// Push-based discovery
store := resolver.NewLocalAgentCardStore()
_ = store.Register(card)
doc, _ := store.ResolveDiscovery("example.com")

// Pull-based discovery
r := resolver.NewA2aAgentCardResolver()
doc, _ = r.ResolveDiscovery("example.com")

// DNS TXT cross-verification
record, _ := dns.ParseTxtRecord("v=agentpin1; kid=example-2026-05; fp=sha256:abcd...")
_ = dns.VerifyDnsMatch(&doc, record)                    // some key matches
_ = dns.VerifyDnsSigningKey(&doc, record, credentialKid) // the signing key is the anchored one
```

See [docs/a2a-agentcards.md](https://github.com/ThirdKeyAI/AgentPin/blob/main/docs/a2a-agentcards.md) for the full guide.

## Web Bot Auth

[Web Bot Auth](https://github.com/ThirdKeyAI/AgentPin/blob/main/docs/web-bot-auth.md)
signs HTTP requests with RFC 9421 HTTP Message Signatures (Ed25519 or
RSASSA-PSS SHA-512) and names the HTTPS key directory that publishes the
key in `Signature-Agent`. Package `httpsig` implements RFC 9421 and package
`wba` the WBA profile, directory fetching and the AgentPin binding (spec
§18). Only the standard library is used for the cryptography. The shared
vectors in `testdata/web_bot_auth/vectors.json` pass byte for byte.

```go
key, _ := wba.LoadSigningKey(pemString)
req, _ := httpsig.NewRequest("GET", "https://shop.example/products")
signed, _ := wba.SignRequest(req, key,
    "https://example.com/.well-known/http-message-signatures-directory",
    wba.DefaultSignOptions())
signed.Apply(req) // or copy signed.Headers() onto an *http.Request

// Origin side: fetch directories over https only, no redirects, no
// private addresses, bounded size and time, cached by max-age.
directories := wba.NewCachingDirectoryResolver(wba.DefaultDirectoryFetchOptions())
opts := wba.DefaultVerifyOptions()
opts.NonceStore = nonce.NewInMemoryStore() // optional replay protection
incoming, _ := httpsig.RequestFromHTTP(r)
switch o := wba.VerifyRequest(incoming, directories, opts); o.Kind {
case wba.Verified:   // o.Agent.SignatureAgent, o.Agent.KeyID
case wba.Invalid:    // reject: o.Reason
case wba.Unverified: // no signature, or not enough information to decide
}
```

To bind a request to an AgentPin identity, issue the credential with
`credential.IssueBoundCredential` (or `agentpin issue --wba-jkt`), send it
as `Authorization: AgentPin <jwt>`, add `authorization` to
`SignOptions.Components`, and verify with `wba.VerifyBoundRequest`. A
discovery document can vouch for a hosted directory with
`web_bot_auth.signature_agents`.

## Development

```bash
cd go
go test ./...      # all packages green
go vet ./...       # no findings
gofmt -l .         # must be empty
```

To regenerate cross-language test fixtures from the Rust CLI:

```bash
cargo build -p agentpin-cli --release
target/release/agentpin keygen \
  --domain example.com --kid example-2026-01 \
  --output-dir go/pkg/verification/testdata --format both
# Then update go/pkg/verification/testdata/discovery.json with the new JWK
# and reissue go/pkg/verification/testdata/credential.jwt accordingly.
```

## License

MIT — see [LICENSE](../LICENSE).
