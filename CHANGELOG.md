# Changelog

All notable changes to the AgentPin project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

Security hardening from the December 2026 audit, applied to all four SDKs
(Rust, Go, JavaScript, Python). Several defaults change; see "Changed
defaults" before upgrading.

### Changed defaults

- **TOFU rotation continuity is opt-in.** A signing key that is not pinned
  for a known domain is now `KEY_PIN_MISMATCH` even when the discovery
  document also lists a pinned key, and the pin set is left unmodified. The
  discovery document is unsigned, so the old behavior let anyone able to
  serve it add a key to the pin set. The previous behavior
  (`key_pinning.status: "rotated"`) is available through
  `allow_unsigned_rotation` (Rust `VerifierConfig`, `check_and_pin_set_with`,
  `check_pinning_set_with`; Go `VerifierConfig.AllowUnsignedRotation`,
  `pinning.SetOptions`; JS `allowUnsignedRotation`; Python
  `allow_unsigned_rotation`) and `agentpin verify --allow-unsigned-rotation`
  (Rust and Go CLIs). Otherwise pin a rotated key out of band with
  `add_key`, a trust bundle, or by resetting the domain's pin. Spec §7.3.
- **Single-label domains are rejected.** `normalize_domain` no longer
  accepts names such as `localhost`, so they are invalid as `iss`, `entity`
  and endpoint hosts. Explicit test/dev opt-in: Rust
  `normalize_domain_with(input, true)`, Go
  `domain.NormalizeWithOptions(input, domain.Options{AllowSingleLabel: true})`,
  JS `normalizeDomain(input, { allowSingleLabel: true })`, Python
  `normalize_domain(input, allow_single_label=True)`.
- **Discovery, revocation and AgentCard fetches refuse non-public
  addresses** (loopback, private, link-local, CGNAT and similar), as the Web
  Bot Auth directory fetch already did. Opt-out for local test servers: Rust
  `FetchOptions::public_only = false`, JS `publicOnly: false`, Python
  `public_only=False`, Go an `http.Client` with an explicit `Transport`
  (the default client now uses `fetch.PublicOnlyTransport()` and ignores
  proxy environment variables). Python JSON fetches no longer go through
  `requests` and ignore proxy environment variables too.
- **AgentCard resolvers apply the entity's authoritative state.** With the
  discovery binding (spec §4.10.4 step 5) the card-derived document now
  lists the key as published in the discovery document (its `kid` and
  `exp`), carries the discovery document's `revocation_endpoint`, and takes
  the agent `status` declared there; a card whose published key is expired
  or not a signature key is rejected. `A2aAgentCardResolver` now resolves
  revocation documents exactly like the `.well-known` resolver (network
  fetch, fail closed) instead of returning none. A resolver-anchored
  `LocalAgentCardStore` consults its anchor resolver on every resolve and
  returns its revocation document.
- Credentials with more than 3 `delegation_chain` entries are
  `MALFORMED_CREDENTIAL` at parse time (`MAX_DELEGATION_CHAIN_LEN`).
- `aud: ""` is `AUDIENCE_MISMATCH` when the verifier supplies an audience
  (JS, Go and Python used to skip the check; Rust already rejected).
- Revocation documents with an unparsable or future `updated_at` (more than
  60 s ahead), or signed by an expired or non-signature key, are rejected
  with `DISCOVERY_INVALID`.
- JS and Python: a discovery document must carry an integer
  `max_delegation_depth` of 0-3 and well-typed `public_keys` / `agents`;
  anything else is `DISCOVERY_INVALID`.
- Web Bot Auth: a directory with a fresh cached copy is refetched for an
  unknown `keyid` at most once per 30 s, so a newly published key can take
  that long to be accepted; nonces are remembered 2 s longer.
- Go: `wba.DirectoryFetchOptions.PublicOnly` / `RequireHTTPS` are replaced
  by `AllowNonPublic` / `AllowInsecureHTTP`, and
  `fetch.BoundedOptions.PublicOnly` by `AllowNonPublic` (source-breaking), so
  the zero value is the secure configuration.
- Go: JWTs with base64 padding, embedded newlines, non-canonical trailing
  bits, duplicate members or case variants of defined members are rejected.
- Go CLI: `agentpin verify` aborts on an unreadable or corrupt `--pin-store`
  file instead of starting from an empty store.
- Rust: `net::FetchOptions` gains the `public_only` field and
  `resolver_wba::DirectoryFetchOptions` gains `max_entries` and
  `min_refetch_interval` (struct literals need `..Default::default()`).

- **DNS TXT cross-check anchors one key, not the document.**
  `verify_dns_match` (Rust, Python; JS `verifyDnsMatch`) now returns the
  `kid`s of the matching keys instead of nothing (Rust: `Result<Vec<String>,
  Error>`, source-breaking only for callers that bind the `()` value). Go
  `dns.VerifyDnsMatch` keeps its signature and `dns.MatchDnsKeys` returns
  the `kid`s. Callers that used a successful match to trust a credential
  must switch to the new `verify_dns_signing_key` (JS `verifyDnsSigningKey`,
  Go `dns.VerifyDnsSigningKey`), which requires the credential's signing
  `kid` to be the DNS-anchored key. Spec §4.8.3.
- **DNS TXT lookup parses every record.** `fetch_dns_txt` (JS `fetchDnsTxt`,
  Go `dns.LookupTxt`) no longer pre-filters on the literal `v=agentpin1`;
  records written as `V=agentpin1` or `v = agentpin1`, previously reported
  as absent, are now found (and enforced). An absent record is documented
  as "check not performed", not a pass.
- **Transport extractors reject credentials over 8 KiB**
  (`MAX_CREDENTIAL_LEN`; Rust, JS and Python HTTP, MCP, WebSocket and gRPC
  helpers). WebSocket auth messages over 9 KiB are rejected before parsing.
- **`agentpin-server` reloads its documents.** The `--discovery` and
  `--revocation` files are re-read when their modification time changes
  (checked per request); an unreadable or invalid file is logged and the
  last good copy stays in service. See `docs/deployment.md`.
- The Axum, Express and FastAPI examples now verify the credential against
  an expected audience (`AGENTPIN_AUDIENCE`, required) and answer 401
  unless it is valid.

### Added

- `verify_dns_signing_key` and `select_txt_record` (JS
  `verifyDnsSigningKey`, `selectTxtRecord`; Go `dns.VerifyDnsSigningKey`,
  `dns.MatchDnsKeys`, `dns.SelectTxtRecord`).
- `transport::MAX_CREDENTIAL_LEN` (JS and Python `MAX_CREDENTIAL_LEN` in the
  transport module).
- Rust CLI: `agentpin verify --trust-bundle-key <pem>` requires the trust
  bundle to be signed by that key. JS `verifyCredentialWithBundle(...,
  { publicKeyPem })` and Python
  `verify_credential_with_bundle(..., bundle_public_key_pem=)` do the same.
- Web Bot Auth directory cache options: entry cap (default 256, evicting
  the entry closest to expiry) and minimum refetch interval (default 30 s).
- Python `agentpin.strict_json` (rejects `NaN` / `Infinity`), used for every
  untrusted JSON input.
- `validate_agent_card` (JS `validateAgentCard`) and Python
  `validate_constraints`.

### Fixed

- **M1** TOFU pinning accepted any new key listed next to a pinned public
  key in the unsigned discovery document (see "Changed defaults").
- **M2** Revocation data, key expiry and agent status were dropped when a
  credential was verified through an A2A AgentCard.
- **M3** JS and Python: a missing, non-numeric or `NaN`
  `max_delegation_depth` disabled the delegation depth check.
- **M4** Go decoded JWT claims case-insensitively and kept the last of
  duplicate members.
- **M5** Attester discovery documents were fetched before the credential
  signature was checked, for chains of any length (Rust async path, JS,
  Python); Python fetches had no total wall-clock deadline.
- **M6** JS and Python threw raw exceptions on malformed discovery
  documents, revocation documents and AgentCards; they now return
  `DISCOVERY_INVALID`.
- **L1** No address guard on discovery, revocation and AgentCard fetches;
  single-label names accepted as domains.
- **L2** Web Bot Auth directory cache was unbounded and refetched on every
  unknown `keyid`.
- **L3** Go structured-field dictionary and parameter parsing was quadratic
  in the number of members.
- **L4** Go zero-value `DirectoryFetchOptions{}` disabled the address guard
  and the https requirement.
- **L5** Python skipped revocation checks for an empty (`{}`) revocation
  document.
- **L6** Revocation documents: future `updated_at` accepted; signing key
  not checked for expiry or use.
- **L7** A Web Bot Auth nonce could be forgotten in the same second its
  signature was still acceptable.
- **L8** JS, Go and Python treated mistyped constraints and unknown
  `data_classification_max` values as narrower than the discovery defaults.
- **L9** Trust bundle expiry was not enforced by the Rust CLI, JS
  `verifyCredentialWithBundle` and Python `verify_credential_with_bundle`.
- **L10** Go CLI reset the pin store on any read error.
- **L11** Go `wba.DirectoryKeyStore` was not safe for concurrent use.
- **L12** Rust: an RSA JWK with an empty modulus caused an arithmetic
  underflow (a panic in debug builds) instead of a key format error.
- **L14** `aud: ""` skipped the audience check in JS, Go and Python; Go
  accepted non-strict base64url in JWTs.

- **M7** DNS TXT cross-verification passed when the record matched any key
  in the discovery document, so a party controlling only the web server
  could keep the legitimate key and append its own.
- **M8** The reference middleware examples accepted any
  `Authorization: AgentPin <value>` without verifying it.
- **M9** `agentpin-server` read the revocation and discovery documents once
  at startup, so a revocation was not served until the next restart.
- **L15** DNS TXT lookup dropped records the parser accepts (`V=agentpin1`,
  `v = agentpin1`), turning a published record into an absent one.
- **L16** Transport helpers had no size limit; JS `mcpExtractCredential` /
  `wsExtractCredential` and Python `mcp_extract_credential` /
  `ws_extract_credential` raised `TypeError` / `AttributeError` on
  non-object input (`null`, arrays, scalars) instead of `AgentPinError`.

### Dependencies

- Rust: `serde_json` floor raised to 1.0.157 (RUSTSEC-2026-0650, -0649,
  -0659); lockfile updates for `url` 2.5.9 (RUSTSEC-2026-0592), `ecdsa`
  0.17.1 and `pin-project-lite` 0.2.19 (previous versions yanked).
- Rust: `ed25519-dalek` 3 (curve25519-dalek 5.1, RUSTSEC-2026-0620), and
  `chrono` replaced by `time` (RUSTSEC-2026-0543, unmaintained). The new
  `agentpin::clock` module has the timestamp helpers. Timestamps the Rust
  SDK writes are now whole-second UTC (`2026-12-22T10:00:00Z`) instead of
  `+00:00` with nanoseconds; every SDK already parses both.
- Go: `golang.org/x/net` v0.64.0 and toolchain go1.26.12 (GO-2026-7051,
  GO-2026-7052).
- CI: workflows run with `contents: read`; the documentation workflow
  builds without Pages write access and deploys in a separate job;
  `zensical` is pinned.

### Documentation

- `verify_credential` and its equivalents state that a key-bound credential
  (`cnf.jkt`) is only proven by `verify_bound_request`.
- Specification: §7.3 (pinning default and opt-in), §4.10.4 steps 6-7,
  §4.8.4-§4.8.5, §5.1, §5.6, §6.2, §6.4, §6.6, §8.1, §8.3, §14.6, §18.4,
  §18.5; signed key rotation statements added to §19 Future Work.

## [0.4.0] - 2026-11-11

Security release addressing the AP-1 through AP-23 review findings in all
four SDKs (Rust, Go, JavaScript, Python), plus Web Bot Auth support.
Specification bumped to 0.4.0; the document `agentpin_version` stays `"0.1"`.

### Added: Web Bot Auth

- RFC 9421 HTTP Message Signatures (`agentpin::httpsig`): signature base
  construction, `Signature-Input`/`Signature` parsing, Ed25519 (strict
  verification) and RSASSA-PSS SHA-512 (`rsa-pss-sha512`; signing keys of
  2048 to 4096 bits, verification up to 8192) signing and verification,
  `@query-param`, `Content-Digest`.
- Web Bot Auth profile (`agentpin::wba`), following
  draft-ietf-webbotauth-httpsig-protocol-01: Ed25519 or RSA keys with JWK
  thumbprint `keyid` (RFC 8037 / RFC 7638), request signing with a Dictionary `Signature-Agent`
  (legacy String form opt-in), verification with verified / invalid /
  unverified outcomes and key lookup keyed on (URL, keyid), and signed key
  directory responses. Optional replay protection through
  `VerifyOptions::nonce_store`, checked only after a signature verifies.
  Reproduces the draft's Ed25519 test vectors and verifies its RSA-PSS
  vectors; the shared vectors live in `testdata/web_bot_auth/vectors.json`.
- `agentpin::resolver_wba` (`fetch` feature): directory fetching with SSRF
  limits (https only, no redirects, non-public addresses refused, size, key
  count and time caps) and a cache that a failed refetch never evicts.
  `net::fetch_bounded` and `net::is_non_public` back it.
- AgentPin binding (spec §18): optional `cnf.jkt` credential claim
  (`credential::issue_bound_credential`), optional `web_bot_auth` discovery
  field, and `wba::verify_bound_request` / `wba::check_binding`.
- `agentpin-server --wba-key` serves a signed
  `/.well-known/http-message-signatures-directory`, only for its own hosts.
  RSA keys are accepted as well as Ed25519.
- CLI: `agentpin wba keygen | directory | sign` (with `--query-param`) and
  `agentpin issue --wba-jkt`.
- The ES256 credential profile is unchanged. The new fields are optional,
  so documents and credentials without them verify as before.

### Breaking wire changes

- **Challenge responses, delegation attestations and AgentCards are signed
  over new domain-separated inputs** (`context || 0x00 || (u32_be(len) ||
  field)*`, contexts `agentpin-response-v1`, `agentpin-attestation-v1`,
  `agentpin-agentcard-v1`). Objects signed by 0.3.x SDKs do not verify in
  this release and vice versa. JWT credentials and discovery documents are
  unchanged.
- AgentCard signatures now cover `agentpin_endpoint`, `public_key_jwk` and
  every unknown field (top-level and nested).
- Attestations bind `kid` and an optional `exp`.
- `allowed_domains: []` now means "restricted to nothing" (absent still means
  unrestricted).

### Supported runtimes

- Python package builds and CI use setuptools 83.0.0 or later to include its
  security fixes.
- Python now requires 3.10 or later; patched runtime dependencies require
  cryptography 50.0.0 and requests 2.33.0 or later.
- All Rust crates now require Rust 1.89 or later, matching the current dependency
  graph. CI tests both declared minimums alongside newer runtimes.

### New defaults

- `require_delegation_verification` (Go: `AllowUnverifiedDelegation` false):
  credentials with a delegation chain are rejected unless the chain verifies.
- `strict_capabilities`: true.
- `credential_ttl_max` enforced, default 86400 seconds.
- Revocation falls back to `https://{domain}/.well-known/agent-identity-revocations.json`
  when `revocation_endpoint` is absent; new `require_signed_revocation` and
  `revocation_max_age_secs` options.
- Every fetch: HTTPS only, no redirects, 10 s timeout, 1 MiB body cap, JSON
  content type required.
- TOFU pins every key of the first validated discovery document and accepts
  a new key when the document still lists a pinned one
  (`key_pinning.status: "rotated"`).
- Server: HSTS is opt-in (`--hsts`).
- Go module now requires Go 1.26 (floor of the patched `golang.org/x/net`),
  with Go 1.26.11 selected for its standard-library security fixes.

### Fixed

- **AP-1** (Critical) Mutual-auth response was a raw signing oracle that could
  forge credentials, attestations and AgentCards; responses now sign a
  domain-separated, verifier-bound structure.
- **AP-2** Delegation chains were never verified while results stayed
  `valid: true`; chains are now verified end to end and fail closed.
- **AP-3** TOFU pins were keyed on the raw `iss`, bypassable with a case
  variant; all domains are normalized (`normalize_domain`).
- **AP-4** AgentCard signature did not cover `agentpin_endpoint`; spec
  §4.10.4 step 5 (discovery binding) is implemented and
  `LocalAgentCardStore` requires a trust anchor.
- **AP-5** JS accepted credentials with missing or non-numeric `exp`/`iat`;
  claims are validated structurally in every SDK (`MALFORMED_CREDENTIAL`).
- **AP-6** Intersecting two disjoint allow-lists yielded "unrestricted";
  `AllowedDomains` is now a tri-state with pattern-aware matching.
- **AP-7** Rust `A2aAgentCardResolver` followed redirects.
- **AP-8** Docs published the wrong revocation schema and two SDKs silently
  failed open on it; revocation documents are validated structurally.
- **AP-9** Card-derived discovery documents were stamped `"0.3"` and always
  rejected.
- **AP-10** `LocalFileResolver` path traversal through an untrusted `iss`.
- **AP-11** `ChainResolver` swallowed revocation errors (fail-open).
- **AP-12** SSRF through an unvalidated `iss` and `revocation_endpoint`;
  JS/Python followed redirects on revocation fetches.
- **AP-13** No response-size limits or timeouts on fetches.
- **AP-14** Max-TTL cap bypassable via overflow; `credential_ttl_max` never
  enforced.
- **AP-15** Discovery-declared constraints could be dropped by omitting them
  from the credential; effective constraints are now merged (credential may
  only narrow).
- **AP-16** Rust `keygen` wrote private keys with default permissions and
  overwrote existing files; keys are created `0600` with `create_new`
  (`--force` to overwrite) and pin stores are written atomically.
- **AP-17** AgentCard canonicalization diverged on unknown fields between
  SDKs.
- **AP-18** Python raised uncaught exceptions on malformed input; JS crashed on
  a `null` payload.
- **AP-19** Nonces: single-use not enforced by default, recorded before the
  signature check, malformed timestamps accepted.
- **AP-20** Discovery key `exp` parse failures were ignored (now
  `KEY_EXPIRED`).
- **AP-21** Key `use`/`key_ops` never checked; `admin` could be granted through
  a wildcard; unknown capability verbs accepted.
- **AP-22** Vulnerable dependencies (h2, hickory-proto, rustls,
  rustls-webpki, rand, anyhow, golang.org/x/net) updated; `cargo audit`,
  `govulncheck`, `npm audit` and `pip-audit` gates added to CI.
- **AP-23** Hardening: CLI `--credential`/`--constraints` are always literal
  (new `--credential-file`/`--constraints-file`), `KeyPair` redacts its
  private key in `Debug` and zeroizes it on drop, server returns 500 on
  serialization failure, strict base64url decoding in JS/Python, and doc
  drift corrected.

### Added

- Signed revocation documents and signed, expiring trust bundles
  (`agentpin-revocation-v1`, `agentpin-bundle-v1`).
- `sign_with_context`/`verify_with_context` and `domain_separated_input`
  helpers in every SDK.
- Cross-SDK conformance vectors in `testdata/conformance/` run by all four
  test suites.
- Fuzz targets: cargo-fuzz crate in `fuzz/`, Go native fuzz tests,
  fast-check (JS) and hypothesis (Python) properties.

### Rust cryptography

- p256 0.14 and crypto-bigint >= 0.7.6 (RUSTSEC-2026-0387), first shipped in
  0.3.1. Key generation uses the fallible OS-randomness API.
- PEM/JWK encodings, key IDs, credential DER signatures and persisted TOFU
  pins are preserved; fixed vectors produced by the unmodified 0.3.0 SDK
  guard this.
- Rust callers that name the public P-256 key types must also use p256 0.14.
- hickory-resolver >= 0.26.1, so downstream DNS-feature builds cannot retain
  the older release affected by RUSTSEC-2026-0119.

## [0.3.1] - 2026-11-04

Rust-only cryptography security backport, published to crates.io only. The
JavaScript, Python and Go SDKs stayed at 0.3.0.

- Upgrade to p256 0.14 and require crypto-bigint >= 0.7.6 to address
  RUSTSEC-2026-0387. Key generation uses fallible OS randomness; rand 0.8 is
  removed from the default dependency graph.
- Preserve the 0.3.0 wire protocol, including DER credential/delegation
  signatures, PEM/JWK encodings, key IDs, and persisted TOFU pins. Regression
  vectors were generated with the unmodified 0.3.0 SDK.
- Rust callers that name public P-256 key types must also use p256 0.14.
- Update optional DNS support to hickory-resolver >= 0.26.1 to address
  RUSTSEC-2026-0119. Rust 1.89 is now required.

## [0.3.0] - 2026-05-14

### Added

Four-language parity (Rust, JavaScript, Python, Go) for the A2A AgentCard
extension surface and DNS TXT cross-verification. Cards signed in any of the
four SDKs verify cleanly in the other three; signature canonicalisation is
byte-identical across implementations.

#### A2A AgentCard extension types, signed builder, and verifier

- **`A2aAgentCard` + supporting types** — minimal A2A AgentCard subset
  (`A2aAgentCard`, `A2aAgentCapabilities`, `A2aAgentSkill`) plus the
  AgentPin-specific `AgentpinExtension` payload (`agentpin_endpoint`,
  `public_key_jwk`, `signature`). Inline definition rather than depending on
  the upstream `a2a-types` crate while the A2A spec is still draft.
- **`A2aAgentCardBuilder`** (Rust) / `buildAndSignAgentCard` (JS) /
  `build_and_sign_agent_card` (Python) / `a2a.BuildAndSignAgentCard` (Go) —
  turns an AgentDeclaration into a signed `A2aAgentCard`. Maps capabilities
  to skills via `capability_to_skill`; propagates `allowed_domains` from the
  source constraints into `A2aAgentCapabilities.allowed_domains`. Detached
  ECDSA P-256 signature covers the canonical bytes of the AgentCard with the
  extension cleared.
- **`verify_agentpin_extension(card)`** — verifies the AgentPin extension
  signature against the JWK embedded in the extension. Sorted-key canonical
  JSON shared across all four SDKs; mirrors the canonicalisation pattern
  used by SchemaPin.
- **`AllowedDomains` typed wrapper** — extracted from
  `Constraints::allowed_domains` and exposed for cross-protocol use
  (SchemaPin v1.4's `A2aVerificationContext` scopes tool verification to the
  intersection of caller and provider domains). Empty list = no restriction
  (all domains trusted) by convention; `intersect(unrestricted, X) = X`.
- **`a2a_endpoint` field** on `DiscoveryDocument` — optional URL of the
  entity's A2A AgentCard endpoint, enabling cross-protocol discovery.

#### Discovery resolvers for A2A AgentCards

- **`LocalAgentCardStore`** (all SDKs) — in-memory store of pre-registered
  AgentCards keyed by their AgentPin discovery domain. Verifies the
  AgentPin extension signature at registration time and pre-derives a
  `DiscoveryDocument` so the rest of the AgentPin verification stack runs
  unchanged. Supports Symbiont's push-based external-agent registration
  flow where the coordinator receives AgentCard JSON inline rather than
  fetching it from a `.well-known` endpoint.
- **`A2aAgentCardResolver`** (all SDKs; gated on `fetch` in Rust) — fetches
  `https://{domain}/.well-known/agent-card.json`, verifies the AgentPin
  extension, cross-checks that the embedded `agentpin_endpoint` host
  matches the fetched domain, and derives a `DiscoveryDocument`. Exposes
  the original A2A representation alongside the derived doc for callers
  that want both.

#### DNS TXT cross-verification at `_agentpin.{domain}`

- **`dns` module** (all SDKs) — `parse_txt_record`, `verify_dns_match`,
  `txt_record_name`. Wire format mirrors SchemaPin's `_schemapin.{domain}`
  record with the version tag changed:
  `"v=agentpin1; kid=...; fp=sha256:<hex>"`. Whitespace-tolerant parser,
  case-insensitive on `fp`, ignores unknown fields for forward
  compatibility.
- **`fetch_dns_txt(domain)`** — Rust: async lookup behind the new `dns`
  Cargo feature (`hickory-resolver`, `tokio`, `async-trait`). JavaScript:
  uses Node's built-in `dns/promises`. Python: uses the optional
  `dnspython` package. Go: `dns.LookupTxt(ctx, resolver, domain)` over the
  standard-library `net.Resolver`.
- **Multi-key match semantics** — AgentPin discovery docs may carry several
  keys for rotation; a published TXT record need only match one of them.
  When the TXT carries an explicit `kid`, the matching key MUST also carry
  the same `kid`.
- **Fail-closed on mismatch** — a publisher who *intentionally* publishes a
  TXT record has signaled DNS is part of their trust chain. Divergence
  between DNS and `.well-known` indicates compromise of one channel and is
  treated as a hard failure.

#### Go SDK (fourth-language port)

- **Initial `go/` SDK** — wire-compatible with Rust, JavaScript, and Python.
  Mirrors the package layout of the SchemaPin Go SDK. Module path:
  `github.com/ThirdKeyAi/agentpin/go`.
- **Packages**: `crypto`, `jwk`, `jwt`, `types`, `discovery`, `credential`,
  `verification`, `revocation`, `pinning`, `delegation`, `mutual`, `nonce`,
  `bundle`, `resolver`, plus the new `a2a` and `dns` packages added in this
  release.
- **CLI**: `cmd/agentpin` with `keygen`, `issue`, `verify`, `bundle`
  subcommands matching the Rust binary.
- **ES256-only** enforcement implemented inline using `crypto/ecdsa`. The
  JWT verifier rejects `none`, `HS256`, `RS256`, `ES384`, and any other
  algorithm before any signature work. No third-party JWT dependency.
- **CI**: `.github/workflows/go.yml` runs `go test`, `go vet`, and
  `gofmt -l` on every PR touching `go/**`. The version-consistency check
  in `.github/workflows/release.yml` validates the Go SDK's declared
  version against the Rust/JavaScript/Python versions.

### Changed

- Cross-SDK version coordination — Rust, JavaScript, Python, and Go SDKs
  all release as **0.3.0** together. The earlier `0.3.0-alpha.1` Rust
  preview is superseded by this entry.
- **Rust MSRV bumped from 1.70 to 1.86.** Downstream ecosystem crates
  (`getrandom`, `clap_builder`, the `icu_*` family) have moved to edition
  2024 and/or to declared rust-version 1.86, making the previously-
  declared 1.70 floor unbuildable from scratch in practice. The CI
  matrix's MSRV row now tests against 1.86.

### Notes

- This release is the unblock for **Symbiont v1.8.0 Phase 3** (AgentPin-
  verified AgentCards, A2A auth middleware) and **SchemaPin v1.4.0**'s
  `A2aVerificationContext` (which consumes `AllowedDomains` for tool-
  verification scoping). Both downstream releases were waiting on this
  surface.
- DNS TXT defends against HTTPS-origin compromise (compromised hosting
  account, expired domain not removed from CDN, ACME ownership-validation
  bypass) and TLS cert mis-issuance — the DNS credential chain (registrar,
  DNS provider, optionally DNSSEC) is independent of the HTTPS hosting
  chain. Spec § 4.8.3 reserved this slot in v0.1; this release ships the
  implementation across all SDKs.
- All additions are purely additive — v0.2.0 callers are unaffected.
  Discovery documents without `a2a_endpoint`, AgentCards without an
  `agentpin` extension, and absent `_agentpin` TXT records all behave
  exactly as before.

## [0.2.0] - 2026-02-12

### Added

#### Trust Bundles & Alternative Discovery
- **Trust bundles** for offline and air-gapped verification — pre-package discovery + revocation data
- **`DiscoveryResolver` trait** with pluggable discovery strategies:
  - `WellKnownResolver`: HTTP `.well-known` lookups (default)
  - `DnsTxtResolver`: DNS TXT record discovery
  - `ManualResolver`: Pre-configured static documents
- **`directory_listing` field** on `AgentDeclaration` for multi-agent domain enumeration
- **JavaScript SDK**: Trust bundle support, resolver abstraction
- **Python SDK**: Trust bundle support, resolver abstraction

## [0.1.1] - 2026-02-10

### Fixed
- **PyPI README**: Added package README for PyPI listing
- **npm README**: Added package README, fixed package URLs
- Bumped JavaScript package to 0.1.1, Python package to 0.1.1

## [0.1.0] - 2026-02-08

### Added

#### Core Protocol
- **ECDSA P-256 keypair generation** with JWK export
- **JWT credential issuance** (ES256 signed, configurable TTL)
- **12-step credential verification** flow:
  - JWT parsing, algorithm validation (ES256 only), signature verification
  - Domain binding, discovery resolution, key matching
  - TOFU key pinning (JWK thumbprint), expiration, revocation
  - Capability validation, delegation chain verification
- **TOFU key pinning** with JWK thumbprint persistence
- **Delegation chains** with capability narrowing and depth limits
- **Mutual authentication** with 128-bit nonce challenge-response
- **Credential, agent, and key-level revocation**

#### Crates
- `agentpin` — Core library (no mandatory HTTP dependency)
- `agentpin-cli` — CLI binary (`keygen`, `issue`, `verify`, `bundle`)
- `agentpin-server` — Axum server for `.well-known` endpoints

#### Cross-Language SDKs
- **JavaScript** (`agentpin` npm package): Full protocol implementation
- **Python** (`agentpin` PyPI package): Full protocol implementation

#### Discovery
- `.well-known/agent-identity.json` discovery document format
- `.well-known/agent-identity-revocations.json` revocation endpoint
- Capability-scoped credentials with constraints (`max_ttl_secs`, `allowed_scopes`)
