pub mod crypto;
pub mod domain;
pub mod error;
pub mod jwk;
pub mod jwt;
#[cfg(feature = "fetch")]
pub mod net;
pub mod resolver;
pub mod types;

pub mod bundle;
pub mod clock;
pub mod credential;
pub mod delegation;
pub mod discovery;
pub mod mutual;
pub mod nonce;
pub mod pinning;
pub mod revocation;
pub mod rotation;
pub mod transport;
pub mod verification;

// v0.3.0: A2A AgentCard signing + verification, plus two new resolvers
// (LocalAgentCardStore always available; A2aAgentCardResolver behind `fetch`).
pub mod a2a;
#[cfg(feature = "fetch")]
pub mod resolver_a2a;
pub mod resolver_local;

// v0.3.0: DNS TXT cross-verification at `_agentpin.{domain}`. Parser/matcher
// always available; the async fetcher lives behind the `dns` Cargo feature.
pub mod dns;

// v0.4.0: RFC 9421 HTTP Message Signatures and the Web Bot Auth profile
// (Ed25519 request signing, key directories, AgentPin identity binding).
pub mod httpsig;
#[cfg(feature = "fetch")]
pub mod resolver_wba;
pub mod wba;
