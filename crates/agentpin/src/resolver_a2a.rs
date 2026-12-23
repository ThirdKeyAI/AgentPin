//! [`A2aAgentCardResolver`] — fetches A2A AgentCards over HTTPS (v0.3.0).
//!
//! Implements [`crate::resolver::AsyncDiscoveryResolver`] (gated on the
//! `fetch` feature). Performs:
//!
//! 1. `GET https://{domain}/.well-known/agent-card.json`
//! 2. JSON-decode into [`A2aAgentCard`]
//! 3. Verify the AgentPin extension signature against its embedded JWK
//! 4. Derive a [`DiscoveryDocument`] from the card so the rest of the
//!    AgentPin verification stack can run unchanged
//!
//! The resulting AgentCard is also exposed via [`A2aAgentCardResolver::last_card`]
//! for callers who want to inspect the original A2A representation alongside
//! the derived discovery doc.

#![cfg(feature = "fetch")]

use std::sync::Mutex;
use std::time::Duration;

use crate::a2a::verify_agentpin_extension;
use crate::error::Error;
use crate::resolver::AsyncDiscoveryResolver;
use crate::resolver_local::{card_endpoint_host, derive_discovery_from_card};
use crate::types::a2a::A2aAgentCard;
use crate::types::discovery::DiscoveryDocument;
use crate::types::revocation::RevocationDocument;

const AGENT_CARD_PATH: &str = "/.well-known/agent-card.json";
const DEFAULT_TIMEOUT_SECS: u64 = 10;

/// HTTPS resolver for A2A AgentCards published at `.well-known/agent-card.json`.
pub struct A2aAgentCardResolver {
    timeout: Duration,
    require_discovery_binding: bool,
    last_card: Mutex<Option<(String, A2aAgentCard)>>,
}

impl A2aAgentCardResolver {
    /// Construct with the default 10s timeout and discovery binding
    /// required.
    pub fn new() -> Self {
        Self {
            timeout: Duration::from_secs(DEFAULT_TIMEOUT_SECS),
            require_discovery_binding: true,
            last_card: Mutex::new(None),
        }
    }

    /// Construct with a custom HTTP request timeout.
    pub fn with_timeout(timeout: Duration) -> Self {
        Self {
            timeout,
            require_discovery_binding: true,
            last_card: Mutex::new(None),
        }
    }

    /// Control spec §4.10.4 step 5 (default `true`): after the card
    /// signature verifies, the domain's `.well-known/agent-identity.json`
    /// is fetched and the card key must be published there by thumbprint.
    /// Disabling this makes the resolver trust self-certifying cards; only
    /// do so when another channel establishes the card's provenance.
    pub fn with_discovery_binding(mut self, required: bool) -> Self {
        self.require_discovery_binding = required;
        self
    }

    /// Return the last successfully resolved AgentCard, if any.
    ///
    /// Useful for callers that want to inspect the A2A card's URL,
    /// capabilities, or skill list after `resolve_discovery` has converted
    /// it into a [`DiscoveryDocument`].
    pub fn last_card(&self, domain: &str) -> Option<A2aAgentCard> {
        self.last_card.lock().ok().and_then(|guard| {
            guard
                .as_ref()
                .and_then(|(d, c)| if d == domain { Some(c.clone()) } else { None })
        })
    }
}

impl Default for A2aAgentCardResolver {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait::async_trait]
impl AsyncDiscoveryResolver for A2aAgentCardResolver {
    async fn resolve_discovery(&self, domain: &str) -> Result<DiscoveryDocument, Error> {
        let domain = &crate::domain::normalize_domain(domain)?;
        let url = format!("https://{}{}", domain, AGENT_CARD_PATH);
        // No redirects (spec §4.8.5), bounded timeout and body size (AP-7,
        // AP-13).
        let opts = crate::net::FetchOptions {
            timeout: self.timeout,
            ..Default::default()
        };
        let body = crate::net::fetch_json_bounded(&url, &opts)
            .await
            .map_err(|e| Error::Discovery(e.to_string()))?
            .ok_or_else(|| Error::Discovery(format!("Failed to fetch {}: HTTP 404", url)))?;
        let card: A2aAgentCard = serde_json::from_slice(&body)
            .map_err(|_| Error::Discovery(format!("Failed to parse AgentCard at {}", url)))?;

        // Verify the extension signature before trusting any field.
        verify_agentpin_extension(&card)?;

        // Cross-check that the agentpin endpoint inside the card matches the
        // domain we just fetched from — defends against a card that points at
        // some other domain's AgentPin discovery.
        let endpoint_host = card_endpoint_host(&card)?;
        if &endpoint_host != domain {
            return Err(Error::Discovery(format!(
                "AgentCard at {} declares agentpin endpoint host {} (mismatch)",
                domain, endpoint_host
            )));
        }

        // Spec §4.10.4 step 5 (AP-4): bind the card to the AgentPin identity
        // by requiring its key in the authoritative discovery document. The
        // derived document then takes the published key (with its expiry),
        // the revocation endpoint and the agent status from that document.
        let discovery = if self.require_discovery_binding {
            let authoritative = crate::discovery::fetch_discovery_document_with(
                domain,
                &crate::net::FetchOptions {
                    timeout: self.timeout,
                    ..Default::default()
                },
            )
            .await?;
            crate::resolver_local::derive_bound_discovery(&card, &authoritative)?
        } else {
            derive_discovery_from_card(&card)?
        };

        // Cache the original card for callers that want to inspect it.
        if let Ok(mut guard) = self.last_card.lock() {
            *guard = Some((domain.to_string(), card));
        }

        Ok(discovery)
    }

    /// Resolve revocation data exactly as [`crate::resolver::WellKnownResolver`]
    /// does: the card-derived document carries the authoritative
    /// `revocation_endpoint` (fetched fail-closed); without one the spec
    /// §8.1 default endpoint is tried, where a 404 means "no revocations".
    async fn resolve_revocation(
        &self,
        domain: &str,
        discovery: &DiscoveryDocument,
    ) -> Result<Option<RevocationDocument>, Error> {
        crate::resolver::WellKnownResolver
            .resolve_revocation(domain, discovery)
            .await
    }
}
