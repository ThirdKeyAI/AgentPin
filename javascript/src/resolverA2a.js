/**
 * A2aAgentCardResolver (v0.3.0) — fetches A2A AgentCards over HTTPS.
 *
 * Mirrors the Rust `agentpin::resolver_a2a` module:
 *   1. GET https://{domain}/.well-known/agent-card.json
 *   2. Verify the AgentPin extension signature against its embedded JWK
 *   3. Cross-check that the agentpin endpoint inside the card matches the
 *      fetched domain (defends against a card pointing at someone else's
 *      AgentPin discovery)
 *   4. Derive a DiscoveryDocument so the rest of the AgentPin stack runs
 *      unchanged
 */

import { verifyAgentpinExtension } from './a2a.js';
import { cardEndpointHost, deriveDiscoveryFromCard } from './resolverLocal.js';
import { fetchDiscoveryDocument } from './discovery.js';
import { fetchRevocationDocument, fetchRevocationDocumentIfPresent } from './revocation.js';
import { normalizeDomain, validateHttpsUrlForDomain, defaultRevocationEndpoint } from './domain.js';
import { fetchJsonBounded } from './net.js';
import { AgentPinError, ErrorCode } from './types.js';

const AGENT_CARD_PATH = '/.well-known/agent-card.json';
const DEFAULT_TIMEOUT_MS = 10000;

/**
 * Resolver that fetches an A2A AgentCard from a domain over HTTPS and
 * exposes both the original card and the derived discovery document.
 */
export class A2aAgentCardResolver {
    /**
     * @param {object} [options]
     * @param {number} [options.timeoutMs]
     * @param {Function} [options.fetchImpl]
     * @param {boolean} [options.requireDiscoveryBinding=true] - spec §4.10.4
     *   step 5: after the card signature verifies, fetch the domain's
     *   `.well-known/agent-identity.json` and require the card key to be
     *   published there by thumbprint (AP-4) and usable (unexpired,
     *   signature use). The derived document then carries the published
     *   key, the domain's `revocation_endpoint` and the declared agent
     *   status. Disable only when another channel establishes the card's
     *   provenance; key expiry and agent status are then not available.
     * @param {boolean} [options.publicOnly=true] - Refuse hosts that are or
     *   resolve to non-public addresses (ignored when `fetchImpl` is given).
     */
    constructor({ timeoutMs = DEFAULT_TIMEOUT_MS, fetchImpl, requireDiscoveryBinding = true, publicOnly = true } = {}) {
        this.timeoutMs = timeoutMs;
        this._fetchOpts = { timeoutMs, publicOnly };
        if (fetchImpl) this._fetchOpts.fetchImpl = fetchImpl;
        this.requireDiscoveryBinding = requireDiscoveryBinding;
        this._lastCard = null;
        this._lastDomain = null;
    }

    /**
     * Return the last successfully resolved AgentCard for a domain, or
     * `null` when no card has been resolved for that domain yet.
     */
    lastCard(domain) {
        if (this._lastDomain !== domain) return null;
        return this._lastCard;
    }

    /**
     * Fetch + verify the AgentCard at `https://{domain}/.well-known/agent-card.json`
     * and return the derived discovery document.
     *
     * @param {string} domain
     * @returns {Promise<object>}
     */
    async resolveDiscovery(domain) {
        domain = normalizeDomain(domain);
        const url = `https://${domain}${AGENT_CARD_PATH}`;
        // No redirects (spec §4.8.5), bounded timeout and body size (AP-7, AP-13).
        const card = await fetchJsonBounded(url, this._fetchOpts);
        if (card === null) {
            throw new AgentPinError(ErrorCode.DISCOVERY_FETCH_FAILED, `Failed to fetch ${url}: HTTP 404`);
        }

        verifyAgentpinExtension(card);

        const endpointHost = cardEndpointHost(card);
        if (endpointHost !== domain) {
            throw new AgentPinError(
                ErrorCode.DOMAIN_MISMATCH,
                `AgentCard at ${domain} declares agentpin endpoint host ${endpointHost} (mismatch)`
            );
        }

        // Spec §4.10.4 step 5 (AP-4): bind the card to the AgentPin identity
        // by requiring its key in the authoritative discovery document.
        // The derived document takes its key (with expiry), revocation
        // endpoint and agent status from that document.
        let authoritative = null;
        if (this.requireDiscoveryBinding) {
            authoritative = await fetchDiscoveryDocument(domain, this._fetchOpts);
        }

        const discovery = deriveDiscoveryFromCard(card, authoritative);
        this._lastCard = card;
        this._lastDomain = domain;
        return discovery;
    }

    /**
     * Fetch the domain's revocation document, exactly as the well-known
     * path does: an endpoint declared in `discovery` (copied from the
     * authoritative document) must be https on the domain and any failure,
     * including 404, throws; with none declared the spec §8.1 default URL
     * is used and only a 404 there means "no revocations" (`null`).
     */
    async resolveRevocation(domain, discovery) {
        domain = normalizeDomain(domain);
        const endpoint = discovery && discovery.revocation_endpoint;
        if (endpoint !== undefined && endpoint !== null) {
            validateHttpsUrlForDomain(endpoint, domain);
            return fetchRevocationDocument(endpoint, this._fetchOpts);
        }
        return fetchRevocationDocumentIfPresent(defaultRevocationEndpoint(domain), this._fetchOpts);
    }
}
