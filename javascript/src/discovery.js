/**
 * Discovery document handling for AgentPin.
 */

import { AgentPinError, ErrorCode } from './types.js';
import { normalizeDomain, validateHttpsUrlForDomain } from './domain.js';
import { fetchJsonBounded } from './net.js';
import { domainPatternMatches } from './constraint.js';
import { normalizeSignatureAgent } from './wba.js';

/**
 * Build a new discovery document.
 * @param {string} entity - Domain name
 * @param {string} entityType - One of EntityType values
 * @param {object[]} publicKeys - Array of JWK objects
 * @param {object[]} agents - Array of AgentDeclaration objects
 * @param {number} maxDelegationDepth
 * @param {string} updatedAt - ISO 8601 timestamp
 * @param {object} [opts]
 * @param {string} [opts.a2aEndpoint] - Optional A2A AgentCard endpoint URL (v0.3.0)
 * @param {string[]} [opts.signatureAgents] - Web Bot Auth key directories this entity vouches for (spec §18)
 * @returns {object} Discovery document
 */
export function buildDiscoveryDocument(entity, entityType, publicKeys, agents, maxDelegationDepth, updatedAt, opts = {}) {
    const doc = {
        agentpin_version: '0.1',
        entity,
        entity_type: entityType,
        public_keys: publicKeys,
        agents,
        revocation_endpoint: `https://${entity}/.well-known/agent-identity-revocations.json`,
        max_delegation_depth: maxDelegationDepth,
        updated_at: updatedAt,
    };
    if (opts.a2aEndpoint) {
        doc.a2a_endpoint = opts.a2aEndpoint;
    }
    if (opts.signatureAgents) {
        doc.web_bot_auth = { signature_agents: [...opts.signatureAgents] };
    }
    return doc;
}

function isPlainObject(v) {
    return v !== null && typeof v === 'object' && !Array.isArray(v);
}

function present(v) {
    return v !== undefined && v !== null;
}

function schemaError(message) {
    return new AgentPinError(ErrorCode.DISCOVERY_INVALID, message);
}

function requireOptionalString(obj, field, where) {
    if (present(obj[field]) && typeof obj[field] !== 'string') {
        throw schemaError(`${where}${field} must be a string`);
    }
}

function isStringArray(v) {
    return Array.isArray(v) && v.every((s) => typeof s === 'string');
}

/**
 * Schema pass over the parts of a discovery document the verifier reads, so
 * a malformed document is a DISCOVERY_INVALID result instead of a TypeError
 * somewhere downstream.
 */
function validateDiscoverySchema(doc) {
    for (const field of ['entity', 'entity_type', 'revocation_endpoint', 'policy_url', 'schemapin_endpoint', 'a2a_endpoint', 'updated_at']) {
        requireOptionalString(doc, field, '');
    }
    if (!Array.isArray(doc.public_keys) || doc.public_keys.length === 0) {
        throw schemaError('Discovery document must have at least one public key');
    }
    doc.public_keys.forEach((k, i) => {
        if (!isPlainObject(k)) throw schemaError(`public_keys[${i}] must be an object`);
        if (typeof k.kid !== 'string' || k.kid.length === 0) {
            throw schemaError(`public_keys[${i}].kid must be a non-empty string`);
        }
        for (const field of ['kty', 'crv', 'x', 'y', 'use', 'exp']) {
            requireOptionalString(k, field, `public_keys[${i}].`);
        }
        if (present(k.key_ops) && !isStringArray(k.key_ops)) {
            throw schemaError(`public_keys[${i}].key_ops must be an array of strings`);
        }
    });
    if (!Array.isArray(doc.agents)) {
        throw schemaError('agents must be an array');
    }
    doc.agents.forEach((a, i) => {
        if (!isPlainObject(a)) throw schemaError(`agents[${i}] must be an object`);
        if (typeof a.agent_id !== 'string' || a.agent_id.length === 0) {
            throw schemaError(`agents[${i}].agent_id must be a non-empty string`);
        }
        for (const field of ['name', 'description', 'version', 'agent_type', 'status']) {
            requireOptionalString(a, field, `agents[${i}].`);
        }
        if (present(a.capabilities) && !isStringArray(a.capabilities)) {
            throw schemaError(`agents[${i}].capabilities must be an array of strings`);
        }
        if (present(a.constraints) && !isPlainObject(a.constraints)) {
            throw schemaError(`agents[${i}].constraints must be an object`);
        }
        if (present(a.credential_ttl_max) && !(Number.isSafeInteger(a.credential_ttl_max) && a.credential_ttl_max >= 0)) {
            throw schemaError(`agents[${i}].credential_ttl_max must be a non-negative integer`);
        }
    });
    if (present(doc.web_bot_auth) && !isPlainObject(doc.web_bot_auth)) {
        throw schemaError('web_bot_auth must be an object');
    }
    // A missing or non-numeric depth would make every later depth comparison
    // NaN (never true), so it is required to be an integer here.
    if (!Number.isInteger(doc.max_delegation_depth) || doc.max_delegation_depth < 0 || doc.max_delegation_depth > 3) {
        throw schemaError('max_delegation_depth must be an integer 0-3');
    }
}

/**
 * Validate a discovery document: structural schema (types of every field
 * the verifier reads), entity binding, endpoint URLs and delegation depth.
 * @param {object} doc
 * @param {string} expectedEntity
 * @throws {AgentPinError}
 */
export function validateDiscoveryDocument(doc, expectedEntity) {
    if (!isPlainObject(doc)) {
        throw new AgentPinError(ErrorCode.DISCOVERY_INVALID, 'Discovery document must be a JSON object');
    }
    if (doc.agentpin_version !== '0.1') {
        throw new AgentPinError(
            ErrorCode.DISCOVERY_INVALID,
            `Unsupported version: ${doc.agentpin_version}`
        );
    }
    // Compare entity and the expected domain in normalized form (AP-3).
    const expected = normalizeDomain(expectedEntity);
    let entity;
    try {
        entity = normalizeDomain(doc.entity);
    } catch (e) {
        throw new AgentPinError(ErrorCode.DISCOVERY_INVALID, `Invalid entity: ${e.message}`);
    }
    if (entity !== expected) {
        throw new AgentPinError(
            ErrorCode.DOMAIN_MISMATCH,
            `Discovery entity '${doc.entity}' does not match expected '${expectedEntity}'`
        );
    }
    // Endpoints the verifier may fetch must be https on the entity's own
    // host (AP-12; spec §17 for a2a_endpoint).
    if (doc.revocation_endpoint !== undefined && doc.revocation_endpoint !== null) {
        try {
            validateHttpsUrlForDomain(doc.revocation_endpoint, entity);
        } catch (e) {
            throw new AgentPinError(ErrorCode.DISCOVERY_INVALID, `Invalid revocation_endpoint: ${e.message}`);
        }
    }
    if (doc.a2a_endpoint !== undefined && doc.a2a_endpoint !== null) {
        try {
            validateHttpsUrlForDomain(doc.a2a_endpoint, entity);
        } catch (e) {
            throw new AgentPinError(ErrorCode.DISCOVERY_INVALID, `Invalid a2a_endpoint: ${e.message}`);
        }
    }
    validateDiscoverySchema(doc);
    // Web Bot Auth directories the entity vouches for (spec §18): any https
    // URL, since key directories may be hosted by a provider.
    if (doc.web_bot_auth !== undefined && doc.web_bot_auth !== null) {
        const agents = doc.web_bot_auth.signature_agents;
        if (!Array.isArray(agents) || agents.length === 0 || agents.length > 16) {
            throw new AgentPinError(
                ErrorCode.DISCOVERY_INVALID,
                'web_bot_auth.signature_agents must list 1-16 URLs'
            );
        }
        for (const url of agents) {
            try {
                if (typeof url !== 'string') throw new Error('not a string');
                normalizeSignatureAgent(url);
            } catch (e) {
                throw new AgentPinError(ErrorCode.DISCOVERY_INVALID, `Invalid web_bot_auth signature agent: ${e.message}`);
            }
        }
    }
}

/**
 * Find a public key by kid in a discovery document.
 * @param {object} doc
 * @param {string} kid
 * @returns {object|null}
 */
export function findKeyByKid(doc, kid) {
    if (!doc || !Array.isArray(doc.public_keys)) return null;
    return doc.public_keys.find(k => k && k.kid === kid) || null;
}

/**
 * Find an agent declaration by agent_id.
 * @param {object} doc
 * @param {string} agentId
 * @returns {object|null}
 */
export function findAgentById(doc, agentId) {
    if (!doc || !Array.isArray(doc.agents)) return null;
    return doc.agents.find(a => a && a.agent_id === agentId) || null;
}

/**
 * Helpers for working with the `allowed_domains` constraint as a typed
 * allow-list (v0.3.0, made a proper tri-state in v0.4 — AP-6).
 *
 * Three states: `null`/`undefined` is *unrestricted* (the field is absent on
 * the wire); an array, including an empty one, is *restricted* to the listed
 * literals and `*.` patterns (spec §5.5). "No restriction" and "restricted to
 * nothing" are therefore distinct: the intersection of two disjoint
 * allow-lists is `[]`, which allows nothing and is never re-interpreted as
 * unrestricted. Mirrors `AllowedDomains` in the Rust SDK.
 */
export const AllowedDomains = Object.freeze({
    /** The unrestricted allow-list (`null`). */
    unrestricted() {
        return null;
    },
    /** Construct a restricted list from any iterable of strings; empty allows nothing. */
    fromDomains(iter) {
        return Array.from(iter, (d) => String(d));
    },
    /** `true` when the list places no restriction (`null`/`undefined`). */
    isUnrestricted(list) {
        return list === null || list === undefined;
    },
    /** `true` when `domain` is allowed: unrestricted allows all, entries use §5.5 patterns, `[]` allows nothing. */
    allows(list, domain) {
        if (this.isUnrestricted(list)) return true;
        return list.some((pattern) => domainPatternMatches(pattern, domain));
    },
    /**
     * Intersection of two allow-lists. `unrestricted ∩ X = X`; otherwise the
     * entries of either list that are allowed by the other (so
     * `*.corp.com ∩ api.corp.com = api.corp.com`). Disjoint lists yield `[]`,
     * which allows nothing.
     */
    intersect(a, b) {
        if (this.isUnrestricted(a)) return this.isUnrestricted(b) ? null : [...b];
        if (this.isUnrestricted(b)) return [...a];
        const out = [];
        for (const d of a) if (this.allows(b, d) && !out.includes(d)) out.push(d);
        for (const d of b) if (this.allows(a, d) && !out.includes(d)) out.push(d);
        return out;
    },
    /**
     * Pull the typed list out of a `Constraints` object. Returns
     * `unrestricted()` when the constraints have no `allowed_domains` and a
     * copy of the list (including an empty one) when present.
     */
    fromConstraints(constraints) {
        if (!constraints || constraints.allowed_domains === undefined || constraints.allowed_domains === null) {
            return this.unrestricted();
        }
        return [...constraints.allowed_domains];
    },
});

/**
 * Fetch a discovery document from a domain over HTTPS.
 *
 * No redirects, 10 s timeout, 1 MiB body cap, JSON content type required
 * (see `net.js`).
 * @param {string} domain
 * @param {object} [opts] - Forwarded to `fetchJsonBounded` (fetchImpl, publicOnly, timeoutMs, maxBytes)
 * @returns {Promise<object>}
 */
export async function fetchDiscoveryDocument(domain, opts = {}) {
    domain = normalizeDomain(domain);
    const url = `https://${domain}/.well-known/agent-identity.json`;
    const doc = await fetchJsonBounded(url, opts);
    if (doc === null) {
        throw new AgentPinError(ErrorCode.DISCOVERY_FETCH_FAILED, `HTTP 404 fetching ${url}`);
    }
    validateDiscoveryDocument(doc, domain);
    return doc;
}
