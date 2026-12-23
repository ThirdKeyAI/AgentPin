/**
 * DNS TXT cross-verification at `_agentpin.{domain}` (v0.3.0).
 *
 * Mirrors the Rust `agentpin::dns` module. The wire format is
 *
 *   _agentpin.example.com.  3600  IN  TXT  "v=agentpin1; kid=acme-2026-04; fp=sha256:a1b2c3..."
 *
 * Semantics:
 *   - Absent record   -> no effect (DNS TXT is purely additive)
 *   - Present matching -> verification succeeds
 *   - Present mismatching / malformed -> hard failure (DISCOVERY_INVALID)
 *
 * Mismatch is fail-closed because a publisher who *intentionally* published a
 * TXT record has signaled DNS is part of their trust chain.
 */

import { jwkThumbprint } from './jwk.js';
import { AgentPinError, ErrorCode } from './types.js';

const VERSION = 'agentpin1';
const FP_PREFIX = 'sha256:';

/**
 * Parse a raw TXT record value (e.g. `"v=agentpin1; kid=acme-2026-04; fp=sha256:..."`).
 *
 * Whitespace around `;` and `=` is tolerated. Field order is not significant.
 * Throws on missing `v`/`fp`, unknown version, or malformed fingerprint.
 * Unknown fields are ignored for forward compatibility.
 *
 * @param {string} value
 * @returns {{ version: string, kid: string|null, fingerprint: string }}
 */
export function parseTxtRecord(value) {
    let version = null;
    let kid = null;
    let fp = null;

    for (const rawPart of value.split(';')) {
        const part = rawPart.trim();
        if (part.length === 0) continue;
        const eq = part.indexOf('=');
        if (eq === -1) {
            throw new AgentPinError(
                ErrorCode.DISCOVERY_INVALID,
                `DNS TXT field missing '=': ${part}`
            );
        }
        const k = part.slice(0, eq).trim().toLowerCase();
        const v = part.slice(eq + 1).trim();
        switch (k) {
        case 'v':
            version = v;
            break;
        case 'kid':
            kid = v;
            break;
        case 'fp':
            fp = v.toLowerCase();
            break;
        default:
            // Forward-compat: ignore unknown fields.
            break;
        }
    }

    if (version === null) {
        throw new AgentPinError(
            ErrorCode.DISCOVERY_INVALID,
            'DNS TXT record missing required \'v\' field'
        );
    }
    if (version !== VERSION) {
        throw new AgentPinError(
            ErrorCode.DISCOVERY_INVALID,
            `DNS TXT unsupported version: ${version}`
        );
    }
    if (fp === null) {
        throw new AgentPinError(
            ErrorCode.DISCOVERY_INVALID,
            'DNS TXT record missing required \'fp\' field'
        );
    }
    if (!fp.startsWith(FP_PREFIX)) {
        throw new AgentPinError(
            ErrorCode.DISCOVERY_INVALID,
            `DNS TXT 'fp' must be sha256:<hex>: ${fp}`
        );
    }

    return { version, kid, fingerprint: fp };
}

function normalizedThumbprint(jwk) {
    const computed = jwkThumbprint(jwk).toLowerCase();
    return computed.startsWith(FP_PREFIX) ? computed : `${FP_PREFIX}${computed}`;
}

/**
 * Cross-check a parsed TXT record's fingerprint against a discovery document.
 *
 * Returns the `kid`s of the keys that match `txt.fingerprint` (and `txt.kid`
 * when present); never empty. Throws `AgentPinError(DISCOVERY_INVALID)` when
 * no key in `discovery.public_keys` matches.
 *
 * Only the returned keys are DNS-anchored. The discovery document is
 * unsigned, so anyone able to serve it can keep the matching key and append
 * another. To accept a credential on the strength of the DNS record, use
 * `verifyDnsSigningKey`.
 *
 * @param {object} discovery
 * @param {{ kid: string|null, fingerprint: string }} txt
 * @returns {string[]}
 */
export function verifyDnsMatch(discovery, txt) {
    const target = txt.fingerprint.toLowerCase();
    const matched = (discovery.public_keys || [])
        .filter((jwk) => normalizedThumbprint(jwk) === target)
        .filter((jwk) => !txt.kid || jwk.kid === txt.kid)
        .map((jwk) => jwk.kid);
    if (matched.length === 0) {
        throw new AgentPinError(
            ErrorCode.DISCOVERY_INVALID,
            `DNS TXT fingerprint ${target} does not match any key in the discovery document`
        );
    }
    return matched;
}

/**
 * Require that the key which signed a credential is the DNS-anchored one.
 *
 * Succeeds only when the discovery document has a key with `signingKid` and
 * every key with that `kid` has the thumbprint published in the TXT record.
 * Throws `AgentPinError(DISCOVERY_INVALID)` otherwise.
 *
 * @param {object} discovery
 * @param {{ kid: string|null, fingerprint: string }} txt
 * @param {string} signingKid - `kid` from the credential's JWT header
 */
export function verifyDnsSigningKey(discovery, txt, signingKid) {
    verifyDnsMatch(discovery, txt);
    const target = txt.fingerprint.toLowerCase();
    const candidates = (discovery.public_keys || []).filter((jwk) => jwk.kid === signingKid);
    const anchored = typeof signingKid === 'string'
        && candidates.length > 0
        && (!txt.kid || txt.kid === signingKid)
        && candidates.every((jwk) => normalizedThumbprint(jwk) === target);
    if (!anchored) {
        throw new AgentPinError(
            ErrorCode.DISCOVERY_INVALID,
            `signing key '${signingKid}' is not the key anchored by the DNS TXT record`
        );
    }
}

/**
 * Choose the AgentPin record among the TXT values published at one name.
 *
 * Every value is parsed and the first that parses is returned. Unrelated TXT
 * data is skipped; a value that is recognizably an AgentPin record but
 * malformed throws. `null` means no AgentPin record was published: the
 * cross-check did not run, which is not a pass.
 *
 * @param {string[]} values
 * @returns {{ version: string, kid: string|null, fingerprint: string }|null}
 */
export function selectTxtRecord(values) {
    let malformed = null;
    for (const value of values) {
        try {
            return parseTxtRecord(value);
        } catch (err) {
            if (!malformed && value.replace(/\s+/g, '').toLowerCase().includes('v=agentpin')) {
                malformed = err;
            }
        }
    }
    if (malformed) throw malformed;
    return null;
}

/**
 * Build the lookup name for a domain: `_agentpin.{domain}` with any trailing
 * dot stripped.
 *
 * @param {string} domain
 * @returns {string}
 */
export function txtRecordName(domain) {
    return `_agentpin.${domain.replace(/\.+$/, '')}`;
}

/**
 * Fetch and parse the `_agentpin.{domain}` TXT record using Node's built-in
 * `dns/promises`.
 *
 * Returns:
 *   - `null` when no `_agentpin` TXT record exists (or DNS NODATA/NOTFOUND).
 *     The cross-check did not run: treat the domain as unauthenticated by
 *     DNS, not as verified
 *   - parsed record when present
 * Throws `AgentPinError(DISCOVERY_INVALID)` when the record exists but is
 * malformed, or `AgentPinError(DISCOVERY_FETCH_FAILED)` for other DNS errors.
 *
 * When multiple TXT records exist at the same name, each is parsed and the
 * first that parses is used (see `selectTxtRecord`). Multiple chunks per
 * record are joined per RFC 1464.
 *
 * @param {string} domain
 * @returns {Promise<{ version: string, kid: string|null, fingerprint: string }|null>}
 */
export async function fetchDnsTxt(domain) {
    const { resolveTxt } = await import('dns/promises');
    const name = txtRecordName(domain);

    let records;
    try {
        records = await resolveTxt(name);
    } catch (err) {
        if (err && (err.code === 'ENODATA' || err.code === 'ENOTFOUND')) {
            return null;
        }
        throw new AgentPinError(
            ErrorCode.DISCOVERY_FETCH_FAILED,
            `DNS TXT lookup failed for ${name}: ${err.message || err}`
        );
    }

    return selectTxtRecord(records.map((chunks) => chunks.join('')));
}
