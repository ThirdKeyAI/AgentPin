/**
 * Regression tests for the 2026-12 security review: delegation limits,
 * document schema validation, revocation on the AgentCard path, bundle
 * expiry, constraint typing and audience handling.
 */

import { test, describe } from 'node:test';
import assert from 'node:assert';
import {
    generateKeyPair, pemToJwk, encodeJwt, decodeJwtUnverified, issueCredential, Capability,
    buildDiscoveryDocument, validateDiscoveryDocument, findKeyByKid, findAgentById,
    buildRevocationDocument, addRevokedCredential, signRevocationDocument, verifyRevocationDocument,
    KeyPinStore, verifyCredentialOffline, verifyCredential, verifyChainDepth,
    createTrustBundle, signTrustBundle, verifyCredentialWithBundle,
    buildAndSignAgentCard, verifyAgentpinExtension, LocalAgentCardStore, A2aAgentCardResolver,
    mergeConstraints, constraintsSubsetOf,
    ErrorCode, EntityType, AgentStatus, RevocationReason,
} from '../src/index.js';
import { MAX_DELEGATION_CHAIN_LEN } from '../src/jwt.js';
import { CachingDirectoryResolver } from '../src/resolverWba.js';
import * as wba from '../src/wba.js';
import http from 'node:http';

const AGENT = 'urn:agentpin:example.com:agent';

function fixture() {
    const kp = generateKeyPair();
    const discovery = buildDiscoveryDocument('example.com', EntityType.MAKER, [pemToJwk(kp.publicKeyPem, 'k1')],
        [{ agent_id: AGENT, name: 'Agent', capabilities: ['read:*'], status: AgentStatus.ACTIVE }], 2, '2026-01-15T00:00:00Z');
    const jwt = issueCredential(kp.privateKeyPem, 'k1', 'example.com', AGENT, 'verifier.com',
        [new Capability('read:data')], null, null, 3600);
    return { kp, discovery, jwt };
}

function rawCredential(kp, extra = {}) {
    const now = Math.floor(Date.now() / 1000);
    return encodeJwt({ alg: 'ES256', typ: 'agentpin-credential+jwt', kid: 'k1' }, {
        iss: 'example.com', sub: AGENT, iat: now, exp: now + 600, jti: `jti-${Math.random()}`,
        agentpin_version: '0.1', capabilities: ['read:data'], ...extra,
    }, kp.privateKeyPem);
}

const attestation = (domain) => ({ domain, role: 'maker', agent_id: `urn:agentpin:${domain}:m`, kid: 'm1', attestation: 'AAAA' });

describe('delegation depth and chain length (M3, M5)', () => {
    test('max_delegation_depth must be an integer 0-3', () => {
        const { discovery } = fixture();
        for (const bad of [undefined, null, NaN, 'abc', '1', 1.5, -1, 4, Infinity, [], {}]) {
            const doc = { ...discovery, max_delegation_depth: bad };
            if (bad === undefined) delete doc.max_delegation_depth;
            assert.throws(() => validateDiscoveryDocument(doc, 'example.com'), /max_delegation_depth/, String(bad));
        }
        for (const ok of [0, 1, 3]) {
            assert.doesNotThrow(() => validateDiscoveryDocument({ ...discovery, max_delegation_depth: ok }, 'example.com'));
        }
    });

    test('verifyChainDepth fails closed on non-integer depths', () => {
        for (const depths of [[NaN], [undefined], ['abc'], [2, NaN], [null], [1.5]]) {
            assert.throws(() => verifyChainDepth(1, depths), /exceeds/, JSON.stringify(depths));
        }
        assert.throws(() => verifyChainDepth(NaN, [3]), /exceeds/);
        assert.doesNotThrow(() => verifyChainDepth(1, [2, 1]));
    });

    test('a discovery document without max_delegation_depth cannot authorize a chain', () => {
        const { kp, discovery } = fixture();
        delete discovery.max_delegation_depth;
        const jwt = rawCredential(kp, { delegation_chain: [attestation('maker.example')] });
        const r = verifyCredentialOffline(jwt, discovery, null, new KeyPinStore(), null, { requireDelegationVerification: false });
        assert.strictEqual(r.valid, false);
        assert.strictEqual(r.error_code, ErrorCode.DISCOVERY_INVALID);
    });

    test('delegation_chain longer than the cap is a malformed credential', () => {
        const { kp, discovery } = fixture();
        assert.strictEqual(MAX_DELEGATION_CHAIN_LEN, 3);
        const chain = ['a.example', 'b.example', 'c.example', 'd.example'].map(attestation);
        const jwt = rawCredential(kp, { delegation_chain: chain });
        assert.throws(() => decodeJwtUnverified(jwt), /delegation_chain has more than 3 entries/);
        const r = verifyCredentialOffline(jwt, discovery, null, new KeyPinStore(), null);
        assert.strictEqual(r.error_code, ErrorCode.MALFORMED_CREDENTIAL);
        assert.doesNotThrow(() => decodeJwtUnverified(rawCredential(kp, { delegation_chain: chain.slice(0, 3) })));
    });

    test('attester documents are fetched only after the credential signature verifies', async () => {
        const { kp, discovery } = fixture();
        const forger = generateKeyPair();
        const fetched = [];
        const fetchImpl = async (url) => {
            fetched.push(url);
            if (url === 'https://example.com/.well-known/agent-identity.json') {
                return new Response(JSON.stringify(discovery), { status: 200, headers: { 'content-type': 'application/json' } });
            }
            if (url === discovery.revocation_endpoint) {
                return new Response(JSON.stringify(buildRevocationDocument('example.com')), { status: 200, headers: { 'content-type': 'application/json' } });
            }
            return new Response('', { status: 404 });
        };
        const chain = { delegation_chain: [attestation('victim.example')] };
        const forged = await verifyCredential(rawCredential(forger, chain), new KeyPinStore(), null, { fetch: { fetchImpl } });
        assert.strictEqual(forged.error_code, ErrorCode.SIGNATURE_INVALID);
        assert.ok(!fetched.some((u) => u.includes('victim.example')), fetched.join(' '));
        // A correctly signed credential does reach the attester.
        const genuine = await verifyCredential(rawCredential(kp, chain), new KeyPinStore(), null, { fetch: { fetchImpl } });
        assert.strictEqual(genuine.error_code, ErrorCode.DELEGATION_INVALID);
        assert.ok(fetched.includes('https://victim.example/.well-known/agent-identity.json'));
    });
});

describe('malformed documents never throw (M6)', () => {
    test('validateDiscoveryDocument rejects mistyped fields', () => {
        const { discovery } = fixture();
        const cases = [
            { public_keys: 'nope' }, { public_keys: {} }, { public_keys: [null] }, { public_keys: [{ kid: 5 }] }, { public_keys: ['k'] },
            { agents: null }, { agents: {} }, { agents: [null] }, { agents: ['a'] }, { agents: [{ agent_id: 7 }] },
            { agents: [{ agent_id: AGENT, capabilities: 'read:*' }] }, { agents: [{ agent_id: AGENT, capabilities: [1] }] },
            { agents: [{ agent_id: AGENT, constraints: 'x' }] }, { agents: [{ agent_id: AGENT, status: 1 }] },
            { web_bot_auth: 'x' }, { entity: 5 }, { revocation_endpoint: 5 }, { updated_at: 5 },
        ];
        for (const patch of cases) {
            assert.throws(() => validateDiscoveryDocument({ ...discovery, ...patch }, 'example.com'),
                (e) => e.code === ErrorCode.DISCOVERY_INVALID, JSON.stringify(patch));
        }
        for (const doc of [null, undefined, 'x', 5, []]) {
            assert.throws(() => validateDiscoveryDocument(doc, 'example.com'), (e) => e.code === ErrorCode.DISCOVERY_INVALID);
        }
    });

    test('lookups tolerate malformed documents', () => {
        for (const doc of [null, {}, { public_keys: 'x', agents: 5 }, { public_keys: [null], agents: [null] }]) {
            assert.strictEqual(findKeyByKid(doc, 'k'), null);
            assert.strictEqual(findAgentById(doc, 'a'), null);
        }
    });

    test('verification returns DISCOVERY_INVALID instead of throwing', () => {
        const { jwt, discovery } = fixture();
        const docs = [
            null, 'x', {}, { ...discovery, agents: undefined }, { ...discovery, agents: [null] },
            { ...discovery, public_keys: 'k' }, { ...discovery, public_keys: [null] },
            { ...discovery, agents: [{ agent_id: AGENT, status: 'active', capabilities: 'read:*' }] },
        ];
        for (const doc of docs) {
            const r = verifyCredentialOffline(jwt, doc, null, new KeyPinStore(), null);
            assert.strictEqual(r.valid, false);
            assert.strictEqual(r.error_code, ErrorCode.DISCOVERY_INVALID, JSON.stringify(doc));
        }
        for (const rev of ['x', 5, [], {}, { agentpin_version: '0.1', entity: 'example.com', updated_at: '2026-01-01T00:00:00Z', revoked_keys: 'k' }]) {
            const r = verifyCredentialOffline(jwt, discovery, rev, new KeyPinStore(), null);
            assert.strictEqual(r.error_code, ErrorCode.DISCOVERY_INVALID, JSON.stringify(rev));
        }
        // An exception from an unexpected place is mapped, not propagated.
        const hostile = { ...discovery, public_keys: [new Proxy(discovery.public_keys[0], { get(t, p) { if (p === 'x') throw new TypeError('boom'); return t[p]; } })] };
        assert.strictEqual(verifyCredentialOffline(jwt, hostile, null, new KeyPinStore(), null).valid, false);
    });

    test('malformed agent cards are DISCOVERY_INVALID', () => {
        const kp = generateKeyPair();
        const card = buildAndSignAgentCard('https://example.com/agent',
            { agent_id: AGENT, name: 'Agent', capabilities: ['read:*'], status: AgentStatus.ACTIVE },
            kp.privateKeyPem, 'k1', 'https://example.com/.well-known/agent-identity.json');
        assert.doesNotThrow(() => verifyAgentpinExtension(card));
        const cases = [
            { name: 5 }, { skills: 'x' }, { skills: [null] }, { skills: [{ id: 1 }] }, { capabilities: 'x' },
            { capabilities: { allowed_domains: 'a.com' } },
            { agentpin: 'x' }, { agentpin: { ...card.agentpin, public_key_jwk: 'k' } },
            { agentpin: { ...card.agentpin, public_key_jwk: { kty: 'EC' } } },
            { agentpin: { ...card.agentpin, signature: 5 } }, { agentpin: { ...card.agentpin, agentpin_endpoint: 5 } },
        ];
        const store = new LocalAgentCardStore({ unanchored: true });
        for (const patch of cases) {
            const bad = { ...card, ...patch };
            assert.throws(() => verifyAgentpinExtension(bad), (e) => e.code === ErrorCode.DISCOVERY_INVALID, JSON.stringify(patch));
            assert.throws(() => store.register(bad), (e) => e.code === ErrorCode.DISCOVERY_INVALID);
        }
    });
});

describe('AgentCard path keeps revocation, key expiry and agent status (M2)', () => {
    const CARD_AGENT = 'urn:agentpin:example.com:tester';
    function cardFixture({ keyExp, status = AgentStatus.ACTIVE, declare = true } = {}) {
        const kp = generateKeyPair();
        const card = buildAndSignAgentCard('https://example.com/agent',
            { agent_id: CARD_AGENT, name: 'Tester', capabilities: ['read:*'], status: AgentStatus.ACTIVE },
            kp.privateKeyPem, 'kid-1', 'https://example.com/.well-known/agent-identity.json');
        const jwk = pemToJwk(kp.publicKeyPem, 'kid-1');
        if (keyExp) jwk.exp = keyExp;
        const agents = declare ? [{ agent_id: CARD_AGENT, name: 'Tester', capabilities: ['read:*'], status }] : [];
        const authoritative = buildDiscoveryDocument('example.com', EntityType.BOTH, [jwk], agents, 0, '2026-01-15T00:00:00Z');
        const jwt = issueCredential(kp.privateKeyPem, 'kid-1', 'example.com', CARD_AGENT, null, [new Capability('read:data')], null, null, 600);
        return { kp, card, authoritative, jwt };
    }

    test('resolver-anchored store returns the anchor revocation document', () => {
        const f = cardFixture();
        const rev = buildRevocationDocument('example.com');
        addRevokedCredential(rev, decodeJwtUnverified(f.jwt).payload.jti, RevocationReason.KEY_COMPROMISE);
        const store = new LocalAgentCardStore({ resolver: { resolveDiscovery: () => f.authoritative, resolveRevocation: () => rev } });
        store.register(f.card);
        const doc = store.resolveDiscovery('example.com');
        assert.strictEqual(doc.revocation_endpoint, f.authoritative.revocation_endpoint);
        assert.strictEqual(store.resolveRevocation('example.com', doc), rev);
        const r = verifyCredentialOffline(f.jwt, doc, store.resolveRevocation('example.com', doc), new KeyPinStore(), null);
        assert.strictEqual(r.error_code, ErrorCode.CREDENTIAL_REVOKED);
        // Revocation resolver failures propagate (fail closed).
        const failing = new LocalAgentCardStore({ resolver: { resolveDiscovery: () => f.authoritative, resolveRevocation: () => { throw new Error('down'); } } });
        failing.register(f.card);
        assert.throws(() => failing.resolveRevocation('example.com', doc), /down/);
    });

    test('agent status comes from the authoritative document and is re-read', () => {
        const f = cardFixture();
        const store = new LocalAgentCardStore({ resolver: { resolveDiscovery: () => f.authoritative } });
        store.register(f.card);
        assert.ok(verifyCredentialOffline(f.jwt, store.resolveDiscovery('example.com'), null, new KeyPinStore(), null).valid);
        f.authoritative.agents[0].status = AgentStatus.SUSPENDED;
        const doc = store.resolveDiscovery('example.com');
        assert.strictEqual(doc.agents[0].status, AgentStatus.SUSPENDED);
        assert.strictEqual(verifyCredentialOffline(f.jwt, doc, null, new KeyPinStore(), null).error_code, ErrorCode.AGENT_INACTIVE);
        // Undeclared in the authoritative document: the signed card is the declaration.
        const g = cardFixture({ declare: false });
        const s2 = new LocalAgentCardStore({ resolver: { resolveDiscovery: () => g.authoritative } });
        s2.register(g.card);
        assert.strictEqual(s2.resolveDiscovery('example.com').agents[0].status, AgentStatus.ACTIVE);
    });

    test('an expired or withdrawn authoritative key stops the card', () => {
        const expired = cardFixture({ keyExp: '2020-01-01T00:00:00Z' });
        const s1 = new LocalAgentCardStore({ resolver: { resolveDiscovery: () => expired.authoritative } });
        assert.throws(() => s1.register(expired.card), /not usable/);

        const f = cardFixture({ keyExp: '2999-01-01T00:00:00Z' });
        const store = new LocalAgentCardStore({ resolver: { resolveDiscovery: () => f.authoritative } });
        store.register(f.card);
        assert.strictEqual(store.resolveDiscovery('example.com').public_keys[0].exp, '2999-01-01T00:00:00Z');
        f.authoritative.public_keys[0].exp = '2020-01-01T00:00:00Z';
        assert.throws(() => store.resolveDiscovery('example.com'), /not usable/);
        f.authoritative.public_keys = [pemToJwk(generateKeyPair().publicKeyPem, 'other')];
        assert.throws(() => store.resolveDiscovery('example.com'), /not published/);
    });

    test('A2aAgentCardResolver binds key, status and revocation to the authoritative document', async () => {
        const f = cardFixture({ status: AgentStatus.SUSPENDED });
        const rev = buildRevocationDocument('example.com');
        const json = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
        const routes = {
            'https://example.com/.well-known/agent-card.json': () => json(f.card),
            'https://example.com/.well-known/agent-identity.json': () => json(f.authoritative),
            [f.authoritative.revocation_endpoint]: () => json(rev),
        };
        const fetchImpl = async (url) => (routes[url] ? routes[url]() : new Response('', { status: 404 }));
        const resolver = new A2aAgentCardResolver({ fetchImpl });
        const doc = await resolver.resolveDiscovery('example.com');
        assert.strictEqual(doc.agents[0].status, AgentStatus.SUSPENDED);
        assert.strictEqual(doc.revocation_endpoint, f.authoritative.revocation_endpoint);
        assert.deepStrictEqual(await resolver.resolveRevocation('example.com', doc), rev);
        // A declared endpoint fails closed.
        routes[f.authoritative.revocation_endpoint] = () => new Response('', { status: 404 });
        await assert.rejects(resolver.resolveRevocation('example.com', doc));
        // Expired authoritative key.
        f.authoritative.public_keys[0].exp = '2020-01-01T00:00:00Z';
        await assert.rejects(resolver.resolveDiscovery('example.com'), /not usable/);
    });
});

describe('revocation document hardening (L6)', () => {
    test('future or unparsable updated_at is rejected', () => {
        const { discovery } = fixture();
        const doc = buildRevocationDocument('example.com');
        assert.doesNotThrow(() => verifyRevocationDocument(doc, discovery));
        assert.doesNotThrow(() => verifyRevocationDocument({ ...doc, updated_at: new Date(Date.now() + 30000).toISOString() }, discovery));
        assert.throws(() => verifyRevocationDocument({ ...doc, updated_at: new Date(Date.now() + 3600000).toISOString() }, discovery), /in the future/);
        for (const bad of [undefined, null, 5, 'yesterday']) {
            assert.throws(() => verifyRevocationDocument({ ...doc, updated_at: bad }, discovery), /RFC 3339/);
        }
    });

    test('a signature by an expired or non-signature key is rejected', () => {
        const { kp, discovery } = fixture();
        const doc = signRevocationDocument(buildRevocationDocument('example.com'), kp.privateKeyPem, 'k1');
        assert.doesNotThrow(() => verifyRevocationDocument(doc, discovery));
        const withKey = (patch) => ({ ...discovery, public_keys: [{ ...discovery.public_keys[0], ...patch }] });
        assert.throws(() => verifyRevocationDocument(doc, withKey({ exp: '2020-01-01T00:00:00Z' })), /signing key unusable/);
        assert.throws(() => verifyRevocationDocument(doc, withKey({ use: 'enc' })), /signing key unusable/);
        assert.throws(() => verifyRevocationDocument(doc, withKey({ key_ops: ['sign'] })), /signing key unusable/);
    });
});

describe('constraint typing (L8)', () => {
    test('unknown classifications and mistyped fields are violations', () => {
        const disc = { data_classification_max: 'internal', rate_limit: '10/hour', valid_hours: { start: '09:00', end: '17:00', timezone: 'UTC' } };
        const bad = [
            { data_classification_max: 'constructor' }, { data_classification_max: 'toString' }, { data_classification_max: 'secret' },
            { data_classification_max: 1 }, { rate_limit: 5 }, { rate_limit: ['1/hour'] },
            { allowed_domains: 'a.com' }, { allowed_domains: [1] }, { denied_domains: {} }, { ip_allowlist: [null] },
            { valid_hours: 'always' }, { valid_hours: { start: [], end: [], timezone: 'UTC' } }, { valid_hours: { start: '10:00', end: '11:00' } },
        ];
        for (const cred of bad) {
            assert.throws(() => mergeConstraints(disc, cred), Error, JSON.stringify(cred));
            assert.throws(() => mergeConstraints(null, cred), Error, JSON.stringify(cred));
            assert.strictEqual(constraintsSubsetOf(disc, cred), false);
        }
        assert.throws(() => mergeConstraints({ data_classification_max: 'bogus' }, null));
        assert.throws(() => mergeConstraints('x', null));
        assert.throws(() => mergeConstraints(disc, []));
        assert.deepStrictEqual(mergeConstraints(disc, { data_classification_max: 'public' }).data_classification_max, 'public');
    });

    test('verification reports CONSTRAINT_VIOLATION', () => {
        const { kp, discovery } = fixture();
        const jwt = rawCredential(kp, { constraints: { data_classification_max: 'constructor' } });
        const r = verifyCredentialOffline(jwt, discovery, null, new KeyPinStore(), null);
        assert.strictEqual(r.error_code, ErrorCode.CONSTRAINT_VIOLATION);
    });
});

describe('trust bundle expiry and signature (L9)', () => {
    test('verifyCredentialWithBundle enforces expires_at and, when given a key, the signature', () => {
        const { jwt, discovery } = fixture();
        const ops = generateKeyPair();
        const bundle = createTrustBundle('2026-02-10T00:00:00Z');
        bundle.documents.push(discovery);
        assert.ok(verifyCredentialWithBundle(jwt, bundle, new KeyPinStore(), null).valid);

        const expired = { ...bundle, expires_at: '2020-01-01T00:00:00Z' };
        const r = verifyCredentialWithBundle(jwt, expired, new KeyPinStore(), null);
        assert.strictEqual(r.error_code, ErrorCode.DISCOVERY_INVALID);
        assert.match(r.error_message, /expired/);
        assert.strictEqual(verifyCredentialWithBundle(jwt, { ...bundle, expires_at: 'soon' }, new KeyPinStore(), null).error_code, ErrorCode.DISCOVERY_INVALID);

        const opts = { publicKeyPem: ops.publicKeyPem };
        assert.match(verifyCredentialWithBundle(jwt, bundle, new KeyPinStore(), null, undefined, opts).error_message, /not signed/);
        signTrustBundle(bundle, ops.privateKeyPem, 'ops-1');
        assert.ok(verifyCredentialWithBundle(jwt, bundle, new KeyPinStore(), null, undefined, opts).valid);
        const tampered = { ...bundle, documents: [] };
        assert.match(verifyCredentialWithBundle(jwt, tampered, new KeyPinStore(), null, undefined, opts).error_message, /did not verify/);
        for (const junk of [null, 'x', {}]) {
            assert.strictEqual(verifyCredentialWithBundle(jwt, junk, new KeyPinStore(), null).error_code, ErrorCode.DISCOVERY_INVALID);
        }
    });
});

describe('audience (L14)', () => {
    test('an empty aud claim is a mismatch when the verifier names an audience', () => {
        const { kp, discovery } = fixture();
        const verify = (aud, audience) => verifyCredentialOffline(rawCredential(kp, aud === undefined ? {} : { aud }), discovery, null, new KeyPinStore(), audience);
        assert.strictEqual(verify('', 'verifier.com').error_code, ErrorCode.AUDIENCE_MISMATCH);
        assert.strictEqual(verify('other.com', 'verifier.com').error_code, ErrorCode.AUDIENCE_MISMATCH);
        assert.ok(verify('*', 'verifier.com').valid);
        assert.ok(verify('verifier.com', 'verifier.com').valid);
        assert.ok(verify(undefined, 'verifier.com').valid);
        assert.ok(verify('', null).valid);
    });
});

describe('WBA directory cache bounds (L2)', () => {
    test('unknown keyids do not refetch within the minimum interval', async () => {
        const key = wba.generateSigningKey();
        const body = wba.directoryToJson(wba.directoryFromKeys([key.publicKey()]));
        let hits = 0;
        const server = http.createServer((req, res) => {
            hits++;
            res.writeHead(200, { 'Content-Type': wba.DIRECTORY_MEDIA_TYPE, 'Cache-Control': 'max-age=600' });
            res.end(body);
        });
        await new Promise((r) => server.listen(0, '127.0.0.1', r));
        const url = `http://127.0.0.1:${server.address().port}${wba.DIRECTORY_PATH}`;
        const unknown = () => wba.thumbprint(wba.generateSigningKey().publicKey());
        try {
            const resolver = new CachingDirectoryResolver({ publicOnly: false, requireHttps: false });
            assert.ok(await resolver.lookup(url, wba.thumbprint(key.publicKey())));
            for (let i = 0; i < 5; i++) assert.strictEqual(await resolver.lookup(url, unknown()), null);
            assert.strictEqual(hits, 1);
            // Once the interval has passed an unknown keyid triggers one refetch.
            resolver._cache.get(url).lastFetch = Date.now() - 31000;
            assert.strictEqual(await resolver.lookup(url, unknown()), null);
            assert.strictEqual(await resolver.lookup(url, unknown()), null);
            assert.strictEqual(hits, 2);
            const eager = new CachingDirectoryResolver({ publicOnly: false, requireHttps: false, minRefetchIntervalMs: 0 });
            await eager.lookup(url, unknown());
            await eager.lookup(url, unknown());
            assert.strictEqual(hits, 4);
        } finally {
            await new Promise((r) => server.close(r));
        }
    });

    test('the cache is capped and evicts the entry that expires soonest', () => {
        const resolver = new CachingDirectoryResolver({ maxEntries: 3 });
        const entry = (freshUntil) => ({ directory: { keys: [] }, freshUntil, lastFetch: Date.now() });
        const now = Date.now();
        resolver._store('https://a.example/d', entry(now + 3000));
        resolver._store('https://b.example/d', entry(now + 1000));
        resolver._store('https://c.example/d', entry(now + 2000));
        resolver._store('https://d.example/d', entry(now + 4000));
        assert.strictEqual(resolver._cache.size, 3);
        assert.ok(!resolver._cache.has('https://b.example/d'));
        // Replacing an existing entry evicts nothing.
        resolver._store('https://a.example/d', entry(now + 9000));
        assert.deepStrictEqual([...resolver._cache.keys()].sort(), ['https://a.example/d', 'https://c.example/d', 'https://d.example/d']);
        assert.strictEqual(new CachingDirectoryResolver().opts.maxEntries, 256);
    });
});
