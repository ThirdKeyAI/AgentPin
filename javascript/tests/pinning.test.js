/**
 * Tests for TOFU key pinning.
 */

import { test, describe } from 'node:test';
import assert from 'node:assert';
import { KeyPinStore, PinningResult, checkPinning, checkPinningSet } from '../src/pinning.js';

function makeTestJwk(kid, x) {
    return {
        kid,
        kty: 'EC',
        crv: 'P-256',
        x,
        y: 'test-y',
        use: 'sig',
    };
}

describe('KeyPinStore', () => {
    test('first use pins key', () => {
        const store = new KeyPinStore();
        const jwk = makeTestJwk('key-1', 'x-value-1');
        const result = store.checkAndPin('example.com', jwk);
        assert.strictEqual(result, PinningResult.FIRST_USE);

        const result2 = store.checkAndPin('example.com', jwk);
        assert.strictEqual(result2, PinningResult.MATCHED);
    });

    test('key change detected', () => {
        const store = new KeyPinStore();
        const jwk1 = makeTestJwk('key-1', 'x-value-1');
        store.checkAndPin('example.com', jwk1);

        const jwk2 = makeTestJwk('key-2', 'x-value-2');
        const result = store.checkAndPin('example.com', jwk2);
        assert.strictEqual(result, PinningResult.CHANGED);
    });

    test('addKey allows rotation', () => {
        const store = new KeyPinStore();
        const jwk1 = makeTestJwk('key-1', 'x-value-1');
        store.checkAndPin('example.com', jwk1);

        const jwk2 = makeTestJwk('key-2', 'x-value-2');
        store.addKey('example.com', jwk2);

        assert.strictEqual(store.checkAndPin('example.com', jwk1), PinningResult.MATCHED);
        assert.strictEqual(store.checkAndPin('example.com', jwk2), PinningResult.MATCHED);
    });

    test('JSON roundtrip', () => {
        const store = new KeyPinStore();
        const jwk = makeTestJwk('key-1', 'x-value-1');
        store.checkAndPin('example.com', jwk);

        const json = store.toJson();
        const store2 = KeyPinStore.fromJson(json);
        assert.ok(store2.getDomain('example.com'));
        assert.strictEqual(store2.getDomain('example.com').pinned_keys.length, 1);
    });

    test('different domains are independent', () => {
        const store = new KeyPinStore();
        const jwk1 = makeTestJwk('key-1', 'x-value-1');
        const jwk2 = makeTestJwk('key-2', 'x-value-2');

        store.checkAndPin('a.com', jwk1);
        store.checkAndPin('b.com', jwk2);

        assert.strictEqual(store.checkAndPin('a.com', jwk1), PinningResult.MATCHED);
        assert.strictEqual(store.checkAndPin('b.com', jwk2), PinningResult.MATCHED);
        assert.strictEqual(store.checkAndPin('a.com', jwk2), PinningResult.CHANGED);
    });
});

describe('checkPinning', () => {
    test('throws on key change', () => {
        const store = new KeyPinStore();
        const jwk1 = makeTestJwk('key-1', 'x-value-1');
        store.checkAndPin('example.com', jwk1);

        const jwk2 = makeTestJwk('key-2', 'x-value-2');
        assert.throws(() => checkPinning(store, 'example.com', jwk2), /changed/i);
    });
});

describe('pin key normalization (AP-3)', () => {
    test('case variants share one pin set', async () => {
        const { KeyPinStore, PinningResult } = await import('../src/pinning.js');
        const store = new KeyPinStore();
        const j1 = { kid: 'k1', kty: 'EC', crv: 'P-256', x: 'x1', y: 'y' };
        const j2 = { kid: 'k2', kty: 'EC', crv: 'P-256', x: 'x2', y: 'y' };
        assert.strictEqual(store.checkAndPin('example.com', j1), PinningResult.FIRST_USE);
        assert.strictEqual(store.checkAndPin('EXAMPLE.COM', j1), PinningResult.MATCHED);
        assert.strictEqual(store.checkAndPin('Example.Com.', j2), PinningResult.CHANGED);
        assert.ok(store.getDomain('EXAMPLE.COM'));
        const loaded = KeyPinStore.fromJson(JSON.stringify([
            { domain: 'EXAMPLE.COM', pinned_keys: [{ kid: 'k', public_key_hash: 'h1', first_seen: 't', last_seen: 't', trust_level: 'tofu' }] },
            { domain: 'example.com', pinned_keys: [{ kid: 'k2', public_key_hash: 'h2', first_seen: 't', last_seen: 't', trust_level: 'tofu' }] },
        ]));
        assert.strictEqual(loaded.getDomain('example.com').pinned_keys.length, 2);
    });
});

describe('key set pinning and rotation continuity', () => {
    test('first use pins the whole key set', () => {
        const store = new KeyPinStore();
        const k1 = makeTestJwk('k1', 'x1');
        const k2 = makeTestJwk('k2', 'x2');
        assert.strictEqual(store.checkAndPinSet('example.com', k1, [k1, k2]), PinningResult.FIRST_USE);
        assert.strictEqual(store.getDomain('example.com').pinned_keys.length, 2);
        assert.strictEqual(store.checkAndPin('example.com', k2), PinningResult.MATCHED);
    });

    test('an unpinned key listed next to a pinned key is a mismatch by default', () => {
        const store = new KeyPinStore();
        const old = makeTestJwk('old', 'x-old');
        const fresh = makeTestJwk('new', 'x-new');
        store.checkAndPin('example.com', old);
        assert.strictEqual(store.checkAndPinSet('example.com', fresh, [old, fresh]), PinningResult.CHANGED);
        assert.strictEqual(store.getDomain('example.com').pinned_keys.length, 1);
        assert.throws(() => checkPinningSet(store, 'example.com', fresh, [old, fresh]), /changed since last pinned/);
        assert.strictEqual(store.checkAndPinSet('example.com', fresh, [old, fresh], { allowUnsignedRotation: false }), PinningResult.CHANGED);
    });

    test('rotation with continuity pins the new key when allowUnsignedRotation is set', () => {
        const store = new KeyPinStore();
        const old = makeTestJwk('old', 'x-old');
        const fresh = makeTestJwk('new', 'x-new');
        store.checkAndPin('example.com', old);
        const opts = { allowUnsignedRotation: true };
        assert.strictEqual(store.checkAndPinSet('example.com', fresh, [old, fresh], opts), PinningResult.ROTATED);
        assert.strictEqual(store.checkAndPin('example.com', fresh), PinningResult.MATCHED);
        // The opt-in still needs continuity.
        const evil = makeTestJwk('evil', 'x-evil');
        assert.strictEqual(store.checkAndPinSet('example.com', evil, [evil], opts), PinningResult.CHANGED);
    });

    test('rotation without continuity is a pin mismatch', () => {
        const store = new KeyPinStore();
        const old = makeTestJwk('old', 'x-old');
        const evil = makeTestJwk('evil', 'x-evil');
        store.checkAndPin('example.com', old);
        assert.strictEqual(store.checkAndPinSet('example.com', evil, [evil]), PinningResult.CHANGED);
        assert.strictEqual(store.getDomain('example.com').pinned_keys.length, 1);
        assert.throws(() => checkPinningSet(store, 'example.com', evil, [evil]), /changed since last pinned/);
    });
});
