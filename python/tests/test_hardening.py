"""Regression tests for the December 2026 security hardening.

Each test names the behavior it pins down. Tests for the pin-store default
live in ``test_pinning.py`` / ``test_verification.py`` next to the rotation
tests they changed.
"""

import base64
import http.server
import json
import socket
import threading
import time
from datetime import datetime, timedelta, timezone

import pytest

from agentpin import strict_json, wba
from agentpin.a2a import build_and_sign_agent_card, verify_agentpin_extension
from agentpin.bundle import create_trust_bundle, sign_trust_bundle, verify_credential_with_bundle
from agentpin.capability import Capability
from agentpin.constraint import constraints_subset_of, merge_constraints
from agentpin.credential import issue_credential
from agentpin.crypto import generate_key_pair, sign_data
from agentpin.delegation import verify_chain_depth
from agentpin.discovery import build_discovery_document, validate_discovery_document
from agentpin.domain import normalize_domain
from agentpin.jwk import pem_to_jwk
from agentpin.jwt import MAX_DELEGATION_CHAIN_LEN, decode_jwt_unverified
from agentpin.net import FetchedResponse, fetch_bounded, fetch_json_bounded
from agentpin.pinning import KeyPinStore
from agentpin.resolver_a2a import A2aAgentCardResolver
from agentpin.resolver_local import LocalAgentCardStore, derive_discovery_from_card
from agentpin.resolver_wba import CachingDirectoryResolver, DirectoryFetchOptions
from agentpin.revocation import (
    add_revoked_credential,
    build_revocation_document,
    sign_revocation_document,
    verify_revocation_document,
)
from agentpin.types import AgentPinError, AgentStatus, EntityType, ErrorCode, VerifierConfig
from agentpin.verification import (
    verify_credential,
    verify_credential_offline,
    verify_credential_with_resolver,
)
from agentpin.wba import Directory

AGENT_ID = "urn:agentpin:example.com:agent"


def _fixture(aud="verifier.com", chain=None):
    priv, pub = generate_key_pair()
    doc = build_discovery_document(
        "example.com",
        EntityType.MAKER,
        [pem_to_jwk(pub, "k1")],
        [{"agent_id": AGENT_ID, "name": "Agent", "capabilities": ["read:*"], "status": AgentStatus.ACTIVE}],
        2,
        "2026-01-15T00:00:00Z",
    )
    jwt = issue_credential(priv, "k1", "example.com", AGENT_ID, aud, [Capability("read:data")], None, chain, 3600)
    return priv, pub, doc, jwt


def _raw_jwt(priv, payload_json: str, kid="k1") -> str:
    def b64(b: bytes) -> str:
        return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

    header = json.dumps({"alg": "ES256", "typ": "agentpin-credential+jwt", "kid": kid}, separators=(",", ":"))
    signing_input = b64(header.encode()) + "." + b64(payload_json.encode())
    return signing_input + "." + b64(base64.b64decode(sign_data(priv, signing_input.encode())))


def _payload(**overrides) -> dict:
    now = int(time.time())
    base = {
        "iss": "example.com",
        "sub": AGENT_ID,
        "jti": "j1",
        "iat": now,
        "exp": now + 600,
        "agentpin_version": "0.1",
        "capabilities": ["read:data"],
    }
    base.update(overrides)
    return base


def _attestation(domain="maker.com"):
    return {"domain": domain, "role": "maker", "agent_id": "urn:agentpin:maker.com:t", "kid": "m1", "attestation": "AA"}


# --- M3: delegation depth -------------------------------------------------


@pytest.mark.parametrize("depth", [None, "2", 2.0, float("nan"), True, -1, 4, [1]])
def test_max_delegation_depth_must_be_an_integer_0_to_3(depth):
    _, _, doc, _ = _fixture()
    doc["max_delegation_depth"] = depth
    with pytest.raises(AgentPinError, match="max_delegation_depth"):
        validate_discovery_document(doc, "example.com")


def test_missing_max_delegation_depth_is_invalid():
    _, _, doc, _ = _fixture()
    del doc["max_delegation_depth"]
    with pytest.raises(AgentPinError, match="max_delegation_depth"):
        validate_discovery_document(doc, "example.com")


def test_chain_depth_fails_closed_on_non_integer_depths():
    for bad in (float("nan"), "3", None, True):
        with pytest.raises(AgentPinError) as exc:
            verify_chain_depth(1, [2, bad])
        assert exc.value.code == ErrorCode.DELEGATION_DEPTH_EXCEEDED
    verify_chain_depth(1, [2, 1])


@pytest.mark.parametrize("literal", ["NaN", "Infinity", "-Infinity"])
def test_nan_and_infinity_rejected_at_parse(literal):
    with pytest.raises(ValueError):
        strict_json.loads('{"max_delegation_depth": %s}' % literal)
    priv, _, doc, _ = _fixture()
    body = json.dumps(_payload()).replace('"j1"', '"j1","nbf":%s' % literal)
    assert literal in body
    with pytest.raises(ValueError):
        decode_jwt_unverified(_raw_jwt(priv, body))
    assert not verify_credential_offline(_raw_jwt(priv, body), doc, None, KeyPinStore(), None).valid


def test_fetched_json_with_nan_is_rejected():
    class Resp:
        status_code = 200
        headers = {"Content-Type": "application/json"}

        def iter_content(self, chunk_size=8192):
            yield b'{"max_delegation_depth": NaN}'

    with pytest.raises(AgentPinError, match="Invalid JSON"):
        fetch_json_bounded("https://example.com/x", http_get_impl=lambda url, **kw: Resp())


# --- M5: chain cap, no fetches before the signature check, deadline -------


def test_delegation_chain_longer_than_three_is_malformed():
    assert MAX_DELEGATION_CHAIN_LEN == 3
    priv, _, doc, _ = _fixture()
    ok = _raw_jwt(priv, json.dumps(_payload(delegation_chain=[_attestation()] * 3)))
    decode_jwt_unverified(ok)
    long = _raw_jwt(priv, json.dumps(_payload(delegation_chain=[_attestation()] * 4)))
    r = verify_credential_offline(long, doc, None, KeyPinStore(), None)
    assert not r.valid
    assert r.error_code == ErrorCode.MALFORMED_CREDENTIAL


def test_attesters_are_not_fetched_for_a_credential_with_a_bad_signature(monkeypatch):
    import agentpin.verification as v

    priv, _, doc, _ = _fixture()
    attacker_priv, _ = generate_key_pair()
    payload = json.dumps(_payload(delegation_chain=[_attestation("victim-a.com"), _attestation("victim-b.com")]))
    fetched = []

    def fake_fetch(domain, **kw):
        fetched.append(domain)
        if domain == "example.com":
            return doc
        raise AgentPinError(ErrorCode.DISCOVERY_FETCH_FAILED, "down")

    monkeypatch.setattr(v, "fetch_discovery_document", fake_fetch)
    monkeypatch.setattr(v, "fetch_revocation_document", lambda url, **kw: build_revocation_document("example.com"))

    forged = verify_credential(_raw_jwt(attacker_priv, payload), KeyPinStore(), None)
    assert forged.error_code == ErrorCode.SIGNATURE_INVALID
    assert fetched == ["example.com"]

    # A correctly signed credential does reach the attesters.
    fetched.clear()
    genuine = verify_credential(_raw_jwt(priv, payload), KeyPinStore(), None)
    assert genuine.error_code == ErrorCode.DELEGATION_INVALID
    assert fetched == ["example.com", "victim-a.com"]


def test_fetch_has_a_total_wall_clock_deadline():
    """A server that drips bytes faster than the per-read timeout must still
    be cut off at the overall deadline."""
    stop = threading.Event()

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            try:
                while not stop.is_set():
                    self.wfile.write(b" ")
                    self.wfile.flush()
                    time.sleep(0.1)
            except OSError:
                pass

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_port}/doc.json"
    try:
        start = time.monotonic()
        with pytest.raises(AgentPinError):
            fetch_json_bounded(url, timeout=0.6, public_only=False)
        assert time.monotonic() - start < 3
    finally:
        stop.set()
        server.shutdown()


def test_header_drip_is_cut_off_at_the_deadline():
    stop = threading.Event()
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)

    def serve():
        conn, _ = listener.accept()
        try:
            conn.sendall(b"HTTP/1.1 200 OK\r\n")
            while not stop.is_set():
                conn.sendall(b"X-Pad: 1\r\n")
                time.sleep(0.1)
        except OSError:
            pass
        finally:
            conn.close()

    threading.Thread(target=serve, daemon=True).start()
    try:
        start = time.monotonic()
        with pytest.raises(AgentPinError):
            fetch_bounded(
                f"http://127.0.0.1:{listener.getsockname()[1]}/", "application/json", timeout=0.6, public_only=False
            )
        assert time.monotonic() - start < 3
    finally:
        stop.set()
        listener.close()


# --- M6: malformed documents ----------------------------------------------


def _malformed_discovery_docs():
    _, _, doc, _ = _fixture()
    return [
        dict(doc, public_keys="nope"),
        dict(doc, public_keys=[None]),
        dict(doc, public_keys=[["kid", "k1"]]),
        dict(doc, public_keys=[{"kid": 7}]),
        dict(doc, public_keys=[dict(doc["public_keys"][0], x=None)]),
        dict(doc, public_keys=[dict(doc["public_keys"][0], key_ops="verify")]),
        dict(doc, agents="nope"),
        dict(doc, agents=[None]),
        dict(doc, agents=[{"agent_id": 1}]),
        dict(doc, agents=[dict(doc["agents"][0], capabilities="read:*")]),
        dict(doc, agents=[dict(doc["agents"][0], capabilities=[1])]),
        dict(doc, agents=[dict(doc["agents"][0], constraints=[])]),
        dict(doc, agents=[dict(doc["agents"][0], status=["active"])]),
        dict(doc, web_bot_auth="x"),
        dict(doc, revocation_endpoint=5),
        dict(doc, entity=None),
        [],
        None,
        "doc",
    ]


@pytest.mark.parametrize("bad", _malformed_discovery_docs())
def test_malformed_discovery_document_is_discovery_invalid(bad):
    priv, _, doc, _ = _fixture()
    jwt = _raw_jwt(priv, json.dumps(_payload()))
    r = verify_credential_offline(jwt, bad, None, KeyPinStore(), None)
    assert not r.valid
    assert r.error_code == ErrorCode.DISCOVERY_INVALID

    class _Resolver:
        def resolve_discovery(self, domain):
            return bad

    r2 = verify_credential_with_resolver(jwt, _Resolver(), KeyPinStore(), None)
    assert not r2.valid
    assert r2.error_code == ErrorCode.DISCOVERY_INVALID


@pytest.mark.parametrize(
    "bad",
    [
        [],
        "x",
        {"agentpin_version": "0.1", "entity": "example.com", "updated_at": "2026-01-01T00:00:00Z", "revoked_keys": 3},
        {"agentpin_version": "0.1", "entity": "example.com", "updated_at": 5},
        {"agentpin_version": "0.1", "entity": ["example.com"], "updated_at": "2026-01-01T00:00:00Z"},
    ],
)
def test_malformed_revocation_document_is_discovery_invalid(bad):
    _, _, doc, jwt = _fixture()
    r = verify_credential_offline(jwt, doc, bad, KeyPinStore(), "verifier.com")
    assert not r.valid
    assert r.error_code == ErrorCode.DISCOVERY_INVALID


def test_unexpected_exception_maps_to_discovery_invalid():
    _, _, doc, jwt = _fixture()

    class Exploding(KeyPinStore):
        def check_and_pin_set(self, *a, **k):
            raise RuntimeError("boom")

    r = verify_credential_offline(jwt, doc, None, Exploding(), "verifier.com")
    assert not r.valid
    assert r.error_code == ErrorCode.DISCOVERY_INVALID


def _card(priv, name="Tester"):
    decl = {"agent_id": "urn:agentpin:example.com:tester", "name": name, "capabilities": ["read:*"]}
    return build_and_sign_agent_card(
        "https://example.com/agent", decl, priv, "kid-1", "https://example.com/.well-known/agent-identity.json"
    )


@pytest.mark.parametrize(
    "mutate",
    [
        lambda c: c.update(agentpin="x"),
        lambda c: c["agentpin"].update(public_key_jwk="x"),
        lambda c: c["agentpin"].update(public_key_jwk={"kty": "EC"}),
        lambda c: c["agentpin"].update(signature=None),
        lambda c: c["agentpin"].update(agentpin_endpoint=7),
        lambda c: c.update(name=None),
        lambda c: c.update(skills=[1]),
        lambda c: c.update(skills="x"),
        lambda c: c.update(capabilities=[]),
    ],
)
def test_malformed_agent_card_is_discovery_invalid(mutate):
    priv, _ = generate_key_pair()
    card = _card(priv)
    mutate(card)
    for fn in (verify_agentpin_extension, derive_discovery_from_card, LocalAgentCardStore(unanchored=True).register):
        with pytest.raises(AgentPinError) as exc:
            fn(card)
        assert exc.value.code == ErrorCode.DISCOVERY_INVALID
    with pytest.raises(AgentPinError):
        verify_agentpin_extension(None)


# --- M2: revocation, key expiry and agent status on the AgentCard path ----


def _card_world(key_exp=None, status=AgentStatus.ACTIVE):
    priv, pub = generate_key_pair()
    card = _card(priv)
    jwk = pem_to_jwk(pub, "kid-1")
    if key_exp is not None:
        jwk["exp"] = key_exp
    authoritative = build_discovery_document(
        "example.com",
        EntityType.BOTH,
        [jwk],
        [{"agent_id": "urn:agentpin:example.com:tester", "name": "Tester", "capabilities": ["read:*"],
          "status": status}],
        0,
        "2026-01-15T00:00:00Z",
    )
    jwt = issue_credential(
        priv, "kid-1", "example.com", "urn:agentpin:example.com:tester", None, [Capability("read:data")], None, None,
        3600,
    )
    return priv, card, authoritative, jwt


class _AnchorResolver:
    def __init__(self, doc, revocation=None):
        self.doc = doc
        self.revocation = revocation

    def resolve_discovery(self, domain):
        return self.doc

    def resolve_revocation(self, domain, discovery):
        assert discovery is self.doc
        return self.revocation


def test_local_store_with_resolver_anchor_applies_revocation():
    _, card, authoritative, jwt = _card_world()
    anchor = _AnchorResolver(authoritative)
    store = LocalAgentCardStore(resolver=anchor)
    store.register(card)
    assert verify_credential_with_resolver(jwt, store, KeyPinStore(), None).valid

    revocation = build_revocation_document("example.com")
    add_revoked_credential(revocation, decode_jwt_unverified(jwt)[1]["jti"], "key_compromise")
    anchor.revocation = revocation
    r = verify_credential_with_resolver(jwt, store, KeyPinStore(), None)
    assert r.error_code == ErrorCode.CREDENTIAL_REVOKED


def test_local_store_with_resolver_anchor_tracks_status_and_key_changes():
    _, card, authoritative, jwt = _card_world()
    anchor = _AnchorResolver(authoritative)
    store = LocalAgentCardStore(resolver=anchor)
    store.register(card)
    derived = store.resolve_discovery("example.com")
    assert derived["revocation_endpoint"] == authoritative["revocation_endpoint"]
    assert derived["public_keys"] == authoritative["public_keys"]

    # Suspended after registration: picked up on the next resolve.
    authoritative["agents"][0]["status"] = AgentStatus.SUSPENDED
    r = verify_credential_with_resolver(jwt, store, KeyPinStore(), None)
    assert r.error_code == ErrorCode.AGENT_INACTIVE
    authoritative["agents"][0]["status"] = AgentStatus.ACTIVE

    # Key expired after registration.
    authoritative["public_keys"][0]["exp"] = "2020-01-01T00:00:00Z"
    with pytest.raises(AgentPinError, match="unusable"):
        store.resolve_discovery("example.com")
    assert not verify_credential_with_resolver(jwt, store, KeyPinStore(), None).valid
    del authoritative["public_keys"][0]["exp"]

    # Key withdrawn after registration.
    _, other_pub = generate_key_pair()
    authoritative["public_keys"] = [pem_to_jwk(other_pub, "other")]
    with pytest.raises(AgentPinError, match="not published"):
        store.resolve_discovery("example.com")


def test_local_store_refuses_to_register_a_card_whose_key_expired():
    _, card, authoritative, _ = _card_world(key_exp="2020-01-01T00:00:00Z")
    store = LocalAgentCardStore(resolver=_AnchorResolver(authoritative))
    with pytest.raises(AgentPinError, match="unusable"):
        store.register(card)
    assert store.is_empty()


def test_unanchored_store_has_no_revocation_source():
    _, card, _, _ = _card_world()
    store = LocalAgentCardStore(unanchored=True)
    store.register(card)
    doc = store.resolve_discovery("example.com")
    assert "revocation_endpoint" not in doc
    assert doc["agents"][0]["status"] == AgentStatus.ACTIVE
    assert store.resolve_revocation("example.com", doc) is None


class _Stub:
    def __init__(self, status_code, body=None):
        self.status_code = status_code
        self.ok = 200 <= status_code < 300
        self._body = body

    def json(self):
        return self._body


CARD_URL = "https://example.com/.well-known/agent-card.json"
DOC_URL = "https://example.com/.well-known/agent-identity.json"
REV_URL = "https://example.com/.well-known/agent-identity-revocations.json"


def _a2a_resolver(routes):
    def fetch(url):
        if url not in routes:
            raise AssertionError(f"unexpected fetch: {url}")
        return routes[url]

    return A2aAgentCardResolver(fetch=fetch)


def test_a2a_resolver_returns_authoritative_revocation_data():
    _, card, authoritative, jwt = _card_world()
    revocation = build_revocation_document("example.com")
    routes = {CARD_URL: _Stub(200, card), DOC_URL: _Stub(200, authoritative), REV_URL: _Stub(200, revocation)}
    resolver = _a2a_resolver(routes)
    assert verify_credential_with_resolver(jwt, resolver, KeyPinStore(), None).valid

    add_revoked_credential(revocation, decode_jwt_unverified(jwt)[1]["jti"], "key_compromise")
    r = verify_credential_with_resolver(jwt, resolver, KeyPinStore(), None)
    assert r.error_code == ErrorCode.CREDENTIAL_REVOKED

    # A declared endpoint fails closed.
    routes[REV_URL] = _Stub(404)
    r = verify_credential_with_resolver(jwt, resolver, KeyPinStore(), None)
    assert r.error_code == ErrorCode.DISCOVERY_FETCH_FAILED


def test_a2a_resolver_applies_key_expiry_and_agent_status():
    _, card, authoritative, jwt = _card_world(key_exp="2020-01-01T00:00:00Z")
    resolver = _a2a_resolver({CARD_URL: _Stub(200, card), DOC_URL: _Stub(200, authoritative)})
    with pytest.raises(AgentPinError, match="unusable"):
        resolver.resolve_discovery("example.com")

    _, card, authoritative, jwt = _card_world(status=AgentStatus.SUSPENDED)
    resolver = _a2a_resolver(
        {CARD_URL: _Stub(200, card), DOC_URL: _Stub(200, authoritative),
         REV_URL: _Stub(200, build_revocation_document("example.com"))}
    )
    assert resolver.resolve_discovery("example.com")["agents"][0]["status"] == AgentStatus.SUSPENDED
    r = verify_credential_with_resolver(jwt, resolver, KeyPinStore(), None)
    assert r.error_code == ErrorCode.AGENT_INACTIVE


# --- L1: address guard and single-label names -----------------------------


def test_json_fetches_refuse_non_public_addresses_by_default(monkeypatch):
    def boom(*a, **k):
        raise AssertionError("must not connect")

    monkeypatch.setattr(socket, "create_connection", boom)
    for url in ("https://127.0.0.1/x", "https://[::1]/x", "https://10.0.0.5/x", "https://169.254.169.254/latest"):
        with pytest.raises(AgentPinError, match="non-public"):
            fetch_json_bounded(url)

    private = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.1.2.3", 443))]
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: private)
    with pytest.raises(AgentPinError, match="non-public"):
        fetch_json_bounded("https://internal.example.com/.well-known/agent-identity.json")
    from agentpin.discovery import fetch_discovery_document
    from agentpin.revocation import fetch_revocation_document

    with pytest.raises(AgentPinError, match="non-public"):
        fetch_discovery_document("internal.example.com")
    with pytest.raises(AgentPinError, match="non-public"):
        fetch_revocation_document("https://internal.example.com/r.json")
    with pytest.raises(AgentPinError, match="non-public"):
        A2aAgentCardResolver().resolve_discovery("internal.example.com")


@pytest.mark.parametrize("name", ["localhost", "intranet", "LOCALHOST", "localhost."])
def test_single_label_names_rejected_unless_opted_in(name):
    with pytest.raises(AgentPinError, match="single-label names are not allowed"):
        normalize_domain(name)
    assert normalize_domain(name, allow_single_label=True) == name.lower().rstrip(".")


def test_single_label_issuer_is_rejected():
    priv, _, doc, _ = _fixture()
    jwt = _raw_jwt(priv, json.dumps(_payload(iss="localhost")))
    r = verify_credential_offline(jwt, dict(doc, entity="localhost"), None, KeyPinStore(), None)
    assert r.error_code == ErrorCode.DISCOVERY_INVALID


# --- L2: directory cache --------------------------------------------------


def test_directory_cache_is_bounded():
    body = Directory.from_keys([wba.generate_signing_key().public_key()]).to_json()
    resolver = CachingDirectoryResolver(
        DirectoryFetchOptions(max_entries=3), fetch=lambda url, accept, **kw: FetchedResponse(200, [], body)
    )
    for i in range(10):
        resolver.lookup(f"https://agent{i}.example/d", "nope")
    assert len(resolver._cache) == 3
    assert "https://agent9.example/d" in resolver._cache


def test_unknown_keyid_does_not_refetch_within_the_interval():
    key = wba.generate_signing_key()
    new_key = wba.generate_signing_key()
    state = {"body": Directory.from_keys([key.public_key()]).to_json(), "fetches": 0}

    def fetch(url, accept, **kw):
        state["fetches"] += 1
        return FetchedResponse(200, [], state["body"])

    url = "https://agent.example/d"
    resolver = CachingDirectoryResolver(DirectoryFetchOptions(min_refetch_interval=30), fetch=fetch)
    assert resolver.lookup(url, wba.thumbprint(key.public_key())) is not None
    assert state["fetches"] == 1
    for i in range(20):
        assert resolver.lookup(url, f"unknown-{i}") is None
    assert state["fetches"] == 1

    # Once the interval has passed a rotated-in key is found.
    state["body"] = Directory.from_keys([key.public_key(), new_key.public_key()]).to_json()
    resolver._cache[url].last_attempt -= 31
    assert resolver.lookup(url, wba.thumbprint(new_key.public_key())) is not None
    assert state["fetches"] == 2


# --- L5 / L6: revocation documents ----------------------------------------


def test_empty_revocation_object_is_not_treated_as_absent():
    _, _, doc, jwt = _fixture()
    r = verify_credential_offline(jwt, doc, {}, KeyPinStore(), "verifier.com")
    assert not r.valid
    assert r.error_code == ErrorCode.DISCOVERY_INVALID
    assert verify_credential_offline(jwt, doc, None, KeyPinStore(), "verifier.com").valid


def test_revocation_updated_at_in_the_future_is_rejected():
    _, _, doc, jwt = _fixture()
    rev = build_revocation_document("example.com")
    rev["updated_at"] = (datetime.now(timezone.utc) + timedelta(seconds=30)).isoformat()
    verify_revocation_document(rev, doc)  # within clock skew
    rev["updated_at"] = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
    with pytest.raises(AgentPinError, match="future"):
        verify_revocation_document(rev, doc)
    r = verify_credential_offline(jwt, doc, rev, KeyPinStore(), "verifier.com")
    assert r.error_code == ErrorCode.DISCOVERY_INVALID
    for bad in ("yesterday", None, 5):
        rev["updated_at"] = bad
        with pytest.raises(AgentPinError, match="RFC 3339"):
            verify_revocation_document(rev, doc)


def test_revocation_signing_key_must_be_usable():
    priv, _, doc, _ = _fixture()
    rev = sign_revocation_document(build_revocation_document("example.com"), priv, "k1")
    verify_revocation_document(rev, doc)
    doc["public_keys"][0]["exp"] = "2020-01-01T00:00:00Z"
    with pytest.raises(AgentPinError, match="signing key unusable"):
        verify_revocation_document(rev, doc)
    del doc["public_keys"][0]["exp"]
    doc["public_keys"][0]["use"] = "enc"
    with pytest.raises(AgentPinError, match="signing key unusable"):
        verify_revocation_document(rev, doc)


# --- L8: constraint narrowing ---------------------------------------------


@pytest.mark.parametrize(
    "credential",
    [
        {"data_classification_max": "top-secret"},
        {"data_classification_max": 1},
        {"allowed_domains": "a.example.com"},
        {"allowed_domains": [1]},
        {"denied_domains": {"a": 1}},
        {"ip_allowlist": [None]},
        {"rate_limit": 10},
        {"valid_hours": "09:00-17:00"},
        {"valid_hours": {"start": 9, "end": 17, "timezone": "UTC"}},
        {"valid_hours": {"start": "09:00"}},
    ],
)
def test_constraints_with_wrong_types_or_unknown_enums_are_violations(credential):
    for discovery in (None, {}, {"rate_limit": "100/hour"}, {"data_classification_max": "restricted"}):
        with pytest.raises(ValueError):
            merge_constraints(discovery, credential)
        assert not constraints_subset_of(discovery, credential)
    # The same value on the discovery side is equally invalid.
    with pytest.raises(ValueError):
        merge_constraints(credential, {"rate_limit": "1/hour"})


def test_non_object_constraints_are_violations():
    with pytest.raises(ValueError):
        merge_constraints(["allowed_domains"], None)
    assert merge_constraints({"data_classification_max": "internal"}, {"data_classification_max": "public"}) == {
        "data_classification_max": "public"
    }


# --- L9: trust bundles ----------------------------------------------------


def test_expired_bundle_is_rejected_on_the_verify_path():
    _, _, doc, jwt = _fixture()
    bundle = create_trust_bundle()
    bundle["documents"] = [doc]
    assert verify_credential_with_bundle(jwt, bundle, KeyPinStore(), "verifier.com").valid
    bundle["expires_at"] = "2020-01-01T00:00:00Z"
    r = verify_credential_with_bundle(jwt, bundle, KeyPinStore(), "verifier.com")
    assert not r.valid
    assert r.error_code == ErrorCode.DISCOVERY_INVALID
    bundle["expires_at"] = "not a date"
    assert verify_credential_with_bundle(jwt, bundle, KeyPinStore(), "verifier.com").error_code == (
        ErrorCode.DISCOVERY_INVALID
    )


def test_bundle_signature_enforced_when_a_key_is_supplied():
    _, _, doc, jwt = _fixture()
    op_priv, op_pub = generate_key_pair()
    _, other_pub = generate_key_pair()
    bundle = create_trust_bundle()
    bundle["documents"] = [doc]

    def run(b, pem):
        return verify_credential_with_bundle(jwt, b, KeyPinStore(), "verifier.com", bundle_public_key_pem=pem)

    assert run(bundle, op_pub).error_code == ErrorCode.DISCOVERY_INVALID  # unsigned
    sign_trust_bundle(bundle, op_priv, "op-1")
    assert run(bundle, op_pub).valid
    assert run(bundle, other_pub).error_code == ErrorCode.DISCOVERY_INVALID
    tampered = dict(bundle, documents=[dict(doc, max_delegation_depth=3)])
    assert run(tampered, op_pub).error_code == ErrorCode.DISCOVERY_INVALID


# --- L14: audience --------------------------------------------------------


def test_empty_aud_claim_is_a_mismatch():
    priv, _, doc, _ = _fixture()
    jwt = _raw_jwt(priv, json.dumps(_payload(aud="")))
    r = verify_credential_offline(jwt, doc, None, KeyPinStore(), "verifier.com")
    assert not r.valid
    assert r.error_code == ErrorCode.AUDIENCE_MISMATCH
    # No audience expected by the verifier, or no aud claim: no check.
    assert verify_credential_offline(jwt, doc, None, KeyPinStore(), None).valid
    no_aud = _raw_jwt(priv, json.dumps(_payload()))
    assert verify_credential_offline(no_aud, doc, None, KeyPinStore(), "verifier.com").valid


# --- L7: nonce lifetime ---------------------------------------------------


def test_nonce_ttl_has_a_margin():
    assert wba.NONCE_TTL_MARGIN_SECS == 2


def test_verifier_config_default_is_no_unsigned_rotation():
    assert VerifierConfig().allow_unsigned_rotation is False
