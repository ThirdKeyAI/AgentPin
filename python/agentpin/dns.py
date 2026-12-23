"""DNS TXT cross-verification at ``_agentpin.{domain}`` (v0.3.0).

Mirrors the Rust ``agentpin::dns`` module. The wire format is

    _agentpin.example.com.  3600  IN  TXT  "v=agentpin1; kid=acme-2026-04; fp=sha256:a1b2c3..."

Semantics:
    - Absent record   -> no effect (DNS TXT is purely additive)
    - Present matching -> verification succeeds
    - Present mismatching / malformed -> hard failure (DISCOVERY_INVALID)

Mismatch is fail-closed because a publisher who *intentionally* published a
TXT record has signaled DNS is part of their trust chain.
"""

from typing import List, Optional

from .jwk import jwk_thumbprint
from .types import AgentPinError, ErrorCode

VERSION = "agentpin1"
FP_PREFIX = "sha256:"


def parse_txt_record(value: str) -> dict:
    """Parse a raw ``_agentpin.{domain}`` TXT record value.

    Whitespace around ``;`` and ``=`` is tolerated. Field order is not
    significant. Unknown fields are ignored for forward compatibility.

    Returns a dict ``{"version": ..., "kid": str|None, "fingerprint": ...}``.
    Raises ``AgentPinError(DISCOVERY_INVALID)`` on malformed input.
    """
    version: Optional[str] = None
    kid: Optional[str] = None
    fp: Optional[str] = None

    for raw_part in value.split(";"):
        part = raw_part.strip()
        if not part:
            continue
        if "=" not in part:
            raise AgentPinError(
                ErrorCode.DISCOVERY_INVALID,
                f"DNS TXT field missing '=': {part}",
            )
        k, _, v = part.partition("=")
        k = k.strip().lower()
        v = v.strip()
        if k == "v":
            version = v
        elif k == "kid":
            kid = v
        elif k == "fp":
            fp = v.lower()
        else:
            # Forward-compat: ignore unknown fields.
            continue

    if version is None:
        raise AgentPinError(
            ErrorCode.DISCOVERY_INVALID,
            "DNS TXT record missing required 'v' field",
        )
    if version != VERSION:
        raise AgentPinError(
            ErrorCode.DISCOVERY_INVALID,
            f"DNS TXT unsupported version: {version}",
        )
    if fp is None:
        raise AgentPinError(
            ErrorCode.DISCOVERY_INVALID,
            "DNS TXT record missing required 'fp' field",
        )
    if not fp.startswith(FP_PREFIX):
        raise AgentPinError(
            ErrorCode.DISCOVERY_INVALID,
            f"DNS TXT 'fp' must be sha256:<hex>: {fp}",
        )

    return {"version": version, "kid": kid, "fingerprint": fp}


def _normalized_thumbprint(jwk: dict) -> str:
    computed = jwk_thumbprint(jwk).lower()
    return computed if computed.startswith(FP_PREFIX) else FP_PREFIX + computed


def verify_dns_match(discovery: dict, txt: dict) -> List[str]:
    """Cross-check a parsed TXT record's fingerprint against a discovery doc.

    Returns the ``kid`` of every key that matches ``txt['fingerprint']`` (and
    ``txt['kid']`` when present); never empty. Raises
    ``AgentPinError(DISCOVERY_INVALID)`` when no key in
    ``discovery['public_keys']`` matches.

    Only the returned keys are DNS-anchored. The discovery document is
    unsigned, so anyone able to serve it can keep the matching key and append
    another. To accept a credential on the strength of the DNS record, use
    :func:`verify_dns_signing_key`.
    """
    target = txt["fingerprint"].lower()
    txt_kid = txt.get("kid")
    matched = [
        jwk.get("kid")
        for jwk in discovery.get("public_keys", [])
        if _normalized_thumbprint(jwk) == target
        and (not txt_kid or jwk.get("kid") == txt_kid)
    ]
    if not matched:
        raise AgentPinError(
            ErrorCode.DISCOVERY_INVALID,
            f"DNS TXT fingerprint {target} does not match any key in the discovery document",
        )
    return matched


def verify_dns_signing_key(discovery: dict, txt: dict, signing_kid: str) -> None:
    """Require that the key which signed a credential is the DNS-anchored one.

    ``signing_kid`` is the ``kid`` from the credential's JWT header. Succeeds
    only when the discovery document has a key with that ``kid`` and every key
    with that ``kid`` has the thumbprint published in the TXT record. Raises
    ``AgentPinError(DISCOVERY_INVALID)`` otherwise.
    """
    verify_dns_match(discovery, txt)
    target = txt["fingerprint"].lower()
    txt_kid = txt.get("kid")
    candidates = [
        jwk for jwk in discovery.get("public_keys", []) if jwk.get("kid") == signing_kid
    ]
    anchored = (
        isinstance(signing_kid, str)
        and bool(candidates)
        and (not txt_kid or txt_kid == signing_kid)
        and all(_normalized_thumbprint(jwk) == target for jwk in candidates)
    )
    if not anchored:
        raise AgentPinError(
            ErrorCode.DISCOVERY_INVALID,
            f"signing key '{signing_kid}' is not the key anchored by the DNS TXT record",
        )


def select_txt_record(values: List[str]) -> Optional[dict]:
    """Choose the AgentPin record among the TXT values published at one name.

    Every value is parsed and the first that parses is returned. Unrelated
    TXT data is skipped; a value that is recognizably an AgentPin record but
    malformed raises. ``None`` means no AgentPin record was published: the
    cross-check did not run, which is not a pass.
    """
    malformed = None
    for value in values:
        try:
            return parse_txt_record(value)
        except AgentPinError as exc:
            if malformed is None and "v=agentpin" in "".join(value.split()).lower():
                malformed = exc
    if malformed is not None:
        raise malformed
    return None


def txt_record_name(domain: str) -> str:
    """Build the lookup name for a domain: ``_agentpin.{domain}`` with any
    trailing dot stripped."""
    return f"_agentpin.{domain.rstrip('.')}"


def fetch_dns_txt(domain: str) -> Optional[dict]:
    """Fetch and parse the ``_agentpin.{domain}`` TXT record.

    Uses ``dnspython`` (an optional install). Returns:
        - ``None`` when no ``_agentpin`` TXT record exists for the domain.
          The cross-check did not run: treat the domain as unauthenticated
          by DNS, not as verified
        - parsed record when present
    Raises ``AgentPinError(DISCOVERY_INVALID)`` when the record exists but is
    malformed, or ``AgentPinError(DISCOVERY_FETCH_FAILED)`` for other DNS
    errors.

    When multiple TXT records exist at the same name, each is parsed and the
    first that parses is used (see :func:`select_txt_record`).
    """
    try:
        import dns.exception
        import dns.resolver
    except ImportError as exc:  # pragma: no cover - optional dep
        raise AgentPinError(
            ErrorCode.DISCOVERY_FETCH_FAILED,
            "fetch_dns_txt requires the 'dnspython' package",
        ) from exc

    name = txt_record_name(domain)
    try:
        answers = dns.resolver.resolve(name, "TXT")
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return None
    except dns.exception.DNSException as exc:
        raise AgentPinError(
            ErrorCode.DISCOVERY_FETCH_FAILED,
            f"DNS TXT lookup failed for {name}: {exc}",
        ) from exc

    return select_txt_record(
        [b"".join(rdata.strings).decode("utf-8", errors="replace") for rdata in answers]
    )
