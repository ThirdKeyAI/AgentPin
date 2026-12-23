//! DNS TXT cross-verification at `_agentpin.{domain}` (v0.3.0).
//!
//! AgentPin's [`crate::types::discovery::DiscoveryDocument`] is published over
//! HTTPS at `.well-known/agent-identity.json`. v0.3.0 adds an OPTIONAL
//! second-channel verification: a DNS `TXT` record at `_agentpin.{domain}`
//! whose `fp=` field carries the JWK thumbprint of one of the discovery
//! document's public keys. DNS is administered through a separate credential
//! chain (registrar account, DNS provider, optionally DNSSEC) — compromising
//! one channel doesn't automatically give an attacker the other.
//!
//! The wire format mirrors SchemaPin's `_schemapin.{domain}` record exactly,
//! with the version tag changed:
//!
//! ```text
//! _agentpin.example.com.  3600  IN  TXT  "v=agentpin1; kid=acme-2026-04; fp=sha256:a1b2c3..."
//! ```
//!
//! ## Verifier semantics
//!
//! - **Absent record** — the cross-check did not run. The discovery document
//!   is then authenticated by HTTPS alone; an absent record is NOT a pass and
//!   callers must not report the domain as DNS-verified
//! - **Present and matching** — the matched key (and only that key) is
//!   DNS-anchored; see [`verify_dns_signing_key`]
//! - **Present and mismatching** — hard failure ([`Error::Discovery`])
//! - **Present and malformed** — hard failure ([`Error::Discovery`])
//!
//! The mismatch case is fail-closed because a publisher who *intentionally*
//! published a TXT record has signaled that DNS is part of their trust chain
//! — a divergence between DNS and `.well-known` indicates compromise of one
//! of the two channels, and there's no way for the verifier to tell which is
//! authentic. Better to refuse than to guess.
//!
//! ## Which key is anchored
//!
//! A match anchors one key, not the whole discovery document. The document is
//! unsigned, so an attacker who controls only the web server can keep the
//! legitimate key (so the TXT record still matches) and append their own.
//! [`verify_dns_match`] therefore returns the `kid`s that matched, and
//! [`verify_dns_signing_key`] checks that the key which signed a credential
//! is the anchored one. Use the latter when verifying credentials.

use crate::error::Error;
use crate::jwk::jwk_thumbprint;
use crate::types::discovery::DiscoveryDocument;

/// Parsed `_agentpin.{domain}` TXT record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsTxtRecord {
    pub version: String,
    pub kid: Option<String>,
    /// Lowercase fingerprint string, including the `sha256:` prefix.
    pub fingerprint: String,
}

/// Parse a raw TXT record value (e.g. `"v=agentpin1; kid=acme-2026-04; fp=sha256:..."`).
///
/// Whitespace around `;` and `=` is tolerated. Field order is not significant.
/// Returns an error if the record is missing the required `v` or `fp` fields,
/// or if the version isn't `agentpin1`. Unknown fields are ignored for forward
/// compatibility.
pub fn parse_txt_record(value: &str) -> Result<DnsTxtRecord, Error> {
    let mut version: Option<String> = None;
    let mut kid: Option<String> = None;
    let mut fp: Option<String> = None;

    for raw_part in value.split(';') {
        let part = raw_part.trim();
        if part.is_empty() {
            continue;
        }
        let (k, v) = part
            .split_once('=')
            .ok_or_else(|| Error::Discovery(format!("DNS TXT field missing '=': {}", part)))?;
        let k = k.trim().to_ascii_lowercase();
        let v = v.trim();
        match k.as_str() {
            "v" => version = Some(v.to_string()),
            "kid" => kid = Some(v.to_string()),
            "fp" => fp = Some(v.to_ascii_lowercase()),
            // Forward-compat: ignore unknown fields rather than reject.
            _ => {}
        }
    }

    let version = version
        .ok_or_else(|| Error::Discovery("DNS TXT record missing required 'v' field".to_string()))?;
    if version != "agentpin1" {
        return Err(Error::Discovery(format!(
            "DNS TXT unsupported version: {}",
            version
        )));
    }
    let fingerprint = fp.ok_or_else(|| {
        Error::Discovery("DNS TXT record missing required 'fp' field".to_string())
    })?;
    if !fingerprint.starts_with("sha256:") {
        return Err(Error::Discovery(format!(
            "DNS TXT 'fp' must be sha256:<hex>: {}",
            fingerprint
        )));
    }

    Ok(DnsTxtRecord {
        version,
        kid,
        fingerprint,
    })
}

fn normalized_thumbprint(jwk: &crate::jwk::Jwk) -> String {
    let computed = jwk_thumbprint(jwk).to_ascii_lowercase();
    if computed.starts_with("sha256:") {
        computed
    } else {
        format!("sha256:{}", computed)
    }
}

/// Cross-check the DNS TXT record's fingerprint against the discovery document.
///
/// Returns the `kid`s of the keys in `discovery.public_keys` whose JWK
/// thumbprint equals the TXT `fp` (never empty on success). AgentPin
/// discovery docs may carry multiple keys (for rotation); a published TXT
/// record need only match one of them.
///
/// **Only the returned keys are DNS-anchored.** A successful return says
/// nothing about the other keys in the document, which anyone able to serve
/// the document could have added. To accept a credential on the strength of
/// the DNS record, require that its signing `kid` is one of the returned
/// values, or call [`verify_dns_signing_key`].
///
/// When the TXT carries a `kid`, the matching key MUST also carry the same
/// `kid` — defends against the case where two of the publisher's keys share
/// a fingerprint (vanishingly unlikely with SHA-256 but cheap to enforce).
pub fn verify_dns_match(
    discovery: &DiscoveryDocument,
    txt: &DnsTxtRecord,
) -> Result<Vec<String>, Error> {
    let target_fp = txt.fingerprint.to_ascii_lowercase();
    let matched: Vec<String> = discovery
        .public_keys
        .iter()
        .filter(|jwk| normalized_thumbprint(jwk) == target_fp)
        // If the TXT specifies a kid, require it to match.
        .filter(|jwk| txt.kid.as_ref().is_none_or(|k| &jwk.kid == k))
        .map(|jwk| jwk.kid.clone())
        .collect();
    if matched.is_empty() {
        return Err(Error::Discovery(format!(
            "DNS TXT fingerprint {} does not match any key in the discovery document",
            target_fp
        )));
    }
    Ok(matched)
}

/// Require that the key which signed a credential is the DNS-anchored one.
///
/// `signing_kid` is the `kid` from the credential's JWT header. Succeeds only
/// when the discovery document has at least one key with that `kid` and
/// every key with that `kid` has the thumbprint published in the TXT record
/// (and the TXT `kid`, when present, equals `signing_kid`). A key appended to
/// the discovery document by someone who controls only the web server fails
/// this check even though [`verify_dns_match`] still finds the legitimate
/// key.
pub fn verify_dns_signing_key(
    discovery: &DiscoveryDocument,
    txt: &DnsTxtRecord,
    signing_kid: &str,
) -> Result<(), Error> {
    verify_dns_match(discovery, txt)?;
    let target_fp = txt.fingerprint.to_ascii_lowercase();
    let mut candidates = discovery
        .public_keys
        .iter()
        .filter(|jwk| jwk.kid == signing_kid)
        .peekable();
    let anchored = candidates.peek().is_some()
        && txt.kid.as_ref().is_none_or(|k| k == signing_kid)
        && candidates.all(|jwk| normalized_thumbprint(jwk) == target_fp);
    if !anchored {
        return Err(Error::Discovery(format!(
            "signing key '{}' is not the key anchored by the DNS TXT record",
            signing_kid
        )));
    }
    Ok(())
}

/// Choose the AgentPin record among the TXT values published at one name.
///
/// Every value is run through [`parse_txt_record`] and the first that parses
/// is returned, so anything the parser accepts (`V=agentpin1`,
/// `v = agentpin1`) is found. Values that do not parse are skipped when they
/// are unrelated TXT data (for example a wildcard SPF record); a value that
/// is recognizably an AgentPin record but malformed is an error.
///
/// `Ok(None)` means no AgentPin record was published: the cross-check did
/// not run and the domain is unauthenticated by DNS. It is not a pass.
pub fn select_txt_record<S: AsRef<str>>(values: &[S]) -> Result<Option<DnsTxtRecord>, Error> {
    let mut malformed = None;
    for value in values {
        match parse_txt_record(value.as_ref()) {
            Ok(record) => return Ok(Some(record)),
            Err(e) => {
                let compact: String = value
                    .as_ref()
                    .chars()
                    .filter(|c| !c.is_whitespace())
                    .collect::<String>()
                    .to_ascii_lowercase();
                if malformed.is_none() && compact.contains("v=agentpin") {
                    malformed = Some(e);
                }
            }
        }
    }
    match malformed {
        Some(e) => Err(e),
        None => Ok(None),
    }
}

/// Construct the DNS lookup name for a given AgentPin domain.
///
/// Strips a trailing dot if present so callers can pass either `example.com`
/// or `example.com.`.
pub fn txt_record_name(domain: &str) -> String {
    format!("_agentpin.{}", domain.trim_end_matches('.'))
}

/// Fetch and parse the `_agentpin.{domain}` TXT record. Behind the `dns` feature.
///
/// Returns:
/// - `Ok(Some(record))` — record present and parseable
/// - `Ok(None)` — no `_agentpin` TXT record exists for the domain. The
///   cross-check did not run; treat the domain as unauthenticated by DNS,
///   not as verified
/// - `Err(_)` — DNS resolution error or the record exists but is malformed
///
/// Multiple matching TXT chunks are joined per RFC 1464 (concatenation in
/// emit order). When several separate TXT records exist at the same name,
/// each is parsed and the first that parses is used (see
/// [`select_txt_record`]).
#[cfg(feature = "dns")]
pub async fn fetch_dns_txt(domain: &str) -> Result<Option<DnsTxtRecord>, Error> {
    use hickory_resolver::proto::rr::RData;
    use hickory_resolver::TokioResolver;

    let name = txt_record_name(domain);
    // Use the host's resolver configuration (hickory 0.26 builder API).
    let resolver = TokioResolver::builder_tokio()
        .and_then(|builder| builder.build())
        .map_err(|_| Error::Discovery("DNS resolver initialization failed".to_string()))?;
    let lookup = match resolver.txt_lookup(name.clone()).await {
        Ok(l) => l,
        Err(e) => {
            if e.is_no_records_found() {
                return Ok(None);
            }
            return Err(Error::Discovery(format!(
                "DNS TXT lookup failed for {}: {}",
                name, e
            )));
        }
    };

    let mut values = Vec::new();
    for record in lookup.answers() {
        let RData::TXT(txt) = &record.data else {
            continue;
        };
        // hickory yields TXT data as character-string chunks; concatenate
        // them per RFC 1464.
        values.push(
            txt.txt_data
                .iter()
                .map(|chunk| String::from_utf8_lossy(chunk).into_owned())
                .collect::<Vec<_>>()
                .join(""),
        );
    }
    select_txt_record(&values)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::generate_key_pair;
    use crate::jwk::pem_to_jwk;
    use crate::types::discovery::EntityType;

    fn make_discovery(jwks: Vec<crate::jwk::Jwk>) -> DiscoveryDocument {
        DiscoveryDocument {
            agentpin_version: "0.3".to_string(),
            entity: "example.com".to_string(),
            entity_type: EntityType::Maker,
            public_keys: jwks,
            agents: vec![],
            revocation_endpoint: None,
            policy_url: None,
            schemapin_endpoint: None,
            a2a_endpoint: None,
            web_bot_auth: None,
            max_delegation_depth: 0,
            updated_at: "2026-05-01T00:00:00Z".to_string(),
        }
    }

    #[test]
    fn parse_full_record() {
        let r = parse_txt_record("v=agentpin1; kid=acme-2026-04; fp=sha256:abcd1234").unwrap();
        assert_eq!(r.version, "agentpin1");
        assert_eq!(r.kid.as_deref(), Some("acme-2026-04"));
        assert_eq!(r.fingerprint, "sha256:abcd1234");
    }

    #[test]
    fn parse_minimal_record() {
        let r = parse_txt_record("v=agentpin1;fp=sha256:abc").unwrap();
        assert_eq!(r.version, "agentpin1");
        assert_eq!(r.kid, None);
        assert_eq!(r.fingerprint, "sha256:abc");
    }

    #[test]
    fn parse_lowercases_fingerprint() {
        let r = parse_txt_record("v=agentpin1; fp=SHA256:ABCDEF").unwrap();
        assert_eq!(r.fingerprint, "sha256:abcdef");
    }

    #[test]
    fn parse_tolerates_whitespace_and_order() {
        let r = parse_txt_record("  fp = sha256:beef ;  v = agentpin1  ").unwrap();
        assert_eq!(r.version, "agentpin1");
        assert_eq!(r.fingerprint, "sha256:beef");
    }

    #[test]
    fn parse_ignores_unknown_fields() {
        let r = parse_txt_record("v=agentpin1; fp=sha256:abc; future=ignoreme").unwrap();
        assert_eq!(r.fingerprint, "sha256:abc");
    }

    #[test]
    fn parse_missing_v_fails() {
        assert!(parse_txt_record("fp=sha256:abc").is_err());
    }

    #[test]
    fn parse_missing_fp_fails() {
        assert!(parse_txt_record("v=agentpin1").is_err());
    }

    #[test]
    fn parse_unsupported_version_fails() {
        assert!(parse_txt_record("v=agentpin99; fp=sha256:abc").is_err());
    }

    #[test]
    fn parse_fp_without_sha256_prefix_fails() {
        assert!(parse_txt_record("v=agentpin1; fp=abc").is_err());
    }

    #[test]
    fn parse_field_without_equals_fails() {
        assert!(parse_txt_record("v=agentpin1; broken").is_err());
    }

    #[test]
    fn schemapin_record_rejected_under_agentpin_parser() {
        // Sanity: must reject SchemaPin's TXT format so a misconfigured DNS
        // entry doesn't accidentally validate.
        assert!(parse_txt_record("v=schemapin1; fp=sha256:abc").is_err());
    }

    #[test]
    fn verify_match_against_single_key() {
        let kp = generate_key_pair().unwrap();
        let jwk = pem_to_jwk(&kp.public_key_pem, "kid-1").unwrap();
        let raw_fp = jwk_thumbprint(&jwk);
        let normalized_fp = if raw_fp.starts_with("sha256:") {
            raw_fp.clone()
        } else {
            format!("sha256:{}", raw_fp)
        };

        let discovery = make_discovery(vec![jwk]);
        let txt = DnsTxtRecord {
            version: "agentpin1".to_string(),
            kid: None,
            fingerprint: normalized_fp,
        };
        verify_dns_match(&discovery, &txt).unwrap();
    }

    #[test]
    fn verify_match_against_one_of_multiple_keys() {
        let kp_a = generate_key_pair().unwrap();
        let kp_b = generate_key_pair().unwrap();
        let jwk_a = pem_to_jwk(&kp_a.public_key_pem, "kid-a").unwrap();
        let jwk_b = pem_to_jwk(&kp_b.public_key_pem, "kid-b").unwrap();
        let raw_fp_b = jwk_thumbprint(&jwk_b);
        let normalized_fp_b = if raw_fp_b.starts_with("sha256:") {
            raw_fp_b
        } else {
            format!("sha256:{}", raw_fp_b)
        };

        let discovery = make_discovery(vec![jwk_a, jwk_b]);
        let txt = DnsTxtRecord {
            version: "agentpin1".to_string(),
            kid: Some("kid-b".to_string()),
            fingerprint: normalized_fp_b,
        };
        verify_dns_match(&discovery, &txt).unwrap();
    }

    #[test]
    fn verify_kid_mismatch_fails_even_when_fp_matches() {
        let kp = generate_key_pair().unwrap();
        let jwk = pem_to_jwk(&kp.public_key_pem, "kid-real").unwrap();
        let raw_fp = jwk_thumbprint(&jwk);
        let normalized_fp = if raw_fp.starts_with("sha256:") {
            raw_fp
        } else {
            format!("sha256:{}", raw_fp)
        };

        let discovery = make_discovery(vec![jwk]);
        let txt = DnsTxtRecord {
            version: "agentpin1".to_string(),
            kid: Some("kid-different".to_string()),
            fingerprint: normalized_fp,
        };
        let err = verify_dns_match(&discovery, &txt).unwrap_err();
        assert!(matches!(err, Error::Discovery(_)));
    }

    #[test]
    fn verify_mismatch_returns_discovery_error() {
        let kp = generate_key_pair().unwrap();
        let jwk = pem_to_jwk(&kp.public_key_pem, "kid-1").unwrap();
        let discovery = make_discovery(vec![jwk]);
        let txt = DnsTxtRecord {
            version: "agentpin1".to_string(),
            kid: None,
            fingerprint: "sha256:0000000000000000000000000000000000000000000000000000000000000000"
                .to_string(),
        };
        let err = verify_dns_match(&discovery, &txt).unwrap_err();
        assert!(matches!(err, Error::Discovery(_)));
    }

    fn fp_for(jwk: &crate::jwk::Jwk) -> String {
        normalized_thumbprint(jwk)
    }

    #[test]
    fn verify_match_returns_only_the_anchored_kid() {
        let legit = pem_to_jwk(&generate_key_pair().unwrap().public_key_pem, "legit").unwrap();
        let added = pem_to_jwk(&generate_key_pair().unwrap().public_key_pem, "added").unwrap();
        let txt = DnsTxtRecord {
            version: "agentpin1".to_string(),
            kid: None,
            fingerprint: fp_for(&legit),
        };
        let discovery = make_discovery(vec![legit, added]);
        assert_eq!(verify_dns_match(&discovery, &txt).unwrap(), vec!["legit"]);
    }

    #[test]
    fn signing_key_check_rejects_key_appended_to_discovery() {
        let legit = pem_to_jwk(&generate_key_pair().unwrap().public_key_pem, "legit").unwrap();
        let added = pem_to_jwk(&generate_key_pair().unwrap().public_key_pem, "added").unwrap();
        let txt = DnsTxtRecord {
            version: "agentpin1".to_string(),
            kid: None,
            fingerprint: fp_for(&legit),
        };
        let discovery = make_discovery(vec![legit.clone(), added.clone()]);
        verify_dns_signing_key(&discovery, &txt, "legit").unwrap();
        assert!(verify_dns_signing_key(&discovery, &txt, "added").is_err());
        assert!(verify_dns_signing_key(&discovery, &txt, "absent").is_err());

        // A second key reusing the anchored kid must not ride on the match.
        let mut shadow = added;
        shadow.kid = "legit".to_string();
        let discovery = make_discovery(vec![legit, shadow]);
        assert!(verify_dns_signing_key(&discovery, &txt, "legit").is_err());
    }

    #[test]
    fn select_finds_records_the_parser_accepts() {
        for value in [
            "V=agentpin1; fp=sha256:abc",
            "v = agentpin1 ; fp = sha256:abc",
        ] {
            let r = select_txt_record(&["v=spf1 -all", value]).unwrap().unwrap();
            assert_eq!(r.fingerprint, "sha256:abc");
        }
    }

    #[test]
    fn select_absent_and_malformed() {
        assert_eq!(select_txt_record::<&str>(&[]).unwrap(), None);
        assert_eq!(select_txt_record(&["v=spf1 -all"]).unwrap(), None);
        assert!(select_txt_record(&["v=agentpin1"]).is_err());
        assert!(select_txt_record(&["v = agentpin9; fp=sha256:abc"]).is_err());
    }

    #[test]
    fn txt_record_name_strips_trailing_dot() {
        assert_eq!(txt_record_name("example.com"), "_agentpin.example.com");
        assert_eq!(txt_record_name("example.com."), "_agentpin.example.com");
    }
}
