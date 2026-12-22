use std::fs;

use clap::Args;

use agentpin::pinning::KeyPinStore;
use agentpin::resolver::{
    ChainResolver, DiscoveryResolver, LocalFileResolver, TrustBundleResolver,
};
use agentpin::types::discovery::DiscoveryDocument;
use agentpin::types::revocation::RevocationDocument;
use agentpin::verification::{
    verify_credential, verify_credential_offline, verify_credential_with_resolver, VerifierConfig,
};

#[derive(Args)]
pub struct VerifyArgs {
    /// JWT credential string (literal; use --credential-file to read from a file)
    #[arg(
        long,
        conflicts_with = "credential_file",
        required_unless_present = "credential_file"
    )]
    pub credential: Option<String>,

    /// Path to a file containing the JWT credential
    #[arg(long, conflicts_with = "credential")]
    pub credential_file: Option<String>,

    /// Path to discovery document JSON file (for offline verification)
    #[arg(long)]
    pub discovery: Option<String>,

    /// Path to revocation document JSON file (for offline verification)
    #[arg(long)]
    pub revocation: Option<String>,

    /// Path to pin store JSON file
    #[arg(long)]
    pub pin_store: Option<String>,

    /// Verifier's audience domain
    #[arg(long)]
    pub audience: Option<String>,

    /// Use offline-only verification (no HTTP fetches)
    #[arg(long)]
    pub offline: bool,

    /// Path to a trust bundle JSON file for verification
    #[arg(long)]
    pub trust_bundle: Option<String>,

    /// Path to a PEM public key the trust bundle must be signed with. When
    /// omitted the bundle's expiry is still enforced but its signature is
    /// not checked.
    #[arg(long, requires = "trust_bundle")]
    pub trust_bundle_key: Option<String>,

    /// Path to a directory containing discovery document files ({domain}.json)
    #[arg(long)]
    pub discovery_dir: Option<String>,

    /// Accept a new signing key for a pinned domain when its discovery
    /// document also lists an already-pinned key. Off by default: the
    /// discovery document is unsigned, so this trusts whoever serves it.
    #[arg(long)]
    pub allow_unsigned_rotation: bool,
}

pub async fn run(args: VerifyArgs) -> anyhow::Result<()> {
    // --credential is always literal and --credential-file always a path: the
    // old "path if a file by that name exists" rule made the meaning of an
    // argument depend on the filesystem (AP-23).
    let credential = match (&args.credential, &args.credential_file) {
        (Some(literal), None) => literal.clone(),
        (None, Some(path)) => fs::read_to_string(path)?.trim().to_string(),
        _ => anyhow::bail!("exactly one of --credential or --credential-file is required"),
    };

    // Load or create pin store
    let mut pin_store = match &args.pin_store {
        Some(path) if std::path::Path::new(path).exists() => {
            let json = fs::read_to_string(path)?;
            KeyPinStore::from_json(&json)?
        }
        _ => KeyPinStore::new(),
    };

    let config = VerifierConfig {
        allow_unsigned_rotation: args.allow_unsigned_rotation,
        ..Default::default()
    };

    let result = if args.trust_bundle.is_some() || args.discovery_dir.is_some() {
        // Resolver-based verification
        let resolver = build_resolver(
            args.trust_bundle.as_deref(),
            args.trust_bundle_key.as_deref(),
            args.discovery_dir.as_deref(),
        )?;
        verify_credential_with_resolver(
            &credential,
            resolver.as_ref(),
            &mut pin_store,
            args.audience.as_deref(),
            &config,
        )
    } else if args.offline || args.discovery.is_some() {
        // Offline verification
        let discovery_path = args
            .discovery
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("--discovery is required for offline verification"))?;
        let discovery_json = fs::read_to_string(discovery_path)?;
        let discovery: DiscoveryDocument = serde_json::from_str(&discovery_json)?;

        let revocation: Option<RevocationDocument> = match &args.revocation {
            Some(path) => {
                let json = fs::read_to_string(path)?;
                Some(serde_json::from_str(&json)?)
            }
            None => None,
        };

        verify_credential_offline(
            &credential,
            &discovery,
            revocation.as_ref(),
            &mut pin_store,
            args.audience.as_deref(),
            &config,
        )
    } else {
        // Online verification — fetch discovery/revocation from issuer domain
        verify_credential(
            &credential,
            &mut pin_store,
            args.audience.as_deref(),
            &config,
        )
        .await
    };

    let output = serde_json::to_string_pretty(&result)?;
    println!("{}", output);

    // Persist pin store if path was provided: write to a sibling temp file
    // with restrictive permissions and rename into place, so a crash can
    // never leave a truncated store and the file is not world-readable
    // (AP-16).
    if let Some(path) = &args.pin_store {
        let json = pin_store.to_json()?;
        write_atomic(std::path::Path::new(path), json.as_bytes(), 0o600)?;
    }

    if !result.valid {
        std::process::exit(1);
    }

    Ok(())
}

/// Write `contents` to `path` atomically (temp file + rename) with `mode`.
fn write_atomic(path: &std::path::Path, contents: &[u8], mode: u32) -> anyhow::Result<()> {
    use std::io::Write;
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(std::path::Path::new("."));
    let file_name = path
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("invalid pin store path {}", path.display()))?;
    let tmp = dir.join(format!(
        ".{}.tmp-{}",
        file_name.to_string_lossy(),
        std::process::id()
    ));
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode);
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
    }
    let result = (|| -> anyhow::Result<()> {
        let mut f = opts.open(&tmp)?;
        f.write_all(contents)?;
        f.sync_all()?;
        fs::rename(&tmp, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// Build a sync resolver from the CLI flags. A trust bundle is rejected
/// when it has expired and, when `trust_bundle_key` is given, unless it is
/// signed by that key.
fn build_resolver(
    trust_bundle: Option<&str>,
    trust_bundle_key: Option<&str>,
    discovery_dir: Option<&str>,
) -> anyhow::Result<Box<dyn DiscoveryResolver>> {
    let mut resolvers: Vec<Box<dyn DiscoveryResolver>> = Vec::new();

    if let Some(path) = trust_bundle {
        let json = fs::read_to_string(path)?;
        let resolver = match trust_bundle_key {
            Some(key_path) => {
                let pem = fs::read_to_string(key_path)?;
                let key = agentpin::crypto::load_verifying_key(&pem)?;
                TrustBundleResolver::from_signed_json(&json, &key)?
            }
            None => TrustBundleResolver::from_json(&json)?,
        };
        resolvers.push(Box::new(resolver));
    }

    if let Some(dir) = discovery_dir {
        resolvers.push(Box::new(LocalFileResolver::new(
            std::path::Path::new(dir),
            None,
        )));
    }

    match resolvers.len() {
        0 => Err(anyhow::anyhow!(
            "At least --trust-bundle or --discovery-dir must be provided"
        )),
        1 => Ok(resolvers.remove(0)),
        _ => Ok(Box::new(ChainResolver::new(resolvers))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentpin::types::bundle::TrustBundle;

    fn write_bundle(dir: &std::path::Path, bundle: &TrustBundle) -> String {
        let path = dir.join("bundle.json");
        fs::write(&path, serde_json::to_string(bundle).unwrap()).unwrap();
        path.to_string_lossy().into_owned()
    }

    #[test]
    fn expired_trust_bundle_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let mut bundle = TrustBundle::new("2026-01-01T00:00:00Z");
        bundle.expires_at = Some("2026-01-02T00:00:00Z".to_string());
        let path = write_bundle(dir.path(), &bundle);
        let err = build_resolver(Some(&path), None, None).err().unwrap();
        assert!(err.to_string().contains("expired"), "{}", err);

        bundle.expires_at = Some("2999-01-01T00:00:00Z".to_string());
        let path = write_bundle(dir.path(), &bundle);
        assert!(build_resolver(Some(&path), None, None).is_ok());
    }

    #[test]
    fn trust_bundle_key_requires_a_valid_signature() {
        let dir = tempfile::tempdir().unwrap();
        let kp = agentpin::crypto::generate_key_pair().unwrap();
        let key_path = dir.path().join("bundle.pub.pem");
        fs::write(&key_path, &kp.public_key_pem).unwrap();
        let key_path = key_path.to_string_lossy().into_owned();

        let mut bundle = TrustBundle::new("2026-01-01T00:00:00Z");
        let path = write_bundle(dir.path(), &bundle);
        // Unsigned: fine without a key, refused with one.
        assert!(build_resolver(Some(&path), None, None).is_ok());
        assert!(build_resolver(Some(&path), Some(&key_path), None).is_err());

        let sk = agentpin::crypto::load_signing_key(&kp.private_key_pem).unwrap();
        agentpin::bundle::sign_trust_bundle(&mut bundle, &sk, "ops-1").unwrap();
        let path = write_bundle(dir.path(), &bundle);
        assert!(build_resolver(Some(&path), Some(&key_path), None).is_ok());

        let other = agentpin::crypto::generate_key_pair().unwrap();
        fs::write(&key_path, &other.public_key_pem).unwrap();
        assert!(build_resolver(Some(&path), Some(&key_path), None).is_err());
    }
}
