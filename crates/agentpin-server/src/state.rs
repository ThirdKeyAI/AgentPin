use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use agentpin::types::discovery::DiscoveryDocument;
use agentpin::types::revocation::RevocationDocument;
use agentpin::wba::PrivateKey;
use tokio::sync::RwLock;

#[derive(Clone)]
pub struct AppState {
    pub discovery: Arc<RwLock<DiscoveryDocument>>,
    pub revocation: Arc<RwLock<Option<RevocationDocument>>>,
    pub wba: Option<Arc<WbaDirectory>>,
    /// File behind `discovery`; `None` when the document is fixed in memory.
    pub discovery_file: Option<Arc<DocumentFile>>,
    /// File behind `revocation`; `None` when no revocation file is served.
    pub revocation_file: Option<Arc<DocumentFile>>,
}

impl AppState {
    /// Pick up an edited discovery document before serving it.
    pub async fn refresh_discovery(&self) {
        if let Some(doc) = self.discovery_file.as_ref().and_then(|f| f.reload()) {
            *self.discovery.write().await = doc;
        }
    }

    /// Pick up an edited revocation document before serving it.
    pub async fn refresh_revocation(&self) {
        if let Some(doc) = self.revocation_file.as_ref().and_then(|f| f.reload()) {
            *self.revocation.write().await = Some(doc);
        }
    }
}

/// A JSON document on disk that is re-read when its modification time
/// changes, so a revocation takes effect without a restart.
pub struct DocumentFile {
    path: PathBuf,
    /// Modification time of the last read attempt (`None`: file unreadable).
    seen: Mutex<Option<SystemTime>>,
}

impl DocumentFile {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            seen: Mutex::new(None),
        }
    }

    fn mtime(&self) -> Option<SystemTime> {
        std::fs::metadata(&self.path)
            .and_then(|m| m.modified())
            .ok()
    }

    /// Read and parse the file, remembering its modification time.
    pub fn load<T: serde::de::DeserializeOwned>(&self) -> anyhow::Result<T> {
        // Taken before the read: a write racing with it is seen as a change.
        let mtime = self.mtime();
        *self.seen.lock().unwrap_or_else(|e| e.into_inner()) = mtime;
        let json = std::fs::read_to_string(&self.path)?;
        Ok(serde_json::from_str(&json)?)
    }

    /// The freshly parsed document when the file changed since the last
    /// attempt and still parses. A missing or invalid file is logged once
    /// per change and yields `None`, so the caller keeps its last good copy.
    pub fn reload<T: serde::de::DeserializeOwned>(&self) -> Option<T> {
        if self.mtime() == *self.seen.lock().unwrap_or_else(|e| e.into_inner()) {
            return None;
        }
        match self.load() {
            Ok(doc) => {
                tracing::info!(path = %self.path.display(), "Reloaded document");
                Some(doc)
            }
            Err(e) => {
                tracing::error!(
                    path = %self.path.display(),
                    error = %e,
                    "Reload failed; still serving the last good copy"
                );
                None
            }
        }
    }
}

/// Web Bot Auth key directory served by this instance.
pub struct WbaDirectory {
    pub keys: Vec<PrivateKey>,
    /// Serialized JWK Set, signed as served.
    pub body: Vec<u8>,
    /// Lowercase hosts (with non-default port) the directory is served for.
    pub authorities: Vec<String>,
}
