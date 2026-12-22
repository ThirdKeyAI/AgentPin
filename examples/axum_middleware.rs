//! Reference: AgentPin credential verification as an Axum extractor.
//!
//! This example shows how to integrate AgentPin verification into an Axum HTTP server.
//! It is not a published crate — copy and adapt for your own server.
//!
//! Usage:
//!   AGENTPIN_AUDIENCE=your-domain.example \
//!       cargo run --example axum_middleware --features fetch
//!
//! Dependencies needed in your Cargo.toml:
//!   axum = "0.7"
//!   tokio = { version = "1", features = ["full"] }
//!   agentpin = { version = "0.4", features = ["fetch"] }

use std::sync::Arc;

use agentpin::pinning::KeyPinStore;
use agentpin::verification::{verify_credential, VerificationResult, VerifierConfig};
use axum::{
    async_trait,
    extract::FromRequestParts,
    http::{request::Parts, StatusCode},
    response::IntoResponse,
    routing::get,
    Router,
};
use tokio::sync::Mutex;

/// Shared verifier state.
#[derive(Clone)]
pub struct AppState {
    /// The `aud` every credential must carry: this service's own domain.
    /// Without it a credential issued for another service would be accepted.
    pub audience: Arc<str>,
    /// TOFU key pins. In-memory here; persist it (`KeyPinStore::to_json`)
    /// in a real deployment so pins survive a restart.
    pub pins: Arc<Mutex<KeyPinStore>>,
}

/// Extractor that yields a *verified* AgentPin credential. A request whose
/// credential is missing, malformed or fails verification is rejected with
/// 401 and never reaches the handler.
pub struct VerifiedAgent(pub VerificationResult);

#[async_trait]
impl FromRequestParts<AppState> for VerifiedAgent {
    type Rejection = (StatusCode, String);

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let header = parts
            .headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .ok_or((
                StatusCode::UNAUTHORIZED,
                "Missing Authorization header".to_string(),
            ))?;

        let jwt = agentpin::transport::http::extract_credential(header)
            .map_err(|e| (StatusCode::UNAUTHORIZED, e.to_string()))?;

        // Online verification: fetches the issuer's discovery and revocation
        // documents and any delegation attesters. To verify without network
        // access, build an `agentpin::resolver::ChainResolver` (trust bundle,
        // local files, ...) and call
        // `agentpin::verification::verify_credential_with_resolver`.
        let config = VerifierConfig::default();
        let mut pins = state.pins.lock().await;
        let result = verify_credential(&jwt, &mut pins, Some(&state.audience), &config).await;

        if !result.valid {
            let code = result
                .error_code
                .map(|c| format!("{c:?}"))
                .unwrap_or_else(|| "verification failed".to_string());
            return Err((StatusCode::UNAUTHORIZED, code));
        }
        Ok(VerifiedAgent(result))
    }
}

async fn protected_handler(VerifiedAgent(agent): VerifiedAgent) -> impl IntoResponse {
    format!(
        "Authenticated as {} (issuer {})",
        agent.agent_id.unwrap_or_default(),
        agent.issuer.unwrap_or_default()
    )
}

async fn health() -> &'static str {
    "ok"
}

#[tokio::main]
async fn main() {
    let audience = std::env::var("AGENTPIN_AUDIENCE")
        .expect("set AGENTPIN_AUDIENCE to this service's domain (the expected `aud`)");
    let state = AppState {
        audience: audience.into(),
        pins: Arc::new(Mutex::new(KeyPinStore::new())),
    };

    let app = Router::new()
        .route("/protected", get(protected_handler))
        .route("/health", get(health))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000")
        .await
        .unwrap();
    println!("Listening on http://127.0.0.1:3000");
    axum::serve(listener, app).await.unwrap();
}
