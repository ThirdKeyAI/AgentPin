//! Transport binding modules (spec Section 13).
//!
//! Framework-agnostic helpers for extracting and formatting AgentPin
//! credentials across common transport protocols.

pub mod grpc;
pub mod http;
pub mod mcp;
pub mod websocket;

use crate::error::Error;

/// Largest credential, in bytes, that the transport extractors return.
///
/// AgentPin credentials are compact JWTs well under this size. The extractors
/// see attacker-controlled input before any signature check, so anything
/// larger is rejected rather than handed to the JWT parser.
pub const MAX_CREDENTIAL_LEN: usize = 8 * 1024;

pub(crate) fn check_credential_len(jwt: &str) -> Result<(), Error> {
    if jwt.len() > MAX_CREDENTIAL_LEN {
        return Err(Error::Transport(format!(
            "Credential exceeds {} bytes",
            MAX_CREDENTIAL_LEN
        )));
    }
    Ok(())
}
