//! WebSocket transport binding.
//!
//! Extracts and formats AgentPin credentials in JSON auth messages
//! of the form `{"type":"agentpin-auth","credential":"<JWT>"}`.

use crate::error::Error;

const AUTH_TYPE: &str = "agentpin-auth";

/// Room for the JSON envelope around a maximum-size credential.
const MAX_MESSAGE_LEN: usize = super::MAX_CREDENTIAL_LEN + 1024;

/// Extract the JWT from a WebSocket JSON auth message.
///
/// Expects `{"type":"agentpin-auth","credential":"<JWT>"}`. The message is
/// size-checked before it is parsed, and a credential longer than
/// [`MAX_CREDENTIAL_LEN`](super::MAX_CREDENTIAL_LEN) is rejected.
pub fn extract_credential(message: &str) -> Result<String, Error> {
    if message.len() > MAX_MESSAGE_LEN {
        return Err(Error::Transport(format!(
            "Auth message exceeds {} bytes",
            MAX_MESSAGE_LEN
        )));
    }
    let parsed: serde_json::Value = serde_json::from_str(message)
        .map_err(|e| Error::Transport(format!("Invalid JSON: {}", e)))?;

    let msg_type = parsed
        .get("type")
        .and_then(|v| v.as_str())
        .ok_or_else(|| Error::Transport("Missing or non-string 'type' field".into()))?;

    if msg_type != AUTH_TYPE {
        return Err(Error::Transport(format!(
            "Expected type '{}', got '{}'",
            AUTH_TYPE, msg_type
        )));
    }

    let jwt = parsed
        .get("credential")
        .and_then(|v| v.as_str())
        .ok_or_else(|| Error::Transport("Missing or non-string 'credential' field".into()))?;
    super::check_credential_len(jwt)?;
    Ok(jwt.to_string())
}

/// Format a JWT as a WebSocket auth message JSON string.
///
/// Returns `{"type":"agentpin-auth","credential":"<jwt>"}`.
pub fn format_auth_message(jwt: &str) -> String {
    serde_json::json!({
        "type": AUTH_TYPE,
        "credential": jwt,
    })
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_valid_message() {
        let msg = r#"{"type":"agentpin-auth","credential":"eyJ.payload.sig"}"#;
        let jwt = extract_credential(msg).unwrap();
        assert_eq!(jwt, "eyJ.payload.sig");
    }

    #[test]
    fn test_extract_wrong_type() {
        let msg = r#"{"type":"other-auth","credential":"eyJ.payload.sig"}"#;
        assert!(extract_credential(msg).is_err());
    }

    #[test]
    fn test_extract_missing_credential() {
        let msg = r#"{"type":"agentpin-auth"}"#;
        assert!(extract_credential(msg).is_err());
    }

    #[test]
    fn test_format_roundtrip() {
        let jwt = "eyJ.payload.sig";
        let msg = format_auth_message(jwt);
        let extracted = extract_credential(&msg).unwrap();
        assert_eq!(extracted, jwt);
    }

    #[test]
    fn test_extract_rejects_oversized_input() {
        let at_cap = "a".repeat(super::super::MAX_CREDENTIAL_LEN);
        assert!(extract_credential(&format_auth_message(&at_cap)).is_ok());
        let over = "a".repeat(super::super::MAX_CREDENTIAL_LEN + 1);
        assert!(extract_credential(&format_auth_message(&over)).is_err());
        // Deeply nested input is refused on size, before any JSON parsing.
        let nested = "[".repeat(MAX_MESSAGE_LEN + 1);
        let err = extract_credential(&nested).unwrap_err();
        assert!(err.to_string().contains("exceeds"));
    }

    #[test]
    fn test_extract_non_object_message() {
        for msg in ["null", "[]", "\"x\"", "42"] {
            assert!(extract_credential(msg).is_err());
        }
    }
}
