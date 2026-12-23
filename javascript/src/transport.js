/**
 * Transport binding helpers for AgentPin (spec Section 13).
 */

import { AgentPinError, ErrorCode } from './types.js';

/** Largest credential, in bytes, that the extractors return. */
export const MAX_CREDENTIAL_LEN = 8 * 1024;
// Room for the JSON envelope around a maximum-size credential.
const WS_MAX_MESSAGE_LEN = MAX_CREDENTIAL_LEN + 1024;

function fail(message) {
    throw new AgentPinError(ErrorCode.DISCOVERY_FETCH_FAILED, message);
}

function isPlainObject(value) {
    return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function checkedCredential(jwt) {
    if (Buffer.byteLength(jwt, 'utf8') > MAX_CREDENTIAL_LEN) {
        fail(`Credential exceeds ${MAX_CREDENTIAL_LEN} bytes`);
    }
    return jwt;
}

// --- HTTP ---
const HTTP_PREFIX = 'AgentPin ';

/**
 * Extract a credential JWT from an HTTP Authorization header value.
 * @param {string} headerValue
 * @returns {string} The JWT credential
 * @throws {AgentPinError} if the header is malformed
 */
export function httpExtractCredential(headerValue) {
    if (typeof headerValue !== 'string' || !headerValue.startsWith(HTTP_PREFIX)) {
        throw new AgentPinError(ErrorCode.DISCOVERY_FETCH_FAILED, 'Missing \'AgentPin \' prefix in Authorization header');
    }
    const jwt = headerValue.slice(HTTP_PREFIX.length);
    if (!jwt) {
        throw new AgentPinError(ErrorCode.DISCOVERY_FETCH_FAILED, 'Empty credential in Authorization header');
    }
    return checkedCredential(jwt);
}

/**
 * Format a JWT into an HTTP Authorization header value.
 * @param {string} jwt
 * @returns {string}
 */
export function httpFormatAuthorizationHeader(jwt) {
    return `AgentPin ${jwt}`;
}

// --- MCP ---
const MCP_FIELD = 'agentpin_credential';

/**
 * Extract a credential JWT from MCP metadata.
 * @param {object} meta
 * @returns {string} The JWT credential
 * @throws {AgentPinError} if the field is missing or not a string
 */
export function mcpExtractCredential(meta) {
    if (!isPlainObject(meta)) {
        fail('MCP metadata is not an object');
    }
    if (!Object.hasOwn(meta, MCP_FIELD)) {
        throw new AgentPinError(ErrorCode.DISCOVERY_FETCH_FAILED, `Missing '${MCP_FIELD}' field in MCP metadata`);
    }
    const value = meta[MCP_FIELD];
    if (typeof value !== 'string') {
        throw new AgentPinError(ErrorCode.DISCOVERY_FETCH_FAILED, `'${MCP_FIELD}' field is not a string`);
    }
    return checkedCredential(value);
}

/**
 * Format a JWT into an MCP metadata field.
 * @param {string} jwt
 * @returns {object}
 */
export function mcpFormatMetaField(jwt) {
    return { [MCP_FIELD]: jwt };
}

// --- WebSocket ---
const WS_AUTH_TYPE = 'agentpin-auth';

/**
 * Extract a credential JWT from a WebSocket auth message (JSON string).
 * @param {string} message - JSON-encoded message
 * @returns {string} The JWT credential
 * @throws {AgentPinError} if the message is malformed
 */
export function wsExtractCredential(message) {
    if (typeof message !== 'string') {
        fail('WebSocket auth message is not a string');
    }
    if (Buffer.byteLength(message, 'utf8') > WS_MAX_MESSAGE_LEN) {
        fail(`Auth message exceeds ${WS_MAX_MESSAGE_LEN} bytes`);
    }
    let parsed;
    try {
        parsed = JSON.parse(message);
    } catch (e) {
        throw new AgentPinError(ErrorCode.DISCOVERY_FETCH_FAILED, `Invalid JSON: ${e.message}`);
    }
    if (!isPlainObject(parsed)) {
        fail('WebSocket auth message is not a JSON object');
    }
    if (parsed.type !== WS_AUTH_TYPE) {
        throw new AgentPinError(ErrorCode.DISCOVERY_FETCH_FAILED, `Expected type '${WS_AUTH_TYPE}', got '${parsed.type}'`);
    }
    if (typeof parsed.credential !== 'string') {
        throw new AgentPinError(ErrorCode.DISCOVERY_FETCH_FAILED, 'Missing or non-string \'credential\' field');
    }
    return checkedCredential(parsed.credential);
}

/**
 * Format a JWT into a WebSocket auth message (JSON string).
 * @param {string} jwt
 * @returns {string} JSON-encoded message
 */
export function wsFormatAuthMessage(jwt) {
    return JSON.stringify({ type: WS_AUTH_TYPE, credential: jwt });
}

// --- gRPC ---

/** The gRPC metadata key for AgentPin credentials. */
export const GRPC_METADATA_KEY = 'agentpin-credential';

/**
 * Extract a credential JWT from a gRPC metadata value.
 * @param {string} metadataValue
 * @returns {string} The JWT credential
 * @throws {AgentPinError} if the value is empty
 */
export function grpcExtractCredential(metadataValue) {
    if (typeof metadataValue !== 'string' || !metadataValue) {
        throw new AgentPinError(ErrorCode.DISCOVERY_FETCH_FAILED, 'Empty gRPC metadata value');
    }
    return checkedCredential(metadataValue);
}

/**
 * Format a JWT into a gRPC metadata value.
 * @param {string} jwt
 * @returns {string}
 */
export function grpcFormatMetadataValue(jwt) {
    return jwt;
}
