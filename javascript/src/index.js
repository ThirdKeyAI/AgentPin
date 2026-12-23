/**
 * AgentPin: Domain-anchored cryptographic identity protocol for AI agents.
 */

export {
    generateKeyPair,
    signData,
    verifySignature,
    generateKeyId,
    sha256Hash,
    sha256Hex,
    domainSeparatedInput,
    signWithContext,
    verifyWithContext,
    CTX_RESPONSE,
    CTX_ATTESTATION,
    CTX_AGENTCARD,
    CTX_REVOCATION,
    CTX_BUNDLE,
} from './crypto.js';

export {
    pemToJwk,
    jwkToPem,
    jwkThumbprint,
} from './jwk.js';

export {
    base64urlEncode,
    base64urlDecode,
    encodeJwt,
    decodeJwtUnverified,
    verifyJwt,
    validateClaims,
    MalformedCredentialError,
    CREDENTIAL_VERSION,
    MAX_DELEGATION_CHAIN_LEN,
} from './jwt.js';

export {
    EntityType,
    AgentStatus,
    DelegationRole,
    RevocationReason,
    DataClassification,
    DATA_CLASSIFICATION_ORDER,
    TrustLevel,
    ErrorCode,
    AgentPinError,
} from './types.js';

export {
    Capability,
    capabilitiesSubset,
    capabilitiesHash,
    validateCapability,
    CORE_ACTIONS,
} from './capability.js';

export {
    parseRateLimit,
    domainPatternMatches,
    constraintsSubsetOf,
    mergeConstraints,
} from './constraint.js';

export {
    issueCredential,
    issueBoundCredential,
    validateCredentialAgainstDiscovery,
} from './credential.js';

export {
    buildDiscoveryDocument,
    validateDiscoveryDocument,
    findKeyByKid,
    findAgentById,
    fetchDiscoveryDocument,
    AllowedDomains,
} from './discovery.js';

export {
    buildRevocationDocument,
    addRevokedCredential,
    addRevokedAgent,
    addRevokedKey,
    checkRevocation,
    fetchRevocationDocument,
    fetchRevocationDocumentIfPresent,
    revocationSigningInput,
    signRevocationDocument,
    verifyRevocationDocument,
    checkRevocationFreshness,
} from './revocation.js';

export {
    KeyPinStore,
    PinningResult,
    checkPinning,
    checkPinningSet,
} from './pinning.js';

export {
    canonicalAttestationInput,
    createAttestation,
    verifyAttestation,
    verifyChainDepth,
} from './delegation.js';

export {
    createChallenge,
    createResponse,
    verifyResponse,
    verifyResponseWithNonceStore,
    validateNonce,
    responseSigningInput,
    NONCE_EXPIRY_SECS,
} from './mutual.js';

export {
    defaultVerifierConfig,
    verifyCredentialOffline,
    verifyCredential,
    checkKeyUsable,
    DEFAULT_CREDENTIAL_TTL_MAX,
} from './verification.js';

export {
    createTrustBundle,
    findBundleDiscovery,
    findBundleRevocation,
    verifyCredentialWithBundle,
    bundleSigningInput,
    signTrustBundle,
    verifyTrustBundle,
    checkBundleExpiry,
} from './bundle.js';

export {
    httpExtractCredential,
    httpFormatAuthorizationHeader,
    mcpExtractCredential,
    mcpFormatMetaField,
    wsExtractCredential,
    wsFormatAuthMessage,
    GRPC_METADATA_KEY,
    grpcExtractCredential,
    grpcFormatMetadataValue,
} from './transport.js';

export {
    prepareRotation,
    applyRotation,
    completeRotation,
} from './rotation.js';

export {
    InMemoryNonceStore,
} from './nonce.js';

export {
    capabilityToSkill,
    buildUnsignedAgentCard,
    signAgentCard,
    buildAndSignAgentCard,
    verifyAgentpinExtension,
    validateAgentCard,
    extensionKeyThumbprint,
    canonicalizeForSigning,
    agentCardSigningInput,
} from './a2a.js';

export {
    LocalAgentCardStore,
    cardEndpointHost,
    deriveDiscoveryFromCard,
    cardKeyPublishedIn,
    matchedCardKey,
} from './resolverLocal.js';

export {
    A2aAgentCardResolver,
} from './resolverA2a.js';

export {
    fetchJsonBounded,
    fetchBounded,
    isNonPublic,
    DEFAULT_TIMEOUT_MS,
    DEFAULT_MAX_RESPONSE_BYTES,
} from './net.js';

export {
    normalizeDomain,
    httpsUrlHost,
    validateHttpsUrlForDomain,
    defaultRevocationEndpoint,
} from './domain.js';

export {
    parseTxtRecord,
    verifyDnsMatch,
    verifyDnsSigningKey,
    selectTxtRecord,
    txtRecordName,
    fetchDnsTxt,
} from './dns.js';

// Web Bot Auth (spec §18) and the RFC 9421 layer it is built on, as
// namespaces: `wba.signRequest`, `httpsig.Component`, ...
export * as httpsig from './httpsig.js';
export * as wba from './wba.js';
export {
    CachingDirectoryResolver,
    fetchDirectory,
    defaultDirectoryFetchOptions,
} from './resolverWba.js';

export const version = '0.4.0';
