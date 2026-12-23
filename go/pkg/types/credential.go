package types

// DelegationRole identifies which role a delegating party plays in a chain.
type DelegationRole string

const (
	RoleMaker    DelegationRole = "maker"
	RoleDeployer DelegationRole = "deployer"
)

// DelegationAttestation is one entry in a credential's delegation chain.
type DelegationAttestation struct {
	Domain      string         `json:"domain"`
	Role        DelegationRole `json:"role"`
	AgentID     string         `json:"agent_id"`
	Kid         string         `json:"kid"`
	Attestation string         `json:"attestation"`
	// Exp is an optional attestation expiry (Unix seconds), covered by the
	// signature.
	Exp *int64 `json:"exp,omitempty"`
}

// JWTHeader is the AgentPin credential JWT header.
type JWTHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid"`
}

// JWTPayload is the AgentPin credential JWT body.
type JWTPayload struct {
	Iss string `json:"iss"`
	Sub string `json:"sub"`
	Aud string `json:"aud,omitempty"`
	// AudPresent is set by the JWT decoder when the payload carries an aud
	// claim, so that `"aud": ""` is distinguishable from an absent claim.
	AudPresent      bool                    `json:"-"`
	Iat             int64                   `json:"iat"`
	Exp             int64                   `json:"exp"`
	Nbf             *int64                  `json:"nbf,omitempty"`
	Jti             string                  `json:"jti"`
	AgentpinVersion string                  `json:"agentpin_version"`
	Capabilities    []Capability            `json:"capabilities"`
	Constraints     *Constraints            `json:"constraints,omitempty"`
	DelegationChain []DelegationAttestation `json:"delegation_chain,omitempty"`
	Nonce           string                  `json:"nonce,omitempty"`
	// Cnf (optional, v0.4.0) binds the credential to a Web Bot Auth signing
	// key (spec §18).
	Cnf *Confirmation `json:"cnf,omitempty"`
}

// Confirmation is the key confirmation claim (RFC 7800 cnf). Jkt is the
// base64url SHA-256 JWK thumbprint of the agent's Web Bot Auth key, which
// is also the keyid its HTTP message signatures carry.
type Confirmation struct {
	Jkt string `json:"jkt"`
}
