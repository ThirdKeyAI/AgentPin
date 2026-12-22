// Package discovery builds and validates AgentPin discovery documents and
// (optionally) fetches them over HTTPS from the standard `.well-known`
// endpoint.
package discovery

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/ThirdKeyAi/agentpin/go/internal/version"
	"github.com/ThirdKeyAi/agentpin/go/internal/weburl"
	"github.com/ThirdKeyAi/agentpin/go/pkg/domain"
	"github.com/ThirdKeyAi/agentpin/go/pkg/fetch"
	"github.com/ThirdKeyAi/agentpin/go/pkg/types"
)

// BuildDiscoveryDocument creates a new discovery document populated with the
// given keys/agents and the standard revocation endpoint URL.
func BuildDiscoveryDocument(
	entity string,
	entityType types.EntityType,
	publicKeys []types.JWK,
	agents []types.AgentDeclaration,
	maxDelegationDepth uint8,
	updatedAt string,
) types.DiscoveryDocument {
	return types.DiscoveryDocument{
		AgentpinVersion:    version.ProtocolVersion,
		Entity:             entity,
		EntityType:         entityType,
		PublicKeys:         publicKeys,
		Agents:             agents,
		RevocationEndpoint: fmt.Sprintf("https://%s/.well-known/agent-identity-revocations.json", entity),
		MaxDelegationDepth: maxDelegationDepth,
		UpdatedAt:          updatedAt,
	}
}

// ValidateDiscoveryDocument checks the basic structural requirements of a
// discovery document and that its entity matches the expected domain.
func ValidateDiscoveryDocument(doc *types.DiscoveryDocument, expectedEntity string) error {
	if doc.AgentpinVersion != version.ProtocolVersion {
		return fmt.Errorf("unsupported version: %s", doc.AgentpinVersion)
	}
	// Compare entity and the expected domain in normalized form (AP-3).
	expected, err := domain.Normalize(expectedEntity)
	if err != nil {
		return err
	}
	entity, err := domain.Normalize(doc.Entity)
	if err != nil {
		return fmt.Errorf("invalid entity: %w", err)
	}
	if entity != expected {
		return types.NewVerificationError(
			types.ErrDomainMismatch,
			fmt.Sprintf("Discovery entity '%s' does not match expected '%s'", doc.Entity, expectedEntity),
		)
	}
	// Endpoints the verifier may fetch must be https on the entity's own
	// host (AP-12; spec §17 for a2a_endpoint).
	if doc.RevocationEndpoint != "" {
		if err := domain.ValidateHTTPSURLForDomain(doc.RevocationEndpoint, entity); err != nil {
			return fmt.Errorf("invalid revocation_endpoint: %w", err)
		}
	}
	if doc.A2aEndpoint != "" {
		if err := domain.ValidateHTTPSURLForDomain(doc.A2aEndpoint, entity); err != nil {
			return fmt.Errorf("invalid a2a_endpoint: %w", err)
		}
	}
	if len(doc.PublicKeys) == 0 {
		return errors.New("discovery document must have at least one public key")
	}
	// Web Bot Auth directories the entity vouches for (spec §18): any https
	// URL, since key directories may be hosted by a provider.
	if wba := doc.WebBotAuth; wba != nil {
		if len(wba.SignatureAgents) == 0 || len(wba.SignatureAgents) > 16 {
			return errors.New("web_bot_auth.signature_agents must list 1-16 URLs")
		}
		for _, u := range wba.SignatureAgents {
			if _, err := weburl.NormalizeSignatureAgent(u); err != nil {
				return fmt.Errorf("invalid web_bot_auth signature agent: %w", err)
			}
		}
	}
	if doc.MaxDelegationDepth > 3 {
		return errors.New("max_delegation_depth must be 0-3")
	}
	return nil
}

// CheckKeyUsable rejects keys that are expired, not marked for signature
// use, or whose key_ops exclude "verify" (spec §4.4; AP-20, AP-21). An
// unparsable exp is a failure, not a pass.
func CheckKeyUsable(kk *types.JWK, now, skew int64) error {
	if kk.Exp != "" {
		expDt, err := time.Parse(time.RFC3339, kk.Exp)
		if err != nil {
			return types.NewVerificationError(types.ErrKeyExpired, fmt.Sprintf("Key '%s' has an unparsable exp '%s'", kk.Kid, kk.Exp))
		}
		if expDt.Unix() < now-skew {
			return types.NewVerificationError(types.ErrKeyExpired, fmt.Sprintf("Key '%s' has expired", kk.Kid))
		}
	}
	if kk.Use != "sig" {
		return types.NewVerificationError(types.ErrKeyNotFound, fmt.Sprintf("Key '%s' is not a signature key (use = '%s')", kk.Kid, kk.Use))
	}
	if kk.KeyOps != nil {
		ok := false
		for _, op := range kk.KeyOps {
			if op == "verify" {
				ok = true
				break
			}
		}
		if !ok {
			return types.NewVerificationError(types.ErrKeyNotFound, fmt.Sprintf("Key '%s' key_ops do not permit verify", kk.Kid))
		}
	}
	return nil
}

// FindKeyByKid returns a pointer to the JWK in doc whose kid matches, or nil.
func FindKeyByKid(doc *types.DiscoveryDocument, kid string) *types.JWK {
	for i := range doc.PublicKeys {
		if doc.PublicKeys[i].Kid == kid {
			return &doc.PublicKeys[i]
		}
	}
	return nil
}

// FindAgentByID returns a pointer to the agent in doc whose AgentID matches,
// or nil.
func FindAgentByID(doc *types.DiscoveryDocument, agentID string) *types.AgentDeclaration {
	for i := range doc.Agents {
		if doc.Agents[i].AgentID == agentID {
			return &doc.Agents[i]
		}
	}
	return nil
}

// FetchDiscoveryDocument fetches `https://{domain}/.well-known/agent-identity.json`
// and validates it. Redirects are rejected, the request is bounded by a
// timeout and a 1 MiB body cap, and a JSON content type is required (see
// package fetch). A nil client uses fetch.DefaultClient.
func FetchDiscoveryDocument(client *http.Client, rawDomain string) (*types.DiscoveryDocument, error) {
	domainName, err := domain.Normalize(rawDomain)
	if err != nil {
		return nil, err
	}
	url := fmt.Sprintf("https://%s/.well-known/agent-identity.json", domainName)
	body, found, err := fetch.JSONBounded(client, url, 0)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, fmt.Errorf("HTTP 404 fetching %s", url)
	}
	var doc types.DiscoveryDocument
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("invalid JSON from %s", url)
	}
	if err := ValidateDiscoveryDocument(&doc, domainName); err != nil {
		return nil, err
	}
	return &doc, nil
}
