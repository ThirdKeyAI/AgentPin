package pinning

import (
	"testing"

	"github.com/ThirdKeyAi/agentpin/go/pkg/types"
)

func makeJWK(kid, x string) *types.JWK {
	return &types.JWK{
		Kid: kid, Kty: "EC", Crv: "P-256",
		X: x, Y: "test-y", Use: "sig",
	}
}

func TestFirstUsePinsKey(t *testing.T) {
	store := NewKeyPinStore()
	j := makeJWK("k", "x1")
	if r := store.CheckAndPin("example.com", j); r != ResultFirstUse {
		t.Fatalf("first call should be FirstUse, got %v", r)
	}
	if r := store.CheckAndPin("example.com", j); r != ResultMatched {
		t.Fatalf("second call should be Matched, got %v", r)
	}
}

func TestKeyChangeDetected(t *testing.T) {
	store := NewKeyPinStore()
	store.CheckAndPin("example.com", makeJWK("k", "x1"))
	if r := store.CheckAndPin("example.com", makeJWK("k", "x2")); r != ResultChanged {
		t.Fatalf("changed key should be Changed, got %v", r)
	}
}

func TestAddKeyAllowsRotation(t *testing.T) {
	store := NewKeyPinStore()
	j1 := makeJWK("k1", "x1")
	j2 := makeJWK("k2", "x2")
	store.CheckAndPin("example.com", j1)
	store.AddKey("example.com", j2)
	if r := store.CheckAndPin("example.com", j2); r != ResultMatched {
		t.Fatalf("rotated key should match, got %v", r)
	}
}

func TestPinJSONRoundTrip(t *testing.T) {
	store := NewKeyPinStore()
	store.CheckAndPin("example.com", makeJWK("k", "x"))
	data, err := store.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	store2 := NewKeyPinStore()
	if err := store2.LoadFromJSON(data); err != nil {
		t.Fatal(err)
	}
	if pd := store2.GetDomain("example.com"); pd == nil || len(pd.PinnedKeys) != 1 {
		t.Fatalf("after roundtrip: %+v", pd)
	}
}

func TestCheckPinningError(t *testing.T) {
	store := NewKeyPinStore()
	store.CheckAndPin("example.com", makeJWK("k", "x1"))
	if _, err := CheckPinning(store, "example.com", makeJWK("k", "x2")); err == nil {
		t.Fatal("expected pin error")
	}
}

func TestDifferentDomainsIndependent(t *testing.T) {
	store := NewKeyPinStore()
	store.CheckAndPin("a.com", makeJWK("k", "xa"))
	store.CheckAndPin("b.com", makeJWK("k", "xb"))
	if r := store.CheckAndPin("a.com", makeJWK("k", "xb")); r != ResultChanged {
		t.Fatalf("cross-domain: got %v", r)
	}
}

// AP-3: pins are keyed on the normalized domain.
func TestPinKeyNormalized(t *testing.T) {
	s := NewKeyPinStore()
	j1 := &types.JWK{Kid: "k1", Kty: "EC", Crv: "P-256", X: "x1", Y: "y"}
	j2 := &types.JWK{Kid: "k2", Kty: "EC", Crv: "P-256", X: "x2", Y: "y"}
	if s.CheckAndPin("example.com", j1) != ResultFirstUse {
		t.Fatal("first use")
	}
	if s.CheckAndPin("EXAMPLE.COM", j1) != ResultMatched {
		t.Fatal("case variant must match the existing pin")
	}
	if s.CheckAndPin("Example.Com.", j2) != ResultChanged {
		t.Fatal("other key under a case variant must be detected")
	}
	if s.GetDomain("EXAMPLE.COM") == nil {
		t.Fatal("GetDomain must normalize")
	}
	json := `[{"domain":"EXAMPLE.COM","pinned_keys":[{"kid":"k","public_key_hash":"h1","first_seen":"t","last_seen":"t","trust_level":"tofu"}]},
	          {"domain":"example.com","pinned_keys":[{"kid":"k2","public_key_hash":"h2","first_seen":"t","last_seen":"t","trust_level":"tofu"}]}]`
	loaded := NewKeyPinStore()
	if err := loaded.LoadFromJSON([]byte(json)); err != nil {
		t.Fatal(err)
	}
	if pd := loaded.GetDomain("example.com"); pd == nil || len(pd.PinnedKeys) != 2 {
		t.Fatalf("mixed-case entries must merge on load: %+v", pd)
	}
}

func TestFirstUsePinsWholeKeySet(t *testing.T) {
	s := NewKeyPinStore()
	k1, k2 := makeJWK("k1", "x1"), makeJWK("k2", "x2")
	if r := s.CheckAndPinSet("example.com", k1, []types.JWK{*k1, *k2}); r != ResultFirstUse {
		t.Fatalf("got %v", r)
	}
	if n := len(s.GetDomain("example.com").PinnedKeys); n != 2 {
		t.Fatalf("pinned %d keys, want 2", n)
	}
	if r := s.CheckAndPin("example.com", k2); r != ResultMatched {
		t.Fatalf("second published key: got %v", r)
	}
}

func TestRotationContinuityPinsNewKey(t *testing.T) {
	s := NewKeyPinStore()
	old, newKey := makeJWK("old", "x-old"), makeJWK("new", "x-new")
	s.CheckAndPin("example.com", old)
	keys := []types.JWK{*old, *newKey}
	// Default: listing a pinned key next to a new one proves nothing about
	// an unsigned document, so the new key is a mismatch and is not pinned.
	if r := s.CheckAndPinSet("example.com", newKey, keys); r != ResultChanged {
		t.Fatalf("got %v, want changed by default", r)
	}
	if n := len(s.GetDomain("example.com").PinnedKeys); n != 1 {
		t.Fatalf("new key pinned without opt-in (%d keys)", n)
	}
	if _, err := CheckPinningSet(s, "example.com", newKey, keys); err == nil {
		t.Fatal("expected pin mismatch error by default")
	}
	// Opt-in restores rotation continuity.
	if r := s.CheckAndPinSetWithOptions("example.com", newKey, keys, SetOptions{AllowUnsignedRotation: true}); r != ResultRotated {
		t.Fatalf("got %v, want rotated", r)
	}
	if r := s.CheckAndPin("example.com", newKey); r != ResultMatched {
		t.Fatalf("rotated key not pinned: %v", r)
	}
}

func TestRotationWithoutContinuityIsMismatch(t *testing.T) {
	s := NewKeyPinStore()
	old, evil := makeJWK("old", "x-old"), makeJWK("evil", "x-evil")
	s.CheckAndPin("example.com", old)
	if r := s.CheckAndPinSet("example.com", evil, []types.JWK{*evil}); r != ResultChanged {
		t.Fatalf("got %v, want changed", r)
	}
	if n := len(s.GetDomain("example.com").PinnedKeys); n != 1 {
		t.Fatalf("attacker key was pinned (%d keys)", n)
	}
	if _, err := CheckPinningSet(s, "example.com", evil, []types.JWK{*evil}); err == nil {
		t.Fatal("expected pin mismatch error")
	}
}
