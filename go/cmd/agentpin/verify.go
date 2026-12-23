package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/ThirdKeyAi/agentpin/go/pkg/pinning"
	"github.com/ThirdKeyAi/agentpin/go/pkg/resolver"
	"github.com/ThirdKeyAi/agentpin/go/pkg/types"
	"github.com/ThirdKeyAi/agentpin/go/pkg/verification"
)

func runVerify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	credentialArg := fs.String("credential", "", "JWT credential string (literal; use --credential-file to read from a file)")
	credentialFile := fs.String("credential-file", "", "Path to a file containing the JWT credential")
	discoveryPath := fs.String("discovery", "", "Path to discovery document JSON file (offline)")
	revocationPath := fs.String("revocation", "", "Path to revocation document JSON file (offline)")
	pinStorePath := fs.String("pin-store", "", "Path to pin store JSON file")
	audience := fs.String("audience", "", "Verifier's audience domain")
	offline := fs.Bool("offline", false, "Use offline-only verification")
	trustBundlePath := fs.String("trust-bundle", "", "Trust bundle JSON file for resolver mode")
	discoveryDir := fs.String("discovery-dir", "", "Directory of {domain}.json discovery files for resolver mode")
	allowUnsignedRotation := fs.Bool("allow-unsigned-rotation", false,
		"Pin a new key when the discovery document also lists an already-pinned key (the document is unsigned; off by default)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	// --credential is always literal and --credential-file always a path:
	// the old "path if a file by that name exists" rule made the meaning of
	// an argument depend on the filesystem (AP-23).
	if (*credentialArg == "") == (*credentialFile == "") {
		return fmt.Errorf("exactly one of --credential or --credential-file is required")
	}
	cred := *credentialArg
	if *credentialFile != "" {
		data, err := os.ReadFile(*credentialFile)
		if err != nil {
			return err
		}
		cred = strings.TrimSpace(string(data))
	}

	pinStore, err := loadPinStore(*pinStorePath)
	if err != nil {
		return err
	}
	cfg := verification.DefaultVerifierConfig()
	cfg.AllowUnsignedRotation = *allowUnsignedRotation

	var result verification.Result
	if *trustBundlePath != "" || *discoveryDir != "" {
		r, err := buildResolver(*trustBundlePath, *discoveryDir)
		if err != nil {
			return err
		}
		result = verification.VerifyCredentialWithResolver(cred, r, pinStore, *audience, cfg)
	} else if *offline || *discoveryPath != "" {
		if *discoveryPath == "" {
			return fmt.Errorf("--discovery is required for offline verification")
		}
		dData, err := os.ReadFile(*discoveryPath)
		if err != nil {
			return err
		}
		var disc types.DiscoveryDocument
		if err := json.Unmarshal(dData, &disc); err != nil {
			return err
		}
		var rev *types.RevocationDocument
		if *revocationPath != "" {
			rData, err := os.ReadFile(*revocationPath)
			if err != nil {
				return err
			}
			var r types.RevocationDocument
			if err := json.Unmarshal(rData, &r); err != nil {
				return err
			}
			rev = &r
		}
		result = verification.VerifyCredentialOffline(cred, &disc, rev, pinStore, *audience, cfg)
	} else {
		// Online verification via WellKnownResolver.
		r := resolver.NewWellKnownResolver()
		result = verification.VerifyCredentialWithResolver(cred, r, pinStore, *audience, cfg)
	}

	out, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(out))

	// Persist the pin store atomically (temp file + rename) with restrictive
	// permissions; a write failure is reported, not ignored (AP-16).
	if *pinStorePath != "" {
		data, err := pinStore.MarshalJSON()
		if err != nil {
			return fmt.Errorf("serialize pin store: %w", err)
		}
		if err := writeAtomic(*pinStorePath, data, 0o600); err != nil {
			return fmt.Errorf("persist pin store: %w", err)
		}
	}

	if !result.Valid {
		os.Exit(1)
	}
	return nil
}

// loadPinStore reads the pin store at path. Only a missing file (or no
// path) yields an empty store: any other read or parse error aborts, since
// carrying on with an empty store would re-pin every domain on first use
// and then overwrite the existing pins.
func loadPinStore(path string) (*pinning.KeyPinStore, error) {
	store := pinning.NewKeyPinStore()
	if path == "" {
		return store, nil
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return store, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read pin store: %w", err)
	}
	if err := store.LoadFromJSON(data); err != nil {
		return nil, fmt.Errorf("load pin store: %w", err)
	}
	return store, nil
}

func buildResolver(trustBundlePath, discoveryDir string) (resolver.DiscoveryResolver, error) {
	resolvers := []resolver.DiscoveryResolver{}
	if trustBundlePath != "" {
		data, err := os.ReadFile(trustBundlePath)
		if err != nil {
			return nil, err
		}
		r, err := resolver.TrustBundleResolverFromJSON(data)
		if err != nil {
			return nil, err
		}
		resolvers = append(resolvers, r)
	}
	if discoveryDir != "" {
		resolvers = append(resolvers, resolver.NewLocalFileResolver(discoveryDir, ""))
	}
	if len(resolvers) == 0 {
		return nil, fmt.Errorf("at least --trust-bundle or --discovery-dir must be provided")
	}
	if len(resolvers) == 1 {
		return resolvers[0], nil
	}
	return resolver.NewChainResolver(resolvers), nil
}

// writeAtomic writes contents to path via a sibling temp file and rename.
func writeAtomic(path string, contents []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpName) }
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if _, err := tmp.Write(contents); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		cleanup()
		return err
	}
	return nil
}
