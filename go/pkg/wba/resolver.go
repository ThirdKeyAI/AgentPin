package wba

import (
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ThirdKeyAi/agentpin/go/internal/weburl"
	"github.com/ThirdKeyAi/agentpin/go/pkg/fetch"
	"github.com/ThirdKeyAi/agentpin/go/pkg/httpsig"
)

// DirectoryFetchOptions configures directory fetching. The
// Signature-Agent URL comes from the client, so every fetch is hardened
// against SSRF (draft §6.7): https only, no redirects, non-public
// addresses refused, bounded time, bytes and key count.
//
// The zero value is the hardened default: every limit that is left zero
// takes the value documented on its field, and the two switches that
// weaken the SSRF guard must be set explicitly.
type DirectoryFetchOptions struct {
	// Timeout bounds one fetch (default 10 s).
	Timeout time.Duration
	// MaxBytes caps the response body (default 64 KiB).
	MaxBytes int64
	// AllowNonPublic permits hosts that are or resolve to non-public
	// addresses. Default false. Only set for tests against local servers.
	AllowNonPublic bool
	// AllowInsecureHTTP permits non-https URLs. Default false. Only set
	// for tests.
	AllowInsecureHTTP bool
	// RequireProof keeps only keys with a valid directory response
	// signature (Appendix B.1). Default false: a directory the verifier
	// resolved itself is usable without proof.
	RequireProof bool
	// DefaultTTL is the cache lifetime when the response has no usable
	// max-age (default 1 h); MinTTL and MaxTTL bound max-age (defaults
	// 1 min and 24 h).
	DefaultTTL, MinTTL, MaxTTL time.Duration
	// MaxEntries caps the number of directories a CachingDirectoryResolver
	// keeps (default 256). When full, the entry whose freshness expires
	// soonest is evicted.
	MaxEntries int
	// MinRefetchInterval is the shortest time between two fetches of a
	// directory that is cached and fresh (default 30 s). A keyid the
	// cached copy lacks is reported not-found inside that interval instead
	// of triggering another fetch, so requests naming unknown keyids
	// cannot drive unbounded outbound traffic.
	MinRefetchInterval time.Duration
}

// DefaultDirectoryFetchOptions returns the hardened defaults, which are
// also what the zero value means.
func DefaultDirectoryFetchOptions() DirectoryFetchOptions {
	return DirectoryFetchOptions{}.withDefaults()
}

func (o DirectoryFetchOptions) withDefaults() DirectoryFetchOptions {
	if o.Timeout == 0 {
		o.Timeout = fetch.DefaultTimeout
	}
	if o.MaxBytes <= 0 {
		o.MaxBytes = 64 * 1024
	}
	if o.DefaultTTL == 0 {
		o.DefaultTTL = time.Hour
	}
	if o.MinTTL == 0 {
		o.MinTTL = time.Minute
	}
	if o.MaxTTL == 0 {
		o.MaxTTL = 24 * time.Hour
	}
	if o.MaxEntries <= 0 {
		o.MaxEntries = 256
	}
	if o.MinRefetchInterval == 0 {
		o.MinRefetchInterval = 30 * time.Second
	}
	return o
}

func maxAge(headers []httpsig.Header) (int64, bool) {
	cc, ok := httpsig.CombinedField(headers, "cache-control")
	if !ok {
		return 0, false
	}
	for _, d := range strings.Split(cc, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(d), "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(k), "max-age") {
			continue
		}
		n, err := strconv.ParseUint(strings.TrimPrefix(strings.TrimSpace(v), "+"), 10, 64)
		if err == nil {
			if n > 1<<62 {
				n = 1 << 62
			}
			return int64(n), true
		}
	}
	return 0, false
}

// FetchDirectory fetches and parses the key directory at rawURL. It
// returns the directory and how long it may be cached.
func FetchDirectory(rawURL string, opts DirectoryFetchOptions) (*Directory, time.Duration, error) {
	opts = opts.withDefaults()
	u, err := weburl.Parse(rawURL)
	if err != nil {
		return nil, 0, wbaErr("invalid directory URL")
	}
	if !opts.AllowInsecureHTTP && u.Scheme != "https" {
		return nil, 0, wbaErr("directory %s is not https", rawURL)
	}
	resp, err := fetch.Bounded(rawURL, fetch.BoundedOptions{
		Timeout:        opts.Timeout,
		MaxBytes:       opts.MaxBytes,
		AllowNonPublic: opts.AllowNonPublic,
		Accept:         DirectoryMediaType + ", application/jwk-set+json, application/json",
	})
	if err != nil {
		return nil, 0, err
	}
	if resp.Status != 200 {
		return nil, 0, wbaErr("HTTP %d fetching %s", resp.Status, rawURL)
	}
	headers := make([]httpsig.Header, len(resp.Headers))
	for i, h := range resp.Headers {
		headers[i] = httpsig.Header{Name: h[0], Value: h[1]}
	}
	var dir *Directory
	if opts.RequireProof {
		dir, err = VerifyDirectoryResponse(resp.Body, headers, u.Authority(), time.Now().Unix(), 60)
	} else {
		dir, err = ParseDirectory(resp.Body)
	}
	if err != nil {
		return nil, 0, err
	}
	ttl := opts.DefaultTTL
	if secs, ok := maxAge(headers); ok {
		ttl = time.Duration(min(secs, int64(opts.MaxTTL/time.Second)+1)) * time.Second
	}
	ttl = max(opts.MinTTL, min(ttl, opts.MaxTTL))
	return dir, ttl, nil
}

type cachedDirectory struct {
	dir        *Directory
	freshUntil time.Time
	// lastFetch is when a fetch of this directory was last attempted.
	lastFetch time.Time
}

// CachingDirectoryResolver is a KeyLookup that fetches directories on
// demand and caches them per URL. A resolved directory replaces the cached
// copy; a failed fetch never evicts it, so a directory outage does not
// revoke an agent's keys (§6.10). The cache holds at most
// DirectoryFetchOptions.MaxEntries directories and a fresh directory is
// refetched at most once per MinRefetchInterval. Safe for concurrent use.
type CachingDirectoryResolver struct {
	opts  DirectoryFetchOptions
	mu    sync.Mutex
	cache map[string]cachedDirectory
}

// NewCachingDirectoryResolver returns a resolver using opts.
func NewCachingDirectoryResolver(opts DirectoryFetchOptions) *CachingDirectoryResolver {
	return &CachingDirectoryResolver{opts: opts.withDefaults(), cache: map[string]cachedDirectory{}}
}

func (r *CachingDirectoryResolver) cached(u string) (cachedDirectory, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	c, ok := r.cache[u]
	return c, ok
}

// store records dir for u, evicting the entry that goes stale soonest when
// the cache is full.
func (r *CachingDirectoryResolver) store(u string, c cachedDirectory) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.cache[u]; !ok {
		for len(r.cache) >= r.opts.MaxEntries {
			var victim string
			var soonest time.Time
			for k, v := range r.cache {
				if victim == "" || v.freshUntil.Before(soonest) {
					victim, soonest = k, v.freshUntil
				}
			}
			delete(r.cache, victim)
		}
	}
	r.cache[u] = c
}

// Lookup implements KeyLookup.
func (r *CachingDirectoryResolver) Lookup(signatureAgent, keyid string) (PublicKey, bool, error) {
	// Verified requests always pass a normalized https URL; plain URLs are
	// only reachable with AllowInsecureHTTP set (tests).
	u := signatureAgent
	if !r.opts.AllowInsecureHTTP {
		n, err := NormalizeSignatureAgent(signatureAgent)
		if err != nil {
			return PublicKey{}, false, err
		}
		u = n
	}
	start := time.Now()
	now := start.Unix()
	prev, havePrev := r.cached(u)
	if havePrev && prev.freshUntil.After(start) {
		if k, ok := FindKey(prev.dir, keyid, now, 60); ok {
			return k, true, nil
		}
		// The keyid is chosen by the client. A fresh directory that lacks
		// it is refetched (the key may be new), but not more often than
		// MinRefetchInterval.
		if start.Sub(prev.lastFetch) < r.opts.MinRefetchInterval {
			return PublicKey{}, false, nil
		}
	}
	dir, ttl, err := FetchDirectory(u, r.opts)
	if err != nil {
		// A failed fetch is not evidence: fall back to the last resolved
		// copy (§6.10).
		if havePrev {
			prev.lastFetch = start
			r.store(u, prev)
			k, ok := FindKey(prev.dir, keyid, now, 60)
			return k, ok, nil
		}
		return PublicKey{}, false, err
	}
	r.store(u, cachedDirectory{dir: dir, freshUntil: time.Now().Add(ttl), lastFetch: start})
	k, ok := FindKey(dir, keyid, now, 60)
	return k, ok, nil
}
