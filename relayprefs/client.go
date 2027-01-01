package relayprefs

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"strings"
)

// ErrReadFailed means the preferences could not be read. It is never the same as
// "this user has none", which returns the defaults.
var ErrReadFailed = errors.New("relay preferences could not be read")

// ErrInvalidPubkey: not a public key of 64 hex characters (an npub, say).
// Nobody was asked.
var ErrInvalidPubkey = errors.New("relayprefs: not a public key of 64 hex characters")

// Client provides relay preference discovery for Cloistr services.
type Client struct {
	config Config
	cache  *cache
}

// NewClient creates a new relay preferences client with the given configuration.
func NewClient(cfg Config) *Client {
	if cfg.CacheTTL == 0 {
		cfg.CacheTTL = DefaultCacheTTL
	}

	return &Client{
		config: cfg,
		cache:  newCache(cfg.CacheTTL),
	}
}

// NewClientFromEnv creates a new client configured from environment variables.
// See ConfigFromEnv for the list of supported environment variables. It returns
// an error naming the variable when a required one is missing.
func NewClientFromEnv() (*Client, error) {
	cfg, err := ConfigFromEnv()
	if err != nil {
		return nil, err
	}
	return NewClient(cfg), nil
}

// GetRelayPrefs retrieves relay preferences for a pubkey.
//
// The query chain is:
//  1. Local cache
//  2. DISCOVERY_INTERNAL (if configured)
//  3. RELAY_LIST (if configured) - direct relay query for kind:30078
//  4. DISCOVERY_EXTERNAL (if configured)
//  5. CloistrDiscovery (if UseCloistrFallback=true)
//  6. CloistrRelay (if UseCloistrFallback=true)
//
// If no cloistr-relays event is found, falls back to NIP-65, then config defaults.
//
// Defaults mean "this user has no preferences", so they are returned only when
// a source said so. If none could, the error wraps ErrReadFailed and nothing is
// cached: the caller may use its own relays for now, and the next call asks again.
func (c *Client) GetRelayPrefs(ctx context.Context, pubkey string) (*RelayPrefs, error) {
	pubkey, err := hexPubkey(pubkey)
	if err != nil {
		return nil, err
	}

	// 1. Check cache first
	if prefs, ok := c.cache.Get(pubkey); ok {
		return prefs, nil
	}

	// Try the query chain for cloistr-relays
	prefs, cloistrErr := c.queryChain(ctx, pubkey, true)
	if prefs != nil {
		c.cache.Set(pubkey, prefs)
		return prefs, nil
	}

	// No cloistr-relays found - try NIP-65 fallback
	prefs, err = c.queryChain(ctx, pubkey, false)
	if prefs != nil {
		// Not cached if the first read failed: cloistr-relays would win over
		// this, and may exist.
		if cloistrErr == nil {
			c.cache.Set(pubkey, prefs)
		}
		return prefs, nil
	}
	if err := errors.Join(cloistrErr, err); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrReadFailed, err)
	}

	// Still nothing - use configured defaults or Cloistr relay
	prefs = c.defaultPrefs(pubkey)
	c.cache.Set(pubkey, prefs)
	return prefs, nil
}

// queryChain tries each source in order until preferences are found.
// If cloistrRelays is true, queries for kind:30078 d=cloistr-relays.
// If false, queries for kind:10002 (NIP-65).
//
// Nil preferences with a nil error mean there are none. That takes a relay's own
// answer; a discovery service only indexes relays, so its "none" counts only
// when no relay failed. Otherwise the error says what failed.
func (c *Client) queryChain(ctx context.Context, pubkey string, cloistrRelays bool) (*RelayPrefs, error) {
	var failures []error
	relayAnswered := false

	discovery := func(name, url string) *RelayPrefs {
		if url == "" {
			return nil
		}
		prefs, err := queryDiscovery(ctx, url, pubkey)
		if err != nil {
			log.Printf("relayprefs: %s discovery error: %v", name, err)
			failures = append(failures, fmt.Errorf("%s discovery: %w", name, err))
		}
		return prefs
	}
	relay := func(url string) *RelayPrefs {
		if url == "" {
			return nil
		}
		query := queryRelayForNIP65
		if cloistrRelays {
			query = queryRelayForCloistrPrefs
		}
		prefs, err := query(ctx, url, pubkey)
		if err != nil {
			log.Printf("relayprefs: relay query error (%s): %v", url, err)
			failures = append(failures, fmt.Errorf("relay %s: %w", url, err))
			return nil
		}
		relayAnswered = true
		return prefs
	}

	// 2. Internal discovery
	if prefs := discovery("internal", c.config.InternalDiscovery); prefs != nil {
		return prefs, nil
	}

	// 3. Direct relay queries
	for _, relayURL := range c.config.QueryRelays {
		if prefs := relay(relayURL); prefs != nil {
			return prefs, nil
		}
	}

	// 4. External discovery
	if prefs := discovery("external", c.config.ExternalDiscovery); prefs != nil {
		return prefs, nil
	}

	// 5 & 6. Cloistr fallback: discovery first (faster), then the relay.
	// An empty URL is skipped, so a Config built in code without the Cloistr
	// URLs never reaches a hardcoded host.
	if c.config.UseCloistrFallback {
		if prefs := discovery("cloistr", c.config.CloistrDiscovery); prefs != nil {
			return prefs, nil
		}
		if prefs := relay(c.config.CloistrRelay); prefs != nil {
			return prefs, nil
		}
	}

	if relayAnswered {
		return nil, nil
	}
	return nil, errors.Join(failures...)
}

// defaultPrefs returns default relay preferences when nothing is found.
func (c *Client) defaultPrefs(pubkey string) *RelayPrefs {
	prefs := &RelayPrefs{
		Pubkey: pubkey,
		Source: "default",
	}

	// Use configured query relays if available
	if len(c.config.QueryRelays) > 0 {
		prefs.Source = "config"
		for _, url := range c.config.QueryRelays {
			prefs.Relays = append(prefs.Relays, RelayConfig{
				URL:   url,
				Read:  true,
				Write: true,
			})
		}
		return prefs
	}

	// Otherwise use Cloistr relay if fallback enabled
	if c.config.UseCloistrFallback && c.config.CloistrRelay != "" {
		prefs.Relays = []RelayConfig{
			{URL: c.config.CloistrRelay, Read: true, Write: true},
		}
		return prefs
	}

	// No relays available at all - this is a configuration error
	// but we return empty prefs rather than failing
	return prefs
}

// hexPubkey is pubkey in lower case, or ErrInvalidPubkey. It becomes part of an
// address and of a relay's filter, and may come from a stranger.
func hexPubkey(pubkey string) (string, error) {
	if b, err := hex.DecodeString(pubkey); err != nil || len(b) != 32 {
		return "", ErrInvalidPubkey
	}
	return strings.ToLower(pubkey), nil
}

// InvalidateCache removes cached preferences for a pubkey.
// Call this when a user updates their relay preferences.
func (c *Client) InvalidateCache(pubkey string) {
	c.cache.Invalidate(strings.ToLower(pubkey))
}

// InvalidateAllCache clears the entire cache.
func (c *Client) InvalidateAllCache() {
	c.cache.InvalidateAll()
}

// Config returns the client's configuration (read-only copy).
func (c *Client) Config() Config {
	return c.config
}

// Validate checks that the client can actually query for preferences.
// Returns an error if the Cloistr fallback is enabled without its URLs, or if no
// query sources are configured and Cloistr fallback is disabled.
func (c *Client) Validate() error {
	if err := c.config.Validate(); err != nil {
		return err
	}
	if !c.config.HasQuerySources() && !c.config.UseCloistrFallback {
		return fmt.Errorf("no relay preference sources configured and Cloistr fallback disabled")
	}
	return nil
}
