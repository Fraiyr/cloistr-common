package relayprefs

import (
	"bytes"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
)

// The key becomes part of the address asked, and may come from a stranger.
func TestGetRelayPrefs_RefusesWhatIsNoPubkey(t *testing.T) {
	var asked atomic.Int32
	var path atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		path.Store(r.URL.Path)
		_, _ = w.Write([]byte(`{"relays":[{"url":"wss://mine.test","read":true,"write":true}],"source":"cloistr-relays"}`))
	}))
	defer srv.Close()
	c := NewClient(Config{InternalDiscovery: srv.URL})

	key := strings.Repeat("ab", 32)
	for _, bad := range []string{"", "../../admin", key + "/../x", key + "?a=b", key[:63], key + "ab", "npub1" + strings.Repeat("q", 58), strings.Repeat("zz", 32)} {
		if prefs, err := c.GetRelayPrefs(t.Context(), bad); prefs != nil || !errors.Is(err, ErrInvalidPubkey) {
			t.Errorf("%q: %v, %v", bad, prefs, err)
		}
	}
	if n := asked.Load(); n != 0 {
		t.Fatalf("the discovery service was asked %d times", n)
	}

	if _, err := c.GetRelayPrefs(t.Context(), strings.ToUpper(key)); err != nil || path.Load() != "/api/v1/relay-prefs/"+key {
		t.Errorf("in capitals: %v, asked for %v", err, path.Load())
	}
	c.InvalidateCache(strings.ToUpper(key))
	if _, err := c.GetRelayPrefs(t.Context(), key); err != nil || asked.Load() != 2 {
		t.Errorf("after InvalidateCache: %v, asked %d times, want 2", err, asked.Load())
	}
}

// Neither the line written nor the error returned, which services log too, holds
// the whole key.
func TestGetRelayPrefs_ErrorsDoNotNameTheKey(t *testing.T) {
	key := strings.Repeat("ab", 32)
	gone := httptest.NewServer(http.NotFoundHandler())
	gone.Close()
	refused := errors.New("")
	for name, base := range map[string]string{"gone": gone.URL, "no address": "http://bad host", "no scheme": "::"} {
		var buf bytes.Buffer
		old := log.Writer()
		log.SetOutput(&buf)
		_, err := NewClient(Config{InternalDiscovery: base, QueryRelays: []string{"ws" + strings.TrimPrefix(gone.URL, "http")}}).GetRelayPrefs(t.Context(), key)
		log.SetOutput(old)
		if !errors.Is(err, ErrReadFailed) {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if got := buf.String() + err.Error(); strings.Contains(got, key[:16]) || !strings.Contains(got, "internal discovery") {
			t.Errorf("%s: %s", name, got)
		}
		if name == "gone" {
			refused = err
		}
	}
	if !errors.Is(refused, syscall.ECONNREFUSED) {
		t.Errorf("the cause is lost: %v", refused)
	}
}
