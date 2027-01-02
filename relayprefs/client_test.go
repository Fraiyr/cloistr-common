package relayprefs

import (
	"bytes"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/coder/websocket"
	"github.com/nbd-wtf/go-nostr"

	"git.aegis-hq.xyz/coldforge/cloistr-common/relayread"
)

const testKey = "0000000000000000000000000000000000000000000000000000000000000001"

// fakeRelay answers every REQ by its first kind: an event, "EOSE", or a CLOSED
// reason. Answers can be changed while it runs.
type fakeRelay struct {
	url     string
	answers atomic.Pointer[map[int]any]
}

func newFakeRelay(t *testing.T, answers map[int]any) *fakeRelay {
	t.Helper()
	f := &fakeRelay{}
	f.answers.Store(&answers)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = ws.CloseNow() }()
		send := func(msg ...any) {
			b, _ := json.Marshal(msg)
			_ = ws.Write(r.Context(), websocket.MessageText, b)
		}
		for {
			_, data, err := ws.Read(r.Context())
			if err != nil {
				return
			}
			var msg []json.RawMessage
			var typ, id string
			if json.Unmarshal(data, &msg) != nil || len(msg) < 3 {
				continue
			}
			_ = json.Unmarshal(msg[0], &typ)
			_ = json.Unmarshal(msg[1], &id)
			var filter struct{ Kinds []int }
			_ = json.Unmarshal(msg[2], &filter)
			if typ != "REQ" || len(filter.Kinds) == 0 {
				continue
			}
			send("NOTICE", "alice is not welcome")
			switch a := (*f.answers.Load())[filter.Kinds[0]].(type) {
			case *nostr.Event:
				send("EVENT", id, a)
				send("EOSE", id)
			case string:
				send("CLOSED", id, a)
			default:
				send("EOSE", id)
			}
		}
	}))
	t.Cleanup(srv.Close)
	f.url = "ws" + strings.TrimPrefix(srv.URL, "http")
	return f
}

func prefsEvent(t *testing.T, kind int, relay string) *nostr.Event {
	t.Helper()
	evt := &nostr.Event{Kind: kind, CreatedAt: nostr.Now(), Tags: nostr.Tags{{"r", relay}}}
	if kind == KindAppData {
		evt.Tags = append(evt.Tags, nostr.Tag{"d", DTagCloistrRelays})
	}
	if err := evt.Sign(testKey); err != nil {
		t.Fatal(err)
	}
	return evt
}

func testPubkey(t *testing.T) string {
	t.Helper()
	pk, err := nostr.GetPublicKey(testKey)
	if err != nil {
		t.Fatal(err)
	}
	return pk
}

const failed = "error: alice has no database"

func TestTheRelaysOwnWordsAreNotLogged(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	relay := newFakeRelay(t, map[int]any{KindAppData: failed, KindRelayList: failed})
	_, err := NewClient(Config{QueryRelays: []string{relay.url}}).GetRelayPrefs(t.Context(), testPubkey(t))
	log.SetOutput(os.Stderr)
	if got := buf.String(); strings.Contains(got, "alice") || !strings.Contains(got, "CLOSED: error") {
		t.Errorf("logged: %s", got)
	}
	if err == nil || strings.Contains(err.Error(), "alice") {
		t.Errorf("error: %v", err)
	}
}

func TestGetRelayPrefs_FailedReadIsAnErrorAndNotCached(t *testing.T) {
	relay := newFakeRelay(t, map[int]any{KindAppData: failed, KindRelayList: failed})
	c := NewClient(Config{QueryRelays: []string{relay.url}})
	pk := testPubkey(t)

	prefs, err := c.GetRelayPrefs(t.Context(), pk)
	if !errors.Is(err, ErrReadFailed) || !errors.Is(err, relayread.ErrNoAnswer) {
		t.Fatalf("got %+v, %v; want ErrReadFailed wrapping ErrNoAnswer", prefs, err)
	}

	// The relay recovers: the very next call sees the user's own list.
	relay.answers.Store(&map[int]any{KindAppData: prefsEvent(t, KindAppData, "wss://mine.test")})
	prefs, err = c.GetRelayPrefs(t.Context(), pk)
	if err != nil {
		t.Fatal(err)
	}
	if got := prefs.AllRelays(); len(got) != 1 || got[0] != "wss://mine.test" {
		t.Fatalf("relays = %v, want the user's own", got)
	}
}

func TestGetRelayPrefs_AnsweredNoneIsTheDefault(t *testing.T) {
	relay := newFakeRelay(t, nil)
	broken := newFakeRelay(t, map[int]any{KindAppData: failed, KindRelayList: failed})
	// One relay answering is enough, as for any read.
	c := NewClient(Config{QueryRelays: []string{broken.url, relay.url}})
	prefs, err := c.GetRelayPrefs(t.Context(), testPubkey(t))
	if err != nil {
		t.Fatal(err)
	}
	if prefs.Source != "config" {
		t.Fatalf("source = %q, want the configured defaults", prefs.Source)
	}
}

func TestGetRelayPrefs_NIP65AfterAFailedReadIsUsedButNotCached(t *testing.T) {
	relay := newFakeRelay(t, map[int]any{KindAppData: failed, KindRelayList: prefsEvent(t, KindRelayList, "wss://nip65.test")})
	c := NewClient(Config{QueryRelays: []string{relay.url}})
	pk := testPubkey(t)
	if prefs, err := c.GetRelayPrefs(t.Context(), pk); err != nil || prefs.AllRelays()[0] != "wss://nip65.test" {
		t.Fatalf("got %+v, %v; want the NIP-65 list", prefs, err)
	}
	relay.answers.Store(&map[int]any{KindAppData: prefsEvent(t, KindAppData, "wss://mine.test")})
	if prefs, err := c.GetRelayPrefs(t.Context(), pk); err != nil || prefs.AllRelays()[0] != "wss://mine.test" {
		t.Fatalf("got %+v, %v; want cloistr-relays once it can be read", prefs, err)
	}
}

func TestGetRelayPrefs_DiscoveryNoneDoesNotHideAFailedRelay(t *testing.T) {
	discovery := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(discovery.Close)
	relay := newFakeRelay(t, map[int]any{KindAppData: failed, KindRelayList: failed})
	c := NewClient(Config{UseCloistrFallback: true, CloistrDiscovery: discovery.URL, CloistrRelay: relay.url})
	if prefs, err := c.GetRelayPrefs(t.Context(), testPubkey(t)); !errors.Is(err, ErrReadFailed) {
		t.Fatalf("got %+v, %v; want ErrReadFailed", prefs, err)
	}

	// Discovery on its own may answer "none".
	c = NewClient(Config{ExternalDiscovery: discovery.URL})
	if _, err := c.GetRelayPrefs(t.Context(), testPubkey(t)); err != nil {
		t.Fatal(err)
	}
}
