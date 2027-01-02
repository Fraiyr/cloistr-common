package relayread

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/nbd-wtf/go-nostr"
)

// connect opens a relay that answers each REQ with whatever answer writes. The
// connection drops when answer returns false.
func connect(t *testing.T, answer func(send func(...any), subID string) bool) *nostr.Relay {
	t.Helper()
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
			if json.Unmarshal(data, &msg) != nil || len(msg) < 2 {
				continue
			}
			_ = json.Unmarshal(msg[0], &typ)
			_ = json.Unmarshal(msg[1], &id)
			if typ == "REQ" && !answer(send, id) {
				return
			}
		}
	}))
	t.Cleanup(srv.Close)
	relay, err := nostr.RelayConnect(t.Context(), "ws"+strings.TrimPrefix(srv.URL, "http"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = relay.Close() })
	return relay
}

func signed(t *testing.T, content string) *nostr.Event {
	t.Helper()
	evt := &nostr.Event{Kind: 30000, Content: content, CreatedAt: nostr.Now(), Tags: nostr.Tags{{"d", "x"}}}
	if err := evt.Sign(nostr.GeneratePrivateKey()); err != nil {
		t.Fatal(err)
	}
	return evt
}

var filter = nostr.Filter{Kinds: []int{30000}}

func TestQuery_Answered(t *testing.T) {
	a, b := signed(t, "a"), signed(t, "b")
	tests := map[string][]*nostr.Event{"none": {}, "two events": {a, b}}
	for name, want := range tests {
		t.Run(name, func(t *testing.T) {
			relay := connect(t, func(send func(...any), id string) bool {
				for _, e := range want {
					send("EVENT", id, e)
				}
				send("EOSE", id)
				return true
			})
			got, err := Query(t.Context(), relay, filter)
			if err != nil {
				t.Fatalf("Query: %v", err)
			}
			if len(got) != len(want) {
				t.Fatalf("got %d events, want %d", len(got), len(want))
			}
		})
	}
}

func TestQuery_NotAnswered(t *testing.T) {
	evt := signed(t, "partial")
	tests := map[string]struct {
		answer func(send func(...any), id string) bool
		says   string
	}{
		"CLOSED instead of EOSE": {func(send func(...any), id string) bool {
			send("CLOSED", id, "error: database unavailable")
			return true
		}, "CLOSED: error"},
		"CLOSED since we must sign in": {func(send func(...any), id string) bool {
			send("CLOSED", id, "auth-required: alice must sign in")
			return true
		}, "CLOSED: auth-required"},
		"CLOSED with words of its own": {func(send func(...any), id string) bool {
			send("CLOSED", id, "alice: may not read this")
			return true
		}, "CLOSED: no known reason"},
		"CLOSED after some events": {func(send func(...any), id string) bool {
			send("EVENT", id, evt)
			send("CLOSED", id, "error: read failed")
			return true
		}, "CLOSED: error"},
		"the connection drops": {func(func(...any), string) bool { return false }, ""},
		"silence":              {func(func(...any), string) bool { return true }, "deadline"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			relay := connect(t, tt.answer)
			ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
			defer cancel()
			got, err := Query(ctx, relay, filter)
			if !errors.Is(err, ErrNoAnswer) {
				t.Fatalf("got %d events and error %v, want ErrNoAnswer", len(got), err)
			}
			if got != nil {
				t.Errorf("a failed read returned %d events", len(got))
			}
			if !strings.Contains(err.Error(), tt.says) {
				t.Errorf("error %q does not say %q", err, tt.says)
			}
			if strings.Contains(err.Error(), "alice") || strings.Contains(err.Error(), "database") {
				t.Errorf("error %q repeats the relay's own words", err)
			}
		})
	}
}

func TestQuery_NotConnected(t *testing.T) {
	if _, err := Query(t.Context(), nil, filter); !errors.Is(err, ErrNoAnswer) {
		t.Fatalf("got %v, want ErrNoAnswer", err)
	}
}
