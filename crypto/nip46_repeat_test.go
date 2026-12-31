package crypto

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/nbd-wtf/go-nostr"
)

// unheard makes the stub bunker handle each event ID once, as ours does, and
// passes each request to fate first: false means it was lost on the way.
type unheard struct {
	mu    sync.Mutex
	sent  []*nostr.Event
	acted int
}

func (u *unheard) install(b *stubBunker, fate func(attempt int) (heard bool, delay time.Duration)) {
	bunker := b.relay.onEvent
	seen := map[string]bool{}
	b.relay.mu.Lock()
	defer b.relay.mu.Unlock()
	b.relay.onEvent = func(evt *nostr.Event) []*nostr.Event {
		if evt.Kind != nostr.KindNostrConnect || evt.PubKey == b.userPK {
			return nil
		}
		u.mu.Lock()
		u.sent = append(u.sent, evt)
		heard, delay := fate(len(u.sent))
		first := heard && !seen[evt.ID]
		if first {
			seen[evt.ID] = true
			u.acted++
		}
		u.mu.Unlock()
		if !first {
			return nil
		}
		if delay > 0 {
			go func() {
				time.Sleep(delay)
				for _, reply := range bunker(evt) {
					b.relay.publish(context.Background(), reply)
				}
			}()
			return nil
		}
		return bunker(evt)
	}
}

func (u *unheard) counts() (sent, acted int) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return len(u.sent), u.acted
}

func signNote(t *testing.T, s *NIP46Signer, limit time.Duration) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	return s.SignEvent(ctx, &nostr.Event{Kind: 1, CreatedAt: nostr.Now(), Content: "hello"})
}

func TestNIP46RepeatsAnUnheardRequest(t *testing.T) {
	b := newStubBunker(t)
	s := connectStub(t, b)
	s.repeatAfter = 50 * time.Millisecond
	var u unheard
	u.install(b, func(attempt int) (bool, time.Duration) { return attempt > 1, 0 })

	if err := signNote(t, s, 5*time.Second); err != nil {
		t.Fatalf("SignEvent: %v", err)
	}
	if sent, acted := u.counts(); sent != 2 || acted != 1 {
		t.Fatalf("sent %d times, signed %d times; want 2 and 1", sent, acted)
	}
	if a, b := u.sent[0], u.sent[1]; a.ID != b.ID || a.Sig != b.Sig {
		t.Error("the repeat is not the same signed event")
	}
}

func TestNIP46LateAnswerSignsOnce(t *testing.T) {
	b := newStubBunker(t)
	s := connectStub(t, b)
	s.repeatAfter = 50 * time.Millisecond
	var u unheard
	u.install(b, func(int) (bool, time.Duration) { return true, 300 * time.Millisecond })

	if err := signNote(t, s, 5*time.Second); err != nil {
		t.Fatalf("SignEvent: %v", err)
	}
	if sent, acted := u.counts(); sent != 2 || acted != 1 {
		t.Fatalf("sent %d times, signed %d times; want 2 and 1", sent, acted)
	}
}

func TestNIP46RepeatsOnlyOnceAndNotAfterCancel(t *testing.T) {
	for name, tc := range map[string]struct {
		repeatAfter time.Duration
		want        int
	}{
		"never answered":             {30 * time.Millisecond, 2},
		"given up before the repeat": {400 * time.Millisecond, 1},
	} {
		t.Run(name, func(t *testing.T) {
			b := newStubBunker(t)
			s := connectStub(t, b)
			s.repeatAfter = tc.repeatAfter
			var u unheard
			u.install(b, func(int) (bool, time.Duration) { return false, 0 })
			if err := signNote(t, s, 200*time.Millisecond); err == nil {
				t.Fatal("SignEvent succeeded without an answer")
			}
			time.Sleep(400 * time.Millisecond)
			if sent, _ := u.counts(); sent != tc.want {
				t.Errorf("sent %d times, want %d", sent, tc.want)
			}
		})
	}
}

func TestNIP46NeverRepeatsConnect(t *testing.T) {
	b := newStubBunker(t)
	s := connectStub(t, b)
	s.repeatAfter = 30 * time.Millisecond
	var u unheard
	u.install(b, func(int) (bool, time.Duration) { return false, 0 })

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if _, err := s.rpc(ctx, "connect", s.target, "secret"); err == nil {
		t.Fatal("connect succeeded without an answer")
	}
	if sent, _ := u.counts(); sent != 1 {
		t.Errorf("sent %d times, want 1", sent)
	}
}

func TestNIP46NoRepeatAfterASleep(t *testing.T) {
	b := newStubBunker(t)
	s := connectStub(t, b)
	s.repeatAfter = 30 * time.Millisecond
	s.now = func() nostr.Timestamp { return nostr.Now() + 3600 } // the timers stood still meanwhile
	var u unheard
	u.install(b, func(int) (bool, time.Duration) { return false, 0 })

	if err := signNote(t, s, 300*time.Millisecond); err == nil {
		t.Fatal("SignEvent succeeded without an answer")
	}
	if sent, _ := u.counts(); sent != 1 {
		t.Errorf("sent %d times, want 1", sent)
	}
}
