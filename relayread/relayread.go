// Package relayread reads stored events from a relay and never mistakes a
// failed read for an empty one.
//
// go-nostr's Relay.QuerySync returns an empty list and no error when the relay
// refuses or fails the query (CLOSED), when the connection drops, and when time
// runs out. Code that reads a replaceable event, sees "none", and publishes a
// new one then overwrites the user's real data. Use Query instead.
package relayread

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/nbd-wtf/go-nostr"
)

// DefaultTimeout applies when the context has no deadline.
const DefaultTimeout = 7 * time.Second

// ErrNoAnswer means the relay did not finish answering: it sent CLOSED, the
// connection dropped, or time ran out. It is never the same as "no events".
var ErrNoAnswer = errors.New("relay did not answer")

// Quiet is an option for nostr.RelayConnect, and with nostr.WithRelayOptions for
// a pool: without it go-nostr logs every NOTICE a relay sends, word for word,
// and a stranger's words can name a person.
var Quiet = nostr.WithNoticeHandler(func(string) {})

// Query returns the stored events matching filter. An empty result with a nil
// error means the relay said it has none (EOSE). Every other ending is an error
// wrapping ErrNoAnswer, and events already received are dropped with it: a
// partial list must not pass for the whole one.
func Query(ctx context.Context, relay *nostr.Relay, filter nostr.Filter) ([]*nostr.Event, error) {
	if relay == nil {
		return nil, fmt.Errorf("%w: not connected", ErrNoAnswer)
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, DefaultTimeout)
		defer cancel()
	}

	sub, err := relay.Subscribe(ctx, nostr.Filters{filter})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNoAnswer, err)
	}
	defer sub.Unsub()

	events := []*nostr.Event{}
	for {
		select {
		case evt, ok := <-sub.Events:
			if !ok {
				return nil, ended(ctx, sub)
			}
			events = append(events, evt)
		case <-sub.EndOfStoredEvents:
			// go-nostr sends this only after every stored event was received.
			return events, nil
		case reason := <-sub.ClosedReason:
			return nil, fmt.Errorf("%w: CLOSED: %s", ErrNoAnswer, kind(reason))
		case <-ctx.Done():
			return nil, fmt.Errorf("%w: %w", ErrNoAnswer, ctx.Err())
		}
	}
}

// kind is the word before the colon of a relay's reason, one of those NIP-01 and
// NIP-42 know. What follows is a stranger's sentence, which ends up in our log
// lines and can name a person.
func kind(reason string) string {
	word, _, colon := strings.Cut(reason, ":")
	if colon {
		switch word {
		case "duplicate", "pow", "blocked", "rate-limited", "invalid", "restricted", "mute", "error",
			"auth-required", "unsupported":
			return word
		}
	}
	return "no known reason"
}

// ended says why a subscription stopped before EOSE.
func ended(ctx context.Context, sub *nostr.Subscription) error {
	select {
	case reason := <-sub.ClosedReason:
		return fmt.Errorf("%w: CLOSED: %s", ErrNoAnswer, kind(reason))
	default:
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w: %w", ErrNoAnswer, err)
	}
	return fmt.Errorf("%w: connection lost before the end of stored events", ErrNoAnswer)
}
