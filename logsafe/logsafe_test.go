package logsafe

import (
	"bytes"
	"errors"
	"log/slog"
	"strings"
	"testing"
)

func line(t *testing.T, level slog.Level, log func(*slog.Logger)) string {
	t.Helper()
	var buf bytes.Buffer
	log(slog.New(New(&buf, level)))
	return buf.String()
}

var key = strings.Repeat("ab12", 16)

func TestText(t *testing.T) {
	for in, want := range map[string]string{
		"owner " + key:                        "owner ab12ab12...",
		"no such user alice@cloistr.xyz here": "no such user <address> here",
		`Get "https://pay.example/cb?amount=5&comment=for+anna": EOF`:   `Get "https://pay.example/...": EOF`,
		"https://u:pw@pay.example":                                      "https://pay.example",
		"bunker://" + key + "?secret=s3":                                "bunker://...",
		"postgres://cloistr:hunter2@db/x":                               "postgres://...",
		"host=db password=hunter2 dbname=x":                             "host=db password=<secret> dbname=x",
		"Authorization: Bearer abcdefghijklmnopqrstuvwxyz":              "Authorization: Bearer <secret>",
		"Cookie: auth_token=eyJhbGciOiJI.eyJzdWIiOiIx.c2ln":             "Cookie:<secret>",
		"nsec1" + strings.Repeat("q", 58):                               "<secret>",
		"pay lnbc10n1" + strings.Repeat("x", 80):                        "pay lnbc10n1...",
		`pq: duplicate key Key (username, domain)=(alice, cloistr.xyz)`: `pq: duplicate key Key (username, domain)=(...)`,
		"dial tcp 203.0.113.77:443: timeout":                            "dial tcp 203.0.113.0/24:443: timeout",
		"from 2001:db8:1:2:3:4:5:6":                                     "from 2001:db8:1::/48",
		"order ord_" + key[:32] + " at 12:30:45 v1.12.0":                "order ord_" + key[:32] + " at 12:30:45 v1.12.0",
	} {
		if got := Text(in); got != want {
			t.Errorf("%s\n got %s\nwant %s", in, got, want)
		}
	}
	if got := Text(strings.Repeat("wort ", 1000)); len(got) > maxText+20 {
		t.Errorf("a long text keeps %d bytes", len(got))
	}
}

func TestLine(t *testing.T) {
	got := line(t, slog.LevelInfo, func(l *slog.Logger) {
		l.With("username", "alice", "pubkey", key).WithGroup("g").Error("failed for alice@x.example",
			"error", errors.New("no "+key), "address", "alice@x.example", "url", "https://x.example/alice",
			"client_net", "203.0.113.77", "peer_net", "::ffff:10.0.0.5", "status", 500,
			"inner", slog.GroupValue(slog.String("email", "alice@x.example"), slog.Int("n", 1)),
			"map", map[string]string{"k": key})
	})
	for _, never := range []string{"alice", key, "203.0.113.77", "10.0.0.5", "x.example"} {
		if strings.Contains(got, never) {
			t.Errorf("the line holds %q: %s", never, got)
		}
	}
	for _, kept := range []string{`"status":500`, `"client_net":"203.0.113.0/24"`, `"peer_net":"10.0.0.0/24"`, `"pubkey":"ab12ab12..."`, `"n":1`} {
		if !strings.Contains(got, kept) {
			t.Errorf("the line lost %s: %s", kept, got)
		}
	}
}

func TestNew_DropsWhatTheServiceNames(t *testing.T) {
	var buf bytes.Buffer
	l := slog.New(New(&buf, slog.LevelInfo, "Board"))
	l.With("board", "Annas Umzug").WithGroup("g").Info("saved", "board", "Annas Umzug", "count", 3)
	if got := buf.String(); strings.Contains(got, "Umzug") || !strings.Contains(got, `"count":3`) {
		t.Errorf("got %s", got)
	}
}

func TestLevel(t *testing.T) {
	for in, want := range map[string]slog.Level{"": slog.LevelInfo, "nonsense": slog.LevelInfo, "debug": slog.LevelDebug, "WARN": slog.LevelWarn, "error": slog.LevelError} {
		if got := Level(in); got != want {
			t.Errorf("Level(%q) = %v, want %v", in, got, want)
		}
	}
	if got := line(t, Level("warn"), func(l *slog.Logger) { l.Info("quiet"); l.Warn("loud") }); strings.Contains(got, "quiet") || !strings.Contains(got, "loud") {
		t.Errorf("at warn: %s", got)
	}
}
