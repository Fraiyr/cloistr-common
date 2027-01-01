package logsafe

import (
	"bytes"
	"errors"
	"log"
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

// Found by the library's owner in review; the last ones are from Stash's own version.
func TestText_Secrets(t *testing.T) {
	const s3 = "s3cr3tvalue1"
	for _, in := range []string{
		"access_token=" + s3, `{"access_token":"` + s3 + `"}`, "token: " + s3, `"token": "` + s3 + `"`,
		"client_secret=" + s3, "db_password=" + s3, "private_key=" + s3, "X-Api-Key: " + s3, "apiKey=" + s3,
		`"password":"my ` + s3 + ` pass"`, `password='my ` + s3 + `'`, `"password":"never closed ` + s3,
		"Cookie: theme=x; session=" + s3, "Set-Cookie: a=" + s3 + "; Path=/",
		"back=https%3A%2F%2Fx.org%2F" + s3, "user_" + key, "blob_" + key + ".png", key + "_thumb",
		strings.ToUpper(key),
	} {
		got := Text(in)
		if strings.Contains(got, s3) || strings.Contains(strings.ToLower(got), key[:9]) {
			t.Errorf("%s\n got %s", in, got)
		}
	}
}

func TestText_LeavesOrdinaryTextAsItIs(t *testing.T) {
	for _, s := range []string{
		"application/octet-stream", "http://cloistr-blossom.cloistr.svc:8085", "deadbeef", "1735689600", "",
		"refused at 12:30:45, 2026-12-31T10:20", "refresh token: connection refused", "3 tokens left", "invalid token",
	} {
		if got := Text(s); got != s {
			t.Errorf("Text(%q) = %q", s, got)
		}
	}
}

func TestText_ShortIPv6(t *testing.T) {
	for in, want := range map[string]string{
		"from 2a00::1234 now":                           "from 2a00::/48 now",
		"from 2001:db8::1 now":                          "from 2001:db8::/48 now",
		"http: panic serving [2001:db8:1:2:3:4:5:6]:80": "http: panic serving 2001:db8:1::/48:80",
	} {
		if got := Text(in); got != want {
			t.Errorf("%s\n got %s\nwant %s", in, got, want)
		}
	}
}

func TestLine_KeysHoweverTheyAreWritten(t *testing.T) {
	got := line(t, slog.LevelInfo, func(l *slog.Logger) {
		l.With("sessionToken", "s3cr3t").Info("m", "access_token", "s3cr3t", "client-secret", "s3cr3t", "userName", "alice",
			"User-Agent", "alice", "data", []byte("for alice@x.example "+key), "list", []string{key, "b"},
			"nested", []any{map[string]any{"authors": []string{key}}}, "tokens", 3)
	})
	for _, never := range []string{"s3cr3t", "alice", key[:9], "[102 "} {
		if strings.Contains(got, never) {
			t.Errorf("the line holds %q: %s", never, got)
		}
	}
	if !strings.Contains(got, `"data":"for <address> ab12ab12..."`) || !strings.Contains(got, `"tokens":3`) {
		t.Errorf("the line lost something: %s", got)
	}
}

// Lines that are not our own calls: libraries and net/http use log.Print.
func TestTheStandardLoggerIsCleanedToo(t *testing.T) {
	var buf bytes.Buffer
	old, flags, w := slog.Default(), log.Flags(), log.Writer()
	t.Cleanup(func() { slog.SetDefault(old); log.SetFlags(flags); log.SetOutput(w) })
	slog.SetDefault(slog.New(New(&buf, slog.LevelInfo)))
	log.Printf("http: panic serving: %s", key)
	if got := buf.String(); !strings.Contains(got, "ab12ab12...") || strings.Contains(got, key[:9]) {
		t.Errorf("got %s", got)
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
