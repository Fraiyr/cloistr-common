package zapsafe

import (
	"bytes"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"go.uber.org/zap"

	"git.aegis-hq.xyz/coldforge/cloistr-common/logsafe"
)

func TestZapLinesAreCleaned(t *testing.T) {
	var buf bytes.Buffer
	log := NewZap(logsafe.New(&buf, slog.LevelInfo))
	key := strings.Repeat("ab", 32)
	log.Info("connected to cache: redis://:hunter2secret@cache.internal:6379/0",
		zap.String("pubkey", key),
		zap.String("remote_addr", "203.0.113.77"),
		zap.String("user_agent", "Mozilla/5.0 Secretbrowser"),
		zap.Error(errors.New("dial tcp 198.51.100.23:443: refused for alice@example.com")),
		zap.Int("size", 42))
	log.With(zap.String("hash", key)).Warn("saved")
	log.Debug("not at info level", zap.String("x", "debug-only-value"))
	out := buf.String()
	for _, never := range []string{key, "hunter2secret", "203.0.113.77", "198.51.100.23", "alice@example.com", "Secretbrowser", "debug-only-value"} {
		if strings.Contains(out, never) {
			t.Errorf("line holds %q:\n%s", never, out)
		}
	}
	for _, kept := range []string{"abababab", `"size":42`, "203.0.113.0/24", "saved"} {
		if !strings.Contains(out, kept) {
			t.Errorf("line lost %q:\n%s", kept, out)
		}
	}
}

// What is never written is not written one level down either.
func TestNestedFieldsAreCleaned(t *testing.T) {
	who := []zap.Field{zap.String("username", "alice"), zap.String("board", "Umzug"), zap.Int("n", 7)}
	for name, log := range map[string]func(*zap.Logger){
		"namespace":      func(l *zap.Logger) { l.Info("x", append([]zap.Field{zap.Namespace("in")}, who...)...) },
		"with namespace": func(l *zap.Logger) { l.With(zap.Namespace("in")).Info("x", who...) },
		"dict":           func(l *zap.Logger) { l.Info("x", zap.Dict("in", who...)) },
		"dict in dict":   func(l *zap.Logger) { l.Info("x", zap.Dict("out", zap.Dict("in", who...))) },
		"any": func(l *zap.Logger) {
			l.Info("x", zap.Any("in", map[string]any{"username": "alice", "board": "Umzug", "n": 7}))
		},
	} {
		var buf bytes.Buffer
		log(NewZap(logsafe.New(&buf, slog.LevelInfo, "board")))
		if got := buf.String(); strings.Contains(got, "alice") || strings.Contains(got, "Umzug") || !strings.Contains(got, `"in":{"n":7}`) {
			t.Errorf("%s: %s", name, got)
		}
	}
}
