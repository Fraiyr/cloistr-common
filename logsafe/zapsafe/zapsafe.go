// Package zapsafe lets a service that logs with zap use logsafe's door. It is a
// package of its own so that services with slog do not build zap in.
//
//	level, err := logsafe.Level(os.Getenv("LOG_LEVEL"))
//	logger := zapsafe.NewZap(logsafe.New(os.Stdout, level))
package zapsafe

import (
	"context"
	"log/slog"
	"maps"
	"slices"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

// NewZap is a zap logger whose every line goes through h (usually logsafe.New): for
// services that log with zap. Fields, the message, errors and stack traces
// are cleaned exactly as for a slog line.
func NewZap(h slog.Handler) *zap.Logger {
	return zap.New(ZapCore(h))
}

// ZapCore is the zapcore.Core behind NewZap, for services that build their
// logger with options of their own.
func ZapCore(h slog.Handler) zapcore.Core {
	return zapCore{h: h}
}

type zapCore struct {
	h      slog.Handler
	fields []zapcore.Field
}

func slogLevel(l zapcore.Level) slog.Level {
	switch {
	case l <= zapcore.DebugLevel:
		return slog.LevelDebug
	case l == zapcore.InfoLevel:
		return slog.LevelInfo
	case l == zapcore.WarnLevel:
		return slog.LevelWarn
	}
	return slog.LevelError // error, dpanic, panic, fatal
}

func (c zapCore) Enabled(l zapcore.Level) bool {
	return c.h.Enabled(context.Background(), slogLevel(l))
}

func (c zapCore) With(fs []zapcore.Field) zapcore.Core {
	return zapCore{h: c.h, fields: append(append([]zapcore.Field{}, c.fields...), fs...)}
}

func (c zapCore) Check(e zapcore.Entry, ce *zapcore.CheckedEntry) *zapcore.CheckedEntry {
	if c.Enabled(e.Level) {
		return ce.AddCore(e, c)
	}
	return ce
}

func (c zapCore) Write(e zapcore.Entry, fs []zapcore.Field) error {
	r := slog.NewRecord(e.Time, slogLevel(e.Level), e.Message, 0)
	enc := zapcore.NewMapObjectEncoder()
	for _, f := range c.fields {
		f.AddTo(enc)
	}
	for _, f := range fs {
		f.AddTo(enc)
	}
	for _, k := range slices.Sorted(maps.Keys(enc.Fields)) {
		r.AddAttrs(slog.Any(k, enc.Fields[k]))
	}
	if e.LoggerName != "" {
		r.AddAttrs(slog.String("logger", e.LoggerName))
	}
	if e.Caller.Defined {
		r.AddAttrs(slog.String("caller", e.Caller.TrimmedPath()))
	}
	if e.Stack != "" {
		r.AddAttrs(slog.String("stack", e.Stack))
	}
	return c.h.Handle(context.Background(), r)
}

func (c zapCore) Sync() error { return nil }
