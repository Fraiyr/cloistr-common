package logsafe

import (
	"encoding/json"
	"log/slog"
	"net/netip"
	"net/url"
	"runtime/debug"
	"strconv"
	"strings"
	"testing"
)

// The first two are from cloistr-relay, which found this.
func TestText_WhatCouldNotBeParsed(t *testing.T) {
	for in, want := range map[string]string{
		`parse "postgres://u:SEC/RET@h:5432/d": invalid port ":SEC" after host`:  `parse "...": invalid port "..." after host`,
		`{"error":"parse \"redis://:SEC#x\": invalid port \":SEC\" after host"}`: `{"error":"parse \"...\": invalid port \"...\" after host"}`,
		`pq: missing "=" after "SEC\"RET" in connection info string`:             `pq: missing "=" after "..." in connection info string`,
		`{"error":"missing \"=\" after \"SEC\" in connection info string"}`:      `{"error":"missing \"=\" after \"...\" in connection info string"}`,
		`pq: unrecognized configuration parameter "SEC" (42704)`:                 `pq: unrecognized configuration parameter "..." (42704)`,
		`psql: error: invalid connection option "SEC"`:                           `psql: error: invalid connection option "..."`,
		`missing "title" after "body"`:                                           `missing "title" after "body"`,
		`cannot parse "never closed SEC`:                                         `cannot parse "...`,
		"parse \"cut SEC\nnext line \"stays\"":                                   "parse \"...\nnext line \"stays\"",
		`could not parse the "title" field`:                                      `could not parse the "title" field`,
		`strconv.Atoi: parsing "SEC": invalid syntax`:                            `strconv.Atoi: parsing "...": invalid syntax`,
	} {
		if got := Text(in); got != want {
			t.Errorf("%s\n got %s\nwant %s", in, got, want)
		}
	}
}

// Real errors of the standard library, with a password that holds what trips
// a parser or a mask, plain and as JSON within JSON.
func TestText_RealParseErrors(t *testing.T) {
	for _, pw := range []string{"SEC/RET", "SEC#RET", "SEC?RET", "SEC RET", `SEC"RET/x`, `SEC\RET/`, `SEC\"RET/`, `/SEC\`, "SEC%zzRET", "SEC\nRET", "SEC]RET[/"} {
		var texts []string
		if _, err := url.Parse("postgres://u:" + pw + "@db:5432/x"); err != nil {
			texts = append(texts, err.Error())
		}
		if _, err := netip.ParseAddr(pw); err != nil {
			texts = append(texts, err.Error())
		}
		if _, err := netip.ParseAddrPort("1.2.3.4:" + pw); err != nil {
			texts = append(texts, err.Error())
		}
		if _, err := netip.ParsePrefix("1.2.3.4/" + pw); err != nil {
			texts = append(texts, err.Error())
		}
		if _, err := strconv.Atoi(pw); err != nil {
			texts = append(texts, err.Error())
		}
		for _, in := range texts {
			for depth := range 3 {
				if got := Text(in + " behind"); strings.Contains(got, "SEC") || strings.Contains(got, "RET") || !strings.Contains(got, "behind") {
					t.Errorf("depth %d: %s\n got %s", depth, in, got)
				}
				b, err := json.Marshal(in)
				if err != nil {
					t.Fatal(err)
				}
				in = string(b)
			}
		}
	}
}

func deep(n int) string {
	if n == 0 {
		return string(debug.Stack())
	}
	return deep(n - 1)
}

func TestStackTraces(t *testing.T) {
	trace := deep(12)
	if len(trace) < maxText || len(trace) > maxTrace {
		t.Fatalf("the trace has %d bytes, which tests nothing", len(trace))
	}
	got := line(t, slog.LevelInfo, func(l *slog.Logger) { l.Error("panic", "stack", trace) })
	if strings.Contains(got, "(cut)") || !strings.Contains(got, "testing.tRunner") {
		t.Errorf("a stack trace was cut: %s", got)
	}

	secret := strings.Replace(trace, "\n", "\npanic: for alice@x.example token=s3cr3tvalue1\n", 1) + "last " + key
	got = Text(secret)
	for _, never := range []string{"alice", "s3cr3t", key[:9]} {
		if strings.Contains(got, never) {
			t.Errorf("the trace holds %q", never)
		}
	}
	if !strings.HasSuffix(got, "last ab12ab12...") {
		t.Errorf("the trace lost its end: %s", got[len(got)-80:])
	}

	if got := Text(deep(400)); len(got) > maxTrace+20 || !strings.HasSuffix(got, "... (cut)") {
		t.Errorf("an endless trace keeps %d bytes", len(got))
	}
	if got := Text(strings.Repeat("wort ", 2000) + "\n\t/a/b.go:1\n\t/a/b.go:2\n"); len(got) > maxText+40 {
		t.Errorf("one endless line in a trace keeps %d bytes", len(got))
	}
	if got := Text(strings.Repeat("a page\n", 2000)); len(got) > maxText+20 {
		t.Errorf("many lines that are no trace keep %d bytes", len(got))
	}
}

func TestText_ModuleVersions(t *testing.T) {
	for in, want := range map[string]string{
		"\t/go/pkg/mod/golang.org/x/net@v0.50.0/http2/server.go:12":                    "",
		"\t/go/pkg/mod/golang.org/x/exp@v0.0.0-20260112195511-716be5621a96/maps.go:12": "",
		"ann@v1.2.3.example.org":   "<address>",
		"ann@v1.2.3-x.example.org": "<address>",
	} {
		if want == "" {
			want = in
		}
		if got := Text(in); got != want {
			t.Errorf("%s\n got %s\nwant %s", in, got, want)
		}
	}
}
