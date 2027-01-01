package logsafe

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

func line(t *testing.T, level slog.Level, log func(*slog.Logger), drop ...string) string {
	t.Helper()
	var buf bytes.Buffer
	log(slog.New(New(&buf, level, drop...)))
	return buf.String()
}

var key = strings.Repeat("ab12", 16)

func TestText(t *testing.T) {
	for in, want := range map[string]string{
		"owner " + key:                        "owner ab12ab12...",
		"no such user alice@cloistr.xyz here": "no such user <address> here",
		`Get "https://pay.example/cb?amount=5&comment=for+anna": EOF`:        `Get "https://pay.example/...": EOF`,
		"https://u:pw@pay.example":                                           "https://pay.example",
		"bunker://" + key + "?secret=s3":                                     "bunker://...",
		"postgres://cloistr:hunter2@db/x":                                    "postgres://...",
		"host=db password=hunter2 dbname=x":                                  "host=db password=<secret> dbname=x",
		"Authorization: Bearer abcdefghijklmnopqrstuvwxyz":                   "Authorization: Bearer <secret>",
		"Cookie: auth_token=eyJhbGciOiJI.eyJzdWIiOiIx.c2ln":                  "Cookie:<secret>",
		"nsec1" + strings.Repeat("q", 58):                                    "<secret>",
		"pay lnbc10n1" + strings.Repeat("x", 80):                             "pay lnbc10n1...",
		`pq: duplicate key Key (username, domain)=(alice, cloistr.xyz)`:      `pq: duplicate key Key (username, domain)=(...)`,
		"dial tcp 203.0.113.77:443: timeout":                                 "dial tcp 203.0.113.0/24:443: timeout",
		"from 2001:db8:1:2:3:4:5:6":                                          "from 2001:db8:1::/48",
		"panic serving [2001:db8:1:2:3:4:5:6]:80":                            "panic serving [2001:db8:1::/48]:80",
		"peer 2a02::5 refused":                                               "peer 2a02::/48 refused",
		"peer 2a02::5: refused, addr:2a02::5":                                "peer 2a02::/48: refused, addr:2a02::/48",
		"peer fe80::1%eth0 and ::ffff:203.0.113.77":                          "peer fe80::/48%eth0 and 203.0.113.0/24",
		"peer 2a02:1:2:3:4:5:6:7:443 and ::ffff:203.0.113.77:443":            "peer <address> and <address>",
		"networks 203.0.113.0/24 2a02::/48 10.0.0.0/8 stay":                  "networks 203.0.113.0/24 2a02::/48 10.0.0.0/8 stay",
		"read tcp 10.0.0.169:443->203.0.113.77:51234: reset":                 "read tcp 10.0.0.0/24:443->203.0.113.0/24:51234: reset",
		"127.0.0.1:8085 or [::1]:80 at 12:30:45, 2026-12-31T10:20":           "127.0.0.1:8085 or [::1]:80 at 12:30:45, 2026-12-31T10:20",
		"Authorization: Nostr eyJpZCI6IjAxMjM0NTY3ODkifQ==":                  "Authorization: Nostr <secret>",
		"sent eyJpZCI6IjAxMjM0NTY3ODkifQ== along":                            "sent <token> along",
		"bad Bearer abcdef.ghi":                                              "bad Bearer <secret>",
		"auth_token=abc&x=1 {\"token\":\"abc\"}":                             "auth_token=<secret>&x=1 {\"token\":<secret>}",
		"password='two words' db_password: \"two words\" x":                  "password=<secret> db_password:<secret> x",
		"Cookie: a=first; session=second":                                    "Cookie:<secret>",
		"invalid token: expired":                                             "invalid token: expired",
		"file_" + key + ".enc x" + key[:16]:                                  "file_ab12ab12....enc xab12ab12...",
		"npub1qwertyuiopasdfgh":                                              "npub1qwe...",
		"(name)=(a) b) already exists":                                       "(name)=(...) already exists",
		"application/octet-stream deadbeef 1735689600 notebookconfiguration": "application/octet-stream deadbeef 1735689600 notebookconfiguration",
		"order ord_" + key[:32] + " at 12:30:45 v1.12.0":                     "order ord_ab12ab12... at 12:30:45 v1.12.0",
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
		"http: panic serving [2001:db8:1:2:3:4:5:6]:80": "http: panic serving [2001:db8:1::/48]:80",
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

// Structures are written as text, so that nothing inside them escapes.
func TestValuesThatAreNotText(t *testing.T) {
	type item struct{ Password, Owner string }
	got := line(t, slog.LevelInfo, func(l *slog.Logger) {
		l.Info("x", "list", []string{key, "b"}, "filter", []any{map[string]any{"authors": []string{strings.ToUpper(key)}}},
			"raw", []byte("for alice@x.example"), "json", json.RawMessage(`{"token":"hunter2"}`), "item", item{"hunter2", key}, key, 1,
			"count", 1234567890123456789, "error", fmt.Errorf("get: %w", errors.New("plain")), "nothing", nil)
	})
	for _, never := range []string{key[:9], strings.ToUpper(key[:9]), "alice", "97 108 105", "hunter2"} {
		if strings.Contains(got, never) {
			t.Errorf("the line holds %q: %s", never, got)
		}
	}
	for _, kept := range []string{`"count":1234567890123456789`, `"error":"get: plain"`, `"ab12ab12...":1`} {
		if !strings.Contains(got, kept) {
			t.Errorf("the line lost %s: %s", kept, got)
		}
	}
}

func TestErrorTextIsCut(t *testing.T) {
	got := line(t, slog.LevelInfo, func(l *slog.Logger) { l.Error("x", "error", errors.New(strings.Repeat("ä ", 5000))) })
	if len(got) > 1000 || !strings.Contains(got, "(cut)") || strings.Contains(got, "\ufffd") {
		t.Errorf("%d bytes: %s", len(got), got)
	}
}

// Libraries and net/http use log.Print.
func TestTheStandardLoggerGoesThroughIt(t *testing.T) {
	var buf bytes.Buffer
	old, flags, w := slog.Default(), log.Flags(), log.Writer()
	t.Cleanup(func() { slog.SetDefault(old); log.SetFlags(flags); log.SetOutput(w) })
	slog.SetDefault(slog.New(New(&buf, slog.LevelInfo)))
	log.Printf("http: panic serving 203.0.113.77:80: %s", key)
	if got := buf.String(); !strings.Contains(got, "serving 203.0.113.0/24:80: ab12ab12...") || strings.Contains(got, key) {
		t.Errorf("got %s", got)
	}
}

func TestNetwork(t *testing.T) {
	for in, want := range map[string]string{"203.0.113.77": "203.0.113.0/24", "203.0.113.0/24": "203.0.113.0/24", "2a02::5": "2a02::/48",
		"[2001:db8::1]": "2001:db8::/48", "::ffff:10.0.0.5": "10.0.0.0/24", "fe80::1%eth0": "fe80::/48", "alice": "", "": ""} {
		if got := Network(in); got != want {
			t.Errorf("Network(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestLevel(t *testing.T) {
	for in, want := range map[string]slog.Level{"": slog.LevelInfo, "debug": slog.LevelDebug, "WARN": slog.LevelWarn, "error": slog.LevelError} {
		if got, err := Level(in); got != want || err != nil {
			t.Errorf("Level(%q) = %v, %v, want %v", in, got, err, want)
		}
	}
	if got, err := Level("loud"); got != slog.LevelInfo || err == nil {
		t.Errorf("a wrong name: %v, %v", got, err)
	}
	if got := line(t, slog.LevelWarn, func(l *slog.Logger) { l.Info("quiet"); l.Warn("loud") }); strings.Contains(got, "quiet") || !strings.Contains(got, "loud") {
		t.Errorf("at warn: %s", got)
	}
}

type event struct{ Username, Content, Note string }

func (e event) String() string {
	b, _ := json.Marshal(map[string]string{"username": e.Username, "note": e.Note})
	return string(b)
}

type selfish struct {
	N    int
	Self *selfish
}

// What is never written is not written one level down either, however deep and
// in whatever it stands.
func TestNestedValuesAreCleaned(t *testing.T) {
	type person struct {
		Username string
		Label    string `json:"board"`
		N        int
		hidden   string
	}
	who := map[string]any{"username": "alice", "board": "Umzug", "n": 7}
	for name, v := range map[string]any{
		"map":              who,
		"map of strings":   map[string]string{"username": "alice", "Board": "Umzug", "n": "7"},
		"map in a map":     map[string]any{"in": who},
		"map in a list":    []any{who, []map[string]any{who}},
		"struct":           person{"alice", "Umzug", 7, "alice"},
		"pointer":          &person{"alice", "Umzug", 7, "alice"},
		"structs":          []person{{"alice", "Umzug", 7, "alice"}},
		"its own text":     event{"alice", "Umzug", "7"},
		"JSON":             json.RawMessage(`{"username":"alice","in":[{"board":"Umzug","n":7}]}`),
		"JSON as bytes":    []byte(`[{"username":"alice","n":7}]`),
		"headers":          map[string][]string{"User-Agent": {"alice"}, "Cookie": {"alice"}, "N": {"7"}},
		"a group in a map": map[string]any{"in": slog.GroupValue(slog.String("username", "alice"), slog.Int("n", 7))},
	} {
		for how, got := range map[string]string{
			"line": line(t, slog.LevelInfo, func(l *slog.Logger) { l.Info("x", "v", v) }, "board"),
			"with": line(t, slog.LevelInfo, func(l *slog.Logger) { l.With("v", v).Info("x") }, "board"),
		} {
			if strings.Contains(got, "alice") || strings.Contains(got, "Umzug") || !strings.Contains(got, "7") {
				t.Errorf("%s, %s: %s", name, how, got)
			}
		}
	}
}

func TestNestedValuesKeepTheirShape(t *testing.T) {
	round := &selfish{N: 1}
	round.Self = round
	var none *selfish
	raw := [32]byte{1, 2, 3, 4, 5}
	got := line(t, slog.LevelInfo, func(l *slog.Logger) {
		l.Info("x", "m", map[string]any{"b": 1, "a": []int{1, 2}, "ok": true, "client_net": "203.0.113.77", key: nil, "err": errors.New("no " + key)},
			"round", round, "none", none, "raw", raw, "bytes", raw[:], "took", map[string]any{"d": 3 * time.Second},
			"from", &net.TCPAddr{IP: net.ParseIP("203.0.113.77"), Port: 80}, "long", make([]int, 5000))
	})
	for _, kept := range []string{`"m":{"a":[1,2],"ab12ab12...":null,"b":1,"client_net":"203.0.113.0/24","err":"no ab12ab12...","ok":true}`,
		`"none":null`, `"raw":"01020304..."`, `"bytes":"01020304..."`, `"took":{"d":"3s"}`, `"from":"203.0.113.0/24:80"`} {
		if !strings.Contains(got, kept) {
			t.Errorf("the line lost %s: %s", kept, got)
		}
	}
	if len(got) > 2000 {
		t.Errorf("%d bytes: %s", len(got), got)
	}
}

func TestNoWholeRequestAndNothingHuge(t *testing.T) {
	r := httptest.NewRequest("GET", "/of/alice?x=1", nil)
	r.Header.Set("X-Mine", "alice")
	wide := make([][]string, 50)
	for i := range wide {
		wide[i] = slices.Repeat([]string{"word"}, 50)
	}
	got := line(t, slog.LevelInfo, func(l *slog.Logger) {
		l.Info("x", "r", r, "copy", *r, "in", map[string]any{"r": r, "resp": &http.Response{Request: r}}, "wide", wide, "lines", []byte("one\ntwo"))
	})
	if strings.Contains(got, "alice") || len(got) > 1000 || !strings.Contains(got, `"lines":"one\ntwo"`) {
		t.Errorf("%d bytes: %.1500s", len(got), got)
	}
}

// An id stays whole only under a word the service named itself.
func TestKeepIDs(t *testing.T) {
	id := key[:32]
	log := func(l *slog.Logger) {
		l.With("with", "ord_"+id).Info("paid ord_"+id+".", "error", errors.New("no ord_"+id), "in", map[string]any{"list": []string{"ord_" + id}},
			"s", "sess_"+id+" sk_"+id+" word_"+id+" x_ord_"+id, "long", "ord_"+key, "bare", id)
	}
	var buf bytes.Buffer
	log(slog.New(KeepIDs(New(&buf, slog.LevelInfo, "board"), "ord")))
	if got := buf.String(); strings.Count(got, id) != 4 || !strings.Contains(got, `"s":"sess_ab12ab12... sk_ab12ab12... word_ab12ab12... x_ord_ab12ab12..."`) {
		t.Errorf("with ord named: %s", got)
	}
	if got := line(t, slog.LevelInfo, log); strings.Contains(got, key[:9]) {
		t.Errorf("with none named: %s", got)
	}
}

type (
	named    byte
	badValue struct{}
	emb      struct{ Username string }
)

func (badValue) LogValue() slog.Value { panic("alice") }

type node struct {
	Label2 string
	Kids   []*node
}

func TestText_VaultTokens(t *testing.T) {
	old := "AbCdEfGhIjKlMnOpQrStUvWx"
	for in, want := range map[string]string{
		"bad hvs.CAESIJ-x_9zQ refused":                          "bad <token> refused",
		"hvb.AAAAAQJ1 hvr.AAAAAQK2":                             "<token> <token>",
		"(hvs.CAES...) id_hvs.CAESIJ9z":                         "(<token>...) id_<token>",
		"bad s." + old + " refused":                             "bad <token> refused",
		"s." + old:                                              "<token>",
		`"s.` + old[:23] + `7", b.` + old + ".":                 `"<token>", <token>.`,
		"x_r." + old:                                            "x_<token>",
		"no s.CAESIJabcdef0123456789abcdef0123456789xyz-_Q now": "no <token> now",
		"left s.CAESIJabc... (cut)":                             "left <token>... (cut)",
		"left s.Ab3dEf0123... and b.x9Yz12345…":                 "left <token>... and <token>…",
		"s." + old + "0123456789abcdef01":                       "<token>",
		// Ordinary text.
		"s.handleUploadCompletedByOwner s.waitingForIt... ok": "s.handleUploadCompletedByOwner s.waitingForIt... ok",
		"it is. Then s. 12 and e.g. this, i.e. that":          "it is. Then s. 12 and e.g. this, i.e. that",
		"s.internationalizationally s.Close failed":           "s.internationalizationally s.Close failed",
		"errors." + old:            "errors." + old,
		"host vault-s.example.org": "host vault-s.example.org",
	} {
		if got := Text(in); got != want {
			t.Errorf("%s\n got %s\nwant %s", in, got, want)
		}
	}
}

// An error is cut at 300 characters: what the cut falls into was masked before.
func TestErrorCutInsideASecret(t *testing.T) {
	for _, secret := range []string{"s.CAESIJabcdef0123456789abcdef0123456789xyz", "hvs.CAESIJabcdef0123456789abcdef0123456789xyz", "s.AbCdEfGhIjKlMnOpQrStUvWx", key} {
		for pad := 250; pad <= 310; pad++ {
			got := line(t, slog.LevelInfo, func(l *slog.Logger) {
				l.Error("x", "error", errors.New(strings.Repeat("a", pad-1)+" "+secret+" refused "+strings.Repeat("b ", 50)))
			})
			if strings.Contains(got, secret[:9]) || strings.Contains(got, "CAES") {
				t.Fatalf("%s behind %d characters: %s", secret, pad, got)
			}
		}
	}
}

// A line that cannot be written well is still written, soon, and never ends
// the service. Most of these are from the library's owner.
func TestAwkwardValues(t *testing.T) {
	group := make([]slog.Attr, 50)
	for i := range group {
		group[i] = slog.Attr{Key: "g", Value: slog.GroupValue(group...)}
	}
	self := map[string]any{}
	self["a"] = self
	list, small, kids := make([]any, 50), make([]any, 6), make([]*node, 12)
	for i := range list {
		list[i] = list
	}
	for i := range small {
		small[i] = small
	}
	for i := range kids {
		kids[i] = &node{Label2: "x"}
	}
	for i := range kids {
		kids[i].Kids = kids
	}
	type hidden struct {
		emb
		N int
	}
	wide := map[string]int{}
	for i := range 200_000 {
		wide[fmt.Sprintf("n%d_token", i)] = i
	}
	for name, c := range map[string]struct {
		v    any
		want string
	}{
		"named bytes":           {[]named("hello"), `"hello"`},
		"array of named bytes":  {[3]named{1, 2, 3}, `"010203"`},
		"named bytes in struct": {struct{ B []named }{[]named("hello")}, `{"B":"hello"}`},
		"NaN inside":            {map[string]any{"a": math.Inf(1)}, `left out`},
		"panicking LogValue":    {badValue{}, `"v":`},
		"panicking inside":      {[]any{badValue{}}, `"v":`},
		"a map without a map":   {map[any]any{1.5: "a", nil: "b"}, `"1.5":"a"`},
		"embedded and hidden":   {hidden{emb{"alice"}, 7}, `{"N":7}`},
		"map holds itself":      {self, `(cut)`},
		"group holds itself":    {slog.GroupValue(group...), `"v":`},
		"list 50 times itself":  {list, `"v":`},
		"list 6 times itself":   {small, `"v":`},
		"12 nodes, all linked":  {kids[0], `"v":`},
		"a very wide map":       {wide, `"v":`},
		"a very long text":      {strings.Repeat("Bearer abcdefgh@x ", 1_000_000), `(cut)`},
		"very long JSON":        {"[" + strings.Repeat("1,", 5_000_000) + "1]", `(cut)`},
	} {
		start := time.Now()
		got := line(t, slog.LevelInfo, func(l *slog.Logger) { l.Info("m", "v", c.v, "after", 1) })
		if took := time.Since(start); took > 100*time.Millisecond*slowdown {
			t.Errorf("%s: took %v", name, took)
		}
		if !strings.Contains(got, c.want) || !strings.Contains(got, `"after":1`) || strings.Contains(got, "alice") || len(got) > 6000 {
			t.Errorf("%s: %d bytes: %.300s", name, len(got), got)
		}
	}
}

func FuzzText(f *testing.F) {
	for _, s := range []string{"Bearer\rabcdefghijk", "\"token\": x", "::1:", "ord_" + key, "https://a@b?c", "Nostr\f" + key, "s.CAES...", "(b.x9Yz12345…", `parse \"a\\\"b\": (at "`, `{"a":[1]}`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if got := Text(s); got == unreadable {
			t.Errorf("%q panicked", s)
		}
		line(t, slog.LevelInfo, func(l *slog.Logger) { l.Info(s, s, s, "v", []byte(s)) })
	})
}
