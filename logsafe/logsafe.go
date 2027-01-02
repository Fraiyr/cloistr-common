// Package logsafe is the one door every log line of a service goes through.
//
// The rule (architecture/development-philosophy.md): a line never holds a
// secret, a person's name or address, a whole public key or a whole request.
// It is enforced here and not where lines are written, because one forgotten
// place is enough to break it, and because error texts come from libraries and
// foreign servers that know nothing of it.
//
//	level, err := logsafe.Level(os.Getenv("LOG_LEVEL"))
//	slog.SetDefault(slog.New(logsafe.New(os.Stdout, level)))
//	if err != nil {
//		slog.Warn("log level not understood", "error", err)
//	}
//
// Also hand it net/http's own complaints, which name the caller's address
// (http.Server.ErrorLog = slog.NewLogLogger(slog.Default().Handler(), slog.LevelWarn)),
// and replace a framework's crash printer: gin's prints the whole request,
// cookies included. What it cannot know is a name in the middle of a sentence:
// log names under a key of their own, or better not at all, and prove it with a
// test that runs the service's main flows and searches every line.
package logsafe

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"reflect"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// maxText is how much of one text is kept. Foreign servers answer with pages.
const maxText = 1000

// maxRead is how much of one text is looked at.
const maxRead = 32 << 10

// maxError is the same for an error, whose text others write.
const maxError = 300

// maxTrace is the same for a Go stack trace, which says nothing once it is cut
// short; each of its lines may be maxText long.
const maxTrace = 8000

// dropped attributes are never written, whatever they hold: who somebody is,
// where they are, what they wrote, or what proves who they are.
var dropped = map[string]bool{
	"username": true, "name": true, "display_name": true, "subject": true, "recipient": true,
	"user": true, "title": true, "description": true, "content": true, "text": true, "message": true,
	"sender": true, "recipients": true, "filename": true, "file_name": true,
	"lightning_address": true, "proxy_address": true, "email": true, "address": true,
	"relay": true, "url": true, "path": true, "query": true, "body": true, "comment": true,
	"header": true, "headers": true, "request": true, "dsn": true,
	"signature": true, "token": true, "cookie": true, "authorization": true, "password": true, "secret": true,
	"user_agent": true, "referer": true, "claimed_x_real_ip": true,
}

// secretEnds are the ends of attribute names that are never written either:
// access_token, clientSecret, X-Api-Key.
var secretEnds = []string{"token", "password", "passphrase", "secret", "apikey", "privatekey", "cookie", "cookies"}

// plain makes user_agent, userAgent and User-Agent one name.
var plain = strings.NewReplacer("_", "", "-", "", ".", "")

func plainKey(k string) string { return strings.ToLower(plain.Replace(k)) }

func init() {
	for k := range dropped {
		dropped[plainKey(k)] = true
	}
}

func isDropped(k string) bool {
	if dropped[k] {
		return true
	}
	for _, end := range secretEnds {
		if strings.HasSuffix(k, end) {
			return true
		}
	}
	return false
}

// addrs attributes hold an internet address, written as its network only.
var addrs = map[string]bool{"client_net": true, "peer_net": true}

var masks = []struct {
	find *regexp.Regexp
	with func(string) string
}{
	// Any address with a scheme: the host stays, since it says what failed.
	{regexp.MustCompile(`\b[a-zA-Z][a-zA-Z0-9+.-]*://[^\s"'<>]+`), maskURL},
	// The same inside another address, as a parameter.
	{regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*%3A%2F%2F[^\s"'<>&]+`), fixed("<url>")},
	// All cookies of the line, not only the first.
	{regexp.MustCompile(`(?i)cookie\\?["']?\s*[=:][^\r\n]*`), afterSign},
	// Signed headers and sign-in tokens.
	{regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9+/_=.-]{8,}`), afterWord},
	{regexp.MustCompile(`(?i)\b(nostr|token)\s+[A-Za-z0-9+/_=.-]{16,}`), afterWord},
	{regexp.MustCompile(`eyJ[A-Za-z0-9+/=_.-]{8,}`), fixed("<token>")},
	// The key store's (Vault), wherever they stand: hvs., hvb. and hvr., and the
	// older s., b. and r.; also what somebody before us has left of one.
	{regexp.MustCompile(`hv[sbr]\.[A-Za-z0-9_-]{4,}`), fixed("<token>")},
	{regexp.MustCompile(`(^|[^A-Za-z0-9])[sbr]\.(CAES[A-Za-z0-9_-]*|[A-Za-z0-9_-]{8,}(\.\.\.|…)|[A-Za-z0-9_-]{24,})`), oldVaultToken},
	// Also as the end of a longer name: access_token, client_secret, X-Api-Key.
	{regexp.MustCompile(`(?i)(password|passwd|passphrase|secret|api[_-]?key|private[_-]?key)\\?["']?\s*[=:]\s*` + value), afterSign},
	{regexp.MustCompile(`(?i)token\\?["']?\s*[=:]\s*` + value), maskToken},
	// name@example.com, and bare Lightning invoices, npub, nsec and the like.
	{regexp.MustCompile(`[\p{L}\p{N}._%+-]+@[\p{L}\p{N}.-]+`), maskAddress},
	{regexp.MustCompile(`(?i)(nsec|ncryptsec)1[a-z0-9]{6,}`), fixed("<secret>")},
	{regexp.MustCompile(`(?i)(npub|nprofile|nevent|note|naddr)1[a-z0-9]{10,}`), short},
	{regexp.MustCompile(`(?i)\b(lnbc|lntb|lnurl)[a-z0-9]{12,}`), short},
	// Keys, event ids, file hashes, signatures and pieces of them, also glued to
	// a word; with is nil since it depends on the ids a service keeps.
	{regexp.MustCompile(`(\b[a-zA-Z]+_)?[0-9a-fA-F]{16,}`), nil},
	// What a database quotes back: Key (username)=(alice).
	{regexp.MustCompile(`\)=\([^\n]*\)`), fixed(")=(...)")},
	// IPv6 first: ::ffff:203.0.113.77 holds an IPv4 address.
	{regexp.MustCompile(`[0-9a-fA-F:]*:[0-9a-fA-F:]*:[0-9a-fA-F:.]*(/\d{1,3}\b)?`), maskIPv6},
	{regexp.MustCompile(`\b\d{1,3}(\.\d{1,3}){3}\b(/\d{1,3}\b)?`), func(s string) string {
		if n := Network(s); n != "" {
			return n
		}
		return s
	}},
}

// value is what follows password= and the like, quoted or not.
const value = `(\\?"[^"]*"?|'[^']*'?|[^\s"',;&]+)`

func short(s string) string { return s[:8] + "..." }

func afterSign(s string) string { return s[:strings.IndexAny(s, "=:")+1] + "<secret>" }

func afterWord(s string) string { return s[:strings.IndexAny(s, " \t\n\f\r")] + " <secret>" }

// maskToken leaves "refresh token: connection refused" readable: after a colon
// and a space a plain word is a sentence going on, not a token.
func maskToken(s string) string {
	i := strings.IndexAny(s, "=:")
	value := s[i+1:]
	word := strings.TrimLeft(value, " \t")
	if s[i] == ':' && word != value && len(word) < 20 && !strings.ContainsAny(word, `"'0123456789`) {
		return s
	}
	return s[:i+1] + "<secret>"
}

// maskIPv6 gets anything with two colons: an address, perhaps with the
// punctuation around it, or a time of day, which stays.
func maskIPv6(s string) string {
	if n := Network(s); n != "" {
		return n
	}
	in := strings.TrimRight(s, ":.")
	end := s[len(in):]
	lead := ""
	if strings.HasPrefix(in, ":") && !strings.HasPrefix(in, "::") {
		lead, in = ":", in[1:]
	}
	if n := Network(in); n != "" {
		return lead + n + end
	}
	// An address with its port behind it, or something else worth hiding.
	if strings.Contains(in, "::") || strings.Count(in, ":") >= 3 {
		return lead + "<address>" + end
	}
	return s
}

func fixed(to string) func(string) string { return func(string) string { return to } }

// oldVaultToken leaves words and names from code alone, such as
// "s.internationalizationally" and "s.handleUploadCompletedByOwner". Random
// characters have a digit, or are the 24 that the oldest kind always has.
func oldVaultToken(s string) string {
	i := strings.LastIndexAny(strings.TrimRight(s, ".…"), ".") + 1 // behind "s."
	token := strings.TrimRight(s[i:], ".…")
	random := strings.ContainsAny(token, "0123456789") || strings.HasPrefix(token, "CAES") ||
		len(token) == 24 && strings.ToLower(token) != token
	if !random {
		return s
	}
	return s[:i-2] + "<token>" + s[i+len(token):]
}

// moduleVersion is the end of net@v0.50.0, a directory in every stack trace.
var moduleVersion = regexp.MustCompile(`@v\d+\.\d+\.\d+(-[\w.]*\d{14}-[0-9a-f]{12})?$`)

func maskAddress(s string) string {
	if moduleVersion.MatchString(s) {
		return s
	}
	return "<address>"
}

// unparsed is where a library begins to quote what it could not parse. That may
// be an address with a password, or only a piece of one, which no mask knows:
// parse "postgres://u:SEC/RET@db": invalid port ":SEC" after host.
// An unquoted password with a space in a connection string (see pgdsn) ends up
// as the name of a setting: the driver or the server quotes that one.
var unparsed = regexp.MustCompile(`(?:\b(?i:parse|parsing|invalid (?:port|ip:port|URL escape|character)|bad bits after slash:|unrecognized configuration parameter|invalid connection option|missing \\*"=\\*" after) |\bParse(?:Addr|AddrPort|Prefix)\(|\(at )(\\*)"`)

// maskUnparsed leaves out everything in those quotes. The quotes can themselves
// be escaped, in JSON within a text, and so can quotes between them: n
// backslashes before the first quote say how many the last one has.
func maskUnparsed(s string) string {
	var out strings.Builder
	for {
		at := unparsed.FindStringSubmatchIndex(s)
		if at == nil {
			out.WriteString(s)
			return out.String()
		}
		n := at[3] - at[2]
		out.WriteString(s[:at[1]] + "...")
		s = s[at[1]:]
		slashes, end := 0, len(s) // never closed: somebody cut it
	scan:
		for i := range len(s) {
			switch s[i] {
			case '\\':
				slashes++
				continue
			case '\n':
				end = i
				break scan
			case '"':
				if slashes >= n && (slashes-n)%(2*(n+1)) == 0 {
					end = i - n
					break scan
				}
			}
			slashes = 0
		}
		s = s[end:]
		if closing := strings.Repeat(`\`, n) + `"`; strings.HasPrefix(s, closing) {
			out.WriteString(closing)
			s = s[len(closing):]
		}
	}
}

// traceLine is a line of a stack trace that names a place in the code.
var traceLine = regexp.MustCompile(`(?m)^\s+\S+\.go:\d+( \+0x[0-9a-f]+)?\r?$`)

// cutTrace is a cleaned stack trace at its greatest length, in whole lines.
func cutTrace(s string) (string, bool) {
	var out strings.Builder
	for l := range strings.Lines(s) {
		if len(l) > maxText {
			l = strings.ToValidUTF8(l[:maxText], "") + "... (cut)\n"
		}
		if out.Len()+len(l) > maxTrace {
			return out.String(), true
		}
		out.WriteString(l)
	}
	return out.String(), false
}

func maskURL(s string) string {
	scheme, rest, _ := strings.Cut(s, "://")
	switch strings.ToLower(scheme) {
	case "http", "https", "ws", "wss":
	default: // bunker, nostr+walletconnect, postgres: the host itself can be a key, and a secret follows
		return scheme + "://..."
	}
	host, _, more := strings.Cut(rest, "/")
	if i := strings.IndexAny(host, "?#"); i >= 0 {
		host, more = host[:i], true
	}
	if i := strings.LastIndex(host, "@"); i >= 0 {
		host = host[i+1:]
	}
	if more {
		host += "/..."
	}
	return scheme + "://" + host
}

// Network is the network an internet address belongs to (/24, or /48 for
// IPv6), which is all a line may hold. This machine itself (127.0.0.1, ::1) and
// what is already a network stay as they are; anything else comes back as "".
func Network(s string) string {
	s = strings.Trim(s, "[]")
	if p, err := netip.ParsePrefix(s); err == nil && p.Bits() <= keepBits(p.Addr()) {
		return p.String()
	}
	s, _, _ = strings.Cut(s, "/")
	a, err := netip.ParseAddr(s)
	if err != nil {
		return ""
	}
	a = a.Unmap().WithZone("")
	if a.IsLoopback() || a.IsUnspecified() {
		return a.String()
	}
	p, err := a.Prefix(keepBits(a))
	if err != nil {
		return ""
	}
	return p.String()
}

func keepBits(a netip.Addr) int {
	if a.Is4() {
		return 24
	}
	return 48
}

// Text is s as a line may hold it.
func Text(s string) string { return ids(nil).text(s, maxText) }

// ids are the words before an id that stays whole, see KeepIDs.
type ids map[string]bool

func (keep ids) hex(s string) string {
	i := strings.IndexByte(s, '_') + 1
	if i > 0 && len(s)-i == 32 && keep[s[:i-1]] {
		return s
	}
	return s[:i] + short(s[i:])
}

// unreadable stands for what made the cleaning itself fail: writing a line must
// never take a service down.
const unreadable = "(left out: could not be read)"

func (keep ids) text(s string, most int) (out string) {
	defer func() {
		if recover() != nil {
			out = unreadable
		}
	}()
	long := len(s) > maxRead
	if long { // at the end of a word, so that no half of a name is left
		s = s[:maxRead]
		s = s[:strings.LastIndexAny(s, " \t\r\n,;")+1]
	}
	s = maskUnparsed(s)
	for _, m := range masks {
		with := m.with
		if with == nil {
			with = keep.hex
		}
		s = m.find.ReplaceAllStringFunc(s, with)
	}
	if len(s) > most && len(traceLine.FindAllStringIndex(s, 2)) == 2 {
		var cut bool
		s, cut = cutTrace(s)
		long = long || cut
	} else if len(s) > most {
		s, long = strings.ToValidUTF8(s[:most], ""), true
	}
	if long {
		s += "... (cut)"
	}
	return s
}

// KeepIDs is h, made by New, that leaves ids this service makes itself whole:
// KeepIDs(h, "ord") keeps ord_ and 32 hex characters, since support needs order
// numbers. Name only ids that open nothing and name nobody; never a session's.
func KeepIDs(h slog.Handler, words ...string) slog.Handler {
	l, ok := h.(handler)
	if !ok {
		return h
	}
	l.ids = ids{}
	for _, w := range words {
		l.ids[w] = true
	}
	return l
}

// New is the service's log handler: JSON lines at level and above, each of
// them cleaned. drop names further attributes of this service that are never
// written, such as "board" where a board's name says something about a person.
func New(w io.Writer, level slog.Leveler, drop ...string) slog.Handler {
	own := make(map[string]bool, len(drop))
	for _, k := range drop {
		own[plainKey(k)] = true
	}
	return handler{slog.NewJSONHandler(w, &slog.HandlerOptions{Level: level}), own, nil}
}

// Level reads LOG_LEVEL (debug, info, warn, error; empty is info). Any other
// value is info and an error, for the service to log once its logger stands.
func Level(s string) (slog.Level, error) {
	var l slog.Level
	if s == "" {
		return slog.LevelInfo, nil
	}
	if err := l.UnmarshalText([]byte(s)); err != nil {
		return slog.LevelInfo, fmt.Errorf("LOG_LEVEL %q is not debug, info, warn or error; using info", s)
	}
	return l, nil
}

type handler struct {
	next slog.Handler
	drop map[string]bool
	ids  ids
}

func (h handler) text(s string) string { return h.ids.text(s, maxText) }

func (h handler) Enabled(ctx context.Context, l slog.Level) bool { return h.next.Enabled(ctx, l) }

func (h handler) Handle(ctx context.Context, r slog.Record) error {
	out := slog.NewRecord(r.Time, r.Level, h.text(r.Message), r.PC)
	r.Attrs(func(a slog.Attr) bool {
		if a, ok := h.clean(a); ok {
			out.AddAttrs(a)
		}
		return true
	})
	return h.next.Handle(ctx, out)
}

func (h handler) WithAttrs(as []slog.Attr) slog.Handler {
	return handler{h.next.WithAttrs(h.cleanAll(as)), h.drop, h.ids}
}

func (h handler) WithGroup(name string) slog.Handler {
	return handler{h.next.WithGroup(h.text(name)), h.drop, h.ids}
}

func (h handler) cleanAll(as []slog.Attr) []slog.Attr {
	out := make([]slog.Attr, 0, len(as))
	for _, a := range as {
		if a, ok := h.clean(a); ok {
			out = append(out, a)
		}
	}
	return out
}

func (h handler) clean(a slog.Attr) (out slog.Attr, ok bool) {
	if h.never(a.Key) {
		return a, false
	}
	key := h.text(a.Key)
	defer func() {
		if recover() != nil {
			out, ok = slog.String(key, unreadable), true
		}
	}()
	switch v := a.Value.Resolve(); v.Kind() {
	case slog.KindBool, slog.KindInt64, slog.KindUint64, slog.KindFloat64, slog.KindDuration, slog.KindTime:
		return slog.Attr{Key: key, Value: v}, true
	default:
		left := maxValues
		x := h.value(a.Key, v.Any(), 0, &left)
		if _, ok := x.(string); !ok {
			if b, err := json.Marshal(x); err != nil || len(b) > maxValue {
				x = "(left out: too large, or not to be written as JSON)"
			}
		}
		return slog.Any(key, x), true
	}
}

func (h handler) never(key string) bool {
	k := plainKey(key)
	return isDropped(k) || h.drop[k]
}

// These bound what one attribute writes and costs, and end one that holds itself.
const (
	maxDepth  = 6
	maxItems  = 50   // in one list or map
	maxValues = 1000 // in the whole attribute, all levels together
	maxValue  = 4000 // bytes
)

// value is v, which stands under key, as a line may hold it: maps, structs,
// lists and JSON keep their shape and lose what is never written, at any
// depth; everything else becomes cleaned text. left is how many values the
// attribute may still look at.
func (h handler) value(key string, v any, depth int, left *int) any {
	if *left--; depth > maxDepth || *left < 0 {
		return "(cut)"
	}
	switch x := v.(type) {
	case nil, bool, json.Number, time.Time:
		return x
	case string:
		return h.str(key, x, depth, left)
	case error:
		return h.ids.text(fmt.Sprint(x), maxError)
	case slog.Attr:
		return h.value(key, []slog.Attr{x}, depth, left)
	case []slog.Attr:
		out := map[string]any{}
		for i, a := range x {
			if i == maxItems || *left <= 0 {
				out["..."] = "(cut)"
				break
			}
			if !h.never(a.Key) {
				out[h.text(a.Key)] = h.value(a.Key, a.Value, depth+1, left)
			}
		}
		return out
	case slog.Value:
		return h.value(key, x.Resolve().Any(), depth, left)
	case slog.LogValuer:
		return h.value(key, slog.AnyValue(x), depth+1, left)
	case json.RawMessage:
		return h.str(key, string(x), depth, left)
	case fmt.Stringer:
		return h.str(key, fmt.Sprint(x), depth, left)
	}

	r := reflect.ValueOf(v)
	switch r.Kind() {
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Float32, reflect.Float64:
		return v
	case reflect.Pointer:
		if r.IsNil() {
			return nil
		}
		return h.value(key, r.Elem().Interface(), depth+1, left)
	case reflect.Map:
		out := map[string]any{}
		for i, it := 0, r.MapRange(); it.Next(); i++ {
			if i == maxItems || *left <= 0 {
				out["..."] = "(cut)"
				break
			}
			if k := fmt.Sprint(it.Key().Interface()); !h.never(k) {
				out[h.text(k)] = h.value(k, it.Value().Interface(), depth+1, left)
			}
		}
		return out
	case reflect.Struct:
		switch r.Type().String() {
		case "http.Request", "http.Response": // never whole, and by name so as not to build net/http in
			return "(" + r.Type().String() + ")"
		}
		out := map[string]any{}
		for i := range r.NumField() {
			f := r.Type().Field(i)
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			if name == "" || name == "-" {
				name = f.Name
			}
			if f.IsExported() && !h.never(f.Name) && !h.never(name) {
				out[name] = h.value(name, r.Field(i).Interface(), depth+1, left)
			}
		}
		return out
	case reflect.Slice, reflect.Array:
		if r.Type().Elem().Kind() == reflect.Uint8 {
			// Printed as a list of numbers, no mask would understand them.
			b := make([]byte, min(r.Len(), maxRead+1))
			for i := range b { // not reflect.Copy, which fails for a named byte type
				b[i] = byte(r.Index(i).Uint())
			}
			if r.Kind() == reflect.Slice && utf8.Valid(b) && !bytes.ContainsFunc(b, unprintable) {
				return h.str(key, string(b), depth, left)
			}
			return h.text(hex.EncodeToString(b))
		}
		out := []any{}
		for i := range r.Len() {
			if i == maxItems || *left <= 0 {
				out = append(out, "(cut)")
				break
			}
			out = append(out, h.value(key, r.Index(i).Interface(), depth+1, left))
		}
		return out
	case reflect.String:
		return h.str(key, r.String(), depth, left)
	}
	return h.text(fmt.Sprint(v)) // functions, channels, complex numbers
}

// str cleans a text by what it is: an internet address, JSON, or a sentence.
func (h handler) str(key, s string, depth int, left *int) any {
	if addrs[strings.ToLower(key)] {
		return Network(s)
	}
	if t := strings.TrimSpace(s); len(t) <= maxRead && (strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[")) {
		var v any
		d := json.NewDecoder(strings.NewReader(t))
		d.UseNumber()
		if d.Decode(&v) == nil && !d.More() {
			return h.value(key, v, depth+1, left)
		}
	}
	switch strings.ToLower(key) {
	case "error", "err", "errorverbose":
		return h.ids.text(s, maxError)
	}
	return h.text(s)
}

func unprintable(r rune) bool { return unicode.IsControl(r) && !strings.ContainsRune("\n\r\t", r) }
