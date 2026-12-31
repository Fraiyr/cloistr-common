package safefetch

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/nbd-wtf/go-nostr"
)

func mustNew(t *testing.T, cfg Config) *Client {
	t.Helper()
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// local may open this machine's 127.0.0.1, over http.
func local(cfg Config) Config {
	cfg.AllowHTTP = true
	cfg.AllowedAddrs = append(cfg.AllowedAddrs, "127.0.0.1")
	return cfg
}

func serve(t *testing.T, h http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv
}

// serveAt listens on another loopback address; Linux has all of 127.0.0.0/8.
func serveAt(t *testing.T, addr string, h http.HandlerFunc) *httptest.Server {
	t.Helper()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Skipf("cannot listen on %s: %v", addr, err)
	}
	srv := &httptest.Server{Listener: ln, Config: &http.Server{Handler: h}}
	srv.Start()
	t.Cleanup(srv.Close)
	return srv
}

func portOf(srv *httptest.Server) string {
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	return port
}

// wantRefused: refused for this reason, and the text says nothing about it.
func wantRefused(t *testing.T, err, reason error) {
	t.Helper()
	if !errors.Is(err, reason) {
		t.Fatalf("err = %v (%s), want %v", err, Detail(err), reason)
	}
	if err.Error() != Message || fmt.Sprintf("%v|%+v|%s", err, err, err) != Message+"|"+Message+"|"+Message {
		t.Errorf("the text tells more than %q: %+v", Message, err)
	}
	if Detail(err) == Message {
		t.Error("Detail tells the log nothing")
	}
}

func TestIsPublic(t *testing.T) {
	for _, s := range []string{
		"0.0.0.0", "0.1.2.3", "10.1.2.3", "100.64.1.1", "100.127.255.255", "127.0.0.1", "127.9.9.9", "169.254.169.254",
		"169.254.170.2", "172.16.5.5", "172.31.255.255", "192.0.0.1", "192.0.2.1", "192.88.99.1", "192.168.1.1", "198.18.0.1",
		"198.19.255.255", "198.51.100.1", "203.0.113.1", "224.0.0.1", "239.1.1.1", "240.0.0.1", "255.255.255.255",
		"::", "::1", "fc00::1", "fd00::1", "fdff::1", "fe80::1", "fe80::1%eth0", "fec0::1", "ff02::1", "100::1", "2001:db8::1", "3fff::1", "5f00::1",
		// IPv4 inside IPv6
		"::ffff:127.0.0.1", "::ffff:10.0.0.1", "::ffff:169.254.169.254", "::127.0.0.1", "::ffff:0:127.0.0.1",
		"64:ff9b::7f00:1", "64:ff9b::808:808", "64:ff9b:1::1", "2002:7f00:1::1", "2001:0:4136:e378::1",
	} {
		if IsPublic(netip.MustParseAddr(s)) {
			t.Errorf("%s counts as public", s)
		}
	}
	for _, s := range []string{"1.1.1.1", "8.8.8.8", "100.63.255.255", "100.128.0.1", "172.32.0.1", "::ffff:1.1.1.1", "2606:4700:4700::1111", "2a00:1450::1"} {
		if !IsPublic(netip.MustParseAddr(s)) {
			t.Errorf("%s does not count as public", s)
		}
	}
}

func TestControl(t *testing.T) {
	check := func(name string, cfg Config, want map[string]bool) {
		t.Helper()
		c := mustNew(t, cfg)
		for addr, ok := range want {
			if err := c.control("tcp", addr, nil); (err == nil) != ok || (err != nil && !errors.Is(err, ErrNotAllowed)) {
				t.Errorf("%s: %s: err = %v, want allowed = %v", name, addr, err, ok)
			}
		}
	}
	check("default", Config{}, map[string]bool{
		"93.184.216.34:443": true, "[2606:4700::1111]:443": true,
		"93.184.216.34:80": false, "93.184.216.34:6379": false, "10.0.0.1:443": false, "[fe80::1%eth0]:443": false, "example.org:443": false, "": false,
	})
	check("http", Config{AllowHTTP: true}, map[string]bool{"93.184.216.34:80": true, "93.184.216.34:443": true, "93.184.216.34:25": false})
	check("ports", Config{AllowedPorts: []int{8443}}, map[string]bool{"93.184.216.34:8443": true, "93.184.216.34:443": false})
	check("any port", Config{AnyPort: true}, map[string]bool{"93.184.216.34:7777": true, "10.0.0.1:7777": false})
	check("denied", Config{DeniedAddrs: []string{"93.184.216.34", "2606:4700::/32", "::ffff:8.8.8.8"}}, map[string]bool{
		"93.184.216.34:443": false, "[::ffff:93.184.216.34]:443": false, "[2606:4700::1111]:443": false, "8.8.8.8:443": false, "93.184.216.35:443": true,
	})
	check("allowed range, denied address in it", Config{AllowedAddrs: []string{"192.168.0.0/16"}, DeniedAddrs: []string{"192.168.1.1"}}, map[string]bool{
		"192.168.7.7:8080": true, "192.168.1.1:443": false, "10.0.0.1:443": false,
	})
}

func TestCheckURL(t *testing.T) {
	refused := func(cfg Config, list ...string) {
		t.Helper()
		for _, raw := range list {
			u, err := url.Parse(raw)
			if err != nil {
				t.Fatal(err)
			}
			if err := mustNew(t, cfg).checkURL(u); !errors.Is(err, ErrNotAllowed) {
				t.Errorf("%q: err = %v, want a refusal", raw, err)
			}
		}
	}
	accepted := func(cfg Config, list ...string) {
		t.Helper()
		for _, raw := range list {
			u, _ := url.Parse(raw)
			if err := mustNew(t, cfg).checkURL(u); err != nil {
				t.Errorf("%q: %v", raw, err)
			}
		}
	}
	accepted(Config{}, "https://example.org", "https://Example.ORG./a?b", "https://example.org:8443", "https://localhost.example.org", "https://1.1.1.1")
	refused(Config{},
		"", "/path", "http://example.org", "ftp://example.org", "file:///etc/hosts", "gopher://example.org", "https://", "https:///x",
		"https://user@example.org", "https://user:pw@example.org",
		"https://localhost", "https://LOCALHOST.", "https://a.localhost", "https://db", "https://db:5432", "https://db.internal", "https://x.svc",
		"https://x.ns.svc.cluster.local", "https://printer.local", "https://nas.lan", "https://router.home.arpa",
		"https://2130706433", "https://0x7f000001", "https://127.1", "https://1.2.3.4.5", "https://0x7f.0x0.0x0.0x1",
	)
	accepted(Config{AllowHTTP: true}, "http://example.org")
	hosts := Config{AllowedHosts: []string{"Auth.Example.internal.", "db:5432"}}
	accepted(hosts, "https://auth.example.internal", "https://AUTH.example.internal.:443", "https://db:5432")
	refused(hosts, "https://auth.example.internal:8443", "https://db", "https://x.auth.example.internal", "http://auth.example.internal")
}

func TestRefusesLoopbackBeforeConnecting(t *testing.T) {
	srv := serve(t, func(http.ResponseWriter, *http.Request) { t.Error("it was reached") })
	c := mustNew(t, Config{AllowHTTP: true, AnyPort: true})
	_, err := c.Get(context.Background(), srv.URL)
	wantRefused(t, err, ErrNotAllowed)
	_, err = c.DialWebSocket(context.Background(), "ws"+strings.TrimPrefix(srv.URL, "http"))
	wantRefused(t, err, ErrNotAllowed)
}

// resolver answers every IPv4 question with the next of these addresses, and
// then with the last one again.
func resolver(asked *atomic.Int32, answers ...string) *net.Resolver {
	return &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		here, there := net.Pipe()
		go func() {
			defer func() { _ = there.Close() }()
			size := make([]byte, 2) // a stream carries the length first
			for {
				if _, err := io.ReadFull(there, size); err != nil {
					return
				}
				q := make([]byte, int(size[0])<<8|int(size[1]))
				if _, err := io.ReadFull(there, q); err != nil {
					return
				}
				end := 12
				for q[end] != 0 {
					end += int(q[end]) + 1
				}
				end += 5
				a := append([]byte{q[0], q[1], 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0}, q[12:end]...)
				if q[end-3] == 1 { // type A
					n := int(asked.Add(1)) - 1
					ip := netip.MustParseAddr(answers[min(n, len(answers)-1)]).As4()
					a[7] = 1
					a = append(a, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4)
					a = append(a, ip[:]...)
				}
				if _, err := there.Write(append([]byte{byte(len(a) >> 8), byte(len(a))}, a...)); err != nil {
					return
				}
			}
		}()
		return here, nil
	}}
}

func TestChecksTheAddressReallyOpened(t *testing.T) {
	var reached atomic.Bool
	inside := serveAt(t, "127.0.0.2:0", func(http.ResponseWriter, *http.Request) { reached.Store(true) })
	port := portOf(inside)
	serveAt(t, "127.0.0.1:"+port, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Connection", "close") // so that the next fetch asks DNS again
		_, _ = io.WriteString(w, "outside")
	})

	var asked atomic.Int32
	c := mustNew(t, local(Config{}))
	c.resolver = resolver(&asked, "127.0.0.1", "127.0.0.2")
	res, err := c.Get(context.Background(), "http://name.example:"+port)
	if err != nil {
		t.Fatalf("the first answer is allowed: %s", Detail(err))
	}
	body, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if string(body) != "outside" {
		t.Fatalf("body = %q", body)
	}
	_, err = c.Get(context.Background(), "http://name.example:"+port)
	wantRefused(t, err, ErrNotAllowed)
	if reached.Load() || asked.Load() < 2 {
		t.Errorf("reached = %v after %d questions", reached.Load(), asked.Load())
	}

	// A name on the list may lead anywhere.
	c = mustNew(t, Config{AllowHTTP: true, AllowedHosts: []string{"name.example:" + port}, DeniedAddrs: []string{"127.0.0.2"}})
	c.resolver = resolver(&asked, "127.0.0.2")
	if res, err = c.Get(context.Background(), "http://Name.example.:"+port); err != nil {
		t.Fatalf("a listed name: %s", Detail(err))
	}
	_ = res.Body.Close()
	if !reached.Load() {
		t.Error("the listed name was not reached")
	}
}

func TestRedirects(t *testing.T) {
	inside := serveAt(t, "127.0.0.2:0", func(http.ResponseWriter, *http.Request) { t.Error("it was reached") })
	secret := strings.Replace(inside.URL, "127.0.0.2", "localhost", 1)
	srv := serve(t, func(w http.ResponseWriter, r *http.Request) {
		switch to := r.URL.Query().Get("to"); {
		case to != "":
			http.Redirect(w, r, to, http.StatusFound)
		case r.URL.Path == "/3", r.URL.Path == "/2", r.URL.Path == "/1":
			http.Redirect(w, r, "/"+string(r.URL.Path[1]-1), http.StatusFound)
		case r.URL.Path == "/loop":
			http.Redirect(w, r, "/loop", http.StatusFound)
		default:
			_, _ = io.WriteString(w, "there")
		}
	})
	c := mustNew(t, local(Config{}))
	for _, to := range []string{inside.URL, secret, "http://169.254.169.254/", "file:///etc/hosts", "https://user:pw@example.org/"} {
		_, err := c.Get(context.Background(), srv.URL+"/?to="+url.QueryEscape(to))
		wantRefused(t, err, ErrNotAllowed)
	}
	if res, err := c.Get(context.Background(), srv.URL+"/3"); err != nil {
		t.Errorf("three redirects are within the limit: %s", Detail(err))
	} else {
		_ = res.Body.Close()
	}
	_, err := c.Get(context.Background(), srv.URL+"/loop")
	wantRefused(t, err, ErrTooManyRedirects)
	_, err = mustNew(t, local(Config{MaxRedirects: -1})).Get(context.Background(), srv.URL+"/1")
	wantRefused(t, err, ErrTooManyRedirects)
}

func TestNoWayFromHTTPSToHTTP(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://example.org/", http.StatusFound)
	}))
	defer srv.Close()
	c := mustNew(t, Config{AllowedAddrs: []string{"127.0.0.1"}})
	c.transport.(*http.Transport).TLSClientConfig = srv.Client().Transport.(*http.Transport).TLSClientConfig
	_, err := c.Get(context.Background(), srv.URL)
	wantRefused(t, err, ErrNotAllowed)
	if !strings.Contains(Detail(err), `scheme "http"`) {
		t.Errorf("refused for another reason: %s", Detail(err))
	}
}

func TestIgnoresProxySettings(t *testing.T) {
	proxy := serve(t, func(http.ResponseWriter, *http.Request) { t.Error("the proxy was asked") })
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
		t.Setenv(k, proxy.URL)
	}
	c := mustNew(t, local(Config{}))
	if c.transport.(*http.Transport).Proxy != nil { // net/http reads the settings only once per process
		t.Error("a proxy is set")
	}
	_, err := c.Get(context.Background(), "http://10.0.0.1/")
	wantRefused(t, err, ErrNotAllowed)
}

func TestSizeLimit(t *testing.T) {
	srv := serve(t, func(w http.ResponseWriter, r *http.Request) {
		body := bytes.Repeat([]byte("a"), 1000)
		if r.URL.Path == "/more" {
			body = append(body, 'b')
		}
		if r.URL.Path == "/packed" {
			w.Header().Set("Content-Encoding", "gzip")
			z := gzip.NewWriter(w)
			_, _ = z.Write(bytes.Repeat([]byte("a"), 1<<20))
			_ = z.Close()
			return
		}
		_, _ = w.Write(body)
	})
	c := mustNew(t, local(Config{MaxBytes: 1000}))
	read := func(path string) ([]byte, error) {
		res, err := c.Get(context.Background(), srv.URL+path)
		if err != nil {
			t.Fatal(Detail(err))
		}
		defer func() { _ = res.Body.Close() }()
		return io.ReadAll(res.Body)
	}
	if body, err := read("/"); err != nil || len(body) != 1000 {
		t.Errorf("just within the limit: %d bytes, %v", len(body), err)
	}
	for _, path := range []string{"/more", "/packed"} {
		body, err := read(path)
		wantRefused(t, err, ErrTooLarge)
		if len(body) != 1000 {
			t.Errorf("%s: %d bytes handed out", path, len(body))
		}
	}
}

// A server that answers with a switch of protocols nobody asked for: the body
// would be the bare connection, without a limit.
func TestSwitchingProtocolsUnasked(t *testing.T) {
	for _, upgrade := range []string{"websocket", "anything", ""} {
		var sent atomic.Int64
		srv := serve(t, func(w http.ResponseWriter, _ *http.Request) {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				return
			}
			defer func() { _ = conn.Close() }()
			head := "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n"
			if upgrade != "" {
				head += "Upgrade: " + upgrade + "\r\n"
			}
			_, _ = io.WriteString(conn, head+"\r\n")
			for range 20 {
				n, err := conn.Write(make([]byte, 1<<20))
				sent.Add(int64(n))
				if err != nil {
					return
				}
			}
		})
		c := mustNew(t, local(Config{MaxBytes: 1000}))
		res, err := c.Get(context.Background(), srv.URL)
		if err == nil {
			n, _ := io.Copy(io.Discard, res.Body)
			_ = res.Body.Close()
			t.Fatalf("Upgrade %q: accepted, and %d bytes read", upgrade, n)
		}
		wantRefused(t, err, ErrNotAsked)

		// The same through a library that was given the client.
		if res, err := c.HTTPClient().Get(srv.URL); !errors.Is(err, ErrNotAsked) {
			_ = res.Body.Close()
			t.Errorf("Upgrade %q, HTTPClient: %v", upgrade, err)
		}
		srv.CloseClientConnections()
	}
}

// A WebSocket that sends without end, in messages that are each small enough.
func TestConnectionLimit(t *testing.T) {
	srv := serve(t, func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = conn.CloseNow() }()
		for range 200 {
			if conn.Write(r.Context(), websocket.MessageText, bytes.Repeat([]byte("a"), 1000)) != nil {
				return
			}
		}
		_, _, _ = conn.Read(r.Context())
	})
	at := "ws" + strings.TrimPrefix(srv.URL, "http")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	read := func(cfg Config) (total int) {
		conn, err := mustNew(t, local(cfg)).DialWebSocket(ctx, at)
		if err != nil {
			t.Fatal(Detail(err))
		}
		defer func() { _ = conn.CloseNow() }()
		for total < 200_000 {
			_, msg, err := conn.Read(ctx)
			if err != nil {
				return total
			}
			total += len(msg)
		}
		return total
	}
	if n := read(Config{MaxConnBytes: 50_000}); n < 40_000 || n > 50_000 {
		t.Errorf("%d bytes read with a limit of 50000", n)
	}
	for _, limit := range []int64{0, -1} {
		if n := read(Config{MaxConnBytes: limit}); n != 200_000 {
			t.Errorf("MaxConnBytes %d: %d bytes read, want all", limit, n)
		}
	}
	if c := mustNew(t, Config{}); c.maxConnBytes != DefaultMaxConnBytes {
		t.Errorf("default = %d", c.maxConnBytes)
	}

	// go-nostr reads through the same connection, so the limit holds there too.
	relay, err := nostr.RelayConnect(ctx, at, nostr.WithHTTPClient(mustNew(t, local(Config{MaxConnBytes: 50_000})).HTTPClient()))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = relay.Close() }()
	select {
	case <-relay.Context().Done():
	case <-ctx.Done():
		t.Error("go-nostr's connection went on past the limit")
	}
}

func TestTimeLimit(t *testing.T) {
	stop := make(chan struct{})
	srv := serve(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slowly" {
			_, _ = io.WriteString(w, "a")
			w.(http.Flusher).Flush()
		}
		<-stop
	})
	defer close(stop)
	c := mustNew(t, local(Config{Timeout: 100 * time.Millisecond}))
	start := time.Now()
	_, err := c.Get(context.Background(), srv.URL)
	wantRefused(t, err, context.DeadlineExceeded)
	res, err := c.Get(context.Background(), srv.URL+"/slowly")
	if err != nil {
		t.Fatal(Detail(err))
	}
	_, err = io.ReadAll(res.Body)
	_ = res.Body.Close()
	wantRefused(t, err, context.DeadlineExceeded)
	_, err = c.DialWebSocket(context.Background(), "ws"+strings.TrimPrefix(srv.URL, "http"))
	wantRefused(t, err, context.DeadlineExceeded)
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("took %s", d)
	}
}

// Every failure reads the same, whatever is or is not there.
func TestErrorsReadTheSame(t *testing.T) {
	closed := serve(t, nil)
	closed.Close()
	c := mustNew(t, local(Config{}))
	c.resolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("no DNS") }}
	for _, u := range []string{closed.URL, "http://10.0.0.1", "http://nobody.example", "http://db", "ftp://example.org", "http://[bad", "", "http://1.1.1.1:22"} {
		if _, err := c.Get(context.Background(), u); err == nil || err.Error() != Message {
			t.Errorf("%q: %v", u, err)
		}
		if _, err := c.DialWebSocket(context.Background(), strings.Replace(u, "http", "ws", 1)); err == nil || err.Error() != Message {
			t.Errorf("WebSocket, %q: %v", u, err)
		}
	}
	if Opaque(nil) != nil || Detail(nil) != "" {
		t.Error("no error became one")
	}
	if err := Opaque(fmt.Errorf("dial 10.0.0.1: %w", ErrNotAllowed)); err.Error() != Message || !errors.Is(err, ErrNotAllowed) || Opaque(err) != err {
		t.Errorf("Opaque = %v", err)
	}
	if err := Opaque(fmt.Errorf("inside 10.0.0.1: %w", unreachable(ErrTooLarge))); err.Error() != Message {
		t.Errorf("Opaque of a wrapped one = %v", err)
	}
}

func TestWebSocket(t *testing.T) {
	srv := serve(t, func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = conn.CloseNow() }()
		time.Sleep(300 * time.Millisecond) // longer than the time limit for opening
		_ = conn.Write(r.Context(), websocket.MessageText, []byte("hello"))
		_ = conn.Write(r.Context(), websocket.MessageText, bytes.Repeat([]byte("a"), 101))
		_, _, _ = conn.Read(r.Context())
	})
	at := "ws" + strings.TrimPrefix(srv.URL, "http")
	c := mustNew(t, local(Config{Timeout: 200 * time.Millisecond, MaxBytes: 100}))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := c.DialWebSocket(ctx, at)
	if err != nil {
		t.Fatal(Detail(err))
	}
	defer func() { _ = conn.CloseNow() }()
	if _, msg, err := conn.Read(ctx); err != nil || string(msg) != "hello" {
		t.Errorf("read %q, %v", msg, err)
	}
	if _, _, err := conn.Read(ctx); err == nil {
		t.Error("a message over the limit was read")
	}
}

// The way services open relays.
func TestWithGoNostr(t *testing.T) {
	srv := serve(t, func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = conn.CloseNow() }()
		_, _, _ = conn.Read(r.Context())
	})
	at := "ws" + strings.TrimPrefix(srv.URL, "http")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	relay, err := nostr.RelayConnect(ctx, at, nostr.WithHTTPClient(mustNew(t, local(Config{})).HTTPClient()))
	if err != nil {
		t.Fatal(err)
	}
	_ = relay.Close()
	if _, err := nostr.RelayConnect(ctx, at, nostr.WithHTTPClient(mustNew(t, Config{AllowHTTP: true}).HTTPClient())); err == nil {
		t.Error("connected to a loopback address")
	}
}

func TestNewRefusesWhatItCannotRead(t *testing.T) {
	for _, cfg := range []Config{
		{DeniedAddrs: []string{"example.org"}}, {DeniedAddrs: []string{""}}, {AllowedAddrs: []string{"10.0.0.0/33"}}, {DeniedAddrs: []string{"::ffff:0:0/64"}},
		{AllowedHosts: []string{""}}, {AllowedHosts: []string{"https://example.org"}}, {AllowedHosts: []string{"*.example.org"}}, {AllowedHosts: []string{"example.org:0"}},
		{AllowedHosts: []string{"example.org:http"}}, {AllowedPorts: []int{0}}, {AllowedPorts: []int{70000}}, {Timeout: -1}, {MaxBytes: -1},
	} {
		if _, err := New(cfg); err == nil {
			t.Errorf("%+v accepted", cfg)
		}
	}
}

func TestNewFromEnv(t *testing.T) {
	t.Setenv(EnvDeniedAddrs, "")
	if _, err := NewFromEnv(Config{}); err == nil || !strings.Contains(err.Error(), EnvDeniedAddrs) {
		t.Errorf("err = %v, want one naming %s", err, EnvDeniedAddrs)
	}
	t.Setenv(EnvDeniedAddrs, "none")
	if _, err := NewFromEnv(Config{}); err != nil {
		t.Error(err)
	}
	t.Setenv(EnvDeniedAddrs, "8.8.8.8, 2606:4700::/32")
	t.Setenv(EnvAllowedHosts, "own.example.org")
	t.Setenv(EnvAllowedAddrs, "192.168.1.0/24")
	c, err := NewFromEnv(Config{DeniedAddrs: []string{"9.9.9.9"}})
	if err != nil {
		t.Fatal(err)
	}
	for addr, ok := range map[string]bool{"8.8.8.8:443": false, "9.9.9.9:443": false, "[2606:4700::1]:443": false, "192.168.1.9:443": true, "1.1.1.1:443": true} {
		if err := c.control("tcp", addr, nil); (err == nil) != ok {
			t.Errorf("%s: %v", addr, err)
		}
	}
	if !c.hosts["own.example.org:443"] {
		t.Error("the allowed host is missing")
	}
	t.Setenv(EnvDeniedAddrs, "nonsense")
	if _, err := NewFromEnv(Config{}); err == nil {
		t.Error("a setting that cannot be read was accepted")
	}
}
