// Package safefetch is a fetch helper with limits: an HTTP and WebSocket client
// for addresses that a user, or anybody else outside, has chosen.
//
// It connects to public addresses only. The check is made on the address really
// connected to, after DNS and again on every redirect, so a name cannot pass as
// one address and be opened as another. No proxy setting is used: a proxy would
// do the connecting, and there would be nothing left to check here.
//
// https and wss only, a time limit, a size limit, a redirect limit, and the web's
// ports, unless the Config says otherwise.
//
// Every error reads "could not be reached", whatever happened, so it can be
// passed on as it is. Detail gives the reason, for the server's own log.
package safefetch

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/coder/websocket"
)

// Defaults for the zero Config.
const (
	DefaultTimeout      = 10 * time.Second
	DefaultMaxBytes     = 1 << 20
	DefaultMaxRedirects = 3
	DefaultMaxConnBytes = 32 << 20
)

// Message is the text of every error this package returns for a fetch.
const Message = "could not be reached"

// Reasons, for errors.Is. Do not tell them to whoever chose the address: which
// one it was says something about the network the server is in.
var (
	ErrNotAllowed       = errors.New("address not allowed")
	ErrTooManyRedirects = errors.New("too many redirects")
	ErrTooLarge         = errors.New("answer too large")
	ErrNotAsked         = errors.New("switched protocols without being asked")
)

// Config sets the limits. The zero value is usable and the strictest.
type Config struct {
	// DeniedAddrs are addresses or ranges (CIDR) refused besides those that are
	// not public. List the deployment's own public addresses: a request from
	// inside to one of them may be taken for a trusted one.
	DeniedAddrs []string

	// AllowedHosts are exempt from every address rule, as "host" (the usual
	// ports) or "host:port". For a name of the deployment's own that a service
	// must open. Anyone who may choose an address can then open it too.
	AllowedHosts []string

	// AllowedAddrs are addresses or ranges that may be opened though they are not
	// public, on any port: for tests, and for a self-hoster's own network.
	// DeniedAddrs wins over it.
	AllowedAddrs []string

	// AllowHTTP permits http and ws besides https and wss.
	AllowHTTP bool

	// AllowedPorts replaces the usual ports: 443, and 80 with AllowHTTP.
	AllowedPorts []int
	// AnyPort lifts the port rule. For relays, which run on all kinds of ports.
	AnyPort bool

	// Timeout is for the whole fetch, body included. For a WebSocket it is for
	// opening it. Zero means DefaultTimeout.
	Timeout time.Duration
	// MaxBytes limits an answer's body as the caller reads it (unpacked), and a
	// single WebSocket message. Zero means DefaultMaxBytes.
	MaxBytes int64
	// MaxConnBytes limits all that one WebSocket connection may receive, whatever
	// library reads it; the connection ends there. Zero means
	// DefaultMaxConnBytes, negative no limit, for a subscription that stays open.
	MaxConnBytes int64
	// MaxRedirects: zero means DefaultMaxRedirects, negative none.
	MaxRedirects int
}

// Client fetches within the limits of its Config. Safe for concurrent use.
type Client struct {
	timeout      time.Duration
	maxBytes     int64
	maxConnBytes int64 // negative: no limit
	maxRedirects int
	allowHTTP    bool
	anyPort      bool
	ports        []uint16
	denied       []netip.Prefix
	allowed      []netip.Prefix
	hosts        map[string]bool // "host:port"

	resolver  *net.Resolver // tests only
	transport http.RoundTripper
}

// New returns a Client, or an error naming the setting that is wrong: a rule that
// cannot be read must not be dropped quietly.
func New(cfg Config) (*Client, error) {
	c := &Client{
		timeout:      cfg.Timeout,
		maxBytes:     cfg.MaxBytes,
		maxConnBytes: cfg.MaxConnBytes,
		maxRedirects: cfg.MaxRedirects,
		allowHTTP:    cfg.AllowHTTP,
		anyPort:      cfg.AnyPort,
		hosts:        map[string]bool{},
	}
	if c.timeout < 0 || c.maxBytes < 0 {
		return nil, errors.New("safefetch: Timeout and MaxBytes may not be negative")
	}
	if c.timeout == 0 {
		c.timeout = DefaultTimeout
	}
	if c.maxBytes == 0 {
		c.maxBytes = DefaultMaxBytes
	}
	if c.maxConnBytes == 0 {
		c.maxConnBytes = DefaultMaxConnBytes
	}
	if c.maxRedirects == 0 {
		c.maxRedirects = DefaultMaxRedirects
	}

	ports := cfg.AllowedPorts
	if len(ports) == 0 {
		ports = []int{443}
		if cfg.AllowHTTP {
			ports = append(ports, 80)
		}
	}
	for _, p := range ports {
		if p < 1 || p > 65535 {
			return nil, fmt.Errorf("safefetch: AllowedPorts: %d is not a port", p)
		}
		c.ports = append(c.ports, uint16(p))
	}

	var err error
	if c.denied, err = prefixes("DeniedAddrs", cfg.DeniedAddrs); err != nil {
		return nil, err
	}
	if c.allowed, err = prefixes("AllowedAddrs", cfg.AllowedAddrs); err != nil {
		return nil, err
	}
	for _, entry := range cfg.AllowedHosts {
		host, port, err := net.SplitHostPort(entry)
		if err != nil {
			host, port = entry, ""
		}
		if host = cleanHost(host); host == "" || strings.ContainsAny(host, "/:*@ ") {
			return nil, fmt.Errorf("safefetch: AllowedHosts: %q is not a host or host:port", entry)
		}
		if port == "" {
			for _, p := range c.ports {
				c.hosts[net.JoinHostPort(host, strconv.Itoa(int(p)))] = true
			}
			continue
		}
		if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
			return nil, fmt.Errorf("safefetch: AllowedHosts: %q has no valid port", entry)
		}
		c.hosts[net.JoinHostPort(host, port)] = true
	}

	c.transport = &http.Transport{
		Proxy:                  nil, // see the package comment
		DialContext:            c.dial,
		TLSHandshakeTimeout:    c.timeout,
		ResponseHeaderTimeout:  c.timeout,
		ExpectContinueTimeout:  time.Second,
		MaxResponseHeaderBytes: 64 << 10,
		MaxIdleConns:           32,
		IdleConnTimeout:        30 * time.Second,
	}
	return c, nil
}

func prefixes(setting string, entries []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, entry := range entries {
		p, err := netip.ParsePrefix(entry)
		if err != nil {
			ip, ipErr := netip.ParseAddr(entry)
			if ipErr != nil || ip.Zone() != "" {
				return nil, fmt.Errorf("safefetch: %s: %q is not an address or range", setting, entry)
			}
			p = netip.PrefixFrom(ip, ip.BitLen())
		}
		// Addresses are compared unmapped, so a range written as ::ffff:… would
		// never match.
		if p.Addr().Is4In6() {
			if p.Bits() < 96 {
				return nil, fmt.Errorf("safefetch: %s: %q is not an address or range", setting, entry)
			}
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

func contains(list []netip.Prefix, ip netip.Addr) bool {
	return slices.ContainsFunc(list, func(p netip.Prefix) bool { return p.Contains(ip) })
}

func cleanHost(host string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
}

// Get fetches rawURL. The caller closes the body. Reading more than MaxBytes of
// it fails with ErrTooLarge. The status is the caller's to judge.
func (c *Client) Get(ctx context.Context, rawURL string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, unreachable(err)
	}
	return c.Do(req)
}

// Do sends req.
func (c *Client) Do(req *http.Request) (*http.Response, error) {
	res, err := c.HTTPClient().Do(req)
	if err != nil {
		if res != nil { // a refused redirect: the body is closed already
			_ = res.Body.Close()
		}
		return nil, unreachable(err)
	}
	if res.StatusCode != http.StatusSwitchingProtocols {
		res.Body = quietBody{res.Body}
	}
	return res, nil
}

// DialWebSocket opens a WebSocket. Timeout is for opening it only.
func (c *Client) DialWebSocket(ctx context.Context, rawURL string) (*websocket.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	conn, _, err := websocket.Dial(ctx, rawURL, &websocket.DialOptions{HTTPClient: c.HTTPClient()})
	if err != nil {
		return nil, unreachable(err)
	}
	conn.SetReadLimit(c.maxBytes)
	return conn, nil
}

// HTTPClient returns a client with the same limits for a library that wants one,
// such as go-nostr: nostr.WithHTTPClient(c.HTTPClient()). Its errors carry more
// than Message; pass them through Opaque before showing them to anybody.
func (c *Client) HTTPClient() *http.Client {
	return &http.Client{
		Transport: roundTripper{c},
		Timeout:   c.timeout,
		CheckRedirect: func(_ *http.Request, via []*http.Request) error {
			if len(via) > max(c.maxRedirects, 0) {
				return ErrTooManyRedirects
			}
			return nil // roundTripper checks where it goes
		},
	}
}

// roundTripper sees every request, redirects included.
type roundTripper struct{ c *Client }

func (t roundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := t.c.checkURL(req.URL); err != nil {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, err
	}
	res, err := t.c.transport.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	if res.StatusCode != http.StatusSwitchingProtocols {
		res.Body = &limitedBody{ReadCloser: res.Body, left: t.c.maxBytes}
		return res, nil
	}
	// From here on the body is the connection itself. A server may answer so to
	// any request, so it counts only if this one asked for a WebSocket.
	conn, ok := res.Body.(io.ReadWriteCloser)
	if !ok || !strings.EqualFold(req.Header.Get("Upgrade"), "websocket") || !strings.EqualFold(res.Header.Get("Upgrade"), "websocket") {
		_ = res.Body.Close()
		return nil, ErrNotAsked
	}
	if t.c.maxConnBytes > 0 {
		res.Body = &limitedConn{limitedBody{ReadCloser: conn, left: t.c.maxConnBytes}, conn}
	}
	return res, nil
}

// insideNames are endings that never name a public host.
var insideNames = []string{
	"localhost", "local", "localdomain", "internal", "intranet", "private", "corp", "home", "lan",
	"home.arpa", "svc", "cluster.local", "test", "invalid",
}

// checkURL refuses what can be refused by its text. What the name leads to is
// checked in control.
func (c *Client) checkURL(u *url.URL) error {
	port := u.Port()
	switch {
	case u.Scheme == "https":
		if port == "" {
			port = "443"
		}
	case u.Scheme == "http" && c.allowHTTP:
		if port == "" {
			port = "80"
		}
	default:
		return fmt.Errorf("%w: scheme %q", ErrNotAllowed, u.Scheme)
	}
	if u.User != nil {
		return fmt.Errorf("%w: it contains a user name", ErrNotAllowed)
	}
	host := cleanHost(u.Hostname())
	if c.hosts[net.JoinHostPort(host, port)] {
		return nil
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return nil // control judges it
	}
	labels := strings.Split(host, ".")
	last := labels[len(labels)-1]
	if len(labels) < 2 || strings.Trim(last, "0123456789") == "" || strings.HasPrefix(last, "0x") {
		return fmt.Errorf("%w: %q is not a public name", ErrNotAllowed, host)
	}
	for _, name := range insideNames {
		if strings.HasSuffix(host, "."+name) {
			return fmt.Errorf("%w: %q is not a public name", ErrNotAllowed, host)
		}
	}
	return nil
}

func (c *Client) dial(ctx context.Context, network, address string) (net.Conn, error) {
	d := &net.Dialer{Timeout: c.timeout, KeepAlive: 30 * time.Second, Resolver: c.resolver, Control: c.control}
	if host, port, err := net.SplitHostPort(address); err == nil && c.hosts[net.JoinHostPort(cleanHost(host), port)] {
		d.Control = nil
	}
	return d.DialContext(ctx, network, address)
}

// control runs for each connection with the address about to be opened, after
// DNS, so what is checked is what is opened.
func (c *Client) control(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("%w: %q", ErrNotAllowed, address)
	}
	ip := ap.Addr().WithZone("").Unmap()
	switch {
	case contains(c.denied, ip):
		return fmt.Errorf("%w: %s is denied by a setting", ErrNotAllowed, ip)
	case contains(c.allowed, ip):
		return nil
	case !IsPublic(ip):
		return fmt.Errorf("%w: %s is not public", ErrNotAllowed, ip)
	case !c.anyPort && !slices.Contains(c.ports, ap.Port()):
		return fmt.Errorf("%w: port %d", ErrNotAllowed, ap.Port())
	}
	return nil
}

// notPublic are the special ranges that netip's own tests do not cover.
var notPublic = mustPrefixes(
	"0.0.0.0/8",       // this network
	"100.64.0.0/10",   // shared between a provider and its customers (CGNAT)
	"192.0.0.0/24",    // protocol assignments
	"192.0.2.0/24",    // documentation
	"192.88.99.0/24",  // 6to4 relays
	"198.18.0.0/15",   // benchmarks
	"198.51.100.0/24", // documentation
	"203.0.113.0/24",  // documentation
	"240.0.0.0/4",     // reserved, and broadcast
	"2001::/23",       // protocol assignments, Teredo among them
	"2001:db8::/32",   // documentation
	"2002::/16",       // 6to4: carries an IPv4 address
	"3fff::/20",       // documentation
)

// publicV6 is all the IPv6 space given out so far. It leaves out, among others,
// the forms that carry an IPv4 address: ::/96, ::ffff:0:0:0/96 and 64:ff9b::/96.
var publicV6 = netip.MustParsePrefix("2000::/3")

func mustPrefixes(list ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(list))
	for i, s := range list {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

// IsPublic reports whether ip is an ordinary address on the public internet. An
// IPv4 address written as IPv6 (::ffff:…) is judged as the IPv4 address it is.
func IsPublic(ip netip.Addr) bool {
	ip = ip.WithZone("").Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || contains(notPublic, ip) {
		return false
	}
	return ip.Is4() || publicV6.Contains(ip)
}

// limitedBody fails once more than `left` bytes have been read.
type limitedBody struct {
	io.ReadCloser
	left int64
}

func (b *limitedBody) Read(p []byte) (int, error) {
	if b.left < 0 {
		return 0, ErrTooLarge
	}
	// One byte beyond the limit tells "too large" from "just fits".
	if int64(len(p)) > b.left+1 {
		p = p[:b.left+1]
	}
	n, err := b.ReadCloser.Read(p)
	if b.left -= int64(n); b.left < 0 {
		return n - 1, ErrTooLarge
	}
	return n, err
}

// limitedConn is limitedBody for a connection, which is written to as well.
type limitedConn struct {
	limitedBody
	io.Writer
}

// quietBody gives read errors the same text as every other.
type quietBody struct{ io.ReadCloser }

func (b quietBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil && err != io.EOF {
		err = unreachable(err)
	}
	return n, err
}

type fetchError struct{ reason error }

func (e *fetchError) Error() string { return Message }
func (e *fetchError) Unwrap() error { return e.reason }

func unreachable(err error) error { return &fetchError{err} }

// Opaque gives err the text Message. errors.Is still finds the reason.
func Opaque(err error) error {
	var known *fetchError
	if err == nil || errors.As(err, &known) && err == error(known) {
		return err
	}
	return unreachable(err)
}

// Detail returns what really happened, for the server's own log.
func Detail(err error) string {
	var e *fetchError
	if errors.As(err, &e) {
		return e.reason.Error()
	}
	if err == nil {
		return ""
	}
	return err.Error()
}
