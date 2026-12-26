package client

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/aquarat/agent-quartermaster/internal/api"
)

// GHProxy is the local proxy `aqmas gh` gives a command (docs/GITHUB.md §3.1): an HTTP
// forward proxy on 127.0.0.1 that answers only its per-run bearer. CONNECT to one of the
// GitHub hosts is terminated with a per-run CA and every request on it is forwarded to
// aqmasd's /gh/ route with this host's client certificate and the grant; CONNECT to any
// other host is a blind tunnel. The owner's token is never here.
type GHProxy struct {
	e      *Env
	c      *APIClient
	grant  string
	bearer string
	addr   string
	ln     net.Listener
	srv    *http.Server
	ctx    context.Context
	cancel context.CancelFunc

	// placeholder is what the command gets as its GitHub token. gh will not start without
	// one; the proxy drops it from every call and it opens nothing, the proxy included.
	placeholder string

	caPEM  []byte
	leaves map[string]*tls.Certificate
	dir    string
	// CAFile is the per-run CA certificate; BundleFile the system roots plus that CA.
	CAFile, BundleFile string

	mu     sync.Mutex
	conns  map[net.Conn]bool
	hinted map[string]bool
}

// ghSystemBundles are the usual places of the system's CA bundle.
var ghSystemBundles = []string{
	"/etc/ssl/certs/ca-certificates.crt",
	"/etc/pki/tls/certs/ca-bundle.crt",
	"/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
	"/etc/ssl/ca-bundle.pem",
	"/etc/ssl/cert.pem",
}

// StartGHProxy starts the proxy for one grant. Calls it forwards run under ctx without its
// cancellation (an approval deadline must not cut a running command); Close ends them.
func (e *Env) StartGHProxy(ctx context.Context, c *APIClient, grant string) (*GHProxy, error) {
	b := make([]byte, 48)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	p := &GHProxy{e: e, c: c, grant: grant, bearer: hex.EncodeToString(b[:32]), placeholder: "aqmas_placeholder_" + hex.EncodeToString(b[32:]), leaves: map[string]*tls.Certificate{}, conns: map[net.Conn]bool{}, hinted: map[string]bool{}}
	if err := p.makeCA(e.now()); err != nil {
		return nil, err
	}
	base := ""
	if e.Getenv != nil {
		base = e.Getenv("XDG_RUNTIME_DIR")
	}
	if base == "" {
		base = os.TempDir()
	}
	dir, err := os.MkdirTemp(base, "aqmas-gh-")
	if err != nil {
		return nil, fmt.Errorf("gh: %w", err)
	}
	p.dir = dir
	fail := func(err error) (*GHProxy, error) {
		os.RemoveAll(dir)
		return nil, err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return fail(err)
	}
	p.CAFile, p.BundleFile = filepath.Join(dir, "ca.pem"), filepath.Join(dir, "bundle.pem")
	roots := []byte{}
	candidates := ghSystemBundles
	if f := envValue(e.environ(), "SSL_CERT_FILE"); f != "" {
		candidates = append([]string{f}, ghSystemBundles...) // the user's own choice of roots first
	}
	for _, f := range candidates {
		if r, err := os.ReadFile(f); err == nil && len(r) > 0 {
			roots = r
			break
		}
	}
	if err := os.WriteFile(p.CAFile, p.caPEM, 0o600); err != nil {
		return fail(err)
	}
	bundle := append(append(slices.Clone(roots), '\n'), p.caPEM...)
	if err := os.WriteFile(p.BundleFile, bundle, 0o600); err != nil {
		return fail(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fail(fmt.Errorf("gh: %w", err))
	}
	p.ln, p.addr = ln, ln.Addr().String()
	p.ctx, p.cancel = context.WithCancel(context.WithoutCancel(ctx))
	p.srv = &http.Server{Handler: p, ReadHeaderTimeout: 30 * time.Second, ErrorLog: log.New(io.Discard, "", 0),
		ConnState: func(c net.Conn, s http.ConnState) {
			p.track(c, s == http.StateNew || s == http.StateActive || s == http.StateIdle)
		}}
	go p.srv.Serve(ln)
	return p, nil
}

func envValue(env []string, name string) string {
	for i := len(env) - 1; i >= 0; i-- {
		if v, ok := strings.CutPrefix(env[i], name+"="); ok {
			return v
		}
	}
	return ""
}

func (p *GHProxy) track(c net.Conn, live bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if live {
		p.conns[c] = true
	} else {
		delete(p.conns, c)
	}
}

// URL is the HTTPS_PROXY value, with the bearer as proxy credentials.
func (p *GHProxy) URL() string { return "http://aqmas:" + p.bearer + "@" + p.addr }

// Bearer is the per-run proxy secret.
func (p *GHProxy) Bearer() string { return p.bearer }

// Placeholder is the per-run value the command gets as GH_TOKEN and GITHUB_TOKEN. It is not
// the proxy's secret: tools send that variable to hosts the proxy only tunnels and print it
// in debug output, and the proxy's secret is what keeps other local users out.
func (p *GHProxy) Placeholder() string { return p.placeholder }

// Addr is 127.0.0.1:port.
func (p *GHProxy) Addr() string { return p.addr }

// Close stops the proxy, its tunnels and calls, and removes its files.
func (p *GHProxy) Close() error {
	p.cancel()
	err := p.srv.Close()
	p.mu.Lock()
	for c := range p.conns {
		c.Close()
	}
	p.mu.Unlock()
	os.RemoveAll(p.dir)
	return err
}

// makeCA creates the per-run CA (key in memory only, name-constrained to the GitHub hosts)
// and one leaf per GitHub host.
func (p *GHProxy) makeCA(now time.Time) error {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial := func() *big.Int { n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120)); return n }
	tmpl := &x509.Certificate{
		SerialNumber: serial(), Subject: pkix.Name{CommonName: "aqmas gh per-run CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
		KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		PermittedDNSDomainsCritical: true, PermittedDNSDomains: slices.Clone(api.GitHubHosts),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return err
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		return err
	}
	p.caPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	for _, h := range api.GitHubHosts {
		lt := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: h}, DNSNames: []string{h},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		ld, err := x509.CreateCertificate(rand.Reader, lt, ca, &leafKey.PublicKey, caKey)
		if err != nil {
			return err
		}
		p.leaves[h] = &tls.Certificate{Certificate: [][]byte{ld, der}, PrivateKey: leafKey}
	}
	return nil // caKey goes out of scope here: no further certificate can be made
}

// ghError answers with GitHub's error shape so gh and git print it.
func ghError(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set(api.HeaderGHError, code)
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{"message": "aqmas " + code + ": " + msg, "documentation_url": ""})
}

func (p *GHProxy) authorized(r *http.Request) bool {
	auth, ok := strings.CutPrefix(r.Header.Get("Proxy-Authorization"), "Basic ")
	if !ok {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(auth))
	if err != nil {
		return false
	}
	user, pass, _ := strings.Cut(string(raw), ":")
	return subtle.ConstantTimeCompare([]byte(user+":"+pass), []byte("aqmas:"+p.bearer)) == 1
}

// ServeHTTP is the outer proxy: CONNECT, or a refused plain-HTTP request.
func (p *GHProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Origin") != "" {
		ghError(w, http.StatusForbidden, "bad_request", "browser requests are not accepted")
		return
	}
	if !p.authorized(r) {
		w.Header().Set("Proxy-Authenticate", `Basic realm="aqmas gh"`)
		ghError(w, http.StatusProxyAuthRequired, "unauthenticated", "missing or wrong proxy credentials (use the HTTPS_PROXY aqmas gh set)")
		return
	}
	if r.Method != http.MethodConnect {
		ghError(w, http.StatusForbidden, "refused", "plain http:// is not forwarded; use https")
		return
	}
	host, port, err := net.SplitHostPort(r.Host)
	if err != nil || host == "" || port == "" {
		ghError(w, http.StatusBadRequest, "bad_request", "CONNECT needs host:port")
		return
	}
	host = strings.ToLower(host)
	gh := slices.Contains(api.GitHubHosts, host)
	if gh && port != "443" {
		ghError(w, http.StatusForbidden, "refused", "GitHub is reached on port 443 only")
		return
	}
	var upstream net.Conn
	if !gh {
		d := net.Dialer{Timeout: 15 * time.Second}
		if upstream, err = d.DialContext(r.Context(), "tcp", r.Host); err != nil {
			ghError(w, http.StatusBadGateway, "upstream", "could not connect to "+sanitize(r.Host))
			return
		}
	}
	conn, buf, err := http.NewResponseController(w).Hijack()
	if err != nil {
		if upstream != nil {
			upstream.Close()
		}
		return
	}
	p.track(conn, true)
	if _, err := conn.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n")); err != nil {
		conn.Close()
		return
	}
	in := net.Conn(conn)
	if buf != nil && buf.Reader.Buffered() > 0 {
		in = &bufferedConn{Conn: conn, r: buf.Reader}
	}
	if !gh {
		p.tunnel(in, upstream)
		return
	}
	p.mitm(in, host)
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(x []byte) (int, error) { return b.r.Read(x) }

// tunnel splices two connections until either side ends.
func (p *GHProxy) tunnel(a, b net.Conn) {
	p.track(b, true)
	done := make(chan struct{}, 2)
	cp := func(dst, src net.Conn) {
		io.Copy(dst, src)
		if tc, ok := dst.(interface{ CloseWrite() error }); ok {
			tc.CloseWrite()
		} else {
			dst.Close()
		}
		done <- struct{}{}
	}
	go cp(a, b)
	go cp(b, a)
	<-done
	<-done
	a.Close()
	b.Close()
	p.track(a, false)
	p.track(b, false)
}

// oneConn is a listener that yields one connection, then waits until it is closed.
type oneConn struct {
	c    net.Conn
	once sync.Once
	done chan struct{}
}

func (l *oneConn) Accept() (net.Conn, error) {
	var c net.Conn
	l.once.Do(func() { c = l.c })
	if c != nil {
		return c, nil
	}
	<-l.done
	return nil, net.ErrClosed
}
func (l *oneConn) Close() error   { return nil }
func (l *oneConn) Addr() net.Addr { return l.c.LocalAddr() }

// mitm terminates TLS for a GitHub host and serves HTTP/1.1 on the connection.
func (p *GHProxy) mitm(conn net.Conn, host string) {
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
		GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
			name := strings.ToLower(h.ServerName)
			if name == "" {
				name = host
			}
			if name != host || p.leaves[name] == nil {
				return nil, errors.New("server name does not match the CONNECT host")
			}
			return p.leaves[name], nil
		},
	}
	tc := tls.Server(conn, cfg)
	l := &oneConn{c: tc, done: make(chan struct{})}
	var once sync.Once
	srv := &http.Server{
		Handler:           http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { p.forward(w, r, host) }),
		ReadHeaderTimeout: 60 * time.Second,
		ErrorLog:          log.New(io.Discard, "", 0),
		TLSNextProto:      map[string]func(*http.Server, *tls.Conn, http.Handler){},
		ConnState: func(c net.Conn, s http.ConnState) {
			if s == http.StateClosed || s == http.StateHijacked {
				once.Do(func() { close(l.done) })
			}
		},
	}
	srv.Serve(l)
	conn.Close()
	p.track(conn, false)
}

// forward sends one request from the command to aqmasd and the answer back.
func (p *GHProxy) forward(w http.ResponseWriter, r *http.Request, host string) {
	if r.Header.Get("Origin") != "" {
		ghError(w, http.StatusForbidden, "bad_request", "browser requests are not accepted")
		return
	}
	if rh := strings.ToLower(r.Host); rh != host && rh != host+":443" {
		ghError(w, http.StatusMisdirectedRequest, "bad_request", "Host does not match the connection")
		return
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
	default:
		ghError(w, http.StatusMethodNotAllowed, "bad_request", "method not allowed")
		return
	}
	path, query, _ := strings.Cut(r.RequestURI, "?")
	if !ghPathOK(path) || !ghQueryOK(query) {
		ghError(w, http.StatusBadRequest, "bad_path", "path or query not accepted")
		return
	}
	// aqmasd refuses a method override; it would never see one, since only listed headers are
	// passed on, and the call would go out with the method it was sent with.
	for _, h := range ghMethodOverrides {
		if _, ok := r.Header[h]; ok {
			ghError(w, http.StatusBadRequest, "bad_request", "method-override headers are refused")
			return
		}
	}
	p.reportDropped(r.Header)
	gc := &GHCall{Host: host, Method: r.Method, Path: path, Query: query, Header: r.Header, Grant: p.grant, ContentLength: r.ContentLength}
	if r.ContentLength != 0 || r.Header.Get("Transfer-Encoding") != "" || len(r.TransferEncoding) > 0 {
		gc.Body = r.Body
		if r.ContentLength < 0 {
			gc.ContentLength = -1
		}
	}
	ctx, cancel := context.WithCancel(p.ctx)
	defer cancel()
	go func() {
		select {
		case <-r.Context().Done():
			cancel()
		case <-ctx.Done():
		}
	}()
	resp, err := p.c.GitHubForward(ctx, gc)
	if err != nil {
		var ue *UsageError
		if errors.As(err, &ue) {
			ghError(w, http.StatusBadRequest, "bad_path", sanitize(ue.Msg))
			return
		}
		p.e.logf("gh: %s %s%s: aqmasd unreachable: %s", r.Method, host, sanitize(shortPath(path)), sanitize(err.Error()))
		ghError(w, http.StatusBadGateway, "upstream", "aqmasd unreachable")
		return
	}
	defer resp.Body.Close()
	body := io.Reader(resp.Body)
	if resp.Header.Get(api.HeaderGHError) != "" {
		// aqmasd's own refusal: small; read it to print its message, then pass it on.
		head, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<10))
		p.report(r.Method, host, path, resp.Header, head)
		body = io.MultiReader(bytes.NewReader(head), resp.Body)
	} else {
		p.report(r.Method, host, path, resp.Header, nil)
	}
	for k, v := range resp.Header {
		switch http.CanonicalHeaderKey(k) {
		case "Set-Cookie", "Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Connection", "Trailer", "Transfer-Encoding", "Upgrade":
			continue
		}
		w.Header()[k] = v
	}
	w.WriteHeader(resp.StatusCode)
	if r.Method != http.MethodHead {
		streamCopy(w, body)
	}
}

var ghMethodOverrides = []string{"X-Http-Method-Override", "X-Http-Method", "X-Method-Override"}

// ghQuietHeaders are request headers the proxy drops without a word: credentials it replaces,
// headers of the connection itself, and ones tools send that GitHub's API does not read
// (git's Pragma, gh's own cache settings).
var ghQuietHeaders = []string{"Authorization", "Cookie", "Host", "Content-Length", "Connection", "Keep-Alive", "Te", "Trailer",
	"Transfer-Encoding", "Upgrade", "Expect", "Pragma", "Cache-Control", "Accept-Language", "X-Gh-Cache-Ttl", "X-Gh-Cache-Dir"}

// reportDropped says once per run and header which request headers of a call are not sent to
// GitHub: a caller who set one (gh api -H, curl -H) would otherwise not learn why it had no
// effect.
func (p *GHProxy) reportDropped(h http.Header) {
	for name, values := range h {
		if slices.Contains(ghQuietHeaders, name) || strings.HasPrefix(name, "Proxy-") || strings.HasPrefix(name, "Sec-") {
			continue
		}
		line := ""
		switch name {
		case "Graphql-Features":
			// Names aqmas does not pass on, whatever the call (gh sends the header with REST
			// calls too, where it is dropped whole and means nothing).
			var dropped []string
			for _, v := range values {
				for _, f := range strings.Split(v, ",") {
					if f = strings.TrimSpace(f); f != "" && !slices.Contains(api.GHGraphQLFeatures, f) && !slices.Contains(dropped, f) {
						dropped = append(dropped, f)
					}
				}
			}
			if len(dropped) == 0 {
				continue
			}
			line = "gh: GraphQL-Features: " + sanitize(shortPath(strings.Join(dropped, ", "))) + " not sent to GitHub; aqmas passes on only " + strings.Join(api.GHGraphQLFeatures, ", ")
		case "Time-Zone":
			if api.GHForwardHeader("api.github.com", "/", name, values) != nil {
				continue
			}
			line = "gh: the request header Time-Zone was not sent to GitHub: its value is not one zone name such as Europe/Amsterdam"
		default:
			if api.GHForwardHeader("api.github.com", "/", name, values) != nil {
				continue
			}
			line = "gh: the request header " + sanitize(shortPath(name)) + " is not sent to GitHub; aqmas passes on only " + strings.Join(api.GHRequestHeaders, ", ")
		}
		p.mu.Lock()
		seen := p.hinted[line]
		p.hinted[line] = true
		p.mu.Unlock()
		if !seen {
			p.e.logf("%s", line)
		}
	}
}

func shortPath(p string) string {
	if len(p) > 120 {
		return p[:120] + "..."
	}
	return p
}

// report prints aqmas's refusals and warnings for the agent to see: the tool itself may
// show only "HTTP 403".
func (p *GHProxy) report(method, host, path string, h http.Header, body []byte) {
	where := method + " " + host + sanitize(shortPath(path))
	if code := h.Get(api.HeaderGHError); code != "" {
		var m struct {
			Message string `json:"message"`
		}
		_ = json.Unmarshal(body, &m)
		line := fmt.Sprintf("gh: %s refused by aqmasd (%s)", where, sanitize(code))
		if m.Message != "" {
			line += ": " + sanitize(m.Message)
		}
		if needs := h.Get(api.HeaderGHNeeds); needs != "" {
			line += "; a grant with " + sanitize(needs) + " would allow it (aqmas gh ... " + sanitize(needs) + " --why \"...\" -- COMMAND)"
		}
		p.mu.Lock()
		seen := p.hinted[line]
		p.hinted[line] = true
		p.mu.Unlock()
		if !seen {
			p.e.logf("%s", line)
		}
	}
	for _, w := range h.Values(api.HeaderGHWarning) {
		line := "gh: " + where + ": warning: " + sanitize(w)
		p.mu.Lock()
		seen := p.hinted[line]
		p.hinted[line] = true
		p.mu.Unlock()
		if !seen {
			p.e.logf("%s", line)
		}
	}
}
