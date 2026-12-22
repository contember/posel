// Package e2e builds the program and runs it against local mocks. Set POSEL_BIN to test a binary that is already built.
package e2e

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/textproto"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	roleWeb    = "arn:aws:iam::123456789012:role/app-web"
	roleOther  = "arn:aws:iam::123456789012:role/other"
	issuer     = "https://issuer.example.com"
	audience   = "posel"
	proxyHost  = "posel.example.com"
	headerWhat = "X-Posel-Result"
	headerWhy  = "X-Posel-Reason"
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// authority is a throwaway CA.
type authority struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

var serial = big.NewInt(1000)
var serialMu sync.Mutex

func nextSerial() *big.Int {
	serialMu.Lock()
	defer serialMu.Unlock()
	serial = new(big.Int).Add(serial, big.NewInt(1))
	return serial
}

func newAuthority(name string) *authority {
	key := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	tmpl := &x509.Certificate{
		SerialNumber: nextSerial(), Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der := must(x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key))
	return &authority{must(x509.ParseCertificate(der)), key}
}

func (a *authority) pem() string { return pemOf("CERTIFICATE", a.cert.Raw) }

func pemOf(kind string, der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}))
}

type leaf struct{ cert, key string }

func (l leaf) pair() tls.Certificate { return must(tls.X509KeyPair([]byte(l.cert), []byte(l.key))) }

// issue signs a certificate for DNS names, or for one URI when the name has a scheme.
func (a *authority) issue(life time.Duration, names ...string) leaf {
	key := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	tmpl := &x509.Certificate{
		SerialNumber: nextSerial(), Subject: pkix.Name{CommonName: names[0]}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(life),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	for _, n := range names {
		if strings.Contains(n, "://") {
			tmpl.URIs = append(tmpl.URIs, must(url.Parse(n)))
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, n)
		}
	}
	der := must(x509.CreateCertificate(rand.Reader, tmpl, a.cert, key.Public(), a.key))
	return leaf{pemOf("CERTIFICATE", der), pemOf("PRIVATE KEY", must(x509.MarshalPKCS8PrivateKey(key)))}
}

// world is one test's PKI, secrets, mocks and processes.
type world struct {
	t         *testing.T
	dir       string
	servers   *authority
	admins    *authority
	idKey     *ecdsa.PrivateKey
	addresses map[string]string

	mu      sync.Mutex
	secrets []string
	seen    []string
}

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{
		t: t, dir: t.TempDir(), servers: newAuthority("servers"), admins: newAuthority("admins"),
		idKey: must(ecdsa.GenerateKey(elliptic.P384(), rand.Reader)), addresses: map[string]string{},
	}
	w.file("servers.pem", w.servers.pem())
	keys := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: w.idKey.Public(), KeyID: "k1", Algorithm: "ES384", Use: "sig"}}}
	w.file("jwks.json", string(must(json.Marshal(keys))))
	if err := os.MkdirAll(filepath.Join(w.dir, "secrets"), 0o700); err != nil {
		t.Fatal(err)
	}
	w.secret("admins", w.admins.pem())
	w.serverCertificate(w.servers.issue(time.Hour, proxyHost, "localhost"))
	// Whatever a test does, no secret may have reached a log, an answer or the state.
	t.Cleanup(w.checkLeaks)
	return w
}

// serverCertificate is one secret, so the pair always changes together.
func (w *world) serverCertificate(l leaf) {
	w.bundle("posel", map[string]string{"certificate": l.cert, "key": l.key})
}

func (w *world) path(name string) string { return filepath.Join(w.dir, name) }

func (w *world) file(name, content string) string {
	w.t.Helper()
	p := w.path(name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		w.t.Fatal(err)
	}
	return p
}

// secret writes a secret where the file provider finds it and remembers its values for the leak check.
func (w *world) secret(name, value string) string {
	w.t.Helper()
	tmp := w.file("secrets/."+name, value)
	if err := os.Rename(tmp, w.path("secrets/"+name)); err != nil {
		w.t.Fatal(err)
	}
	w.never(value)
	return value
}

// bundle writes a JSON secret with several fields.
func (w *world) bundle(name string, fields map[string]string) {
	w.t.Helper()
	for _, v := range fields {
		w.never(v)
	}
	raw := string(must(json.Marshal(fields)))
	tmp := w.file("secrets/."+name, raw)
	if err := os.Rename(tmp, w.path("secrets/"+name)); err != nil {
		w.t.Fatal(err)
	}
}

// unique makes a value that cannot appear anywhere by chance.
func unique(label string) string {
	raw := make([]byte, 24)
	_, _ = rand.Read(raw)
	return label + "+/" + base64.StdEncoding.EncodeToString(raw)
}

// never registers a value that must not leave. Of a PEM only the body counts, line by line.
func (w *world) never(value string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if strings.Contains(value, "CERTIFICATE-----") {
		return
	}
	if strings.HasPrefix(value, "-----BEGIN") {
		for _, line := range strings.Split(value, "\n") {
			if len(line) == 64 && !strings.HasPrefix(line, "MI") {
				w.secrets = append(w.secrets, line)
			}
		}
		return
	}
	w.secrets = append(w.secrets, value)
}

func (w *world) saw(text string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.seen = append(w.seen, text)
}

func (w *world) checkLeaks() {
	w.mu.Lock()
	defer w.mu.Unlock()
	places := append([]string{}, w.seen...)
	states, _ := filepath.Glob(w.path("*.db"))
	for _, s := range states {
		places = append(places, string(must(os.ReadFile(s))))
	}
	for _, s := range w.secrets {
		quoted := strings.Trim(string(must(json.Marshal(s))), `"`)
		for _, p := range places {
			if strings.Contains(p, s) || strings.Contains(p, quoted) || strings.Contains(p, url.QueryEscape(s)) {
				w.t.Errorf("a secret leaked: %.12s… in %.300q", s, around(p, s))
			}
		}
	}
}

func around(text, part string) string {
	i := strings.Index(text, part)
	if i < 0 {
		return text
	}
	return text[max(0, i-150):min(len(text), i+20)]
}

// received is one request as a vendor got it.
type received struct {
	Method, URI, Host, Body string
	Header                  http.Header
	Connection              string
}

// vendor is a mock behind TLS that remembers what it received.
type vendor struct {
	*httptest.Server
	origin string

	mu  sync.Mutex
	got []received
}

func (v *vendor) requests() []received {
	v.mu.Lock()
	defer v.mu.Unlock()
	return append([]received{}, v.got...)
}

func (v *vendor) expect(t *testing.T, n int) []received {
	t.Helper()
	got := v.requests()
	if len(got) != n {
		t.Fatalf("%s received %d requests, want %d: %+v", v.origin, len(got), n, got)
	}
	return got
}

// vendor starts a mock for a host name. Bodies up to 1 MiB are remembered. Its answers are JSON unless it says otherwise.
func (w *world) vendor(host string, handler http.HandlerFunc) *vendor {
	v := &vendor{origin: "https://" + host}
	v.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		rec := received{Method: r.Method, URI: r.RequestURI, Host: r.Host, Header: r.Header.Clone(), Connection: r.RemoteAddr}
		if r.ContentLength >= 0 && r.ContentLength < 1<<20 {
			raw, _ := io.ReadAll(r.Body)
			rec.Body = string(raw)
			r.Body = io.NopCloser(bytes.NewReader(raw))
		}
		v.mu.Lock()
		v.got = append(v.got, rec)
		v.mu.Unlock()
		rw.Header().Set("Content-Type", "application/json")
		handler(rw, r)
	}))
	cert := w.servers.issue(time.Hour, host)
	v.TLS = &tls.Config{Certificates: []tls.Certificate{cert.pair()}}
	v.Config.ErrorLog = nil
	v.StartTLS()
	w.t.Cleanup(func() { v.CloseClientConnections(); v.Close() })
	w.addresses[host+":443"] = v.Listener.Addr().String()
	return v
}

func freeAddress() string {
	l := must(net.Listen("tcp", "127.0.0.1:0"))
	defer l.Close()
	return l.Addr().String()
}

// posel is a running instance.
type posel struct {
	w      *world
	cmd    *exec.Cmd
	addr   string
	manage string
	log    *syncBuffer
	exited chan struct{}
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

const noWait = "atexit_sleep_ms=0"

// program is the binary under test; TestMain sets it.
var program string

func TestMain(m *testing.M) {
	// The race detector otherwise makes every process wait a second before it ends.
	if err := os.Setenv("GORACE", noWait); err != nil {
		panic(err)
	}
	program = os.Getenv("POSEL_BIN")
	if program == "" {
		dir := must(os.MkdirTemp("", "posel-e2e-"))
		program = filepath.Join(dir, "posel")
		// With the race detector on, whatever the tests themselves run with.
		if out, err := exec.Command("go", "build", "-race", "-o", program, "../cmd/posel").CombinedOutput(); err != nil {
			fmt.Printf("build: %v\n%s", err, out)
			os.Exit(1)
		}
		code := m.Run()
		_ = os.RemoveAll(dir)
		os.Exit(code)
	}
	program = must(filepath.Abs(program))
	os.Exit(m.Run())
}

type options struct {
	name       string
	addr       string // reused after a restart
	manage     string
	management string // YAML under `management:`
	more       string // further YAML of a managed instance
	state      string // of a managed instance, a file when empty
	spec       string
	secrets    string
	providers  string // further ones beside `file`
	extra      string
	hosts      string // what the bootstrap allows; *.example.com when empty
	env        []string
	program    string // another build than the shared one
}

// indent moves a YAML block under a key.
func indent(text, by string) string {
	return by + strings.ReplaceAll(strings.TrimRight(text, "\n"), "\n", "\n"+by)
}

func (w *world) bootstrap(o *options) string {
	if o.name == "" {
		o.name = "posel"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "apiVersion: posel/v1\nkind: Bootstrap\nlogLevel: DEBUG\n")
	fmt.Fprintf(&b, "listen: %s\ntls: {certificate: 'file://posel#certificate', key: 'file://posel#key'}\n", o.addr)
	fmt.Fprintf(&b, "providers:\n  file: {module: file, root: %s}\n%s", w.path("secrets"), o.providers)
	if o.secrets == "" {
		o.secrets = "{refresh: 200ms, maxStaleness: 10s}"
	}
	fmt.Fprintf(&b, "secrets: %s\n", o.secrets)
	if o.hosts == "" {
		o.hosts = "*.example.com"
	}
	fmt.Fprintf(&b, "network:\n  allowedHosts: ['%s']\n  allowPrivate: [127.0.0.0/8]\n  roots: %s\n  addresses:\n", o.hosts, w.path("servers.pem"))
	for host, addr := range w.addresses {
		fmt.Fprintf(&b, "    '%s': '%s'\n", host, addr)
	}
	b.WriteString("    'unused.example.com:443': '127.0.0.1:1'\n")
	if o.spec != "" {
		fmt.Fprintf(&b, "spec: %s\n", w.file(o.name+".spec.yaml", o.spec))
	}
	if o.management != "" {
		fmt.Fprintf(&b, "management:\n%s\n", indent(o.management, "  "))
	}
	b.WriteString(o.extra)
	return w.file(o.name+".yaml", b.String())
}

func (w *world) start(o options) *posel {
	w.t.Helper()
	if o.addr == "" {
		o.addr = freeAddress()
	}
	config := w.bootstrap(&o)
	p := &posel{w: w, addr: o.addr, manage: o.manage, log: &syncBuffer{}, exited: make(chan struct{})}
	p.cmd = exec.Command(cmp.Or(o.program, program), "run", "--config", config)
	p.cmd.Env = append([]string{"GORACE=" + noWait, "HOME=" + w.dir, "PATH=" + os.Getenv("PATH"), "HTTPS_PROXY=http://127.0.0.1:9"}, o.env...)
	p.cmd.Stdout, p.cmd.Stderr = p.log, p.log
	if err := p.cmd.Start(); err != nil {
		w.t.Fatal(err)
	}
	go func() { _ = p.cmd.Wait(); close(p.exited) }()
	w.t.Cleanup(func() {
		p.stop()
		w.saw(p.log.String())
		if strings.Contains(p.log.String(), "DATA RACE") {
			w.t.Errorf("a data race in %s", o.name)
		}
		if w.t.Failed() {
			w.t.Logf("log of %s:\n%s", o.name, tail(p.log.String(), 6000))
		}
	})
	eventually(w.t, "posel listens", func() bool {
		select {
		case <-p.exited:
			w.t.Fatalf("posel ended:\n%s", tail(p.log.String(), 3000))
		default:
		}
		c, err := net.DialTimeout("tcp", o.addr, 100*time.Millisecond)
		if err == nil {
			c.Close()
		}
		return err == nil
	})
	return p
}

func tail(s string, n int) string { return s[max(0, len(s)-n):] }

func (p *posel) stop() {
	_ = p.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-p.exited:
	case <-time.After(5 * time.Second):
		_ = p.cmd.Process.Kill()
		<-p.exited
	}
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out: %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

type claims = map[string]any

// identityToken is what the platform's token service would sign for a role.
func (w *world) identityToken(change claims) string {
	now := time.Now()
	c := claims{"iss": issuer, "aud": audience, "sub": roleWeb, "iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix()}
	for k, v := range change {
		c[k] = v
	}
	signer := must(jose.NewSigner(jose.SigningKey{Algorithm: jose.ES384, Key: jose.JSONWebKey{Key: w.idKey, KeyID: "k1"}}, nil))
	return must(jwt.Signed(signer).Claims(c).Serialize())
}

// answer is what the application got.
type answer struct {
	status int
	result string
	reason string
	header http.Header
	body   string
	err    error
}

func (a answer) String() string {
	return fmt.Sprintf("status %d result %q reason %q err %v body %.200q", a.status, a.result, a.reason, a.err, a.body)
}

func (a answer) want(t *testing.T, status int, result, reason string) answer {
	t.Helper()
	if a.err != nil || a.status != status || a.result != result || a.reason != reason {
		t.Fatalf("got %s; want %d %q %q", a, status, result, reason)
	}
	return a
}

func (a answer) refused(t *testing.T, reason string) {
	t.Helper()
	if a.err != nil || a.result != "refused" || a.reason != reason {
		t.Fatalf("got %s; want refused %q", a, reason)
	}
}

type ask struct {
	method, host, uri, body string
	header                  map[string]string
	anonymous               bool
	reader                  io.Reader
}

// client opens a connection to this instance whatever the URL says.
func (p *posel) client() *http.Client {
	pool := x509.NewCertPool()
	pool.AddCert(p.w.servers.cert)
	config := &tls.Config{RootCAs: pool, ServerName: proxyHost}
	return &http.Client{
		Timeout:       30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{TLSClientConfig: config, DisableCompression: true, ExpectContinueTimeout: 30 * time.Second, DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, p.addr)
		}},
	}
}

func (p *posel) request(a ask) *http.Request {
	var body io.Reader
	if a.body != "" {
		body = strings.NewReader(a.body)
	}
	if a.reader != nil {
		body = a.reader
	}
	req := must(http.NewRequest(a.method, "https://"+proxyHost, body))
	path, query, has := strings.Cut(a.uri, "?")
	req.URL.Opaque, req.URL.RawQuery, req.URL.ForceQuery = path, query, has
	req.Host = a.host
	if a.body != "" && strings.HasPrefix(a.body, "{") {
		req.Header.Set("Content-Type", "application/json")
	}
	if !a.anonymous {
		req.Header.Set("Authorization", "Bearer "+p.w.identityToken(nil))
	}
	for k, v := range a.header {
		req.Header[k] = []string{v}
	}
	return req
}

// call sends one request as the application would.
func (p *posel) call(a ask) answer {
	c := p.client()
	defer c.CloseIdleConnections()
	req := p.request(a)
	// An interim answer is an answer too.
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{Got1xxResponse: func(_ int, h textproto.MIMEHeader) error {
		p.w.saw(fmt.Sprint(h))
		return nil
	}}))
	res, err := c.Do(req)
	if err != nil {
		return answer{err: err}
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(res.Body)
	var head bytes.Buffer
	_ = res.Header.Write(&head)
	p.w.saw(head.String() + "\n" + string(raw))
	return answer{res.StatusCode, res.Header.Get(headerWhat), res.Header.Get(headerWhy), res.Header, string(raw), err}
}

func (p *posel) get(host, uri string) answer { return p.call(ask{method: "GET", host: host, uri: uri}) }

func (p *posel) post(host, uri, body string) answer {
	return p.call(ask{method: "POST", host: host, uri: uri, body: body})
}

// specHead is the part most specs share: one trust and one caller.
func (w *world) specHead() string {
	return `apiVersion: posel/v1
trust:
  platform: {module: token, issuer: ` + issuer + `, audience: ` + audience + `, keys: ` + w.path("jwks.json") + `}
principals:
  web: {identities: [{trust: platform, subject: "` + roleWeb + `"}]}
`
}

func respond(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}
