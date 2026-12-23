package jwks

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"errors"
	latticegate "github.com/BetaBots-LLC/latticegate/go"
	"github.com/BetaBots-LLC/latticegate/go/internal/advice"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type issuerServer struct {
	*httptest.Server
	fetches atomic.Int32
	mu      sync.Mutex
	status  int
	body    string
	delay   time.Duration
}

func newIssuerServer(t *testing.T, body string) *issuerServer {
	s := &issuerServer{status: 200, body: body}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.fetches.Add(1)
		s.mu.Lock()
		status, body, delay := s.status, s.body, s.delay
		s.mu.Unlock()
		time.Sleep(delay)
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/jwks.json", http.StatusFound)
			return
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *issuerServer) set(status int, body string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.status, s.body = status, body
}

func keySet(t *testing.T, keys ...*latticegate.PrivateKey) string {
	t.Helper()
	var public []*latticegate.PublicKey
	for _, key := range keys {
		public = append(public, key.PublicKey())
	}
	text, err := latticegate.NewJWKSet(public...).MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	return string(text)
}

func newKey(t *testing.T) *latticegate.PrivateKey {
	key, err := latticegate.GenerateKey(latticegate.MLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestURLRules(t *testing.T) {
	for raw, ok := range map[string]bool{
		"https://id.example.com/.well-known/jwks.json": true,
		"http://localhost:3000/jwks":                   true,
		"http://127.0.0.1/jwks":                        true,
		"http://127.1.2.3/jwks":                        true,
		"http://[::1]:8080/jwks":                       true,
		"http://id.example.com/jwks":                   false,
		"https://user:secret@id.example.com/jwks":      false,
		"ftp://id.example.com/jwks":                    false,
		"/jwks.json":                                   false,
		"id.example.com/jwks":                          false,
	} {
		_, err := New(raw, nil)
		checkAdvice(t, err)
		if (err == nil) != ok {
			t.Errorf("%s: %v", raw, err)
		}
		if err != nil && latticegate.CodeOf(err) != latticegate.CodeConfiguration {
			t.Errorf("%s: code %s", raw, latticegate.CodeOf(err))
		}
	}
	if _, err := New("http://id.example.com/jwks", &Options{DangerouslyAllowHTTP: true}); err != nil {
		t.Errorf("DangerouslyAllowHTTP: %v", err)
	}
	for name, options := range map[string]Options{
		"max age over a day":       {MaxAge: 25 * time.Hour},
		"cool-down under a second": {Cooldown: time.Millisecond},
		"cool-down over max age":   {MaxAge: 10 * time.Second, Cooldown: 20 * time.Second},
		"timeout over cool-down":   {Timeout: time.Minute},
		"max age under cool-down":  {MaxAge: 10 * time.Second},
	} {
		_, err := New("https://id.example.com/jwks", &options)
		checkAdvice(t, err)
		if latticegate.CodeOf(err) != latticegate.CodeConfiguration {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestCachesRefreshesAndNeverUsesAnExpiredSet(t *testing.T) {
	key := newKey(t)
	server := newIssuerServer(t, keySet(t, key))
	c := &clock{t: time.Unix(1_767_225_600, 0)}
	remote, err := New(server.URL+"/jwks.json", &Options{Now: c.now})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	first, err := remote.CurrentKeys(ctx)
	if err != nil || first.Len() != 1 {
		t.Fatalf("%v %v", first, err)
	}
	c.advance(time.Minute)
	if again, _ := remote.CurrentKeys(ctx); again != first || server.fetches.Load() != 1 {
		t.Errorf("a fresh set was fetched again: %d fetches", server.fetches.Load())
	}
	// In the last part of the lifetime (300 s - min(60 s, 150 s) = 240 s), one
	// request waits for an early refresh.
	c.advance(3 * time.Minute)
	if _, err := remote.CurrentKeys(ctx); err != nil || server.fetches.Load() != 2 {
		t.Errorf("no early refresh: %d fetches, %v", server.fetches.Load(), err)
	}
	// An outage: the set is used until it expires, then refused. The early
	// refresh at 299 s fails, and starts the cool-down.
	server.set(502, "down")
	c.advance(299 * time.Second)
	if _, err := remote.CurrentKeys(ctx); err != nil {
		t.Errorf("the still-current set was not used: %v", err)
	}
	c.advance(2 * time.Second)
	_, err = remote.CurrentKeys(ctx)
	if latticegate.CodeOf(err) != latticegate.CodeJWKSUnavailable || !strings.Contains(err.Error(), "answered 502") {
		t.Fatalf("an expired set was used, or the error is wrong: %v", err)
	}
	if got := remote.RetryAfter(); got != 28*time.Second {
		t.Errorf("Retry-After %s", got)
	}
	fetches := server.fetches.Load()
	c.advance(10 * time.Second)
	_, err = remote.CurrentKeys(ctx)
	if !strings.Contains(fmt.Sprint(err), "not retried for another 18 s") || server.fetches.Load() != fetches {
		t.Errorf("fetched within the cool-down: %v", err)
	}
	server.set(200, keySet(t, key))
	c.advance(19 * time.Second)
	if _, err := remote.CurrentKeys(ctx); err != nil {
		t.Errorf("not fetched after the cool-down: %v", err)
	}
}

func TestUnknownKidFetchesOncePerCooldown(t *testing.T) {
	key := newKey(t)
	server := newIssuerServer(t, keySet(t, key))
	c := &clock{t: time.Unix(1_767_225_600, 0)}
	remote, _ := New(server.URL+"/jwks.json", &Options{Now: c.now})
	ctx := context.Background()
	set, _ := remote.CurrentKeys(ctx)
	rotated := newKey(t)
	server.set(200, keySet(t, key, rotated))
	fresh, err := remote.RefreshKeys(ctx, set)
	if err != nil || fresh == set || fresh.Len() != 2 {
		t.Fatalf("the rotation was not picked up: %v", err)
	}
	for i := 0; i < 5; i++ {
		if again, _ := remote.RefreshKeys(ctx, fresh); again != fresh {
			t.Errorf("fetched again within the cool-down")
		}
	}
	if server.fetches.Load() != 2 {
		t.Errorf("%d fetches", server.fetches.Load())
	}
	c.advance(31 * time.Second)
	if _, err := remote.RefreshKeys(ctx, fresh); err != nil || server.fetches.Load() != 3 {
		t.Errorf("not fetched after the cool-down: %d", server.fetches.Load())
	}
}

func TestOneFetchAtATime(t *testing.T) {
	server := newIssuerServer(t, keySet(t, newKey(t)))
	server.delay = 100 * time.Millisecond
	remote, _ := New(server.URL+"/jwks.json", nil)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := remote.CurrentKeys(context.Background()); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if server.fetches.Load() != 1 {
		t.Errorf("%d fetches for 20 concurrent requests", server.fetches.Load())
	}
}

func TestRefusesSetsItCannotUse(t *testing.T) {
	key := newKey(t)
	public, _ := key.PublicKey().MarshalJSON()
	private, _ := key.MarshalPrivateJWK()
	var many []string
	for i := 0; i < 33; i++ {
		many = append(many, `{"kty":"EC"}`)
	}
	for name, body := range map[string]string{
		"not JSON":             "<html>",
		"not UTF-8":            "{\"keys\":[\"\xff\"]}",
		"duplicate member":     `{"keys":[],"keys":[` + string(public) + `]}`,
		"no keys array":        `{"key":[]}`,
		"33 keys":              `{"keys":[` + strings.Join(many, ",") + `]}`,
		"private key material": `{"keys":[` + string(public) + `,` + string(private) + `]}`,
		"symmetric key":        `{"keys":[` + string(public) + `,{"kty":"oct","k":"AAAA"}]}`,
		"only classical keys":  `{"keys":[{"kty":"EC","crv":"P-256","x":"AA","y":"AA"}]}`,
		"empty":                `{"keys":[]}`,
		"two keys, one kid":    `{"keys":[` + string(public) + `,` + string(public) + `]}`,
		"too large":            `{"keys":[],"pad":"` + strings.Repeat("a", MaxBodyBytes) + `"}`,
	} {
		server := newIssuerServer(t, body)
		remote, _ := New(server.URL+"/jwks.json", nil)
		_, err := remote.CurrentKeys(context.Background())
		checkAdvice(t, err)
		if latticegate.CodeOf(err) != latticegate.CodeJWKSInvalid {
			t.Errorf("%s: %v", name, err)
		}
		if err != nil && strings.Contains(err.Error(), "AAAA") {
			t.Errorf("%s: the error shows key material", name)
		}
	}
	server := newIssuerServer(t, `{"keys":[{"kty":"EC","crv":"P-256","x":"AA","y":"AA"},`+string(public)+`]}`)
	remote, _ := New(server.URL+"/jwks.json", nil)
	if set, err := remote.CurrentKeys(context.Background()); err != nil || set.Len() != 1 {
		t.Errorf("a classical key beside an ML-DSA key: %v", err)
	}
}

func TestRedirectsOnlyWhenAllowedAndOnTheSameOrigin(t *testing.T) {
	server := newIssuerServer(t, keySet(t, newKey(t)))
	remote, _ := New(server.URL+"/redirect", nil)
	if _, err := remote.CurrentKeys(context.Background()); latticegate.CodeOf(err) != latticegate.CodeJWKSUnavailable ||
		!strings.Contains(err.Error(), "redirect") {
		t.Errorf("a redirect was followed: %v", err)
	}
	allowed, _ := New(server.URL+"/redirect", &Options{AllowRedirects: true})
	if _, err := allowed.CurrentKeys(context.Background()); err != nil {
		t.Errorf("a same-origin redirect was refused: %v", err)
	}
	other := newIssuerServer(t, "")
	other.Config.Handler = http.RedirectHandler(server.URL+"/jwks.json", http.StatusFound)
	cross, _ := New(other.URL+"/jwks", &Options{AllowRedirects: true})
	if _, err := cross.CurrentKeys(context.Background()); latticegate.CodeOf(err) != latticegate.CodeJWKSUnavailable ||
		!strings.Contains(err.Error(), "another origin") {
		t.Errorf("a cross-origin redirect was followed: %v", err)
	}
}

func TestTimeout(t *testing.T) {
	server := newIssuerServer(t, keySet(t, newKey(t)))
	server.delay = 2 * time.Second
	remote, _ := New(server.URL+"/jwks.json", &Options{Timeout: 100 * time.Millisecond})
	started := time.Now()
	_, err := remote.CurrentKeys(context.Background())
	if latticegate.CodeOf(err) != latticegate.CodeJWKSUnavailable || time.Since(started) > time.Second {
		t.Errorf("%v after %s", err, time.Since(started))
	}
}

func TestOnErrorReportsAFailedRefreshWhileTheSetIsInUse(t *testing.T) {
	server := newIssuerServer(t, keySet(t, newKey(t)))
	c := &clock{t: time.Unix(1_767_225_600, 0)}
	reported := make(chan error, 1)
	remote, _ := New(server.URL+"/jwks.json", &Options{Now: c.now, OnError: func(err error) { reported <- err }})
	_, _ = remote.CurrentKeys(context.Background())
	server.set(500, "")
	c.advance(250 * time.Second)
	if _, err := remote.CurrentKeys(context.Background()); err != nil {
		t.Errorf("the current set was not used: %v", err)
	}
	select {
	case err := <-reported:
		if latticegate.CodeOf(err) != latticegate.CodeJWKSUnavailable {
			t.Errorf("reported %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Error("the failed refresh was not reported")
	}
}

// checkAdvice holds every message to AGENTS.md rule 7: what went wrong,
// then what to do next.
func checkAdvice(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		return
	}
	var e *latticegate.Error
	if !errors.As(err, &e) {
		t.Errorf("not a *latticegate.Error: %v", err)
		return
	}
	advice.Check(t, e.Message)
}

// By default the keys are fetched from where the URL says: no proxy from
// HTTPS_PROXY, HTTP_PROXY or NO_PROXY.
func TestNoProxyFromTheEnvironment(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://proxy.invalid:3128")
	t.Setenv("HTTP_PROXY", "http://proxy.invalid:3128")
	remote, err := New("https://id.example.com/.well-known/jwks.json", nil)
	if err != nil {
		t.Fatal(err)
	}
	transport, ok := remote.client.Transport.(*http.Transport)
	if !ok || transport.Proxy != nil {
		t.Fatalf("the default transport reads a proxy: %#v", remote.client.Transport)
	}
	own := &http.Transport{Proxy: http.ProxyFromEnvironment}
	chosen, _ := New("https://id.example.com/.well-known/jwks.json", &Options{Transport: own})
	if chosen.client.Transport != own {
		t.Error("Options.Transport is not used")
	}
}

// A set that holds no key of an allowed algorithm: a fixed set is refused when
// the verifier is made, a fetched one when a token is verified, both as
// ERR_CONFIGURATION (the middleware answers 500, as the npm package does;
// latticegate-tower and the Python package answer 503, docs/parity.md).
func TestASetWithNoKeyOfAnAllowedAlgorithm(t *testing.T) {
	key, err := latticegate.GenerateKey(latticegate.MLDSA87)
	if err != nil {
		t.Fatal(err)
	}
	config := latticegate.VerifierConfig{Algorithms: []latticegate.Algorithm{latticegate.MLDSA65},
		Issuer: "https://id.example.com", Audience: []string{"api"}}
	config.Keys = latticegate.NewJWKSet(key.PublicKey())
	if _, err := latticegate.NewVerifier(config); latticegate.CodeOf(err) != latticegate.CodeConfiguration {
		t.Errorf("a fixed set: %v", err)
	}
	server := newIssuerServer(t, keySet(t, key))
	set, err := New(server.URL+"/jwks.json", nil)
	if err != nil {
		t.Fatal(err)
	}
	config.Keys = set
	verifier, err := latticegate.NewVerifier(config)
	if err != nil {
		t.Fatal(err)
	}
	token, err := latticegate.Sign(key, map[string]any{"iss": "https://id.example.com", "aud": "api", "sub": "u"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = verifier.Verify(context.Background(), token); latticegate.CodeOf(err) != latticegate.CodeConfiguration {
		t.Errorf("a fetched set: %v", err)
	}
}
