// Package adaptercases runs the adapter kit's request cases
// (vectors/adapter-cases/cases.json, exported from the npm package's
// adapterCases) against an http.Handler served by a real net/http server on
// a loopback socket, and checks every answer as the kit's checkAdapter does:
// the status; WWW-Authenticate, Cache-Control and Retry-After exactly; the
// body; the code OnError received; that a refusal says nothing about why and
// repeats nothing of the request; and, where a value was planted in the
// request's context before the adapter, that the route saw the verified
// token instead, or did not run.
//
// The tokens are signed here, at test time, with keys made here: the file
// stores how each is made, never a signed token (vectors/README.md).
package adaptercases

import (
	"bufio"
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	latticegate "github.com/BetaBots-LLC/latticegate/go"
	"github.com/BetaBots-LLC/latticegate/go/internal/advice"
	"github.com/BetaBots-LLC/latticegate/go/internal/testmark"
	"github.com/BetaBots-LLC/latticegate/go/jwks"
	"github.com/BetaBots-LLC/latticegate/go/middleware"
)

// Format is the format this package reads.
const Format = "latticegate-adapter-cases/v1"

// KitCases is the number of cases of the adapter kit (adapterCases in
// packages/latticegate/src/testing.ts): a file with fewer is truncated, and
// every runner checks that it ran exactly this many.
const KitCases = 57

// File is vectors/adapter-cases/cases.json.
type File struct {
	Format  string `json:"format"`
	Fixture struct {
		Issuer   string   `json:"issuer"`
		Audience string   `json:"audience"`
		Scopes   []string `json:"scopes"`
		Path     string   `json:"path"`
		Subject  string   `json:"subject"`
		JWKSURI  string   `json:"jwksUri"`
		Outage   struct {
			JWKSStatus     int `json:"jwksStatus"`
			AdvanceSeconds int `json:"advanceSeconds"`
			AfterSeconds   int `json:"afterSeconds"`
		} `json:"outage"`
	} `json:"fixture"`
	RefusalMustNotContain []string `json:"refusalMustNotContain"`
	Keys                  map[string]struct {
		Algorithm latticegate.Algorithm `json:"algorithm"`
		Published bool                  `json:"published"`
	} `json:"keys"`
	Tokens map[string]TokenSpec `json:"tokens"`
	Cases  []Case               `json:"cases"`
}

// TokenSpec says how one token is made.
type TokenSpec struct {
	Key       string           `json:"key"`
	Header    map[string]any   `json:"header"`
	Claims    map[string]any   `json:"claims"`
	Times     map[string]int64 `json:"times"`
	JTI       bool             `json:"jti"`
	Signature *string          `json:"signature"`
	From      string           `json:"from"`
	Change    string           `json:"change"`
}

// Case is one request and the answer it must get.
type Case struct {
	Name    string `json:"name"`
	Request struct {
		Method  string            `json:"method"`
		Path    json.RawMessage   `json:"path"`
		Headers []json.RawMessage `json:"headers"`
		Plant   any               `json:"plant"`
		Body    *string           `json:"body"`
	} `json:"request"`
	Status    int                `json:"status"`
	Headers   map[string]*string `json:"headers"`
	CheckBody bool               `json:"checkBody"`
	Body      any                `json:"body"`
	Code      *string            `json:"code"`
	Outage    bool               `json:"outage"`
}

// Load reads the case file at path (relative to the test's directory).
func Load(t testing.TB, path string) *File {
	t.Helper()
	text, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("adaptercases: %v (export it with node packages/latticegate/scripts/export-adapter-cases.mjs)", err)
	}
	var file File
	decoder := json.NewDecoder(bytes.NewReader(text))
	decoder.UseNumber()
	if err := decoder.Decode(&file); err != nil {
		t.Fatalf("adaptercases: %s: %v", path, err)
	}
	if file.Format != Format {
		t.Fatalf("adaptercases: %s has format %q; this runner reads %q", path, file.Format, Format)
	}
	if len(file.Cases) != KitCases {
		t.Fatalf("adaptercases: %s has %d cases; the kit has %d. Export it again with node "+
			"packages/latticegate/scripts/export-adapter-cases.mjs", path, len(file.Cases), KitCases)
	}
	return &file
}

// Fixture is what the adapter under test is built from: an issuer key, its
// JWK Set behind a remote set whose clock and endpoint the runner controls,
// and the middleware configuration.
type Fixture struct {
	file    *File
	keys    map[string]*latticegate.PrivateKey
	signers map[string]*mldsa.PrivateKey
	jwks    []byte
	remote  *jwks.RemoteSet
	mu      sync.Mutex
	now     time.Time
	down    bool
	errors  []latticegate.Code
	advice  []string
	planted *middleware.Auth
	seen    *middleware.Auth
	ran     bool
}

// NewFixture makes the keys and the remote key set.
func NewFixture(t testing.TB, file *File) *Fixture {
	t.Helper()
	f := &Fixture{file: file, keys: map[string]*latticegate.PrivateKey{}, signers: map[string]*mldsa.PrivateKey{},
		now: time.Now()}
	for name, spec := range file.Keys {
		// One seed, two views of the key: the module's, and crypto/mldsa's
		// for signing token parts the module would never sign.
		seed := make([]byte, latticegate.SeedSize)
		_, _ = rand.Read(seed)
		key, err := latticegate.NewPrivateKeyFromSeed(spec.Algorithm, seed)
		if err != nil {
			t.Fatal(err)
		}
		signer, err := mldsa.NewPrivateKey(mldsaParameters(spec.Algorithm), seed)
		if err != nil {
			t.Fatal(err)
		}
		f.keys[name], f.signers[name] = key, signer
	}
	var published []*latticegate.PublicKey
	for name, spec := range file.Keys {
		if spec.Published {
			published = append(published, f.keys[name].PublicKey())
		}
	}
	document, err := latticegate.NewJWKSet(published...).MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	f.jwks = document
	remote, err := jwks.New(file.Fixture.JWKSURI, &jwks.Options{Transport: transport{f}, Now: f.clock})
	if err != nil {
		t.Fatal(err)
	}
	// The one key set whose verifiers accept the cases' tokens, which carry
	// the test marker as the kit's do.
	testmark.MarkKeys(remote)
	f.remote = remote
	return f
}

func (f *Fixture) clock() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.now
}

type transport struct{ f *Fixture }

func (tr transport) RoundTrip(request *http.Request) (*http.Response, error) {
	tr.f.mu.Lock()
	down := tr.f.down
	tr.f.mu.Unlock()
	respond := func(status int, body []byte) *http.Response {
		return &http.Response{StatusCode: status, Status: strconv.Itoa(status), Proto: "HTTP/1.1", ProtoMajor: 1,
			ProtoMinor: 1, Header: http.Header{"Content-Type": {"application/json"}},
			Body: io.NopCloser(bytes.NewReader(body)), ContentLength: int64(len(body)), Request: request}
	}
	if down {
		return respond(tr.f.file.Fixture.Outage.JWKSStatus, []byte("down")), nil
	}
	if request.URL.String() != tr.f.file.Fixture.JWKSURI {
		return nil, fmt.Errorf("the fixture serves only %s", tr.f.file.Fixture.JWKSURI)
	}
	return respond(http.StatusOK, tr.f.jwks), nil
}

// Config is the middleware configuration of the adapter under test, as the
// kit's authenticatorOptions(): issuer, audience, keys, scopes and an
// OnError that records the codes.
func (f *Fixture) Config() middleware.Config {
	return middleware.Config{
		Issuer:   f.file.Fixture.Issuer,
		Audience: []string{f.file.Fixture.Audience},
		Keys:     f.remote,
		Scopes:   append([]string(nil), f.file.Fixture.Scopes...),
		OnError: func(err error, _ *http.Request) {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.errors = append(f.errors, latticegate.CodeOf(err))
			var e *latticegate.Error
			if errors.As(err, &e) {
				f.advice = append(f.advice, e.Message)
			} else {
				f.advice = append(f.advice, err.Error())
			}
		},
	}
}

// Route is the protected route: it answers {"user": <sub>} with the
// verified token from the request's context, and records what it saw.
func (f *Fixture) Route() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth, ok := middleware.FromContext(r.Context())
		f.mu.Lock()
		f.ran, f.seen = true, auth
		f.mu.Unlock()
		if !ok {
			http.Error(w, "the route ran without a verified token", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"user": auth.Claims.Subject()})
	})
}

// plant puts the case's planted value where the adapter keeps its result,
// the request's context, before the adapter runs.
func (f *Fixture) plant(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		planted := f.planted
		f.mu.Unlock()
		if planted != nil {
			r = r.WithContext(middleware.NewContext(r.Context(), planted))
		}
		next.ServeHTTP(w, r)
	})
}

// Tokens signs every token of the file, now.
func (f *Fixture) Tokens(t testing.TB) map[string]string {
	t.Helper()
	signed := map[string]string{}
	now := time.Now().Unix()
	var sign func(id string) string
	sign = func(id string) string {
		if token, ok := signed[id]; ok {
			return token
		}
		spec, ok := f.file.Tokens[id]
		if !ok {
			t.Fatalf("adaptercases: no token %q", id)
		}
		if spec.From != "" {
			token := sign(spec.From)
			switch spec.Change {
			case "signature-first-character":
				dot := strings.LastIndexByte(token, '.')
				first := byte('A')
				if token[dot+1] == 'A' {
					first = 'B'
				}
				signed[id] = token[:dot+1] + string(first) + token[dot+2:]
			case "claims":
				// The claims changed after signing: the header and the
				// signature are the original's.
				parts := strings.Split(token, ".")
				payload, err := base64.RawURLEncoding.DecodeString(parts[1])
				if err != nil {
					t.Fatal(err)
				}
				claims := map[string]any{}
				if err := json.Unmarshal(payload, &claims); err != nil {
					t.Fatal(err)
				}
				for name, value := range spec.Claims {
					claims[name] = value
				}
				changed, _ := json.Marshal(claims)
				signed[id] = parts[0] + "." + latticegate.EncodeBase64URL(changed) + "." + parts[2]
			default:
				t.Fatalf("adaptercases: unknown change %q", spec.Change)
			}
			return signed[id]
		}
		header := map[string]any{}
		for name, value := range spec.Header {
			if ref, ok := value.(map[string]any); ok {
				key := f.keys[fmt.Sprint(ref["keyIdOf"])]
				if key == nil {
					t.Fatalf("adaptercases: %s: unknown placeholder %v", id, value)
				}
				value = key.KeyID()
			}
			header[name] = value
		}
		claims := map[string]any{}
		for name, value := range spec.Claims {
			claims[name] = value
		}
		claims["iat"] = now + spec.Times["iat"]
		claims["exp"] = now + spec.Times["exp"]
		if spec.JTI {
			jti := make([]byte, 16)
			_, _ = rand.Read(jti)
			claims["jti"] = latticegate.EncodeBase64URL(jti)
		}
		var key *latticegate.PrivateKey
		if spec.Signature == nil {
			key = f.keys[spec.Key]
			if key == nil {
				t.Fatalf("adaptercases: %s: unknown key %q", id, spec.Key)
			}
			header["alg"], header["kid"] = string(key.Algorithm()), key.KeyID()
		}
		headerJSON, _ := json.Marshal(header)
		claimsJSON, _ := json.Marshal(claims)
		input := latticegate.EncodeBase64URL(headerJSON) + "." + latticegate.EncodeBase64URL(claimsJSON)
		if spec.Signature != nil {
			signed[id] = input + "." + *spec.Signature
			return signed[id]
		}
		signature, err := f.signers[spec.Key].Sign(nil, []byte(input), nil)
		if err != nil {
			t.Fatal(err)
		}
		signed[id] = input + "." + latticegate.EncodeBase64URL(signature)
		return signed[id]
	}
	for id := range f.file.Tokens {
		sign(id)
	}
	return signed
}

// Resolve turns a header value or path (a string, or a list of text and
// token parts) into its text.
func Resolve(t testing.TB, raw json.RawMessage, tokens map[string]string) string {
	t.Helper()
	var text string
	if json.Unmarshal(raw, &text) == nil {
		return text
	}
	var parts []json.RawMessage
	if err := json.Unmarshal(raw, &parts); err != nil {
		t.Fatalf("adaptercases: %s is neither text nor parts", raw)
	}
	var b strings.Builder
	for _, part := range parts {
		if json.Unmarshal(part, &text) == nil {
			b.WriteString(text)
			continue
		}
		var ref struct {
			Token string `json:"token"`
			From  *int   `json:"from"`
			To    *int   `json:"to"`
		}
		if err := json.Unmarshal(part, &ref); err != nil || tokens[ref.Token] == "" {
			t.Fatalf("adaptercases: part %s names no token", part)
		}
		token := tokens[ref.Token]
		from, to := 0, len(token)
		if ref.From != nil {
			from = *ref.From
		}
		if ref.To != nil {
			to = *ref.To
		}
		b.WriteString(token[from:to])
	}
	return b.String()
}

// Header is one header field of a request.
func Header(t testing.TB, raw json.RawMessage, tokens map[string]string) (string, string) {
	t.Helper()
	var pair []json.RawMessage
	if err := json.Unmarshal(raw, &pair); err != nil || len(pair) != 2 {
		t.Fatalf("adaptercases: header %s is not a [name, value] pair", raw)
	}
	var name string
	_ = json.Unmarshal(pair[0], &name)
	return name, Resolve(t, pair[1], tokens)
}

// Answer is what the client received.
type Answer struct {
	Status  int
	Headers map[string]string
	Body    []byte
}

// Send writes one request to addr as HTTP/1.1, byte for byte (two
// Authorization lines stay two lines; non-ASCII characters go as their
// UTF-8 bytes), and reads the answer.
func Send(addr, method, path string, headers [][2]string, body *string) (*Answer, error) {
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	var b bytes.Buffer
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n", method, path, addr)
	for _, header := range headers {
		fmt.Fprintf(&b, "%s: %s\r\n", header[0], header[1])
	}
	if body != nil {
		fmt.Fprintf(&b, "Content-Length: %d\r\n", len(*body))
	}
	b.WriteString("\r\n")
	if body != nil {
		b.WriteString(*body)
	}
	if _, err := conn.Write(b.Bytes()); err != nil {
		return nil, err
	}
	request, _ := http.NewRequest(method, "http://"+addr+path, nil)
	response, err := http.ReadResponse(bufio.NewReader(conn), request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	data, err := io.ReadAll(response.Body)
	if err != nil {
		return nil, err
	}
	headersOut := map[string]string{}
	for name, values := range response.Header {
		headersOut[strings.ToLower(name)] = strings.Join(values, ", ")
	}
	return &Answer{Status: response.StatusCode, Headers: headersOut, Body: data}, nil
}

// Run serves build(config, route) on a loopback socket and sends every
// case to it, each as a subtest. build makes the adapter under test from
// the fixture's configuration and the route it must protect.
func Run(t *testing.T, file *File, build func(config middleware.Config, route http.Handler) http.Handler) {
	fixture := NewFixture(t, file)
	handler := build(fixture.Config(), fixture.Route())
	server := httptest.NewServer(fixture.plant(handler))
	defer server.Close()
	addr := strings.TrimPrefix(server.URL, "http://")
	tokens := fixture.Tokens(t)
	ran := 0
	for _, c := range file.Cases {
		t.Run(c.Name, func(t *testing.T) {
			ran++
			fixture.runCase(t, addr, c, tokens)
		})
	}
	if ran != KitCases {
		t.Fatalf("ran %d cases; the kit has %d", ran, KitCases)
	}
}

func (f *Fixture) runCase(t *testing.T, addr string, c Case, tokens map[string]string) {
	path := Resolve(t, c.Request.Path, tokens)
	var headers [][2]string
	for _, raw := range c.Request.Headers {
		name, value := Header(t, raw, tokens)
		headers = append(headers, [2]string{name, value})
	}
	f.mu.Lock()
	f.errors, f.advice, f.ran, f.seen, f.planted = nil, nil, false, nil, nil
	if c.Request.Plant != nil {
		f.planted = plantedAuth(c.Request.Plant)
	}
	if c.Outage {
		// The cached set is past its lifetime, and the endpoint fails.
		f.down = true
		f.now = f.now.Add(time.Duration(f.file.Fixture.Outage.AdvanceSeconds) * time.Second)
	}
	f.mu.Unlock()
	answer, err := Send(addr, c.Request.Method, path, headers, c.Request.Body)
	f.mu.Lock()
	if c.Outage {
		f.down = false
		f.now = f.now.Add(time.Duration(f.file.Fixture.Outage.AfterSeconds) * time.Second)
	}
	codes, messages, ran, seen := f.errors, f.advice, f.ran, f.seen
	f.mu.Unlock()
	for _, message := range messages {
		advice.Check(t, message)
	}
	if err != nil {
		t.Fatalf("sending the request failed: %v", err)
	}
	if answer.Status != c.Status {
		t.Errorf("answered %d, expected %d", answer.Status, c.Status)
	}
	var want []latticegate.Code
	if c.Code != nil {
		want = []latticegate.Code{latticegate.Code(*c.Code)}
	}
	if !reflect.DeepEqual(codes, want) && !(len(codes) == 0 && len(want) == 0) {
		t.Errorf("OnError received %v, expected %v", codes, want)
	}
	for name, value := range c.Headers {
		actual, present := answer.Headers[name]
		if value == nil && present {
			t.Errorf("sent %s: %s, which this answer must not have", name, actual)
		}
		if value != nil && actual != *value {
			t.Errorf("sent %s: %q, expected %q", name, actual, *value)
		}
	}
	if c.CheckBody {
		var body any
		if len(answer.Body) > 0 {
			if err := json.Unmarshal(answer.Body, &body); err != nil {
				body = string(answer.Body)
			}
		}
		if !sameJSON(body, c.Body) {
			t.Errorf("answered the body %s, expected %v", answer.Body, c.Body)
		}
	}
	if c.Code != nil {
		everything := strings.ToLower(fmt.Sprintf("%d %v %s", answer.Status, answer.Headers, answer.Body))
		for _, word := range f.file.RefusalMustNotContain {
			if strings.Contains(everything, word) {
				t.Errorf("the answer says why (%q); a refusal must not", word)
			}
		}
		var sent []string
		for _, header := range headers {
			if header[0] != "content-type" {
				sent = append(sent, header[1])
			}
		}
		if c.Request.Body != nil {
			sent = append(sent, *c.Request.Body)
		}
		for _, value := range sent {
			for i := 0; i+16 <= len(value); i += 16 {
				if strings.Contains(everything, strings.ToLower(value[i:i+16])) {
					t.Errorf("the answer repeats part of the request; a refusal must not echo the request")
					break
				}
			}
		}
	}
	if c.Request.Plant != nil {
		switch {
		case c.Code == nil && (seen == nil || seen.Claims.Subject() != f.file.Fixture.Subject):
			t.Errorf("after a valid token, the route must see the verified token (sub %q), not the planted value",
				f.file.Fixture.Subject)
		case c.Code != nil && ran:
			t.Errorf("the route ran after a refusal, with %v", seen)
		}
	}
}

func mldsaParameters(alg latticegate.Algorithm) mldsa.Parameters {
	switch alg {
	case latticegate.MLDSA44:
		return mldsa.MLDSA44()
	case latticegate.MLDSA87:
		return mldsa.MLDSA87()
	default:
		return mldsa.MLDSA65()
	}
}

// plantedAuth is the kit's planted value ({claims: {sub}, scopes}) as the
// Go middleware's result type.
func plantedAuth(plant any) *middleware.Auth {
	var value struct {
		Claims map[string]any `json:"claims"`
		Scopes []string       `json:"scopes"`
	}
	text, _ := json.Marshal(plant)
	_ = json.Unmarshal(text, &value)
	return &middleware.Auth{
		VerifiedToken: &latticegate.VerifiedToken{Claims: value.Claims},
		Scopes:        value.Scopes,
	}
}

func sameJSON(a, b any) bool {
	left, _ := json.Marshal(a)
	right, _ := json.Marshal(b)
	var x, y any
	_ = json.Unmarshal(left, &x)
	_ = json.Unmarshal(right, &y)
	return reflect.DeepEqual(x, y)
}
