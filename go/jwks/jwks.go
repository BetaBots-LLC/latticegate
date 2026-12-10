// Package jwks fetches an issuer's JWK Set over https and keeps it
// current, with the rules of the npm package's createRemoteJwkSet and
// latticegate-tower's RemoteJwks:
//
//   - https only; plain http for exactly localhost, 127.0.0.0/8 and [::1],
//     elsewhere only with DangerouslyAllowHTTP; no user name or password in
//     the URL;
//   - no redirects, unless AllowRedirects, and then at most five, on the
//     configured origin only;
//   - one fetch at a time, shared by every request that needs it;
//   - the set is used for MaxAge (five minutes by default, at most a day),
//     refreshed early in the last part of that time, and never used past
//     MaxAge: when no current set can be had, verification fails with
//     ERR_JWKS_UNAVAILABLE rather than trusting keys the issuer may have
//     withdrawn;
//   - a token whose kid is not in the set makes it fetch again, at most once
//     per cool-down (30 seconds); failed fetches count too, so a token with a
//     made-up kid, or an issuer that is down, cannot make it fetch more often;
//   - each fetch has a timeout (five seconds), and the document is at most
//     128 KiB and 32 keys; a set that contains private or symmetric key
//     material is refused whole, as is one with two usable keys under one
//     kid or none at all (ERR_JWKS_INVALID).
//
// A *RemoteSet is a latticegate.RefreshingKeySource: pass it as the Keys
// of a latticegate.Verifier or of middleware.Config.
package jwks

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	latticegate "github.com/BetaBots-LLC/latticegate/go"
	"github.com/BetaBots-LLC/latticegate/go/internal/strictjson"
)

// Defaults and limits, the same as the npm package's and latticegate-tower's.
const (
	// DefaultMaxAge is how long a fetched set is used: five minutes.
	DefaultMaxAge = 5 * time.Minute
	// MaxMaxAge is the longest MaxAge accepted: one day. A key the issuer
	// withdraws is trusted here until the cached set expires.
	MaxMaxAge = 24 * time.Hour
	// DefaultCooldown is the shortest time between two fetches for an
	// unknown kid, and between a failed fetch and the next: 30 seconds.
	DefaultCooldown = 30 * time.Second
	// MinCooldown is the shortest cool-down accepted: one second.
	MinCooldown = time.Second
	// MaxCooldown is the longest cool-down accepted: five minutes. A token
	// signed with a key the issuer just published is refused for up to one
	// cool-down.
	MaxCooldown = 5 * time.Minute
	// DefaultTimeout is how long one fetch, redirects included, may take:
	// five seconds.
	DefaultTimeout = 5 * time.Second
	// MaxBodyBytes is the largest JWK Set document accepted: 128 KiB.
	MaxBodyBytes = 128 * 1024
	// MaxKeys is the most keys accepted in one JWK Set: 32.
	MaxKeys = 32
	// maxRedirects is the number of redirects followed with AllowRedirects.
	maxRedirects = 5
)

// Options configures a RemoteSet. The zero value is the default.
type Options struct {
	// MaxAge is how long a fetched set is used; DefaultMaxAge when zero,
	// at most MaxMaxAge.
	MaxAge time.Duration
	// Cooldown is the shortest time between fetches for unknown key IDs
	// and after a failure; DefaultCooldown when zero, from MinCooldown to
	// the lesser of MaxAge and MaxCooldown.
	Cooldown time.Duration
	// Timeout is how long one fetch may take; DefaultTimeout when zero, at
	// most Cooldown.
	Timeout time.Duration
	// AllowRedirects follows up to five redirects on the configured
	// origin. Configure the final URL instead where you can.
	AllowRedirects bool
	// DangerouslyAllowHTTP accepts a plain http URL to a host that is not
	// a loopback address: anyone on the network path could then replace
	// the issuer's keys. Only for a network you control completely.
	DangerouslyAllowHTTP bool
	// Transport makes the HTTP requests. When nil, a transport like
	// http.DefaultTransport but without a proxy: HTTPS_PROXY, HTTP_PROXY
	// and NO_PROXY are not read, so that the keys are fetched from where
	// the URL says, as latticegate-tower's fetcher and the npm package's
	// fetch do. To go through a proxy, pass a transport that uses one (for
	// example an *http.Transport with Proxy: http.ProxyFromEnvironment).
	// It must not follow redirects itself (an http.RoundTripper does not).
	Transport http.RoundTripper
	// Now is the clock; time.Now when nil.
	Now func() time.Time
	// OnError is told about a refetch that failed while the cached set was
	// still in use, which no verification reports. It must not block.
	OnError func(error)
}

// RemoteSet is an issuer's JWK Set at a URL, fetched and cached. It is safe
// for concurrent use.
type RemoteSet struct {
	target       *url.URL
	shown        string
	maxAge       time.Duration
	cooldown     time.Duration
	timeout      time.Duration
	refreshAfter time.Duration
	allowHTTP    bool
	redirects    bool
	client       *http.Client
	now          func() time.Time
	onError      func(error)

	mu           sync.Mutex
	cached       *snapshot
	inflight     *flight
	blockedUntil time.Time
	lastFailure  error
}

type snapshot struct {
	set       *latticegate.JWKSet
	fetchedAt time.Time
}

type flight struct {
	done chan struct{}
	set  *latticegate.JWKSet
	err  error
}

// New checks the URL and the options and returns a RemoteSet. Nothing is
// fetched until the first verification (or Preload).
func New(rawURL string, options *Options) (*RemoteSet, error) {
	var opts Options
	if options != nil {
		opts = *options
	}
	target, err := checkURL(rawURL, opts.DangerouslyAllowHTTP, "the JWK Set URL")
	if err != nil {
		return nil, err
	}
	maxAge := opts.MaxAge
	if maxAge == 0 {
		maxAge = DefaultMaxAge
	}
	if maxAge < time.Second || maxAge > MaxMaxAge {
		return nil, configError("MaxAge is " + maxAge.String() + "; it must be from 1s to 24h (the default, 5m, " +
			"is right for most issuers): a key the issuer withdraws is trusted until the cached set expires")
	}
	cooldown := opts.Cooldown
	ceiling := min(maxAge, MaxCooldown)
	if cooldown == 0 {
		cooldown = DefaultCooldown
		if cooldown > ceiling {
			return nil, configError("MaxAge is " + maxAge.String() + ", less than the default cool-down of 30s; " +
				"set Cooldown too (at most MaxAge)")
		}
	}
	if cooldown < MinCooldown || cooldown > ceiling {
		return nil, configError("Cooldown is " + cooldown.String() + "; it must be from 1s to " + ceiling.String() +
			" (at most MaxAge and 5m): below a second, tokens with made-up key IDs could make this service fetch in " +
			"a loop; above it, a key the issuer just published is refused for too long")
	}
	timeout := opts.Timeout
	if timeout == 0 {
		timeout = DefaultTimeout
		if timeout > cooldown {
			timeout = cooldown
		}
	}
	if timeout <= 0 || timeout > cooldown {
		return nil, configError("Timeout is " + timeout.String() + "; it must be more than zero and at most the " +
			"cool-down (" + cooldown.String() + "), so that one fetch is over before the next may start")
	}
	transport := opts.Transport
	if transport == nil {
		transport = directTransport()
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	return &RemoteSet{
		target:   target,
		shown:    displayURL(target),
		maxAge:   maxAge,
		cooldown: cooldown,
		timeout:  timeout,
		// Refresh early in the last part of the lifetime: at most two
		// tries (one per cool-down) before the set expires, never in its
		// first half.
		refreshAfter: maxAge - min(2*cooldown, maxAge/2),
		allowHTTP:    opts.DangerouslyAllowHTTP,
		redirects:    opts.AllowRedirects,
		client: &http.Client{
			Transport: transport,
			// Redirects are answered here, one hop at a time, so that each
			// target is checked.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		now:     now,
		onError: opts.OnError,
	}, nil
}

// URL returns the JWK Set URL, as configured (without a fragment).
func (s *RemoteSet) URL() string { return s.target.String() }

// Cooldown returns the cool-down.
func (s *RemoteSet) Cooldown() time.Duration { return s.cooldown }

// Preload fetches the set now, so that a broken URL shows at start-up.
func (s *RemoteSet) Preload(ctx context.Context) error {
	_, err := s.CurrentKeys(ctx)
	return err
}

// CurrentKeys returns the current set, fetching it when none is cached or
// the cached one has expired. Errors are *latticegate.Error with
// ERR_JWKS_UNAVAILABLE (nothing could be fetched) or ERR_JWKS_INVALID (what
// was fetched cannot be used).
func (s *RemoteSet) CurrentKeys(ctx context.Context) (*latticegate.JWKSet, error) {
	s.mu.Lock()
	t := s.now()
	if s.cached != nil && s.fresh(t) {
		if s.inflight == nil && t.Sub(s.cached.fetchedAt) >= s.refreshAfter && !t.Before(s.blockedUntil) {
			// This request waits for the early refresh (at most Timeout);
			// the others keep using the set. If the refresh fails, the set
			// is used only if it is still current after the wait: never
			// past MaxAge.
			f := s.start(t, false)
			s.mu.Unlock()
			set, err := wait(ctx, f)
			if err == nil {
				return set, nil
			}
			s.mu.Lock()
			defer s.mu.Unlock()
			if s.cached != nil && s.fresh(s.now()) {
				return s.cached.set, nil
			}
			return nil, err
		}
		set := s.cached.set
		s.mu.Unlock()
		return set, nil
	}
	if f := s.inflight; f != nil {
		s.mu.Unlock()
		return wait(ctx, f)
	}
	if s.lastFailure != nil && t.Before(s.blockedUntil) {
		failure := s.lastFailure
		seconds := ceilSeconds(s.blockedUntil.Sub(t))
		s.mu.Unlock()
		message := failure.Error()
		var e *latticegate.Error
		if errors.As(failure, &e) {
			message = e.Message
		}
		return nil, &latticegate.Error{Code: latticegate.CodeJWKSUnavailable, Kind: latticegate.KindUnavailable,
			Err: failure, Message: fmt.Sprintf("%s (not retried for another %d s)", message, seconds)}
	}
	f := s.start(t, false)
	s.mu.Unlock()
	return wait(ctx, f)
}

// RefreshKeys is called by a Verifier for a token whose key is not in seen:
// it returns a newer set if one is cached, waits for a fetch in progress,
// returns seen while the cool-down lasts, and otherwise fetches again (and
// starts the cool-down).
func (s *RemoteSet) RefreshKeys(ctx context.Context, seen *latticegate.JWKSet) (*latticegate.JWKSet, error) {
	s.mu.Lock()
	if s.cached != nil && s.cached.set != seen {
		set := s.cached.set
		s.mu.Unlock()
		return set, nil
	}
	if f := s.inflight; f != nil {
		s.mu.Unlock()
		return wait(ctx, f)
	}
	t := s.now()
	if t.Before(s.blockedUntil) {
		s.mu.Unlock()
		return seen, nil
	}
	f := s.start(t, true)
	s.mu.Unlock()
	return wait(ctx, f)
}

// RetryAfter is how long a client should wait before trying again after
// ERR_JWKS_UNAVAILABLE: until the next fetch is allowed, at least a
// second; the cool-down if no fetch failed yet. Package middleware sends it
// as Retry-After.
func (s *RemoteSet) RetryAfter() time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.blockedUntil.IsZero() {
		return time.Duration(ceilSeconds(s.cooldown)) * time.Second
	}
	return time.Duration(max(1, ceilSeconds(s.blockedUntil.Sub(s.now())))) * time.Second
}

// directTransport is http.DefaultTransport's configuration without its
// proxy from the environment.
func directTransport() http.RoundTripper {
	if base, ok := http.DefaultTransport.(*http.Transport); ok {
		transport := base.Clone()
		transport.Proxy = nil
		return transport
	}
	return &http.Transport{Proxy: nil, ForceAttemptHTTP2: true, TLSHandshakeTimeout: 10 * time.Second}
}

func (s *RemoteSet) fresh(t time.Time) bool {
	return t.Sub(s.cached.fetchedAt) < s.maxAge && !t.Before(s.cached.fetchedAt)
}

// start begins a fetch; s.mu is held.
func (s *RemoteSet) start(startedAt time.Time, unknownKid bool) *flight {
	if unknownKid {
		s.block(startedAt.Add(s.cooldown))
	}
	f := &flight{done: make(chan struct{})}
	s.inflight = f
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), s.timeout)
		set, err := s.download(ctx)
		cancel()
		var report func(error)
		s.mu.Lock()
		if err == nil {
			s.cached = &snapshot{set: set, fetchedAt: startedAt}
			s.lastFailure = nil
		} else {
			// A failed or refused fetch never replaces the cached set: it is
			// still used until it expires, and the failure counts toward the
			// cool-down.
			s.block(startedAt.Add(s.cooldown))
			s.lastFailure = err
			if s.onError != nil && s.cached != nil && s.fresh(s.now()) {
				report = s.onError
			}
		}
		if s.inflight == f {
			s.inflight = nil
		}
		f.set, f.err = set, err
		close(f.done)
		s.mu.Unlock()
		if report != nil {
			func() {
				// A logging hook must not change what verification sees.
				defer func() { _ = recover() }()
				report(err)
			}()
		}
	}()
	return f
}

func (s *RemoteSet) block(until time.Time) {
	if until.After(s.blockedUntil) {
		s.blockedUntil = until
	}
}

func wait(ctx context.Context, f *flight) (*latticegate.JWKSet, error) {
	select {
	case <-f.done:
		return f.set, f.err
	case <-ctx.Done():
		return nil, &latticegate.Error{Code: latticegate.CodeJWKSUnavailable, Kind: latticegate.KindUnavailable,
			Err: ctx.Err(), Message: "the request ended (" + ctx.Err().Error() + ") while the issuer's JWK Set was " +
				"being fetched; the fetch goes on for the next request"}
	}
}

func ceilSeconds(d time.Duration) int64 {
	if d <= 0 {
		return 0
	}
	return int64(math.Ceil(d.Seconds()))
}

func configError(message string) error {
	return latticegate.NewError(latticegate.CodeConfiguration, message)
}

func unavailable(message string, cause error) error {
	return &latticegate.Error{Code: latticegate.CodeJWKSUnavailable, Kind: latticegate.KindUnavailable,
		Message: message, Err: cause}
}

func (s *RemoteSet) invalid(why string) error {
	return latticegate.NewError(latticegate.CodeJWKSInvalid, "the JWK Set at "+s.shown+" "+why)
}

// download fetches and checks the set, following allowed redirects one hop
// at a time.
func (s *RemoteSet) download(ctx context.Context) (*latticegate.JWKSet, error) {
	current := s.target
	for hop := 0; ; hop++ {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, current.String(), nil)
		if err != nil {
			return nil, unavailable("GET "+displayURL(current)+" could not be made ("+err.Error()+"); check the URL", err)
		}
		request.Header.Set("Accept", "application/jwk-set+json, application/json")
		response, err := s.client.Do(request)
		if err != nil {
			if ctx.Err() != nil {
				return nil, unavailable(fmt.Sprintf("the JWK Set at %s did not arrive within %s; check that the "+
					"issuer is reachable from this server", s.shown, s.timeout), err)
			}
			return nil, unavailable("GET "+displayURL(current)+" failed ("+redact(err.Error())+"); check that the "+
				"issuer is reachable from this server", err)
		}
		switch response.StatusCode {
		case 301, 302, 303, 307, 308:
			location := response.Header.Get("Location")
			drain(response)
			if !s.redirects {
				return nil, unavailable("GET "+displayURL(current)+" answered with a redirect; configure the final URL "+
					"of the JWK Set (where the redirect leads). Only if this issuer must be reached through a redirect "+
					"on its own origin, set AllowRedirects", nil)
			}
			next, err := s.redirectTarget(current, location, hop)
			if err != nil {
				return nil, err
			}
			current = next
			continue
		case http.StatusOK:
		default:
			drain(response)
			return nil, unavailable(fmt.Sprintf("GET %s answered %d; the issuer must serve its JWK Set with status 200",
				displayURL(current), response.StatusCode), nil)
		}
		body, err := io.ReadAll(io.LimitReader(response.Body, MaxBodyBytes+1))
		_ = response.Body.Close()
		if err != nil {
			if ctx.Err() != nil {
				return nil, unavailable(fmt.Sprintf("the JWK Set at %s did not arrive within %s; check that the "+
					"issuer is reachable from this server", s.shown, s.timeout), err)
			}
			return nil, unavailable("reading the JWK Set at "+s.shown+" failed ("+redact(err.Error())+"); check that "+
				"the issuer is reachable from this server", err)
		}
		if len(body) > MaxBodyBytes {
			return nil, s.invalid(fmt.Sprintf("is larger than %d bytes; check that the URL is the issuer's jwks_uri "+
				"and that the issuer publishes only its current keys", MaxBodyBytes))
		}
		return s.validate(body)
	}
}

func drain(response *http.Response) {
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
	_ = response.Body.Close()
}

func (s *RemoteSet) redirectTarget(from *url.URL, location string, hop int) (*url.URL, error) {
	refuse := func(why string) error {
		return unavailable("GET "+displayURL(from)+" redirected "+why+"; configure the final URL of the JWK Set", nil)
	}
	if hop >= maxRedirects {
		return nil, refuse(fmt.Sprintf("more than %d times", maxRedirects))
	}
	if location == "" {
		return nil, refuse("without a Location header")
	}
	next, err := from.Parse(location)
	if err != nil {
		return nil, refuse("to a Location that is not a URL")
	}
	if !strings.EqualFold(next.Scheme, s.target.Scheme) || !sameHost(next, s.target) {
		where := "another origin"
		if next.Scheme == "http" && s.target.Scheme == "https" {
			where = "plain http"
		}
		return nil, refuse("to " + where + " (" + displayURL(next) + "), which is refused: redirects are followed on " +
			"the configured origin only")
	}
	checked, err := checkURL(next.String(), s.allowHTTP, "the redirected JWK Set URL")
	if err != nil {
		return nil, refuse("to " + displayURL(next) + ", which is refused: " + err.Error())
	}
	return checked, nil
}

func sameHost(a, b *url.URL) bool {
	port := func(u *url.URL) string {
		if p := u.Port(); p != "" {
			return p
		}
		if strings.EqualFold(u.Scheme, "https") {
			return "443"
		}
		return "80"
	}
	return strings.EqualFold(a.Hostname(), b.Hostname()) && port(a) == port(b)
}

// privateMembers carry private or symmetric key material in some key type.
var privateMembers = []string{"d", "p", "q", "dp", "dq", "qi", "k", "priv"}

// validate checks a fetched document: strict JSON (no duplicate member
// names anywhere), a keys array of at most MaxKeys entries, no private key
// material in any entry, and at least one usable ML-DSA key, no two of them
// under one kid. Entries this module cannot use (classical keys, for
// example) are skipped, as RFC 7517, Section 5 allows.
func (s *RemoteSet) validate(body []byte) (*latticegate.JWKSet, error) {
	if !utf8.Valid(body) {
		return nil, s.invalid("is not JSON (UTF-8); check that the URL is the issuer's jwks_uri")
	}
	document, err := strictjson.ParseObject(body)
	if err != nil {
		var e *strictjson.Error
		errors.As(err, &e)
		switch e.Kind {
		case strictjson.Duplicate:
			return nil, s.invalid("has a duplicate member name, so two readers could see different keys; the issuer " +
				"must publish each member once")
		case strictjson.NotObject:
			return nil, s.invalid("is not a JSON object; check that the URL is the issuer's jwks_uri")
		default:
			return nil, s.invalid("is not JSON; check that the URL is the issuer's jwks_uri")
		}
	}
	entries, ok := document["keys"].([]any)
	if !ok {
		return nil, s.invalid("has no \"keys\" array (RFC 7517, Section 5); check that the URL is the issuer's jwks_uri")
	}
	if len(entries) > MaxKeys {
		return nil, s.invalid(fmt.Sprintf("has %d keys, more than the %d accepted; the issuer must publish fewer "+
			"(retire keys whose tokens have expired)", len(entries), MaxKeys))
	}
	for index, entry := range entries {
		members, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		for _, name := range privateMembers {
			if _, present := members[name]; present {
				return nil, s.invalid(fmt.Sprintf("contains private or symmetric key material (keys[%d], %s). The "+
					"issuer is publishing a secret: treat that key as compromised and have it replaced. The whole set "+
					"is refused", index, name))
			}
		}
	}
	set, err := latticegate.ParseJWKSet(body)
	if err != nil {
		return nil, s.invalid("cannot be read (" + err.Error() + ")")
	}
	seen := map[string]bool{}
	for _, key := range set.Keys() {
		if seen[key.KeyID()] {
			return nil, s.invalid("has two keys with the kid \"" + latticegate.Sanitize(key.KeyID()) + "\"; a key ID " +
				"must name one key")
		}
		seen[key.KeyID()] = true
	}
	if set.Len() == 0 {
		var skipped []string
		for i, entry := range set.Skipped() {
			if i == 8 {
				skipped = append(skipped, fmt.Sprintf("and %d more", len(set.Skipped())-8))
				break
			}
			skipped = append(skipped, fmt.Sprintf("keys[%d] (%s)", entry.Index, entry.Reason))
		}
		have := "it is empty"
		if len(skipped) > 0 {
			have = "only " + strings.Join(skipped, ", ")
		}
		return nil, s.invalid("has no usable ML-DSA signing key (" + have + "); latticegate verifies post-quantum " +
			"tokens only, so the issuer must publish its ML-DSA public key here")
	}
	return set, nil
}

// checkURL is checkUrl of the npm package (src/keycache.ts) and check_url
// of latticegate-tower.
func checkURL(raw string, allowHTTP bool, what string) (*url.URL, error) {
	target, err := url.Parse(raw)
	if err != nil || !target.IsAbs() || target.Host == "" {
		shown := raw
		if i := strings.IndexAny(shown, "?#@"); i >= 0 {
			shown = shown[:i]
		}
		return nil, configError(what + " \"" + latticegate.Sanitize(shown) + "\" is not an absolute URL; write it " +
			"in full, such as \"https://id.example.com/.well-known/jwks.json\"")
	}
	if target.User != nil {
		return nil, configError(what + " must not contain a user name or password; the JWK Set is public")
	}
	switch strings.ToLower(target.Scheme) {
	case "https":
	case "http":
		if !allowHTTP && !isLoopback(target.Hostname()) {
			return nil, configError(what + " " + displayURL(target) + " uses http: anyone on the network path could " +
				"replace the issuer's keys and sign tokens you would accept. Use https. (http is accepted for " +
				"localhost, 127.0.0.0/8 and [::1]. Only if this service and the issuer share a network you trust " +
				"completely, there is DangerouslyAllowHTTP.)")
		}
	default:
		return nil, configError(what + " must be an https URL, got " + latticegate.Sanitize(target.Scheme) + ":; use the " +
			"issuer's https:// jwks_uri")
	}
	target.Fragment = ""
	target.RawFragment = ""
	return target, nil
}

func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// displayURL shows a URL without its query string, which may carry a
// credential.
func displayURL(u *url.URL) string {
	shown := u.Scheme + "://" + u.Host + u.EscapedPath()
	if u.RawQuery != "" || u.ForceQuery {
		shown += "?…"
	}
	return shown
}

// redact removes query strings from URLs quoted in a transport error.
func redact(message string) string {
	if i := strings.IndexByte(message, '?'); i >= 0 {
		end := strings.IndexAny(message[i:], " \"")
		if end < 0 {
			return message[:i] + "?…"
		}
		return message[:i] + "?…" + message[i+end:]
	}
	return message
}
