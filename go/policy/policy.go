// Package policy holds latticegate's built-in policy profiles
// (cnsa2-strict, cnsa2-transitional, nist-default, eu-hybrid, pq-web,
// compat) and the decision engine of latticegate-policy: may this
// algorithm verify, sign or establish keys under this profile on this date?
//
// The profiles are the TOML files of crates/policy/profiles, copied to
// profiles.json by scripts/build-go-policy.py (CI checks the copy) and
// embedded; the engine is crates/policy/src/engine.rs, decide_algorithm,
// rule for rule. Its tests compare every decision with the generated table
// of docs/profiles.md.
//
// The profiles are this project's reading of published guidance. Adopting
// one does not make a product compliant with, approved under, or certified
// against any of the documents it cites.
//
// Not in Go: custom profiles in TOML (the standard library has no TOML
// reader), token size budgets, comparisons and TLS version checks; use the
// Rust crate latticegate-policy, the npm package or the command line.
package policy

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	latticegate "github.com/BetaBots-LLC/latticegate/go"
)

//go:embed profiles.json
var profilesJSON []byte

// Use is what an algorithm is to be used for.
type Use string

// The uses a decision is about.
const (
	// Verify: verifying a signature (a token or a detached signature).
	Verify Use = "verify"
	// Sign: making a signature.
	Sign Use = "sign"
	// KeyEstablishment: a key exchange or KEM.
	KeyEstablishment Use = "key-establishment"
)

// Reason codes, as the npm package's PolicyReason.
const (
	ReasonNotListed               = "not-listed"
	ReasonWrongKind               = "wrong-kind"
	ReasonQuantumVulnerable       = "quantum-vulnerable"
	ReasonDeprecated              = "deprecated"
	ReasonDisallowed              = "disallowed"
	ReasonVerifyOnly              = "verify-only"
	ReasonPrehashNotPermitted     = "prehash-not-permitted"
	ReasonCompositeNotPermitted   = "composite-not-permitted"
	reasonRSAModulusTooSmall      = "rsa-modulus-too-small"
	reasonTLSVersionTooLow        = "tls-version-too-low"
	reasonNoKeyEstablishmentForTL = "no-key-establishment-for-version"
)

var reasonTexts = map[string]string{
	ReasonNotListed:               "not listed by this profile for this use",
	ReasonWrongKind:               "wrong kind of algorithm for this use",
	ReasonQuantumVulnerable:       "quantum-vulnerable and not tolerated by this profile",
	ReasonDeprecated:              "deprecated: tolerated during the transition, with a warning",
	ReasonDisallowed:              "the transition period for this algorithm has ended",
	ReasonVerifyOnly:              "tolerated for verifying existing signatures only, not for signing",
	ReasonPrehashNotPermitted:     "pre-hash (HashML-DSA) is not permitted by this profile",
	ReasonCompositeNotPermitted:   "composite signatures are not permitted by this profile",
	reasonRSAModulusTooSmall:      "RSA modulus below this profile's minimum",
	reasonTLSVersionTooLow:        "TLS version below this profile's minimum",
	reasonNoKeyEstablishmentForTL: "no key exchange this profile permits on this date is defined for this TLS version",
}

// Basis is a source a rule rests on.
type Basis struct {
	// ID is the source's id within its profile.
	ID string `json:"id"`
	// Source names the document, its section and its date.
	Source string `json:"source"`
	// URL is where to read it.
	URL string `json:"url"`
	// Note says what the source says that the rule rests on.
	Note string `json:"note"`
}

// Decision is the answer to one question, with the fields of the npm
// package's policy.check.
type Decision struct {
	// Profile is the profile's name.
	Profile string
	// Algorithm is the registry name of the algorithm (an alias resolves
	// to it).
	Algorithm string
	// Use is what was asked about.
	Use Use
	// Date is the day of the decision, YYYY-MM-DD in UTC.
	Date string
	// Decision is "allowed", "deprecated" or "denied".
	Decision string
	// Permitted is true for "allowed" and "deprecated".
	Permitted bool
	// Reason is a reason code (ReasonNotListed, ...), or "" when allowed.
	Reason string
	// ReasonText explains the reason, or "" when allowed.
	ReasonText string
	// Until is the last day a deprecated algorithm is tolerated, or "".
	Until string
	// Quantum is "vulnerable", "resistant" or "hybrid".
	Quantum string
	// Basis lists the sources of the rule that decided.
	Basis []Basis
	// Message says all of it in one sentence.
	Message string
}

type rule[T any] struct {
	Value T        `json:"value"`
	Basis []string `json:"basis"`
}

type allowedEntry struct {
	Algorithm string   `json:"algorithm"`
	Basis     []string `json:"basis"`
}

type group struct {
	Algorithms      []string `json:"algorithms"`
	Use             string   `json:"use"`
	DeprecatedAfter string   `json:"deprecated_after"`
	DisallowedAfter string   `json:"disallowed_after"`
	Basis           []string `json:"basis"`
}

type section struct {
	Allowed       []allowedEntry `json:"allowed"`
	Transitional  []group        `json:"transitional"`
	UnlistedBasis []string       `json:"unlisted_basis"`
}

type signatures struct {
	section
	Default   rule[string] `json:"default"`
	Prehash   rule[bool]   `json:"prehash"`
	Composite rule[bool]   `json:"composite"`
	Detached  []group      `json:"detached"`
	// RSAMinModulusBits is read but not used: the Go module decides about
	// algorithms, not key sizes.
	RSAMinModulusBits *rule[int] `json:"rsa_min_modulus_bits"`
}

type profile struct {
	Name             string     `json:"name"`
	Title            string     `json:"title"`
	Status           string     `json:"status"`
	Revised          string     `json:"revised"`
	Basis            []Basis    `json:"basis"`
	KeyEstablishment section    `json:"key_establishment"`
	Signatures       signatures `json:"signatures"`
	TLS              struct {
		MinVersion rule[string] `json:"min_version"`
	} `json:"tls"`
	// Tokens is read but not used: token size budgets are not in Go.
	Tokens map[string]rule[any] `json:"tokens"`
}

var (
	loadOnce sync.Once
	loaded   []*profile
	loadErr  error
)

func profiles() ([]*profile, error) {
	loadOnce.Do(func() {
		var document struct {
			Generated string     `json:"generated"`
			Schema    int        `json:"schema"`
			Profiles  []*profile `json:"profiles"`
		}
		decoder := json.NewDecoder(strings.NewReader(string(profilesJSON)))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&document); err != nil || document.Schema != 1 {
			loadErr = latticegate.NewError(latticegate.CodeInternal, fmt.Sprintf("the embedded profiles cannot be "+
				"read (%v); this is a bug, please report it", err))
			return
		}
		for _, p := range document.Profiles {
			if err := p.check(); err != nil {
				loadErr = err
				return
			}
		}
		loaded = document.Profiles
	})
	return loaded, loadErr
}

// check resolves every algorithm name and basis id once, so that a
// decision never meets an unknown one.
func (p *profile) check() error {
	known := map[string]bool{}
	for _, b := range p.Basis {
		known[b.ID] = true
	}
	bad := func(what string) error {
		return latticegate.NewError(latticegate.CodeInternal, "the embedded profile "+p.Name+" "+what+"; this is a "+
			"bug (go/policy/registry.go lacks an algorithm of crates/policy), please report it")
	}
	names := func(kind kind, list ...string) error {
		for _, name := range list {
			entry, ok := lookup(name)
			if !ok || entry.kind != kind {
				return bad("names " + name + ", which the Go registry does not have as that kind")
			}
		}
		return nil
	}
	bases := func(ids []string) error {
		for _, id := range ids {
			if !known[id] {
				return bad("cites basis " + id + ", which it does not define")
			}
		}
		return nil
	}
	for _, s := range []struct {
		kind kind
		sec  *section
	}{{keyEstablishment, &p.KeyEstablishment}, {signature, &p.Signatures.section}} {
		for _, e := range s.sec.Allowed {
			if err := names(s.kind, e.Algorithm); err != nil {
				return err
			}
			if err := bases(e.Basis); err != nil {
				return err
			}
		}
		for _, g := range s.sec.Transitional {
			if err := names(s.kind, g.Algorithms...); err != nil {
				return err
			}
			if err := bases(g.Basis); err != nil {
				return err
			}
		}
		if err := bases(s.sec.UnlistedBasis); err != nil {
			return err
		}
	}
	for _, g := range p.Signatures.Detached {
		if err := names(signature, g.Algorithms...); err != nil {
			return err
		}
	}
	return names(signature, p.Signatures.Default.Value)
}

func (p *profile) resolve(ids []string) []Basis {
	out := []Basis{}
	for _, id := range ids {
		for _, b := range p.Basis {
			if b.ID == id {
				out = append(out, b)
				break
			}
		}
	}
	return out
}

// Profiles returns the names of the built-in profiles.
func Profiles() []string {
	all, err := profiles()
	if err != nil {
		return nil
	}
	names := make([]string, 0, len(all))
	for _, p := range all {
		names = append(names, p.Name)
	}
	return names
}

func find(name string) (*profile, error) {
	all, err := profiles()
	if err != nil {
		return nil, err
	}
	for _, p := range all {
		if p.Name == name {
			return p, nil
		}
	}
	return nil, latticegate.NewError(latticegate.CodeUnknownProfile, "\""+latticegate.Sanitize(name)+"\" is not a "+
		"built-in profile; use one of "+strings.Join(Profiles(), ", ")+" (custom TOML profiles need the Rust crate, "+
		"the npm package or the command line)")
}

// Check decides whether algorithm may be used for use under the profile on
// the UTC day of date: allowed, deprecated (permitted until a day, with a
// warning) or denied, with the reason and the sources. Algorithm names are
// exact; an unknown name is ERR_UNKNOWN_ALGORITHM, an unknown profile
// ERR_UNKNOWN_PROFILE.
func Check(profileName, algorithm string, use Use, date time.Time) (*Decision, error) {
	p, err := find(profileName)
	if err != nil {
		return nil, err
	}
	if use != Verify && use != Sign && use != KeyEstablishment {
		return nil, latticegate.NewError(latticegate.CodeInvalidArgument, "use must be policy.Verify, policy.Sign or "+
			"policy.KeyEstablishment, got \""+latticegate.Sanitize(string(use))+"\"")
	}
	entry, ok := lookup(algorithm)
	if !ok {
		return nil, unknownAlgorithm(algorithm)
	}
	day := date.UTC().Format(time.DateOnly)
	d := p.decide(entry, use, day)
	d.Profile, d.Algorithm, d.Use, d.Date, d.Quantum = p.Name, entry.name, use, day, string(entry.quantum)
	if d.Reason != "" {
		d.ReasonText = reasonTexts[d.Reason]
	}
	var text strings.Builder
	switch d.Decision {
	case "allowed":
		text.WriteString("allowed")
	case "deprecated":
		fmt.Fprintf(&text, "allowed until %s (%s)", d.Until, d.ReasonText)
	default:
		fmt.Fprintf(&text, "denied (%s)", d.ReasonText)
	}
	for i, b := range d.Basis {
		if i == 0 {
			text.WriteString("; basis: ")
		} else {
			text.WriteString("; ")
		}
		text.WriteString(b.Source)
	}
	d.Message = fmt.Sprintf("%s for %s under %s on %s: %s", entry.name, use, p.Name, day, text.String())
	return d, nil
}

// decide is decide_algorithm of crates/policy/src/engine.rs. day is
// YYYY-MM-DD, which compares as dates do.
func (p *profile) decide(entry *algorithm, use Use, day string) *Decision {
	wanted := signature
	if use == KeyEstablishment {
		wanted = keyEstablishment
	}
	if entry.kind != wanted {
		return &Decision{Decision: "denied", Reason: ReasonWrongKind, Basis: []Basis{}}
	}
	if entry.detachedOnly() {
		return p.decideDetached(entry, use)
	}
	sec := &p.Signatures.section
	if wanted == keyEstablishment {
		sec = &p.KeyEstablishment
	}
	for _, e := range sec.Allowed {
		if resolves(e.Algorithm, entry) {
			return &Decision{Decision: "allowed", Permitted: true, Basis: p.resolve(e.Basis)}
		}
	}
	for _, g := range sec.Transitional {
		for _, name := range g.Algorithms {
			if resolves(name, entry) {
				return p.groupDecision(g, use, day)
			}
		}
	}
	if entry.prehash && !p.Signatures.Prehash.Value {
		return &Decision{Decision: "denied", Reason: ReasonPrehashNotPermitted, Basis: p.resolve(p.Signatures.Prehash.Basis)}
	}
	if entry.composite && !p.Signatures.Composite.Value {
		return &Decision{Decision: "denied", Reason: ReasonCompositeNotPermitted,
			Basis: p.resolve(p.Signatures.Composite.Basis)}
	}
	reason := ReasonNotListed
	if entry.quantum == vulnerable {
		reason = ReasonQuantumVulnerable
	}
	return &Decision{Decision: "denied", Reason: reason, Basis: p.resolve(sec.UnlistedBasis)}
}

func (p *profile) groupDecision(g group, use Use, day string) *Decision {
	basis := p.resolve(g.Basis)
	if use == Sign && g.Use == "verify-only" {
		return &Decision{Decision: "denied", Reason: ReasonVerifyOnly, Basis: basis}
	}
	switch {
	case day > g.DisallowedAfter:
		return &Decision{Decision: "denied", Reason: ReasonDisallowed, Basis: basis}
	case day > g.DeprecatedAfter:
		return &Decision{Decision: "deprecated", Permitted: true, Reason: ReasonDeprecated, Until: g.DisallowedAfter,
			Basis: basis}
	default:
		return &Decision{Decision: "allowed", Permitted: true, Basis: basis}
	}
}

// decideDetached is decide_detached: SLH-DSA, for detached signatures only.
func (p *profile) decideDetached(entry *algorithm, use Use) *Decision {
	for _, g := range p.Signatures.Detached {
		for _, name := range g.Algorithms {
			if !resolves(name, entry) {
				continue
			}
			basis := p.resolve(g.Basis)
			switch {
			case g.Use == "sign-and-verify", g.Use == "verify-only" && use == Verify:
				return &Decision{Decision: "allowed", Permitted: true, Basis: basis}
			case g.Use == "verify-only":
				return &Decision{Decision: "denied", Reason: ReasonVerifyOnly, Basis: basis}
			default:
				return &Decision{Decision: "denied", Reason: ReasonNotListed, Basis: basis}
			}
		}
	}
	return &Decision{Decision: "denied", Reason: ReasonNotListed, Basis: p.resolve(p.Signatures.UnlistedBasis)}
}

// AcceptedTokenAlgorithms returns the ML-DSA algorithms the profile permits
// for verifying tokens on the UTC day of date, smallest first: what package
// middleware accepts when it is given a profile. A profile that permits
// none is an ERR_CONFIGURATION error.
func AcceptedTokenAlgorithms(profileName string, date time.Time) ([]latticegate.Algorithm, error) {
	var accepted []latticegate.Algorithm
	for _, alg := range latticegate.Algorithms() {
		decision, err := Check(profileName, string(alg), Verify, date)
		if err != nil {
			return nil, err
		}
		if decision.Permitted {
			accepted = append(accepted, alg)
		}
	}
	if len(accepted) == 0 {
		return nil, latticegate.NewError(latticegate.CodeConfiguration, "profile "+profileName+" allows no ML-DSA "+
			"algorithm for verification on "+date.UTC().Format(time.DateOnly)+"; latticegate verifies ML-DSA tokens "+
			"only. This service's configuration is the mistake: choose a profile that allows ML-DSA, or set Algorithms")
	}
	return accepted, nil
}

// Summary describes a profile.
type Summary struct {
	// Name, Title, Status and Revised are the profile's own.
	Name, Title, Status, Revised string
	// SignaturesAllowed lists the token signature algorithms the profile
	// allows without a time limit, in its order.
	SignaturesAllowed []string
	// DefaultSignature is the algorithm for new keys.
	DefaultSignature string
	// KeyEstablishmentAllowed lists the key-establishment algorithms the
	// profile allows without a time limit, in its order.
	KeyEstablishmentAllowed []string
	// MinTLSVersion is the lowest TLS version, "1.2" or "1.3".
	MinTLSVersion string
}

// Describe summarises a built-in profile.
func Describe(profileName string) (*Summary, error) {
	p, err := find(profileName)
	if err != nil {
		return nil, err
	}
	s := &Summary{Name: p.Name, Title: p.Title, Status: p.Status, Revised: p.Revised,
		DefaultSignature: p.Signatures.Default.Value, MinTLSVersion: p.TLS.MinVersion.Value}
	for _, e := range p.Signatures.Allowed {
		s.SignaturesAllowed = append(s.SignaturesAllowed, e.Algorithm)
	}
	for _, e := range p.KeyEstablishment.Allowed {
		s.KeyEstablishmentAllowed = append(s.KeyEstablishmentAllowed, e.Algorithm)
	}
	return s, nil
}
