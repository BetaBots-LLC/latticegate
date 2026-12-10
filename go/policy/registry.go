package policy

import (
	latticegate "github.com/BetaBots-LLC/latticegate/go"
)

type kind int

const (
	signature kind = iota + 1
	keyEstablishment
)

type quantum string

const (
	vulnerable quantum = "vulnerable"
	resistant  quantum = "resistant"
	hybrid     quantum = "hybrid"
)

type protocol int

const (
	jose protocol = iota + 1
	tls
	application
	objectIdentifier
)

// algorithm is one entry of the registry of crates/policy/src/registry.rs,
// with the fields the decision engine reads.
type algorithm struct {
	name      string
	aliases   []string
	kind      kind
	quantum   quantum
	protocol  protocol
	hashBased bool
	prehash   bool
	composite bool
}

// detachedOnly is Algorithm::is_detached_only: SLH-DSA, which has no JOSE
// identifier and signs files, never tokens.
func (a *algorithm) detachedOnly() bool {
	return a.kind == signature && a.hashBased && a.protocol != jose
}

// registry has every algorithm of crates/policy/src/registry.rs, in its
// order. The tests check it against the generated table of
// docs/profiles.md, which lists them all.
var registry = []*algorithm{
	{name: "ML-DSA-44", kind: signature, quantum: resistant, protocol: jose},
	{name: "ML-DSA-65", kind: signature, quantum: resistant, protocol: jose},
	{name: "ML-DSA-87", kind: signature, quantum: resistant, protocol: jose},
	{name: "ML-DSA-44-ES256", kind: signature, quantum: hybrid, protocol: jose, composite: true},
	{name: "ML-DSA-65-ES256", kind: signature, quantum: hybrid, protocol: jose, composite: true},
	{name: "ML-DSA-65-ES384", kind: signature, quantum: hybrid, protocol: jose, composite: true},
	{name: "ML-DSA-87-ES384", kind: signature, quantum: hybrid, protocol: jose, composite: true},
	{name: "ML-DSA-44-Ed25519", kind: signature, quantum: hybrid, protocol: jose, composite: true},
	{name: "ES256", kind: signature, quantum: vulnerable, protocol: jose},
	{name: "ES384", kind: signature, quantum: vulnerable, protocol: jose},
	{name: "ES512", kind: signature, quantum: vulnerable, protocol: jose},
	{name: "Ed25519", kind: signature, quantum: vulnerable, protocol: jose},
	{name: "Ed448", kind: signature, quantum: vulnerable, protocol: jose},
	{name: "RS256", kind: signature, quantum: vulnerable, protocol: jose},
	{name: "RS384", kind: signature, quantum: vulnerable, protocol: jose},
	{name: "RS512", kind: signature, quantum: vulnerable, protocol: jose},
	{name: "PS256", kind: signature, quantum: vulnerable, protocol: jose},
	{name: "PS384", kind: signature, quantum: vulnerable, protocol: jose},
	{name: "PS512", kind: signature, quantum: vulnerable, protocol: jose},
	{name: "id-hash-ml-dsa-44-with-sha512", aliases: []string{"HashML-DSA-44"}, kind: signature, quantum: resistant,
		protocol: objectIdentifier, prehash: true},
	{name: "id-hash-ml-dsa-65-with-sha512", aliases: []string{"HashML-DSA-65"}, kind: signature, quantum: resistant,
		protocol: objectIdentifier, prehash: true},
	{name: "id-hash-ml-dsa-87-with-sha512", aliases: []string{"HashML-DSA-87"}, kind: signature, quantum: resistant,
		protocol: objectIdentifier, prehash: true},
	{name: "SLH-DSA-SHAKE-128s", aliases: []string{"id-slh-dsa-shake-128s"}, kind: signature, quantum: resistant,
		protocol: application, hashBased: true},
	{name: "SLH-DSA-SHAKE-128f", aliases: []string{"id-slh-dsa-shake-128f"}, kind: signature, quantum: resistant,
		protocol: application, hashBased: true},
	{name: "SLH-DSA-SHAKE-192s", aliases: []string{"id-slh-dsa-shake-192s"}, kind: signature, quantum: resistant,
		protocol: application, hashBased: true},
	{name: "SLH-DSA-SHAKE-192f", aliases: []string{"id-slh-dsa-shake-192f"}, kind: signature, quantum: resistant,
		protocol: application, hashBased: true},
	{name: "SLH-DSA-SHAKE-256s", aliases: []string{"id-slh-dsa-shake-256s"}, kind: signature, quantum: resistant,
		protocol: application, hashBased: true},
	{name: "SLH-DSA-SHAKE-256f", aliases: []string{"id-slh-dsa-shake-256f"}, kind: signature, quantum: resistant,
		protocol: application, hashBased: true},
	{name: "x25519", aliases: []string{"X25519"}, kind: keyEstablishment, quantum: vulnerable, protocol: tls},
	{name: "secp256r1", aliases: []string{"P-256"}, kind: keyEstablishment, quantum: vulnerable, protocol: tls},
	{name: "secp384r1", aliases: []string{"P-384"}, kind: keyEstablishment, quantum: vulnerable, protocol: tls},
	{name: "secp521r1", aliases: []string{"P-521"}, kind: keyEstablishment, quantum: vulnerable, protocol: tls},
	{name: "X25519MLKEM768", kind: keyEstablishment, quantum: hybrid, protocol: tls},
	{name: "SecP256r1MLKEM768", kind: keyEstablishment, quantum: hybrid, protocol: tls},
	{name: "SecP384r1MLKEM1024", kind: keyEstablishment, quantum: hybrid, protocol: tls},
	{name: "MLKEM512", kind: keyEstablishment, quantum: resistant, protocol: tls},
	{name: "MLKEM768", kind: keyEstablishment, quantum: resistant, protocol: tls},
	{name: "MLKEM1024", kind: keyEstablishment, quantum: resistant, protocol: tls},
	{name: "ML-KEM-512", kind: keyEstablishment, quantum: resistant, protocol: application},
	{name: "ML-KEM-768", kind: keyEstablishment, quantum: resistant, protocol: application},
	{name: "ML-KEM-1024", kind: keyEstablishment, quantum: resistant, protocol: application},
	{name: "X-Wing", aliases: []string{"XWing", "MLKEM768-X25519"}, kind: keyEstablishment, quantum: hybrid,
		protocol: application},
}

// lookup finds an algorithm by name or alias, exactly (case-sensitive, as
// JOSE alg values are).
func lookup(name string) (*algorithm, bool) {
	for _, entry := range registry {
		if entry.name == name {
			return entry, true
		}
		for _, alias := range entry.aliases {
			if alias == name {
				return entry, true
			}
		}
	}
	return nil, false
}

func resolves(name string, entry *algorithm) bool {
	found, ok := lookup(name)
	return ok && found == entry
}

func unknownAlgorithm(name string) error {
	message := "unknown algorithm \"" + latticegate.Sanitize(name) + "\""
	if suggestion := suggest(name); suggestion != "" {
		message += "; did you mean \"" + suggestion + "\"? Names are exact, as JOSE alg values are: write it as its " +
			"standard does, letter case, hyphens and digits included"
	} else {
		message += "; use the name its standard defines, exactly as written, such as ML-DSA-65, ES256, " +
			"X25519MLKEM768 or ML-KEM-768 (pre-standard names such as Dilithium or Kyber are not accepted)"
	}
	return latticegate.NewError(latticegate.CodeUnknownAlgorithm, message)
}

// suggest returns the registry name that name differs from only in letter
// case and separators ("mldsa65", "ML DSA 65", "es256"), or "".
func suggest(name string) string {
	normal := func(s string) string {
		out := make([]byte, 0, len(s))
		for i := 0; i < len(s); i++ {
			c := s[i]
			switch {
			case c == '-' || c == '_' || c == ' ' || c == '.':
			case c >= 'A' && c <= 'Z':
				out = append(out, c+'a'-'A')
			default:
				out = append(out, c)
			}
		}
		return string(out)
	}
	key := normal(name)
	for _, entry := range registry {
		if normal(entry.name) == key {
			return entry.name
		}
	}
	return ""
}
