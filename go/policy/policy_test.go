package policy

import (
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"errors"
	latticegate "github.com/BetaBots-LLC/latticegate/go"
	"github.com/BetaBots-LLC/latticegate/go/internal/advice"
)

// The day the generated table of docs/profiles.md is computed for.
var tableDate = time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)

type row struct {
	algorithm, kind string
	cells           map[string]bool
}

// decisionsTable parses the "generated:decisions" table of docs/profiles.md,
// as the npm package's test/policy.test.ts does.
func decisionsTable(t *testing.T) []row {
	t.Helper()
	text, err := os.ReadFile("../../docs/profiles.md")
	if err != nil {
		t.Fatal(err)
	}
	_, after, ok := strings.Cut(string(text), "<!-- generated:decisions:start -->")
	block, _, ok2 := strings.Cut(after, "<!-- generated:decisions:end -->")
	if !ok || !ok2 {
		t.Fatal("docs/profiles.md has no generated decisions table")
	}
	var header []string
	var rows []row
	for _, line := range strings.Split(strings.TrimSpace(block), "\n") {
		cells := strings.Split(line, "|")
		for i := range cells {
			cells[i] = strings.TrimSpace(cells[i])
		}
		if strings.HasPrefix(line, "| Algorithm") {
			for _, name := range cells[3 : len(cells)-1] {
				header = append(header, strings.Trim(name, "`"))
			}
			continue
		}
		if !strings.HasPrefix(line, "| `") {
			continue
		}
		r := row{algorithm: strings.Trim(cells[1], "`"), kind: cells[2], cells: map[string]bool{}}
		for i, name := range header {
			r.cells[name] = cells[3+i] == "allowed"
		}
		rows = append(rows, r)
	}
	if !slices.Equal(header, Profiles()) {
		t.Fatalf("the table's profiles %v are not the Go module's %v", header, Profiles())
	}
	return rows
}

func TestDecidesLikeTheGeneratedTableForEveryProfileAndAlgorithm(t *testing.T) {
	rows := decisionsTable(t)
	if len(rows) != len(registry) {
		t.Errorf("the table has %d algorithms, the Go registry %d", len(rows), len(registry))
	}
	for _, r := range rows {
		use := KeyEstablishment
		if strings.HasPrefix(r.kind, "signature") {
			use = Verify
		}
		entry, ok := lookup(r.algorithm)
		if !ok {
			t.Errorf("%s is in the table but not in the Go registry", r.algorithm)
			continue
		}
		if entry.detachedOnly() != strings.Contains(r.kind, "detached only") {
			t.Errorf("%s: detached-only %v, the table says %q", r.algorithm, entry.detachedOnly(), r.kind)
		}
		for _, name := range Profiles() {
			decision, err := Check(name, r.algorithm, use, tableDate)
			if err != nil {
				t.Fatal(err)
			}
			if (decision.Decision == "allowed") != r.cells[name] {
				t.Errorf("%s under %s: %s; the table says allowed=%v", r.algorithm, name, decision.Message, r.cells[name])
			}
		}
	}
}

func TestDatedDecisionsWithReasonsAndSources(t *testing.T) {
	deprecated, err := Check("nist-default", "ES256", Verify, time.Date(2031, 6, 1, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if deprecated.Decision != "deprecated" || !deprecated.Permitted || deprecated.Reason != ReasonDeprecated ||
		deprecated.Until != "2035-12-31" || deprecated.Quantum != "vulnerable" {
		t.Errorf("deprecated: %+v", deprecated)
	}
	if len(deprecated.Basis) == 0 || !strings.HasPrefix(deprecated.Basis[0].URL, "https://") {
		t.Errorf("basis: %+v", deprecated.Basis)
	}
	disallowed, _ := Check("nist-default", "ES256", Verify, time.Date(2036, 1, 1, 0, 0, 0, 0, time.UTC))
	if disallowed.Decision != "denied" || disallowed.Reason != ReasonDisallowed {
		t.Errorf("disallowed: %+v", disallowed)
	}
	denied, _ := Check("pq-web", "RS256", Verify, tableDate)
	if denied.Decision != "denied" || denied.Permitted || denied.Reason != ReasonQuantumVulnerable {
		t.Errorf("denied: %+v", denied)
	}
	if !strings.HasPrefix(denied.Message, "RS256 for verify under pq-web on 2026-12-04: denied (quantum-vulnerable") {
		t.Errorf("message: %s", denied.Message)
	}
	wrongKind, _ := Check("pq-web", "ML-KEM-768", Sign, tableDate)
	if wrongKind.Reason != ReasonWrongKind {
		t.Errorf("wrong kind: %+v", wrongKind)
	}
	prehash, _ := Check("nist-default", "HashML-DSA-65", Verify, tableDate)
	if prehash.Algorithm != "id-hash-ml-dsa-65-with-sha512" || prehash.Reason != ReasonPrehashNotPermitted {
		t.Errorf("an alias and pre-hash: %+v", prehash)
	}
	composite, _ := Check("nist-default", "ML-DSA-65-ES256", Verify, tableDate)
	if composite.Reason != ReasonCompositeNotPermitted || composite.Quantum != "hybrid" {
		t.Errorf("composite: %+v", composite)
	}
	slh, _ := Check("cnsa2-strict", "SLH-DSA-SHAKE-256s", Sign, tableDate)
	if slh.Decision != "denied" {
		t.Errorf("SLH-DSA under cnsa2-strict: %+v", slh)
	}
}

func TestRefusesUnknownNamesWithStableCodes(t *testing.T) {
	_, err := Check("pq-web", "es256", Verify, tableDate)
	checkAdvice(t, err)
	if latticegate.CodeOf(err) != latticegate.CodeUnknownAlgorithm || !strings.Contains(err.Error(), `"ES256"`) {
		t.Errorf("es256: %v", err)
	}
	_, err = Check("pq-web", "mldsa65", Verify, tableDate)
	if !strings.Contains(err.Error(), `"ML-DSA-65"`) {
		t.Errorf("mldsa65: %v", err)
	}
	_, err = Check("pq_web", "ES256", Verify, tableDate)
	checkAdvice(t, err)
	if latticegate.CodeOf(err) != latticegate.CodeUnknownProfile {
		t.Errorf("pq_web: %v", err)
	}
	if _, err := Check("pq-web", "ES256", Use("encrypt"), tableDate); latticegate.CodeOf(err) != latticegate.CodeInvalidArgument {
		t.Errorf("encrypt: %v", err)
	}
}

func TestAcceptedTokenAlgorithms(t *testing.T) {
	for name, want := range map[string][]latticegate.Algorithm{
		"pq-web":       {latticegate.MLDSA44, latticegate.MLDSA65},
		"cnsa2-strict": {latticegate.MLDSA87},
		"nist-default": {latticegate.MLDSA44, latticegate.MLDSA65, latticegate.MLDSA87},
	} {
		got, err := AcceptedTokenAlgorithms(name, tableDate)
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("%s: %v %v, want %v", name, got, err, want)
		}
	}
}

func TestDescribesProfiles(t *testing.T) {
	summary, err := Describe("cnsa2-strict")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(summary.SignaturesAllowed, []string{"ML-DSA-87"}) || summary.DefaultSignature != "ML-DSA-87" ||
		!strings.Contains(summary.MinTLSVersion, "1.3") {
		t.Errorf("%+v", summary)
	}
	for _, name := range Profiles() {
		if s, err := Describe(name); err != nil || s.Name != name {
			t.Errorf("%s: %v %v", name, s, err)
		}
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
