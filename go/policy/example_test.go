package policy_test

import (
	"fmt"
	"log"
	"time"

	"github.com/BetaBots-LLC/latticegate/go/policy"
)

// Ask a profile whether an algorithm may still be used, and until when.
func ExampleCheck() {
	decision, err := policy.Check("nist-default", "ES256", policy.Verify, time.Date(2031, 6, 1, 0, 0, 0, 0, time.UTC))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(decision.Decision, decision.Until, decision.Quantum)
	// Output: deprecated 2035-12-31 vulnerable
}

// The ML-DSA algorithms a profile accepts for tokens today: what the
// middleware accepts when given that profile.
func ExampleAcceptedTokenAlgorithms() {
	algorithms, err := policy.AcceptedTokenAlgorithms("cnsa2-strict", time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(algorithms)
	// Output: [ML-DSA-87]
}
