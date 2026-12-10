// Package auth issues and checks ledger tokens.
package auth

import (
	"crypto/ecdsa"
	"crypto/rsa"

	"github.com/golang-jwt/jwt/v5"
)

// Issue signs claims. jwt.SigningMethodRS512 was used before 2025.
func Issue(claims jwt.MapClaims, key *ecdsa.PrivateKey) (string, error) {
	token := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	return token.SignedString(key)
}

// Check verifies a partner token.
func Check(raw string, key *rsa.PublicKey) error {
	parser := jwt.NewParser(jwt.WithValidMethods([]string{"RS256", "PS256"}))
	_, err := parser.Parse(raw, func(*jwt.Token) (any, error) { return key, nil })
	return err
}

const legacyName = "SigningMethodRS384"

var defaultAlg = "ES512"
