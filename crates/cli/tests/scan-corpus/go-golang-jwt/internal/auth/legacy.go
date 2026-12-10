package auth

import (
	jwtv5 "github.com/golang-jwt/jwt/v5"
)

// LegacyCheck names no signing method: it accepts what the key allows.
func LegacyCheck(raw string, key any) error {
	_, err := jwtv5.Parse(raw, func(*jwtv5.Token) (any, error) { return key, nil })
	return err
}

// FamilyCheck checks the method's family in the key function.
func FamilyCheck(raw string, key any) error {
	_, err := jwtv5.Parse(raw, func(t *jwtv5.Token) (any, error) {
		if _, ok := t.Method.(*jwtv5.SigningMethodECDSA); !ok {
			return nil, jwtv5.ErrSignatureInvalid
		}
		return key, nil
	})
	return err
}
