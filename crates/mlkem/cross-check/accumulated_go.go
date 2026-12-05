// Accumulated ML-KEM run, same procedure as Go's crypto/mlkem TestAccumulated,
// for ML-KEM-768 (to check this harness against Go's published digest) and
// ML-KEM-1024 (to cross-check latticegate-mlkem's tests/accumulated.rs).
//
// Not part of the Rust build. Go 1.26 or later:
//
//	go run accumulated_go.go 10000 768   # must print Go's published digest
//	go run accumulated_go.go 10000 1024
//
// Results recorded on 2026-12-04 with Go 1.26.0 (darwin/arm64):
//
//	768  100      1114b1b6699ed191734fa339376afa7e285c9e6acf6ff0177d346696ce564415
//	768  10000    8a518cc63da366322a8e7a818c7a0d63483cb3528d34a4cf42f35d5ad73f22fc
//	1024 100      800018fec3e2723f73f1d657fe239b4d5d8782efaade297e8cd448e54cc2ac00
//	1024 10000    f1a3925c9cf8538bb104c56efb2f5ecb74cc3df25087460b73f6c873e96bcb6a
//	1024 1000000  2254e1f80327f405dd4c8c35ab3234c66c4b7b66360324b06caea551235ceab2
package main

import (
	"bytes"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"crypto/sha3"
	"encoding/hex"
	"fmt"
	"os"
	"strconv"
)

func main() {
	n, err := strconv.Atoi(os.Args[1])
	if err != nil {
		panic(err)
	}
	set := os.Args[2]
	s := sha3.NewSHAKE128()
	o := sha3.NewSHAKE128()
	seed := make([]byte, mlkem.SeedSize)
	msg := make([]byte, 32)
	for i := 0; i < n; i++ {
		s.Read(seed)
		s2 := func(ekBytes []byte, encaps func() ([]byte, []byte), decaps func([]byte) []byte, ctSize int) {
			o.Write(ekBytes)
			k, ct := encaps()
			o.Write(ct)
			o.Write(k)
			if !bytes.Equal(decaps(ct), k) {
				panic("decapsulation mismatch")
			}
			ct1 := make([]byte, ctSize)
			s.Read(ct1)
			o.Write(decaps(ct1))
		}
		switch set {
		case "768":
			dk, err := mlkem.NewDecapsulationKey768(seed)
			if err != nil {
				panic(err)
			}
			ek := dk.EncapsulationKey()
			s2(ek.Bytes(), func() ([]byte, []byte) {
				s.Read(msg)
				k, ct, err := mlkemtest.Encapsulate768(ek, msg)
				if err != nil {
					panic(err)
				}
				return k, ct
			}, func(ct []byte) []byte {
				k, err := dk.Decapsulate(ct)
				if err != nil {
					panic(err)
				}
				return k
			}, mlkem.CiphertextSize768)
		case "1024":
			dk, err := mlkem.NewDecapsulationKey1024(seed)
			if err != nil {
				panic(err)
			}
			ek := dk.EncapsulationKey()
			s2(ek.Bytes(), func() ([]byte, []byte) {
				s.Read(msg)
				k, ct, err := mlkemtest.Encapsulate1024(ek, msg)
				if err != nil {
					panic(err)
				}
				return k, ct
			}, func(ct []byte) []byte {
				k, err := dk.Decapsulate(ct)
				if err != nil {
					panic(err)
				}
				return k
			}, mlkem.CiphertextSize1024)
		default:
			panic("set must be 768 or 1024")
		}
	}
	digest := make([]byte, 32) // first 32 bytes of the accumulator, as Sum(nil) in Go's test
	o.Read(digest)
	fmt.Println(set, n, hex.EncodeToString(digest))
}
