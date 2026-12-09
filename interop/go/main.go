// Command interop cross-checks latticegate-mlkem against the Go standard
// library's crypto/mlkem (ML-KEM-768 and ML-KEM-1024; Go has no ML-KEM-512),
// and latticegate-slhdsa against Cloudflare circl's sign/slhdsa (the six
// SHAKE parameter sets of FIPS 205; see slhdsa.go), by exchanging JSON case
// files with the Rust harness in ../src/exchange.rs.
//
//	go run . check CASES.json RESULTS.json      recompute latticegate's cases with Go
//	go run . emit CASES.json [N [SLH_F SLH_S]]  write N Go-computed ML-KEM cases per
//	                                            parameter set, and SLH_F (SLH_S) SLH-DSA
//	                                            cases per "f" ("s") parameter set
//
// ML-DSA is not part of the public standard library of Go 1.26 (the
// implementation under crypto/internal is not importable), so this program
// reports every ML-DSA operation as not supported rather than reaching into
// internal packages.
//
// Dependencies: the standard library, and github.com/cloudflare/circl at the
// exact version in go.mod (go.sum pins its hash). Exit status: 0 when every
// check agreed, 1 on any disagreement, 2 on a usage or I/O error.
package main

import (
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	mrand "math/rand/v2"
	"os"
	"runtime"
	"strconv"
)

const (
	casesFormat   = "latticegate-interop-cases/v1"
	resultsFormat = "latticegate-interop-results/v1"

	opKeygenEK   = "keygen(seed): encapsulation key"
	opEncapsDet  = "encaps(ek, m) deterministic: ciphertext and K"
	opDecapsOK   = "decaps of a valid ciphertext"
	opDecapsFor  = "decaps of the other side's random encapsulation"
	opDecapsRand = "decaps of a random ciphertext (implicit rejection)"
	opDecapsFlip = "decaps of a bit-flipped ciphertext (implicit rejection)"
	opEKVerdict  = "encapsulation-key check verdict (mutated keys)"
)

var implementation = "Go standard library (" + runtime.Version() + ")"

// ---------------------------------------------------------------- formats

type caseFile struct {
	Format   string   `json:"format"`
	Producer string   `json:"producer"`
	MLKEM    []kemSet `json:"mlkem"`
	MLDSA    []dsaSet `json:"mldsa"`
	SLHDSA   []slhSet `json:"slhdsa"`
}

type kemSet struct {
	ParameterSet string    `json:"parameter_set"`
	Cases        []kemCase `json:"cases"`
}

type kemCase struct {
	Case           uint64  `json:"case"`
	Seed           string  `json:"seed"`
	EK             *string `json:"ek,omitempty"`
	M              *string `json:"m,omitempty"`
	DetCT          *string `json:"det_ct,omitempty"`
	DetSS          *string `json:"det_ss,omitempty"`
	EncCT          *string `json:"enc_ct,omitempty"`
	EncSS          *string `json:"enc_ss,omitempty"`
	RandomCT       *string `json:"random_ct,omitempty"`
	RandomSS       *string `json:"random_ss,omitempty"`
	FlippedCT      *string `json:"flipped_ct,omitempty"`
	FlippedSS      *string `json:"flipped_ss,omitempty"`
	MutatedEK      *string `json:"mutated_ek,omitempty"`
	MutatedEKValid *bool   `json:"mutated_ek_valid,omitempty"`
}

type dsaSet struct {
	ParameterSet string            `json:"parameter_set"`
	Cases        []json.RawMessage `json:"cases"`
}

type row struct {
	Implementation string   `json:"implementation"`
	Operation      string   `json:"operation"`
	ParameterSet   string   `json:"parameter_set"`
	Agreed         uint64   `json:"agreed"`
	Documented     uint64   `json:"documented"`
	Disagreed      uint64   `json:"disagreed"`
	Unsupported    *string  `json:"unsupported"`
	Note           *string  `json:"note"`
	Failures       []string `json:"failures"`
}

type report struct {
	Format string `json:"format"`
	Rows   []*row `json:"rows"`
}

func newReport() *report { return &report{Format: resultsFormat, Rows: []*row{}} }

func (r *report) row(impl, op, ps string) *row {
	for _, x := range r.Rows {
		if x.Implementation == impl && x.Operation == op && x.ParameterSet == ps {
			return x
		}
	}
	x := &row{Implementation: impl, Operation: op, ParameterSet: ps, Failures: []string{}}
	r.Rows = append(r.Rows, x)
	return x
}

// check records a comparison made with the standard library.
func (r *report) check(op, ps string, ok bool, describe func() string) {
	r.checkFor(implementation, op, ps, ok, describe)
}

func (r *report) checkFor(impl, op, ps string, ok bool, describe func() string) {
	x := r.row(impl, op, ps)
	if ok {
		x.Agreed++
		return
	}
	x.Disagreed++
	if len(x.Failures) < 10 {
		x.Failures = append(x.Failures, describe())
	}
}

func (r *report) unsupported(op, ps, reason string) {
	r.unsupportedFor(implementation, op, ps, reason)
}

func (r *report) unsupportedFor(impl, op, ps, reason string) {
	x := r.row(impl, op, ps)
	x.Unsupported = &reason
}

func (r *report) note(impl, op, ps, note string) {
	x := r.row(impl, op, ps)
	x.Note = &note
}

// merge adds the rows of o, summing the counts of equal rows.
func (r *report) merge(o *report) {
	for _, in := range o.Rows {
		x := r.row(in.Implementation, in.Operation, in.ParameterSet)
		x.Agreed += in.Agreed
		x.Documented += in.Documented
		x.Disagreed += in.Disagreed
		if in.Unsupported != nil {
			x.Unsupported = in.Unsupported
		}
		if in.Note != nil {
			x.Note = in.Note
		}
		for _, f := range in.Failures {
			if len(x.Failures) < 10 {
				x.Failures = append(x.Failures, f)
			}
		}
	}
}

// ------------------------------------------------------------ the two sets

// kem adapts the two Go parameter sets to one shape.
type kem struct {
	ctLen    int
	k        int
	newDK    func(seed []byte) (dk, error)
	generate func() (dk, error)
	newEK    func(b []byte) (ek, error)
}

type dk interface {
	Bytes() []byte
	Decapsulate(ct []byte) ([]byte, error)
	ek() ek
}

type ek interface {
	Bytes() []byte
	Encapsulate() (ss, ct []byte)
	det(m []byte) (ss, ct []byte, err error)
}

type dk768 struct{ *mlkem.DecapsulationKey768 }
type ek768 struct{ *mlkem.EncapsulationKey768 }
type dk1024 struct{ *mlkem.DecapsulationKey1024 }
type ek1024 struct{ *mlkem.EncapsulationKey1024 }

func (d dk768) ek() ek { return ek768{d.EncapsulationKey()} }
func (e ek768) det(m []byte) ([]byte, []byte, error) {
	return mlkemtest.Encapsulate768(e.EncapsulationKey768, m)
}
func (d dk1024) ek() ek { return ek1024{d.EncapsulationKey()} }
func (e ek1024) det(m []byte) ([]byte, []byte, error) {
	return mlkemtest.Encapsulate1024(e.EncapsulationKey1024, m)
}

var kems = map[string]kem{
	"ML-KEM-768": {
		ctLen: 1088, k: 3,
		newDK: func(s []byte) (dk, error) {
			d, err := mlkem.NewDecapsulationKey768(s)
			if err != nil {
				return nil, err
			}
			return dk768{d}, nil
		},
		generate: func() (dk, error) {
			d, err := mlkem.GenerateKey768()
			if err != nil {
				return nil, err
			}
			return dk768{d}, nil
		},
		newEK: func(b []byte) (ek, error) {
			e, err := mlkem.NewEncapsulationKey768(b)
			if err != nil {
				return nil, err
			}
			return ek768{e}, nil
		},
	},
	"ML-KEM-1024": {
		ctLen: 1568, k: 4,
		newDK: func(s []byte) (dk, error) {
			d, err := mlkem.NewDecapsulationKey1024(s)
			if err != nil {
				return nil, err
			}
			return dk1024{d}, nil
		},
		generate: func() (dk, error) {
			d, err := mlkem.GenerateKey1024()
			if err != nil {
				return nil, err
			}
			return dk1024{d}, nil
		},
		newEK: func(b []byte) (ek, error) {
			e, err := mlkem.NewEncapsulationKey1024(b)
			if err != nil {
				return nil, err
			}
			return ek1024{e}, nil
		},
	},
}

// ------------------------------------------------------------------ check

func decode(field string, value *string) ([]byte, error) {
	if value == nil {
		return nil, fmt.Errorf("%s missing", field)
	}
	b, err := hex.DecodeString(*value)
	if err != nil {
		return nil, fmt.Errorf("%s: %v", field, err)
	}
	return b, nil
}

func checkFile(in caseFile, inputName string) *report {
	r := newReport()
	for _, set := range in.MLKEM {
		ps := set.ParameterSet
		impl, ok := kems[ps]
		if !ok {
			for _, op := range []string{opKeygenEK, opEncapsDet, opDecapsOK, opDecapsRand, opDecapsFlip, opEKVerdict} {
				r.unsupported(op, ps, "Go 1.26 crypto/mlkem implements ML-KEM-768 and ML-KEM-1024 only")
			}
			continue
		}
		for _, c := range set.Cases {
			c := c
			at := func(what string) string {
				return fmt.Sprintf("%s %s case %d: %s", inputName, ps, c.Case, what)
			}
			seed, err := decode("seed", &c.Seed)
			if err != nil {
				r.check(opKeygenEK, ps, false, func() string { return at(err.Error()) })
				continue
			}
			d, err := impl.newDK(seed)
			if err != nil {
				r.check(opKeygenEK, ps, false, func() string { return at("Go rejects the seed: " + err.Error()) })
				continue
			}
			goEK := d.ek()
			if c.EK != nil {
				r.check(opKeygenEK, ps, hex.EncodeToString(goEK.Bytes()) == *c.EK, func() string {
					return at("Go ek " + hex.EncodeToString(goEK.Bytes()))
				})
			}
			if c.M != nil && c.DetCT != nil && c.DetSS != nil {
				m, err := decode("m", c.M)
				if err == nil {
					ss, ct, err := goEK.det(m)
					r.check(opEncapsDet, ps, err == nil && hex.EncodeToString(ct) == *c.DetCT && hex.EncodeToString(ss) == *c.DetSS, func() string {
						return at(fmt.Sprintf("Go ct %x K %x err %v", ct, ss, err))
					})
				} else {
					r.check(opEncapsDet, ps, false, func() string { return at(err.Error()) })
				}
			}
			pairs := []struct {
				op     string
				ct, ss *string
			}{
				{opDecapsOK, c.DetCT, c.DetSS},
				{opDecapsFor, c.EncCT, c.EncSS},
				{opDecapsRand, c.RandomCT, c.RandomSS},
				{opDecapsFlip, c.FlippedCT, c.FlippedSS},
			}
			for _, p := range pairs {
				if p.ct == nil || p.ss == nil {
					continue
				}
				ct, err := decode("ciphertext", p.ct)
				if err != nil {
					r.check(p.op, ps, false, func() string { return at(err.Error()) })
					continue
				}
				ss, err := d.Decapsulate(ct)
				r.check(p.op, ps, err == nil && hex.EncodeToString(ss) == *p.ss, func() string {
					return at(fmt.Sprintf("Go decapsulates %x to %x (err %v)", ct, ss, err))
				})
			}
			if c.MutatedEK != nil && c.MutatedEKValid != nil {
				mek, err := decode("mutated_ek", c.MutatedEK)
				if err != nil {
					r.check(opEKVerdict, ps, false, func() string { return at(err.Error()) })
				} else {
					_, err := impl.newEK(mek)
					r.check(opEKVerdict, ps, (err == nil) == *c.MutatedEKValid, func() string {
						return at(fmt.Sprintf("Go accepts=%v, producer accepts=%v, ek %x", err == nil, *c.MutatedEKValid, mek))
					})
				}
			}
		}
	}
	for _, set := range in.MLDSA {
		r.unsupported("all ML-DSA operations", set.ParameterSet, "ML-DSA is not in the public standard library of Go 1.26 (crypto/mldsa is not importable)")
	}
	checkSLH(r, in, inputName)
	return r
}

// ------------------------------------------------------------------- emit

func random(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

func hx(b []byte) *string { s := hex.EncodeToString(b); return &s }

func emit(n, slhF, slhS uint64) (caseFile, error) {
	out := caseFile{Format: casesFormat, Producer: implementation, MLKEM: []kemSet{}, MLDSA: []dsaSet{}}
	for _, ps := range []string{"ML-KEM-768", "ML-KEM-1024"} {
		impl := kems[ps]
		set := kemSet{ParameterSet: ps}
		for i := uint64(0); i < n; i++ {
			d, err := impl.generate()
			if err != nil {
				return out, err
			}
			e := d.ek()
			m := random(32)
			detSS, detCT, err := e.det(m)
			if err != nil {
				return out, err
			}
			encSS, encCT := e.Encapsulate()
			rct := random(impl.ctLen)
			rss, err := d.Decapsulate(rct)
			if err != nil {
				return out, err
			}
			fct := append([]byte(nil), encCT...)
			bit := mrand.IntN(impl.ctLen * 8)
			fct[bit/8] ^= 1 << (bit % 8)
			fss, err := d.Decapsulate(fct)
			if err != nil {
				return out, err
			}
			mek := append([]byte(nil), e.Bytes()...)
			if i%2 == 0 {
				bit := mrand.IntN(len(mek) * 8)
				mek[bit/8] ^= 1 << (bit % 8)
			} else {
				// Force one 12-bit coefficient to a value in [q, 4095].
				idx := mrand.IntN(256 * impl.k)
				v := 3329 + mrand.IntN(4096-3329)
				base := 3 * (idx / 2)
				if idx%2 == 0 {
					mek[base] = byte(v)
					mek[base+1] = mek[base+1]&0xf0 | byte(v>>8)
				} else {
					mek[base+1] = mek[base+1]&0x0f | byte(v<<4)
					mek[base+2] = byte(v >> 4)
				}
			}
			_, mekErr := impl.newEK(mek)
			valid := mekErr == nil
			set.Cases = append(set.Cases, kemCase{
				Case: i, Seed: *hx(d.Bytes()), EK: hx(e.Bytes()),
				M: hx(m), DetCT: hx(detCT), DetSS: hx(detSS),
				EncCT: hx(encCT), EncSS: hx(encSS),
				RandomCT: hx(rct), RandomSS: hx(rss),
				FlippedCT: hx(fct), FlippedSS: hx(fss),
				MutatedEK: hx(mek), MutatedEKValid: &valid,
			})
		}
		out.MLKEM = append(out.MLKEM, set)
	}
	slh, err := emitSLH(slhF, slhS)
	if err != nil {
		return out, err
	}
	out.SLHDSA = slh
	return out, nil
}

// ------------------------------------------------------------------- main

func usage() {
	fmt.Fprintln(os.Stderr, "usage: interop check CASES.json RESULTS.json | interop emit CASES.json [N [SLH_F SLH_S]]")
	os.Exit(2)
}

func main() {
	if len(os.Args) < 3 {
		usage()
	}
	switch os.Args[1] {
	case "check":
		if len(os.Args) != 4 {
			usage()
		}
		text, err := os.ReadFile(os.Args[2])
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		var in caseFile
		if err := json.Unmarshal(text, &in); err != nil || in.Format != casesFormat {
			fmt.Fprintf(os.Stderr, "%s: not a %s file (%v)\n", os.Args[2], casesFormat, err)
			os.Exit(2)
		}
		r := checkFile(in, os.Args[2])
		out, _ := json.MarshalIndent(r, "", "  ")
		if err := os.WriteFile(os.Args[3], out, 0o644); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		for _, x := range r.Rows {
			if x.Disagreed > 0 {
				os.Exit(1)
			}
		}
	case "emit":
		counts := []uint64{200, 8, 2}
		if len(os.Args) != 3 && len(os.Args) != 4 && len(os.Args) != 6 {
			usage()
		}
		for i, arg := range os.Args[3:] {
			v, err := strconv.ParseUint(arg, 10, 64)
			if err != nil {
				usage()
			}
			counts[i] = v
		}
		file, err := emit(counts[0], counts[1], counts[2])
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		out, _ := json.MarshalIndent(file, "", "  ")
		if err := os.WriteFile(os.Args[2], out, 0o644); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
	default:
		usage()
	}
}
