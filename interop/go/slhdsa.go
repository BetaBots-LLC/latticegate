// SLH-DSA (FIPS 205) through Cloudflare circl's sign/slhdsa, the six SHAKE
// parameter sets, in both directions of the file exchange:
//
//   - check: circl derives the key pair from latticegate's seed
//     (GenerateKey reads SK.seed, SK.prf and PK.seed from the reader, in that
//     order), recomputes the deterministic, hedged (same addrnd) and
//     HashSLH-DSA signatures byte for byte (computing PH(M) itself with Go's
//     hash functions), verifies latticegate's signatures, and gives its own
//     verdicts on the mutated signatures and private key;
//   - emit: circl generates key pairs, signs, mutates its signatures and
//     private keys, and writes its verdicts for latticegate to recompute.
//
// circl does not check PK.root when it imports a private key (FIPS 205,
// Section 3.1); its verdict on a mutated private key is whether a
// deterministic signature made with it verifies under the key's own public
// part, which fails exactly when PK.root does not match.

package main

import (
	"bytes"
	"crypto"
	_ "crypto/sha256" // SHA-224 and SHA-256 for HashSLH-DSA
	_ "crypto/sha3"   // SHA3-224 ... SHA3-512 for HashSLH-DSA
	_ "crypto/sha512" // SHA-384, SHA-512, SHA-512/224, SHA-512/256
	"encoding/hex"
	"fmt"
	mrand "math/rand/v2"
	"runtime"
	"runtime/debug"
	"sync"

	"github.com/cloudflare/circl/sign/slhdsa"
	"github.com/cloudflare/circl/xof"
)

// Row names; they must equal those of ../src/slhdsa.rs (module op).
const (
	opSlhKeygenPK      = "keygen(SK.seed, SK.prf, PK.seed): public key"
	opSlhKeygenSK      = "keygen(SK.seed, SK.prf, PK.seed): 4n-byte private key"
	opSlhSKImport      = "private-key check verdict (valid and mutated 4n-byte keys)"
	opSlhSignDetEmpty  = "sign deterministic, empty context"
	opSlhSignDetCtx    = "sign deterministic, 1-255 byte context"
	opSlhSignHedged    = "sign hedged with injected addrnd"
	opSlhVerifyOurs    = "verifies latticegate signatures"
	opSlhVerdictSig    = "verify verdict, mutated signature (R, FORS, HT, last byte, truncated, extended)"
	opSlhVerdictInput  = "verify verdict, wrong message, context, key or mode"
	opSlhPrehashSign   = "HashSLH-DSA sign (deterministic or injected addrnd)"
	opSlhPrehashVerify = "HashSLH-DSA verify, both directions"
)

// circlImplementation names circl with the version this binary was built
// with (from the module information, so that it follows go.mod).
var circlImplementation = func() string {
	version := "(version unknown)"
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, dep := range info.Deps {
			if dep.Path == "github.com/cloudflare/circl" {
				version = dep.Version
			}
		}
	}
	return "Cloudflare circl " + version + " sign/slhdsa (" + runtime.Version() + ")"
}()

type slhSet struct {
	ParameterSet string    `json:"parameter_set"`
	Producer     *string   `json:"producer,omitempty"`
	Cases        []slhCase `json:"cases"`
}

type slhCase struct {
	Case           uint64     `json:"case"`
	Seed           string     `json:"seed"`
	SK             *string    `json:"sk,omitempty"`
	PK             *string    `json:"pk,omitempty"`
	Msg            string     `json:"msg"`
	Ctx            string     `json:"ctx"`
	Sig            *string    `json:"sig,omitempty"`
	Deterministic  bool       `json:"deterministic"`
	Addrnd         *string    `json:"addrnd,omitempty"`
	HedgedSig      *string    `json:"hedged_sig,omitempty"`
	PH             *string    `json:"ph,omitempty"`
	PHSig          *string    `json:"ph_sig,omitempty"`
	Mutated        []mutation `json:"mutated,omitempty"`
	MutatedSK      *string    `json:"mutated_sk,omitempty"`
	MutatedSKValid *bool      `json:"mutated_sk_valid,omitempty"`
}

// mutation is an edit of (pk, msg, ctx, sig) that every verifier must
// reject; the format and the order in which the fields apply are those of
// Mutation in ../src/slhdsa.rs.
type mutation struct {
	Kind     string  `json:"kind"`
	FlipByte *uint64 `json:"flip_byte,omitempty"`
	FlipMask *uint8  `json:"flip_mask,omitempty"`
	Truncate *uint64 `json:"truncate,omitempty"`
	Append   *string `json:"append,omitempty"`
	Msg      *string `json:"msg,omitempty"`
	Ctx      *string `json:"ctx,omitempty"`
	PK       *string `json:"pk,omitempty"`
	Valid    *bool   `json:"valid"`
}

// slhParams: FIPS 205, Table 2, for the signature layout
// R (n) || FORS (k (1 + a) n) || HT (d (2n + 3 + h') n).
type slhParams struct {
	name          string
	id            slhdsa.ID
	n, k, a, d, h int
	slow          bool
}

var slhSets = []slhParams{
	{"SLH-DSA-SHAKE-128s", slhdsa.SHAKE_128s, 16, 14, 12, 7, 9, true},
	{"SLH-DSA-SHAKE-128f", slhdsa.SHAKE_128f, 16, 33, 6, 22, 3, false},
	{"SLH-DSA-SHAKE-192s", slhdsa.SHAKE_192s, 24, 17, 14, 7, 9, true},
	{"SLH-DSA-SHAKE-192f", slhdsa.SHAKE_192f, 24, 33, 8, 22, 3, false},
	{"SLH-DSA-SHAKE-256s", slhdsa.SHAKE_256s, 32, 22, 14, 8, 8, true},
	{"SLH-DSA-SHAKE-256f", slhdsa.SHAKE_256f, 32, 35, 9, 17, 4, false},
}

func (p slhParams) forsLen() int { return p.k * (1 + p.a) * p.n }
func (p slhParams) htLen() int   { return p.d * (2*p.n + 3 + p.h) * p.n }
func (p slhParams) sigLen() int  { return p.n + p.forsLen() + p.htLen() }

func slhParamsByName(name string) (slhParams, bool) {
	for _, p := range slhSets {
		if p.name == name {
			return p, true
		}
	}
	return slhParams{}, false
}

// preHashNames are the case-file names of ../src/slhdsa.rs (PREHASH_NAMES).
var preHashNames = []string{
	"SHA2-224", "SHA2-256", "SHA2-384", "SHA2-512", "SHA2-512/224", "SHA2-512/256",
	"SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512", "SHAKE128", "SHAKE256",
}

// preHashMessage computes PH(msg) with Go's own hash functions (circl's
// SHAKE for the two XOFs) and returns circl's HashSLH-DSA message.
func preHashMessage(name string, msg []byte) (*slhdsa.Message, error) {
	hashes := map[string]crypto.Hash{
		"SHA2-224": crypto.SHA224, "SHA2-256": crypto.SHA256, "SHA2-384": crypto.SHA384,
		"SHA2-512": crypto.SHA512, "SHA2-512/224": crypto.SHA512_224, "SHA2-512/256": crypto.SHA512_256,
		"SHA3-224": crypto.SHA3_224, "SHA3-256": crypto.SHA3_256, "SHA3-384": crypto.SHA3_384,
		"SHA3-512": crypto.SHA3_512,
	}
	var ph *slhdsa.PreHash
	var err error
	switch {
	case name == "SHAKE128":
		ph, err = slhdsa.NewPreHashWithXof(xof.SHAKE128)
	case name == "SHAKE256":
		ph, err = slhdsa.NewPreHashWithXof(xof.SHAKE256)
	default:
		h, ok := hashes[name]
		if !ok {
			return nil, fmt.Errorf("unknown pre-hash function %q; use one of %v", name, preHashNames)
		}
		ph, err = slhdsa.NewPreHashWithHash(h)
	}
	if err != nil {
		return nil, err
	}
	if _, err := ph.Write(msg); err != nil {
		return nil, err
	}
	return ph.BuildMessage()
}

func unhex(field string, value *string) ([]byte, error) {
	if value == nil {
		return nil, fmt.Errorf("%s missing", field)
	}
	b, err := hex.DecodeString(*value)
	if err != nil {
		return nil, fmt.Errorf("%s: %v; fix the producer of the case file", field, err)
	}
	return b, nil
}

type applied struct{ pk, msg, ctx, sig []byte }

// row is the matrix row of a mutation.
func (m mutation) row() string {
	if m.Msg != nil || m.Ctx != nil || m.PK != nil {
		return opSlhVerdictInput
	}
	return opSlhVerdictSig
}

func (m mutation) describe() string {
	s := m.Kind
	if m.FlipByte != nil && m.FlipMask != nil {
		s += fmt.Sprintf(", signature byte %d ^= 0x%02x", *m.FlipByte, *m.FlipMask)
	}
	if m.Truncate != nil {
		s += fmt.Sprintf(", signature truncated to %d bytes", *m.Truncate)
	}
	if m.Append != nil {
		s += ", signature extended by " + *m.Append
	}
	for _, f := range []struct {
		name  string
		value *string
	}{{"msg", m.Msg}, {"ctx", m.Ctx}, {"pk", m.PK}} {
		if f.value != nil {
			s += ", " + f.name + " " + *f.value
		}
	}
	return s
}

func (m mutation) apply(pk, msg, ctx, sig []byte) (applied, error) {
	out := applied{bytes.Clone(pk), bytes.Clone(msg), bytes.Clone(ctx), bytes.Clone(sig)}
	var err error
	if m.PK != nil {
		if out.pk, err = unhex("mutation pk", m.PK); err != nil {
			return out, err
		}
	}
	if m.Msg != nil {
		if out.msg, err = unhex("mutation msg", m.Msg); err != nil {
			return out, err
		}
	}
	if m.Ctx != nil {
		if out.ctx, err = unhex("mutation ctx", m.Ctx); err != nil {
			return out, err
		}
	}
	switch {
	case m.FlipByte == nil && m.FlipMask == nil:
	case m.FlipByte != nil && m.FlipMask != nil && *m.FlipMask != 0:
		if *m.FlipByte >= uint64(len(out.sig)) {
			return out, fmt.Errorf("flip_byte %d is beyond the %d-byte signature", *m.FlipByte, len(out.sig))
		}
		out.sig[*m.FlipByte] ^= *m.FlipMask
	default:
		return out, fmt.Errorf("flip_byte needs a non-zero flip_mask and the reverse")
	}
	if m.Truncate != nil {
		if *m.Truncate >= uint64(len(out.sig)) {
			return out, fmt.Errorf("truncate %d does not shorten the %d-byte signature", *m.Truncate, len(out.sig))
		}
		out.sig = out.sig[:*m.Truncate]
	}
	if m.Append != nil {
		extra, err := unhex("mutation append", m.Append)
		if err != nil {
			return out, err
		}
		if len(extra) == 0 {
			return out, fmt.Errorf("append is empty")
		}
		out.sig = append(out.sig, extra...)
	}
	if bytes.Equal(out.pk, pk) && bytes.Equal(out.msg, msg) && bytes.Equal(out.ctx, ctx) && bytes.Equal(out.sig, sig) {
		return out, fmt.Errorf("mutation %q changes nothing", m.Kind)
	}
	return out, nil
}

// circlVerify imports pk (any 2n bytes) and verifies sig on (msg, ctx).
func circlVerify(id slhdsa.ID, pk, msg, ctx, sig []byte) bool {
	key := slhdsa.PublicKey{ID: id}
	if key.UnmarshalBinary(pk) != nil {
		return false
	}
	return slhdsa.Verify(&key, slhdsa.NewMessage(msg), sig, ctx)
}

// circlKeyConsistent imports a 4n-byte private key (circl makes no PK.root
// check) and reports whether a deterministic signature made with it verifies
// under its own public part.
func circlKeyConsistent(id slhdsa.ID, sk []byte) bool {
	key := slhdsa.PrivateKey{ID: id}
	if key.UnmarshalBinary(sk) != nil {
		return false
	}
	sig, err := slhdsa.SignDeterministic(&key, slhdsa.NewMessage(nil), nil)
	if err != nil {
		return false
	}
	pub := key.PublicKey()
	return slhdsa.Verify(&pub, slhdsa.NewMessage(nil), sig, nil)
}

func okWord(accepts bool) string {
	if accepts {
		return "accepts"
	}
	return "rejects"
}

// parallel runs work(0..n) on runtime.NumCPU() goroutines.
func parallel(n int, work func(i int)) {
	jobs := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < runtime.NumCPU(); w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				work(i)
			}
		}()
	}
	for i := 0; i < n; i++ {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
}

// ------------------------------------------------------------------ check

func checkSLH(r *report, in caseFile, inputName string) {
	type job struct {
		p  slhParams
		ps string
		c  slhCase
	}
	var jobs []job
	for _, set := range in.SLHDSA {
		p, ok := slhParamsByName(set.ParameterSet)
		if !ok {
			ps := set.ParameterSet
			r.checkFor(circlImplementation, "unknown parameter set", ps, false, func() string {
				return fmt.Sprintf("%s: unknown SLH-DSA parameter set %q; circl is checked on the six SHAKE sets", inputName, ps)
			})
			continue
		}
		for _, c := range set.Cases {
			jobs = append(jobs, job{p, set.ParameterSet, c})
		}
	}
	results := make([]*report, len(jobs))
	parallel(len(jobs), func(i int) {
		results[i] = newReport()
		checkSLHCase(results[i], jobs[i].p, jobs[i].c, inputName)
	})
	for _, x := range results {
		r.merge(x)
	}
	for _, set := range in.SLHDSA {
		if _, ok := slhParamsByName(set.ParameterSet); ok {
			r.note(circlImplementation, opSlhSKImport, set.ParameterSet, "circl imports a private key without the PK.root check of FIPS 205, Section 3.1; its verdict is whether a deterministic signature made with the key verifies under the key's own public part")
		}
	}
}

func checkSLHCase(r *report, p slhParams, c slhCase, inputName string) {
	impl, ps := circlImplementation, p.name
	at := func(what string) string { return fmt.Sprintf("%s %s case %d: %s", inputName, ps, c.Case, what) }
	fail := func(op string, err error) {
		r.checkFor(impl, op, ps, false, func() string { return at(err.Error()) })
	}
	seed, err := unhex("seed", &c.Seed)
	if err == nil && len(seed) != 3*p.n {
		err = fmt.Errorf("seed: %d bytes, expected %d", len(seed), 3*p.n)
	}
	if err != nil {
		fail(opSlhKeygenPK, err)
		return
	}
	msg, err1 := unhex("msg", &c.Msg)
	ctx, err2 := unhex("ctx", &c.Ctx)
	if err1 != nil || err2 != nil {
		fail(opSlhKeygenPK, fmt.Errorf("%v %v", err1, err2))
		return
	}
	pub, priv, err := slhdsa.GenerateKey(bytes.NewReader(seed), p.id)
	if err != nil {
		fail(opSlhKeygenPK, err)
		return
	}
	pk, _ := pub.MarshalBinary()
	sk, _ := priv.MarshalBinary()
	// Mutations edit the producer's public key, when it gives one.
	basePK := pk
	if c.PK != nil {
		r.checkFor(impl, opSlhKeygenPK, ps, hex.EncodeToString(pk) == *c.PK, func() string { return at("circl pk " + hex.EncodeToString(pk)) })
		if theirs, err := unhex("pk", c.PK); err == nil {
			basePK = theirs
		}
	}
	if c.SK != nil {
		r.checkFor(impl, opSlhKeygenSK, ps, hex.EncodeToString(sk) == *c.SK, func() string { return at("circl private key " + hex.EncodeToString(sk)) })
	}
	var sig []byte
	if c.Sig != nil {
		if sig, err = unhex("sig", c.Sig); err != nil {
			fail(opSlhVerifyOurs, err)
			return
		}
		r.checkFor(impl, opSlhVerifyOurs, ps, slhdsa.Verify(&pub, slhdsa.NewMessage(msg), sig, ctx), func() string { return at("circl rejects the signature") })
		if c.Deterministic {
			op := opSlhSignDetEmpty
			if len(ctx) > 0 {
				op = opSlhSignDetCtx
			}
			ours, err := slhdsa.SignDeterministic(&priv, slhdsa.NewMessage(msg), ctx)
			r.checkFor(impl, op, ps, err == nil && bytes.Equal(ours, sig), func() string {
				return at(fmt.Sprintf("circl's deterministic signature differs (err %v)", err))
			})
		}
	}
	if c.Addrnd != nil && c.HedgedSig != nil {
		addrnd, err1 := unhex("addrnd", c.Addrnd)
		hedged, err2 := unhex("hedged_sig", c.HedgedSig)
		if err1 != nil || err2 != nil {
			fail(opSlhSignHedged, fmt.Errorf("%v %v", err1, err2))
		} else {
			ours, err := slhdsa.SignRandomized(&priv, bytes.NewReader(addrnd), slhdsa.NewMessage(msg), ctx)
			r.checkFor(impl, opSlhSignHedged, ps, err == nil && bytes.Equal(ours, hedged), func() string {
				return at(fmt.Sprintf("circl's signature with addrnd %x differs (err %v)", addrnd, err))
			})
			r.checkFor(impl, opSlhVerifyOurs, ps, slhdsa.Verify(&pub, slhdsa.NewMessage(msg), hedged, ctx), func() string { return at("circl rejects the hedged signature") })
		}
	}
	if c.PH != nil && c.PHSig != nil {
		phSig, err := unhex("ph_sig", c.PHSig)
		var m *slhdsa.Message
		if err == nil {
			m, err = preHashMessage(*c.PH, msg)
		}
		if err != nil {
			fail(opSlhPrehashSign, err)
		} else {
			if c.Deterministic {
				ours, err := slhdsa.SignDeterministic(&priv, m, ctx)
				r.checkFor(impl, opSlhPrehashSign, ps, err == nil && bytes.Equal(ours, phSig), func() string {
					return at(fmt.Sprintf("circl's deterministic HashSLH-DSA (%s) signature differs (err %v)", *c.PH, err))
				})
			}
			r.checkFor(impl, opSlhPrehashVerify, ps, slhdsa.Verify(&pub, m, phSig, ctx), func() string {
				return at("circl rejects the HashSLH-DSA (" + *c.PH + ") signature")
			})
		}
	}
	if len(c.Mutated) > 0 && sig == nil {
		fail(opSlhVerdictSig, fmt.Errorf("mutations without the signature they edit; add sig"))
	} else {
		for _, m := range c.Mutated {
			if m.Valid == nil {
				fail(m.row(), fmt.Errorf("mutation %s has no verdict (valid)", m.describe()))
				continue
			}
			a, err := m.apply(basePK, msg, ctx, sig)
			if err != nil {
				fail(m.row(), err)
				continue
			}
			accepted := circlVerify(p.id, a.pk, a.msg, a.ctx, a.sig)
			valid := *m.Valid
			r.checkFor(impl, m.row(), ps, accepted == valid, func() string {
				return at(fmt.Sprintf("%s: circl %s / producer %s", m.describe(), okWord(accepted), okWord(valid)))
			})
		}
	}
	if c.MutatedSK != nil && c.MutatedSKValid != nil {
		bad, err := unhex("mutated_sk", c.MutatedSK)
		if err != nil {
			fail(opSlhSKImport, err)
		} else {
			consistent := circlKeyConsistent(p.id, bad)
			valid := *c.MutatedSKValid
			r.checkFor(impl, opSlhSKImport, ps, consistent == valid, func() string {
				return at(fmt.Sprintf("circl's signature with private key %x %s; producer %s the key", bad, map[bool]string{true: "verifies", false: "does not verify"}[consistent], okWord(valid)))
			})
		}
	}
}

// ------------------------------------------------------------------- emit

func randomMessage() []byte {
	switch mrand.IntN(6) {
	case 0:
		return []byte{}
	case 1:
		return random(1)
	case 2:
		return random(4096 + mrand.IntN(4096))
	default:
		return random(mrand.IntN(300))
	}
}

func flipMutation(kind string, byteIndex int) mutation {
	b := uint64(byteIndex)
	mask := uint8(1) << mrand.IntN(8)
	return mutation{Kind: kind, FlipByte: &b, FlipMask: &mask}
}

// slhMutations mirrors mutations() of ../src/slhdsa.rs with Go's randomness.
func slhMutations(p slhParams, pk, msg, ctx []byte) []mutation {
	n, fors, length := p.n, p.forsLen(), p.sigLen()
	cut := uint64(length - 1 - mrand.IntN(n))
	extra := *hx(random(1 + mrand.IntN(n)))
	out := []mutation{
		flipMutation("R bit", mrand.IntN(n)),
		flipMutation("FORS bit", n+mrand.IntN(fors)),
		flipMutation("HT bit", n+fors+mrand.IntN(p.htLen())),
		flipMutation("last byte", length-1),
		{Kind: "truncated", Truncate: &cut},
		{Kind: "extended", Append: &extra},
	}
	wrongMsg := bytes.Clone(msg)
	if len(wrongMsg) == 0 {
		wrongMsg = []byte{0}
	} else {
		bit := mrand.IntN(len(wrongMsg) * 8)
		wrongMsg[bit/8] ^= 1 << (bit % 8)
	}
	wrongCtx := bytes.Clone(ctx)
	if len(wrongCtx) < 255 {
		wrongCtx = append(wrongCtx, 0)
	} else {
		wrongCtx = wrongCtx[:254]
	}
	wrongPK := bytes.Clone(pk)
	bit := mrand.IntN(len(wrongPK) * 8)
	wrongPK[bit/8] ^= 1 << (bit % 8)
	out = append(out,
		mutation{Kind: "wrong message", Msg: hx(wrongMsg)},
		mutation{Kind: "wrong context", Ctx: hx(wrongCtx)},
		mutation{Kind: "wrong key", PK: hx(wrongPK)},
	)
	return out
}

func emitSLHCase(p slhParams, i uint64) (slhCase, error) {
	pub, priv, err := slhdsa.GenerateKey(nil, p.id)
	if err != nil {
		return slhCase{}, err
	}
	pk, _ := pub.MarshalBinary()
	sk, _ := priv.MarshalBinary()
	msg := randomMessage()
	ctx := []byte{}
	if i%2 == 1 {
		ctx = random(1 + mrand.IntN(255))
	}
	sig, err := slhdsa.SignDeterministic(&priv, slhdsa.NewMessage(msg), ctx)
	if err != nil {
		return slhCase{}, err
	}
	addrnd := random(p.n)
	hedged, err := slhdsa.SignRandomized(&priv, bytes.NewReader(addrnd), slhdsa.NewMessage(msg), ctx)
	if err != nil {
		return slhCase{}, err
	}
	phName := preHashNames[i%uint64(len(preHashNames))]
	phMsg, err := preHashMessage(phName, msg)
	if err != nil {
		return slhCase{}, err
	}
	phSig, err := slhdsa.SignDeterministic(&priv, phMsg, ctx)
	if err != nil {
		return slhCase{}, err
	}
	mutated := slhMutations(p, pk, msg, ctx)
	for j := range mutated {
		a, err := mutated[j].apply(pk, msg, ctx, sig)
		if err != nil {
			return slhCase{}, err
		}
		valid := circlVerify(p.id, a.pk, a.msg, a.ctx, a.sig)
		mutated[j].Valid = &valid
	}
	badSK := bytes.Clone(sk)
	part := int(i % 4) // SK.seed, SK.prf, PK.seed, PK.root
	bit := mrand.IntN(p.n * 8)
	badSK[part*p.n+bit/8] ^= 1 << (bit % 8)
	badValid := circlKeyConsistent(p.id, badSK)
	return slhCase{
		Case: i, Seed: *hx(sk[:3*p.n]), SK: hx(sk), PK: hx(pk),
		Msg: *hx(msg), Ctx: *hx(ctx), Sig: hx(sig), Deterministic: true,
		Addrnd: hx(addrnd), HedgedSig: hx(hedged),
		PH: &phName, PHSig: hx(phSig),
		Mutated: mutated, MutatedSK: hx(badSK), MutatedSKValid: &badValid,
	}, nil
}

// emitSLH writes f cases per "f" set and s per "s" set, computed in
// parallel (slow sets first).
func emitSLH(f, s uint64) ([]slhSet, error) {
	type job struct {
		set int
		i   uint64
	}
	var jobs []job
	for _, slow := range []bool{true, false} {
		for set, p := range slhSets {
			if p.slow != slow {
				continue
			}
			count := f
			if slow {
				count = s
			}
			for i := uint64(0); i < count; i++ {
				jobs = append(jobs, job{set, i})
			}
		}
	}
	cases := make([]slhCase, len(jobs))
	errs := make([]error, len(jobs))
	parallel(len(jobs), func(k int) {
		cases[k], errs[k] = emitSLHCase(slhSets[jobs[k].set], jobs[k].i)
	})
	producer := circlImplementation
	out := make([]slhSet, len(slhSets))
	for set, p := range slhSets {
		out[set] = slhSet{ParameterSet: p.name, Producer: &producer, Cases: []slhCase{}}
	}
	// Within a set, jobs are in case order.
	for k, j := range jobs {
		if errs[k] != nil {
			return nil, fmt.Errorf("%s case %d: %v", slhSets[j.set].name, j.i, errs[k])
		}
		out[j.set].Cases = append(out[j.set].Cases, cases[k])
	}
	return out, nil
}
