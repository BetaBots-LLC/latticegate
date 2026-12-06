# latticegate-keccak

SHA-3 (SHA3-224, -256, -384, -512) and SHAKE (SHAKE128, SHAKE256) as specified
in [FIPS 202](https://doi.org/10.6028/NIST.FIPS.202), in safe, `no_std` Rust
with no allocation. It is the hashing foundation of the
[latticegate](https://github.com/BetaBots-LLC/latticegate/blob/main/README.md) implementations of ML-KEM and ML-DSA.

> [!warning]
> Unaudited, and not FIPS 140-3 validated. See
> [docs/compliance.md](https://github.com/BetaBots-LLC/latticegate/blob/main/docs/compliance.md).

```rust
use latticegate_keccak::{Sha3_256, Shake256};

let digest: [u8; 32] = Sha3_256::digest(b"abc");

let mut xof = Shake256::new();
xof.absorb(b"seed");
let mut reader = xof.finalize();
let mut block = [0u8; 64];
reader.squeeze(&mut block); // call as often as needed
```

## Properties

- No `unsafe`; one dependency (`zeroize`, to clear sponge states on drop).
- No branch, table lookup or memory access that depends on the data being
  hashed.
- Byte-oriented interface only. The bit-level interface of FIPS 202 is not
  exposed.

## Tests

The NIST ACVP sample vectors for all six functions, vendored under
[`vectors/acvp/`](https://github.com/BetaBots-LLC/latticegate/tree/main/vectors): functional tests, Monte Carlo tests,
variable-output tests and (as an ignored-by-default test, because it hashes
several gibibytes) the large-data tests. Bit-oriented cases in the vector
files do not apply to a byte-oriented implementation and are counted, not
run.

```sh
cargo test -p latticegate-keccak
cargo test -p latticegate-keccak --release -- --ignored
```
