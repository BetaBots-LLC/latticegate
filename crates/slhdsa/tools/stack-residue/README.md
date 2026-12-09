# stack-residue (SLH-DSA)

A measurement tool for `latticegate-slhdsa`, built like
`crates/mldsa/tools/stack-residue`. For every secret-handling operation
(`from_seed`, `generate`, `from_expanded_bytes`, `to_expanded_bytes`,
`to_seed`, `sign`, `sign_prehashed`, and the hazmat `sign_internal`) and
`verify`, for all six parameter sets, on a fresh thread, it paints 4 MiB of
stack, runs the operation, and reads the region back: the deepest byte
written is the operation's peak stack, and the region is searched for
copies of the operation's secrets. So are the live frames between the
measuring frame and the thread's entry (the operation's own result left
out), where an inlined part of the library could leave a copy.

What it searches for:

- SK.seed, SK.prf and addrnd, whole and as 8-byte pieces (one Keccak lane:
  the SHAKE256 sponges of PRF and PRF_msg hold their inputs lane by lane);
- two WOTS+ secret values of the top XMSS tree (computed by key
  generation, import and signing);
- for signing: the WOTS+ secret value of the layer-0 key that signs, the
  first secret value of its neighbour (whose chains signing computes for
  the authentication path) and that value's chain one step on, which no
  signature publishes; and two FORS secret values the signature does not
  reveal (the siblings of the revealed leaves of the first and last tree).
  The tool computes them from the key and the message independently of
  the library.

A WOTS+ secret value that the signature itself contains (its base-w digit
is 0, so the chain value is the secret value, FIPS 205, Algorithm 7) is
reported as "published in the signature" and not counted. Exit status 1 if
anything else is found.

What it does not search for: the secret values and chain values of the
middle layers and of the other WOTS+ keys and FORS leaves (a sample of
each kind is searched, not every value), tree nodes, and the sponge state
beyond the input lanes. What it does not reach: registers, the heap,
copies the caller makes, other targets and compiler versions than those
run, and builds with the `dit` feature.

It reads uninitialised and live stack memory on purpose, which needs
`unsafe`. It therefore lives outside the workspace (it has its own
`[workspace]`), is never published, and is not part of the library or of
its test suite.

```sh
cd crates/slhdsa/tools/stack-residue
cargo run --release                                    # opt-level 3
CARGO_PROFILE_RELEASE_OPT_LEVEL=z cargo run --release  # also 1, 2, s
cargo run                                              # opt-level 0 (minutes: "s"-set signing)
SLHDSA_RESIDUE_SKIP_SMALL_SIGNING=1 cargo run          # without "s"-set signing

# The frames below the scrub's guard (a build whose scrub writes a marker,
# not zeros; it leaves secrets in dead stack, so use it for this only):
RUSTFLAGS="--cfg latticegate_slhdsa_measure_frames" CARGO_TARGET_DIR=target/frames cargo run --release
```

The measurement build fails if the frames any operation uses below the
function that holds the scrub's guard exceed 24 KiB (the 32 KiB the scrub
overwrites, less a quarter), or if an operation that must scrub left no
marker. It also prints, per operation, how many copies of secrets the
residue check would have found without the scrub: the negative control.
CI runs the residue check at opt-levels 3 and 0 and the measurement under
the test profile and in release. The results are recorded in
`../../CONFORMANCE.md`.
