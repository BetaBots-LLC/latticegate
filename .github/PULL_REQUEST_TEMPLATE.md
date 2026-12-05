## What and why

<!-- What does this change, and what problem does it solve? Link the issue. -->

## How it was checked

<!-- Commands you ran and what they printed. For cryptographic code: which vectors, which targets. -->

## Checklist

- [ ] Every commit is signed off (`git commit -s`; [why](../CONTRIBUTING.md#sign-off-developer-certificate-of-origin)).
- [ ] `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --all-features -- -D warnings` and `cargo test --workspace --all-features` pass.
- [ ] New behaviour has a test; a bug fix has a test that failed before it.
- [ ] Documentation and examples match the code (README examples are compiled or run in CI).
- [ ] No claim of audit, validation, compliance or approval that the evidence does not support ([docs/compliance.md](../docs/compliance.md)).

If this touches `crates/keccak`, `crates/ct`, `crates/mlkem` or `crates/mldsa`:

- [ ] No `unsafe`, and no branch, table index, division or early exit that depends on a secret.
- [ ] Every intentional disclosure of a secret-derived value has a `DECLASSIFY:` comment saying why it is safe.
- [ ] No test vector was removed, skipped or loosened.
- [ ] `scripts/ct-valgrind.sh` and `scripts/check-no-division.sh` pass.

AI assistance:

- [ ] I have said below which parts, if any, were drafted with an AI system, and I have read and understood every line I am submitting ([docs/ai-assistance.md](../docs/ai-assistance.md)).
