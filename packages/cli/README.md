# latticegate-cli

The [latticegate command-line tool](https://latticegate.dev/docs/reference/cli),
prebuilt, for JavaScript projects: post-quantum (ML-DSA, ML-KEM) keys,
signatures and JSON Web Tokens, policy profiles, `doctor`, which checks
whether your tokens fit through cookies, proxies and load balancers, and
`scan`, which finds the RSA and elliptic-curve signatures a codebase or a TLS
endpoint still uses (`npx latticegate-cli scan code .`; exit status 0 means
nothing classical was found in what was read, which is not proof that
nothing is there, and in CI pass `--strict` and a suppression file from
outside the checkout, as [the scan guide](https://latticegate.dev/docs/guides/scan#in-ci)
shows). Nothing is compiled and no Rust toolchain is needed.

> [!warning] Experimental and unaudited
> latticegate's ML-DSA and ML-KEM code has not been independently audited
> and is not FIPS 140-3 validated. `latticegate info` says so every time. See
> [docs/compliance.md](https://latticegate.dev/docs/concepts/compliance).

> [!note] Not in 0.1.1
> This package is published from the next release on. Until then, use
> `cargo install latticegate-cli --locked` or an archive from
> [GitHub Releases](https://github.com/BetaBots-LLC/latticegate/releases).

## Run it

```sh
npx latticegate-cli doctor                 # once, without installing
npm install --save-dev latticegate-cli     # or pnpm, yarn, bun
npx latticegate doctor                     # then the command is `latticegate`
```

Node.js 20 or later, on Linux (x86-64, arm64; any distribution, Alpine
included), macOS (arm64, x86-64) or Windows (x86-64). The commands, options,
`--json` output and exit statuses are those of the tool, documented in its
[reference](https://latticegate.dev/docs/reference/cli).

The JavaScript library is the package [`latticegate`](https://www.npmjs.com/package/latticegate);
this package does not contain it, and the library contains no binary.

## How it works

The binary for each platform is in a package of its own, listed here as an
optional dependency at exactly this version:

| Package | Platform | Binary |
| --- | --- | --- |
| `latticegate-cli-linux-x64` | Linux x86-64 | `x86_64-unknown-linux-musl`, statically linked |
| `latticegate-cli-linux-arm64` | Linux arm64 | `aarch64-unknown-linux-musl`, statically linked |
| `latticegate-cli-darwin-arm64` | macOS arm64 | `aarch64-apple-darwin` |
| `latticegate-cli-darwin-x64` | macOS x86-64 | `x86_64-apple-darwin` |
| `latticegate-cli-win32-x64` | Windows x86-64 | `x86_64-pc-windows-msvc` |

npm installs only the one whose `os` and `cpu` match the machine. The
`latticegate` command is a short script without dependencies that finds that
package, checks that its version equals its own, and runs the binary with
the same arguments, standard input and output, and exit status. Nothing runs
at install time and nothing is downloaded at run time.

Each binary is the same file as in the GitHub release archive for its
target, built with the `hybrid`, `classical` and `slh-dsa` features (each
stays off until a command asks for it). The packages are published from the
repository's release workflow with npm provenance (`npm audit signatures`
checks it), and each archive has a build attestation
(`gh attestation verify <archive> --repo BetaBots-LLC/latticegate`). Why it
is built this way: [ADR 0008](https://latticegate.dev/docs/project/decisions/0008-command-line-tool-on-npm-and-binstall).

## When there is no binary

If the launcher cannot run a binary it says why on standard error (or, with
`--json`, in one JSON object on standard output, `command` being `null`) and
exits with status 5:

| Error code | Cause | What to do |
| --- | --- | --- |
| `unsupported-platform` | No binary is built for this operating system and processor. | `cargo install latticegate-cli --locked` (Rust 1.85 or later). |
| `binary-not-installed` | Optional dependencies were left out (`--omit=optional`, `--no-optional`, an `omit` setting). | Reinstall without that setting, or use `cargo install`. |
| `binary-version-mismatch` | The platform package has another version than `latticegate-cli`. | `npm install latticegate-cli@<version>` so that npm picks the matching one. |
| `binary-not-started` | The operating system refused to start the binary. | Reinstall; the error names the file and the reason. |

## Other ways to install

- `cargo install latticegate-cli --locked`: builds from source.
- `cargo binstall latticegate-cli`: the release archive, through
  [cargo-binstall](https://github.com/cargo-bins/cargo-binstall).
- Homebrew: the formula `latticegate.rb` attached to each GitHub release.
- The archives themselves, from [GitHub Releases](https://github.com/BetaBots-LLC/latticegate/releases).

## Licence

MIT OR Apache-2.0.
