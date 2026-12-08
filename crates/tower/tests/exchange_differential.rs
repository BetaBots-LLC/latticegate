//! Differential test of the token exchange: the same requests, answered by
//! this crate and by the npm package, must get the same answers.
//!
//! Every case of `tests/exchange-cases/cases.json` is replayed with seeded
//! mutations of each request appended (provider tokens with a character
//! replaced, cut, re-encoded or with parts swapped; other audiences and
//! scopes; form bodies with a pair dropped, repeated or altered, other
//! content types and methods). Rust answers them here; the TypeScript
//! driver (`packages/latticegate/test/exchange-cases.ts`, run with Node.js
//! on the built package) answers the same file. The outcomes compared are
//! whether a token was minted, the error code, the HTTP status and `error`,
//! the minted token's subject, actor, scope, audience, lifetime and origin,
//! and its claims (all but `jti`).
//!
//! Needs Node.js 23.6 or later (type stripping) and the built package
//! (`pnpm --filter latticegate build`). Without them the test says so and
//! passes, unless `LATTICEGATE_EXCHANGE_DIFFERENTIAL=require` (as in CI).
//! `LATTICEGATE_FUZZ_SEED` picks another seed; `LATTICEGATE_INTEROP_SCALE`
//! multiplies the number of mutations.

mod exchange_support;

use std::path::PathBuf;
use std::process::Command;

use exchange_support::{build, comparable, file, step};
use serde_json::{Value, json};

/// SplitMix64: a small seeded generator, so that a failure can be replayed.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(n.max(1)).unwrap_or(1)).unwrap_or(0)
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
}

const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.";

fn b64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..=chunk.len() {
            out.push(char::from(TABLE[((n >> (18 - 6 * i)) & 0x3f) as usize]));
        }
    }
    out
}

/// A changed provider token.
fn mutate_token(rng: &mut Rng, token: &str) -> String {
    let parts: Vec<&str> = token.split('.').collect();
    match rng.below(7) {
        0 if !token.is_empty() => {
            let at = rng.below(token.len());
            let mut bytes = token.as_bytes().to_vec();
            bytes[at] = *rng.pick(ALPHABET);
            String::from_utf8(bytes).unwrap_or_default()
        }
        1 => token[..rng.below(token.len() + 1)].to_owned(),
        2 if parts.len() == 3 => format!("{}.{}.{}", parts[1], parts[0], parts[2]),
        3 if parts.len() == 3 => {
            let header: Value =
                serde_json::from_slice(&exchange_support::try_unb64(parts[0]).unwrap_or_default())
                    .unwrap_or_else(|_| json!({}));
            let mut header = header.as_object().cloned().unwrap_or_default();
            let name = *rng.pick(&["alg", "kid", "typ", "crit", "b64", "jwk", "jku"]);
            let values = [
                Value::Null,
                json!("none"),
                json!("HS256"),
                json!("RS256"),
                json!("ES256"),
                json!("EdDSA"),
                json!(""),
                json!(["exp"]),
                json!(false),
                json!(1),
            ];
            let value = rng.pick(&values).clone();
            if value.is_null() {
                header.remove(name);
            } else {
                header.insert(name.to_owned(), value);
            }
            format!(
                "{}.{}.{}",
                b64(Value::Object(header).to_string().as_bytes()),
                parts[1],
                parts[2]
            )
        }
        4 if parts.len() == 3 => {
            let claims: Value =
                serde_json::from_slice(&exchange_support::try_unb64(parts[1]).unwrap_or_default())
                    .unwrap_or_else(|_| json!({}));
            let mut claims = claims.as_object().cloned().unwrap_or_default();
            let names: Vec<String> = claims.keys().cloned().collect();
            let name = if names.is_empty() {
                "sub".to_owned()
            } else {
                rng.pick(&names).clone()
            };
            let values = [
                Value::Null,
                json!(0),
                json!(-1),
                json!("x"),
                json!([]),
                json!({}),
                json!(true),
            ];
            claims.insert(name, rng.pick(&values).clone());
            format!(
                "{}.{}.{}",
                parts[0],
                b64(Value::Object(claims).to_string().as_bytes()),
                parts[2]
            )
        }
        5 => {
            let extra: String = (0..rng.below(20))
                .map(|_| char::from(*rng.pick(ALPHABET)))
                .collect();
            format!("{token}.{extra}")
        }
        _ => (0..rng.below(300))
            .map(|_| char::from(*rng.pick(ALPHABET)))
            .collect(),
    }
}

/// A changed request step.
fn mutate(rng: &mut Rng, original: &Value) -> Value {
    let mut changed = original.clone();
    if let Some(request) = changed.get_mut("exchange") {
        match rng.below(4) {
            0 => {
                request["audience"] =
                    json!(*rng.pick(&["orders-api", "billing-api", "payments-api", ""]));
            }
            1 => {
                request["scope"] = json!(*rng.pick(&[
                    "orders:read",
                    "orders:read orders:write",
                    "read:orders",
                    " x",
                    "a\"b",
                    "",
                ]));
            }
            _ => {
                let token = request["token"].as_str().unwrap_or_default().to_owned();
                request["token"] = json!(mutate_token(rng, &token));
            }
        }
        return changed;
    }
    let request = &mut changed["http"];
    let body = request["body"].as_str().unwrap_or_default().to_owned();
    let pairs: Vec<&str> = if body.is_empty() {
        Vec::new()
    } else {
        body.split('&').collect()
    };
    match rng.below(6) {
        0 if !pairs.is_empty() => {
            let drop = rng.below(pairs.len());
            let kept: Vec<&str> = pairs
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != drop)
                .map(|(_, p)| *p)
                .collect();
            request["body"] = json!(kept.join("&"));
        }
        1 if !pairs.is_empty() => {
            let repeated = *rng.pick(&pairs);
            request["body"] = json!(format!("{body}&{repeated}"));
        }
        2 if !body.is_empty() => {
            let at = rng.below(body.len());
            let mut bytes = body.into_bytes();
            bytes[at] = *rng.pick(b"=&%+ ab_.~");
            request["body"] = json!(String::from_utf8(bytes).unwrap_or_default());
        }
        3 => {
            let types = [
                "application/x-www-form-urlencoded",
                "application/json",
                "text/plain",
                "application/x-www-form-urlencoded; charset=latin1",
            ];
            request["headers"] = json!([["content-type", *rng.pick(&types)]]);
        }
        4 => {
            let pairs_for_token = pairs
                .iter()
                .position(|pair| pair.starts_with("subject_token="));
            if let Some(index) = pairs_for_token {
                let token = pairs[index].trim_start_matches("subject_token=").to_owned();
                let mutated = mutate_token(rng, &token);
                let mut replaced: Vec<String> = pairs.iter().map(|p| (*p).to_owned()).collect();
                replaced[index] = format!("subject_token={mutated}");
                request["body"] = json!(replaced.join("&"));
            }
        }
        _ => {
            let method = *rng.pick(&["PUT", "PATCH", "DELETE", "POST"]);
            request["method"] = json!(method);
        }
    }
    changed
}

fn repository() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

#[allow(
    clippy::print_stderr,
    reason = "a skipped comparison must say so in the test output"
)]
fn skip(why: &str) {
    if std::env::var("LATTICEGATE_EXCHANGE_DIFFERENTIAL").as_deref() == Ok("require") {
        panic!("the differential test cannot run: {why}");
    }
    eprintln!(
        "exchange_differential: skipped, {why} (set LATTICEGATE_EXCHANGE_DIFFERENTIAL=require to fail instead)"
    );
}

#[tokio::test]
#[allow(
    clippy::print_stderr,
    reason = "the seed and the counts belong in the test output"
)]
async fn rust_and_typescript_answer_the_same_requests_alike() {
    let driver = repository().join("packages/latticegate/test/exchange-cases.ts");
    if !repository()
        .join("packages/latticegate/dist/exchange.js")
        .exists()
    {
        return skip("the npm package is not built (pnpm --filter latticegate build)");
    }
    let node_ok = Command::new("node")
        .args(["-e", "process.exit(process.features.typescript ? 0 : 1)"])
        .status()
        .is_ok_and(|status| status.success());
    if !node_ok {
        return skip("no Node.js with type stripping (23.6 or later) on the PATH");
    }
    let seed: u64 = std::env::var("LATTICEGATE_FUZZ_SEED")
        .ok()
        .and_then(|seed| seed.parse().ok())
        .unwrap_or(33);
    let scale: usize = std::env::var("LATTICEGATE_INTEROP_SCALE")
        .ok()
        .and_then(|scale| scale.parse().ok())
        .unwrap_or(1);
    let mut rng = Rng(seed);
    let file = file();
    let mut runs = Vec::new();
    let mut ours = Vec::new();
    let mut requests = 0usize;
    for case in file["cases"].as_array().expect("cases") {
        let mut steps: Vec<Value> = Vec::new();
        let original: Vec<Value> = case["steps"]
            .as_array()
            .expect("steps")
            .iter()
            .map(|step| {
                let mut step = step.clone();
                if let Value::Object(map) = &mut step {
                    map.retain(|name, _| {
                        matches!(name.as_str(), "exchange" | "http" | "advance" | "provider")
                    });
                }
                step
            })
            .collect();
        steps.extend(original.iter().cloned());
        for step in &original {
            if step.get("exchange").is_some() || step.get("http").is_some() {
                for _ in 0..(4 * scale) {
                    steps.push(mutate(&mut rng, step));
                }
            }
        }
        let built = build(&file, &case["setup"]);
        let mut outcomes = Vec::new();
        for current in &steps {
            let outcome = step(&built, current).await;
            if outcome.is_some() {
                requests += 1;
            }
            outcomes.push(outcome.as_ref().map_or(Value::Null, comparable));
        }
        ours.push(outcomes);
        runs.push(json!({ "setup": case["setup"], "steps": steps }));
    }
    let directory = std::env::temp_dir().join(format!(
        "latticegate-exchange-differential-{}-{seed}",
        std::process::id()
    ));
    std::fs::create_dir_all(&directory).expect("temporary directory");
    let input = directory.join("requests.json");
    let output = directory.join("outcomes.json");
    let head = json!({ "now": file["now"], "edge": file["edge"], "keys": file["keys"] });
    std::fs::write(&input, json!({ "file": head, "runs": runs }).to_string())
        .expect("write requests");
    let status = Command::new("node")
        .arg(&driver)
        .arg("differential")
        .arg(&input)
        .arg(&output)
        .status()
        .expect("node runs");
    assert!(
        status.success(),
        "the TypeScript driver failed ({status}); input in {}",
        input.display()
    );
    let theirs: Value =
        serde_json::from_str(&std::fs::read_to_string(&output).expect("outcomes")).expect("JSON");
    let theirs = theirs["runs"].as_array().expect("runs");
    let mut disagreements = Vec::new();
    for (index, (mine, other)) in ours.iter().zip(theirs).enumerate() {
        let case = &file["cases"][index];
        let steps = runs[index]["steps"].as_array().expect("steps");
        for (position, (a, b)) in mine
            .iter()
            .zip(other.as_array().expect("outcomes"))
            .enumerate()
        {
            if a != b {
                disagreements.push(format!(
                    "{} / step {position} {}:\n  Rust:       {a}\n  TypeScript: {b}",
                    case["name"], steps[position]
                ));
            }
        }
    }
    eprintln!(
        "exchange_differential: seed {seed}, {} cases, {requests} requests compared, {} disagreements",
        ours.len(),
        disagreements.len()
    );
    assert!(
        disagreements.is_empty(),
        "{} disagreements (seed {seed}; requests in {}):\n{}",
        disagreements.len(),
        input.display(),
        disagreements
            .iter()
            .take(15)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
    let _ = std::fs::remove_dir_all(&directory);
    assert!(requests > 2500, "{requests}");
}
