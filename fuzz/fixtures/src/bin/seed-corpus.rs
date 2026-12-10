//! Writes the seed corpus of every fuzz target, from the vendored vectors
//! (Wycheproof, NIST ACVP SLH-DSA, the RFC examples, the token-exchange
//! cases, the built-in policy profiles) and from valid objects made here
//! with the fixed keys.
//!
//!     cargo run --manifest-path fuzz/Cargo.toml -p latticegate-fuzz-fixtures \
//!         --bin seed-corpus [-- <directory>]
//!
//! The default directory is fuzz/corpus, where `cargo fuzz run <target>`
//! looks (fuzz/corpus/<target>/). The output is a few megabytes and is not
//! committed: the program is. Files are named after their source; running
//! it again overwrites them with the same bytes and leaves inputs the
//! fuzzer added alone.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use latticegate::{
    DecapsulationKey, KemAlgorithm, SignatureAlgorithm, SigningKey as CoreSigningKey,
};
use latticegate_fuzz_fixtures::{
    self as fixtures, access_claims, access_header, access_tokens, base64_decode, case_tokens,
    classical_vectors, exchange_file, exchange_setups, hex, plain_jws, rfc9964, signing_key,
};
use latticegate_jose::JwkSet;
use serde_json::{Value, json};

/// Seeds per target: file name → bytes.
type Corpus = BTreeMap<&'static str, BTreeMap<String, Vec<u8>>>;

fn add(corpus: &mut Corpus, target: &'static str, name: impl Into<String>, bytes: Vec<u8>) {
    let name = name.into();
    // A placeholder of the exchange cases (`{{jws:<index>}}`) is not a
    // token: a seed holding one means the cases were read unresolved.
    assert!(
        !bytes.windows(6).any(|window| window == b"{{jws:"),
        "{target}/{name}: a seed holds a {{{{jws: placeholder of the exchange cases"
    );
    corpus.entry(target).or_default().insert(name, bytes);
}

fn with_prefix(prefix: &[u8], body: &[u8]) -> Vec<u8> {
    let mut out = prefix.to_vec();
    out.extend_from_slice(body);
    out
}

fn repository() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(path: &str) -> String {
    let full = repository().join(path);
    fs::read_to_string(&full).unwrap_or_else(|error| panic!("{}: {error}", full.display()))
}

fn json_file(path: &str) -> Value {
    serde_json::from_str(&read(path)).unwrap_or_else(|error| panic!("{path}: {error}"))
}

/// The groups of a Wycheproof file.
fn groups(value: &Value) -> &Vec<Value> {
    value["testGroups"].as_array().expect("testGroups")
}

fn field(value: &Value, name: &str) -> Vec<u8> {
    value[name]
        .as_str()
        .and_then(hex)
        .unwrap_or_else(|| panic!("hex field {name}"))
}

fn jws(corpus: &mut Corpus) {
    for (index, token) in access_tokens().into_iter().enumerate() {
        add(
            corpus,
            "jws",
            format!("token-access-{index}"),
            with_prefix(&[0], token.as_bytes()),
        );
        add(
            corpus,
            "jws",
            format!("token-plain-{index}"),
            with_prefix(&[0], plain_jws(index).as_bytes()),
        );
    }
    for (index, (_, token)) in rfc9964().0.into_iter().enumerate() {
        add(
            corpus,
            "jws",
            format!("token-rfc9964-{index}"),
            with_prefix(&[0], token.as_bytes()),
        );
    }
    for (index, (_, _, token)) in classical_vectors().into_iter().enumerate() {
        add(
            corpus,
            "jws",
            format!("token-classical-{index}"),
            with_prefix(&[0], token.as_bytes()),
        );
    }
    add(
        corpus,
        "jws",
        "claims-valid",
        with_prefix(&[1], &access_claims()),
    );
    let now = fixtures::NOW;
    for (name, claims) in [
        (
            "claims-aud-array",
            json!({"iss": fixtures::ISSUER, "aud": ["other", fixtures::AUDIENCE], "exp": now + 300, "sub": "u"}),
        ),
        (
            "claims-nbf-iat-jti",
            json!({"iss": fixtures::ISSUER, "aud": fixtures::AUDIENCE, "exp": now + 1, "nbf": now + 60, "iat": now, "jti": "j"}),
        ),
        (
            "claims-expired",
            json!({"iss": fixtures::ISSUER, "aud": fixtures::AUDIENCE, "exp": now - 60}),
        ),
        (
            "claims-nested",
            json!({"iss": fixtures::ISSUER, "aud": fixtures::AUDIENCE, "exp": now + 9, "x": {"y": [1, 2.5, null, true, "z\u{e9}"]}}),
        ),
    ] {
        add(
            corpus,
            "jws",
            name,
            with_prefix(&[1], claims.to_string().as_bytes()),
        );
    }
    add(
        corpus,
        "jws",
        "header-valid",
        with_prefix(&[2], &access_header(0)),
    );
    let kid = fixtures::kid(0);
    for (name, header) in [
        (
            "header-crit-b64",
            json!({"alg": "ML-DSA-44", "typ": "at+jwt", "crit": ["b64"], "b64": true}),
        ),
        (
            "header-media-type",
            json!({"alg": "ML-DSA-44", "kid": kid, "typ": "application/AT+JWT"}),
        ),
        (
            "header-other-alg",
            json!({"alg": "ML-DSA-65", "kid": kid, "typ": "at+jwt"}),
        ),
    ] {
        add(
            corpus,
            "jws",
            name,
            with_prefix(&[2], header.to_string().as_bytes()),
        );
    }
}

fn jwk(corpus: &mut Corpus) {
    let mut set = JwkSet::new();
    for index in 0..3 {
        let key = signing_key(index);
        add(
            corpus,
            "jwk",
            format!("fixed-public-{index}"),
            key.verifying_key().to_jwk().into_bytes(),
        );
        add(
            corpus,
            "jwk",
            format!("fixed-private-{index}"),
            key.to_jwk().as_bytes().to_vec(),
        );
        set = set.with_key(key.verifying_key());
    }
    add(corpus, "jwk", "fixed-set", set.to_json().into_bytes());
    let (public, private) = rfc9964();
    for (index, (key, _)) in public.iter().enumerate() {
        add(
            corpus,
            "jwk",
            format!("rfc9964-public-{index}"),
            key.to_jwk().into_bytes(),
        );
    }
    for (index, text) in private.into_iter().enumerate() {
        add(
            corpus,
            "jwk",
            format!("rfc9964-private-{index}"),
            text.into_bytes(),
        );
    }
    for (index, (_, jwk, _)) in classical_vectors().into_iter().enumerate() {
        add(
            corpus,
            "jwk",
            format!("classical-{index}"),
            jwk.into_bytes(),
        );
    }
    let file = exchange_file();
    let keys = file["keys"].as_object().expect("keys");
    for (name, key) in keys {
        add(
            corpus,
            "jwk",
            format!("exchange-key-{name}"),
            key.to_string().into_bytes(),
        );
    }
    let all: Vec<&Value> = keys.values().collect();
    add(
        corpus,
        "jwk",
        "exchange-set",
        json!({ "keys": all }).to_string().into_bytes(),
    );
}

fn mldsa(corpus: &mut Corpus) {
    for (set, bits) in ["44", "65", "87"].into_iter().enumerate() {
        let selector = |mode: usize| u8::try_from(set + 3 * mode).expect("small");
        let verify = json_file(&format!("vectors/wycheproof/mldsa_{bits}_verify_test.json"));
        let mut cases = 0;
        for (group_index, group) in groups(&verify).iter().enumerate() {
            let public = field(group, "publicKey");
            add(
                corpus,
                "mldsa",
                format!("{bits}-vk-group{group_index}"),
                with_prefix(&[selector(0)], &public),
            );
            for test in group["tests"].as_array().expect("tests") {
                let message = field(test, "msg");
                let context = test
                    .get("ctx")
                    .map_or_else(Vec::new, |_| field(test, "ctx"));
                if cases >= 30 || message.len() > 255 || context.len() > 255 {
                    continue;
                }
                cases += 1;
                let mut input = vec![selector(1)];
                input.extend_from_slice(&public);
                input.push(u8::try_from(context.len()).expect("checked"));
                input.extend_from_slice(&context);
                input.push(u8::try_from(message.len()).expect("checked"));
                input.extend_from_slice(&message);
                input.extend_from_slice(&field(test, "sig"));
                let id = &test["tcId"];
                add(corpus, "mldsa", format!("{bits}-verify-tc{id}"), input);
            }
        }
        add(
            corpus,
            "mldsa",
            format!("{bits}-changes-none"),
            vec![selector(2)],
        );
        add(
            corpus,
            "mldsa",
            format!("{bits}-changes-one"),
            vec![selector(2), 0, 0, 1],
        );
        add(
            corpus,
            "mldsa",
            format!("{bits}-changes-two"),
            vec![selector(2), 9, 0, 0x80, 0, 40, 0xff],
        );
        let noseed = json_file(&format!(
            "vectors/wycheproof/mldsa_{bits}_sign_noseed_test.json"
        ));
        for (group_index, group) in groups(&noseed).iter().enumerate().take(12) {
            add(
                corpus,
                "mldsa",
                format!("{bits}-sk-group{group_index}"),
                with_prefix(&[selector(3)], &field(group, "privateKey")),
            );
        }
        let fixed = CoreSigningKey::from_seed(SignatureAlgorithm::ALL[set], &fixtures::seed(set))
            .expect("a seed");
        add(
            corpus,
            "mldsa",
            format!("{bits}-vk-fixed"),
            with_prefix(&[selector(0)], &fixed.verifying_key().to_bytes()),
        );
    }
}

/// The six SHAKE sets of the `slhdsa` target, in the order of its selector.
const SLHDSA_SETS: [&str; 6] = [
    "SLH-DSA-SHAKE-128s",
    "SLH-DSA-SHAKE-128f",
    "SLH-DSA-SHAKE-192s",
    "SLH-DSA-SHAKE-192f",
    "SLH-DSA-SHAKE-256s",
    "SLH-DSA-SHAKE-256f",
];

/// Seeds of the `slhdsa` target, from the vendored ACVP vectors (the
/// filtered SHAKE files of vectors/acvp/): verifying keys and private keys
/// from keyGen, and up to six external pure verification cases per set from
/// sigVer (valid ones and each kind of modification), plus changes to the
/// fixed signatures the target makes at build time.
fn slhdsa(corpus: &mut Corpus) {
    let set_index = |name: &str| {
        SLHDSA_SETS
            .iter()
            .position(|set| *set == name)
            .unwrap_or_else(|| panic!("{name}: not a SHAKE set"))
    };
    let selector = |set: usize, mode: usize| u8::try_from(set + 6 * mode).expect("small");
    let keygen = json_file("vectors/acvp/SLH-DSA-keyGen-FIPS205/internalProjection.json");
    for group in groups(&keygen) {
        let name = group["parameterSet"].as_str().expect("parameterSet");
        let set = set_index(name);
        for test in group["tests"].as_array().expect("tests").iter().take(2) {
            let id = &test["tcId"];
            add(
                corpus,
                "slhdsa",
                format!("{name}-vk-tc{id}"),
                with_prefix(&[selector(set, 0)], &field(test, "pk")),
            );
            // Private-key import runs for the fast sets only (mode 3).
            if name.ends_with('f') {
                add(
                    corpus,
                    "slhdsa",
                    format!("{name}-sk-tc{id}"),
                    with_prefix(&[selector(set / 2, 3)], &field(test, "sk")),
                );
            }
        }
    }
    let sigver = json_file("vectors/acvp/SLH-DSA-sigVer-FIPS205/internalProjection.json");
    let mut cases = [0usize; 6];
    for group in groups(&sigver) {
        if group["signatureInterface"] != "external" || group["preHash"] != "pure" {
            continue;
        }
        let name = group["parameterSet"].as_str().expect("parameterSet");
        let set = set_index(name);
        for test in group["tests"].as_array().expect("tests") {
            let message = field(test, "message");
            let context = test
                .get("context")
                .map_or_else(Vec::new, |_| field(test, "context"));
            if cases[set] >= 6 || message.len() > 255 || context.len() > 255 {
                continue;
            }
            cases[set] += 1;
            let mut input = vec![selector(set, 1)];
            input.extend_from_slice(&field(test, "pk"));
            input.push(u8::try_from(context.len()).expect("checked"));
            input.extend_from_slice(&context);
            input.push(u8::try_from(message.len()).expect("checked"));
            input.extend_from_slice(&message);
            input.extend_from_slice(&field(test, "signature"));
            let id = &test["tcId"];
            add(corpus, "slhdsa", format!("{name}-verify-tc{id}"), input);
        }
    }
    for (fast, name) in ["128f", "192f", "256f"].into_iter().enumerate() {
        add(
            corpus,
            "slhdsa",
            format!("{name}-changes-none"),
            vec![selector(fast, 2)],
        );
        add(
            corpus,
            "slhdsa",
            format!("{name}-changes-one"),
            vec![selector(fast, 2), 0, 0, 1],
        );
        add(
            corpus,
            "slhdsa",
            format!("{name}-changes-two"),
            vec![selector(fast, 2), 0x40, 0, 0x80, 0, 40, 0xff],
        );
    }
}

fn mlkem(corpus: &mut Corpus) {
    for (set, bits) in ["512", "768", "1024"].into_iter().enumerate() {
        let selector = |mode: usize| u8::try_from(set + 3 * mode).expect("small");
        let encaps = json_file(&format!("vectors/wycheproof/mlkem_{bits}_encaps_test.json"));
        for (index, test) in groups(&encaps)
            .iter()
            .flat_map(|g| g["tests"].as_array().expect("tests"))
            .enumerate()
            .take(24)
        {
            add(
                corpus,
                "mlkem",
                format!("{bits}-ek-{index}"),
                with_prefix(&[selector(0)], &field(test, "ek")),
            );
        }
        let keygen = json_file(&format!(
            "vectors/wycheproof/mlkem_{bits}_keygen_seed_test.json"
        ));
        for (index, test) in groups(&keygen)
            .iter()
            .flat_map(|g| g["tests"].as_array().expect("tests"))
            .enumerate()
            .take(6)
        {
            add(
                corpus,
                "mlkem",
                format!("{bits}-dk-keygen-{index}"),
                with_prefix(&[selector(1)], &field(test, "dk")),
            );
        }
        let decaps = json_file(&format!(
            "vectors/wycheproof/mlkem_{bits}_semi_expanded_decaps_test.json"
        ));
        for test in groups(&decaps)
            .iter()
            .flat_map(|g| g["tests"].as_array().expect("tests"))
        {
            let id = &test["tcId"];
            add(
                corpus,
                "mlkem",
                format!("{bits}-dk-decaps-tc{id}"),
                with_prefix(&[selector(1)], &field(test, "dk")),
            );
            add(
                corpus,
                "mlkem",
                format!("{bits}-ct-decaps-tc{id}"),
                with_prefix(&[selector(2)], &field(test, "c")),
            );
        }
        let kem = json_file(&format!("vectors/wycheproof/mlkem_{bits}_test.json"));
        for (index, test) in groups(&kem)
            .iter()
            .flat_map(|g| g["tests"].as_array().expect("tests"))
            .enumerate()
            .take(10)
        {
            add(
                corpus,
                "mlkem",
                format!("{bits}-ct-{index}"),
                with_prefix(&[selector(2)], &field(test, "c")),
            );
        }
        add(
            corpus,
            "mlkem",
            format!("{bits}-changes-none"),
            vec![selector(3)],
        );
        add(
            corpus,
            "mlkem",
            format!("{bits}-changes-one"),
            vec![selector(3), 0, 0, 1],
        );
        add(
            corpus,
            "mlkem",
            format!("{bits}-changes-two"),
            vec![selector(3), 2, 0, 0x10, 0, 7, 0xff],
        );
    }
}

fn pkix(corpus: &mut Corpus) {
    let mut pem_files = Vec::new();
    for directory in ["rfc9881", "rfc9909", "rfc9935", "xwing"] {
        let path = repository()
            .join("crates/latticegate/tests/data")
            .join(directory);
        let mut names: Vec<String> = fs::read_dir(&path)
            .unwrap_or_else(|error| panic!("{}: {error}", path.display()))
            .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
            .filter(|name| name.ends_with(".pem"))
            .collect();
        names.sort();
        for name in names {
            pem_files.push((
                directory,
                name.clone(),
                read(&format!("crates/latticegate/tests/data/{directory}/{name}")),
            ));
        }
    }
    for (directory, name, text) in &pem_files {
        let kem = !matches!(*directory, "rfc9881" | "rfc9909");
        let public = name.contains("public");
        let mode = u8::from(public) + 2 * u8::from(kem);
        add(
            corpus,
            "pkix",
            format!("pem-{name}"),
            with_prefix(&[mode + 4], text.as_bytes()),
        );
        let body: String = text
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .collect();
        if let Some(der) = base64_decode(&body) {
            add(
                corpus,
                "pkix",
                format!("der-{name}"),
                with_prefix(&[mode], &der),
            );
        }
    }
    for (bits, algorithm) in ["44", "65", "87"].into_iter().zip(SignatureAlgorithm::ALL) {
        let seeded = json_file(&format!(
            "vectors/wycheproof/mldsa_{bits}_sign_seed_test.json"
        ));
        for (index, group) in groups(&seeded).iter().enumerate().take(4) {
            add(
                corpus,
                "pkix",
                format!("wycheproof-pkcs8-{bits}-{index}"),
                with_prefix(&[0], &field(group, "privateKeyPkcs8")),
            );
        }
        let verify = json_file(&format!("vectors/wycheproof/mldsa_{bits}_verify_test.json"));
        for (index, group) in groups(&verify).iter().enumerate().take(6) {
            add(
                corpus,
                "pkix",
                format!("wycheproof-spki-{bits}-{index}"),
                with_prefix(&[1], &field(group, "publicKeyDer")),
            );
        }
        let key = CoreSigningKey::from_seed(*algorithm, &[7; 32]).expect("a seed");
        let der = key.to_pkcs8_der().expect("a seed key exports");
        add(
            corpus,
            "pkix",
            format!("fixed-pkcs8-{bits}"),
            with_prefix(&[0], der.as_bytes()),
        );
        add(
            corpus,
            "pkix",
            format!("fixed-spki-{bits}"),
            with_prefix(&[1], &key.verifying_key().to_public_key_der()),
        );
        let pem = key.to_pkcs8_pem().expect("a seed key exports");
        add(
            corpus,
            "pkix",
            format!("fixed-pkcs8-pem-{bits}"),
            with_prefix(&[4], pem.as_str().as_bytes()),
        );
        add(
            corpus,
            "pkix",
            format!("fixed-spki-pem-{bits}"),
            with_prefix(&[5], key.verifying_key().to_public_key_pem().as_bytes()),
        );
    }
    // SLH-DSA (RFC 9909): one fixed key per set, DER and PEM.
    for algorithm in SignatureAlgorithm::ALL.iter().filter(|a| a.is_slh_dsa()) {
        let name = algorithm.name();
        let key = CoreSigningKey::from_seed(*algorithm, &vec![7; algorithm.seed_len()])
            .expect("a seed");
        let der = key.to_pkcs8_der().expect("an SLH-DSA key exports");
        add(
            corpus,
            "pkix",
            format!("fixed-pkcs8-{name}"),
            with_prefix(&[0], der.as_bytes()),
        );
        add(
            corpus,
            "pkix",
            format!("fixed-spki-{name}"),
            with_prefix(&[1], &key.verifying_key().to_public_key_der()),
        );
        let pem = key.to_pkcs8_pem().expect("an SLH-DSA key exports");
        add(
            corpus,
            "pkix",
            format!("fixed-pkcs8-pem-{name}"),
            with_prefix(&[4], pem.as_str().as_bytes()),
        );
    }
    for algorithm in [
        KemAlgorithm::MlKem512,
        KemAlgorithm::MlKem768,
        KemAlgorithm::MlKem1024,
        KemAlgorithm::XWing,
    ] {
        let seed_len = algorithm.seed_len().expect("a seed form");
        let key = DecapsulationKey::from_seed(algorithm, &vec![9; seed_len]).expect("a seed");
        let name = algorithm.name();
        let der = key.to_pkcs8_der().expect("a seed key exports");
        add(
            corpus,
            "pkix",
            format!("fixed-pkcs8-{name}"),
            with_prefix(&[2], der.as_bytes()),
        );
        let public = key
            .encapsulation_key()
            .to_public_key_der()
            .expect("an SPKI form");
        add(
            corpus,
            "pkix",
            format!("fixed-spki-{name}"),
            with_prefix(&[3], &public),
        );
        let pem = key
            .encapsulation_key()
            .to_public_key_pem()
            .expect("an SPKI form");
        add(
            corpus,
            "pkix",
            format!("fixed-spki-pem-{name}"),
            with_prefix(&[7], pem.as_bytes()),
        );
    }
}

fn bearer(corpus: &mut Corpus) {
    for (index, token) in access_tokens().into_iter().enumerate() {
        add(
            corpus,
            "bearer",
            format!("valid-{index}"),
            with_prefix(&[1], format!("Bearer {token}").as_bytes()),
        );
        add(
            corpus,
            "bearer",
            format!("spaces-{index}"),
            with_prefix(&[1], format!(" \tbearer   {token}= ").as_bytes()),
        );
    }
    add(corpus, "bearer", "none", vec![0]);
    add(
        corpus,
        "bearer",
        "basic",
        with_prefix(&[1], b"Basic dXNlcjpwYXNz"),
    );
    add(
        corpus,
        "bearer",
        "two",
        with_prefix(&[2, 8], b"Bearer aBearer b"),
    );
    add(corpus, "bearer", "tab", with_prefix(&[1], b"Bearer\tabc"));
    // Two credentials in one value, as two lines joined by a comma.
    if let Some(token) = access_tokens().first() {
        add(
            corpus,
            "bearer",
            "basic-then-bearer",
            with_prefix(&[1], format!("Basic dXNlcjpwYXNz, Bearer {token}").as_bytes()),
        );
        add(
            corpus,
            "bearer",
            "joined",
            with_prefix(&[1], format!("Bearer {token},Bearer {token}").as_bytes()),
        );
    }
    // Longer than the layer reads (16,384 bytes and 64 for the scheme).
    let mut long = b"Bearer ".to_vec();
    long.resize(16_384 + 64 + 1, b'A');
    add(corpus, "bearer", "too-large", with_prefix(&[1], &long));
    add(
        corpus,
        "bearer",
        "obs-text",
        with_prefix(&[1], "Bearer abc\u{e9}".as_bytes()),
    );
}

fn exchange(corpus: &mut Corpus) {
    let setups = exchange_setups();
    let file = exchange_file();
    for (case_index, case) in file["cases"].as_array().expect("cases").iter().enumerate() {
        let preset = case["setup"]["preset"].as_str().unwrap_or_default();
        let which = setups
            .iter()
            .position(|setup| setup.preset == preset)
            .unwrap_or(0);
        let which = u8::try_from(which).expect("few presets");
        let mut seen = std::collections::BTreeSet::new();
        for (step_index, step) in case["steps"].as_array().expect("steps").iter().enumerate() {
            if let Some(token) = step["exchange"]["token"].as_str()
                && token.len() <= 4096
                && seen.insert(token.to_owned())
            {
                add(
                    corpus,
                    "exchange",
                    format!("token-case{case_index}-step{step_index}"),
                    with_prefix(&[0, which], token.as_bytes()),
                );
            }
            if let Some(body) = step["http"]["body"].as_str()
                && body.len() <= 4096
            {
                add(
                    corpus,
                    "exchange",
                    format!("form-case{case_index}-step{step_index}"),
                    with_prefix(&[1, which], body.as_bytes()),
                );
            }
        }
    }
}

fn json_parity(corpus: &mut Corpus) {
    let mut texts: BTreeMap<Vec<u8>, String> = BTreeMap::new();
    for (index, token) in case_tokens(&exchange_file()).iter().enumerate() {
        for (part_index, part) in token.split('.').take(2).enumerate() {
            if let Some(decoded) = base64_decode(part)
                && decoded.len() <= 2048
                && decoded.first() == Some(&b'{')
            {
                texts
                    .entry(decoded)
                    .or_insert_with(|| format!("exchange-{index}-{part_index}"));
            }
        }
        if texts.len() >= 120 {
            break;
        }
    }
    texts
        .entry(access_claims())
        .or_insert_with(|| "claims".to_owned());
    texts
        .entry(access_header(1))
        .or_insert_with(|| "header".to_owned());
    let nested = |levels: usize, inner: &str| {
        format!("{}{inner}{}", "{\"a\":".repeat(levels), "}".repeat(levels))
    };
    for (name, text) in [
        ("depth-32", nested(32, "1")),
        ("depth-33", nested(33, "1")),
        ("depth-33-empty", nested(32, "{}")),
        ("depth-128", nested(128, "1")),
        ("duplicate-escaped", r#"{"a":1,"a":2}"#.to_owned()),
        ("duplicate-deep", r#"{"a":[{"b":1,"b":2}]}"#.to_owned()),
        ("number-1e308", r#"{"n":1e308}"#.to_owned()),
        ("number-2e308", r#"{"n":2e308}"#.to_owned()),
        (
            "number-tiny",
            r#"{"n":1e-400,"m":-0.0,"k":123456789012345678901234567890}"#.to_owned(),
        ),
        ("surrogate-pair", r#"{"s":"😀"}"#.to_owned()),
        ("surrogate-unpaired", r#"{"s":"\ud800"}"#.to_owned()),
        ("byte-order-mark", "\u{feff}{}".to_owned()),
        ("not-object", "[1,2]".to_owned()),
        ("trailing", "{} {}".to_owned()),
    ] {
        texts.insert(text.into_bytes(), name.to_owned());
    }
    for (text, name) in texts {
        add(corpus, "json_parity", name, text);
    }
}

fn policy(corpus: &mut Corpus) {
    for name in latticegate_policy_names() {
        add(
            corpus,
            "policy",
            name.clone(),
            read(&format!("crates/policy/profiles/{name}")).into_bytes(),
        );
    }
    // The small custom profile the policy tests change one thing at a time
    // (crates/policy/tests/common/mod.rs, `VALID`): every section in fifty
    // lines, so that mutations land on fields rather than on prose.
    let tests = read("crates/policy/tests/common/mod.rs");
    let valid = tests
        .split_once("pub(crate) const VALID: &str = r#\"")
        .and_then(|(_, rest)| rest.split_once("\"#;"))
        .map(|(profile, _)| profile)
        .expect("the VALID profile in crates/policy/tests/common/mod.rs");
    add(
        corpus,
        "policy",
        "tests-valid.toml",
        valid.as_bytes().to_vec(),
    );
}

fn latticegate_policy_names() -> Vec<String> {
    let path = repository().join("crates/policy/profiles");
    let mut names: Vec<String> = fs::read_dir(&path)
        .unwrap_or_else(|error| panic!("{}: {error}", path.display()))
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        .filter(|name| name.ends_with(".toml"))
        .collect();
    names.sort();
    names
}

fn main() {
    let out = std::env::args_os()
        .nth(1)
        .map_or_else(|| repository().join("fuzz/corpus"), PathBuf::from);
    let mut corpus = Corpus::new();
    jws(&mut corpus);
    jwk(&mut corpus);
    mldsa(&mut corpus);
    slhdsa(&mut corpus);
    mlkem(&mut corpus);
    pkix(&mut corpus);
    bearer(&mut corpus);
    exchange(&mut corpus);
    json_parity(&mut corpus);
    policy(&mut corpus);
    let mut total = 0;
    for (target, files) in &corpus {
        let directory = out.join(target);
        fs::create_dir_all(&directory)
            .unwrap_or_else(|error| panic!("{}: {error}", directory.display()));
        let bytes: usize = files.values().map(Vec::len).sum();
        for (name, content) in files {
            let path = directory.join(name);
            fs::write(&path, content).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        }
        println!("{target:12} {:5} files {bytes:9} bytes", files.len());
        total += bytes;
    }
    println!("{:12} {total:21} bytes in {}", "total", out.display());
}
