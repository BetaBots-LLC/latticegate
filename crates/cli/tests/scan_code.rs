//! `latticegate scan code` (decision record 0020).
//!
//! The corpus (tests/scan-corpus/) is a set of small projects, each with
//! what it must yield in `<project>.expected.json` beside it. The expected
//! files were written by hand from the rules of decision record 0020, file
//! by file, never copied from the scanner's output. Every project is
//! scanned on a fixed date and compared exactly on (file, line, algorithm,
//! kind, confidence, use, library, symbol, decision under pq-web): a missed
//! finding fails the test exactly as an invented one does; so do the exit
//! status, completeness, and every list of what was not read or entered.
//!
//! Manifests, lockfiles and dependency directories are stored with a
//! `.fixture` suffix (`package.json.fixture`, `node_modules.fixture/`), so
//! that the repository's dependency graph and its ignore rules take no
//! notice of them; each test copies a project into a temporary directory
//! under the real names and scans the copy.

mod common;
#[path = "common/cyclonedx.rs"]
mod cyclonedx;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use common::{Dir, run_in};
use serde_json::{Value, json};

/// (file, line, algorithm, kind, confidence, use, library, symbol, decision)
type Row = (
    String,
    u64,
    String,
    String,
    String,
    String,
    Option<String>,
    String,
    String,
);

const DATE: &str = "2026-12-09";

fn corpus() -> PathBuf {
    PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/scan-corpus"))
}

/// Copies a corpus project to `to`, every name without its `.fixture`.
fn materialize(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().to_string_lossy().into_owned();
        let target = to.join(name.strip_suffix(".fixture").unwrap_or(&name));
        if entry.file_type().unwrap().is_dir() {
            materialize(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

/// A temporary copy of corpus project `name`, at `<dir>/p`.
fn project(name: &str) -> Dir {
    let dir = Dir::new();
    materialize(&corpus().join(name), &dir.path("p"));
    dir
}

fn text(value: &Value) -> String {
    value.as_str().unwrap().to_owned()
}

fn rows(value: &Value) -> Vec<Row> {
    let mut rows: Vec<Row> = value
        .as_array()
        .expect("an array")
        .iter()
        .map(|v| match v {
            Value::Array(a) => (
                text(&a[0]),
                a[1].as_u64().unwrap(),
                text(&a[2]),
                text(&a[3]),
                text(&a[4]),
                text(&a[5]),
                a[6].as_str().map(str::to_owned),
                text(&a[7]),
                text(&a[8]),
            ),
            object => (
                text(&object["file"]),
                object["line"].as_u64().unwrap(),
                text(&object["algorithm"]),
                text(&object["kind"]),
                text(&object["confidence"]),
                text(&object["use"]),
                object["library"].as_str().map(str::to_owned),
                text(&object["symbol"]),
                text(&object["judgement"]["decision"]),
            ),
        })
        .collect();
    rows.sort();
    rows
}

/// What differs between an expected list and a reported one: findings the
/// scan missed, and findings it invented. Duplicates count.
fn differences(expected: &[Row], reported: &[Row]) -> (Vec<Row>, Vec<Row>) {
    let mut missed = Vec::new();
    let mut remaining = reported.to_vec();
    for row in expected {
        match remaining.iter().position(|r| r == row) {
            Some(index) => {
                remaining.remove(index);
            }
            None => missed.push(row.clone()),
        }
    }
    (missed, remaining)
}

fn sorted_strings(value: &Value) -> Vec<String> {
    let mut items: Vec<String> = value
        .as_array()
        .map(|a| a.iter().map(text).collect())
        .unwrap_or_default();
    items.sort();
    items
}

/// Scans the project at `path` and compares it with `expected`; the
/// problems found.
fn check_project(name: &str, path: &Path, expected: &Value) -> Vec<String> {
    let run = run_in(
        path.parent().unwrap(),
        &[
            "scan",
            "code",
            path.to_str().unwrap(),
            "--json",
            "--date",
            DATE,
        ],
        None,
        &[],
    );
    let report = run.json();
    let mut problems = Vec::new();
    for (what, key) in [
        ("finding", "findings"),
        ("suppressed finding", "suppressed"),
    ] {
        let (missed, invented) = differences(&rows(&expected[key]), &rows(&report[key]));
        for row in missed {
            problems.push(format!("{name}: missed {what} {row:?}"));
        }
        for row in invented {
            problems.push(format!("{name}: invented {what} {row:?}"));
        }
    }
    let mut compare = |what: &str, want: Value, got: Value| {
        if want != got {
            problems.push(format!("{name}: {what} is {got} instead of {want}"));
        }
    };
    compare(
        "the exit status",
        expected["exit_code"].clone(),
        report["exit_code"].clone(),
    );
    compare(
        "complete",
        expected["complete"].clone(),
        report["complete"].clone(),
    );
    let not_read: BTreeMap<String, Vec<String>> = report["files"]["not_read"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(reason, paths)| (reason.clone(), sorted_strings(&paths["paths"])))
        .collect();
    let want_not_read: BTreeMap<String, Vec<String>> = expected["not_read"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(reason, paths)| (reason.clone(), sorted_strings(paths)))
        .collect();
    compare("not_read", json!(want_not_read), json!(not_read));
    compare(
        "out_of_scope",
        expected["out_of_scope"].clone(),
        report["files"]["out_of_scope"].clone(),
    );
    compare(
        "skipped_directories",
        json!(sorted_strings(&expected["skipped_directories"])),
        json!(sorted_strings(
            &report["files"]["skipped_directories"]["paths"]
        )),
    );
    compare(
        "excluded",
        json!(sorted_strings(&expected["excluded"])),
        json!(sorted_strings(&report["excluded"]["paths"])),
    );
    compare(
        "stale_suppressions",
        expected["stale_suppressions"].clone(),
        json!(report["stale_suppressions"].as_array().map_or(0, Vec::len)),
    );
    compare(
        "notes",
        expected["notes"].clone(),
        json!(report["notes"].as_array().map_or(0, Vec::len)),
    );
    problems
}

fn expectations() -> BTreeMap<String, Value> {
    let mut found = BTreeMap::new();
    for entry in std::fs::read_dir(corpus()).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if let Some(project) = name.strip_suffix(".expected.json") {
            let value: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            found.insert(project.to_owned(), value);
        }
    }
    found
}

#[test]
fn corpus_yields_exactly_the_expected_findings() {
    let expectations = expectations();
    // Every project has an expectation, and every expectation a project.
    let projects: Vec<String> = std::fs::read_dir(corpus())
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.is_dir())
        .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    for name in &projects {
        assert!(
            expectations.contains_key(name),
            "tests/scan-corpus/{name} has no {name}.expected.json"
        );
    }
    assert_eq!(
        projects.len(),
        expectations.len(),
        "an expectation without its project"
    );
    assert!(expectations.len() >= 9);
    let mut problems = Vec::new();
    for (name, expected) in &expectations {
        let dir = project(name);
        problems.extend(check_project(name, &dir.path("p"), expected));
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

#[test]
fn the_comparison_fails_on_a_missed_and_on_an_invented_finding() {
    let expectations = expectations();
    let expected = &expectations["node-jsonwebtoken"];
    let dir = project("node-jsonwebtoken");
    let path = dir.path("p");
    assert!(check_project("p", &path, expected).is_empty());

    // An invented finding: a use the expectation does not list.
    put(
        &dir,
        "p/src/extra.js",
        "const jwt = require('jsonwebtoken');\njwt.sign(c, k, { algorithm: 'PS384' });\n",
    );
    assert_eq!(
        check_project("p", &path, expected),
        [
            r#"p: invented finding ("src/extra.js", 2, "PS384", "library-call", "high", "sign", Some("jsonwebtoken"), "jwt.sign", "denied")"#
        ]
    );
    std::fs::remove_file(path.join("src/extra.js")).unwrap();

    // A missed finding: a use the expectation lists is gone.
    put(&dir, "p/.env", "# Local development settings\nPORT=3000\n");
    assert_eq!(
        check_project("p", &path, expected),
        [
            r#"p: missed finding (".env", 3, "ES256", "config", "medium", "unknown", None, "JWT_ALG", "denied")"#
        ]
    );
}

#[test]
fn report_shape_judgement_and_the_note() {
    let dir = project("node-jsonwebtoken");
    let run = dir.run(&["scan", "code", "p", "--json", "--date", DATE]);
    run.expect(1);
    let report = run.json();
    let finding = &report["findings"][0];
    assert_eq!(
        finding
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect::<Vec<_>>(),
        [
            "algorithm",
            "confidence",
            "file",
            "judgement",
            "kind",
            "library",
            "line",
            "purpose",
            "quantum",
            "symbol",
            "use"
        ]
    );
    assert_eq!(finding["quantum"], "vulnerable");
    assert_eq!(finding["judgement"]["decision"], "denied");
    assert_eq!(report["profile"], "pq-web");
    assert_eq!(report["complete"], false);
    assert_eq!(report["suppression_file"]["origin"], "none");
    assert!(
        report["note"]
            .as_str()
            .unwrap()
            .contains("not evidence that nothing is there")
    );
    let unpinned = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["kind"] == "unpinned")
        .unwrap();
    assert_eq!(unpinned["quantum"], "unknown");
    assert_eq!(unpinned["judgement"]["decision"], "unknown");

    // Under compat, the same algorithms are allowed until a date.
    let run = dir.run(&[
        "scan",
        "code",
        "p",
        "--json",
        "--profile",
        "compat",
        "--date",
        DATE,
    ]);
    run.expect(1);
    let judgement = &run.json()["findings"][1]["judgement"];
    assert_eq!(judgement["decision"], "allowed");
    assert_eq!(judgement["deprecated_after"], "2030-12-31");
    assert_eq!(judgement["disallowed_after"], "2035-12-31");
    // ... and deprecated, accepted until 2035-12-31, in 2031.
    let run = dir.run(&[
        "scan",
        "code",
        "p",
        "--profile",
        "compat",
        "--date",
        "2031-06-01",
    ]);
    assert!(
        run.out()
            .contains("compat: deprecated, accepted until 2035-12-31"),
        "{}",
        run.out()
    );
    // The text report.
    let run = dir.run(&["scan", "code", "p"]);
    run.expect(1);
    let text = run.out();
    assert!(
        text.contains("13 findings (classical, quantum-vulnerable algorithms in use"),
        "{text}"
    );
    assert!(text.contains(
        "src/auth.js:13  RS256  library-call (jsonwebtoken, jwt.sign), high confidence, use: sign"
    ));
    assert!(
        text.contains("src/session.js:8  (not pinned)  unpinned"),
        "{text}"
    );
    assert!(text.contains(
        "Directories not entered: dist: next to package.json, node_modules: next to package.json."
    ), "{text}");
    assert!(
        text.contains("Not read (minified): public/vendor.min.js."),
        "{text}"
    );
    assert!(
        text.contains("Suppression file: none; 0 findings suppressed, 0 paths excluded."),
        "{text}"
    );
    assert!(text.contains("INCOMPLETE"), "{text}");
    assert!(text.contains("not evidence that nothing is there"));
}

#[test]
fn cbom_validates_against_cyclonedx_1_7() {
    for name in [
        "node-jsonwebtoken",
        "identity-config",
        "suppressed",
        "negative-mldsa",
        "decoys",
    ] {
        let dir = project(name);
        let run = dir.run(&["scan", "code", "p", "--cbom", "bom.cdx.json", "--json"]);
        assert!(run.code == 0 || run.code == 1, "{}", run.stderr);
        assert_eq!(run.json()["cbom"], "bom.cdx.json");
        let document: Value = serde_json::from_slice(&dir.read("bom.cdx.json")).unwrap();
        cyclonedx::assert_valid(&document);
        let components = document["components"].as_array().unwrap();
        // One component per algorithm, with every place it was found.
        let report = run.json();
        let reported = report["findings"].as_array().unwrap().len()
            + report["suppressed"].as_array().unwrap().len();
        let occurrences: usize = components
            .iter()
            .map(|c| c["evidence"]["occurrences"].as_array().unwrap().len())
            .sum();
        assert_eq!(occurrences, reported, "{name}");
        for component in components {
            assert_eq!(component["type"], "cryptographic-asset");
            let props = &component["cryptoProperties"]["algorithmProperties"];
            assert_eq!(props["certificationLevel"], json!(["none"]));
            if component["name"] != "(not pinned)" {
                assert_eq!(props["nistQuantumSecurityLevel"], 0);
            }
        }
        // Coverage as structured properties of the document.
        let property = |n: &str| -> Vec<String> {
            document["metadata"]["properties"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|p| p["name"] == n)
                .map(|p| text(&p["value"]))
                .collect()
        };
        assert_eq!(
            property("latticegate:complete"),
            [report["complete"].to_string()],
            "{name}"
        );
        if name == "suppressed" {
            assert_eq!(property("latticegate:excluded"), ["fixtures/"]);
            assert_eq!(property("latticegate:suppressed-count"), ["1"]);
            let marked = components.iter().any(|c| {
                c["evidence"]["occurrences"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|o| {
                        o["additionalContext"]
                            .as_str()
                            .is_some_and(|t| t.contains("suppressed"))
                    })
            }) || components.iter().any(|c| {
                c["properties"].as_array().is_some_and(|p| {
                    p.iter()
                        .any(|p| p["name"] == "latticegate:suppressed-occurrence")
                })
            });
            assert!(marked, "a suppressed occurrence is marked");
        }
        if name == "decoys" {
            assert_eq!(
                property("latticegate:skipped-directory"),
                ["node_modules: next to yarn.lock"]
            );
            assert!(
                property("latticegate:not-read").contains(&"binary: assets/blob.json".to_owned())
            );
        }
    }
    // A document that breaks the schema is caught: the validation is real.
    let mut broken: Value = serde_json::from_str(
        r#"{"bomFormat":"CycloneDX","specVersion":"1.7","version":1,
            "components":[{"type":"cryptographic-asset","name":"RS256",
            "cryptoProperties":{"assetType":"algorithm",
            "algorithmProperties":{"primitive":"signature","algorithmFamily":"RSA-ish"}}}]}"#,
    )
    .unwrap();
    assert!(!cyclonedx::problems(&broken).is_empty());
    broken["components"][0]["cryptoProperties"]["algorithmProperties"]["algorithmFamily"] =
        json!("RSASSA-PKCS1");
    assert!(cyclonedx::problems(&broken).is_empty());
}

#[test]
fn cbom_destinations() {
    let dir = project("go-golang-jwt");
    // To standard output: the CBOM alone, the report on standard error.
    let run = dir.run(&["scan", "code", "p", "--cbom", "-"]);
    run.expect(1);
    let document: Value = serde_json::from_slice(&run.stdout).expect("only the CBOM on stdout");
    cyclonedx::assert_valid(&document);
    assert!(run.stderr.contains("findings"));
    // Not with --json, which owns standard output.
    dir.run(&["scan", "code", "p", "--cbom", "-", "--json"])
        .expect(2);
    // An existing file is kept, before anything is scanned, unless --force.
    put(&dir, "bom.json", b"{}");
    let run = dir.run(&["scan", "code", "p", "--cbom", "bom.json", "--json"]);
    run.expect(4);
    assert_eq!(run.json()["error"]["code"], "file-exists");
    assert_eq!(dir.read("bom.json"), b"{}");
    dir.run(&["scan", "code", "p", "--cbom", "bom.json", "--force"])
        .expect(1);
    assert_ne!(dir.read("bom.json"), b"{}");
    // Never into the scanned tree, whose directories may be links.
    let run = dir.run(&[
        "scan",
        "code",
        "p",
        "--cbom",
        "p/internal/bom.json",
        "--json",
    ]);
    run.expect(4);
    assert_eq!(run.json()["error"]["code"], "cbom-inside-scanned-tree");
    assert!(!dir.path("p/internal/bom.json").exists());
}

#[cfg(unix)]
#[test]
fn a_link_in_the_scanned_tree_cannot_redirect_the_cbom() {
    let outside = Dir::new();
    let dir = project("go-golang-jwt");
    std::os::unix::fs::symlink(outside.temp.path(), dir.path("p/out")).unwrap();
    // A path in the tree through a directory that is a link to elsewhere:
    // refused, nothing written where the link leads.
    let run = dir.run(&["scan", "code", "p", "--cbom", "p/out/bom.json", "--json"]);
    run.expect(4);
    assert_eq!(run.json()["error"]["code"], "cbom-inside-scanned-tree");
    assert!(!outside.path("bom.json").exists());
    // A link outside the tree that leads into it: refused as well.
    std::os::unix::fs::symlink(dir.path("p/internal"), dir.path("into")).unwrap();
    let run = dir.run(&["scan", "code", "p", "--cbom", "into/bom.json", "--json"]);
    run.expect(4);
    assert_eq!(run.json()["error"]["code"], "cbom-inside-scanned-tree");
    assert!(!dir.path("p/internal/bom.json").exists());
}

#[test]
fn could_not_scan_and_incomplete_scans() {
    let dir = Dir::new();
    let run = dir.run(&["scan", "code", "missing", "--json"]);
    run.expect(3);
    assert_eq!(run.json()["error"]["code"], "file-not-found");
    assert!(run.json()["error"]["hint"].is_string());

    // A bound reached with nothing found is "could not scan", not "clean".
    put(&dir, "t/a.js", "const x = 1;\n");
    put(&dir, "t/b.js", "const y = 2;\n");
    let run = dir.run(&["scan", "code", "t", "--json", "--max-files", "1"]);
    run.expect(3);
    assert_eq!(run.json()["complete"], false);
    assert!(run.stderr.contains("--max-files"), "{}", run.stderr);
    let run = dir.run(&["scan", "code", "t", "--json", "--max-bytes", "5"]);
    run.expect(3);
    assert!(run.stderr.contains("--max-bytes"), "{}", run.stderr);
    dir.run(&["scan", "code", "t", "--json"]).expect(0);
    // Findings still win over an incomplete scan.
    put(
        &dir,
        "t/c.js",
        "const jwt = require('jsonwebtoken');\njwt.sign(c, k, { algorithm: 'RS256' });\n",
    );
    dir.run(&["scan", "code", "t", "--max-files", "1", "--json"])
        .expect(3);
    dir.run(&["scan", "code", "t", "--json"]).expect(1);

    // An invalid suppression file is an input error, with what to do.
    put(
        &dir,
        "t/.latticegate-scan.toml",
        "[[suppress]]\npath = \"c.js\"\nalgorithm = \"RS256\"\n",
    );
    let run = dir.run(&["scan", "code", "t", "--json"]);
    run.expect(3);
    assert_eq!(run.json()["error"]["code"], "invalid-suppressions");
    assert!(
        run.json()["error"]["message"]
            .as_str()
            .unwrap()
            .contains("reason")
    );
    std::fs::remove_file(dir.path("t/.latticegate-scan.toml")).unwrap();

    // One file can be scanned on its own.
    let run = dir.run(&["scan", "code", "t/c.js", "--json"]);
    run.expect(1);
    assert_eq!(run.json()["findings"][0]["file"], "c.js");
}

#[test]
fn json_is_exempt_from_the_line_rule_and_skipped_files_make_a_scan_incomplete() {
    let dir = Dir::new();
    // A one-line JSON file over 4,096 bytes is read (JSON has no
    // minified form to skip).
    let padding = "x".repeat(6000);
    put(
        &dir,
        "t/config.json",
        format!(r#"{{"pad": "{padding}", "jwt": {{"algorithm": "RS256"}}}}"#),
    );
    let run = dir.run(&["scan", "code", "t", "--json"]);
    run.expect(1);
    assert_eq!(run.json()["findings"][0]["algorithm"], "RS256");
    assert_eq!(run.json()["complete"], true);
    // A minified source file is not read: incomplete, exit 0 without
    // --strict, 3 with it.
    put(&dir, "t/app.min.js", "jwt.sign(c,k,{algorithm:'RS256'})");
    std::fs::remove_file(dir.path("t/config.json")).unwrap();
    let run = dir.run(&["scan", "code", "t", "--json"]);
    run.expect(0);
    assert_eq!(run.json()["complete"], false);
    assert_eq!(
        run.json()["files"]["not_read"]["minified"]["paths"],
        json!(["app.min.js"])
    );
    let run = dir.run(&["scan", "code", "t", "--json", "--strict"]);
    run.expect(3);
    assert_eq!(run.json()["strict_failures"][0], "1 file in scope not read");
}

#[test]
fn deep_nesting_is_refused_quickly() {
    let dir = Dir::new();
    let mut text = String::from("const jwt = require('jsonwebtoken');\n");
    text.push_str(&"jwt.sign(\n".repeat(100_000));
    put(&dir, "t/deep.js", &text);
    let mut wide = String::from("const jwt = require('jsonwebtoken');\n");
    wide.push_str(&"jwt.sign(\n".repeat(120));
    for _ in 0..40_000 {
        wide.push_str("'x',\n");
    }
    put(&dir, "t/wide.js", &wide);
    let started = Instant::now();
    let run = dir.run(&["scan", "code", "t", "--json"]);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    run.expect(0);
    let json = run.json();
    assert_eq!(
        json["files"]["not_read"]["nested-too-deep"]["paths"],
        json!(["deep.js"])
    );
    assert_eq!(json["complete"], false);
}

#[test]
fn suppression_policy_strict_and_pinned_files() {
    // In the tree: applied, and always stated.
    let dir = project("suppressed");
    let run = dir.run(&["scan", "code", "p", "--json"]);
    run.expect(1);
    let report = run.json();
    assert_eq!(report["suppression_file"]["origin"], "scanned-tree");
    assert_eq!(report["excluded"]["by"], report["suppression_file"]["path"]);
    let text = dir.run(&["scan", "code", "p"]).out();
    assert!(text.contains("(from the scanned tree: whoever changes the tree changes it); 1 finding suppressed, 1 path excluded."), "{text}");
    assert!(text.contains("Excluded: fixtures/."), "{text}");

    // --strict: suppressed findings count (1), exclusions and stale
    // entries are failures.
    let run = dir.run(&["scan", "code", "p", "--json", "--strict"]);
    run.expect(1);
    let failures = run.json()["strict_failures"].clone();
    assert_eq!(
        failures,
        json!([
            "1 finding suppressed",
            "1 path excluded",
            "1 stale suppression"
        ])
    );

    // --no-suppression-file: the tree's file is not read.
    let run = dir.run(&["scan", "code", "p", "--json", "--no-suppression-file"]);
    run.expect(1);
    let report = run.json();
    assert_eq!(report["suppression_file"]["ignored"], true);
    assert!(report["suppressed"].as_array().unwrap().is_empty());
    let files: Vec<String> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| text_of(&f["file"]))
        .collect();
    assert!(files.contains(&"legacy/partner.js".to_owned()), "{files:?}");
    assert!(
        files.contains(&"fixtures/header.json".to_owned()),
        "{files:?}"
    );

    // --suppressions FILE from outside the tree: the tree's file is ignored,
    // the pinned one applies.
    let pinned = Dir::new();
    pinned.write(
        "base.toml",
        "[[suppress]]\npath = \"legacy/partner.js\"\nalgorithm = \"RS256\"\nreason = \"pinned on the base branch\"\n",
    );
    put(
        &dir,
        "p/.latticegate-scan.toml",
        "exclude = [\"src/\", \"legacy/\", \"fixtures/\"]\n",
    );
    let base = pinned.path("base.toml");
    let run = dir.run(&[
        "scan",
        "code",
        "p",
        "--json",
        "--suppressions",
        base.to_str().unwrap(),
    ]);
    run.expect(1);
    let report = run.json();
    assert_eq!(report["suppression_file"]["origin"], "command-line");
    assert_eq!(report["suppression_file"]["inside_scanned_tree"], false);
    assert_eq!(report["excluded"]["total"], 0);
    assert_eq!(
        report["suppressed"][0]["reason"],
        "pinned on the base branch"
    );
    assert_eq!(report["findings"].as_array().unwrap().len(), 2);
    // ... but the tree's own file given as --suppressions is flagged.
    let run = dir.run(&[
        "scan",
        "code",
        "p",
        "--json",
        "--suppressions",
        "p/.latticegate-scan.toml",
    ]);
    assert_eq!(run.json()["suppression_file"]["inside_scanned_tree"], true);
    assert!(
        run.stderr.contains("lies inside the scanned directory"),
        "{}",
        run.stderr
    );
    // Both at once is a usage error.
    dir.run(&[
        "scan",
        "code",
        "p",
        "--suppressions",
        "x",
        "--no-suppression-file",
    ])
    .expect(2);
}

/// Writes `name` under `dir`, making its directories.
fn put(dir: &Dir, name: &str, contents: impl AsRef<[u8]>) {
    let path = dir.path(name);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, contents).unwrap();
}

fn text_of(value: &Value) -> String {
    value.as_str().unwrap().to_owned()
}

#[cfg(unix)]
#[test]
fn a_linked_suppression_file_is_refused_and_never_echoed() {
    let outside = Dir::new();
    let marker = "MARKER-7f3a9c-must-not-appear";
    outside.write(
        "secret.txt",
        format!("password = \"{marker}\"\n{marker} broken toml [[[\n"),
    );
    let dir = Dir::new();
    put(&dir, "t/a.js", "const x = 1;\n");
    std::os::unix::fs::symlink(
        outside.path("secret.txt"),
        dir.path("t/.latticegate-scan.toml"),
    )
    .unwrap();
    for args in [
        vec!["scan", "code", "t", "--json"],
        vec!["scan", "code", "t"],
    ] {
        let run = dir.run(&args);
        run.expect(3);
        let stdout = String::from_utf8_lossy(&run.stdout);
        assert!(!stdout.contains(marker) && !run.stderr.contains(marker));
        assert!(!stdout.contains("MARKER") && !run.stderr.contains("MARKER"));
        let all = format!("{stdout}{}", run.stderr);
        assert!(
            all.contains("invalid-suppressions") || all.contains("not a regular file"),
            "{all}"
        );
    }
    // A regular file whose text is not TOML: the position only.
    std::fs::remove_file(dir.path("t/.latticegate-scan.toml")).unwrap();
    put(
        &dir,
        "t/.latticegate-scan.toml",
        format!("exclude = [\"a\"]\n{marker} = [[[\n"),
    );
    let run = dir.run(&["scan", "code", "t", "--json"]);
    run.expect(3);
    let message = text_of(&run.json()["error"]["message"]);
    assert!(message.contains("line 2"), "{message}");
    assert!(!message.contains("MARKER"), "{message}");
}

#[cfg(unix)]
#[test]
fn hostile_names_and_values_are_escaped() {
    let dir = Dir::new();
    let name = "t/src/\u{1b}[2K\u{202E}evil.js";
    put(
        &dir,
        name,
        "const jwt = require('jsonwebtoken');\njwt.sign(c, k, { algorithm: 'RS256' });\n",
    );
    put(&dir, "t/c.yaml", "\u{1b}]0;title\u{7}_alg: RS256\n");
    let run = dir.run(&["scan", "code", "t"]);
    run.expect(1);
    let text = run.out();
    assert!(!text.contains('\u{1b}') && !text.contains('\u{202E}') && !text.contains('\u{7}'));
    assert!(text.contains("\\u{001B}[2K\\u{202E}evil.js"), "{text}");
    // JSON keeps the exact name, escaped by JSON itself.
    let run = dir.run(&["scan", "code", "t", "--json"]);
    let raw = String::from_utf8(run.stdout.clone()).unwrap();
    assert!(!raw.contains('\u{1b}'));
    let files: Vec<String> = run.json()["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| text_of(&f["file"]))
        .collect();
    assert!(
        files.contains(&"src/\u{1b}[2K\u{202E}evil.js".to_owned()),
        "{files:?}"
    );
    // A suppression reason with a control character is refused.
    put(
        &dir,
        "t/.latticegate-scan.toml",
        "[[suppress]]\npath = \"c.yaml\"\nalgorithm = \"RS256\"\nreason = \"ok\\u001b[2K\"\n",
    );
    let run = dir.run(&["scan", "code", "t", "--json"]);
    run.expect(3);
    assert_eq!(run.json()["error"]["code"], "invalid-suppressions");
}

#[cfg(unix)]
#[test]
fn symbolic_links_fifos_and_unreadable_files() {
    use std::os::unix::fs::PermissionsExt;
    let outside = Dir::new();
    outside.write("secret-config.json", r#"{"alg": "RS256"}"#);
    let dir = Dir::new();
    std::fs::create_dir(dir.path("root")).unwrap();
    std::os::unix::fs::symlink(
        outside.path("secret-config.json"),
        dir.path("root/link.json"),
    )
    .unwrap();
    std::os::unix::fs::symlink(outside.temp.path(), dir.path("root/linked-dir")).unwrap();
    // A FIFO named like a configuration file: never opened for reading in
    // a way that blocks.
    let fifo = dir.path("root/pipe.json");
    let made = std::process::Command::new("mkfifo").arg(&fifo).status();
    let started = Instant::now();
    let run = dir.run(&["scan", "code", "root", "--json"]);
    assert!(started.elapsed() < Duration::from_secs(10));
    run.expect(0);
    let report = run.json();
    assert_eq!(report["files"]["not_read"]["symbolic-link"]["total"], 2);
    if made.is_ok_and(|s| s.success()) {
        assert_eq!(
            report["files"]["not_read"]["not-a-regular-file"]["paths"],
            json!(["pipe.json"])
        );
    }
    assert_eq!(report["complete"], false);

    // A file that cannot be read makes the scan "could not scan" (unless
    // run as root, which reads it anyway).
    put(&dir, "root/locked.json", r#"{"alg": "ES256"}"#);
    std::fs::set_permissions(
        dir.path("root/locked.json"),
        std::fs::Permissions::from_mode(0o000),
    )
    .unwrap();
    if std::fs::read(dir.path("root/locked.json")).is_err() {
        let run = dir.run(&["scan", "code", "root", "--json"]);
        run.expect(3);
        assert_eq!(run.json()["complete"], false);
        assert!(run.stderr.contains("locked.json"), "{}", run.stderr);
    }
}

#[test]
fn directories_are_skipped_only_where_something_explains_them() {
    let dir = Dir::new();
    let sign = "const jwt = require('jsonwebtoken');\njwt.sign(c, k, { algorithm: 'RS256' });\n";
    // Without a manifest beside them, node_modules/ and dist/ are read.
    put(&dir, "t/node_modules/a.js", sign);
    put(&dir, "t/src/dist/b.js", sign);
    put(&dir, "t/vendor/c.js", sign);
    let run = dir.run(&["scan", "code", "t", "--json"]);
    run.expect(1);
    assert_eq!(run.json()["findings"].as_array().unwrap().len(), 3);
    assert_eq!(run.json()["files"]["skipped_directories"]["total"], 0);
    // With one, they are skipped and listed with the reason.
    put(&dir, "t/package.json", "{}");
    let run = dir.run(&["scan", "code", "t", "--json"]);
    assert_eq!(
        run.json()["files"]["skipped_directories"]["paths"],
        json!(["node_modules: next to package.json"])
    );
    assert_eq!(run.json()["findings"].as_array().unwrap().len(), 2);
    // .git is version control wherever it is.
    put(&dir, "t/src/.git/d.js", sign);
    let run = dir.run(&["scan", "code", "t", "--json"]);
    assert!(
        run.json()["files"]["skipped_directories"]["paths"]
            .as_array()
            .unwrap()
            .contains(&json!("src/.git: version control"))
    );
}

#[test]
fn private_and_public_jwks() {
    // Made here, never stored: a JWK with a private member (`d`, not a real
    // key) is judged for signing, a public one for verification.
    let dir = Dir::new();
    put(
        &dir,
        "t/keys.json",
        r#"{"keys": [{"kty": "EC", "crv": "P-256", "alg": "ES256", "x": "a", "y": "b", "d": "c"},
                    {"kty": "EC", "crv": "P-256", "alg": "ES256", "x": "a", "y": "b"}]}"#,
    );
    let run = dir.run(&["scan", "code", "t", "--json"]);
    run.expect(1);
    let report = run.json();
    let uses: Vec<&str> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["use"].as_str().unwrap())
        .collect();
    assert_eq!(uses, ["sign", "verify"]);
}

/// Without the `scan-tls` feature, `scan tls` says how to get it.
#[cfg(not(feature = "scan-tls"))]
#[test]
fn scan_tls_needs_its_feature() {
    let run = Dir::new().run(&["scan", "tls", "127.0.0.1:9", "--json"]);
    run.expect(2);
    let json = run.json();
    assert_eq!(json["error"]["code"], "feature-not-enabled");
    assert!(
        json["error"]["hint"]
            .as_str()
            .unwrap()
            .contains("--features scan-tls")
    );
}
