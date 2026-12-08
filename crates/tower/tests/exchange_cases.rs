//! The token-exchange cases shared with the npm package
//! (`tests/exchange-cases/cases.json`, made by `generate.mjs` there from the
//! TypeScript tests `test/exchange*.test.ts`): every request, and the answer
//! TypeScript and Rust must both give. The TypeScript runner is
//! `packages/latticegate/test/exchange-cases.test.ts`.

mod exchange_support;

use exchange_support::{
    build, file, find_compact_jws, matches, raw_file, rebuild_token, step, strings_of, upstream,
};
use latticegate_tower::exchange::RESTRICTING_CLAIMS;
use serde_json::{Map, Value, json};

const DESCRIPTIONS: [&str; 6] = [
    "The request is not valid.",
    "A token cannot be issued for the requested audience.",
    "The requested scope is not allowed.",
    "Only token exchange is supported.",
    "Try again later.",
    "Internal error.",
];

fn check(outcome: &Value, expected: &Value, where_: &str, http: bool, method: &str) {
    let get = |name: &str| expected.get(name);
    let show = || format!("{where_}: {outcome}");
    if let Some(ok) = get("ok") {
        assert_eq!(&outcome["ok"], ok, "{}", show());
    }
    for name in ["code", "status", "error"] {
        if let Some(value) = get(name) {
            assert_eq!(&outcome[name], value, "{name} of {}", show());
        }
    }
    if get("retryAfter") == Some(&json!(true)) {
        assert!(
            outcome["retryAfter"].as_u64().unwrap_or(0) >= 1,
            "{}",
            show()
        );
    }
    if let Some(reported) = get("reported") {
        assert_eq!(&outcome["reported"], reported, "{}", show());
    }
    let message = outcome["message"].as_str().unwrap_or_default();
    if !http && outcome["ok"] == json!(false) {
        assert!(message.len() > 20, "{}", show());
    }
    for text in get("messageContains")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        assert!(
            message.contains(text.as_str().unwrap_or_default()),
            "{text} in {}",
            show()
        );
    }
    let reported = outcome["reportedMessages"]
        .as_array()
        .map(|messages| {
            messages
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join("\n")
        })
        .unwrap_or_default();
    for text in get("reportedMessageContains")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let text = text.as_str().unwrap_or_default();
        assert!(reported.contains(text), "{text} reported in {}", show());
    }
    for text in get("reportedMessageExcludes")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let text = text.as_str().unwrap_or_default();
        assert!(
            !reported.contains(text),
            "{text} not reported in {}",
            show()
        );
    }
    for text in get("messageExcludes")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        assert!(
            !message.contains(text.as_str().unwrap_or_default()),
            "{text} not in {}",
            show()
        );
    }
    for (name, field) in [
        ("result", "result"),
        ("claims", "claims"),
        ("headers", "headers"),
        ("body", "body"),
    ] {
        if let Some(value) = get(name) {
            assert!(
                matches(&outcome[field], value),
                "{name}: {value} in {}",
                show()
            );
        }
    }
    for (name, field) in [("claimKeys", "claims"), ("bodyKeys", "body")] {
        if let Some(Value::Array(keys)) = get(name) {
            let mut expected: Vec<&str> = keys.iter().filter_map(Value::as_str).collect();
            expected.sort_unstable();
            let actual: Vec<&str> = outcome[field]
                .as_object()
                .map(|map| map.keys().map(String::as_str).collect())
                .unwrap_or_default();
            assert_eq!(actual, expected, "{}", show());
        }
    }
    for name in get("absentClaims")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        assert!(
            outcome["claims"]
                .get(name.as_str().unwrap_or_default())
                .is_none(),
            "{name}: {}",
            show()
        );
    }
    if !http {
        return;
    }
    if get("noAccessControl") == Some(&json!(true)) {
        let headers = outcome["headers"].as_object().expect("headers");
        assert!(
            !headers
                .keys()
                .any(|name| name.starts_with("access-control-")),
            "{}",
            show()
        );
    }
    let headers = &outcome["headers"];
    assert_eq!(headers["cache-control"], "no-store", "{}", show());
    assert_eq!(headers["pragma"], "no-cache", "{}", show());
    assert_eq!(
        headers["content-type"],
        "application/json; charset=utf-8",
        "{}",
        show()
    );
    if outcome["ok"] == json!(false) && method != "HEAD" {
        let body = outcome["body"].as_object().expect("body");
        let mut keys: Vec<&String> = body.keys().collect();
        keys.sort();
        assert_eq!(keys, ["error", "error_description"], "{}", show());
        assert!(
            DESCRIPTIONS.contains(&body["error_description"].as_str().unwrap_or_default()),
            "{}",
            show()
        );
    }
}

#[tokio::test]
async fn every_shared_case_gets_the_answer_both_languages_give() {
    let file = file();
    let cases = file["cases"].as_array().expect("cases");
    assert!(cases.len() > 90);
    let mut steps = 0;
    for case in cases {
        let name = case["name"].as_str().expect("name");
        let built = build(&file, &case["setup"]);
        for (index, current) in case["steps"].as_array().expect("steps").iter().enumerate() {
            let note = current
                .get("note")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let where_ = format!("{name}, step {index} ({note})");
            let outcome = step(&built, current).await;
            if let (Some(outcome), Some(expected)) = (&outcome, current.get("expect")) {
                let method = current["http"]["method"].as_str().unwrap_or_default();
                check(
                    outcome,
                    expected,
                    &where_,
                    current.get("http").is_some(),
                    method,
                );
                steps += 1;
            }
            if let Some(count) = current.get("fetchesAfter").and_then(Value::as_u64) {
                assert_eq!(
                    built
                        .provider
                        .fetches
                        .load(std::sync::atomic::Ordering::SeqCst) as u64,
                    count,
                    "{where_}"
                );
            }
        }
        if let Some(count) = case.get("fetches").and_then(Value::as_u64) {
            assert_eq!(
                built
                    .provider
                    .fetches
                    .load(std::sync::atomic::Ordering::SeqCst) as u64,
                count,
                "{name}"
            );
        }
        if let Some(Value::Array(urls)) = case.get("fetchedUrls") {
            // The set of URLs fetched equals the file's, as in TypeScript.
            let fetched: std::collections::BTreeSet<String> = built
                .provider
                .urls
                .lock()
                .expect("lock")
                .iter()
                .cloned()
                .collect();
            let expected: std::collections::BTreeSet<String> = urls
                .iter()
                .map(|url| url.as_str().expect("URL").to_owned())
                .collect();
            assert_eq!(fetched, expected, "{name}");
        }
        if let Some(Value::Array(expected)) = case.get("events") {
            let events = built.records.events.lock().expect("lock").clone();
            assert_eq!(events.len(), expected.len(), "{name}: {events:?}");
            for (event, want) in events.iter().zip(expected) {
                assert!(matches(event, want), "{name}: {event} against {want}");
            }
        }
    }
    assert!(steps > 600, "{steps}");
}

#[test]
fn the_case_file_holds_no_compact_jws_and_every_token_is_put_back() {
    // Secret scanners read a provider-shaped token as a leaked credential, so
    // the file stores each token in parts (exchange_support::resolve_case_file).
    let raw = raw_file();
    let mut strings = Vec::new();
    strings_of(&raw, &mut strings);
    for text in &strings {
        assert!(
            find_compact_jws(text).is_none(),
            "cases.json holds a compact JWS in {:?}: store it in the tokens table (generate.mjs)",
            text.chars().take(80).collect::<String>()
        );
    }
    let tokens = raw["tokens"].as_array().expect("tokens");
    assert!(tokens.len() > 1000, "{}", tokens.len());
    for token in tokens {
        let rebuilt = rebuild_token(token);
        assert!(find_compact_jws(&rebuilt).is_some(), "{rebuilt}");
    }
    let resolved = file();
    assert!(resolved.get("tokens").is_none());
    let mut resolved_strings = Vec::new();
    strings_of(&resolved, &mut resolved_strings);
    assert!(
        resolved_strings
            .iter()
            .all(|text| !text.contains("{{jws:") || text.contains("{{jws:<index>}}")),
        "a placeholder is left after resolution"
    );
}

#[test]
fn the_table_of_restricting_claims_is_the_files() {
    let file = file();
    let table: Map<String, Value> = RESTRICTING_CLAIMS
        .iter()
        .map(|rule| (rule.claim.to_owned(), json!(rule.action.as_str())))
        .collect();
    assert_eq!(Value::Object(table), file["restrictingClaims"]);
}

#[test]
fn presets_describe_what_they_accept_and_where_the_keys_are() {
    let file = file();
    for entry in file["presets"].as_array().expect("presets") {
        let made = upstream(entry["preset"].as_str().expect("preset"), &entry["options"])
            .unwrap_or_else(|error| panic!("{entry}: {error}"));
        let described = json!({
            "provider": made.provider(),
            "issuer": made.issuer(),
            "jwksUri": made.jwks_uri(),
            "algorithms": made.algorithms().iter().map(|a| a.name()).collect::<Vec<_>>(),
            "accepts": made.accepts(),
        });
        assert!(
            matches(&described, &entry["expect"]),
            "{described} against {}",
            entry["expect"]
        );
    }
}

#[test]
fn presets_refuse_wrong_options() {
    let file = file();
    for entry in file["config"].as_array().expect("config") {
        let error = upstream(entry["preset"].as_str().expect("preset"), &entry["options"])
            .expect_err(&entry.to_string());
        let fragment = entry["error"].as_str().expect("error");
        assert!(
            error.to_string().contains(fragment),
            "{fragment} in {error}"
        );
    }
}

#[test]
fn exchange_options_are_checked_at_creation() {
    let file = file();
    let setup = json!({
        "preset": "clerk",
        "options": { "frontendApi": "https://clerk.example.com", "authorizedParties": ["https://app.example.com"] },
        "jwks": [],
    });
    for entry in file["exchangeConfig"].as_array().expect("exchangeConfig") {
        let change = &entry["change"];
        let mut setup = setup.clone();
        for name in ["audiences", "expiresIn", "clockTolerance", "scopes"] {
            if let Some(value) = change.get(name) {
                setup[name] = value.clone();
            }
        }
        let (mut builder, ..) = exchange_support::builder(&file, &setup);
        if let Some(issuer) = change.get("issuer").and_then(Value::as_str) {
            // A second .issuer() is itself an error; start again with this one.
            let (fresh, ..) = exchange_support::builder(
                &json!({ "now": file["now"], "edge": issuer, "keys": file["keys"] }),
                &setup,
            );
            builder = fresh;
        }
        let error = builder.build().expect_err(&entry.to_string());
        let fragment = entry["error"].as_str().expect("error");
        assert!(
            error.to_string().contains(fragment),
            "{fragment} in {error}"
        );
    }
}
