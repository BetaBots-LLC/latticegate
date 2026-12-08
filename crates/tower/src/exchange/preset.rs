//! The identity-provider presets, read from `presets.json`: the one source
//! of truth that the npm package's `latticegate/exchange` reads too (through
//! a copy that `scripts/build-exchange-presets.py` generates and checks).
//!
//! # The schema (version 1)
//!
//! Each entry of `presets` describes one provider:
//!
//! * `name` (the preset's name: `Upstream::preset("clerk")`, `clerk()` in
//!   TypeScript), `provider` (what messages call it), `doc` and `sources`
//!   (documentation, with the dates the sources were checked).
//! * `options`: each with a `name` and a `kind`, which says how the value is
//!   checked and what it becomes: `origin` (an https origin, or http on a
//!   loopback host; `example` is shown when it is not one), `origins` (a
//!   non-empty list of exact origins; messages `missing` and `invalid`,
//!   with `{index}`), `host` (a domain, as `example.us.auth0.com`), `string`
//!   (non-empty), `strings` (one non-empty string or a non-empty list of
//!   them), `url` (an https URL, or http on a loopback host), `baseUrl` (an
//!   https URL, or http on a loopback host, whose path is made of segments
//!   of RFC 3986 unreserved characters, without a query; it becomes the
//!   origin and the path without a trailing slash), `name` (one or more RFC
//!   3986 unreserved characters, `A-Z a-z 0-9 - . _ ~`, other than `.` and
//!   `..`, so that it can stand in a URL as it is; `default` when absent),
//!   `uuid` (a UUID in its 8-4-4-4-12 hexadecimal form, lower-cased),
//!   `algorithms` (some of `RS256`, `ES256`, `EdDSA`), `mediaType` (a `typ`
//!   value, lower-cased, `application/` removed; `default` when absent),
//!   `flag` (true or false, default false). `invalid` is the message for a
//!   value of the wrong form; `refuse` maps values that have the right form
//!   but are refused (a `string`, `strings` or `uuid` value) to the message
//!   that says why. `hints` say what to do for option names other libraries
//!   use.
//! * `issuer`, `jwksUri`, `accepts`: templates. `{name}` is an option's
//!   value (a list joined with `, `), `{name|json}` its JSON (a list's
//!   entries joined with ` or `), `{name|list}` a list joined with `, `,
//!   and `{flag?text}` the text when the flag is set.
//! * `issuerHints`: other issuers of the provider (templates), each with a
//!   `message` added to the refusal of a token whose `iss` is exactly that
//!   issuer (a provider's other token formats or servers, for example).
//! * `pastTimes`: time claims the provider's tokens must carry, checked
//!   after `iat` as `iat` is: each `claim` must be present
//!   (`ERR_JWT_MISSING_CLAIM`, with the message `missing`), a NumericDate
//!   (`ERR_JWT_INVALID_CLAIM`), and not later than now plus the clock
//!   tolerance (`ERR_JWT_ISSUED_IN_FUTURE`); Firebase's `auth_time`.
//! * `algorithms`: a list, or `"{name}"` of an `algorithms` option.
//!   `types` (templates) and `typeOptional`: the accepted `typ` values and
//!   whether a token may have none; `untypedOption` names a flag that adds
//!   `jwt` and makes `typ` optional. `audience`: `claim` (`aud`, `azp` or
//!   `client_id`), `values` (a list of templates, or `"{name}"` of a list
//!   option), and `missingHint` and `mismatchHint`, added to the refusal of
//!   a token without the claim or with another value. `emptyHint` (added
//!   when the provider's set has no usable key) and `hmacHint` (added when
//!   a token is signed with a shared secret).
//! * `rules`: each refuses a token of another kind than the preset accepts
//!   (`ERR_EXCHANGE_TOKEN_KIND`) when its condition `refuse` holds, unless
//!   the flag `unless` is set. A condition names a `claim` (a name, or a
//!   path of names into nested objects, as `["firebase", "tenant"]`) and
//!   tests it (all tests must hold): `present` (true or false), `isNot`
//!   (`string` or `nonEmptyString`; an absent claim is neither), `equals`,
//!   `notEqual` (JavaScript's `===` on a string, number, boolean or null),
//!   `endsWith`, `in` (a list); or it is `{ "any": [conditions] }` (one
//!   holds) or `{ "all": [conditions] }` (every one holds). In `message`,
//!   `{claim:name}` shows a top-level claim's value as error messages show
//!   token values.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use latticegate_jose::Algorithm;
use serde::{Deserialize, Deserializer};
use serde_json::{Map, Value};

use super::classical::{AudienceClaim, AudienceRule, PastTime, Policy, media_type};
use super::decimal::Decimal;
use super::error::{ErrorCode, ExchangeError, refuse};
use super::json::{json_string, quote};
use crate::ConfigError;
use crate::error::invalid;

const DATA: &str = include_str!("presets.json");

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(rename = "about")]
    _about: Vec<String>,
    version: u32,
    presets: Vec<PresetData>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct PresetData {
    name: String,
    provider: String,
    #[serde(rename = "doc")]
    _doc: Vec<String>,
    #[serde(rename = "sources")]
    _sources: Vec<String>,
    #[serde(rename = "notObject")]
    _not_object: String,
    options: Vec<OptionData>,
    hints: BTreeMap<String, String>,
    issuer: String,
    #[serde(default, rename = "issuerSource")]
    _issuer_source: Option<String>,
    #[serde(default)]
    issuer_hints: Vec<IssuerHintData>,
    #[serde(default)]
    past_times: Vec<PastTimeData>,
    jwks_uri: String,
    #[serde(default, rename = "jwksUriSource")]
    _jwks_uri_source: Option<String>,
    algorithms: ListSpec,
    #[serde(default, rename = "algorithmsSource")]
    _algorithms_source: Option<String>,
    types: Vec<String>,
    type_optional: bool,
    #[serde(default, rename = "typesSource")]
    _types_source: Option<String>,
    #[serde(default)]
    untyped_option: Option<String>,
    audience: AudienceData,
    accepts: String,
    empty_hint: String,
    #[serde(default, rename = "emptyHintSource")]
    _empty_hint_source: Option<String>,
    #[serde(default)]
    hmac_hint: Option<String>,
    rules: Vec<RuleData>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum ListSpec {
    Option(String),
    List(Vec<String>),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct AudienceData {
    claim: AudienceClaim,
    values: ListSpec,
    #[serde(default)]
    missing_hint: Option<String>,
    #[serde(default)]
    mismatch_hint: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IssuerHintData {
    issuer: String,
    message: String,
    #[serde(default, rename = "source")]
    _source: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PastTimeData {
    claim: String,
    missing: String,
    #[serde(default, rename = "source")]
    _source: Option<String>,
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
enum Kind {
    Origin,
    Origins,
    Host,
    String,
    Strings,
    Url,
    BaseUrl,
    Name,
    Uuid,
    Algorithms,
    MediaType,
    Flag,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OptionData {
    name: String,
    kind: Kind,
    #[serde(default)]
    example: Option<String>,
    #[serde(default)]
    default: Option<String>,
    #[serde(default)]
    missing: Option<String>,
    #[serde(default)]
    invalid: Option<String>,
    #[serde(default)]
    refuse: BTreeMap<String, String>,
    #[serde(rename = "doc")]
    _doc: Vec<String>,
    #[serde(default, rename = "source")]
    _source: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleData {
    refuse: Condition,
    #[serde(default)]
    unless: Option<String>,
    message: String,
    #[serde(default, rename = "source")]
    _source: Option<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
enum TypeTest {
    String,
    NonEmptyString,
}

/// The claim a condition tests: a top-level name, or a path into nested
/// objects.
#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
enum ClaimPath {
    Name(String),
    Path(Vec<String>),
}

impl ClaimPath {
    /// The claim's value, if every step of the path is an object member.
    fn find<'a>(&self, claims: &'a Map<String, Value>) -> Option<&'a Value> {
        match self {
            Self::Name(name) => claims.get(name),
            Self::Path(path) => {
                let (first, rest) = path.split_first()?;
                let mut value = claims.get(first)?;
                for step in rest {
                    value = value.as_object()?.get(step)?;
                }
                Some(value)
            }
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Condition {
    #[serde(default)]
    claim: Option<ClaimPath>,
    #[serde(default)]
    any: Option<Vec<Condition>>,
    #[serde(default)]
    all: Option<Vec<Condition>>,
    #[serde(default)]
    present: Option<bool>,
    #[serde(default)]
    is_not: Option<TypeTest>,
    #[serde(default, deserialize_with = "some_value")]
    equals: Option<Value>,
    #[serde(default, deserialize_with = "some_value")]
    not_equal: Option<Value>,
    #[serde(default)]
    ends_with: Option<String>,
    #[serde(default, rename = "in")]
    one_of: Option<Vec<Value>>,
}

/// `null` as `Some(Value::Null)`, not `None`: `"equals": null` compares
/// with null.
fn some_value<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<Value>, D::Error> {
    Value::deserialize(deserializer).map(Some)
}

fn presets() -> Result<&'static [PresetData], ConfigError> {
    static PARSED: OnceLock<Result<Vec<PresetData>, String>> = OnceLock::new();
    let parsed = PARSED.get_or_init(|| {
        let file: File = serde_json::from_str(DATA).map_err(|error| error.to_string())?;
        if file.version == 1 {
            Ok(file.presets)
        } else {
            Err(format!("version {} is not version 1", file.version))
        }
    });
    match parsed {
        Ok(presets) => Ok(presets),
        Err(error) => invalid(format!(
            "the preset data embedded in latticegate-tower cannot be read ({error}); this is a bug \
             of the crate: report it"
        )),
    }
}

/// The names of the built-in presets, in the order of `presets.json`:
/// `clerk`, `auth0`, `supabase`, `workos`, `firebase`, `cognito`, `entra`,
/// `okta`, `keycloak`, `oidc`, and any added since.
#[must_use]
pub fn preset_names() -> Vec<&'static str> {
    presets()
        .map(|all| all.iter().map(|preset| preset.name.as_str()).collect())
        .unwrap_or_default()
}

/// An identity provider whose tokens a [`TokenExchange`](super::TokenExchange)
/// accepts, made from a preset: [`Upstream::preset`]. The counterpart of the
/// npm package's `clerk(...)`, `auth0(...)`, ..., `oidc(...)`, from the
/// same data, with the same options, checks and messages. A description
/// cannot be written by hand, so that no provider rule can be left out.
///
/// | Preset | Options | Accepts |
/// | --- | --- | --- |
/// | `clerk` | `frontendApi`, `authorizedParties` | Clerk session tokens (RS256, classical): `azp` one of `authorizedParties`, an active session (`sid`, `sts`) |
/// | `auth0` | `domain`, `audience`, `allowClientCredentials` | Auth0 access tokens of signed-in users for your API (RS256, classical; `typ` `JWT` or `at+jwt`) |
/// | `supabase` | `projectUrl`, `allowAnonymous` | Supabase Auth access tokens of signed-in users (ES256 or RS256, classical; `aud` `authenticated`, a `session_id`) |
/// | `workos` | `clientId`, `issuer`, `algorithms` | WorkOS AuthKit session access tokens (classical): `client_id` equal to `clientId`, a session (`sid`) |
/// | `firebase` | `projectId`, `allowAnonymous` | Firebase Authentication ID tokens of the project's users (RS256, classical; `aud` the project ID, `auth_time` not in the future) |
/// | `cognito` | `region`, `userPoolId`, `clientId`, `updatedIssuer`, `allowClientCredentials` | Amazon Cognito access tokens of signed-in users (RS256, classical; `token_use` `access`, `client_id` one of `clientId`) |
/// | `entra` | `tenantId`, `audience`, `allowClientCredentials` | Microsoft Entra ID v2.0 access tokens of signed-in users for your API in one tenant (RS256, classical) |
/// | `okta` | `domain`, `authorizationServerId`, `audience`, `allowClientCredentials` | Okta access tokens of signed-in users from a custom authorization server (RS256, classical) |
/// | `keycloak` | `url`, `realm`, `audience`, `algorithms` | Keycloak access tokens of one realm with your service in `aud` (classical) |
/// | `oidc` | `issuer`, `jwksUri`, `algorithms`, `audience`, `typ`, `allowUntypedTokens` | JWT access tokens of any other provider (RS256, ES256 or EdDSA, all classical) |
///
/// Every algorithm a provider may use here (RS256, ES256, EdDSA) is
/// classical and quantum-vulnerable: see the [module](super) documentation
/// for what stays classical.
#[derive(Clone, Debug)]
pub struct Upstream {
    provider: String,
    issuer: String,
    jwks_uri: String,
    algorithms: Vec<Algorithm>,
    accepts: String,
    pub(crate) policy: Policy,
    pub(crate) empty_hint: String,
    rules: Vec<RuleData>,
}

impl Upstream {
    /// Starts describing a provider with the preset `name` (one of
    /// [`preset_names`]); set its options with
    /// [`option`](UpstreamBuilder::option), named as in the npm package.
    ///
    /// ```
    /// use latticegate_tower::exchange::Upstream;
    ///
    /// let clerk = Upstream::preset("clerk")
    ///     .option("frontendApi", "https://clerk.example.com")
    ///     .option("authorizedParties", ["https://app.example.com"])
    ///     .build()?;
    /// assert_eq!(clerk.jwks_uri(), "https://clerk.example.com/.well-known/jwks.json");
    /// # Ok::<(), latticegate_tower::ConfigError>(())
    /// ```
    #[must_use]
    pub fn preset(name: &str) -> UpstreamBuilder {
        UpstreamBuilder {
            name: name.to_owned(),
            options: Vec::new(),
        }
    }

    /// The preset that made it, such as `"clerk"`.
    #[must_use]
    pub fn provider(&self) -> &str {
        &self.provider
    }

    /// The exact `iss` of the provider's tokens.
    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// Where the provider's public keys are fetched.
    #[must_use]
    pub fn jwks_uri(&self) -> &str {
        &self.jwks_uri
    }

    /// The algorithms accepted from the provider. All are classical and
    /// quantum-vulnerable.
    #[must_use]
    pub fn algorithms(&self) -> &[Algorithm] {
        &self.algorithms
    }

    /// Which tokens are accepted, in words.
    #[must_use]
    pub fn accepts(&self) -> &str {
        &self.accepts
    }

    /// Refuses a token of another kind than the preset accepts.
    pub(crate) fn check_kind(&self, claims: &Map<String, Value>) -> Result<(), ExchangeError> {
        for rule in &self.rules {
            if holds(&rule.refuse, claims) {
                return refuse(
                    ErrorCode::ExchangeTokenKind,
                    claim_text(&rule.message, claims),
                );
            }
        }
        Ok(())
    }
}

/// Configures an [`Upstream`] from a preset: [`Upstream::preset`].
#[derive(Clone, Debug)]
pub struct UpstreamBuilder {
    name: String,
    options: Vec<(String, Value)>,
}

/// An option's checked value.
#[derive(Clone, Debug)]
enum OptionValue {
    Text(String),
    List(Vec<String>),
    Flag(bool),
}

impl UpstreamBuilder {
    /// Sets the option `name` (as the npm package names it, such as
    /// `"frontendApi"`) to `value`: a string, a list of strings, or a
    /// boolean, as the preset's documentation says. Each option once.
    #[must_use]
    pub fn option(mut self, name: &str, value: impl Into<Value>) -> Self {
        self.options.push((name.to_owned(), value.into()));
        self
    }

    /// Checks the options and describes the provider.
    ///
    /// # Errors
    ///
    /// [`ConfigError::Invalid`], naming what to change, for an unknown
    /// preset, an option the preset does not have (with advice for names
    /// other libraries use), an option given twice, or a value the preset
    /// refuses; the checks and messages are the npm package's.
    pub fn build(self) -> Result<Upstream, ConfigError> {
        let all = presets()?;
        let Some(data) = all.iter().find(|preset| preset.name == self.name) else {
            let names: Vec<&str> = all.iter().map(|preset| preset.name.as_str()).collect();
            return invalid(format!(
                "there is no preset \"{}\"; the presets are {}. For another OpenID Connect \
                 provider, use \"oidc\"",
                crate::error::sanitize(&self.name),
                names.join(", ")
            ));
        };
        let known: Vec<&str> = data
            .options
            .iter()
            .map(|option| option.name.as_str())
            .collect();
        for (index, (name, _)) in self.options.iter().enumerate() {
            if !known.contains(&name.as_str()) {
                let advice = data
                    .hints
                    .get(name)
                    .cloned()
                    .unwrap_or_else(|| advice(name, &known));
                return invalid(format!(
                    "options.{} is not an option of the {} preset, so nothing would check it; {advice}",
                    crate::error::sanitize(name),
                    data.name
                ));
            }
            if self.options[..index].iter().any(|(other, _)| other == name) {
                return invalid(format!(
                    "options.{name} is set twice; set each option of the {} preset once",
                    data.name
                ));
            }
        }
        let mut values: BTreeMap<String, OptionValue> = BTreeMap::new();
        for option in &data.options {
            let given = self
                .options
                .iter()
                .find(|(name, _)| *name == option.name)
                .map(|(_, value)| value);
            values.insert(option.name.clone(), check_option(option, given)?);
        }
        let flag = |name: Option<&String>| {
            name.is_some_and(|name| matches!(values.get(name), Some(OptionValue::Flag(true))))
        };
        let list = |spec: &ListSpec| -> Vec<String> {
            match spec {
                ListSpec::Option(name) => match values.get(name.trim_matches(['{', '}'])) {
                    Some(OptionValue::List(items)) => items.clone(),
                    _ => Vec::new(),
                },
                ListSpec::List(items) => items.iter().map(|item| expand(item, &values)).collect(),
            }
        };
        let issuer = expand(&data.issuer, &values);
        let algorithms = list(&data.algorithms)
            .iter()
            .filter_map(|name| Algorithm::from_name(name))
            .collect::<Vec<_>>();
        let untyped = flag(data.untyped_option.as_ref());
        let mut types: Vec<String> = data
            .types
            .iter()
            .map(|template| media_type(&expand(template, &values)))
            .collect();
        if untyped && !types.iter().any(|t| t == "jwt") {
            types.push("jwt".to_owned());
        }
        let policy = Policy {
            issuer: issuer.clone(),
            algorithms: algorithms.clone(),
            types,
            type_optional: data.type_optional || untyped,
            audience: AudienceRule {
                claim: data.audience.claim,
                values: list(&data.audience.values),
                missing_hint: data.audience.missing_hint.clone(),
                mismatch_hint: data.audience.mismatch_hint.clone(),
            },
            clock_tolerance: 60,
            hmac_hint: data.hmac_hint.clone(),
            issuer_hints: data
                .issuer_hints
                .iter()
                .map(|hint| (expand(&hint.issuer, &values), hint.message.clone()))
                .filter(|(other, _)| *other != issuer)
                .collect(),
            past_times: data
                .past_times
                .iter()
                .map(|past| PastTime {
                    claim: past.claim.clone(),
                    missing: past.missing.clone(),
                })
                .collect(),
            provider: data.provider.clone(),
        };
        Ok(Upstream {
            provider: data.name.clone(),
            jwks_uri: expand(&data.jwks_uri, &values),
            issuer,
            algorithms,
            accepts: expand(&data.accepts, &values),
            policy,
            empty_hint: data.empty_hint.clone(),
            rules: data
                .rules
                .iter()
                .filter(|rule| !flag(rule.unless.as_ref()))
                .cloned()
                .collect(),
        })
    }
}

/// Options whose names say they weaken a check, for the advice about a
/// misspelt one (the npm package's `WEAKENING`).
const WEAKENING: [(&str, &str); 3] = [
    (
        "allowUntypedTokens",
        "exchange provider tokens without a typ header",
    ),
    (
        "allowClientCredentials",
        "exchange machine-to-machine tokens",
    ),
    ("allowAnonymous", "exchange anonymous users' tokens"),
];

/// The advice for an unknown option name: the closest known one (at most
/// two edits away, without case, and only if it is the one closest), or
/// the list of options.
fn advice(name: &str, known: &[&str]) -> String {
    let lower = name.to_ascii_lowercase();
    let mut best: Option<&str> = None;
    let mut best_distance = 3;
    let mut tied = false;
    for candidate in known {
        let distance = edit_distance(&lower, &candidate.to_ascii_lowercase());
        if distance < best_distance {
            best = Some(candidate);
            best_distance = distance;
            tied = false;
        } else if distance == best_distance && best.is_some() {
            tied = true;
        }
    }
    match best.filter(|_| !tied) {
        None => format!("the options are {}", known.join(", ")),
        Some(closest) => match WEAKENING.iter().find(|(option, _)| *option == closest) {
            Some((_, weakens)) => {
                format!("did you mean {closest}? Only if you really mean to {weakens}")
            }
            None => format!("did you mean {closest}?"),
        },
    }
}

/// Levenshtein distance, cut off at 3 (anything farther is 3).
fn edit_distance(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    if a.len().abs_diff(b.len()) > 2 {
        return 3;
    }
    let mut previous: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.iter().enumerate() {
        let mut current = vec![i + 1];
        for (j, cb) in b.iter().enumerate() {
            let cost = usize::from(ca != cb);
            current.push(
                (previous[j] + cost)
                    .min(previous[j + 1] + 1)
                    .min(current[j] + 1),
            );
        }
        previous = current;
    }
    previous[b.len()].min(3)
}

/// JavaScript's `typeof` of a JSON value, for messages.
fn type_of(value: Option<&Value>) -> &'static str {
    match value {
        None => "undefined",
        Some(Value::String(_)) => "string",
        Some(Value::Number(_)) => "number",
        Some(Value::Bool(_)) => "boolean",
        Some(_) => "object",
    }
}

/// Checks one option's value by its kind, then against the values the
/// preset refuses.
fn check_option(option: &OptionData, given: Option<&Value>) -> Result<OptionValue, ConfigError> {
    let value = check_kind(option, given)?;
    let items: Vec<&String> = match &value {
        OptionValue::Text(text) => vec![text],
        OptionValue::List(items) => items.iter().collect(),
        OptionValue::Flag(_) => Vec::new(),
    };
    for item in items {
        if let Some(message) = option.refuse.get(item.as_str()) {
            return invalid(message.clone());
        }
    }
    Ok(value)
}

/// Whether `text` is one or more RFC 3986 unreserved characters, and not
/// `.` or `..` (the `name` kind, and each path segment of `baseUrl`).
fn is_name(text: &str) -> bool {
    !text.is_empty()
        && text != "."
        && text != ".."
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | '~'))
}

/// Whether `text` is a UUID in its 8-4-4-4-12 hexadecimal form.
fn is_uuid(text: &str) -> bool {
    text.len() == 36
        && text.char_indices().all(|(i, c)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                c == '-'
            } else {
                c.is_ascii_hexdigit()
            }
        })
}

/// The path of a `baseUrl` as written (after the authority): empty, or
/// `/` and segments that are names, with at most one trailing slash, which
/// is dropped. `None` for anything else, a query or fragment included.
fn base_path(text: &str) -> Option<String> {
    let rest = &text[text.find("://")? + 3..];
    let tail = &rest[rest.find(['/', '?', '#', '\\']).unwrap_or(rest.len())..];
    if tail.contains(['?', '#', '\\']) {
        return None;
    }
    let path = tail.strip_suffix('/').unwrap_or(tail);
    if path.is_empty() {
        return Some(String::new());
    }
    path.strip_prefix('/')?
        .split('/')
        .all(is_name)
        .then(|| path.to_owned())
}

fn check_kind(option: &OptionData, given: Option<&Value>) -> Result<OptionValue, ConfigError> {
    let name = option.name.as_str();
    let wrong = || -> Result<OptionValue, ConfigError> {
        invalid(
            option
                .invalid
                .clone()
                .unwrap_or_else(|| format!("options.{name} is not valid")),
        )
    };
    match option.kind {
        Kind::Origin => {
            let url = check_url(given, &format!("options.{name}"))?;
            let text = given.and_then(Value::as_str).unwrap_or_default();
            if url.path != "/" || url.query.is_some() || text.contains('#') {
                return invalid(format!(
                    "options.{name} must be an origin, such as {}, without a path or query",
                    json_string(option.example.as_deref().unwrap_or_default())
                ));
            }
            Ok(OptionValue::Text(url.origin()))
        }
        Kind::Origins => {
            let missing = || {
                invalid(
                    option
                        .missing
                        .clone()
                        .unwrap_or_else(|| format!("options.{name} is required")),
                )
            };
            let Some(Value::Array(items)) = given else {
                return missing();
            };
            if items.is_empty() {
                return missing();
            }
            let mut origins = Vec::new();
            for (index, item) in items.iter().enumerate() {
                let exact = item.as_str().filter(|text| {
                    WebUrl::parse(text).is_ok_and(|url| {
                        matches!(url.scheme.as_str(), "http" | "https")
                            && !url.userinfo
                            && url.origin() == *text
                    })
                });
                let Some(origin) = exact else {
                    return invalid(
                        option
                            .invalid
                            .clone()
                            .unwrap_or_else(|| {
                                format!("options.{name}[{{index}}] must be an origin")
                            })
                            .replace("{index}", &index.to_string()),
                    );
                };
                origins.push(origin.to_owned());
            }
            Ok(OptionValue::List(origins))
        }
        Kind::Host => {
            let Some(domain) = given.and_then(Value::as_str) else {
                return wrong();
            };
            if domain.is_empty() || domain.contains('/') || domain.contains('@') {
                return wrong();
            }
            match WebUrl::parse(&format!("https://{domain}")) {
                Ok(url) if url.authority() == domain.to_ascii_lowercase() && url.path == "/" => {
                    Ok(OptionValue::Text(url.authority()))
                }
                _ => wrong(),
            }
        }
        Kind::String => match given.and_then(Value::as_str) {
            Some(text) if !text.is_empty() => Ok(OptionValue::Text(text.to_owned())),
            _ => wrong(),
        },
        Kind::Strings => {
            let items: Vec<&Value> = match given {
                Some(Value::String(_)) => given.into_iter().collect(),
                Some(Value::Array(items)) => items.iter().collect(),
                _ => return wrong(),
            };
            let strings: Option<Vec<String>> = items
                .iter()
                .map(|item| item.as_str().filter(|s| !s.is_empty()).map(str::to_owned))
                .collect();
            match strings {
                Some(strings) if !strings.is_empty() => Ok(OptionValue::List(strings)),
                _ => wrong(),
            }
        }
        Kind::Url => Ok(OptionValue::Text(
            check_url(given, &format!("options.{name}"))?.href(),
        )),
        Kind::BaseUrl => {
            let Some(text) = given.and_then(Value::as_str) else {
                return wrong();
            };
            let url = check_url(given, &format!("options.{name}"))?;
            match base_path(text) {
                Some(path) => Ok(OptionValue::Text(format!("{}{path}", url.origin()))),
                None => wrong(),
            }
        }
        Kind::Name => match given {
            None => match &option.default {
                Some(default) => Ok(OptionValue::Text(default.clone())),
                None => wrong(),
            },
            Some(Value::String(text)) if is_name(text) => Ok(OptionValue::Text(text.clone())),
            Some(_) => wrong(),
        },
        Kind::Uuid => match given.and_then(Value::as_str) {
            Some(text) if is_uuid(text) => Ok(OptionValue::Text(text.to_ascii_lowercase())),
            _ => wrong(),
        },
        Kind::Algorithms => {
            let Some(Value::Array(items)) = given else {
                return wrong();
            };
            let mut unique: Vec<String> = Vec::new();
            for item in items {
                match item.as_str() {
                    Some(alg @ ("RS256" | "ES256" | "EdDSA")) => {
                        if !unique.iter().any(|known| known == alg) {
                            unique.push(alg.to_owned());
                        }
                    }
                    _ => return wrong(),
                }
            }
            if unique.is_empty() {
                return wrong();
            }
            Ok(OptionValue::List(unique))
        }
        Kind::MediaType => match given {
            None => Ok(OptionValue::Text(media_type(
                option.default.as_deref().unwrap_or_default(),
            ))),
            Some(Value::String(text)) if !text.is_empty() => {
                Ok(OptionValue::Text(media_type(text)))
            }
            Some(_) => wrong(),
        },
        Kind::Flag => match given {
            None => Ok(OptionValue::Flag(false)),
            Some(Value::Bool(flag)) => Ok(OptionValue::Flag(*flag)),
            Some(_) => invalid(format!("options.{name} must be true or false")),
        },
    }
}

/// Fills a template of the data: `{name}`, `{name|json}`, `{name|list}`,
/// `{flag?text}`.
fn expand(template: &str, values: &BTreeMap<String, OptionValue>) -> String {
    let mut out = String::new();
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let Some(close) = rest[open..].find('}').map(|close| open + close) else {
            break;
        };
        let field = &rest[open + 1..close];
        rest = &rest[close + 1..];
        if let Some((flag, text)) = field.split_once('?') {
            if matches!(values.get(flag), Some(OptionValue::Flag(true))) {
                out.push_str(text);
            }
            continue;
        }
        let (name, filter) = field.split_once('|').unwrap_or((field, ""));
        let items = match values.get(name) {
            Some(OptionValue::Text(text)) => vec![text.clone()],
            Some(OptionValue::List(items)) => items.clone(),
            Some(OptionValue::Flag(flag)) => vec![flag.to_string()],
            None => vec!["undefined".to_owned()],
        };
        if filter == "json" {
            let quoted: Vec<String> = items.iter().map(|item| json_string(item)).collect();
            out.push_str(&quoted.join(" or "));
        } else {
            out.push_str(&items.join(", "));
        }
    }
    out.push_str(rest);
    out
}

/// A rule's message, with `{claim:name}` replaced by the claim's value as
/// error messages show token values.
fn claim_text(message: &str, claims: &Map<String, Value>) -> String {
    let mut out = String::new();
    let mut rest = message;
    while let Some(open) = rest.find("{claim:") {
        out.push_str(&rest[..open]);
        let Some(close) = rest[open..].find('}').map(|close| open + close) else {
            break;
        };
        out.push_str(&quote(claims.get(&rest[open + "{claim:".len()..close])));
        rest = &rest[close + 1..];
    }
    out.push_str(rest);
    out
}

/// JavaScript's `===` between a claim (absent: `undefined`) and a scalar of
/// the data. Numbers compare as exact decimals (`-0` equals `0`), which is
/// JavaScript's answer for every number of at most 15 significant digits.
fn strictly_equal(value: Option<&Value>, other: &Value) -> bool {
    match (value, other) {
        (Some(Value::Number(a)), Value::Number(b)) => {
            match (
                Decimal::parse(&a.to_string()),
                Decimal::parse(&b.to_string()),
            ) {
                (Some(a), Some(b)) => a == b,
                _ => false,
            }
        }
        (Some(Value::String(a)), Value::String(b)) => a == b,
        (Some(Value::Bool(a)), Value::Bool(b)) => a == b,
        (Some(Value::Null), Value::Null) => true,
        _ => false,
    }
}

fn holds(condition: &Condition, claims: &Map<String, Value>) -> bool {
    if let Some(any) = &condition.any {
        return any.iter().any(|each| holds(each, claims));
    }
    if let Some(all) = &condition.all {
        return all.iter().all(|each| holds(each, claims));
    }
    let value = condition
        .claim
        .as_ref()
        .and_then(|claim| claim.find(claims));
    if condition
        .present
        .is_some_and(|present| present != value.is_some())
    {
        return false;
    }
    match condition.is_not {
        Some(TypeTest::String) if value.is_some_and(Value::is_string) => return false,
        Some(TypeTest::NonEmptyString)
            if value
                .and_then(Value::as_str)
                .is_some_and(|text| !text.is_empty()) =>
        {
            return false;
        }
        _ => {}
    }
    if condition
        .equals
        .as_ref()
        .is_some_and(|equals| !strictly_equal(value, equals))
    {
        return false;
    }
    if condition
        .not_equal
        .as_ref()
        .is_some_and(|other| strictly_equal(value, other))
    {
        return false;
    }
    if condition.ends_with.as_ref().is_some_and(|suffix| {
        !value
            .and_then(Value::as_str)
            .is_some_and(|text| text.ends_with(suffix.as_str()))
    }) {
        return false;
    }
    if condition
        .one_of
        .as_ref()
        .is_some_and(|candidates| !candidates.iter().any(|c| strictly_equal(value, c)))
    {
        return false;
    }
    true
}

// ------------------------------------------------------------------ URLs

/// An absolute URL, read as the URL Standard reads the ones the presets
/// take (an `https` or `http` scheme, a host and an optional port), with
/// the scheme and host lower-cased and a default port dropped. Hosts
/// outside ASCII are refused: write them in their `xn--` form.
#[derive(Debug)]
struct WebUrl {
    scheme: String,
    host: String,
    port: Option<u16>,
    userinfo: bool,
    path: String,
    query: Option<String>,
}

impl WebUrl {
    fn parse(text: &str) -> Result<Self, ()> {
        let colon = text.find(':').ok_or(())?;
        let scheme = &text[..colon];
        let mut chars = scheme.chars();
        if !chars.next().is_some_and(|c| c.is_ascii_alphabetic())
            || !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
        {
            return Err(());
        }
        let scheme = scheme.to_ascii_lowercase();
        let rest = text[colon + 1..].strip_prefix("//").ok_or(())?;
        let end = rest.find(['/', '?', '#', '\\']).unwrap_or(rest.len());
        let (mut authority, tail) = rest.split_at(end);
        let mut userinfo = false;
        if let Some(at) = authority.rfind('@') {
            userinfo = true;
            authority = &authority[at + 1..];
        }
        let (host, port) = if let Some(inner) = authority.strip_prefix('[') {
            let close = inner.find(']').ok_or(())?;
            let address = &inner[..close];
            if address.is_empty()
                || !address
                    .chars()
                    .all(|c| c.is_ascii_hexdigit() || matches!(c, ':' | '.'))
            {
                return Err(());
            }
            (
                format!("[{}]", address.to_ascii_lowercase()),
                &inner[close + 1..],
            )
        } else {
            let split = authority.find(':').unwrap_or(authority.len());
            let host = &authority[..split];
            if host.is_empty()
                || !host
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | '~'))
            {
                return Err(());
            }
            (host.to_ascii_lowercase(), &authority[split..])
        };
        let port = match port.strip_prefix(':') {
            None if port.is_empty() => None,
            None => return Err(()),
            Some("") => None,
            Some(digits) if digits.chars().all(|c| c.is_ascii_digit()) => {
                Some(digits.parse::<u16>().map_err(|_| ())?)
            }
            Some(_) => return Err(()),
        };
        let port =
            port.filter(|port| !matches!((scheme.as_str(), port), ("https", 443) | ("http", 80)));
        let tail = tail.split('#').next().unwrap_or_default();
        let (path, query) = match tail.split_once('?') {
            Some((path, query)) => (path, Some(query)),
            None => (tail, None),
        };
        Ok(Self {
            scheme,
            host,
            port,
            userinfo,
            path: if path.is_empty() {
                "/".to_owned()
            } else {
                path.replace('\\', "/")
            },
            query: query.filter(|query| !query.is_empty()).map(str::to_owned),
        })
    }

    fn authority(&self) -> String {
        match self.port {
            Some(port) => format!("{}:{port}", self.host),
            None => self.host.clone(),
        }
    }

    fn origin(&self) -> String {
        format!("{}://{}", self.scheme, self.authority())
    }

    fn href(&self) -> String {
        let query = self
            .query
            .as_deref()
            .map(|q| format!("?{q}"))
            .unwrap_or_default();
        format!("{}{}{query}", self.origin(), self.path)
    }

    /// As error messages show it: no query, no user information.
    fn shown(&self) -> String {
        let query = if self.query.is_some() { "?…" } else { "" };
        format!("{}{}{query}", self.origin(), self.path)
    }
}

/// Exactly `localhost`, `127.0.0.0/8` and `[::1]`, as the npm package.
fn is_loopback(host: &str) -> bool {
    if host == "localhost" || host == "[::1]" {
        return true;
    }
    let parts: Vec<&str> = host.split('.').collect();
    parts.len() == 4
        && parts[0] == "127"
        && parts
            .iter()
            .all(|part| (1..=3).contains(&part.len()) && part.chars().all(|c| c.is_ascii_digit()))
}

/// The npm package's `checkUrl`: an absolute `https` URL, or `http` to a
/// loopback host, without user information.
fn check_url(given: Option<&Value>, what: &str) -> Result<WebUrl, ConfigError> {
    let Some(text) = given.and_then(Value::as_str) else {
        return invalid(format!(
            "{what} must be a string such as \"https://id.example.com/.well-known/jwks.json\", got {}",
            type_of(given)
        ));
    };
    let Ok(url) = WebUrl::parse(text) else {
        let shown: String = text
            .split(['?', '#', '@'])
            .next()
            .unwrap_or_default()
            .chars()
            .take(80)
            .collect();
        return invalid(format!(
            "{what} {} is not an absolute URL; write it in full, such as \
             \"https://id.example.com/.well-known/jwks.json\" (a host outside ASCII in its xn-- form)",
            json_string(&crate::error::sanitize(&shown))
        ));
    };
    if url.userinfo {
        return invalid(format!(
            "{what} must not contain a user name or password; the JWK Set is public"
        ));
    }
    if url.scheme == "http" && !is_loopback(&url.host) {
        return invalid(format!(
            "{what} {} uses http: anyone on the network path could replace the issuer's keys and \
             sign tokens you would accept. Use https. (http is accepted for localhost, \
             127.0.0.0/8 and [::1].)",
            url.shown()
        ));
    }
    if url.scheme != "https" && url.scheme != "http" {
        return invalid(format!("{what} must be an https URL, got {}:", url.scheme));
    }
    Ok(url)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{Upstream, WebUrl, edit_distance, preset_names};

    #[test]
    fn the_embedded_data_is_read_and_every_preset_has_a_name() {
        assert_eq!(
            preset_names(),
            [
                "clerk", "auth0", "supabase", "workos", "firebase", "cognito", "entra", "okta",
                "keycloak", "oidc"
            ]
        );
    }

    #[test]
    fn urls_are_normalised_as_the_url_standard_does_for_these_inputs() {
        let url = WebUrl::parse("HTTPS://Clerk.Example.COM:443").expect("url");
        assert_eq!(url.origin(), "https://clerk.example.com");
        assert_eq!(url.path, "/");
        let url = WebUrl::parse("http://127.0.0.1:9/j?x=1#f").expect("url");
        assert_eq!(url.href(), "http://127.0.0.1:9/j?x=1");
        for bad in [
            "https://",
            "clerk.example.com",
            "https://a b",
            "https://exämple.com",
            "https://a:99999",
        ] {
            assert!(WebUrl::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn unknown_options_get_the_closest_name_or_the_hint() {
        assert_eq!(edit_distance("frontendapi", "frontendapl"), 1);
        let error = Upstream::preset("clerk")
            .option("frontendAPI2", "x")
            .build()
            .expect_err("unknown");
        assert!(
            error.to_string().contains("did you mean frontendApi?"),
            "{error}"
        );
        let error = Upstream::preset("supabase")
            .option("allowAnonymus", true)
            .build()
            .expect_err("unknown");
        assert!(
            error.to_string().contains("Only if you really mean to"),
            "{error}"
        );
        let error = Upstream::preset("nope")
            .build()
            .expect_err("unknown preset");
        assert!(
            error.to_string().contains("the presets are clerk"),
            "{error}"
        );
        let error = Upstream::preset("oidc")
            .option("issuer", "i")
            .option("issuer", "j")
            .build()
            .expect_err("twice");
        assert!(error.to_string().contains("set twice"), "{error}");
        assert!(
            Upstream::preset("auth0")
                .option("domain", json!(1))
                .build()
                .is_err()
        );
    }
}
