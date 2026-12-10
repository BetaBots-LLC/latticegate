//! What a profile says about an algorithm found by `scan`, in words that
//! make no compliance claim: "allowed", "deprecated, accepted until ...",
//! "denied", or "unknown" when the algorithm is not in the policy registry.

use latticegate_policy::{CivilDate, Decision, Profile, Role};
use serde_json::{Value, json};

/// A profile's decision on one use of an algorithm.
#[derive(Clone, Debug)]
pub(crate) struct Judgement {
    /// `allowed`, `deprecated`, `denied` or `unknown`.
    pub(crate) label: &'static str,
    /// Why, for everything but a plain "allowed".
    pub(crate) reason: Option<String>,
    /// The last day a deprecated algorithm is accepted.
    pub(crate) until: Option<CivilDate>,
    /// The profile's dates for the algorithm and role, whatever the date of
    /// the scan: (deprecated after, disallowed after).
    pub(crate) schedule: Option<(CivilDate, CivilDate)>,
    /// The ids of the profile's sources behind the decision.
    pub(crate) basis: Vec<String>,
}

impl Judgement {
    /// For an algorithm the registry does not know: no profile allows what
    /// it does not list, but this is not the profile's own decision.
    pub(crate) fn unknown(reason: &str) -> Self {
        Self {
            label: "unknown",
            reason: Some(reason.to_owned()),
            until: None,
            schedule: None,
            basis: Vec::new(),
        }
    }

    /// One line for people: `denied (quantum-vulnerable ...)`, `allowed;
    /// deprecated after 2030-12-31, disallowed after 2035-12-31`.
    pub(crate) fn describe(&self) -> String {
        let mut text = match (self.label, self.until) {
            ("deprecated", Some(until)) => format!("deprecated, accepted until {until}"),
            (label, _) => label.to_owned(),
        };
        if self.label == "allowed" {
            if let Some((deprecated, disallowed)) = self.schedule {
                text.push_str(&format!(
                    "; deprecated after {deprecated}, disallowed after {disallowed}"
                ));
            }
        } else if let Some(reason) = &self.reason {
            text.push_str(&format!(" ({reason})"));
        }
        text
    }

    pub(crate) fn to_json(&self) -> Value {
        json!({
            "decision": self.label,
            "reason": self.reason,
            "until": self.until.map(|d| d.to_string()),
            "deprecated_after": self.schedule.map(|(d, _)| d.to_string()),
            "disallowed_after": self.schedule.map(|(_, d)| d.to_string()),
            "basis": self.basis,
        })
    }
}

/// Judges the registry algorithm `name` for `role` on `date`.
pub(crate) fn judge(profile: &Profile, name: &str, role: Role, date: CivilDate) -> Judgement {
    let Ok(algorithm) = latticegate_policy::lookup(name) else {
        return Judgement::unknown(
            "not in latticegate's algorithm registry; no built-in profile allows an algorithm it \
             does not list",
        );
    };
    let decision = profile.decide_algorithm(algorithm, role, date);
    let schedule = profile
        .schedule(algorithm, role)
        .and_then(|s| Some((s.deprecated_after?, s.disallowed_after?)));
    let until = match &decision {
        Decision::AllowedDeprecated { until, .. } => Some(*until),
        _ => None,
    };
    Judgement {
        label: decision.label(),
        reason: decision.reason().map(|r| r.to_string()),
        until,
        schedule,
        basis: decision.basis().iter().map(|b| b.id.clone()).collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn judgements_follow_the_profile() {
        let date = CivilDate::parse("2026-12-09").unwrap();
        let pq_web = latticegate_policy::builtin("pq-web").unwrap();
        let denied = judge(&pq_web, "RS256", Role::Verify, date);
        assert_eq!(denied.label, "denied");
        assert!(denied.describe().starts_with("denied ("));
        let compat = latticegate_policy::builtin("compat").unwrap();
        let allowed = judge(&compat, "RS256", Role::Verify, date);
        assert_eq!(
            allowed.describe(),
            "allowed; deprecated after 2030-12-31, disallowed after 2035-12-31"
        );
        let later = judge(
            &compat,
            "RS256",
            Role::Verify,
            CivilDate::parse("2031-06-01").unwrap(),
        );
        assert!(
            later
                .describe()
                .starts_with("deprecated, accepted until 2035-12-31")
        );
        assert_eq!(
            judge(&compat, "ES256K", Role::Verify, date).label,
            "unknown"
        );
    }
}
