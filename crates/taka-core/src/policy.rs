//! Ordered rules that map facts to a verdict. The first match wins.

use std::collections::BTreeMap;

use globset::Glob;
use schemars::JsonSchema;
use serde::de::IntoDeserializer;
use serde::de::value::{Error as ValueError, StrDeserializer};
use serde::{Deserialize, Deserializer, Serialize};

use crate::model::{DateOrigin, Dependency, EcosystemId, Fact, Facts, fact};
use crate::version::UpdateType;

/// Which reference a rule judges.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    Current,
    #[default]
    Candidate,
}

/// Ordered from the mildest to the strictest.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Allow,
    Wait,
    Review,
    Block,
}

impl Action {
    /// As written in the configuration and the report.
    pub fn name(self) -> &'static str {
        match self {
            Action::Allow => "allow",
            Action::Wait => "wait",
            Action::Review => "review",
            Action::Block => "block",
        }
    }
}

/// Narrows the dependencies a rule applies to.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct Match {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ecosystem: Option<EcosystemId>,
    /// Glob on the dependency name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub update_type: Option<UpdateType>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub name: String,
    #[serde(default)]
    pub on: Scope,
    #[serde(default)]
    pub r#match: Match,
    /// Fact key to condition. All of them must hold.
    #[serde(default, deserialize_with = "conditions")]
    #[schemars(with = "BTreeMap<String, Scalar>")]
    pub when: BTreeMap<String, String>,
    pub action: Action,
}

/// YAML reads an unquoted `true` as a boolean.
#[derive(Deserialize, JsonSchema)]
#[serde(untagged)]
enum Scalar {
    Bool(bool),
    Text(String),
}

fn conditions<'de, D: Deserializer<'de>>(d: D) -> Result<BTreeMap<String, String>, D::Error> {
    let raw = BTreeMap::<String, Scalar>::deserialize(d)?;
    Ok(raw
        .into_iter()
        .map(|(key, value)| match value {
            Scalar::Bool(b) => (key, b.to_string()),
            Scalar::Text(text) => (key, text),
        })
        .collect())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourcedRule {
    pub rule: Rule,
    /// The preset or file the rule comes from.
    pub origin: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Verdict {
    pub action: Action,
    pub rule: String,
    pub origin: String,
}

const AGE_ORIGIN: &str = "age.origin";

enum Condition {
    Unknown,
    NotAssessed,
    NotApplicable,
    Bool(bool),
    /// Inclusive bounds in days.
    Age(u32, u32),
    Origin(DateOrigin),
    NoneFound,
    AnyFound,
    Kind(UpdateType),
}

impl Condition {
    /// The whole grammar: `None` means the key or the value is not valid.
    fn parse(key: &str, value: &str) -> Option<Condition> {
        if key != AGE_ORIGIN && !fact::ALL.contains(&key) {
            return None;
        }
        match value {
            "unknown" => return Some(Condition::Unknown),
            "not_assessed" => return Some(Condition::NotAssessed),
            "not_applicable" => return Some(Condition::NotApplicable),
            _ => {}
        }
        match key {
            fact::AGE => age_range(value),
            AGE_ORIGIN => match value {
                "registry" => Some(Condition::Origin(DateOrigin::Registry)),
                "publisher" => Some(Condition::Origin(DateOrigin::Publisher)),
                _ => None,
            },
            fact::VULNERABILITIES => match value {
                "none" => Some(Condition::NoneFound),
                "any" => Some(Condition::AnyFound),
                _ => None,
            },
            fact::UPDATE_TYPE => {
                let value: StrDeserializer<ValueError> = value.into_deserializer();
                UpdateType::deserialize(value).ok().map(Condition::Kind)
            }
            _ => value.parse().ok().map(Condition::Bool),
        }
    }

    fn holds(&self, fact: &Fact) -> bool {
        match (self, fact) {
            (Condition::Unknown, Fact::Unknown(_))
            | (Condition::NotAssessed, Fact::NotAssessed)
            | (Condition::NotApplicable, Fact::NotApplicable) => true,
            (Condition::Bool(want), Fact::Bool(got)) => want == got,
            (Condition::Age(min, max), Fact::Age { days, .. }) => (min..=max).contains(&days),
            (Condition::Origin(want), Fact::Age { origin, .. }) => want == origin,
            (Condition::NoneFound, Fact::Count(n)) => *n == 0,
            (Condition::AnyFound, Fact::Count(n)) => *n > 0,
            (Condition::Kind(want), Fact::Kind(got)) => want == got,
            _ => false,
        }
    }
}

/// `"< Nd"`, `"<= Nd"`, `"> Nd"` or `">= Nd"`.
fn age_range(value: &str) -> Option<Condition> {
    let (op, days) = value.split_once(' ')?;
    let days: u32 = days.strip_suffix('d')?.parse().ok()?;
    let (min, max) = match op {
        "<" => (0, days.checked_sub(1)?),
        "<=" => (0, days),
        ">" => (days.checked_add(1)?, u32::MAX),
        ">=" => (days, u32::MAX),
        _ => return None,
    };
    Some(Condition::Age(min, max))
}

pub fn validate(rule: &Rule) -> Result<(), String> {
    let name = &rule.name;
    for (key, value) in &rule.when {
        if Condition::parse(key, value).is_none() {
            return Err(format!("rule `{name}`: invalid condition `{key}: {value}`"));
        }
    }
    if let Some(Err(error)) = rule.r#match.name.as_deref().map(Glob::new) {
        return Err(format!("rule `{name}`: {error}"));
    }
    if rule.on == Scope::Current && rule.action == Action::Wait {
        return Err(format!(
            "rule `{name}`: `wait` is not possible on the current reference"
        ));
    }
    Ok(())
}

pub fn evaluate(rules: &[SourcedRule], scope: Scope, dep: &Dependency, facts: &Facts) -> Verdict {
    rules
        .iter()
        .find(|s| s.rule.on == scope && applies(&s.rule, dep, facts))
        .map_or_else(
            || Verdict {
                action: Action::Review,
                rule: "no-rule-matched".into(),
                origin: "taka".into(),
            },
            |s| Verdict {
                action: s.rule.action,
                rule: s.rule.name.clone(),
                origin: s.origin.clone(),
            },
        )
}

/// The age in days at which the `wait` rule behind `verdict` no longer matches.
pub fn wait_days(rules: &[SourcedRule], verdict: &Verdict) -> Option<u32> {
    let decided = rules.iter().find(|s| {
        s.rule.action == Action::Wait && s.rule.name == verdict.rule && s.origin == verdict.origin
    })?;
    match Condition::parse(fact::AGE, decided.rule.when.get(fact::AGE)?)? {
        Condition::Age(0, max) => max.checked_add(1),
        _ => None,
    }
}

fn applies(rule: &Rule, dep: &Dependency, facts: &Facts) -> bool {
    let m = &rule.r#match;
    m.ecosystem.is_none_or(|e| e == dep.ecosystem)
        && m.name.as_deref().is_none_or(|pattern| {
            Glob::new(pattern).is_ok_and(|g| g.compile_matcher().is_match(&dep.name))
        })
        && m.update_type
            .is_none_or(|kind| facts.get(fact::UPDATE_TYPE) == Some(&Fact::Kind(kind)))
        && rule.when.iter().all(|(key, value)| {
            let fact_key = if key == AGE_ORIGIN { fact::AGE } else { key };
            let fact = facts.get(fact_key).unwrap_or(&Fact::NotApplicable);
            Condition::parse(key, value).is_some_and(|c| c.holds(fact))
        })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::model::{DateOrigin, Reference};

    fn rule(name: &str, on: Scope, when: &[(&str, &str)], action: Action) -> SourcedRule {
        SourcedRule {
            rule: Rule {
                name: name.into(),
                on,
                r#match: Match::default(),
                when: when
                    .iter()
                    .map(|&(k, v)| (k.to_string(), v.to_string()))
                    .collect(),
                action,
            },
            origin: "test".into(),
        }
    }

    fn facts(list: &[(&'static str, Fact)]) -> Facts {
        list.iter().cloned().collect()
    }

    fn dep() -> Dependency {
        Dependency {
            ecosystem: EcosystemId::GithubActions,
            name: "actions/checkout".into(),
            reference: Reference {
                version: Some("v4".into()),
                pin: None,
                pin_source: None,
                unresolved: false,
            },
            location: None,
            raw: "actions/checkout@v4".into(),
            transitive: false,
            unresolved_reason: None,
            foreign: None,
            locked: None,
        }
    }

    fn matches(key: &str, value: &str, fact_key: &'static str, f: Fact) -> bool {
        let rules = [rule("r", Scope::Candidate, &[(key, value)], Action::Allow)];
        evaluate(&rules, Scope::Candidate, &dep(), &facts(&[(fact_key, f)])).rule == "r"
    }

    #[test]
    fn first_match_wins_and_exploited_fix_beats_cooldown() {
        let rules = [
            rule(
                "exploited-fix",
                Scope::Candidate,
                &[
                    ("fixes.exploited", "true"),
                    ("vulnerabilities", "none"),
                    ("malicious", "false"),
                ],
                Action::Allow,
            ),
            rule(
                "cooldown",
                Scope::Candidate,
                &[("age", "< 7d")],
                Action::Wait,
            ),
            rule("rest", Scope::Candidate, &[], Action::Allow),
        ];
        let age = Fact::Age {
            days: 2,
            origin: DateOrigin::Registry,
        };
        let young_fix = facts(&[
            (fact::AGE, age.clone()),
            (fact::FIXES_EXPLOITED, Fact::Bool(true)),
            (fact::VULNERABILITIES, Fact::Count(0)),
            (fact::MALICIOUS, Fact::Bool(false)),
        ]);
        let v = evaluate(&rules, Scope::Candidate, &dep(), &young_fix);
        assert_eq!(
            (v.action, v.rule.as_str(), v.origin.as_str()),
            (Action::Allow, "exploited-fix", "test")
        );
        let young_plain = facts(&[(fact::AGE, age), (fact::FIXES_EXPLOITED, Fact::Bool(false))]);
        assert_eq!(
            evaluate(&rules, Scope::Candidate, &dep(), &young_plain).rule,
            "cooldown"
        );
    }

    #[test]
    fn wait_ends_when_the_age_condition_does() {
        for (age, want) in [("< 7d", Some(7)), ("<= 7d", Some(8)), ("> 7d", None)] {
            let rules = [rule("w", Scope::Candidate, &[("age", age)], Action::Wait)];
            let verdict = Verdict {
                action: Action::Wait,
                rule: "w".into(),
                origin: "test".into(),
            };
            assert_eq!(wait_days(&rules, &verdict), want, "{age}");
        }
    }

    #[test]
    fn value_conditions_do_not_match_other_states() {
        let rules = [rule(
            "clean",
            Scope::Candidate,
            &[("vulnerabilities", "none")],
            Action::Allow,
        )];
        for f in [
            Fact::NotAssessed,
            Fact::Unknown("x".into()),
            Fact::NotApplicable,
        ] {
            let v = evaluate(
                &rules,
                Scope::Candidate,
                &dep(),
                &facts(&[(fact::VULNERABILITIES, f)]),
            );
            assert_eq!(
                v,
                Verdict {
                    action: Action::Review,
                    rule: "no-rule-matched".into(),
                    origin: "taka".into(),
                }
            );
        }
    }

    #[test]
    fn state_conditions_and_scope() {
        let rules = [
            rule(
                "cur",
                Scope::Current,
                &[("pinned", "false")],
                Action::Review,
            ),
            rule(
                "unk",
                Scope::Candidate,
                &[("age", "unknown")],
                Action::Review,
            ),
        ];
        let both = facts(&[
            (fact::AGE, Fact::Unknown("no date".into())),
            (fact::PINNED, Fact::Bool(false)),
        ]);
        assert_eq!(
            evaluate(&rules, Scope::Candidate, &dep(), &both).rule,
            "unk"
        );
        let pinned = facts(&[(fact::PINNED, Fact::Bool(false))]);
        assert_eq!(
            evaluate(&rules, Scope::Current, &dep(), &pinned).rule,
            "cur"
        );
        // An absent fact is not applicable.
        let none = Facts::new();
        let na = [rule(
            "na",
            Scope::Candidate,
            &[("eol", "not_applicable")],
            Action::Allow,
        )];
        assert_eq!(evaluate(&na, Scope::Candidate, &dep(), &none).rule, "na");
    }

    #[test]
    fn condition_grammar() {
        let age = |days| Fact::Age {
            days,
            origin: DateOrigin::Publisher,
        };
        for (cond, days, want) in [
            ("< 7d", 6, true),
            ("< 7d", 7, false),
            ("<= 7d", 7, true),
            ("<= 7d", 8, false),
            ("> 7d", 8, true),
            ("> 7d", 7, false),
            (">= 7d", 7, true),
            (">= 7d", 6, false),
        ] {
            assert_eq!(
                matches("age", cond, "age", age(days)),
                want,
                "{cond} {days}"
            );
        }
        assert!(matches("age.origin", "publisher", "age", age(1)));
        assert!(!matches("age.origin", "registry", "age", age(1)));
        assert!(matches(
            "vulnerabilities",
            "any",
            "vulnerabilities",
            Fact::Count(2)
        ));
        assert!(!matches(
            "vulnerabilities",
            "any",
            "vulnerabilities",
            Fact::Count(0)
        ));
        let minor = Fact::Kind(UpdateType::Minor);
        assert!(matches(
            "update_type",
            "minor",
            "update_type",
            minor.clone()
        ));
        assert!(!matches("update_type", "major", "update_type", minor));
        assert!(matches("eol", "not_assessed", "eol", Fact::NotAssessed));
    }

    #[test]
    fn match_narrows() {
        let minor = facts(&[(fact::UPDATE_TYPE, Fact::Kind(UpdateType::Minor))]);
        let hit = |m: serde_json::Value| {
            let mut r = rule("r", Scope::Candidate, &[], Action::Block);
            r.rule.r#match = serde_json::from_value(m).unwrap();
            evaluate(&[r], Scope::Candidate, &dep(), &minor).rule == "r"
        };
        assert!(hit(
            json!({"ecosystem": "github-actions", "name": "actions/*", "update_type": "minor"})
        ));
        assert!(!hit(json!({"ecosystem": "docker"})));
        assert!(!hit(json!({"name": "docker/*"})));
        assert!(!hit(json!({"update_type": "major"})));
    }

    #[test]
    fn validate_rejects() {
        let check = |on, when: &[(&str, &str)], action| validate(&rule("r", on, when, action).rule);
        for when in [
            ("agee", "unknown"),
            ("age", "soon"),
            ("age", "< 7"),
            ("age.origin", "git"),
            ("pinned", "maybe"),
            ("vulnerabilities", "true"),
            ("update_type", "huge"),
        ] {
            assert!(
                check(Scope::Candidate, &[when], Action::Allow).is_err(),
                "{when:?}"
            );
        }
        assert!(check(Scope::Current, &[], Action::Wait).is_err());
        assert_eq!(
            check(
                Scope::Candidate,
                &[
                    ("age", "< 7d"),
                    ("age.origin", "registry"),
                    ("eol", "unknown")
                ],
                Action::Wait
            ),
            Ok(())
        );
        let mut bad_glob = rule("r", Scope::Candidate, &[], Action::Block);
        bad_glob.rule.r#match.name = Some("a[".into());
        assert!(validate(&bad_glob.rule).is_err());
    }

    #[test]
    fn balanced_hard_case() {
        let root =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/config/empty");
        let rules = crate::config::load(&root, None).unwrap().rules;
        let verdict = |dep: &Dependency, facts: &Facts| {
            let v = evaluate(&rules, Scope::Candidate, dep, facts);
            (v.action, v.rule)
        };
        let age = |days| Fact::Age {
            days,
            origin: DateOrigin::Registry,
        };
        let mut young_fix = facts(&[
            (fact::AGE, age(2)),
            (fact::FIXES_EXPLOITED, Fact::Bool(true)),
            (fact::VULNERABILITIES, Fact::Count(0)),
            (fact::MALICIOUS, Fact::Bool(false)),
            (fact::UPDATE_TYPE, Fact::Kind(UpdateType::Patch)),
        ]);
        assert_eq!(
            verdict(&dep(), &young_fix),
            (Action::Allow, "exploited-fix".into())
        );
        for malicious in [Fact::Unknown("no answer".into()), Fact::NotAssessed] {
            let mut unchecked = young_fix.clone();
            unchecked.insert(fact::MALICIOUS, malicious);
            assert_eq!(
                verdict(&dep(), &unchecked),
                (Action::Review, "exploited-fix-unclean".into())
            );
        }
        // Still vulnerable, though not newly so.
        let mut vulnerable = young_fix.clone();
        vulnerable.insert(fact::VULNERABILITIES, Fact::Count(1));
        assert_eq!(
            verdict(&dep(), &vulnerable),
            (Action::Review, "exploited-fix-unclean".into())
        );
        young_fix.insert(fact::INTRODUCES_VULNERABILITY, Fact::Bool(true));
        young_fix.insert(fact::VULNERABILITIES, Fact::Count(1));
        assert_eq!(
            verdict(&dep(), &young_fix),
            (Action::Review, "exploited-fix-unclean".into())
        );
        young_fix.insert(fact::FIXES_EXPLOITED, Fact::Bool(false));
        assert_eq!(
            verdict(&dep(), &young_fix),
            (Action::Review, "introduces-vulnerability".into())
        );
        young_fix.insert(
            fact::INTRODUCES_VULNERABILITY,
            Fact::Unknown("no answer".into()),
        );
        assert_eq!(
            verdict(&dep(), &young_fix),
            (Action::Review, "introduces-vulnerability-unknown".into())
        );
        let image = Dependency {
            ecosystem: EcosystemId::Docker,
            ..dep()
        };
        let unassessed = facts(&[
            (fact::VULNERABILITIES, Fact::NotAssessed),
            (fact::MALICIOUS, Fact::NotAssessed),
            (fact::FIXES_EXPLOITED, Fact::NotAssessed),
            (fact::INTRODUCES_VULNERABILITY, Fact::NotAssessed),
            (fact::AGE, age(30)),
            (fact::UPDATE_TYPE, Fact::Kind(UpdateType::Minor)),
        ]);
        assert_eq!(
            verdict(&image, &unassessed),
            (Action::Allow, "default-candidate".into())
        );
    }

    #[test]
    fn deserialisation() {
        let r: Rule = serde_json::from_value(json!({
            "name": "unpinned-action",
            "when": {"pinned": false, "age": "< 7d"},
            "action": "review"
        }))
        .unwrap();
        assert_eq!(r.on, Scope::Candidate);
        assert_eq!(r.r#match, Match::default());
        assert_eq!(r.when["pinned"], "false");
        assert_eq!(r.action, Action::Review);
        for bad in [
            json!({"name": "r", "action": "allow", "whne": {}}),
            json!({"name": "r", "action": "allow", "match": {"nmae": "x"}}),
        ] {
            assert!(serde_json::from_value::<Rule>(bad).is_err());
        }
        assert!(Action::Allow < Action::Wait && Action::Wait < Action::Review);
        assert!(Action::Review < Action::Block);
        assert_eq!(serde_json::to_value(Action::Block).unwrap(), json!("block"));
    }
}
