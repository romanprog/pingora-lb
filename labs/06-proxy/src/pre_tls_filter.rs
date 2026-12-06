use std::net::IpAddr;
use std::sync::Arc;

use uuid::Uuid;

/// Zero-allocation connection metadata available before TLS handshake completion.
pub struct PreTlsInput<'a> {
    pub client_ip: IpAddr,
    /// Guaranteed ASCII lowercase SNI.
    pub sni: &'a str,
    pub ja4: Option<&'a str>,
    pub shop_uuid: Option<Uuid>,
}

/// Evaluation result of the pre-TLS filter chain.
#[derive(Debug, PartialEq, Eq)]
pub enum PreTlsVerdict {
    Allow {
        matched_shadow_rule: Option<Arc<str>>,
    },
    Reject {
        rule_id: Arc<str>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleMode {
    Enforce,
    Shadow,
}

#[derive(Debug, Clone)]
pub enum StrMatcher {
    Exact(Arc<str>),
    Prefix(Arc<str>),
    Contains(Arc<str>),
}

impl StrMatcher {
    /// Normalizes pattern to ASCII lowercase (mandatory for case-insensitive fields like SNI).
    pub fn into_lowercase(self) -> Self {
        fn norm(s: Arc<str>) -> Arc<str> {
            if s.bytes().any(|b| b.is_ascii_uppercase()) {
                Arc::from(s.to_ascii_lowercase())
            } else {
                s
            }
        }

        match self {
            Self::Exact(s) => Self::Exact(norm(s)),
            Self::Prefix(s) => Self::Prefix(norm(s)),
            Self::Contains(s) => Self::Contains(norm(s)),
        }
    }

    #[inline]
    pub fn matches(&self, haystack: &str) -> bool {
        match self {
            Self::Exact(val) => haystack == val.as_ref(),
            Self::Prefix(pfx) => haystack.starts_with(pfx.as_ref()),
            Self::Contains(sub) => haystack.contains(sub.as_ref()),
        }
    }
}

#[derive(Debug, Clone)]
pub enum ConditionKind {
    ClientIp(IpAddr),
    Sni(StrMatcher),
    Ja4(StrMatcher),
}

#[derive(Debug, Clone)]
pub struct Condition {
    pub negate: bool,
    pub kind: ConditionKind,
}

impl Condition {
    pub fn new(negate: bool, kind: ConditionKind) -> Self {
        let kind = match kind {
            ConditionKind::Sni(m) => ConditionKind::Sni(m.into_lowercase()),
            other => other,
        };
        Self { negate, kind }
    }

    #[inline]
    pub fn evaluate(&self, input: &PreTlsInput<'_>) -> bool {
        let raw_match = match &self.kind {
            ConditionKind::ClientIp(ip) => input.client_ip == *ip,
            ConditionKind::Sni(m) => m.matches(input.sni),
            ConditionKind::Ja4(m) => match input.ja4 {
                Some(ja4) => m.matches(ja4),
                None => false,
            },
        };

        if self.negate { !raw_match } else { raw_match }
    }
}

#[derive(Debug, Clone)]
pub struct PreTlsRule {
    pub id: Arc<str>,
    pub shop_scope: Option<Uuid>,
    pub mode: RuleMode,
    pub when: Vec<Condition>,
}

impl PreTlsRule {
    pub fn matches(&self, input: &PreTlsInput<'_>) -> bool {
        if let Some(target_shop) = self.shop_scope
            && input.shop_uuid != Some(target_shop)
        {
            return false;
        }

        !self.when.is_empty() && self.when.iter().all(|cond| cond.evaluate(input))
    }
}

#[derive(Debug, Default, Clone)]
pub struct PreTlsRuleSet {
    rules: Vec<PreTlsRule>,
}

impl PreTlsRuleSet {
    pub fn new(rules: Vec<PreTlsRule>) -> Self {
        Self { rules }
    }

    pub fn evaluate(&self, input: &PreTlsInput<'_>) -> PreTlsVerdict {
        let mut matched_shadow_rule = None;

        for rule in &self.rules {
            if rule.matches(input) {
                match rule.mode {
                    RuleMode::Enforce => {
                        return PreTlsVerdict::Reject {
                            rule_id: Arc::clone(&rule.id),
                        };
                    }
                    RuleMode::Shadow => {
                        matched_shadow_rule = Some(Arc::clone(&rule.id));
                    }
                }
            }
        }

        PreTlsVerdict::Allow {
            matched_shadow_rule,
        }
    }
}
