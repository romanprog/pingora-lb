use std::net::IpAddr;
use std::sync::Arc;

use uuid::Uuid;

use crate::ip_set::IpSet;

/// Zero-allocation connection metadata available before TLS handshake completion.
pub struct PreTlsInput<'a> {
    pub client_ip: IpAddr,
    /// Guaranteed ASCII lowercase SNI.
    pub sni: &'a str,
    pub ja4: Option<&'a str>,
    pub shop_uuid: Option<Uuid>,
}

/// Evaluation result of `PreTlsRuleSet`.
#[derive(Debug, PartialEq, Eq)]
pub enum RuleVerdict {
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

#[derive(Debug, Clone, PartialEq, Eq)]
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConditionKind {
    ClientIp(IpSet),
    Sni(StrMatcher),
    Ja4(StrMatcher),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Condition {
    negate: bool,
    kind: ConditionKind,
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
            ConditionKind::ClientIp(ips) => ips.contains(input.client_ip),
            ConditionKind::Sni(m) => m.matches(input.sni),
            ConditionKind::Ja4(m) => match input.ja4 {
                Some(ja4) => m.matches(ja4),
                None => false,
            },
        };

        if self.negate { !raw_match } else { raw_match }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreTlsRule {
    pub id: Arc<str>,
    pub shop_scope: Option<Uuid>,
    pub mode: RuleMode,
    pub skip_trusted_cdn: bool,
    pub when: Vec<Condition>,
}

impl PreTlsRule {
    pub fn matches(&self, input: &PreTlsInput<'_>, is_trusted_cdn: bool) -> bool {
        if self.skip_trusted_cdn && is_trusted_cdn {
            return false;
        }
        if let Some(target_shop) = self.shop_scope
            && input.shop_uuid != Some(target_shop)
        {
            return false;
        }

        !self.when.is_empty() && self.when.iter().all(|cond| cond.evaluate(input))
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PreTlsRuleSet {
    rules: Box<[PreTlsRule]>,
}

impl PreTlsRuleSet {
    pub fn new(rules: Vec<PreTlsRule>) -> Self {
        Self {
            rules: rules.into_boxed_slice(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn evaluate(&self, input: &PreTlsInput<'_>, is_trusted_cdn: bool) -> RuleVerdict {
        let mut matched_shadow_rule = None;

        for rule in &self.rules {
            if rule.matches(input, is_trusted_cdn) {
                match rule.mode {
                    RuleMode::Enforce => {
                        return RuleVerdict::Reject {
                            rule_id: Arc::clone(&rule.id),
                        };
                    }
                    RuleMode::Shadow => {
                        matched_shadow_rule = Some(Arc::clone(&rule.id));
                    }
                }
            }
        }

        RuleVerdict::Allow {
            matched_shadow_rule,
        }
    }
}
