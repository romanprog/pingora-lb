use std::sync::Arc;

use crate::ip_set::IpSet;
use crate::pipeline::{ConnCtx, PreTlsFilter, PreTlsVerdict};
use crate::pre_tls_filter::{PreTlsInput, PreTlsRuleSet, RuleVerdict};

/// Classifies the TCP peer IP before TLS handshake:
/// - `is_trusted_cdn`: peer is an authorized CDN edge (e.g. Cloudflare), meaning the real buyer IP
///   will only become visible at L7 (`CF-Connecting-IP`).
/// - `is_tcp_whitelisted`: peer is a directly connected whitelisted office/QA/internal IP.
#[derive(Debug, Clone)]
pub struct PreTlsIpFlagsFilter {
    cloudflare_ips: Arc<IpSet>,
    ip_whitelist: Arc<IpSet>,
}

impl PreTlsIpFlagsFilter {
    pub fn new(cloudflare_ips: Arc<IpSet>, ip_whitelist: Arc<IpSet>) -> Self {
        Self {
            cloudflare_ips,
            ip_whitelist,
        }
    }
}

impl PreTlsFilter for PreTlsIpFlagsFilter {
    #[inline]
    fn apply(&self, conn: &mut ConnCtx) -> PreTlsVerdict {
        let peer_ip = conn.peer_addr.ip();
        conn.is_trusted_cdn = self.cloudflare_ips.contains(peer_ip);
        conn.is_tcp_whitelisted = self.ip_whitelist.contains(peer_ip);
        PreTlsVerdict::Continue
    }
}

/// Drops directly connected blacklisted botnet IPs before TLS cryptography.
///
/// Skips `is_trusted_cdn` (Cloudflare edge IPs are never buyer IPs; L7 checks `CF-Connecting-IP` instead)
/// and skips `is_tcp_whitelisted`.
#[derive(Debug, Clone)]
pub struct PreTlsBlacklistFilter {
    ip_blacklist: Arc<IpSet>,
    reject_reason: Arc<str>,
}

impl PreTlsBlacklistFilter {
    pub fn new(ip_blacklist: Arc<IpSet>) -> Self {
        Self {
            ip_blacklist,
            reject_reason: Arc::from("pre_tls_ip_blacklist"),
        }
    }
}

impl PreTlsFilter for PreTlsBlacklistFilter {
    #[inline]
    fn apply(&self, conn: &mut ConnCtx) -> PreTlsVerdict {
        if conn.is_trusted_cdn || conn.is_tcp_whitelisted {
            return PreTlsVerdict::Continue;
        }

        if self.ip_blacklist.contains(conn.peer_addr.ip()) {
            return PreTlsVerdict::Reject {
                reason: Arc::clone(&self.reject_reason),
            };
        }

        PreTlsVerdict::Continue
    }
}

/// Evaluates self-contained Pre-TLS rules (`client_ip`, `sni`, `ja4`) in `Enforce` or `Shadow` mode.
#[derive(Debug, Clone)]
pub struct PreTlsRulesFilter {
    rules: Arc<PreTlsRuleSet>,
}

impl PreTlsRulesFilter {
    pub fn new(rules: Arc<PreTlsRuleSet>) -> Self {
        Self { rules }
    }
}

impl PreTlsFilter for PreTlsRulesFilter {
    #[inline]
    fn apply(&self, conn: &mut ConnCtx) -> PreTlsVerdict {
        if conn.is_tcp_whitelisted || self.rules.is_empty() {
            return PreTlsVerdict::Continue;
        }

        let input = PreTlsInput {
            client_ip: conn.peer_addr.ip(),
            sni: &conn.sni,
            ja4: conn.ja4.as_deref(),
            shop_uuid: conn.sni_shop_uuid,
        };

        match self.rules.evaluate(&input, conn.is_trusted_cdn) {
            RuleVerdict::Allow {
                matched_shadow_rule,
            } => {
                if matched_shadow_rule.is_some() {
                    conn.matched_shadow_rule = matched_shadow_rule;
                }
                PreTlsVerdict::Continue
            }
            RuleVerdict::Reject { rule_id } => PreTlsVerdict::Reject { reason: rule_id },
        }
    }
}
