// Generated from policy.lino by scripts/forward-gate.mjs.
use super::{Config, IpAddr};

pub(super) fn allowed(c: &Config, peer: IpAddr) -> bool {
    if c.deny.iter().any(|rule| rule.matches(peer)) {
        return false;
    }
    if c.allow.iter().any(|rule| rule.matches(peer)) {
        return true;
    }
    false
}
