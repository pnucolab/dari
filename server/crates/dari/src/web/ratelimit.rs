//! In-memory rate limits (governor keyed limiters).

use std::collections::HashMap;
use std::net::IpAddr;
use std::num::NonZeroU32;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use governor::{DefaultKeyedRateLimiter, Quota, RateLimiter};

use crate::error::ApiError;

type Keyed<K> = DefaultKeyedRateLimiter<K>;

fn nz(n: u32) -> NonZeroU32 {
    NonZeroU32::new(n).unwrap_or(NonZeroU32::MIN)
}

fn per(period: Duration, burst: u32) -> Quota {
    Quota::with_period(period / burst.max(1))
        .unwrap_or_else(|| Quota::per_second(NonZeroU32::MIN))
        .allow_burst(nz(burst))
}

pub struct Limits {
    pub login_ip: Keyed<IpAddr>,
    pub login_user: Keyed<String>,
    pub forgot_ip: Keyed<IpAddr>,
    pub forgot_account: Keyed<String>,
    pub register_ip: Keyed<IpAddr>,
    /// identity plugin lookups (they carry an institution password)
    pub lookup_ip: Keyed<IpAddr>,
    pub lookup_id: Keyed<String>,
    pub token_ip: Keyed<IpAddr>,
    pub mfa_user: Keyed<i64>,
    /// admin listener: login / TOTP enrollment attempts per client IP
    pub admin_login_ip: Keyed<IpAddr>,
    /// nfssudo password checks per node (per user: `login_user`)
    pub nfssudo_auth_server: Keyed<i64>,
    /// nfssudo operations per portal user
    pub nfssudo_ops_user: Keyed<i64>,
    /// `/api/password`: 30 s lockout after a failed old-password check.
    password_fail: Mutex<HashMap<i64, Instant>>,
}

const MINUTE: Duration = Duration::from_secs(60);
const HOUR: Duration = Duration::from_secs(3600);

impl Limits {
    pub fn new() -> Self {
        Limits {
            login_ip: RateLimiter::keyed(per(MINUTE, 10)),
            login_user: RateLimiter::keyed(per(MINUTE, 5)),
            forgot_ip: RateLimiter::keyed(per(HOUR, 3)),
            forgot_account: RateLimiter::keyed(per(Duration::from_secs(600), 1)),
            register_ip: RateLimiter::keyed(per(HOUR, 5)),
            lookup_ip: RateLimiter::keyed(per(Duration::from_secs(600), 10)),
            lookup_id: RateLimiter::keyed(per(Duration::from_secs(600), 5)),
            token_ip: RateLimiter::keyed(per(MINUTE, 10)),
            mfa_user: RateLimiter::keyed(per(MINUTE, 5)),
            admin_login_ip: RateLimiter::keyed(per(MINUTE, 10)),
            nfssudo_auth_server: RateLimiter::keyed(per(MINUTE, 30)),
            nfssudo_ops_user: RateLimiter::keyed(per(MINUTE, 30)),
            password_fail: Mutex::new(HashMap::new()),
        }
    }

    pub fn check<K: std::hash::Hash + Eq + Clone>(limiter: &Keyed<K>, key: &K) -> Result<(), ApiError> {
        limiter.check_key(key).map_err(|_| ApiError::rate_limited())
    }

    /// Seconds remaining in the password-change lockout, if any.
    pub fn password_locked(&self, user_id: i64) -> Option<u64> {
        let map = self.password_fail.lock().ok()?;
        let at = map.get(&user_id)?;
        let elapsed = at.elapsed();
        (elapsed < Duration::from_secs(30)).then(|| 30 - elapsed.as_secs())
    }

    pub fn password_failed(&self, user_id: i64) {
        if let Ok(mut m) = self.password_fail.lock() {
            m.insert(user_id, Instant::now());
        }
    }

    pub fn password_ok(&self, user_id: i64) {
        if let Ok(mut m) = self.password_fail.lock() {
            m.remove(&user_id);
        }
    }

    /// Periodic memory cleanup.
    pub fn gc(&self) {
        self.login_ip.retain_recent();
        self.login_user.retain_recent();
        self.forgot_ip.retain_recent();
        self.forgot_account.retain_recent();
        self.register_ip.retain_recent();
        self.lookup_ip.retain_recent();
        self.lookup_id.retain_recent();
        self.token_ip.retain_recent();
        self.mfa_user.retain_recent();
        self.admin_login_ip.retain_recent();
        self.nfssudo_auth_server.retain_recent();
        self.nfssudo_ops_user.retain_recent();
        self.login_ip.shrink_to_fit();
        self.login_user.shrink_to_fit();
        if let Ok(mut m) = self.password_fail.lock() {
            m.retain(|_, t| t.elapsed() < Duration::from_secs(30));
        }
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_limits() {
        let l = Limits::new();
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        for _ in 0..10 {
            assert!(Limits::check(&l.login_ip, &ip).is_ok());
        }
        assert!(Limits::check(&l.login_ip, &ip).is_err());
        let other: IpAddr = "1.2.3.5".parse().unwrap();
        assert!(Limits::check(&l.login_ip, &other).is_ok());
        assert!(Limits::check(&l.forgot_account, &"alice".to_string()).is_ok());
        assert!(Limits::check(&l.forgot_account, &"alice".to_string()).is_err());
        l.password_failed(1);
        assert!(l.password_locked(1).is_some());
        l.password_ok(1);
        assert!(l.password_locked(1).is_none());
    }
}
