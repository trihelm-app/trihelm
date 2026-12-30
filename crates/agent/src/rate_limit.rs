//! In-memory token-bucket rate limiter for auth endpoints.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::Instant;

/// Maximum number of per-IP buckets kept for one endpoint class.
const DEFAULT_MAX_CLIENT_IPS: usize = 1024;

/// A single endpoint class gets a per-source-IP bucket plus a broader global backstop
/// so one noisy client cannot drain capacity shared by other clients.
const GLOBAL_BURST_MULTIPLIER: u32 = 32;

pub struct RateLimiter {
    capacity: f64,
    refill_per_sec: f64,
    state: Mutex<Bucket>,
}

struct Bucket {
    tokens: f64,
    last: Instant,
}

impl Bucket {
    fn new(capacity: f64, now: Instant) -> Self {
        Self {
            tokens: capacity,
            last: now,
        }
    }

    fn try_take(&mut self, capacity: f64, refill_per_sec: f64, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.tokens = (self.tokens + elapsed * refill_per_sec).min(capacity);
        self.last = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

impl RateLimiter {
    pub fn new(capacity: u32, refill_per_min: u32) -> Self {
        let capacity = capacity.max(1) as f64;
        Self {
            capacity,
            refill_per_sec: (refill_per_min.max(1) as f64) / 60.0,
            state: Mutex::new(Bucket::new(capacity, Instant::now())),
        }
    }

    /// Try to take one token. Returns false when the bucket is empty.
    pub fn try_acquire(&self) -> bool {
        self.try_acquire_at(Instant::now())
    }

    pub fn try_acquire_at(&self, now: Instant) -> bool {
        let mut b = self.state.lock().unwrap_or_else(|e| e.into_inner());
        b.try_take(self.capacity, self.refill_per_sec, now)
    }
}

/// Bounded per-IP token buckets with oldest-entry eviction when full.
struct IpRateLimiter {
    capacity: f64,
    refill_per_sec: f64,
    max_entries: usize,
    buckets: Mutex<HashMap<IpAddr, Bucket>>,
}

impl IpRateLimiter {
    fn new(capacity: u32, refill_per_min: u32, max_entries: usize) -> Self {
        let capacity = capacity.max(1) as f64;
        Self {
            capacity,
            refill_per_sec: (refill_per_min.max(1) as f64) / 60.0,
            max_entries: max_entries.max(1),
            buckets: Mutex::new(HashMap::new()),
        }
    }

    fn try_acquire_at(&self, ip: IpAddr, now: Instant) -> bool {
        let mut buckets = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        if !buckets.contains_key(&ip)
            && buckets.len() >= self.max_entries
            && let Some(oldest) = buckets.iter().min_by_key(|(_, b)| b.last).map(|(k, _)| *k)
        {
            buckets.remove(&oldest);
        }
        let bucket = buckets
            .entry(ip)
            .or_insert_with(|| Bucket::new(self.capacity, now));
        bucket.try_take(self.capacity, self.refill_per_sec, now)
    }
}

/// Endpoint classes with independent rate-limit buckets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthEndpoint {
    PasswordVerify,
    MfaVerify,
    PairComplete,
    Refresh,
    StepUp,
    PasswordChange,
    TotpReenroll,
}

struct ClassLimiter {
    per_ip: IpRateLimiter,
    global: RateLimiter,
    no_ip: RateLimiter,
}

impl ClassLimiter {
    fn new(burst: u32, per_min: u32, max_ips: usize) -> Self {
        let global_burst = burst.saturating_mul(GLOBAL_BURST_MULTIPLIER).max(burst);
        let global_rate = per_min.saturating_mul(GLOBAL_BURST_MULTIPLIER).max(per_min);
        Self {
            per_ip: IpRateLimiter::new(burst, per_min, max_ips),
            global: RateLimiter::new(global_burst, global_rate),
            no_ip: RateLimiter::new(burst, per_min),
        }
    }

    fn try_acquire_at(&self, ip: Option<IpAddr>, now: Instant) -> bool {
        match ip {
            Some(ip) => {
                // Per-IP first so a blocked client does not drain the shared backstop.
                self.per_ip.try_acquire_at(ip, now) && self.global.try_acquire_at(now)
            }
            None => self.no_ip.try_acquire_at(now),
        }
    }
}

/// Per-endpoint-class and per-source-IP auth limiters.
pub struct AuthLimiters {
    password_verify: ClassLimiter,
    mfa_verify: ClassLimiter,
    pair_complete: ClassLimiter,
    refresh: ClassLimiter,
    step_up: ClassLimiter,
    password_change: ClassLimiter,
    totp_reenroll: ClassLimiter,
}

impl AuthLimiters {
    pub fn new(burst: u32, per_min: u32) -> Self {
        Self::with_max_ips(burst, per_min, DEFAULT_MAX_CLIENT_IPS)
    }

    pub fn with_max_ips(burst: u32, per_min: u32, max_ips: usize) -> Self {
        let mk = || ClassLimiter::new(burst, per_min, max_ips);
        Self {
            password_verify: mk(),
            mfa_verify: mk(),
            pair_complete: mk(),
            refresh: mk(),
            step_up: mk(),
            password_change: mk(),
            totp_reenroll: mk(),
        }
    }

    pub fn try_acquire(&self, endpoint: AuthEndpoint, ip: Option<IpAddr>) -> bool {
        self.try_acquire_at(endpoint, ip, Instant::now())
    }

    pub fn try_acquire_at(&self, endpoint: AuthEndpoint, ip: Option<IpAddr>, now: Instant) -> bool {
        let limiter = match endpoint {
            AuthEndpoint::PasswordVerify => &self.password_verify,
            AuthEndpoint::MfaVerify => &self.mfa_verify,
            AuthEndpoint::PairComplete => &self.pair_complete,
            AuthEndpoint::Refresh => &self.refresh,
            AuthEndpoint::StepUp => &self.step_up,
            AuthEndpoint::PasswordChange => &self.password_change,
            AuthEndpoint::TotpReenroll => &self.totp_reenroll,
        };
        limiter.try_acquire_at(ip, now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn bucket_starts_full_and_empties() {
        let rl = RateLimiter::new(3, 60);
        assert!(rl.try_acquire());
        assert!(rl.try_acquire());
        assert!(rl.try_acquire());
        assert!(!rl.try_acquire());
    }

    #[test]
    fn bucket_refills_over_time() {
        let rl = RateLimiter::new(2, 60); // 1 token/sec
        let t0 = Instant::now();
        assert!(rl.try_acquire_at(t0));
        assert!(rl.try_acquire_at(t0));
        assert!(!rl.try_acquire_at(t0));
        assert!(!rl.try_acquire_at(t0 + Duration::from_millis(500)));
        assert!(rl.try_acquire_at(t0 + Duration::from_millis(1100)));
        assert!(!rl.try_acquire_at(t0 + Duration::from_millis(1100)));
    }

    #[test]
    fn endpoint_classes_and_ips_are_isolated() {
        let limiters = AuthLimiters::new(2, 1);
        let t0 = Instant::now();
        let ip_a: IpAddr = "10.0.0.1".parse().unwrap();
        let ip_b: IpAddr = "10.0.0.2".parse().unwrap();

        // Exhaust password/verify for IP A.
        assert!(limiters.try_acquire_at(AuthEndpoint::PasswordVerify, Some(ip_a), t0));
        assert!(limiters.try_acquire_at(AuthEndpoint::PasswordVerify, Some(ip_a), t0));
        assert!(!limiters.try_acquire_at(AuthEndpoint::PasswordVerify, Some(ip_a), t0));
        // Another endpoint class and another IP remain available.
        for endpoint in [
            AuthEndpoint::PasswordVerify,
            AuthEndpoint::MfaVerify,
            AuthEndpoint::PairComplete,
            AuthEndpoint::Refresh,
            AuthEndpoint::StepUp,
            AuthEndpoint::PasswordChange,
            AuthEndpoint::TotpReenroll,
        ] {
            assert!(
                limiters.try_acquire_at(endpoint, Some(ip_b), t0),
                "{endpoint:?}"
            );
        }
        assert!(limiters.try_acquire_at(AuthEndpoint::MfaVerify, Some(ip_a), t0));
        // Exhaust MfaVerify for IP A, then keep hammering its empty bucket.
        assert!(limiters.try_acquire_at(AuthEndpoint::MfaVerify, Some(ip_a), t0));
        assert!(!limiters.try_acquire_at(AuthEndpoint::MfaVerify, Some(ip_a), t0));

        // An IP that keeps hammering its empty bucket does not drain the shared
        // backstop for other IPs of the same endpoint class.
        for _ in 0..100 {
            assert!(!limiters.try_acquire_at(AuthEndpoint::MfaVerify, Some(ip_a), t0));
        }
        assert!(limiters.try_acquire_at(AuthEndpoint::MfaVerify, Some(ip_b), t0));
    }

    #[test]
    fn per_ip_buckets_are_bounded_and_evict_oldest() {
        let limiters = AuthLimiters::with_max_ips(1, 1, 2);
        let t0 = Instant::now();
        let ip1: IpAddr = "10.0.0.1".parse().unwrap();
        let ip2: IpAddr = "10.0.0.2".parse().unwrap();
        let ip3: IpAddr = "10.0.0.3".parse().unwrap();
        let ep = AuthEndpoint::PasswordVerify;

        assert!(limiters.try_acquire_at(ep, Some(ip1), t0));
        assert!(!limiters.try_acquire_at(ep, Some(ip1), t0));
        assert!(limiters.try_acquire_at(ep, Some(ip2), t0 + Duration::from_millis(1)));
        // Adding ip3 evicts the least-recently-used bucket (ip1).
        assert!(limiters.try_acquire_at(ep, Some(ip3), t0 + Duration::from_millis(2)));
        assert!(limiters.try_acquire_at(ep, Some(ip1), t0 + Duration::from_millis(3)));
        // ip3 is still tracked (its bucket is empty), so it stays limited.
        assert!(!limiters.try_acquire_at(ep, Some(ip3), t0 + Duration::from_millis(4)));
    }
}
