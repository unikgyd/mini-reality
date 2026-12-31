use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const NUM_SHARDS: usize = 64;

struct IpBucket {
    active: usize,
    tokens: f64,
    last_refill: Instant,
}

/// 64-shard lock-light per-IP concurrency + token-bucket rate limiter.
pub struct IpLimiter {
    shards: Vec<Mutex<HashMap<IpAddr, IpBucket>>>,
    max_conn: usize,
    rate_per_sec: f64,
    burst: f64,
}

pub struct ConnGuard {
    limiter: Arc<IpLimiter>,
    ip: IpAddr,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        let idx = shard_index(self.ip);
        if let Ok(mut map) = self.limiter.shards[idx].lock() {
            if let Some(bucket) = map.get_mut(&self.ip) {
                bucket.active = bucket.active.saturating_sub(1);
                if bucket.active == 0 && bucket.tokens >= self.limiter.burst - 0.01 {
                    map.remove(&self.ip);
                }
            }
        }
    }
}

#[inline]
fn shard_index(ip: IpAddr) -> usize {
    let mut h: usize = 0xcbf29ce484222325u64 as usize;
    match ip {
        IpAddr::V4(v4) => {
            for b in v4.octets() {
                h ^= b as usize;
                h = h.wrapping_mul(0x100000001b3u64 as usize);
            }
        }
        IpAddr::V6(v6) => {
            for b in v6.octets() {
                h ^= b as usize;
                h = h.wrapping_mul(0x100000001b3u64 as usize);
            }
        }
    }
    h & (NUM_SHARDS - 1)
}

impl IpLimiter {
    pub fn new(max_conn_per_ip: usize, max_rate_per_ip: u32) -> Arc<Self> {
        let mut shards = Vec::with_capacity(NUM_SHARDS);
        for _ in 0..NUM_SHARDS {
            shards.push(Mutex::new(HashMap::new()));
        }
        let rate = max_rate_per_ip.max(1) as f64;
        Arc::new(Self {
            shards,
            max_conn: max_conn_per_ip.max(1),
            rate_per_sec: rate,
            burst: (rate * 2.0).max(16.0),
        })
    }

    pub fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Option<ConnGuard> {
        // Never throttle loopback so local health checks work freely
        if ip.is_loopback() {
            return Some(ConnGuard {
                limiter: Arc::clone(self),
                ip,
            });
        }

        let now = Instant::now();
        let idx = shard_index(ip);
        let mut map = self.shards[idx].lock().ok()?;
        let bucket = map.entry(ip).or_insert_with(|| IpBucket {
            active: 0,
            tokens: self.burst,
            last_refill: now,
        });

        let elapsed = now.duration_since(bucket.last_refill).as_secs_f64();
        if elapsed > 0.0 {
            bucket.tokens = (bucket.tokens + elapsed * self.rate_per_sec).min(self.burst);
            bucket.last_refill = now;
        }

        if bucket.active >= self.max_conn || bucket.tokens < 1.0 {
            return None;
        }

        bucket.active += 1;
        bucket.tokens -= 1.0;

        // Opportunistic bounded pruning when shard grows large
        if map.len() > 2048 {
            let stale = Duration::from_secs(120);
            map.retain(|_, v| v.active > 0 || now.duration_since(v.last_refill) < stale);
        }

        Some(ConnGuard {
            limiter: Arc::clone(self),
            ip,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn enforces_per_ip_concurrency() {
        let lim = IpLimiter::new(2, 100);
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
        let g1 = lim.try_acquire(ip);
        let g2 = lim.try_acquire(ip);
        let g3 = lim.try_acquire(ip);
        assert!(g1.is_some());
        assert!(g2.is_some());
        assert!(g3.is_none());
        drop(g1);
        assert!(lim.try_acquire(ip).is_some());
    }
}
