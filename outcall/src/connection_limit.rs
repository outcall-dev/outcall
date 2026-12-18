//! Bounded admission for the CLI's local listeners (dashboard bridge and host
//! broker), so a burst of clients cannot exhaust threads or file descriptors.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Counts active connections and refuses new ones once `limit` is reached.
#[derive(Clone)]
pub(crate) struct ConnectionLimiter {
    active: Arc<AtomicUsize>,
    limit: usize,
}

impl ConnectionLimiter {
    pub(crate) fn new(limit: usize) -> Self {
        Self {
            active: Arc::new(AtomicUsize::new(0)),
            limit,
        }
    }

    /// Reserves one slot, or returns `None` when the limit is reached.
    ///
    /// The slot is released when the returned permit is dropped. A
    /// compare-exchange loop keeps the check and the increment atomic without
    /// depending on `fetch_update`, which newer toolchains deprecate in favour
    /// of `try_update` while older supported toolchains lack the new name.
    pub(crate) fn try_acquire(&self) -> Option<ConnectionPermit> {
        let mut active = self.active.load(Ordering::Acquire);
        loop {
            if active >= self.limit {
                return None;
            }
            match self.active.compare_exchange_weak(
                active,
                active + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(ConnectionPermit {
                        active: Arc::clone(&self.active),
                    });
                }
                Err(observed) => active = observed,
            }
        }
    }
}

/// Holds one connection slot until dropped.
pub(crate) struct ConnectionPermit {
    active: Arc<AtomicUsize>,
}

impl Drop for ConnectionPermit {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;

    #[test]
    fn connection_limiter_releases_capacity() {
        let limiter = ConnectionLimiter::new(1);
        let permit = limiter.try_acquire().expect("first permit");

        assert!(limiter.try_acquire().is_none());
        drop(permit);
        assert!(limiter.try_acquire().is_some());
    }

    #[test]
    fn zero_limit_admits_nothing() {
        assert!(ConnectionLimiter::new(0).try_acquire().is_none());
    }

    #[test]
    fn concurrent_acquires_never_exceed_limit() {
        const LIMIT: usize = 4;
        const THREADS: usize = 32;
        let limiter = ConnectionLimiter::new(LIMIT);
        let barrier = Arc::new(Barrier::new(THREADS));

        let handles: Vec<_> = (0..THREADS)
            .map(|_| {
                let limiter = limiter.clone();
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    limiter.try_acquire()
                })
            })
            .collect();
        let permits: Vec<_> = handles
            .into_iter()
            .filter_map(|handle| handle.join().expect("acquire thread"))
            .collect();

        assert_eq!(permits.len(), LIMIT);
        drop(permits);
        assert_eq!(limiter.active.load(Ordering::Acquire), 0);
    }
}
