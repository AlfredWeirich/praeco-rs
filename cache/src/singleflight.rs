//! Cancellation-safe async request coalescing ([`Singleflight`]).
//!
//! Prevents thundering herds / cache stampedes by ensuring that concurrent
//! callers requesting the same key share a single decoupled Tokio worker task:
//!
//! - **Partial cancellation safety:** Dropping one caller's future (for example,
//!   an HTTP client timing out) does **not** cancel the in-flight operation for
//!   other callers still awaiting the same key.
//! - **Total cancellation propagation:** Once the **last** waiting caller drops,
//!   the worker task's [`CancellationToken`] is cancelled immediately and the
//!   key is evicted cleanly from the registry.
//! - **Panic isolation:** If the worker future panics, all waiting callers
//!   receive `Err(FlightAborted)` and the key is removed via an `Arc::ptr_eq`-guarded
//!   RAII cleanup guard so subsequent retries start a fresh flight cleanly.

use std::fmt;
use std::future::Future;
use std::hash::Hash;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use dashmap::DashMap;
use thiserror::Error;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

/// Error returned when an in-flight [`Singleflight`] operation was aborted
/// unexpectedly (for example, due to a panic in the worker task).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("in-flight operation panicked or was unexpectedly dropped")]
pub struct FlightAborted;

/// Internal shared state of a single in-flight [`Singleflight`] execution.
struct Flight<T> {
    rx: watch::Receiver<Option<Result<T, FlightAborted>>>,
    waiters: AtomicUsize,
    cancel_token: CancellationToken,
}

impl<T> Flight<T> {
    /// Atomically attaches a new waiter unless the flight is already cancelled or drained.
    #[inline]
    fn try_acquire_waiter(&self) -> bool {
        if self.cancel_token.is_cancelled() {
            return false;
        }
        let mut w = self.waiters.load(Ordering::Acquire);
        while w > 0 {
            match self.waiters.compare_exchange_weak(
                w,
                w + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(next) => w = next,
            }
        }
        false
    }
}

/// Outcome of [`Singleflight::work_with_input`], distinguishing the leader that
/// executed the work from coalesced followers (which receive their unused `input` back).
///
/// This is particularly useful in reverse-proxy caches where an upstream response
/// may turn out to be non-shareable (e.g., `Cache-Control: no-store` or `Set-Cookie`),
/// allowing followers to replay their own unconsumed request cleanly without cloning it
/// up front.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoalescedResult<T, I> {
    /// This caller initiated and ran the singleflight worker.
    Leader(T),
    /// This caller joined an existing flight and receives the shared result
    /// together with its unconsumed input `I`.
    Follower(T, I),
}

impl<T, I> CoalescedResult<T, I> {
    /// Returns a reference to the produced value regardless of leader/follower role.
    #[must_use]
    pub const fn value(&self) -> &T {
        match self {
            Self::Leader(v) | Self::Follower(v, _) => v,
        }
    }

    /// Consumes the outcome and returns the produced value, dropping any follower input.
    #[must_use]
    pub fn into_value(self) -> T {
        match self {
            Self::Leader(v) | Self::Follower(v, _) => v,
        }
    }

    /// Returns `true` if this caller was the leader that executed the work.
    #[must_use]
    pub const fn is_leader(&self) -> bool {
        matches!(self, Self::Leader(_))
    }

    /// Returns `true` if this caller joined an existing in-flight execution.
    #[must_use]
    pub const fn is_shared(&self) -> bool {
        matches!(self, Self::Follower(_, _))
    }
}

/// Coordinates concurrent async computations for identical keys `K` so the
/// underlying operation executes only once across concurrent callers.
///
/// Cheaply cloneable (`Arc`-backed), shard-locked via [`DashMap`], and thread-safe.
pub struct Singleflight<K, T> {
    flights: Arc<DashMap<K, Arc<Flight<T>>>>,
}

impl<K, T> fmt::Debug for Singleflight<K, T>
where
    K: Eq + Hash,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Singleflight")
            .field("in_flight", &self.flights.len())
            .finish()
    }
}

impl<K, T> Clone for Singleflight<K, T> {
    fn clone(&self) -> Self {
        Self {
            flights: Arc::clone(&self.flights),
        }
    }
}

impl<K, T> Default for Singleflight<K, T>
where
    K: Eq + Hash + Clone + Send + Sync + 'static,
    T: Clone + Send + Sync + 'static,
{
    fn default() -> Self {
        Self::new()
    }
}

impl<K, T> Singleflight<K, T>
where
    K: Eq + Hash + Clone + Send + Sync + 'static,
    T: Clone + Send + Sync + 'static,
{
    /// Creates a new, empty [`Singleflight`] registry.
    #[must_use]
    pub fn new() -> Self {
        Self {
            flights: Arc::new(DashMap::new()),
        }
    }

    /// Returns the number of keys currently in flight.
    #[must_use]
    pub fn in_flight_count(&self) -> usize {
        self.flights.len()
    }

    /// Returns `true` if there are no active in-flight operations.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.flights.is_empty()
    }

    /// Executes `make_fut()` once for `key` across concurrent callers and returns
    /// `(value, shared)` where `shared` is `false` for the leader caller that
    /// initiated the work and `true` for coalesced follower callers.
    ///
    /// # Cancellation Safety
    ///
    /// - Dropping one caller's future does not cancel the work while other callers
    ///   remain attached.
    /// - Dropping **all** callers triggers cancellation of the decoupled worker task
    ///   and cleans up the key.
    ///
    /// # Errors
    ///
    /// Returns [`FlightAborted`] if the leader worker task panics or drops without
    /// producing a value.
    pub async fn work<F, Fut>(&self, key: K, make_fut: F) -> Result<(T, bool), FlightAborted>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = T> + Send + 'static,
    {
        match self.work_with_input(key, (), |()| make_fut()).await? {
            CoalescedResult::Leader(val) => Ok((val, false)),
            CoalescedResult::Follower(val, ()) => Ok((val, true)),
        }
    }

    /// Coalesces concurrent work while preserving `input` for followers that may
    /// need it as a fallback if the leader outcome cannot be shared.
    ///
    /// Only the leader invokes `make_fut(input)`; followers never call `make_fut`
    /// and receive [`CoalescedResult::Follower(val, input)`] once the leader finishes.
    ///
    /// # Errors
    ///
    /// Returns [`FlightAborted`] if the leader worker task panics or drops without
    /// producing a value.
    pub async fn work_with_input<I, F, Fut>(
        &self,
        key: K,
        input: I,
        make_fut: F,
    ) -> Result<CoalescedResult<T, I>, FlightAborted>
    where
        F: FnOnce(I) -> Fut,
        Fut: Future<Output = T> + Send + 'static,
    {
        // 1. Look up an active, non-cancelled flight or register a new leader flight.
        //    DashMap shard guards are scoped strictly inside this block and dropped before `.await`.
        let (flight, leader_handle) = if let Some(existing) = self.flights.get(&key)
            && existing.try_acquire_waiter()
        {
            (Arc::clone(&*existing), None)
        } else {
            match self.flights.entry(key.clone()) {
                dashmap::mapref::entry::Entry::Occupied(mut occ) => {
                    if occ.get().try_acquire_waiter() {
                        (Arc::clone(occ.get()), None)
                    } else {
                        let (tx, rx) = watch::channel(None);
                        let cancel_token = CancellationToken::new();

                        let flight = Arc::new(Flight {
                            rx,
                            waiters: AtomicUsize::new(1),
                            cancel_token: cancel_token.clone(),
                        });

                        occ.insert(Arc::clone(&flight));
                        (flight, Some((tx, cancel_token)))
                    }
                }
                dashmap::mapref::entry::Entry::Vacant(vac) => {
                    let (tx, rx) = watch::channel(None);
                    let cancel_token = CancellationToken::new();

                    let flight = Arc::new(Flight {
                        rx,
                        waiters: AtomicUsize::new(1),
                        cancel_token: cancel_token.clone(),
                    });

                    vac.insert(Arc::clone(&flight));
                    (flight, Some((tx, cancel_token)))
                }
            }
        };

        let is_leader = leader_handle.is_some();
        let follower_input = if let Some((tx, cancel_token)) = leader_handle {
            let flights_ref = Arc::clone(&self.flights);
            let flight_ref = Arc::clone(&flight);
            let key_clone = key;
            let fut = make_fut(input);

            tokio::spawn(async move {
                let _cleanup = MapCleanupGuard {
                    flights: flights_ref,
                    key: key_clone,
                    flight: flight_ref,
                };

                let outcome = tokio::select! {
                    biased;
                    _ = cancel_token.cancelled() => Err(FlightAborted),
                    res = fut => Ok(res),
                };

                let _ = tx.send(Some(outcome));
            });
            None
        } else {
            Some(input)
        };

        // 2. Register this caller as an active waiter.
        let mut waiter_guard = WaiterGuard {
            flight: Arc::clone(&flight),
            completed: false,
        };

        // 3. Await the result from the watch channel without losing wakeups.
        let mut rx = flight.rx.clone();
        loop {
            if let Some(result) = rx.borrow_and_update().clone() {
                waiter_guard.completed = true;
                return match result {
                    Ok(val) => {
                        if is_leader {
                            Ok(CoalescedResult::Leader(val))
                        } else if let Some(inp) = follower_input {
                            Ok(CoalescedResult::Follower(val, inp))
                        } else {
                            Err(FlightAborted)
                        }
                    }
                    Err(e) => Err(e),
                };
            }

            if rx.changed().await.is_err() {
                waiter_guard.completed = true;
                return Err(FlightAborted);
            }
        }
    }
}

/// RAII guard decrementing the waiter count on cancellation and cancelling the
/// worker task if the last waiter is dropped before completion.
struct WaiterGuard<T> {
    flight: Arc<Flight<T>>,
    completed: bool,
}

impl<T> Drop for WaiterGuard<T> {
    fn drop(&mut self) {
        if self.completed {
            return;
        }
        if self.flight.waiters.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.flight.cancel_token.cancel();
        }
    }
}

/// RAII guard ensuring the flight key is removed from the registry even if the
/// worker future panics, checking `Arc::ptr_eq` so an older cancelled flight
/// never evicts a newer replacement flight for the same key.
struct MapCleanupGuard<K: Eq + Hash, T> {
    flights: Arc<DashMap<K, Arc<Flight<T>>>>,
    key: K,
    flight: Arc<Flight<T>>,
}

impl<K: Eq + Hash, T> Drop for MapCleanupGuard<K, T> {
    fn drop(&mut self) {
        let _ = self
            .flights
            .remove_if(&self.key, |_, current| Arc::ptr_eq(current, &self.flight));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU32;
    use std::time::Duration;
    use tokio::sync::{Barrier, Notify};

    #[tokio::test]
    async fn test_coalesces_concurrent_callers_into_single_execution() {
        let sf: Singleflight<&'static str, u32> = Singleflight::new();
        let runs = Arc::new(AtomicU32::new(0));
        let release = Arc::new(Notify::new());

        let mut handles = Vec::new();
        for _ in 0..8 {
            let sf = sf.clone();
            let runs = Arc::clone(&runs);
            let release = Arc::clone(&release);
            handles.push(tokio::spawn(async move {
                sf.work("hot-key", || {
                    let runs = Arc::clone(&runs);
                    let release = Arc::clone(&release);
                    async move {
                        runs.fetch_add(1, Ordering::SeqCst);
                        release.notified().await;
                        42
                    }
                })
                .await
            }));
        }

        tokio::time::sleep(Duration::from_millis(25)).await;
        assert_eq!(sf.in_flight_count(), 1);
        release.notify_one();

        let mut leaders = 0;
        let mut followers = 0;
        for h in handles {
            let (val, shared) = h.await.expect("task joined").expect("flight ok");
            assert_eq!(val, 42);
            if shared {
                followers += 1;
            } else {
                leaders += 1;
            }
        }

        assert_eq!(runs.load(Ordering::SeqCst), 1);
        assert_eq!(leaders, 1);
        assert_eq!(followers, 7);
        assert!(sf.is_empty());
    }

    #[tokio::test]
    async fn test_leader_cancellation_does_not_abort_remaining_follower() {
        let sf: Singleflight<String, String> = Singleflight::new();
        let started = Arc::new(Notify::new());
        let finish = Arc::new(Notify::new());

        let sf_leader = sf.clone();
        let started_w = Arc::clone(&started);
        let finish_w = Arc::clone(&finish);
        let leader = tokio::spawn(async move {
            sf_leader
                .work("k".to_string(), || async move {
                    started_w.notify_one();
                    finish_w.notified().await;
                    "ok".to_string()
                })
                .await
        });

        started.notified().await;

        let sf_follower = sf.clone();
        let follower = tokio::spawn(async move {
            sf_follower
                .work("k".to_string(), || async move { "should-not-run".to_string() })
                .await
        });

        tokio::time::sleep(Duration::from_millis(15)).await;
        // Abort leader while follower is still waiting.
        leader.abort();
        let _ = leader.await;

        finish.notify_one();
        let (val, shared) = follower.await.expect("follower joined").expect("follower ok");
        assert_eq!(val, "ok");
        assert!(shared);
        assert!(sf.is_empty());
    }

    #[tokio::test]
    async fn test_dropping_all_waiters_cancels_worker_and_cleans_map() {
        struct DropFlag(Arc<AtomicU32>);
        impl Drop for DropFlag {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }

        let sf: Singleflight<&'static str, u32> = Singleflight::new();
        let dropped = Arc::new(AtomicU32::new(0));
        let started = Arc::new(Notify::new());

        let sf_clone = sf.clone();
        let dropped_w = Arc::clone(&dropped);
        let started_w = Arc::clone(&started);
        let handle = tokio::spawn(async move {
            sf_clone
                .work("cancel-me", || async move {
                    let _guard = DropFlag(dropped_w);
                    started_w.notify_one();
                    std::future::pending::<u32>().await
                })
                .await
        });

        started.notified().await;
        handle.abort();
        let _ = handle.await;

        // Wait briefly for the spawned worker to observe CancellationToken and drop.
        for _ in 0..40 {
            if dropped.load(Ordering::SeqCst) == 1 && sf.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(dropped.load(Ordering::SeqCst), 1);
        assert!(sf.is_empty());
    }

    #[tokio::test]
    async fn test_worker_panic_returns_flight_aborted_and_allows_retry() {
        let sf: Singleflight<&'static str, u32> = Singleflight::new();
        let res = sf
            .work("boom", || async move {
                panic!("simulated backend panic");
            })
            .await;
        assert_eq!(res, Err(FlightAborted));
        assert!(sf.is_empty());

        let retry = sf.work("boom", || async move { 99 }).await;
        assert_eq!(retry, Ok((99, false)));
    }

    #[tokio::test]
    async fn test_work_with_input_returns_unused_input_to_followers() {
        let sf: Singleflight<&'static str, String> = Singleflight::new();
        let barrier = Arc::new(Barrier::new(2));
        let release = Arc::new(Notify::new());

        let sf1 = sf.clone();
        let b1 = Arc::clone(&barrier);
        let r1 = Arc::clone(&release);
        let h1 = tokio::spawn(async move {
            sf1.work_with_input("item", "leader-req".to_string(), |req| async move {
                b1.wait().await;
                r1.notified().await;
                format!("resp:{req}")
            })
            .await
        });

        barrier.wait().await;

        let sf2 = sf.clone();
        let h2 = tokio::spawn(async move {
            sf2.work_with_input("item", "follower-req".to_string(), |req| async move {
                format!("unexpected:{req}")
            })
            .await
        });

        tokio::time::sleep(Duration::from_millis(15)).await;
        release.notify_one();

        let o1 = h1.await.expect("h1").expect("o1");
        let o2 = h2.await.expect("h2").expect("o2");

        assert!(o1.is_leader());
        assert_eq!(o1.value(), "resp:leader-req");
        assert!(o2.is_shared());
        assert_eq!(
            o2,
            CoalescedResult::Follower("resp:leader-req".to_string(), "follower-req".to_string())
        );
    }
}

