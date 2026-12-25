//! O(1) lock-free cache invalidation fences ([`GenerationFences`]).
//!
//! Instead of scanning a cache or registering expensive predicate closures on
//! every read during invalidation, embed a [`GenerationToken`]
//! (`(global_generation, namespace_generation)`) directly in your cache key.
//! Bumping an atomic counter immediately obsoletes every existing key for that
//! namespace (or globally) in O(1) time.
//!
//! To defend against cardinality-explosion DoS from untrusted or high-cardinality
//! namespace names, the per-namespace map is capped at `max_tracked_namespaces`
//! (default [`DEFAULT_MAX_TRACKED_NAMESPACES`] = `4096`). Unknown namespaces
//! beyond the cap automatically fall back to bumping `global_generation`.

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use dashmap::DashMap;

/// Default cap on distinct namespaces tracked in [`GenerationFences`].
///
/// Unknown namespaces beyond this limit advance `global_generation` instead of
/// growing the underlying [`DashMap`] unboundedly.
pub const DEFAULT_MAX_TRACKED_NAMESPACES: usize = 4096;

/// Generation fence pair `(global_generation, namespace_generation)` embedded
/// into cache keys for O(1) lock-free invalidation.
pub type GenerationToken = (u64, u64);

/// Lock-free, bounded-memory invalidation fence tracker for namespaced caches.
///
/// Cheaply cloneable (`Arc`-backed): clones share the same underlying atomic
/// counters so invalidations triggered from admin endpoints, mutation handlers,
/// or L2 Pub/Sub listeners are immediately visible to every cache reader.
#[derive(Clone)]
pub struct GenerationFences {
    global_generation: Arc<AtomicU64>,
    namespace_generations: Arc<DashMap<String, AtomicU64>>,
    max_tracked_namespaces: usize,
}

impl fmt::Debug for GenerationFences {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GenerationFences")
            .field(
                "global_generation",
                &self.global_generation.load(Ordering::Acquire),
            )
            .field("tracked_namespaces", &self.namespace_generations.len())
            .field("max_tracked_namespaces", &self.max_tracked_namespaces)
            .finish()
    }
}

impl Default for GenerationFences {
    fn default() -> Self {
        Self::new()
    }
}

impl GenerationFences {
    /// Creates a new [`GenerationFences`] tracker with
    /// [`DEFAULT_MAX_TRACKED_NAMESPACES`] (`4096`).
    #[must_use]
    pub fn new() -> Self {
        Self::with_max_tracked_namespaces(DEFAULT_MAX_TRACKED_NAMESPACES)
    }

    /// Creates a new [`GenerationFences`] tracker with an explicit maximum
    /// number of individually tracked namespaces.
    #[must_use]
    pub fn with_max_tracked_namespaces(max_tracked_namespaces: usize) -> Self {
        Self {
            global_generation: Arc::new(AtomicU64::new(0)),
            namespace_generations: Arc::new(DashMap::new()),
            max_tracked_namespaces,
        }
    }

    /// Returns the current `(global_generation, namespace_generation)` fence
    /// token for `namespace`.
    #[inline]
    #[must_use]
    pub fn current(&self, namespace: &str) -> GenerationToken {
        let global_gen = self.global_generation.load(Ordering::Acquire);
        let ns_gen = self
            .namespace_generations
            .get(namespace)
            .map_or(0, |entry| entry.load(Ordering::Acquire));
        (global_gen, ns_gen)
    }

    /// Advances the global generation counter in O(1), invalidating every
    /// namespace simultaneously, and returns the previous global generation.
    #[inline]
    pub fn invalidate_all(&self) -> u64 {
        self.global_generation.fetch_add(1, Ordering::AcqRel)
    }

    /// Advances `namespace`'s generation counter in O(1).
    ///
    /// If `namespace` is not yet tracked and the map has reached
    /// [`Self::max_tracked_namespaces`], advances `global_generation` instead
    /// so memory usage stays strictly bounded.
    #[inline]
    pub fn invalidate_namespace(&self, namespace: &str) {
        if let Some(counter) = self.namespace_generations.get(namespace) {
            counter.fetch_add(1, Ordering::AcqRel);
            return;
        }
        if self.namespace_generations.len() < self.max_tracked_namespaces {
            self.namespace_generations
                .entry(namespace.to_owned())
                .or_insert_with(|| AtomicU64::new(0))
                .fetch_add(1, Ordering::AcqRel);
        } else {
            self.global_generation.fetch_add(1, Ordering::AcqRel);
        }
    }

    /// Returns the number of distinct namespaces currently tracked in the map.
    #[must_use]
    pub fn tracked_namespaces(&self) -> usize {
        self.namespace_generations.len()
    }

    /// Returns the configured cardinality cap on tracked namespaces.
    #[must_use]
    pub const fn max_tracked_namespaces(&self) -> usize {
        self.max_tracked_namespaces
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_namespace_isolation_and_global_invalidation() {
        let fences = GenerationFences::new();
        let shared_clone = fences.clone();

        assert_eq!(fences.current("orders"), (0, 0));
        assert_eq!(fences.current("catalog"), (0, 0));

        fences.invalidate_namespace("orders");
        assert_eq!(shared_clone.current("orders"), (0, 1));
        assert_eq!(shared_clone.current("catalog"), (0, 0));

        shared_clone.invalidate_all();
        assert_eq!(fences.current("orders"), (1, 1));
        assert_eq!(fences.current("catalog"), (1, 0));
    }

    #[test]
    fn test_cardinality_cap_falls_back_to_global_generation() {
        let fences = GenerationFences::with_max_tracked_namespaces(3);

        fences.invalidate_namespace("ns_0");
        fences.invalidate_namespace("ns_1");
        fences.invalidate_namespace("ns_2");
        assert_eq!(fences.tracked_namespaces(), 3);
        assert_eq!(fences.current("ns_0"), (0, 1));

        // Existing tracked namespace still bumps locally without advancing global generation.
        fences.invalidate_namespace("ns_0");
        assert_eq!(fences.current("ns_0"), (0, 2));
        assert_eq!(fences.current("ns_1"), (0, 1));

        // New unknown namespace beyond cap falls back to global generation and does not grow map.
        fences.invalidate_namespace("overflow_ns");
        assert_eq!(fences.tracked_namespaces(), 3);
        assert_eq!(fences.current("ns_1"), (1, 1));
    }
}

