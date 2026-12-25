//! Demonstrates O(1) lock-free cache invalidation using `GenerationFences`
//! embedded in composite cache keys, including cardinality-cap fallback.

use std::collections::HashMap;

use praeco_cache::{GenerationFences, GenerationToken};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CacheKey {
    namespace: &'static str,
    generation: GenerationToken,
    path: &'static str,
}

fn main() {
    let fences = GenerationFences::with_max_tracked_namespaces(4);
    let mut store: HashMap<CacheKey, &'static str> = HashMap::new();

    let orders_key = CacheKey {
        namespace: "orders",
        generation: fences.current("orders"),
        path: "/api/orders/1",
    };
    let catalog_key = CacheKey {
        namespace: "catalog",
        generation: fences.current("catalog"),
        path: "/api/catalog",
    };

    store.insert(orders_key.clone(), r#"{"id":1,"status":"pending"}"#);
    store.insert(catalog_key.clone(), r#"{"items":42}"#);

    println!("Before invalidation: orders={:?}", store.get(&orders_key));

    // O(1) invalidation of "orders" does not affect "catalog":
    fences.invalidate_namespace("orders");
    let next_orders_key = CacheKey {
        namespace: "orders",
        generation: fences.current("orders"),
        path: "/api/orders/1",
    };
    let next_catalog_key = CacheKey {
        namespace: "catalog",
        generation: fences.current("catalog"),
        path: "/api/catalog",
    };

    println!(
        "After namespace invalidation: orders_hit={} catalog_hit={}",
        store.contains_key(&next_orders_key),
        store.contains_key(&next_catalog_key)
    );

    // O(1) global invalidation invalidates every namespace simultaneously:
    fences.invalidate_all();
    let global_catalog_key = CacheKey {
        namespace: "catalog",
        generation: fences.current("catalog"),
        path: "/api/catalog",
    };
    println!(
        "After global invalidation: catalog_hit={}",
        store.contains_key(&global_catalog_key)
    );
}

