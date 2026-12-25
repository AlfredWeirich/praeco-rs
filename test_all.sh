#!/usr/bin/env bash
set -euo pipefail

# Führt alle hermetic Test-Suites über alle Feature-Kombinationen des Workspace aus.
# Optional werden mit `--with-dragonfly` auch die `#[ignore]` Live-Dragonfly-E2E-Tests gestartet.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

WITH_DRAGONFLY=false
DRAGONFLY_STARTED=false

usage() {
    cat <<EOF
Verwendung: ./$(basename "$0") [--with-dragonfly] [-h|--help]

Optionen:
  --with-dragonfly  Startet zusätzlich Dragonfly (./start_dragonfly.sh start)
                    und führt die #[ignore] E2E-Tests in e2e_l2_dragonfly_tests aus.
  -h, --help        Zeigt diese Hilfe an.
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --with-dragonfly)
            WITH_DRAGONFLY=true
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            printf "Unbekannte Option: %s\n\n" "$1" >&2
            usage >&2
            exit 1
            ;;
    esac
done

cleanup() {
    if [[ "$DRAGONFLY_STARTED" == "true" ]]; then
        printf "\n==> Stoppe Dragonfly-Container...\n"
        ./start_dragonfly.sh stop || true
    fi
}
trap cleanup EXIT INT TERM

step() {
    printf "\n===============================================================================\n"
    printf "==> %s\n" "$1"
    printf "===============================================================================\n"
}

step "1/11 Workspace komplett (alle 17 Crates, Examples, E2E-Tunnel, Doctests)"
cargo test --workspace

step "2/11 praeco-common Feature-Matrix (minimal bis all-features)"
cargo test -p praeco-common --no-default-features
cargo test -p praeco-common --no-default-features --features "socket"
cargo test -p praeco-common --no-default-features --features "proxy-protocol"
cargo test -p praeco-common --no-default-features --features "x509"
cargo test -p praeco-common --no-default-features --features "crl,test-pki"
cargo test -p praeco-common --no-default-features --features "tls-inspect"
cargo test -p praeco-common --no-default-features --features "tls,test-pki"
cargo test -p praeco-common --no-default-features --features "tls,crl,test-pki"
cargo test -p praeco-common --no-default-features --features "jwt,test-pki"
cargo test -p praeco-common --no-default-features --features "client,test-pki"
cargo test -p praeco-common --all-features

step "3/11 praeco-common Examples (Kompilierung & Ausführung aller 8 Examples)"
cargo check -p praeco-common --examples --no-default-features
cargo check -p praeco-common --examples --all-features
for ex in ip_and_forwarding proxy_protocol_v2 config_cascade mtls_hyper_client tls_pqc_inspect x509_and_crl eddsa_jwt_rotation ephemeral_test_pki; do
    cargo run -q -p praeco-common --all-features --example "$ex"
done

step "4/11 praeco-limits Feature-Matrix & Examples (alle 4 Examples)"
cargo test -p praeco-limits --no-default-features
cargo test -p praeco-limits --no-default-features --features "http-outlier"
cargo test -p praeco-limits --all-features
cargo check -p praeco-limits --examples --no-default-features
cargo check -p praeco-limits --examples --all-features
cargo run -q -p praeco-limits --no-default-features --example gcra_rate_limiting
cargo run -q -p praeco-limits --no-default-features --example connection_tracker
cargo run -q -p praeco-limits --no-default-features --features "http-outlier" --example circuit_breaker
cargo run -q -p praeco-limits --all-features --example tower_concurrency

step "5/11 praeco-shield Feature-Matrix & Examples (alle 3 Examples)"
cargo test -p praeco-shield --no-default-features
cargo test -p praeco-shield --no-default-features --features "serde"
cargo test -p praeco-shield --no-default-features --features "tower"
cargo test -p praeco-shield --all-features
cargo check -p praeco-shield --examples --no-default-features
cargo check -p praeco-shield --examples --all-features
cargo run -q -p praeco-shield --no-default-features --example path_and_cidr_core
cargo run -q -p praeco-shield --no-default-features --features "tower" --example tower_security_stack
cargo run -q -p praeco-shield --all-features --example decompression_bomb_guard

step "6/11 praeco-grpc-json Feature-Matrix & Examples (alle 2 Examples)"
cargo test -p praeco-grpc-json --no-default-features
cargo test -p praeco-grpc-json --all-features
cargo check -p praeco-grpc-json --examples --no-default-features
cargo check -p praeco-grpc-json --examples --all-features
cargo run -q -p praeco-grpc-json --no-default-features --example json_protobuf_codec
cargo run -q -p praeco-grpc-json --all-features --example reflection_schema_cache

step "7/11 praeco-cache & praeco-cli-runtime Tests & Examples (alle 2 Examples)"
cargo test -p praeco-cli-runtime
cargo test -p praeco-cache
cargo check -p praeco-cache --examples
cargo run -q -p praeco-cache --example singleflight_coalescing
cargo run -q -p praeco-cache --example generation_fences

step "8/11 praeco-web Feature-Matrix & Examples (alle 2 Examples)"
cargo test -p praeco-web --no-default-features
cargo test -p praeco-web --no-default-features --features "router"
cargo test -p praeco-web --all-features
cargo check -p praeco-web --examples --all-features
cargo run -q -p praeco-web --no-default-features --features "router" --example stateful_web_router
cargo run -q -p praeco-web --all-features --example typed_extractors_and_rbac

step "9/11 praeco-rs minimal (--no-default-features: ohne cli, grpc, http3, relay & web)"
cargo test -p praeco-rs --no-default-features

step "10/11 praeco-rs volle Feature-Matrix (--features web,cache-l2-chaos)"
cargo test -p praeco-rs --features "web,cache-l2-chaos"

step "11/11 Statische Qualitaetspruefung (Clippy -D warnings & Rustdoc -D warnings)"
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p praeco-common --all-features --all-targets -- -D warnings
cargo clippy -p praeco-limits --all-features --all-targets -- -D warnings
cargo clippy -p praeco-shield --all-features --all-targets -- -D warnings
cargo clippy -p praeco-grpc-json --all-features --all-targets -- -D warnings
cargo clippy -p praeco-cache --all-targets -- -D warnings
cargo clippy -p praeco-cli-runtime --all-targets -- -D warnings
cargo clippy -p praeco-web --no-default-features --all-targets -- -D warnings
cargo clippy -p praeco-web --no-default-features --features "router" --all-targets -- -D warnings
cargo clippy -p praeco-web --no-default-features --features "jwt" --all-targets -- -D warnings
cargo clippy -p praeco-web --all-features --all-targets -- -D warnings
cargo clippy -p praeco-rs --no-default-features --all-targets -- -D warnings
for feat in cli web grpc http3 relay cache-l2-dragonfly; do
    cargo clippy -p praeco-rs --no-default-features --features "$feat" --all-targets -- -D warnings
done
RUSTDOCFLAGS="-D warnings" cargo doc -p praeco-common --no-default-features --no-deps
RUSTDOCFLAGS="-D warnings" cargo doc -p praeco-common --no-deps
RUSTDOCFLAGS="-D warnings" cargo doc -p praeco-common --all-features --no-deps
RUSTDOCFLAGS="-D warnings" cargo doc -p praeco-limits --no-default-features --no-deps
RUSTDOCFLAGS="-D warnings" cargo doc -p praeco-limits --no-default-features --features "http-outlier" --no-deps
RUSTDOCFLAGS="-D warnings" cargo doc -p praeco-limits --all-features --no-deps
RUSTDOCFLAGS="-D warnings" cargo doc -p praeco-shield --no-default-features --no-deps
RUSTDOCFLAGS="-D warnings" cargo doc -p praeco-shield --no-default-features --features "tower" --no-deps
RUSTDOCFLAGS="-D warnings" cargo doc -p praeco-shield --all-features --no-deps
RUSTDOCFLAGS="-D warnings" cargo doc -p praeco-grpc-json --no-default-features --no-deps
RUSTDOCFLAGS="-D warnings" cargo doc -p praeco-grpc-json --all-features --no-deps
RUSTDOCFLAGS="-D warnings" cargo doc -p praeco-cache --no-deps
RUSTDOCFLAGS="-D warnings" cargo doc -p praeco-cli-runtime --no-deps
RUSTDOCFLAGS="-D warnings" cargo doc -p praeco-web --no-default-features --no-deps
RUSTDOCFLAGS="-D warnings" cargo doc -p praeco-web --no-default-features --features "router" --no-deps
RUSTDOCFLAGS="-D warnings" cargo doc -p praeco-web --all-features --no-deps
RUSTDOCFLAGS="-D warnings" cargo doc -p praeco-rs --no-default-features --no-deps
RUSTDOCFLAGS="-D warnings" cargo doc -p praeco-rs --no-deps
RUSTDOCFLAGS="-D warnings" cargo doc -p praeco-rs --all-features --no-deps
RUSTDOCFLAGS="-D warnings" cargo doc -p praeco-relay-server -p praeco-reflection -p praeco-client -p praeco-jwt-creator -p praeco-cert-decoder --no-deps

if [[ "$WITH_DRAGONFLY" == "true" ]]; then
    step "12/12 Live-Dragonfly-E2E & Chaos-Tests (#[ignore])"
    ./start_dragonfly.sh start
    DRAGONFLY_STARTED=true
    cargo test -p praeco-rs --features cache-l2-chaos --test e2e_l2_dragonfly_tests -- --ignored --nocapture
fi

printf "\nAlle ausgewaehlten Test-Suites erfolgreich abgeschlossen!\n"
