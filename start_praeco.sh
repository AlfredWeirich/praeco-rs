#!/usr/bin/env bash
# ==============================================================================
# Praeco API Gateway — Start Script
# ==============================================================================
set -eo pipefail

SCRIPT_NAME="$(basename "$0")"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LOG_LEVEL="info"
BUILD_MODE="release"
CONFIG_FILE=""
EXTRA_ARGS=()

show_help() {
    cat << EOF
Praeco API Gateway — Start Script

USAGE:
    ./${SCRIPT_NAME} [OPTIONS] [CONFIG_FILE] [-- EXTRA_CARGO_ARGS...]

OPTIONS:
    -c, --config <FILE>        Path to configuration file
    -l, --log-level <LEVEL>    Set log level (error, warn, info, debug, trace) [default: info]
    -r, --release              Run in optimized release mode [default]
    -d, --debug                Run in unoptimized debug mode (faster compilation)
    -h, --help                 Print this help message and exit

ARGUMENTS:
    [CONFIG_FILE]              Optional path to configuration file
                               Cascade: CLI -> PRAECO_CONFIG -> CONFIG_DIR/praeco/Config.toml
                                        -> ../config/praeco/Config.toml -> ./Config.toml
                                        -> /etc/praeco/Config.toml

ENVIRONMENT VARIABLES:
    PRAECO_CONFIG              Explicit path to Praeco Config.toml
    CONFIG_DIR                 Central config directory containing praeco/Config.toml
    CERTS_DIR                  Central certificates directory (default: ../certs or /etc/praeco/certs)

EXAMPLES:
    ./${SCRIPT_NAME}
    ./${SCRIPT_NAME} -l debug
    ./${SCRIPT_NAME} -c Config.dev.toml -l trace
    ./${SCRIPT_NAME} --debug -l debug
    ./${SCRIPT_NAME} --help

EOF
}

canonicalize_file_if_present() {
    local target="$1"
    if [[ -n "$target" && "$target" != /* && -f "$target" ]]; then
        printf '%s/%s' "$(cd "$(dirname "$target")" && pwd)" "$(basename "$target")"
    else
        printf '%s' "$target"
    fi
}

# Parse command-line arguments
while [[ $# -gt 0 ]]; do
    case "$1" in
        -h|--help)
            show_help
            exit 0
            ;;
        -c|--config)
            if [[ -n "${2:-}" && "$2" != -* ]]; then
                CONFIG_FILE="$2"
                shift 2
            else
                echo "❌ Fehler: Option $1 erfordert einen Dateipfad." >&2
                exit 1
            fi
            ;;
        --config=*)
            CONFIG_FILE="${1#*=}"
            if [[ -z "$CONFIG_FILE" ]]; then
                echo "❌ Fehler: Option --config= erfordert einen Dateipfad." >&2
                exit 1
            fi
            shift
            ;;
        -l|--log-level)
            if [[ -n "${2:-}" && "$2" != -* ]]; then
                LOG_LEVEL="$2"
                shift 2
            else
                echo "❌ Fehler: Option $1 erfordert einen Wert (z.B. info, debug, trace)." >&2
                exit 1
            fi
            ;;
        --log-level=*)
            LOG_LEVEL="${1#*=}"
            shift
            ;;
        -r|--release|release)
            BUILD_MODE="release"
            shift
            ;;
        -d|--debug|debug)
            BUILD_MODE="debug"
            shift
            ;;
        --)
            shift
            while [[ $# -gt 0 ]]; do
                EXTRA_ARGS+=("$1")
                shift
            done
            break
            ;;
        -*)
            echo "❌ Fehler: Unbekannte Option '$1'. Nutze './${SCRIPT_NAME} --help' für Hilfe." >&2
            exit 1
            ;;
        *)
            if [[ -z "$CONFIG_FILE" ]]; then
                CONFIG_FILE="$1"
            else
                EXTRA_ARGS+=("$1")
            fi
            shift
            ;;
    esac
done

CONFIG_FILE="$(canonicalize_file_if_present "$CONFIG_FILE")"

if [[ -f "$ROOT_DIR/.env" ]]; then
    set -a
    # shellcheck disable=SC1091
    source "$ROOT_DIR/.env"
    set +a
fi

if [[ -z "${CERTS_DIR:-}" ]]; then
    if [[ -d "$ROOT_DIR/../certs" ]]; then
        CERTS_DIR="$(cd "$ROOT_DIR/../certs" && pwd)"
    elif [[ -d "/etc/praeco/certs" ]]; then
        CERTS_DIR="/etc/praeco/certs"
    else
        CERTS_DIR="$ROOT_DIR/../certs"
    fi
fi
export CERTS_DIR
if [[ -d "$CERTS_DIR" ]]; then
    find "$CERTS_DIR" -type f \( -name "*.key" -o -name "*_private.pem" -o -name "privkey*.pem" \) -exec chmod 600 {} + 2>/dev/null || true
fi

if [[ -z "$CONFIG_FILE" ]]; then
    if [[ -n "${PRAECO_CONFIG:-}" ]]; then
        CONFIG_FILE="$(canonicalize_file_if_present "$PRAECO_CONFIG")"
    elif [[ -n "${CONFIG_DIR:-}" ]]; then
        CONFIG_FILE="${CONFIG_DIR%/}/praeco/Config.toml"
    elif [[ -f "$ROOT_DIR/../config/praeco/Config.toml" ]]; then
        CONFIG_FILE="$(cd "$ROOT_DIR/../config/praeco" && pwd)/Config.toml"
    elif [[ -f "$ROOT_DIR/Config.toml" ]]; then
        CONFIG_FILE="Config.toml"
    elif [[ -f "/etc/praeco/Config.toml" ]]; then
        CONFIG_FILE="/etc/praeco/Config.toml"
    else
        CONFIG_FILE="Config.toml"
    fi
fi

CARGO_FLAGS=()
if [[ "$BUILD_MODE" == "release" ]]; then
    CARGO_FLAGS+=("--release")
fi

RUN_ARGS=("$CONFIG_FILE")
if [[ ${#EXTRA_ARGS[@]} -gt 0 ]]; then
    RUN_ARGS+=("${EXTRA_ARGS[@]}")
fi

LOG_LEVEL_UPPER=$(echo "$LOG_LEVEL" | tr '[:lower:]' '[:upper:]')
export RUST_LOG="warn,praeco_rs=${LOG_LEVEL},praeco_rs::middleware::logger=${LOG_LEVEL_UPPER},praeco_cli_runtime=${LOG_LEVEL},praeco_shield=${LOG_LEVEL},praeco_limits=${LOG_LEVEL},praeco_grpc_json=${LOG_LEVEL},praeco_cache=${LOG_LEVEL},praeco_web=${LOG_LEVEL},praeco_common=${LOG_LEVEL},praeco::tls=${LOG_LEVEL}"
export RUSTFLAGS="${RUSTFLAGS:--C target-cpu=native}"

cd "$ROOT_DIR"

echo "🚀 Starte Praeco Gateway (Modus: ${BUILD_MODE}, Log-Level: ${LOG_LEVEL})..."
echo "📄 Konfiguration: ${CONFIG_FILE}"

exec cargo run -p praeco-rs "${CARGO_FLAGS[@]}" -- "${RUN_ARGS[@]}"