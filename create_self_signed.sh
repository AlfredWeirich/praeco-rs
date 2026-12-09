#!/usr/bin/env bash
set -euo pipefail
umask 077

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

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
RELAY_DIR="$CERTS_DIR/relay"

FORCE=false
CUSTOM_DOMAINS=()

show_help() {
    cat << EOF
Usage: $0 [OPTIONS]

Generates a self-signed Relay Control Plane PKI and Public Data Plane PKI in \$CERTS_DIR/relay.

Options:
  -d, --domain <DOMAIN>   Add SAN domain for relay client & public server certs (repeatable;
                          replaces default *.example.test domains when specified)
  -f, --force             Overwrite existing certificates in \$CERTS_DIR/relay
  -h, --help              Show this help message and exit
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -f|--force)
            FORCE=true
            shift
            ;;
        -d|--domain)
            if [[ -z "${2:-}" || "$2" == -* ]]; then
                echo "❌ Error: Option $1 requires a domain name." >&2
                exit 2
            fi
            CUSTOM_DOMAINS+=("$2")
            shift 2
            ;;
        --domain=*)
            DOMAIN_VAL="${1#*=}"
            if [[ -z "$DOMAIN_VAL" ]]; then
                echo "❌ Error: Option --domain= requires a domain name." >&2
                exit 2
            fi
            CUSTOM_DOMAINS+=("$DOMAIN_VAL")
            shift
            ;;
        -h|--help)
            show_help
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            show_help >&2
            exit 2
            ;;
    esac
done

mkdir -p -m 700 "$CERTS_DIR" "$RELAY_DIR"
cd "$RELAY_DIR"

echo "========================================="
echo "Generating Certificates for Praeco/Relay"
echo "Target directory: $RELAY_DIR"
echo "========================================="

# -------- 1. RELAY TUNNEL PKI (Control Plane) --------
echo -e "\n[1] Setup Relay Tunnel PKI (Control Plane)"
RELAY_CA_KEY="relay_ca.key"
RELAY_CA_CERT="relay_ca.pem"
RELAY_SERVER_KEY="relay_server.key"
RELAY_SERVER_CERT="relay_server.pem"
PRAECO_CLIENT_KEY="praeco_client.key"
PRAECO_CLIENT_CERT="praeco_client.pem"
PUBLIC_CA_KEY="public_ca.key"
PUBLIC_CA_CERT="public_ca.pem"
PUBLIC_SERVER_KEY="praeco_public.key"
PUBLIC_SERVER_CERT="praeco_public.pem"

if [[ "$FORCE" != "true" ]]; then
    for existing in \
        "$RELAY_CA_KEY" "$RELAY_CA_CERT" "$RELAY_SERVER_KEY" "$RELAY_SERVER_CERT" \
        "$PRAECO_CLIENT_KEY" "$PRAECO_CLIENT_CERT" "$PUBLIC_CA_KEY" "$PUBLIC_CA_CERT" \
        "$PUBLIC_SERVER_KEY" "$PUBLIC_SERVER_CERT"
    do
        if [[ -e "$existing" ]]; then
            echo "❌ Error: $RELAY_DIR/$existing already exists (use -f|--force to overwrite)." >&2
            exit 1
        fi
    done
fi

# Shared SNI / SAN domains for Control Plane (mTLS client cert) and Data Plane (public server cert)
if [[ ${#CUSTOM_DOMAINS[@]} -gt 0 ]]; then
    SERVICE_DOMAINS=("${CUSTOM_DOMAINS[@]}")
else
    SERVICE_DOMAINS=(
        "admin.example.test"
        "onboarding.example.test"
        "api.example.test"
        "idp.example.test"
        "files.example.test"
    )
fi

# 1a. Generate Relay CA
openssl genrsa -out "$RELAY_CA_KEY" 4096
chmod 600 "$RELAY_CA_KEY"
openssl req -x509 -new -nodes -key "$RELAY_CA_KEY" -sha256 -days 3650 \
  -subj "/CN=RelayTunnelCA" -out "$RELAY_CA_CERT"
chmod 644 "$RELAY_CA_CERT"

# 1b. Generate Relay Server Cert (with SAN for localhost so Praeco can connect to tls://localhost)
openssl genrsa -out "$RELAY_SERVER_KEY" 4096
chmod 600 "$RELAY_SERVER_KEY"
cat > san_relay_server.cnf <<EOF
[req]
distinguished_name = req_distinguished_name
req_extensions = v3_req
[req_distinguished_name]
[v3_req]
subjectAltName = @alt_names
[alt_names]
DNS.1 = localhost
IP.1 = 127.0.0.1
EOF
openssl req -new -key "$RELAY_SERVER_KEY" -out relay_server.csr -subj "/CN=RelayServer" -config san_relay_server.cnf
openssl x509 -req -in relay_server.csr -CA "$RELAY_CA_CERT" -CAkey "$RELAY_CA_KEY" -CAcreateserial \
  -out "$RELAY_SERVER_CERT" -days 365 -sha256 -extfile san_relay_server.cnf -extensions v3_req
chmod 644 "$RELAY_SERVER_CERT"
rm -f relay_server.csr san_relay_server.cnf

# 1c. Generate Praeco Client Cert (MUST have SANs matching all allowed tunnel SNIs)
openssl genrsa -out "$PRAECO_CLIENT_KEY" 4096
chmod 600 "$PRAECO_CLIENT_KEY"
{
    cat <<'EOF'
[req]
distinguished_name = req_distinguished_name
req_extensions = v3_req
[req_distinguished_name]
[v3_req]
subjectAltName = @alt_names
[alt_names]
EOF
    idx=1
    for domain in "${SERVICE_DOMAINS[@]}"; do
        echo "DNS.${idx} = ${domain}"
        idx=$((idx + 1))
    done
} > san_client.cnf
openssl req -new -key "$PRAECO_CLIENT_KEY" -out praeco_client.csr -subj "/CN=PraecoGateway" -config san_client.cnf
openssl x509 -req -in praeco_client.csr -CA "$RELAY_CA_CERT" -CAkey "$RELAY_CA_KEY" -CAcreateserial \
  -out "$PRAECO_CLIENT_CERT" -days 365 -sha256 -extfile san_client.cnf -extensions v3_req
chmod 644 "$PRAECO_CLIENT_CERT"
rm -f praeco_client.csr san_client.cnf

# -------- 2. PUBLIC PKI (Data Plane) --------
echo -e "\n[2] Setup Public PKI (Data Plane)"
CN_NAME="localhost"

# 2a. Generate Public CA
openssl genrsa -out "$PUBLIC_CA_KEY" 4096
chmod 600 "$PUBLIC_CA_KEY"
openssl req -x509 -new -nodes -key "$PUBLIC_CA_KEY" -sha256 -days 3650 \
  -subj "/CN=PraecoPublicCA" -out "$PUBLIC_CA_CERT"
chmod 644 "$PUBLIC_CA_CERT"

# 2b. Generate Public Server Cert (with SANs for local testing)
openssl genrsa -out "$PUBLIC_SERVER_KEY" 4096
chmod 600 "$PUBLIC_SERVER_KEY"
{
    cat <<'EOF'
[req]
distinguished_name = req_distinguished_name
req_extensions = v3_req
[req_distinguished_name]
[v3_req]
subjectAltName = @alt_names
[alt_names]
DNS.1 = localhost
EOF
    idx=2
    for domain in "${SERVICE_DOMAINS[@]}"; do
        echo "DNS.${idx} = ${domain}"
        idx=$((idx + 1))
    done
    echo "IP.1 = 127.0.0.1"
} > san_public.cnf
openssl req -new -key "$PUBLIC_SERVER_KEY" -out praeco_public.csr -subj "/CN=$CN_NAME" -config san_public.cnf
openssl x509 -req -in praeco_public.csr -CA "$PUBLIC_CA_CERT" -CAkey "$PUBLIC_CA_KEY" -CAcreateserial \
  -out "$PUBLIC_SERVER_CERT" -days 365 -sha256 -extfile san_public.cnf -extensions v3_req
chmod 644 "$PUBLIC_SERVER_CERT"
rm -f praeco_public.csr san_public.cnf

# Cleanup serial files
rm -f -- *.srl

echo -e "\n========================================="
echo "Done! The following certificates were created in $RELAY_DIR:"
echo "--- Relay Tunnel PKI ---"
echo "  CA:          $RELAY_CA_CERT"
echo "  Server Cert: $RELAY_SERVER_CERT"
echo "  Client Cert: $PRAECO_CLIENT_CERT (SANs: ${SERVICE_DOMAINS[*]})"
echo "--- Public PKI ---"
echo "  CA:          $PUBLIC_CA_CERT"
echo "  Server Cert: $PUBLIC_SERVER_CERT (SANs: localhost ${SERVICE_DOMAINS[*]} 127.0.0.1)"
echo "========================================="
