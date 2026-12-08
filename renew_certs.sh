#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# Multi-Domain Let's Encrypt Certificate Renewal Script for ChatApp / Praeco
# Domains:
#   - wurzelwerk.api.aweirich.eu
#   - wurzelwerk.onboarding.aweirich.eu
#   - wurzelwerk.idp.aweirich.eu
#   - wurzelwerk.admin.aweirich.eu
#   - nextcloud.aweirich.eu
# ==============================================================================

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Lade .env falls vorhanden (z.B. um CERTS_DIR zu überschreiben)
if [[ -f "$ROOT_DIR/.env" ]]; then
    set -a
    # shellcheck disable=SC1091
    source "$ROOT_DIR/.env"
    set +a
fi

DEFAULT_CERTS_DIR="$(cd "$ROOT_DIR/../certs" 2>/dev/null && pwd || echo "$ROOT_DIR/../certs")"
CERTS_DIR="${CERTS_DIR:-$DEFAULT_CERTS_DIR}"
SERVER_CERTS_DIR="$CERTS_DIR/letsencrypt"
PRIMARY_DOMAIN="wurzelwerk.api.aweirich.eu"
LE_DIR="/etc/letsencrypt/live/$PRIMARY_DOMAIN"

mkdir -p -m 700 "$CERTS_DIR" "$SERVER_CERTS_DIR"

echo "🔐 Starte Multi-Domain Let's Encrypt Zertifikatserneuerung..."

# 1. Certbot im Standalone-Modus ausführen (Port 80)
sudo certbot certonly --standalone --keep-until-expiring \
  -d wurzelwerk.api.aweirich.eu \
  -d wurzelwerk.onboarding.aweirich.eu \
  -d wurzelwerk.idp.aweirich.eu \
  -d wurzelwerk.admin.aweirich.eu \
  -d nextcloud.aweirich.eu

# 2. Kopiere Zertifikat und Private Key zentral nach $CERTS_DIR/letsencrypt/
echo "📁 Kopiere Zertifikate nach $SERVER_CERTS_DIR..."
sudo cp -L "$LE_DIR/fullchain.pem" "$SERVER_CERTS_DIR/fullchain.pem"
sudo cp -L "$LE_DIR/privkey.pem" "$SERVER_CERTS_DIR/privkey.pem"

# 3. Berechtigungen setzen (für den aktuellen Benutzer lesbar)
CURRENT_USER="$(id -un)"
CURRENT_GROUP="$(id -gn)"
sudo chown "$CURRENT_USER:$CURRENT_GROUP" "$SERVER_CERTS_DIR/fullchain.pem" "$SERVER_CERTS_DIR/privkey.pem"
chmod 644 "$SERVER_CERTS_DIR/fullchain.pem"
chmod 600 "$SERVER_CERTS_DIR/privkey.pem"

echo "✅ Multi-Domain Zertifikate erfolgreich aktualisiert!"
echo "   -> $SERVER_CERTS_DIR/fullchain.pem"
echo "   -> $SERVER_CERTS_DIR/privkey.pem"
