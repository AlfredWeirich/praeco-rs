#!/usr/bin/env bash
set -euo pipefail

# Konfiguration für das lokale Dragonfly-Setup über das Apple container-CLI
readonly CONTAINER_NAME="dragonfly"
readonly IMAGE_REF="ghcr.io/dragonflydb/dragonfly"
readonly HOST_IP="127.0.0.1"
readonly PORT="6379"
readonly PROACTOR_THREADS="2"
readonly TEST_KEY="demo:status"
readonly TEST_VALUE="aktiv"

# Prüft, ob ein benötigtes CLI-Werkzeug im PATH vorhanden ist.
require_cmd() {
    local cmd="$1"
    if ! command -v "$cmd" >/dev/null 2>&1; then
        printf "Fehler: '%s' wurde nicht gefunden.\n" "$cmd" >&2
        exit 1
    fi
}

# Startet den Apple container-Systemdienst und den Dragonfly-Container.
start_dragonfly() {
    printf "[1/4] Starte container-Systemdienst...\n"
    container system start

    # Falls bereits ein Container mit demselben Namen existiert, vorher sauber entfernen.
    if container ls -a 2>/dev/null | awk '{print $1, $2}' | grep -qE "(^|[[:space:]])${CONTAINER_NAME}([[:space:]]|$)"; then
        printf "Vorhandenen Container '%s' stoppen und entfernen...\n" "$CONTAINER_NAME"
        container stop "$CONTAINER_NAME" >/dev/null 2>&1 || true
        container rm "$CONTAINER_NAME" >/dev/null 2>&1 || true
    fi

    printf "[2/4] Starte Dragonfly-Container (%s) auf %s:%s...\n" "$IMAGE_REF" "$HOST_IP" "$PORT"
    container run -d \
        --name "$CONTAINER_NAME" \
        -p "${HOST_IP}:${PORT}:${PORT}" \
        "$IMAGE_REF" \
        "--proactor_threads=${PROACTOR_THREADS}"

    # Kurz warten, bis der Prozess im Container bereit ist.
    sleep 2
    container ls
}