#!/usr/bin/env bash
set -euo pipefail

# Konfiguration für das lokale Dragonfly-Setup über das Apple container-CLI
readonly SCRIPT_NAME="$(basename "$0")"
readonly CONTAINER_NAME="dragonfly"
readonly IMAGE_REF="ghcr.io/dragonflydb/dragonfly"
readonly HOST_IP="127.0.0.1"
readonly PORT="6379"
readonly PROACTOR_THREADS="2"
readonly TEST_KEY="demo:status"
readonly TEST_VALUE="aktiv"
readonly READY_TIMEOUT_SECS="15"

# Zeigt die Verwendungshinweise des Skripts an.
usage() {
    cat <<EOF
Verwendung: ./${SCRIPT_NAME} <start|stop|test>

Parameter:
  start       Startet den container-Systemdienst und den Dragonfly-Container
  stop        Stoppt und entfernt den Dragonfly-Container
  test        Startet Dragonfly, führt den Testzyklus aus und stoppt anschließend
  -h, --help  Zeigt diese Hilfe an

Beispiele:
  ./${SCRIPT_NAME} start
  ./${SCRIPT_NAME} test
  ./${SCRIPT_NAME} stop
EOF
}

# Prüft, ob ein benötigtes CLI-Werkzeug im PATH vorhanden ist.
require_cmd() {
    local cmd="$1"
    if ! command -v "$cmd" >/dev/null 2>&1; then
        printf "Fehler: '%s' wurde nicht gefunden.\n" "$cmd" >&2
        exit 1
    fi
}

# Prüft, ob ein Container mit dem konfigurierten Namen existiert.
container_exists() {
    local output
    output="$(container ls -a 2>/dev/null || true)"
    printf "%s\n" "$output" | awk -v name="$CONTAINER_NAME" '
        $1 == name || $2 == name { found = 1 }
        END { exit(found ? 0 : 1) }
    '
}

# Wartet, bis Dragonfly Verbindungen auf HOST_IP:PORT akzeptiert.
wait_until_ready() {
    if command -v redis-cli >/dev/null 2>&1; then
        local elapsed=0
        printf "Warte auf Bereitschaft von Dragonfly (%s:%s)" "$HOST_IP" "$PORT"
        while (( elapsed < READY_TIMEOUT_SECS )); do
            if [[ "$(redis-cli -h "$HOST_IP" -p "$PORT" --raw PING 2>/dev/null || true)" == "PONG" ]]; then
                printf " bereit.\n"
                return 0
            fi
            printf "."
            sleep 1
            elapsed=$((elapsed + 1))
        done
        printf "\nFehler: Dragonfly war nach %ss auf %s:%s nicht erreichbar.\n" "$READY_TIMEOUT_SECS" "$HOST_IP" "$PORT" >&2
        return 1
    fi

    # Fallback, falls redis-cli nicht installiert ist.
    sleep 2
}

# Startet den Apple container-Systemdienst und den Dragonfly-Container.
start_dragonfly() {
    require_cmd container

    printf "Starte container-Systemdienst...\n"
    container system start

    # Falls bereits ein Container mit demselben Namen existiert, vorher sauber entfernen.
    if container_exists; then
        printf "Vorhandenen Container '%s' stoppen und entfernen...\n" "$CONTAINER_NAME"
        container stop "$CONTAINER_NAME" >/dev/null 2>&1 || true
        container rm "$CONTAINER_NAME" >/dev/null 2>&1 || true
    fi

    printf "Starte Dragonfly-Container (%s) auf %s:%s...\n" "$IMAGE_REF" "$HOST_IP" "$PORT"
    container run -d \
        --name "$CONTAINER_NAME" \
        -p "${HOST_IP}:${PORT}:${PORT}" \
        "$IMAGE_REF" \
        "--proactor_threads=${PROACTOR_THREADS}"

    # Warten, bis der Prozess im Container bereit ist.
    wait_until_ready
    container ls
}

# Stoppt und entfernt den Dragonfly-Container.
stop_dragonfly() {
    require_cmd container

    if container_exists; then
        printf "Stoppe und entferne Container '%s'...\n" "$CONTAINER_NAME"
        container stop "$CONTAINER_NAME" >/dev/null 2>&1 || true
        container rm "$CONTAINER_NAME" >/dev/null 2>&1 || true

        if container_exists; then
            printf "Fehler: Container '%s' konnte nicht vollständig entfernt werden.\n" "$CONTAINER_NAME" >&2
            return 1
        fi

        printf "Container '%s' wurde gestoppt und entfernt.\n" "$CONTAINER_NAME"
    else
        printf "Kein Container mit Namen '%s' gefunden.\n" "$CONTAINER_NAME"
    fi
}

# Führt einen einfachen Funktions-Testzyklus (PING, SET, GET, DEL, EXISTS) gegen Dragonfly aus.
run_test_cycle() {
    require_cmd redis-cli

    local ping_reply set_reply get_reply del_reply exists_reply

    printf "Prüfe Verbindung (PING)...\n"
    ping_reply="$(redis-cli -h "$HOST_IP" -p "$PORT" --raw PING)"
    if [[ "$ping_reply" != "PONG" ]]; then
        printf "Fehler: Unerwartete PING-Antwort '%s' (erwartet: 'PONG').\n" "$ping_reply" >&2
        return 1
    fi
    printf "  OK: PING -> %s\n" "$ping_reply"

    printf "Schreibe Test-Key (%s=%s)...\n" "$TEST_KEY" "$TEST_VALUE"
    set_reply="$(redis-cli -h "$HOST_IP" -p "$PORT" --raw SET "$TEST_KEY" "$TEST_VALUE")"
    if [[ "$set_reply" != "OK" ]]; then
        printf "Fehler: SET fehlgeschlagen (Antwort: '%s').\n" "$set_reply" >&2
        return 1
    fi
    printf "  OK: SET -> %s\n" "$set_reply"

    printf "Lese Test-Key (%s)...\n" "$TEST_KEY"
    get_reply="$(redis-cli -h "$HOST_IP" -p "$PORT" --raw GET "$TEST_KEY")"
    if [[ "$get_reply" != "$TEST_VALUE" ]]; then
        printf "Fehler: Unerwarteter Wert '%s' (erwartet: '%s').\n" "$get_reply" "$TEST_VALUE" >&2
        return 1
    fi
    printf "  OK: GET -> %s\n" "$get_reply"

    printf "Lösche Test-Key (%s)...\n" "$TEST_KEY"
    del_reply="$(redis-cli -h "$HOST_IP" -p "$PORT" --raw DEL "$TEST_KEY")"
    if [[ "$del_reply" != "1" ]]; then
        printf "Fehler: DEL lieferte '%s' (erwartet: '1').\n" "$del_reply" >&2
        return 1
    fi
    exists_reply="$(redis-cli -h "$HOST_IP" -p "$PORT" --raw EXISTS "$TEST_KEY")"
    if [[ "$exists_reply" != "0" ]]; then
        printf "Fehler: Test-Key '%s' existiert nach DEL weiterhin (EXISTS=%s).\n" "$TEST_KEY" "$exists_reply" >&2
        return 1
    fi
    printf "  OK: DEL -> %s (EXISTS=%s)\n" "$del_reply" "$exists_reply"
}

# Stellt im Testmodus sicher, dass der Container bei Fehlern oder Abbruch sauber gestoppt wird.
cleanup_test() {
    local exit_code=$?
    trap - EXIT INT TERM
    printf "\n[3/3] Stoppe Dragonfly nach Abbruch/Fehler...\n"
    stop_dragonfly || true
    printf "\nTestzyklus fehlgeschlagen (Exit-Code: %d).\n" "$exit_code" >&2
    exit "$exit_code"
}

# Startet Dragonfly, führt den Testzyklus aus und stoppt anschließend wieder.
test_dragonfly() {
    require_cmd container
    require_cmd redis-cli

    trap cleanup_test EXIT INT TERM

    printf "[1/3] Starte Dragonfly für Testzyklus...\n"
    start_dragonfly

    printf "\n[2/3] Führe Dragonfly-Testzyklus aus...\n"
    run_test_cycle

    trap - EXIT INT TERM
    printf "\n[3/3] Stoppe Dragonfly nach Testzyklus...\n"
    stop_dragonfly

    printf "\nTestzyklus erfolgreich abgeschlossen.\n"
}

main() {
    if [[ $# -ne 1 ]]; then
        usage >&2
        exit 1
    fi

    local action
    action="$(printf "%s" "$1" | tr '[:upper:]' '[:lower:]')"

    case "$action" in
        start|--start|-start)
            start_dragonfly
            ;;
        stop|--stop|-stop)
            stop_dragonfly
            ;;
        test|--test|-test)
            test_dragonfly
            ;;
        -h|--help|help)
            usage
            ;;
        *)
            printf "Fehler: Unbekannter Parameter '%s'.\n\n" "$1" >&2
            usage >&2
            exit 1
            ;;
    esac
}

main "$@"
