#!/bin/sh
# Traffic generator for DMZ-WEB node (192.168.20.10, DMZ zone, Ubuntu 24.04)
# POSIX /bin/sh compatible.
# Responsibilities:
#   1. Optionally places a temporary 256 KB static asset in /var/www/html/siem_asset_256k.bin
#      (removed on exit) so ISP and PC-USER generate realistic variable-size HTTPS downloads.
#   2. Simulates unauthorized lateral-movement probes from a compromised DMZ host:
#      - DMZ-WEB -> PC-SRV (192.168.11.10:22, 3306, 5432) -> ZP-DMZ-SERVERS DROP_PKT
#      - DMZ-WEB -> PC-USER (192.168.10.10:445)           -> ZP-DMZ-USERS DROP_PKT
#      - DMZ-WEB -> R1 (192.168.20.1:22)                  -> ZP-DMZ-SELF DROP_PKT

set -u

HOST_ID="${HOST_ID:-$(hostname 2>/dev/null || echo dmz-web)}"
ROUNDS="${ROUNDS:-12}"
PAUSE_MIN="${PAUSE_MIN:-3}"
PAUSE_MAX="${PAUSE_MAX:-9}"
START_OFFSET="${START_OFFSET:-0}"
CREATE_TEST_ASSET="${CREATE_TEST_ASSET:-1}"
LINGER_SECS="${LINGER_SECS:-30}"

TARGET_SRV="${TARGET_SRV:-192.168.11.10}"
TARGET_USER="${TARGET_USER:-192.168.10.10}"
TARGET_R1="${TARGET_R1:-192.168.20.1}"

ASSET_PATH="/var/www/html/siem_asset_256k.bin"
ASSET_CREATED=0

log() {
    printf '[%s][%s] %s\n' "$(date '+%H:%M:%S')" "$HOST_ID" "$1"
}

rand_between() {
    min="$1"
    max="$2"
    span=$((max - min + 1))
    if [ "$span" -le 1 ]; then
        echo "$min"
        return
    fi
    raw="$(od -An -N2 -tu2 /dev/urandom 2>/dev/null | tr -d ' \t\n')"
    if [ -n "$raw" ]; then
        echo $((min + (raw % span)))
    else
        echo "$min"
    fi
}

cleanup() {
    if [ "$ASSET_CREATED" = "1" ]; then
        rm -f "$ASSET_PATH" 2>/dev/null || true
    fi
}

trap cleanup EXIT INT TERM

if [ "$CREATE_TEST_ASSET" = "1" ] && [ -w "/var/www/html" ] && [ ! -e "$ASSET_PATH" ]; then
    if dd if=/dev/zero of="$ASSET_PATH" bs=1024 count=256 2>/dev/null; then
        ASSET_CREATED=1
        log "Created temporary 256 KB web asset: ${ASSET_PATH}"
    fi
fi

probe_closed() {
    host="$1"
    port="$2"
    nc -z -w 1 "$host" "$port" >/dev/null 2>&1 || true
}

if [ "$START_OFFSET" -gt 0 ] 2>/dev/null; then
    log "Sleeping START_OFFSET=${START_OFFSET}s"
    sleep "$START_OFFSET"
fi

log "Starting DMZ-WEB lateral-movement probes: ROUNDS=${ROUNDS}, PAUSE=${PAUSE_MIN}-${PAUSE_MAX}s"

round=1
while [ "$round" -le "$ROUNDS" ]; do
    log "Round ${round}/${ROUNDS}: violations (DMZ -> SERVERS, USERS, R1:22)"

    # Critical violation: DMZ -> SERVERS (ZP-DMZ-SERVERS -> PM-DROP-LOG)
    probe_closed "$TARGET_SRV" 22
    probe_closed "$TARGET_SRV" 3306
    probe_closed "$TARGET_SRV" 5432

    # Violation: DMZ -> USERS (ZP-DMZ-USERS -> PM-DROP-LOG)
    probe_closed "$TARGET_USER" 445

    # Violation: DMZ -> R1 SSH (ZP-DMZ-SELF -> PM-INSIDE-SELF drop log)
    probe_closed "$TARGET_R1" 22

    if [ "$round" -lt "$ROUNDS" ]; then
        pause="$(rand_between "$PAUSE_MIN" "$PAUSE_MAX")"
        sleep "$pause"
    fi
    round=$((round + 1))
done

if [ "$ASSET_CREATED" = "1" ] && [ "$LINGER_SECS" -gt 0 ] 2>/dev/null; then
    log "Keeping temporary 256 KB asset for ${LINGER_SECS}s while peers finish..."
    sleep "$LINGER_SECS"
fi

log "Finished DMZ-WEB activity."
