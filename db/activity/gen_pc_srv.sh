#!/bin/sh
# Traffic generator for PC-SRV node (192.168.11.10, SERVERS zone)
# Scalable to n hosts in 192.168.11.0/24 via Unmanaged Switch (set HOST_ID, START_OFFSET).
# POSIX /bin/sh compatible (Alpine Linux / BusyBox ash).
#
# Responsibilities:
#   1. Optionally starts lightweight temporary services (cleaned up on exit):
#      - HTTP (:80) via busybox httpd with dummy download files (128 KB, 512 KB),
#        API JSON, and CGI upload endpoint (/cgi-bin/upload) for POST file uploads.
#      - TCP (:443) lightweight responder for HTTPS-port audit sessions.
#      - TCP (:22) lightweight SSH-banner responder (only if sshd is not already running).
#   2. Generates policy violations with human-like randomized pacing:
#      - PC-SRV -> DMZ-WEB (192.168.20.10:80, 443) -> ZP-SERVERS-DMZ DROP_PKT
#      - PC-SRV -> PC-USER (192.168.10.10:22, 80)  -> ZP-SERVERS-USERS DROP_PKT
#      - PC-SRV -> R1 (192.168.11.1:22)            -> ZP-SERVERS-SELF DROP_PKT

set -u

HOST_ID="${HOST_ID:-$(hostname 2>/dev/null || echo pc-srv)}"
ROUNDS="${ROUNDS:-15}"
PAUSE_MIN="${PAUSE_MIN:-2}"
PAUSE_MAX="${PAUSE_MAX:-8}"
START_OFFSET="${START_OFFSET:-0}"
ENABLE_LISTENERS="${ENABLE_LISTENERS:-1}"
LINGER_SECS="${LINGER_SECS:-30}"

TARGET_R1="${TARGET_R1:-192.168.11.1}"
TARGET_DMZ="${TARGET_DMZ:-192.168.20.10}"
TARGET_USER="${TARGET_USER:-192.168.10.10}"

HTTPD_PID=""
TCP443_PID=""
TCP22_PID=""
WWW_DIR="/tmp/pc_srv_www_${HOST_ID}"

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
    for pid in "$HTTPD_PID" "$TCP443_PID" "$TCP22_PID"; do
        if [ -n "$pid" ]; then
            kill "$pid" 2>/dev/null || true
        fi
    done
    rm -rf "$WWW_DIR" 2>/dev/null || true
}

trap cleanup EXIT INT TERM

start_listeners() {
    mkdir -p "${WWW_DIR}/cgi-bin"
    printf 'PC-SRV internal portal OK\n' > "${WWW_DIR}/index.html"
    printf '{"service":"pc-srv","status":"ok","role":"internal-app"}\n' > "${WWW_DIR}/api_status.json"

    # Dummy files for realistic download sizes (128 KB report, 512 KB archive)
    dd if=/dev/zero of="${WWW_DIR}/report_q4.bin" bs=1024 count=128 2>/dev/null || true
    dd if=/dev/zero of="${WWW_DIR}/backup_pkg.bin" bs=1024 count=512 2>/dev/null || true

    # CGI endpoint accepting HTTP POST uploads from PC-USER
    cat > "${WWW_DIR}/cgi-bin/upload" << 'EOF'
#!/bin/sh
if [ -n "${CONTENT_LENGTH:-}" ] && [ "$CONTENT_LENGTH" -gt 0 ] 2>/dev/null; then
    head -c "$CONTENT_LENGTH" >/dev/null 2>&1 || true
fi
printf 'Status: 200 OK\r\nContent-Type: text/plain\r\n\r\nUPLOAD OK (%s bytes)\n' "${CONTENT_LENGTH:-0}"
EOF
    chmod +x "${WWW_DIR}/cgi-bin/upload"

    # BusyBox httpd on TCP 80 (only if port 80 is not already bound)
    if ! nc -z -w 1 127.0.0.1 80 >/dev/null 2>&1; then
        if busybox httpd -f -p 80 -h "$WWW_DIR" >/dev/null 2>&1 & then
            HTTPD_PID=$!
            log "Started temporary HTTP listener on :80 with files & /cgi-bin/upload (pid=${HTTPD_PID})"
        fi
    fi

    # Lightweight TCP 443 responder loop (accepts handshake so ZBFW logs START/STOP)
    if ! nc -z -w 1 127.0.0.1 443 >/dev/null 2>&1; then
        (
            while true; do
                printf 'HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nOK' | nc -l -p 443 >/dev/null 2>&1 || sleep 1
            done
        ) &
        TCP443_PID=$!
        log "Started temporary TCP listener on :443 (pid=${TCP443_PID})"
    fi

    # Lightweight TCP 22 banner responder (only if real sshd is not running)
    if ! nc -z -w 1 127.0.0.1 22 >/dev/null 2>&1; then
        (
            while true; do
                printf 'SSH-2.0-OpenSSH_9.6\r\n' | nc -l -p 22 >/dev/null 2>&1 || sleep 1
            done
        ) &
        TCP22_PID=$!
        log "Started temporary SSH-banner listener on :22 (pid=${TCP22_PID})"
    fi
}

probe_closed() {
    host="$1"
    port="$2"
    nc -z -w 1 "$host" "$port" >/dev/null 2>&1 || true
}

if [ "$ENABLE_LISTENERS" = "1" ]; then
    start_listeners
fi

if [ "$START_OFFSET" -gt 0 ] 2>/dev/null; then
    log "Sleeping START_OFFSET=${START_OFFSET}s"
    sleep "$START_OFFSET"
fi

log "Starting PC-SRV policy-violation activity: ROUNDS=${ROUNDS}, PAUSE=${PAUSE_MIN}-${PAUSE_MAX}s"

round=1
while [ "$round" -le "$ROUNDS" ]; do
    log "Round ${round}/${ROUNDS}: violations (SERVERS -> DMZ, USERS, R1:22) + R1 ping health-check"

    # Normal health-check ping to R1 (allowed by PM-INSIDE-SELF)
    ping -c 1 -W 1 "$TARGET_R1" >/dev/null 2>&1 || true

    # Forbidden: SERVERS -> DMZ (ZP-SERVERS-DMZ -> PM-DROP-LOG)
    probe_closed "$TARGET_DMZ" 80
    probe_closed "$TARGET_DMZ" 443

    # Forbidden: SERVERS -> USERS (ZP-SERVERS-USERS -> PM-DROP-LOG)
    probe_closed "$TARGET_USER" 22
    probe_closed "$TARGET_USER" 80

    # Forbidden: SSH from SERVERS to R1 (ZP-SERVERS-SELF -> PM-INSIDE-SELF drop log)
    probe_closed "$TARGET_R1" 22
    probe_closed "$TARGET_R1" 22

    if [ "$round" -lt "$ROUNDS" ]; then
        pause="$(rand_between "$PAUSE_MIN" "$PAUSE_MAX")"
        sleep "$pause"
    fi
    round=$((round + 1))
done

if [ "$ENABLE_LISTENERS" = "1" ] && [ "$LINGER_SECS" -gt 0 ] 2>/dev/null; then
    log "Keeping temporary listeners alive for ${LINGER_SECS}s while peers finish..."
    sleep "$LINGER_SECS"
fi

log "Finished PC-SRV activity."
