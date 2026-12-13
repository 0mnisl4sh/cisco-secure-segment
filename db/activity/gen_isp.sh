#!/bin/sh
# Traffic generator for ISP node (203.0.113.2, OUTSIDE zone)
# POSIX /bin/sh compatible (Alpine Linux / BusyBox ash).
# Generates:
#   - Normal external visitor bursts: HTTP/HTTPS pages + periodic asset downloads -> 203.0.113.3
#   - Attack waves: nmap port scans against R1 (ZP-OUTSIDE-SELF) and 203.0.113.3 (ZP-OUTSIDE-DMZ)
#   - Attack waves: hping3 private/reserved IP spoofing -> 203.0.113.3 (ACL OUTSIDE-IN)

set -u

HOST_ID="${HOST_ID:-$(hostname 2>/dev/null || echo isp)}"
ROUNDS="${ROUNDS:-15}"
PAUSE_MIN="${PAUSE_MIN:-2}"
PAUSE_MAX="${PAUSE_MAX:-8}"
START_OFFSET="${START_OFFSET:-0}"
WEB_PER_ROUND="${WEB_PER_ROUND:-10}"
ATTACK_EVERY="${ATTACK_EVERY:-3}"

TARGET_R1="${TARGET_R1:-203.0.113.1}"
TARGET_DMZ_PUB="${TARGET_DMZ_PUB:-203.0.113.3}"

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

if [ "$START_OFFSET" -gt 0 ] 2>/dev/null; then
    log "Sleeping START_OFFSET=${START_OFFSET}s"
    sleep "$START_OFFSET"
fi

log "Starting ISP activity: ROUNDS=${ROUNDS}, WEB_PER_ROUND=${WEB_PER_ROUND}, ATTACK_EVERY=${ATTACK_EVERY}"

round=1
while [ "$round" -le "$ROUNDS" ]; do
    log "Round ${round}/${ROUNDS}: external HTTP/HTTPS bursts + asset downloads -> ${TARGET_DMZ_PUB}"
    i=1
    while [ "$i" -le "$WEB_PER_ROUND" ]; do
        if [ $((i % 5)) -eq 0 ]; then
            # Periodic throttled asset download (longer duration & higher byte count)
            curl -sSk -o /dev/null --limit-rate 32k --max-time 6 \
                "https://${TARGET_DMZ_PUB}/siem_asset_256k.bin?isp=${HOST_ID}&r=${round}&i=${i}" 2>/dev/null || true
        elif [ $((i % 2)) -eq 1 ]; then
            curl -sS -o /dev/null --max-time 3 \
                "http://${TARGET_DMZ_PUB}/?isp=${HOST_ID}&r=${round}&i=${i}" 2>/dev/null || true
        else
            curl -sSk -o /dev/null --max-time 3 \
                "https://${TARGET_DMZ_PUB}/?isp=${HOST_ID}&r=${round}&i=${i}" 2>/dev/null || true
        fi
        # Short intra-burst pause every 4 requests (human visitor rhythm)
        if [ $((i % 4)) -eq 0 ]; then
            sleep 1
        fi
        i=$((i + 1))
    done

    if [ $((round % ATTACK_EVERY)) -eq 0 ]; then
        log "Round ${round}/${ROUNDS}: attack wave (nmap + hping3 spoofing)"

        if command -v nmap >/dev/null 2>&1; then
            # Reconnaissance against R1 outside interface (ZP-OUTSIDE-SELF -> DROP_PKT)
            nmap -Pn -sS --max-retries 0 -T3 \
                -p 21,22,23,25,53,80,110,139,443,445,3306,3389,8080 \
                "$TARGET_R1" >/dev/null 2>&1 || true

            # Reconnaissance against published DMZ server closed ports (ZP-OUTSIDE-DMZ -> DROP_PKT)
            nmap -Pn -sS --max-retries 0 -T3 \
                -p 21,22,23,25,110,143,3306,5432,8080,8443 \
                "$TARGET_DMZ_PUB" >/dev/null 2>&1 || true
        else
            log "WARN: nmap not installed, skipping port scan"
        fi

        if command -v hping3 >/dev/null 2>&1; then
            # Spoofed private/special/own sources -> ACL OUTSIDE-IN (%SEC-6-IPACCESSLOGP)
            # Varying octet by round avoids IOS 5-min ACL log cache folding across waves
            for spoof_ip in \
                "10.10.${round}.10" \
                "172.16.${round}.20" \
                "192.168.${round}.99" \
                "169.254.${round}.1" \
                "127.0.${round}.1" \
                "224.0.${round}.1" \
                203.0.113.1 \
                203.0.113.3; do
                hping3 -S -c 2 -i u200000 -a "$spoof_ip" -p 80 "$TARGET_DMZ_PUB" >/dev/null 2>&1 || true
            done
        else
            log "WARN: hping3 not installed, skipping spoofing wave"
        fi
    fi

    if [ "$round" -lt "$ROUNDS" ]; then
        pause="$(rand_between "$PAUSE_MIN" "$PAUSE_MAX")"
        if [ $((round % 5)) -eq 0 ]; then
            pause=$((pause + 4))
        fi
        sleep "$pause"
    fi
    round=$((round + 1))
done

log "Finished ISP activity."
