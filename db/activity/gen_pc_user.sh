#!/bin/sh
# Traffic generator for PC-USER node (192.168.10.10, USERS zone)
# Scalable to n hosts in 192.168.10.0/24 via Unmanaged Switch (set HOST_ID, START_OFFSET).
# POSIX /bin/sh compatible (Alpine Linux / BusyBox ash).
#
# Phase 1 (realistic workday bursts + file downloads/uploads + SSH admin + violations):
#   - Web bursts & file downloads -> DMZ-WEB (192.168.20.10:80/443, ZP-USERS-DMZ PAR-AUDIT)
#   - File downloads (128 KB / throttled 512 KB) & POST uploads (64 KB) -> PC-SRV:80
#   - Legitimate SSH/SCP sessions -> PC-SRV:22 and DMZ-WEB:22 (activates TCP 22 rules)
#   - Legitimate R1 admin/auditor SSH logins + benign conf-t audit (%PARSER-5-CFGLOG_LOGGEDCMD)
#   - Single human password typo (1x LOGIN_FAILED -> immediate LOGIN_SUCCESS, no QUIET_MODE_ON)
#   - Policy violations: closed ports on PC-SRV (3306, 8080, 5432, 6379) and R1 (23)
# Phase 2 (end of run, isolated in time from Phase 1 because of login block-for 120):
#   - SSH brute-force (3+ failed attempts -> LOGIN_FAILED + QUIET_MODE_ON)
#
# Environment variables (NEVER hardcode real passwords in scripts):
#   R1_ADMIN_PASS          - optional password for legitimate admin SSH logins + config audit
#   R1_AUDITOR_PASS        - optional password for legitimate auditor SSH logins
#   SRV_SSH_USER/PASS      - optional credentials for real SSH/SCP to PC-SRV:22
#   DMZ_SSH_USER/PASS      - optional credentials for real SSH/SCP to DMZ-WEB:22
#   RUN_ADMIN_CONFIG_AUDIT - 1 (default) to run benign conf-t remark audit on R1
#   RUN_SINGLE_TYPO        - 1 (default) to simulate 1 human password typo in Phase 1
#   RUN_BRUTEFORCE         - 1 (default) to trigger SSH quiet mode at the very end

set -u

HOST_ID="${HOST_ID:-$(hostname 2>/dev/null || echo pc-user)}"
ROUNDS="${ROUNDS:-15}"
PAUSE_MIN="${PAUSE_MIN:-2}"
PAUSE_MAX="${PAUSE_MAX:-8}"
START_OFFSET="${START_OFFSET:-0}"
DMZ_PER_ROUND="${DMZ_PER_ROUND:-8}"
SRV_PER_ROUND="${SRV_PER_ROUND:-6}"
RUN_ADMIN_CONFIG_AUDIT="${RUN_ADMIN_CONFIG_AUDIT:-1}"
RUN_SINGLE_TYPO="${RUN_SINGLE_TYPO:-1}"
RUN_BRUTEFORCE="${RUN_BRUTEFORCE:-1}"

TARGET_R1="${TARGET_R1:-192.168.10.1}"
TARGET_DMZ="${TARGET_DMZ:-192.168.20.10}"
TARGET_SRV="${TARGET_SRV:-192.168.11.10}"

R1_ADMIN_USER="${R1_ADMIN_USER:-admin}"
R1_AUDITOR_USER="${R1_AUDITOR_USER:-auditor}"
R1_ADMIN_PASS="${R1_ADMIN_PASS:-}"
R1_AUDITOR_PASS="${R1_AUDITOR_PASS:-}"

SRV_SSH_USER="${SRV_SSH_USER:-root}"
SRV_SSH_PASS="${SRV_SSH_PASS:-}"
DMZ_SSH_USER="${DMZ_SSH_USER:-ubuntu}"
DMZ_SSH_PASS="${DMZ_SSH_PASS:-}"

UPLOAD_FILE="/tmp/siem_upload_${HOST_ID}.bin"

R1_SSH_OPTS="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -o KexAlgorithms=+diffie-hellman-group14-sha1 -o HostKeyAlgorithms=+ssh-rsa -o PubkeyAcceptedAlgorithms=+ssh-rsa"
LINUX_SSH_OPTS="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=4"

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
    rm -f "$UPLOAD_FILE" "/tmp/siem_bad_pw_${HOST_ID}.txt" 2>/dev/null || true
}

trap cleanup EXIT INT TERM

# Prepare 64 KB dummy payload for HTTP POST uploads / SCP backups
dd if=/dev/zero of="$UPLOAD_FILE" bs=1024 count=64 2>/dev/null || true

run_r1_ssh_cmd() {
    user="$1"
    pass="$2"
    cmd="$3"
    if [ -z "$pass" ]; then
        return 0
    fi
    if command -v sshpass >/dev/null 2>&1; then
        # shellcheck disable=SC2086
        SSHPASS="$pass" sshpass -e ssh $R1_SSH_OPTS "${user}@${TARGET_R1}" "$cmd" >/dev/null 2>&1 || true
    else
        log "WARN: sshpass not installed; skipping automated R1 SSH for ${user}"
    fi
}

run_r1_config_audit() {
    if [ -z "$R1_ADMIN_PASS" ] || [ "$RUN_ADMIN_CONFIG_AUDIT" != "1" ]; then
        return 0
    fi
    if ! command -v sshpass >/dev/null 2>&1; then
        return 0
    fi
    log "Admin config-mode audit on R1 (triggers %PARSER-5-CFGLOG_LOGGEDCMD + %SYS-5-CONFIG_I)"
    # Harmless remark add/remove inside NTP-PEERS; zero impact on firewall policy
    # shellcheck disable=SC2086
    printf 'configure terminal\nip access-list standard NTP-PEERS\nremark Workday audit check\nno remark Workday audit check\nend\nexit\n' \
        | SSHPASS="$R1_ADMIN_PASS" sshpass -e ssh -T $R1_SSH_OPTS "${R1_ADMIN_USER}@${TARGET_R1}" >/dev/null 2>&1 || true
}

run_single_typo() {
    if [ "$RUN_SINGLE_TYPO" != "1" ] || ! command -v sshpass >/dev/null 2>&1; then
        return 0
    fi
    log "Simulating single human password typo -> immediate valid login (no QUIET_MODE_ON)"
    # Exactly 1 failed attempt (well below threshold 3/60s), followed by real login
    # shellcheck disable=SC2086
    SSHPASS="TypoPass001!" sshpass -e ssh $R1_SSH_OPTS -o NumberOfPasswordPrompts=1 "${R1_AUDITOR_USER}@${TARGET_R1}" "exit" >/dev/null 2>&1 || true
    sleep 2
    if [ -n "$R1_AUDITOR_PASS" ]; then
        run_r1_ssh_cmd "$R1_AUDITOR_USER" "$R1_AUDITOR_PASS" "show clock"
    elif [ -n "$R1_ADMIN_PASS" ]; then
        run_r1_ssh_cmd "$R1_ADMIN_USER" "$R1_ADMIN_PASS" "show clock"
    fi
}

run_server_ssh_activity() {
    target="$1"
    user="$2"
    pass="$3"
    if [ -n "$pass" ] && command -v sshpass >/dev/null 2>&1; then
        # Real SSH command + SCP upload over allowed TCP 22
        # shellcheck disable=SC2086
        SSHPASS="$pass" sshpass -e ssh $LINUX_SSH_OPTS "${user}@${target}" "uptime; df -h /" >/dev/null 2>&1 || true
        if command -v scp >/dev/null 2>&1; then
            # shellcheck disable=SC2086
            SSHPASS="$pass" sshpass -e scp $LINUX_SSH_OPTS "$UPLOAD_FILE" "${user}@${target}:/tmp/siem_backup_${HOST_ID}.bin" >/dev/null 2>&1 || true
        fi
    else
        # Fallback: lightweight TCP 22 handshake (activates ZBFW TCP 22 audit trail)
        printf 'SSH-2.0-OpenSSH_Client\r\n' | nc -w 2 "$target" 22 >/dev/null 2>&1 || true
    fi
}

probe_closed_port() {
    host="$1"
    port="$2"
    nc -z -w 1 "$host" "$port" >/dev/null 2>&1 || true
}

if [ "$START_OFFSET" -gt 0 ] 2>/dev/null; then
    log "Sleeping START_OFFSET=${START_OFFSET}s"
    sleep "$START_OFFSET"
fi

log "Starting PC-USER workday activity: ROUNDS=${ROUNDS}, DMZ=${DMZ_PER_ROUND}/r, SRV=${SRV_PER_ROUND}/r"

# Legitimate SSH logins BEFORE any brute-force (avoids login block-for 120)
if [ -n "$R1_AUDITOR_PASS" ]; then
    log "Phase 1a: legitimate auditor SSH checks -> ${TARGET_R1}"
    run_r1_ssh_cmd "$R1_AUDITOR_USER" "$R1_AUDITOR_PASS" "show clock"
    sleep 1
    run_r1_ssh_cmd "$R1_AUDITOR_USER" "$R1_AUDITOR_PASS" "show logging | include rate-limit"
    sleep 1
fi

if [ -n "$R1_ADMIN_PASS" ]; then
    log "Phase 1a: legitimate admin SSH + benign config audit -> ${TARGET_R1}"
    run_r1_ssh_cmd "$R1_ADMIN_USER" "$R1_ADMIN_PASS" "show clock"
    sleep 1
    run_r1_config_audit
    sleep 1
fi

round=1
while [ "$round" -le "$ROUNDS" ]; do
    log "Round ${round}/${ROUNDS}: workday bursts (web, files, SSH/SCP) + policy violations"

    # 1. Normal USERS -> DMZ web bursts + periodic asset download
    i=1
    while [ "$i" -le "$DMZ_PER_ROUND" ]; do
        if [ $((i % 4)) -eq 0 ]; then
            # Periodic larger/throttled asset download from DMZ-WEB (fallback cleanly if missing)
            curl -sSk -o /dev/null --limit-rate 32k --max-time 6 "https://${TARGET_DMZ}/siem_asset_256k.bin?u=${HOST_ID}&r=${round}" 2>/dev/null || true
        elif [ $((i % 2)) -eq 1 ]; then
            curl -sS -o /dev/null --max-time 3 "http://${TARGET_DMZ}/?u=${HOST_ID}&r=${round}&i=${i}" 2>/dev/null || true
        else
            curl -sSk -o /dev/null --max-time 3 "https://${TARGET_DMZ}/?u=${HOST_ID}&r=${round}&i=${i}" 2>/dev/null || true
        fi
        # Short intra-burst pause every 4 requests (human browsing rhythm)
        if [ $((i % 4)) -eq 0 ]; then
            sleep 1
        fi
        i=$((i + 1))
    done

    # 2. Normal USERS -> SERVERS workday mix: API, file downloads, throttled download, POST upload, :443, ICMP
    j=1
    while [ "$j" -le "$SRV_PER_ROUND" ]; do
        case $((j % 6)) in
            1)
                curl -sS -o /dev/null --max-time 2 "http://${TARGET_SRV}/api_status.json?u=${HOST_ID}&r=${round}" 2>/dev/null || true
                ;;
            2)
                # Download 128 KB report from PC-SRV
                curl -sS -o /dev/null --max-time 4 "http://${TARGET_SRV}/report_q4.bin?u=${HOST_ID}&r=${round}" 2>/dev/null || true
                ;;
            3)
                # Upload 64 KB file via HTTP POST to PC-SRV
                curl -sS -o /dev/null --max-time 5 -X POST --data-binary "@${UPLOAD_FILE}" "http://${TARGET_SRV}/cgi-bin/upload" 2>/dev/null || true
                ;;
            4)
                # Throttled long download (3-6s session duration in SESS_AUDIT_TRAIL_STOP)
                curl -sS -o /dev/null --limit-rate 48k --max-time 6 "http://${TARGET_SRV}/backup_pkg.bin?u=${HOST_ID}&r=${round}" 2>/dev/null || true
                ;;
            5)
                nc -z -w 2 "$TARGET_SRV" 443 >/dev/null 2>&1 || true
                ;;
            0)
                ping -c 1 -W 1 "$TARGET_SRV" >/dev/null 2>&1 || true
                ;;
        esac
        j=$((j + 1))
    done

    # 3. Legitimate SSH/SCP admin sessions to PC-SRV:22 and DMZ-WEB:22 (every 3 rounds)
    if [ $((round % 3)) -eq 1 ]; then
        run_server_ssh_activity "$TARGET_SRV" "$SRV_SSH_USER" "$SRV_SSH_PASS"
        run_server_ssh_activity "$TARGET_DMZ" "$DMZ_SSH_USER" "$DMZ_SSH_PASS"
    fi

    # 4. Mid-run R1 admin/auditor work + single human typo (all BEFORE Phase 2 brute-force!)
    if [ "$round" -eq 3 ]; then
        run_single_typo
    elif [ "$round" -eq 6 ] || [ "$round" -eq 11 ]; then
        if [ -n "$R1_AUDITOR_PASS" ]; then
            run_r1_ssh_cmd "$R1_AUDITOR_USER" "$R1_AUDITOR_PASS" "show zone-pair security"
        fi
        if [ -n "$R1_ADMIN_PASS" ]; then
            run_r1_ssh_cmd "$R1_ADMIN_USER" "$R1_ADMIN_PASS" "show users"
        fi
    fi

    # 5. Policy violations: closed ports on PC-SRV (ZP-USERS-SERVERS -> DROP_PKT)
    for bad_port in 3306 8080 5432 6379; do
        probe_closed_port "$TARGET_SRV" "$bad_port"
    done

    # Policy violation: Telnet to R1 (ZP-USERS-SELF -> DROP_PKT)
    probe_closed_port "$TARGET_R1" 23

    if [ "$round" -lt "$ROUNDS" ]; then
        pause="$(rand_between "$PAUSE_MIN" "$PAUSE_MAX")"
        # Occasional longer "reading/meeting" pause every 5 rounds for realistic timeline peaks
        if [ $((round % 5)) -eq 0 ]; then
            pause=$((pause + 4))
        fi
        sleep "$pause"
    fi
    round=$((round + 1))
done

# Phase 2: SSH brute-force attack at the very end so QUIET_MODE_ON (120s)
# never interferes with Phase 1 legitimate logins.
if [ "$RUN_BRUTEFORCE" = "1" ]; then
    log "Phase 2: SSH brute-force against ${TARGET_R1} (triggers LOGIN_FAILED + QUIET_MODE_ON)"
    if command -v hydra >/dev/null 2>&1; then
        tmp_pw="/tmp/siem_bad_pw_${HOST_ID}.txt"
        printf 'WrongPass111!\nWrongPass222!\nWrongPass333!\nWrongPass444!\n' > "$tmp_pw"
        hydra -l "$R1_ADMIN_USER" -P "$tmp_pw" -t 1 -W 1 -f "ssh://${TARGET_R1}" >/dev/null 2>&1 || true
        rm -f "$tmp_pw"
    elif command -v sshpass >/dev/null 2>&1; then
        for bad_pw in WrongPass111! WrongPass222! WrongPass333! WrongPass444!; do
            # shellcheck disable=SC2086
            SSHPASS="$bad_pw" sshpass -e ssh $R1_SSH_OPTS -o NumberOfPasswordPrompts=1 "${R1_ADMIN_USER}@${TARGET_R1}" "exit" >/dev/null 2>&1 || true
            sleep 1
        done
    else
        log "WARN: neither hydra nor sshpass installed; cannot automate SSH brute-force"
    fi
fi

log "Finished PC-USER activity."
