#!/usr/bin/env python3
"""Cisco IOS 15.9(3)M12 syslog parser and PostgreSQL 18 ingestor for schema siem.

Connects strictly under the least-privilege role `syslog_ingestor` (INSERT-only
on siem.events + SELECT on static reference tables). Credentials are read from
environment variables or a local `.env` file (never hardcoded).

Modes:
  --file <path>   Batch-load a saved raw syslog file (e.g. r1_real.log)
  (default)       Live UDP listener on 0.0.0.0:5140 (configurable via flags/env)
"""

from __future__ import annotations

import argparse
import ipaddress
import os
import re
import signal
import socket
import sys
import time
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

TZ_OFFSETS: dict[str, timezone] = {
    "MSK": timezone(timedelta(hours=3)),
    "UTC": timezone.utc,
    "GMT": timezone.utc,
}

# Cisco IOS 15.9 syslog header:
#   <190>77: 000092: *Dec 13 2026 10:48:24.162 MSK: %FW-6-DROP_PKT: ...
# NTP sync prefix before timestamp: `*` (not synced), `.` (sync lost), or none (synced).
# Also accepts rsyslog-wrapped lines without <PRI> or with single sequence number.
HEADER_RE = re.compile(
    r"^(?:<\d+>)?"
    r"(?:(?P<seq1>\d+):\s+)?"
    r"(?:(?P<seq2>\d+):\s+)?"
    r"[*.]?(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{4}\s+\d{2}:\d{2}:\d{2}(?:\.\d{3})?)\s+"
    r"(?P<tz>[A-Z]{2,5}):\s+"
    r"%(?P<facility>[A-Z0-9_]+)-(?P<level>[0-7])-(?P<mnemonic>[A-Z0-9_]+):\s*"
    r"(?P<body>.*)$"
)

# %FW-6-SESS_AUDIT_TRAIL_START & %FW-6-SESS_AUDIT_TRAIL (Stop session in IOS 15.9)
AUDIT_TRAIL_RE = re.compile(
    r"\(target:class\)-\((?P<zp>[^:]+):[^)]+\):"
    r"(?:Start|Stop)\s+(?P<proto>\w+)\s+session:\s+"
    r"initiator\s+\((?P<src_ip>\d+\.\d+\.\d+\.\d+):(?P<src_port>\d+)\)"
    r".*?responder\s+\((?P<dst_ip>\d+\.\d+\.\d+\.\d+):(?P<dst_port>\d+)\)"
)

# %FW-6-DROP_PKT
DROP_PKT_RE = re.compile(
    r"Dropping\s+(?P<proto>\w+)\s+(?:session|pkt)\s+"
    r"(?P<src_ip>\d+\.\d+\.\d+\.\d+):(?P<src_port>\d+)\s+"
    r"(?P<dst_ip>\d+\.\d+\.\d+\.\d+):(?P<dst_port>\d+)\s+"
    r"on\s+zone-pair\s+(?P<zp>\S+)"
)

# %SEC-6-IPACCESSLOGP (extended ACL, e.g. OUTSIDE-IN)
IPACCESSLOGP_RE = re.compile(
    r"list\s+(?P<acl>\S+)\s+(?P<action>denied|permitted)\s+(?P<proto>\w+)\s+"
    r"(?P<src_ip>\d+\.\d+\.\d+\.\d+)\((?P<src_port>\d+)\)\s*->\s*"
    r"(?P<dst_ip>\d+\.\d+\.\d+\.\d+)\((?P<dst_port>\d+)\)"
)

# %SEC-6-IPACCESSLOGS (standard ACL, e.g. MGMT-ACCESS)
IPACCESSLOGS_RE = re.compile(
    r"list\s+(?P<acl>\S+)\s+(?P<action>denied|permitted)\s+"
    r"(?P<src_ip>\d+\.\d+\.\d+\.\d+)"
)

# %SEC_LOGIN-5-LOGIN_SUCCESS / %SEC_LOGIN-4-LOGIN_FAILED / %SEC_LOGIN-1-QUIET_MODE_ON
SEC_LOGIN_USER_RE = re.compile(r"\[user:\s*(?P<user>[^\]]+)\]")
SEC_LOGIN_SRC_RE = re.compile(r"\[Source:\s*(?P<src_ip>\d+\.\d+\.\d+\.\d+)\]")
SEC_LOGIN_PORT_RE = re.compile(r"\[localport:\s*(?P<port>\d+)\]")

# %SSH-5-SSH2_SESSION / SSH2_USERAUTH / SSH2_CLOSE
SSH_FROM_RE = re.compile(r"from\s+(?P<src_ip>\d+\.\d+\.\d+\.\d+)")
SSH_USER_RE = re.compile(r"[Uu]ser\s+'(?P<user>[^']+)'")

# %PARSER-5-CFGLOG_LOGGEDCMD
PARSER_USER_RE = re.compile(r"User:(?P<user>\S+)")

# %SYS-5-CONFIG_I: Configured from console by admin on vty0 (192.168.10.10)
CONFIG_I_RE = re.compile(
    r"by\s+(?P<user>\S+)\s+on\s+\S+(?:\s+\((?P<src_ip>\d+\.\d+\.\d+\.\d+)\))?"
)

# %SYS-6-LOGOUT: User auditor has exited tty session 578(192.168.10.10)
LOGOUT_RE = re.compile(
    r"User\s+(?P<user>\S+)\s+has\s+exited.*?(?:\((?P<src_ip>\d+\.\d+\.\d+\.\d+)\))?"
)

# %SYS-6-LOGGINGHOST_STARTSTOP: Logging to host 192.168.244.1 port 5140 started
LOGHOST_RE = re.compile(
    r"Logging\s+to\s+host\s+(?P<dst_ip>\d+\.\d+\.\d+\.\d+)\s+port\s+(?P<dst_port>\d+)"
)

# %SYS-6-CLOCKUPDATE: ... configured from NTP by 185.125.190.56.
CLOCKUPDATE_RE = re.compile(r"from\s+NTP\s+by\s+(?P<src_ip>\d+\.\d+\.\d+\.\d+)")

# %SYS-6-TTY_EXPIRE_TIMER: (exec timer expired, tty 0 (0.0.0.0)), user admin
TTY_EXPIRE_RE = re.compile(
    r"tty\s+\d+\s+\((?P<src_ip>\d+\.\d+\.\d+\.\d+)\)\),\s*user\s+(?P<user>\S+)"
)


@dataclass(frozen=True)
class ParsedEvent:
    seq_no: int | None
    occurred_at: datetime
    facility: str
    ios_level: int
    mnemonic: str
    zone_pair_name: str | None = None
    acl_name: str | None = None
    acl_action: str | None = None
    username: str | None = None
    src_ip: str | None = None
    src_port: int | None = None
    dst_ip: str | None = None
    dst_port: int | None = None
    protocol: str | None = None
    raw_message: str = ""


@dataclass(frozen=True)
class AclRuleRef:
    acl_rule_id: int
    acl_name: str
    seq_order: int
    action: str
    network: ipaddress.IPv4Network | ipaddress.IPv6Network


class ReferenceCache:
    """In-memory cache of static reference tables queried under syslog_ingestor."""

    def __init__(self, conn: Any) -> None:
        self.event_types: dict[tuple[str, str], int] = {}
        self.zone_pairs: dict[str, int] = {}
        self.accounts: dict[str, int] = {}
        self.acl_rules: dict[str, list[AclRuleRef]] = {}
        self.other_event_type_id: int = 0
        self.reload(conn)

    def reload(self, conn: Any) -> None:
        self.event_types.clear()
        self.zone_pairs.clear()
        self.accounts.clear()
        self.acl_rules.clear()

        with conn.cursor() as cur:
            cur.execute("SELECT event_type_id, facility, mnemonic FROM siem.event_types")
            for et_id, fac, mnem in cur.fetchall():
                self.event_types[(fac, mnem)] = et_id

            cur.execute("SELECT zone_pair_id, name FROM siem.zone_pairs")
            for zp_id, name in cur.fetchall():
                self.zone_pairs[name] = zp_id

            cur.execute("SELECT account_id, username FROM siem.accounts")
            for acc_id, uname in cur.fetchall():
                self.accounts[uname] = acc_id

            cur.execute(
                "SELECT acl_rule_id, acl_name, seq_order, action, src_network::text "
                "FROM siem.acl_rules ORDER BY acl_name, seq_order"
            )
            for rule_id, acl_name, seq_order, action, net_str in cur.fetchall():
                self.acl_rules.setdefault(acl_name, []).append(
                    AclRuleRef(
                        acl_rule_id=rule_id,
                        acl_name=acl_name,
                        seq_order=seq_order,
                        action=action,
                        network=ipaddress.ip_network(net_str, strict=False),
                    )
                )

        if ("OTHER", "UNKNOWN") not in self.event_types:
            raise RuntimeError("Missing ('OTHER', 'UNKNOWN') row in siem.event_types")
        self.other_event_type_id = self.event_types[("OTHER", "UNKNOWN")]

    def resolve_event_type(self, facility: str, mnemonic: str) -> tuple[int, bool]:
        et_id = self.event_types.get((facility, mnemonic))
        if et_id is not None:
            return et_id, False
        return self.other_event_type_id, True

    def resolve_acl_rule(
        self, acl_name: str | None, src_ip: str | None, action: str | None
    ) -> int | None:
        if not acl_name or not src_ip:
            return None
        rules = self.acl_rules.get(acl_name)
        if not rules:
            return None
        try:
            addr = ipaddress.ip_address(src_ip)
        except ValueError:
            return None
        normalized_action = None
        if action == "denied":
            normalized_action = "deny"
        elif action == "permitted":
            normalized_action = "permit"
        for rule in rules:
            if normalized_action and rule.action != normalized_action:
                continue
            if addr in rule.network:
                return rule.acl_rule_id
        return None


def _parse_timestamp(ts_str: str, tz_name: str) -> datetime:
    tz = TZ_OFFSETS.get(tz_name.upper(), TZ_OFFSETS["MSK"])
    fmt = "%b %d %Y %H:%M:%S.%f" if "." in ts_str else "%b %d %Y %H:%M:%S"
    # Normalize multiple spaces (e.g. "Dec  3 2026 ...")
    normalized = " ".join(ts_str.split())
    return datetime.strptime(normalized, fmt).replace(tzinfo=tz)


def parse_syslog_line(raw_line: str) -> ParsedEvent:
    """Parse one raw Cisco IOS 15.9 syslog line into a structured ParsedEvent."""
    line = raw_line.rstrip("\r\n")
    m = HEADER_RE.match(line)
    if not m:
        return ParsedEvent(
            seq_no=None,
            occurred_at=datetime.now(TZ_OFFSETS["MSK"]),
            facility="OTHER",
            ios_level=6,
            mnemonic="UNKNOWN",
            raw_message=line,
        )

    # IOS sends `<PRI>udp_seq: ios_seq: *timestamp ...`; prefer service sequence-numbers (seq2)
    seq2 = m.group("seq2")
    seq1 = m.group("seq1")
    seq_no = int(seq2) if seq2 is not None else (int(seq1) if seq1 is not None else None)
    occurred_at = _parse_timestamp(m.group("ts"), m.group("tz"))
    facility = m.group("facility")
    ios_level = int(m.group("level"))
    mnemonic = m.group("mnemonic")
    body = m.group("body")

    zone_pair_name: str | None = None
    acl_name: str | None = None
    acl_action: str | None = None
    username: str | None = None
    src_ip: str | None = None
    src_port: int | None = None
    dst_ip: str | None = None
    dst_port: int | None = None
    protocol: str | None = None

    if facility == "FW" and mnemonic in ("SESS_AUDIT_TRAIL_START", "SESS_AUDIT_TRAIL"):
        bm = AUDIT_TRAIL_RE.search(body)
        if bm:
            zone_pair_name = bm.group("zp")
            protocol = bm.group("proto").lower()
            src_ip = bm.group("src_ip")
            src_port = int(bm.group("src_port"))
            dst_ip = bm.group("dst_ip")
            dst_port = int(bm.group("dst_port"))

    elif facility == "FW" and mnemonic == "DROP_PKT":
        bm = DROP_PKT_RE.search(body)
        if bm:
            protocol = bm.group("proto").lower()
            src_ip = bm.group("src_ip")
            src_port = int(bm.group("src_port"))
            dst_ip = bm.group("dst_ip")
            dst_port = int(bm.group("dst_port"))
            zone_pair_name = bm.group("zp")

    elif facility == "SEC" and mnemonic == "IPACCESSLOGP":
        bm = IPACCESSLOGP_RE.search(body)
        if bm:
            acl_name = bm.group("acl")
            acl_action = bm.group("action")
            protocol = bm.group("proto").lower()
            src_ip = bm.group("src_ip")
            src_port = int(bm.group("src_port"))
            dst_ip = bm.group("dst_ip")
            dst_port = int(bm.group("dst_port"))

    elif facility == "SEC" and mnemonic == "IPACCESSLOGS":
        bm = IPACCESSLOGS_RE.search(body)
        if bm:
            acl_name = bm.group("acl")
            acl_action = bm.group("action")
            src_ip = bm.group("src_ip")

    elif facility == "SEC_LOGIN" and mnemonic in ("LOGIN_SUCCESS", "LOGIN_FAILED", "QUIET_MODE_ON"):
        um = SEC_LOGIN_USER_RE.search(body)
        if um:
            username = um.group("user").strip()
        sm = SEC_LOGIN_SRC_RE.search(body)
        if sm:
            src_ip = sm.group("src_ip")
        pm = SEC_LOGIN_PORT_RE.search(body)
        if pm:
            port_val = int(pm.group("port"))
            if port_val > 0:
                dst_port = port_val
                protocol = "tcp"

    elif facility == "SSH" and mnemonic in ("SSH2_SESSION", "SSH2_USERAUTH", "SSH2_CLOSE"):
        sm = SSH_FROM_RE.search(body)
        if sm:
            src_ip = sm.group("src_ip")
        um = SSH_USER_RE.search(body)
        if um:
            username = um.group("user").strip()
        dst_port = 22
        protocol = "tcp"

    elif facility == "PARSER" and mnemonic == "CFGLOG_LOGGEDCMD":
        um = PARSER_USER_RE.search(body)
        if um:
            username = um.group("user").strip()

    elif facility == "SYS" and mnemonic == "CONFIG_I":
        cm = CONFIG_I_RE.search(body)
        if cm:
            username = cm.group("user").strip()
            if cm.group("src_ip"):
                src_ip = cm.group("src_ip")

    elif facility == "SYS" and mnemonic == "LOGOUT":
        lm = LOGOUT_RE.search(body)
        if lm:
            username = lm.group("user").strip()
            if lm.group("src_ip"):
                src_ip = lm.group("src_ip")

    elif facility == "SYS" and mnemonic == "LOGGINGHOST_STARTSTOP":
        hm = LOGHOST_RE.search(body)
        if hm:
            dst_ip = hm.group("dst_ip")
            port_val = int(hm.group("dst_port"))
            if port_val > 0:
                dst_port = port_val
            protocol = "udp"

    elif facility == "SYS" and mnemonic == "CLOCKUPDATE":
        cm = CLOCKUPDATE_RE.search(body)
        if cm:
            src_ip = cm.group("src_ip")
            dst_port = 123
            protocol = "udp"

    elif facility == "SYS" and mnemonic == "TTY_EXPIRE_TIMER":
        tm = TTY_EXPIRE_RE.search(body)
        if tm:
            username = tm.group("user").strip()
            if tm.group("src_ip") != "0.0.0.0":
                src_ip = tm.group("src_ip")

    return ParsedEvent(
        seq_no=seq_no,
        occurred_at=occurred_at,
        facility=facility,
        ios_level=ios_level,
        mnemonic=mnemonic,
        zone_pair_name=zone_pair_name,
        acl_name=acl_name,
        acl_action=acl_action,
        username=username,
        src_ip=src_ip,
        src_port=src_port,
        dst_ip=dst_ip,
        dst_port=dst_port,
        protocol=protocol,
        raw_message=line,
    )


def load_dotenv(env_file: Path) -> None:
    """Minimal stdlib .env loader (does not overwrite existing env vars)."""
    if not env_file.exists():
        return
    for raw in env_file.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip().strip('"').strip("'")
        os.environ.setdefault(key, val)


def connect_db() -> Any:
    import psycopg2

    host = os.environ.get("PGHOST", "127.0.0.1")
    port = int(os.environ.get("PGPORT", "5432"))
    dbname = os.environ.get("PGDATABASE", "siem")
    user = os.environ.get("SIEM_INGESTOR_USER", "syslog_ingestor")
    password = os.environ.get("SIEM_INGESTOR_PASSWORD", "")
    if not password:
        raise RuntimeError(
            "SIEM_INGESTOR_PASSWORD is not set (configure .env or environment variable)."
        )
    conn = psycopg2.connect(
        host=host,
        port=port,
        dbname=dbname,
        user=user,
        password=password,
        connect_timeout=5,
        application_name="syslog_to_pg",
    )
    conn.autocommit = False
    return conn


INSERT_SQL = """
INSERT INTO siem.events (
    seq_no,
    occurred_at,
    event_type_id,
    zone_pair_id,
    acl_rule_id,
    account_id,
    src_ip,
    src_port,
    dst_ip,
    dst_port,
    protocol,
    raw_message
) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
"""


def insert_event(cur: Any, cache: ReferenceCache, ev: ParsedEvent) -> bool:
    """Insert one ParsedEvent into siem.events. Returns True if mapped to OTHER."""
    event_type_id, is_other = cache.resolve_event_type(ev.facility, ev.mnemonic)
    zone_pair_id = cache.zone_pairs.get(ev.zone_pair_name) if ev.zone_pair_name else None
    acl_rule_id = cache.resolve_acl_rule(ev.acl_name, ev.src_ip, ev.acl_action)
    account_id = cache.accounts.get(ev.username) if ev.username else None

    cur.execute(
        INSERT_SQL,
        (
            ev.seq_no,
            ev.occurred_at,
            event_type_id,
            zone_pair_id,
            acl_rule_id,
            account_id,
            ev.src_ip,
            ev.src_port,
            ev.dst_ip,
            ev.dst_port,
            ev.protocol,
            ev.raw_message,
        ),
    )
    return is_other


def ingest_file(path: Path) -> int:
    if not path.exists():
        print(f"File not found: {path}", file=sys.stderr)
        return 1

    conn = connect_db()
    try:
        cache = ReferenceCache(conn)
        counts: Counter[str] = Counter()
        total = 0
        other_cnt = 0

        with path.open("r", encoding="utf-8", errors="replace") as fh, conn.cursor() as cur:
            for raw in fh:
                line = raw.rstrip("\r\n")
                if not line:
                    continue
                ev = parse_syslog_line(line)
                is_other = insert_event(cur, cache, ev)
                total += 1
                if is_other:
                    other_cnt += 1
                    counts["OTHER/UNKNOWN"] += 1
                else:
                    counts[f"%{ev.facility}-{ev.ios_level}-{ev.mnemonic}"] += 1
        conn.commit()
    finally:
        conn.close()

    pct_other = (other_cnt / total * 100.0) if total else 0.0
    print(f"Ingested {total} lines from {path} (OTHER: {other_cnt} / {pct_other:.2f}%)")
    for key, cnt in counts.most_common():
        print(f"  {key:<36} {cnt:>5}")
    return 0


def run_udp_daemon(host: str, port: int) -> int:
    import psycopg2

    stop_requested = False

    def _on_signal(_signum: int, _frame: object) -> None:
        nonlocal stop_requested
        stop_requested = True

    signal.signal(signal.SIGINT, _on_signal)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _on_signal)

    conn = connect_db()
    cache = ReferenceCache(conn)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((host, port))
    sock.settimeout(1.0)

    print(f"syslog_to_pg listening on UDP {host}:{port} -> PostgreSQL siem.events", flush=True)
    ingested = 0

    try:
        while not stop_requested:
            try:
                data, _addr = sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break

            lines = [ln.strip("\r\n") for ln in data.decode("utf-8", errors="replace").splitlines() if ln.strip()]
            if not lines:
                continue

            for attempt in range(2):
                try:
                    with conn.cursor() as cur:
                        for ln in lines:
                            ev = parse_syslog_line(ln)
                            insert_event(cur, cache, ev)
                            ingested += 1
                    conn.commit()
                    break
                except (psycopg2.OperationalError, psycopg2.InterfaceError) as exc:
                    print(f"DB connection lost ({exc}); reconnecting...", file=sys.stderr, flush=True)
                    try:
                        conn.close()
                    except Exception:
                        pass
                    time.sleep(2.0)
                    conn = connect_db()
                    cache.reload(conn)
                    if attempt == 1:
                        print("Failed to insert batch after reconnect.", file=sys.stderr, flush=True)

            if ingested % 50 == 0:
                print(f"Live ingested total: {ingested}", flush=True)
    finally:
        sock.close()
        try:
            conn.close()
        except Exception:
            pass

    print(f"Stopped cleanly. Total live ingested: {ingested}", flush=True)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Cisco IOS syslog parser & PostgreSQL 18 ingestor (role: syslog_ingestor)."
    )
    parser.add_argument(
        "--env-file",
        default=".env",
        help="Path to .env file with DB credentials (default: .env)",
    )
    parser.add_argument(
        "--file",
        default="",
        help="Batch-load a raw syslog file instead of starting the UDP daemon",
    )
    parser.add_argument(
        "--host",
        default="",
        help="UDP bind address in daemon mode (default: SYSLOG_BIND_HOST or 0.0.0.0)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=0,
        help="UDP port in daemon mode (default: SYSLOG_BIND_PORT or 5140)",
    )
    return parser


def main() -> int:
    args = build_parser().parse_args()
    load_dotenv(Path(args.env_file))

    if args.file:
        return ingest_file(Path(args.file))

    host = args.host or os.environ.get("SYSLOG_BIND_HOST", "0.0.0.0")
    port = args.port or int(os.environ.get("SYSLOG_BIND_PORT", "5140"))
    return run_udp_daemon(host, port)


if __name__ == "__main__":
    raise SystemExit(main())
