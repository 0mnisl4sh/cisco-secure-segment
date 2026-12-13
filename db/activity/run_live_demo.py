#!/usr/bin/env python3
"""One-command live demonstration orchestrator for cisco-secure-segment SIEM.

Connects to the running CML 2.10 lab (`kursovaya-iosv`) via the CML SSH Console
Server, stages the POSIX activity scripts onto all 4 Linux nodes (`PC-SRV`,
`DMZ-WEB`, `ISP`, `PC-USER`), and executes a phased live demonstration so the
audience can watch real Cisco IOSv syslog events, correlated incidents,
evidence, and changelog entries appear in real time in the MaxPatrol-style
web panel (http://127.0.0.1:8000) and pgAdmin 4.

All credentials are loaded strictly from local `.env` / environment variables.

Usage:
  py db/activity/run_live_demo.py                     # ~90s visual defense demo
  py db/activity/run_live_demo.py --profile full      # ~4min 1000+ events run
  py db/activity/run_live_demo.py --with-ingestor     # also spawns syslog_to_pg.py
"""

from __future__ import annotations

import argparse
import base64
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import paramiko

REPO_ROOT = Path(__file__).resolve().parents[2]
ACTIVITY_DIR = Path(__file__).resolve().parent
INGESTOR_SCRIPT = REPO_ROOT / "db" / "ingestor" / "syslog_to_pg.py"

NODES = {
    "isp": ("alpine-0", ACTIVITY_DIR / "gen_isp.sh", "/tmp/gen_isp.sh", "/tmp/demo_isp.log"),
    "user": ("alpine-1", ACTIVITY_DIR / "gen_pc_user.sh", "/tmp/gen_pc_user.sh", "/tmp/demo_user.log"),
    "srv": ("alpine-2", ACTIVITY_DIR / "gen_pc_srv.sh", "/tmp/gen_pc_srv.sh", "/tmp/demo_srv.log"),
    "dmz": ("ubuntu-0", ACTIVITY_DIR / "gen_dmz_web.sh", "/tmp/gen_dmz_web.sh", "/tmp/demo_dmz.log"),
}


def load_dotenv(env_path: Path) -> None:
    if not env_path.exists():
        return
    for raw in env_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


def log(msg: str) -> None:
    ts = time.strftime("%H:%M:%S")
    print(f"[{ts}] {msg}", flush=True)


def _drain(ch: Any, wait: float = 0.4, max_chunks: int = 20) -> str:
    time.sleep(wait)
    out: list[str] = []
    for _ in range(max_chunks):
        if not ch.recv_ready():
            break
        out.append(ch.recv(65535).decode("utf-8", "replace"))
        time.sleep(0.08)
    return "".join(out)


def open_cml_node(
    cml_host: str,
    cml_user: str,
    cml_pass: str,
    lab: str,
    node: str,
    linux_user: str,
    linux_pass: str,
) -> tuple[paramiko.SSHClient, Any]:
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect(
        cml_host,
        port=22,
        username=cml_user,
        password=cml_pass,
        look_for_keys=False,
        allow_agent=False,
        timeout=15,
    )
    ch = client.invoke_shell(width=240, height=50)
    _drain(ch, 0.6)
    ch.send(f"open /{lab}/{node}/0\n")
    _drain(ch, 0.9)
    ch.send("\n")
    out = _drain(ch, 0.6)
    if "login:" in out:
        ch.send(linux_user + "\n")
        out = _drain(ch, 0.8)
        if "Password:" in out:
            ch.send(linux_pass + "\n")
            _drain(ch, 1.0)
    return client, ch


def upload_script(ch: Any, local_path: Path, remote_path: str) -> None:
    raw = local_path.read_bytes().replace(b"\r\n", b"\n")
    b64 = base64.b64encode(raw).decode("ascii")
    ch.send(f"cat << 'EOF_DEMO_B64' | base64 -d > {remote_path}\n")
    for i in range(0, len(b64), 76):
        ch.send(b64[i : i + 76] + "\n")
        time.sleep(0.012)
    ch.send("EOF_DEMO_B64\n")
    time.sleep(0.4)
    ch.send(f"chmod +x {remote_path} && sh -n {remote_path}\n")
    _drain(ch, 0.6)


def fetch_db_counts() -> dict[str, int] | None:
    try:
        import psycopg2
    except ImportError:
        return None

    pw = os.environ.get("SIEM_ADMIN_PASSWORD", "")
    if not pw:
        return None
    try:
        conn = psycopg2.connect(
            host=os.environ.get("PGHOST", "127.0.0.1"),
            port=int(os.environ.get("PGPORT", "5432")),
            dbname=os.environ.get("PGDATABASE", "siem"),
            user=os.environ.get("SIEM_ADMIN_USER", "sec_admin"),
            password=pw,
            connect_timeout=4,
        )
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT 'events',    COUNT(*) FROM siem.events
                UNION ALL SELECT 'incidents', COUNT(*) FROM siem.incidents
                UNION ALL SELECT 'evidence',  COUNT(*) FROM siem.evidence
                UNION ALL SELECT 'changelog', COUNT(*) FROM siem.changelog
                """
            )
            counts = {k: int(v) for k, v in cur.fetchall()}
        conn.close()
        return counts
    except Exception:
        return None


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Live CML traffic & attack demonstration orchestrator for SIEM defense."
    )
    parser.add_argument(
        "--env-file",
        default=str(REPO_ROOT / ".env"),
        help="Path to .env file with CML and DB credentials (default: .env)",
    )
    parser.add_argument(
        "--profile",
        choices=["demo", "full"],
        default="demo",
        help="demo (~90s for live thesis defense) or full (~4min for 1000+ events)",
    )
    parser.add_argument(
        "--skip-upload",
        action="store_true",
        help="Skip re-uploading gen_*.sh scripts if already staged in /tmp/",
    )
    parser.add_argument(
        "--with-ingestor",
        action="store_true",
        help="Automatically spawn db/ingestor/syslog_to_pg.py in background during demo",
    )
    args = parser.parse_args()

    load_dotenv(Path(args.env_file))

    cml_host = os.environ.get("CML_HOST", "192.168.244.128")
    cml_lab = os.environ.get("CML_LAB", "kursovaya-iosv")
    cml_user = os.environ.get("CML_USER", "admin")
    cml_pass = os.environ.get("CML_PASSWORD", "")
    linux_user = os.environ.get("CML_LINUX_USER", "cisco")
    linux_pass = os.environ.get("CML_LINUX_PASSWORD", "cisco")
    r1_admin_pass = os.environ.get("R1_ADMIN_PASS", "")
    r1_auditor_pass = os.environ.get("R1_AUDITOR_PASS", "")

    if not cml_pass:
        print("ERROR: CML_PASSWORD is not set in .env or environment.", file=sys.stderr)
        return 1

    ingestor_proc: subprocess.Popen[bytes] | None = None
    if args.with_ingestor:
        log("Starting live syslog_to_pg.py (UDP 5140 -> PostgreSQL 18)...")
        ingestor_proc = subprocess.Popen(
            [sys.executable, str(INGESTOR_SCRIPT), "--env-file", args.env_file],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        time.sleep(1.5)

    try:
        before = fetch_db_counts()
        if before:
            log(
                f"PostgreSQL siem BEFORE demo: events={before['events']}, "
                f"incidents={before['incidents']}, evidence={before['evidence']}, "
                f"changelog={before['changelog']}"
            )
        else:
            log("Note: DB live counter unavailable (check .env); continuing CML orchestration.")

        # 1. Stage scripts on all 4 CML Linux nodes
        if not args.skip_upload:
            log(f"Staging POSIX activity scripts onto 4 nodes of CML lab '{cml_lab}' ({cml_host})...")
            for role_key, (node_name, local_p, remote_p, _log_p) in NODES.items():
                c, ch = open_cml_node(
                    cml_host, cml_user, cml_pass, cml_lab, node_name, linux_user, linux_pass
                )
                try:
                    if role_key == "user":
                        # Ensure curl & sshpass exist on PC-USER
                        ch.send(
                            f"command -v curl >/dev/null 2>&1 && command -v sshpass >/dev/null 2>&1 "
                            f"|| (echo '{linux_pass}' | sudo -S apk add --no-cache curl sshpass >/dev/null 2>&1)\n"
                        )
                        _drain(ch, 2.0)
                    upload_script(ch, local_p, remote_p)
                    log(f"  Staged {local_p.name} -> {node_name}:{remote_p}")
                finally:
                    c.close()

        # Profile parameters
        if args.profile == "demo":
            srv_env = "ROUNDS=4 PAUSE_MIN=2 PAUSE_MAX=3 LINGER_SECS=45"
            dmz_env = "ROUNDS=4 PAUSE_MIN=2 PAUSE_MAX=4 LINGER_SECS=45"
            isp_env = "ROUNDS=4 WEB_PER_ROUND=6 ATTACK_EVERY=2 PAUSE_MIN=2 PAUSE_MAX=4"
            usr_env = "ROUNDS=4 DMZ_PER_ROUND=5 SRV_PER_ROUND=6 PAUSE_MIN=2 PAUSE_MAX=4"
            wait_secs = 95
        else:
            srv_env = "ROUNDS=15 PAUSE_MIN=2 PAUSE_MAX=8 LINGER_SECS=60"
            dmz_env = "ROUNDS=12 PAUSE_MIN=3 PAUSE_MAX=9 LINGER_SECS=60"
            isp_env = "ROUNDS=15 WEB_PER_ROUND=10 ATTACK_EVERY=3 PAUSE_MIN=2 PAUSE_MAX=8"
            usr_env = "ROUNDS=15 DMZ_PER_ROUND=8 SRV_PER_ROUND=6 PAUSE_MIN=2 PAUSE_MAX=8"
            wait_secs = 260

        # 2. Launch PC-SRV and DMZ-WEB first (listeners + 256 KB asset + violation probes)
        log("Phase 1/4: Starting PC-SRV (HTTP/443/22 listeners + policy violations) & DMZ-WEB (lateral probes)...")
        for key, env_str in [("srv", srv_env), ("dmz", dmz_env)]:
            node_name, _, remote_p, log_p = NODES[key]
            c, ch = open_cml_node(
                cml_host, cml_user, cml_pass, cml_lab, node_name, linux_user, linux_pass
            )
            try:
                cmd = f"echo '{linux_pass}' | sudo -S sh -c '{env_str} nohup sh {remote_p} > {log_p} 2>&1 & echo STARTED'"
                ch.send(cmd + "\n")
                _drain(ch, 1.0)
            finally:
                c.close()

        time.sleep(3)

        # 3. Launch ISP (external web traffic + nmap + hping3 IP spoofing)
        log("Phase 2/4: Starting ISP (external HTTP/HTTPS + nmap scans + hping3 OUTSIDE-IN spoofing)...")
        node_name, _, remote_p, log_p = NODES["isp"]
        c, ch = open_cml_node(
            cml_host, cml_user, cml_pass, cml_lab, node_name, linux_user, linux_pass
        )
        try:
            cmd = f"echo '{linux_pass}' | sudo -S sh -c '{isp_env} nohup sh {remote_p} > {log_p} 2>&1 & echo STARTED'"
            ch.send(cmd + "\n")
            _drain(ch, 1.0)
        finally:
            c.close()

        # 4. Launch PC-USER (workday bursts + admin config audit + single typo + Phase 2 SSH brute-force)
        log("Phase 3/4: Starting PC-USER (workday web/files/SSH + typo + final SSH brute-force -> QUIET_MODE_ON)...")
        node_name, _, remote_p, log_p = NODES["user"]
        c, ch = open_cml_node(
            cml_host, cml_user, cml_pass, cml_lab, node_name, linux_user, linux_pass
        )
        try:
            cmd = (
                f"{usr_env} "
                f"R1_ADMIN_PASS='{r1_admin_pass}' R1_AUDITOR_PASS='{r1_auditor_pass}' "
                f"SRV_SSH_USER='{linux_user}' SRV_SSH_PASS='{linux_pass}' "
                f"DMZ_SSH_USER='{linux_user}' DMZ_SSH_PASS='{linux_pass}' "
                f"nohup sh {remote_p} > {log_p} 2>&1 & echo STARTED"
            )
            ch.send(cmd + "\n")
            _drain(ch, 1.0)
        finally:
            c.close()

        # 5. Live progress monitor while user watches the MaxPatrol web panel & pgAdmin 4
        log(f"Phase 4/4: Demo running (~{wait_secs}s). Watch http://127.0.0.1:8000 (enable 'Авто 10с') or pgAdmin 4!")
        start_t = time.monotonic()
        while True:
            elapsed = int(time.monotonic() - start_t)
            now_cnt = fetch_db_counts()
            if now_cnt and before:
                d_ev = now_cnt["events"] - before["events"]
                d_inc = now_cnt["incidents"] - before["incidents"]
                d_evi = now_cnt["evidence"] - before["evidence"]
                log(
                    f"  Live DB (+{elapsed:3d}s): events={now_cnt['events']} (+{d_ev}) | "
                    f"incidents={now_cnt['incidents']} (+{d_inc}) | "
                    f"evidence={now_cnt['evidence']} (+{d_evi})"
                )
            else:
                log(f"  Elapsed: {elapsed}s / {wait_secs}s...")

            if elapsed >= wait_secs:
                break
            time.sleep(10)

        after = fetch_db_counts()
        log("=== LIVE DEMO COMPLETE ===")
        if before and after:
            log(
                f"Delta: +{after['events'] - before['events']} events, "
                f"+{after['incidents'] - before['incidents']} incidents, "
                f"+{after['evidence'] - before['evidence']} evidence, "
                f"+{after['changelog'] - before['changelog']} changelog"
            )
        return 0
    finally:
        if ingestor_proc is not None:
            log("Stopping child syslog_to_pg.py...")
            ingestor_proc.terminate()
            try:
                ingestor_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                ingestor_proc.kill()


if __name__ == "__main__":
    raise SystemExit(main())
