#!/usr/bin/env python3
"""Lightweight UDP syslog collector for Cisco IOSv (R1).

Receives raw syslog datagrams from R1 (default UDP 0.0.0.0:5140), saves every
raw line verbatim into db/ingestor/tests/fixtures/r1_real.log, and prints live
counters with a breakdown by Cisco IOS mnemonics (%FACILITY-SEV-MNEMONIC).
"""

from __future__ import annotations

import argparse
import re
import signal
import socket
import sys
import time
from collections import Counter
from pathlib import Path

MNEMONIC_RE = re.compile(r"%([A-Z0-9_]+-\d-[A-Z0-9_]+)")

DEFAULT_OUTPUT = Path("db/ingestor/tests/fixtures/r1_real.log")


def extract_mnemonic(line: str) -> str:
    match = MNEMONIC_RE.search(line)
    return f"%{match.group(1)}" if match else "OTHER"


def format_stats(total: int, counts: Counter[str], sources: Counter[str]) -> str:
    ts = time.strftime("%H:%M:%S")
    lines = [f"[{ts}] Total syslog lines: {total}"]
    if sources:
        src_str = ", ".join(f"{ip}={cnt}" for ip, cnt in sources.most_common(5))
        lines.append(f"  Sources: {src_str}")
    for mnemonic, cnt in counts.most_common():
        pct = (cnt / total * 100.0) if total else 0.0
        lines.append(f"  {mnemonic:<36} {cnt:>5} ({pct:5.1f}%)")
    return "\n".join(lines)


def summarize_file(path: Path) -> int:
    if not path.exists():
        print(f"File not found: {path}", file=sys.stderr)
        return 1
    counts: Counter[str] = Counter()
    total = 0
    with path.open("r", encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            line = raw.rstrip("\r\n")
            if not line:
                continue
            total += 1
            counts[extract_mnemonic(line)] += 1

    print(f"Summary for {path}")
    print(f"Total lines: {total}")
    print("-" * 56)
    for mnemonic, cnt in counts.most_common():
        pct = (cnt / total * 100.0) if total else 0.0
        print(f"  {mnemonic:<36} {cnt:>5} ({pct:5.1f}%)")
    return 0


def run_collector(args: argparse.Namespace) -> int:
    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    mode = "a" if args.append else "w"

    counts: Counter[str] = Counter()
    sources: Counter[str] = Counter()
    total = 0

    if args.append and out_path.exists():
        with out_path.open("r", encoding="utf-8", errors="replace") as existing:
            for raw in existing:
                line = raw.rstrip("\r\n")
                if line:
                    total += 1
                    counts[extract_mnemonic(line)] += 1

    stop_requested = False

    def _handle_signal(_signum: int, _frame: object) -> None:
        nonlocal stop_requested
        stop_requested = True

    signal.signal(signal.SIGINT, _handle_signal)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _handle_signal)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((args.host, args.port))
    sock.settimeout(1.0)

    print(
        f"Listening on UDP {args.host}:{args.port} -> {out_path} "
        f"(mode={'append' if args.append else 'overwrite'})",
        flush=True,
    )
    if args.source_ip:
        print(f"Filtering by source IP: {args.source_ip}", flush=True)
    if args.target:
        print(f"Target count: {args.target} lines", flush=True)

    last_report = time.monotonic()
    target_announced = False

    try:
        with out_path.open(mode, encoding="utf-8", newline="\n") as fh:
            while not stop_requested:
                try:
                    data, addr = sock.recvfrom(65535)
                except socket.timeout:
                    if total > 0 and (time.monotonic() - last_report) >= args.stats_interval:
                        print(format_stats(total, counts, sources), flush=True)
                        last_report = time.monotonic()
                    continue
                except OSError:
                    break

                src_ip = addr[0]
                if args.source_ip and src_ip != args.source_ip:
                    continue

                text = data.decode("utf-8", errors="replace")
                for part in text.splitlines():
                    line = part.strip("\r\n")
                    if not line:
                        continue
                    fh.write(line + "\n")
                    total += 1
                    sources[src_ip] += 1
                    counts[extract_mnemonic(line)] += 1
                fh.flush()

                now = time.monotonic()
                if (
                    total == 1
                    or (total % args.stats_every == 0)
                    or (now - last_report) >= args.stats_interval
                ):
                    print(format_stats(total, counts, sources), flush=True)
                    last_report = now

                if args.target and not target_announced and total >= args.target:
                    print(
                        f"=== TARGET REACHED: {total} >= {args.target} lines ===",
                        flush=True,
                    )
                    target_announced = True

                if args.stop_at and total >= args.stop_at:
                    print(
                        f"=== STOP LIMIT REACHED: {total} >= {args.stop_at} lines ===",
                        flush=True,
                    )
                    break
    finally:
        sock.close()

    print("\n=== FINAL SYSLOG SUMMARY ===", flush=True)
    print(format_stats(total, counts, sources), flush=True)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="UDP syslog collector for Cisco IOSv (R1)."
    )
    parser.add_argument(
        "--host", default="0.0.0.0", help="Bind IP address (default: 0.0.0.0)"
    )
    parser.add_argument(
        "--port", type=int, default=5140, help="UDP port (default: 5140)"
    )
    parser.add_argument(
        "--output",
        default=str(DEFAULT_OUTPUT),
        help=f"Output raw log path (default: {DEFAULT_OUTPUT})",
    )
    parser.add_argument(
        "--append",
        action="store_true",
        help="Append to existing output file instead of overwriting",
    )
    parser.add_argument(
        "--source-ip",
        default="",
        help="Optional filter: accept datagrams only from this IP",
    )
    parser.add_argument(
        "--stats-interval",
        type=float,
        default=5.0,
        help="Seconds between live stats prints (default: 5.0)",
    )
    parser.add_argument(
        "--stats-every",
        type=int,
        default=50,
        help="Print stats every N lines (default: 50)",
    )
    parser.add_argument(
        "--target",
        type=int,
        default=1000,
        help="Print banner when line count reaches N (default: 1000)",
    )
    parser.add_argument(
        "--stop-at",
        type=int,
        default=0,
        help="Optional auto-exit after N lines (0 = run until Ctrl+C)",
    )
    parser.add_argument(
        "--summary-only",
        default="",
        help="Analyze an existing log file and exit without listening",
    )
    return parser


def main() -> int:
    args = build_parser().parse_args()
    if args.summary_only:
        return summarize_file(Path(args.summary_only))
    return run_collector(args)


if __name__ == "__main__":
    raise SystemExit(main())
