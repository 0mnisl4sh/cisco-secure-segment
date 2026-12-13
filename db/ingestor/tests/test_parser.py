"""Unit tests for Cisco IOS 15.9 syslog parser (db/ingestor/syslog_to_pg.py)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

INGESTOR_DIR = Path(__file__).resolve().parents[1]
if str(INGESTOR_DIR) not in sys.path:
    sys.path.insert(0, str(INGESTOR_DIR))

from syslog_to_pg import parse_syslog_line

FIXTURE_PATH = Path(__file__).resolve().parent / "fixtures" / "r1_real.log"


class TestSyslogParser(unittest.TestCase):
    def test_sess_audit_trail_start(self) -> None:
        line = (
            "<190>78: 000093: *Dec 13 2026 10:48:37.380 MSK: "
            "%FW-6-SESS_AUDIT_TRAIL_START: (target:class)-(ZP-OUTSIDE-DMZ:CM-DMZ-WEB):"
            "Start tcp session: initiator (203.0.113.2:41304) -- responder (192.168.20.10:80)"
        )
        ev = parse_syslog_line(line)
        self.assertEqual(ev.seq_no, 93)
        self.assertEqual(ev.facility, "FW")
        self.assertEqual(ev.ios_level, 6)
        self.assertEqual(ev.mnemonic, "SESS_AUDIT_TRAIL_START")
        self.assertEqual(ev.zone_pair_name, "ZP-OUTSIDE-DMZ")
        self.assertEqual(ev.protocol, "tcp")
        self.assertEqual(ev.src_ip, "203.0.113.2")
        self.assertEqual(ev.src_port, 41304)
        self.assertEqual(ev.dst_ip, "192.168.20.10")
        self.assertEqual(ev.dst_port, 80)

    def test_sess_audit_trail_stop_ios159(self) -> None:
        line = (
            "<190>83: 000098: *Dec 13 2026 10:48:38.828 MSK: "
            "%FW-6-SESS_AUDIT_TRAIL: (target:class)-(ZP-OUTSIDE-DMZ:CM-DMZ-WEB):"
            "Stop tcp session: initiator (203.0.113.2:41304) sent 91 bytes "
            "-- responder (192.168.20.10:80) sent 246 bytes"
        )
        ev = parse_syslog_line(line)
        self.assertEqual(ev.seq_no, 98)
        self.assertEqual(ev.mnemonic, "SESS_AUDIT_TRAIL")
        self.assertEqual(ev.zone_pair_name, "ZP-OUTSIDE-DMZ")
        self.assertEqual(ev.src_ip, "203.0.113.2")
        self.assertEqual(ev.dst_port, 80)

    def test_drop_pkt(self) -> None:
        line = (
            "<190>127: 000142: *Dec 13 2026 10:48:54.589 MSK: "
            "%FW-6-DROP_PKT: Dropping tcp session 192.168.20.10:57396 192.168.11.10:3306 "
            "on zone-pair ZP-DMZ-SERVERS class class-default due to  DROP action found "
            "in policy-map with ip ident 55512"
        )
        ev = parse_syslog_line(line)
        self.assertEqual(ev.seq_no, 142)
        self.assertEqual(ev.mnemonic, "DROP_PKT")
        self.assertEqual(ev.zone_pair_name, "ZP-DMZ-SERVERS")
        self.assertEqual(ev.protocol, "tcp")
        self.assertEqual(ev.src_ip, "192.168.20.10")
        self.assertEqual(ev.src_port, 57396)
        self.assertEqual(ev.dst_ip, "192.168.11.10")
        self.assertEqual(ev.dst_port, 3306)

    def test_ipaccesslogp(self) -> None:
        line = (
            "<190>211: 000226: *Dec 13 2026 10:49:31.580 MSK: "
            "%SEC-6-IPACCESSLOGP: list OUTSIDE-IN denied tcp "
            "10.10.10.10(0) -> 203.0.113.3(0), 1 packet"
        )
        ev = parse_syslog_line(line)
        self.assertEqual(ev.facility, "SEC")
        self.assertEqual(ev.mnemonic, "IPACCESSLOGP")
        self.assertEqual(ev.acl_name, "OUTSIDE-IN")
        self.assertEqual(ev.acl_action, "denied")
        self.assertEqual(ev.src_ip, "10.10.10.10")
        self.assertEqual(ev.dst_ip, "203.0.113.3")
        self.assertEqual(ev.protocol, "tcp")

    def test_login_failed_and_quiet_mode(self) -> None:
        line_fail = (
            "<188>272: 000287: *Dec 13 2026 10:50:03.655 MSK: "
            "%SEC_LOGIN-4-LOGIN_FAILED: Login failed [user: auditor] "
            "[Source: 192.168.10.10] [localport: 22] "
            "[Reason: Login Authentication Failed] at 10:50:03 MSK Sun Dec 13 2026"
        )
        ev = parse_syslog_line(line_fail)
        self.assertEqual(ev.facility, "SEC_LOGIN")
        self.assertEqual(ev.mnemonic, "LOGIN_FAILED")
        self.assertEqual(ev.username, "auditor")
        self.assertEqual(ev.src_ip, "192.168.10.10")
        self.assertEqual(ev.dst_port, 22)

        line_qm = (
            "<185>936: 000959: *Dec 13 2026 10:54:38.559 MSK: "
            "%SEC_LOGIN-1-QUIET_MODE_ON: Still timeleft for watching failures is 25 secs, "
            "[user: admin] [Source: 192.168.10.10] [localport: 22] "
            "[Reason: Login Authentication Failed] [ACL: sl_def_acl] at 10:54:38 MSK Sun Dec 13 2026"
        )
        ev2 = parse_syslog_line(line_qm)
        self.assertEqual(ev2.mnemonic, "QUIET_MODE_ON")
        self.assertEqual(ev2.ios_level, 1)
        self.assertEqual(ev2.username, "admin")
        self.assertEqual(ev2.src_ip, "192.168.10.10")

    def test_ssh_and_parser_and_config_events(self) -> None:
        line_ssh = (
            "<189>89: 000104: *Dec 13 2026 10:48:43.632 MSK: "
            "%SSH-5-SSH2_USERAUTH: User 'auditor' authentication for SSH2 Session "
            "from 192.168.10.10 (tty = 0) using crypto cipher 'aes128-ctr', "
            "hmac 'hmac-sha2-256' Succeeded"
        )
        ev = parse_syslog_line(line_ssh)
        self.assertEqual(ev.facility, "SSH")
        self.assertEqual(ev.mnemonic, "SSH2_USERAUTH")
        self.assertEqual(ev.username, "auditor")
        self.assertEqual(ev.src_ip, "192.168.10.10")
        self.assertEqual(ev.dst_port, 22)

        line_cfg = (
            "<189>48: 000063: *Dec 13 2026 10:45:26.746 MSK: "
            "%PARSER-5-CFGLOG_LOGGEDCMD: User:admin  logged command:"
            "logging source-interface GigabitEthernet0/3"
        )
        ev_cfg = parse_syslog_line(line_cfg)
        self.assertEqual(ev_cfg.facility, "PARSER")
        self.assertEqual(ev_cfg.mnemonic, "CFGLOG_LOGGEDCMD")
        self.assertEqual(ev_cfg.username, "admin")

    def test_dot_ntp_prefix_and_sys_clock_tty_events(self) -> None:
        line_dot = (
            "<189>1266: 001379: .Dec 13 2026 11:37:45.309 MSK: "
            "%SEC_LOGIN-5-LOGIN_SUCCESS: Login Success [user: admin] "
            "[Source: UNKNOWN] [localport: 0] at 11:37:45 MSK Sun Dec 13 2026"
        )
        ev = parse_syslog_line(line_dot)
        self.assertEqual(ev.seq_no, 1379)
        self.assertEqual(ev.facility, "SEC_LOGIN")
        self.assertEqual(ev.mnemonic, "LOGIN_SUCCESS")
        self.assertEqual(ev.username, "admin")

        line_clk = (
            "<190>1260: 001348: .Dec 13 2026 11:32:35.452 MSK: "
            "%SYS-6-CLOCKUPDATE: System clock has been updated from 11:32:34 MSK "
            "Sun Dec 13 2026 to 11:32:35 MSK Sun Dec 13 2026, configured from NTP by 185.125.190.56."
        )
        ev_clk = parse_syslog_line(line_clk)
        self.assertEqual(ev_clk.facility, "SYS")
        self.assertEqual(ev_clk.mnemonic, "CLOCKUPDATE")
        self.assertEqual(ev_clk.src_ip, "185.125.190.56")
        self.assertEqual(ev_clk.dst_port, 123)

        line_tty = (
            "<190>1257: 001336: Dec 13 2026 11:28:51.476 MSK: "
            "%SYS-6-TTY_EXPIRE_TIMER: (exec timer expired, tty 0 (0.0.0.0)), user admin"
        )
        ev_tty = parse_syslog_line(line_tty)
        self.assertEqual(ev_tty.facility, "SYS")
        self.assertEqual(ev_tty.mnemonic, "TTY_EXPIRE_TIMER")
        self.assertEqual(ev_tty.username, "admin")
        self.assertIsNone(ev_tty.src_ip)

    def test_unrecognized_line_falls_back_to_other(self) -> None:
        ev = parse_syslog_line("garbage line without cisco header")
        self.assertEqual(ev.facility, "OTHER")
        self.assertEqual(ev.mnemonic, "UNKNOWN")
        self.assertEqual(ev.raw_message, "garbage line without cisco header")

    def test_all_real_fixture_lines_parse_cleanly(self) -> None:
        self.assertTrue(FIXTURE_PATH.exists(), f"Missing fixture: {FIXTURE_PATH}")
        lines = [
            ln for ln in FIXTURE_PATH.read_text(encoding="utf-8").splitlines() if ln.strip()
        ]
        self.assertEqual(len(lines), 1183)
        for idx, line in enumerate(lines, 1):
            ev = parse_syslog_line(line)
            self.assertNotEqual(ev.facility, "OTHER", f"Line {idx} fell back to OTHER: {line}")
            self.assertIsNotNone(ev.seq_no, f"Line {idx} missing seq_no")
            self.assertIsNotNone(ev.occurred_at.tzinfo, f"Line {idx} missing timezone")


if __name__ == "__main__":
    unittest.main()
