#!/usr/bin/env python3
"""MaxPatrol-style SIEM web panel for cisco-secure-segment (PostgreSQL 18).

Authenticates directly against PostgreSQL 18 using real RBAC roles:
  - auditor -> DB role `sec_analyst` (SELECT on siem.v_* views + SECURITY DEFINER functions)
  - admin   -> DB role `sec_admin`   (full schema owner, can edit siem.detection_rules)

Run:
  python db/webapp/app.py
  (listens on http://127.0.0.1:8000 by default)
"""

from __future__ import annotations

import os
import secrets
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, Iterator

import psycopg2
from flask import Flask, jsonify, render_template, request, session
from psycopg2 import errors as pg_errors
from psycopg2.extras import RealDictCursor

REPO_ROOT = Path(__file__).resolve().parents[2]


def load_dotenv(env_path: Path) -> None:
    if not env_path.exists():
        return
    for raw in env_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        os.environ.setdefault(key.strip(), val.strip().strip('"').strip("'"))


load_dotenv(REPO_ROOT / ".env")

ACCOUNT_TO_ROLE: dict[str, str] = {
    "auditor": os.environ.get("SIEM_ANALYST_USER", "sec_analyst"),
    "admin": os.environ.get("SIEM_ADMIN_USER", "sec_admin"),
}

app = Flask(__name__, template_folder="templates", static_folder="static")
app.secret_key = os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32)


def _db_params(db_user: str, db_password: str) -> dict[str, Any]:
    return {
        "host": os.environ.get("PGHOST", "127.0.0.1"),
        "port": int(os.environ.get("PGPORT", "5432")),
        "dbname": os.environ.get("PGDATABASE", "siem"),
        "user": db_user,
        "password": db_password,
        "connect_timeout": 5,
        "application_name": f"siem_webapp_{db_user}",
    }


def _role_password(username: str) -> str:
    if username == "admin":
        return os.environ.get("SIEM_ADMIN_PASSWORD", "")
    if username == "auditor":
        return os.environ.get("SIEM_ANALYST_PASSWORD", "")
    return ""


@contextmanager
def get_db_conn() -> Iterator[Any]:
    username = session.get("username")
    if username not in ACCOUNT_TO_ROLE:
        raise PermissionError("Not authenticated")
    db_user = ACCOUNT_TO_ROLE[username]
    db_password = _role_password(username)
    conn = psycopg2.connect(**_db_params(db_user, db_password))
    try:
        yield conn
    finally:
        conn.close()


def _serialize(obj: Any) -> Any:
    if isinstance(obj, datetime):
        return obj.isoformat()
    if isinstance(obj, list):
        return [_serialize(x) for x in obj]
    if isinstance(obj, dict):
        return {k: _serialize(v) for k, v in obj.items()}
    return obj


def _require_auth() -> tuple[Any, int] | None:
    if session.get("username") not in ACCOUNT_TO_ROLE:
        return jsonify({"error": "Требуется вход в систему (auditor или admin)."}), 401
    return None


@app.get("/")
def index() -> str:
    return render_template("index.html")


@app.get("/api/me")
def api_me() -> Any:
    username = session.get("username")
    if username not in ACCOUNT_TO_ROLE:
        return jsonify({"authenticated": False})
    try:
        with get_db_conn() as conn, conn.cursor() as cur:
            cur.execute("SELECT current_user, current_database(), now()")
            db_user, db_name, srv_now = cur.fetchone()
        return jsonify(
            {
                "authenticated": True,
                "username": username,
                "db_role": db_user,
                "database": db_name,
                "can_edit_rules": username == "admin",
                "server_time": srv_now.isoformat(),
            }
        )
    except Exception as exc:
        session.clear()
        return jsonify({"authenticated": False, "error": str(exc)}), 401


@app.post("/api/login")
def api_login() -> Any:
    payload = request.get_json(silent=True) or {}
    username = str(payload.get("username", "")).strip().lower()
    password = str(payload.get("password", ""))

    if username not in ACCOUNT_TO_ROLE:
        return jsonify({"error": "Неизвестная учётная запись. Используйте auditor или admin."}), 400

    db_role = ACCOUNT_TO_ROLE[username]
    expected_pw = _role_password(username)

    # Verify password by opening a real PostgreSQL connection as the target RBAC role
    if not password:
        return jsonify({"error": "Введите пароль роли PostgreSQL из файла .env."}), 400
    if expected_pw and password != expected_pw:
        return jsonify({"error": f"Неверный пароль для {username} ({db_role})."}), 401

    try:
        conn = psycopg2.connect(**_db_params(db_role, password))
        with conn.cursor() as cur:
            cur.execute("SELECT current_user")
            actual_user = cur.fetchone()[0]
        conn.close()
    except psycopg2.OperationalError as exc:
        return jsonify({"error": f"Ошибка аутентификации PostgreSQL: {exc}"}), 401

    session["username"] = username
    return jsonify(
        {
            "authenticated": True,
            "username": username,
            "db_role": actual_user,
            "can_edit_rules": username == "admin",
        }
    )


@app.post("/api/logout")
def api_logout() -> Any:
    session.clear()
    return jsonify({"authenticated": False})


@app.get("/api/events")
def api_events() -> Any:
    err = _require_auth()
    if err:
        return err

    category = request.args.get("category", "all").strip().lower()
    q = request.args.get("q", "").strip()
    limit = min(max(int(request.args.get("limit", "200")), 1), 1000)
    offset = max(int(request.args.get("offset", "0")), 0)

    where_clauses: list[str] = []
    params: list[Any] = []

    if category == "drop":
        where_clauses.append("mnemonic = 'DROP_PKT'")
    elif category == "acl":
        where_clauses.append("mnemonic LIKE 'IPACCESSLOG%'")
    elif category == "ssh":
        where_clauses.append("(facility IN ('SEC_LOGIN', 'SSH') OR mnemonic = 'LOGOUT')")
    elif category == "config":
        where_clauses.append("mnemonic IN ('CFGLOG_LOGGEDCMD', 'CONFIG_I', 'CONFIG_WRITING', 'CONFIG_WRITTEN', 'LOGGINGHOST_STARTSTOP')")
    elif category == "audit":
        where_clauses.append("mnemonic IN ('SESS_AUDIT_TRAIL_START', 'SESS_AUDIT_TRAIL')")

    if q:
        where_clauses.append(
            "("
            "mnemonic ILIKE %s OR facility ILIKE %s OR "
            "COALESCE(host(src_ip), '') ILIKE %s OR COALESCE(host(dst_ip), '') ILIKE %s OR "
            "COALESCE(zone_pair_name, '') ILIKE %s OR COALESCE(acl_name, '') ILIKE %s OR "
            "COALESCE(account_username, '') ILIKE %s OR raw_message ILIKE %s"
            ")"
        )
        like_q = f"%{q}%"
        params.extend([like_q] * 8)

    where_sql = ("WHERE " + " AND ".join(where_clauses)) if where_clauses else ""

    with get_db_conn() as conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        # Category counters for chips
        cur.execute(
            """
            SELECT
                COUNT(*) AS all_cnt,
                COUNT(*) FILTER (WHERE mnemonic = 'DROP_PKT') AS drop_cnt,
                COUNT(*) FILTER (WHERE mnemonic LIKE 'IPACCESSLOG%') AS acl_cnt,
                COUNT(*) FILTER (WHERE facility IN ('SEC_LOGIN', 'SSH') OR mnemonic = 'LOGOUT') AS ssh_cnt,
                COUNT(*) FILTER (WHERE mnemonic IN ('CFGLOG_LOGGEDCMD', 'CONFIG_I', 'CONFIG_WRITING', 'CONFIG_WRITTEN', 'LOGGINGHOST_STARTSTOP')) AS config_cnt,
                COUNT(*) FILTER (WHERE mnemonic IN ('SESS_AUDIT_TRAIL_START', 'SESS_AUDIT_TRAIL')) AS audit_cnt
            FROM siem.v_events_enriched
            """
        )
        counters = dict(cur.fetchone())

        # Filtered total
        cur.execute(f"SELECT COUNT(*) AS cnt FROM siem.v_events_enriched {where_sql}", params)
        filtered_total = cur.fetchone()["cnt"]

        # Events page
        cur.execute(
            f"""
            SELECT
                event_id, seq_no, occurred_at, facility, mnemonic, ios_level, base_risk,
                zone_pair_name, policy_map, acl_name, acl_action, account_username,
                host(src_ip) AS src_ip, src_zone, src_port,
                host(dst_ip) AS dst_ip, dst_zone, dst_port,
                protocol, raw_message
            FROM siem.v_events_enriched
            {where_sql}
            ORDER BY occurred_at DESC, event_id DESC
            LIMIT %s OFFSET %s
            """,
            params + [limit, offset],
        )
        rows = [dict(r) for r in cur.fetchall()]

        # Map linked incident IDs for visible rows via v_incident_evidence
        event_ids = [r["event_id"] for r in rows]
        inc_map: dict[int, list[int]] = {}
        if event_ids:
            cur.execute(
                """
                SELECT event_id, array_agg(DISTINCT incident_id ORDER BY incident_id) AS inc_ids
                FROM siem.v_incident_evidence
                WHERE event_id = ANY(%s)
                GROUP BY event_id
                """,
                (event_ids,),
            )
            for item in cur.fetchall():
                inc_map[item["event_id"]] = item["inc_ids"]

        for r in rows:
            r["incident_ids"] = inc_map.get(r["event_id"], [])

        # Timeline histogram (date_trunc + generate_series over the last 35 minutes of data)
        cur.execute(
            """
            WITH bounds AS (
                SELECT
                    date_trunc('minute', MIN(occurred_at)) AS min_ts,
                    date_trunc('minute', MAX(occurred_at)) AS max_ts
                FROM siem.v_events_enriched
            ),
            series AS (
                SELECT generate_series(
                    GREATEST(b.min_ts, b.max_ts - interval '40 minutes'),
                    b.max_ts,
                    interval '1 minute'
                ) AS bucket
                FROM bounds b
                WHERE b.min_ts IS NOT NULL
            ),
            agg AS (
                SELECT
                    date_trunc('minute', occurred_at) AS bucket,
                    COUNT(*) AS total,
                    COUNT(*) FILTER (WHERE base_risk >= 25) AS alerts
                FROM siem.v_events_enriched
                GROUP BY 1
            )
            SELECT
                to_char(s.bucket AT TIME ZONE 'Europe/Moscow', 'HH24:MI') AS label,
                COALESCE(a.total, 0) AS total,
                COALESCE(a.alerts, 0) AS alerts
            FROM series s
            LEFT JOIN agg a ON a.bucket = s.bucket
            ORDER BY s.bucket
            """
        )
        histogram = [dict(r) for r in cur.fetchall()]

    return jsonify(
        _serialize(
            {
                "counters": counters,
                "filtered_total": filtered_total,
                "events": rows,
                "histogram": histogram,
            }
        )
    )


@app.get("/api/incidents")
def api_incidents() -> Any:
    err = _require_auth()
    if err:
        return err

    with get_db_conn() as conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute(
            """
            SELECT
                incident_id, rule_name, severity, status,
                host(src_ip) AS src_ip, src_zone, assigned_to,
                opened_at, closed_at,
                evidence_count, active_evidence_count, risk_score, raw_risk_sum
            FROM siem.v_incidents_summary
            ORDER BY
                CASE status WHEN 'open' THEN 1 WHEN 'investigating' THEN 2 ELSE 3 END,
                risk_score DESC,
                raw_risk_sum DESC,
                incident_id DESC
            """
        )
        items = [dict(r) for r in cur.fetchall()]

    open_count = sum(1 for i in items if i["status"] != "closed")
    return jsonify(_serialize({"incidents": items, "open_count": open_count}))


@app.get("/api/incidents/<int:incident_id>")
def api_incident_detail(incident_id: int) -> Any:
    err = _require_auth()
    if err:
        return err

    with get_db_conn() as conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute(
            """
            SELECT
                incident_id, rule_name, severity, status,
                host(src_ip) AS src_ip, src_zone, assigned_to,
                opened_at, closed_at,
                evidence_count, active_evidence_count, risk_score, raw_risk_sum
            FROM siem.v_incidents_summary
            WHERE incident_id = %s
            """,
            (incident_id,),
        )
        inc = cur.fetchone()
        if not inc:
            return jsonify({"error": f"Инцидент #{incident_id} не найден."}), 404

        cur.execute(
            """
            SELECT
                incident_id, event_id, added_by, verdict, risk_points, reason, added_at,
                seq_no, occurred_at, facility, mnemonic,
                host(src_ip) AS src_ip, host(dst_ip) AS dst_ip, dst_port,
                zone_pair_name, raw_message
            FROM siem.v_incident_evidence
            WHERE incident_id = %s
            ORDER BY occurred_at DESC, event_id DESC
            """,
            (incident_id,),
        )
        evidence = [dict(r) for r in cur.fetchall()]

        cur.execute(
            """
            SELECT change_id, incident_id, changed_by, old_status, new_status, comment, changed_at
            FROM siem.v_incident_changelog
            WHERE incident_id = %s
            ORDER BY changed_at ASC, change_id ASC
            """,
            (incident_id,),
        )
        changelog = [dict(r) for r in cur.fetchall()]

    return jsonify(
        _serialize(
            {
                "incident": dict(inc),
                "evidence": evidence,
                "changelog": changelog,
            }
        )
    )


@app.post("/api/incidents/<int:incident_id>/status")
def api_incident_status(incident_id: int) -> Any:
    err = _require_auth()
    if err:
        return err

    payload = request.get_json(silent=True) or {}
    new_status = str(payload.get("status", "")).strip().lower()
    comment = str(payload.get("comment", "")).strip() or "Обновлено через веб-панель SIEM"
    assigned = payload.get("assigned_to")
    assigned_str = str(assigned).strip() if assigned else None

    try:
        with get_db_conn() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT siem.fn_update_incident_status(%s, %s, %s, %s)",
                (incident_id, new_status, comment, assigned_str),
            )
            conn.commit()
    except psycopg2.Error as exc:
        return jsonify({"error": exc.pgerror or str(exc)}), 400

    return api_incident_detail(incident_id)


@app.post("/api/incidents/<int:incident_id>/evidence")
def api_attach_evidence(incident_id: int) -> Any:
    err = _require_auth()
    if err:
        return err

    payload = request.get_json(silent=True) or {}
    try:
        event_id = int(payload.get("event_id", 0))
    except (TypeError, ValueError):
        return jsonify({"error": "Некорректный event_id."}), 400
    verdict = str(payload.get("verdict", "supporting")).strip().lower()
    risk_raw = payload.get("risk_points")
    risk_points = int(risk_raw) if risk_raw not in (None, "") else None
    reason = str(payload.get("reason", "")).strip() or "Прикреплено аналитиком через веб-панель"

    try:
        with get_db_conn() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT siem.fn_attach_evidence(%s, %s, %s, %s::smallint, %s)",
                (incident_id, event_id, verdict, risk_points, reason),
            )
            conn.commit()
    except psycopg2.Error as exc:
        return jsonify({"error": exc.pgerror or str(exc)}), 400

    return api_incident_detail(incident_id)


@app.patch("/api/incidents/<int:incident_id>/evidence/<int:event_id>")
def api_set_evidence_verdict(incident_id: int, event_id: int) -> Any:
    err = _require_auth()
    if err:
        return err

    payload = request.get_json(silent=True) or {}
    verdict = str(payload.get("verdict", "")).strip().lower()
    risk_raw = payload.get("risk_points")
    risk_points = int(risk_raw) if risk_raw not in (None, "") else None
    reason = payload.get("reason")
    reason_str = str(reason).strip() if reason else None

    try:
        with get_db_conn() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT siem.fn_set_evidence_verdict(%s, %s, %s, %s::smallint, %s)",
                (incident_id, event_id, verdict, risk_points, reason_str),
            )
            conn.commit()
    except psycopg2.Error as exc:
        return jsonify({"error": exc.pgerror or str(exc)}), 400

    return api_incident_detail(incident_id)


@app.get("/api/assets")
def api_assets() -> Any:
    err = _require_auth()
    if err:
        return err

    with get_db_conn() as conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute(
            """
            SELECT
                host_id, hostname, cml_node, os, role,
                interface_id, if_name, ip_address::text AS ip_address,
                nat_mode, urpf_mode, zone_name, zone_subnet::text AS zone_subnet
            FROM siem.v_assets_inventory
            """
        )
        rows = cur.fetchall()

        cur.execute(
            """
            SELECT
                host(src_ip) AS src_ip, src_zone, suspicious_events, drop_events,
                acl_deny_events, login_fail_events, incidents_total, incidents_open,
                max_risk_score, cumulative_risk_sum, first_seen, last_seen
            FROM siem.v_top_attackers
            LIMIT 12
            """
        )
        attackers = [dict(r) for r in cur.fetchall()]

    hosts_map: dict[int, dict[str, Any]] = {}
    for r in rows:
        hid = r["host_id"]
        if hid not in hosts_map:
            hosts_map[hid] = {
                "host_id": hid,
                "hostname": r["hostname"],
                "cml_node": r["cml_node"],
                "os": r["os"],
                "role": r["role"],
                "interfaces": [],
            }
        if r["interface_id"] is not None:
            hosts_map[hid]["interfaces"].append(
                {
                    "interface_id": r["interface_id"],
                    "if_name": r["if_name"],
                    "ip_address": r["ip_address"],
                    "nat_mode": r["nat_mode"],
                    "urpf_mode": r["urpf_mode"],
                    "zone_name": r["zone_name"],
                    "zone_subnet": r["zone_subnet"],
                }
            )

    return jsonify(_serialize({"hosts": list(hosts_map.values()), "top_attackers": attackers}))


@app.get("/api/policies")
def api_policies() -> Any:
    err = _require_auth()
    if err:
        return err

    with get_db_conn() as conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute("SELECT * FROM siem.v_zone_security_matrix")
        matrix = [dict(r) for r in cur.fetchall()]

        cur.execute(
            """
            SELECT acl_rule_id, acl_name, seq_order, action,
                   src_network::text AS src_network, dst_port, log_enabled, description
            FROM siem.v_acl_rules
            """
        )
        acl_rules = [dict(r) for r in cur.fetchall()]

        cur.execute("SELECT * FROM siem.v_detection_rules")
        detection_rules = [dict(r) for r in cur.fetchall()]

    return jsonify(
        _serialize(
            {
                "matrix": matrix,
                "acl_rules": acl_rules,
                "detection_rules": detection_rules,
                "can_edit_rules": session.get("username") == "admin",
            }
        )
    )


@app.patch("/api/detection-rules/<int:rule_id>")
def api_update_detection_rule(rule_id: int) -> Any:
    err = _require_auth()
    if err:
        return err

    payload = request.get_json(silent=True) or {}
    fields: list[str] = []
    values: list[Any] = []

    if "threshold" in payload:
        fields.append("threshold = %s")
        values.append(int(payload["threshold"]))
    if "window_sec" in payload:
        fields.append("window_sec = %s")
        values.append(int(payload["window_sec"]))
    if "risk_weight" in payload:
        fields.append("risk_weight = %s")
        values.append(int(payload["risk_weight"]))
    if "enabled" in payload:
        fields.append("enabled = %s")
        values.append(bool(payload["enabled"]))

    if not fields:
        return jsonify({"error": "Нет полей для обновления."}), 400

    values.append(rule_id)

    try:
        # Intentionally executed directly under the logged-in PostgreSQL role
        # so sec_analyst hits real DB-level RBAC (SQLSTATE 42501: insufficient_privilege)
        with get_db_conn() as conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute(
                f"UPDATE siem.detection_rules SET {', '.join(fields)} WHERE rule_id = %s RETURNING rule_id",
                values,
            )
            updated = cur.fetchone()
            if not updated:
                return jsonify({"error": f"Правило #{rule_id} не найдено."}), 404
            conn.commit()
            cur.execute("SELECT * FROM siem.v_detection_rules WHERE rule_id = %s", (rule_id,))
            rule = dict(cur.fetchone())
        return jsonify(_serialize({"rule": rule}))
    except pg_errors.InsufficientPrivilege as exc:
        return (
            jsonify(
                {
                    "error": "Доступ запрещён PostgreSQL RBAC (SQLSTATE 42501): роль sec_analyst не может изменять detection_rules.",
                    "pg_detail": (exc.pgerror or str(exc)).strip(),
                }
            ),
            403,
        )
    except psycopg2.Error as exc:
        return jsonify({"error": exc.pgerror or str(exc)}), 400


if __name__ == "__main__":
    host = os.environ.get("WEBAPP_HOST", "127.0.0.1")
    port = int(os.environ.get("WEBAPP_PORT", "8000"))
    print(f"MaxPatrol-style SIEM panel running on http://{host}:{port}", flush=True)
    app.run(host=host, port=port, debug=False)
