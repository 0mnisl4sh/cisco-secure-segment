-- =============================================================================
-- Этап 2.3: Триггеры, хранимые функции (SECURITY DEFINER) и представления (VIEW)
-- =============================================================================

BEGIN;

-- -----------------------------------------------------------------------------
-- Вспомогательная функция: сопоставление имени роли БД с siem.accounts
-- -----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION siem.fn_resolve_actor_id(p_hint VARCHAR DEFAULT NULL)
RETURNS INT
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = siem, pg_temp
AS $$
DECLARE
    v_name TEXT;
    v_id   INT;
BEGIN
    v_name := COALESCE(NULLIF(trim(p_hint), ''), NULLIF(current_setting('siem.actor_username', true), ''), session_user);

    -- Сопоставление ролей PostgreSQL с учётными записями в siem.accounts
    IF v_name = 'sec_analyst' THEN
        v_name := 'auditor';
    ELSIF v_name IN ('sec_admin', 'postgres') THEN
        v_name := 'admin';
    END IF;

    SELECT a.account_id INTO v_id
    FROM siem.accounts a
    WHERE a.username = v_name OR a.db_role = v_name
    LIMIT 1;

    IF v_id IS NULL THEN
        SELECT a.account_id INTO v_id
        FROM siem.accounts a
        WHERE a.username = 'admin'
        LIMIT 1;
    END IF;

    RETURN v_id;
END;
$$;

COMMENT ON FUNCTION siem.fn_resolve_actor_id(VARCHAR)
    IS 'Возвращает account_id из siem.accounts для текущего пользователя/роли БД';

-- -----------------------------------------------------------------------------
-- ТРИГГЕР 1: Корреляция событий и автоматическое создание инцидентов + улик
-- Не выполняет UPDATE по siem.events (журнал строго append-only).
-- -----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION siem.fn_detect_incident()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = siem, pg_temp
AS $$
DECLARE
    v_rule         RECORD;
    v_base_risk    SMALLINT;
    v_ingestor_id  INT;
    v_cnt          INT;
    v_incident_id  BIGINT;
    v_was_created  BOOLEAN;
    v_risk_points  SMALLINT;
    v_reason       TEXT;
BEGIN
    -- Корреляция строится по источнику src_ip; служебные события без src_ip пропускаем
    IF NEW.src_ip IS NULL THEN
        RETURN NEW;
    END IF;

    SELECT et.base_risk INTO v_base_risk
    FROM siem.event_types et
    WHERE et.event_type_id = NEW.event_type_id;

    SELECT a.account_id INTO v_ingestor_id
    FROM siem.accounts a
    WHERE a.username = 'syslog_ingestor'
    LIMIT 1;

    FOR v_rule IN
        SELECT dr.rule_id, dr.name, dr.zone_pair_id, dr.threshold, dr.window_sec, dr.risk_weight
        FROM siem.detection_rules dr
        WHERE dr.enabled = TRUE
          AND dr.event_type_id = NEW.event_type_id
          AND (dr.zone_pair_id IS NULL OR dr.zone_pair_id = NEW.zone_pair_id)
    LOOP
        -- Считаем события в скользящем окне от времени события NEW.occurred_at
        SELECT COUNT(*) INTO v_cnt
        FROM siem.events e
        WHERE e.event_type_id = NEW.event_type_id
          AND e.src_ip = NEW.src_ip
          AND (v_rule.zone_pair_id IS NULL OR e.zone_pair_id = v_rule.zone_pair_id)
          AND e.occurred_at BETWEEN (NEW.occurred_at - make_interval(secs => v_rule.window_sec))
                                AND NEW.occurred_at;

        IF v_cnt >= v_rule.threshold THEN
            v_incident_id := NULL;
            v_was_created := FALSE;

            -- Дедупликация открытых инцидентов через частичный уникальный индекс
            INSERT INTO siem.incidents (rule_id, src_ip, status, opened_at)
            VALUES (v_rule.rule_id, NEW.src_ip, 'open', NEW.occurred_at)
            ON CONFLICT (src_ip, rule_id) WHERE status <> 'closed'
            DO NOTHING
            RETURNING incident_id INTO v_incident_id;

            IF v_incident_id IS NOT NULL THEN
                v_was_created := TRUE;
                INSERT INTO siem.changelog (incident_id, changed_by, old_status, new_status, comment, changed_at)
                VALUES (
                    v_incident_id,
                    v_ingestor_id,
                    NULL,
                    'open',
                    format('Автооткрытие по правилу "%s" (%s событий за %s с)', v_rule.name, v_cnt, v_rule.window_sec),
                    NEW.occurred_at
                );
            ELSE
                SELECT i.incident_id INTO v_incident_id
                FROM siem.incidents i
                WHERE i.src_ip = NEW.src_ip
                  AND i.rule_id = v_rule.rule_id
                  AND i.status <> 'closed'
                LIMIT 1;
            END IF;

            v_risk_points := COALESCE(v_rule.risk_weight, v_base_risk, 10);
            v_reason := format(
                'Правило "%s": %s событий с %s в окне %s с',
                v_rule.name, v_cnt, host(NEW.src_ip), v_rule.window_sec
            );

            -- Привязываем все события окна к инциденту в таблице evidence (M:N)
            INSERT INTO siem.evidence (incident_id, event_id, added_by, verdict, risk_points, reason)
            SELECT
                v_incident_id,
                e.event_id,
                v_ingestor_id,
                'primary',
                v_risk_points,
                v_reason
            FROM siem.events e
            WHERE e.event_type_id = NEW.event_type_id
              AND e.src_ip = NEW.src_ip
              AND (v_rule.zone_pair_id IS NULL OR e.zone_pair_id = v_rule.zone_pair_id)
              AND e.occurred_at BETWEEN (NEW.occurred_at - make_interval(secs => v_rule.window_sec))
                                    AND NEW.occurred_at
            ON CONFLICT (incident_id, event_id) DO NOTHING;
        END IF;
    END LOOP;

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_events_detect_incident ON siem.events;
CREATE TRIGGER trg_events_detect_incident
    AFTER INSERT ON siem.events
    FOR EACH ROW
    EXECUTE FUNCTION siem.fn_detect_incident();

COMMENT ON FUNCTION siem.fn_detect_incident()
    IS 'Триггер 1 (AFTER INSERT ON events): пороговая корреляция, создание инцидента и наполнение evidence';

-- -----------------------------------------------------------------------------
-- ТРИГГЕР 2: Аудит смены статуса инцидента и управление closed_at
-- -----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION siem.fn_audit_incident_status()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = siem, pg_temp
AS $$
DECLARE
    v_actor_id INT;
    v_comment  TEXT;
BEGIN
    IF NEW.status IS DISTINCT FROM OLD.status THEN
        IF NEW.status = 'closed' THEN
            NEW.closed_at := COALESCE(NEW.closed_at, now());
        ELSE
            NEW.closed_at := NULL;
        END IF;

        v_actor_id := siem.fn_resolve_actor_id(NULL);
        v_comment := COALESCE(
            NULLIF(current_setting('siem.change_comment', true), ''),
            format('Смена статуса %s -> %s', OLD.status, NEW.status)
        );

        INSERT INTO siem.changelog (incident_id, changed_by, old_status, new_status, comment)
        VALUES (NEW.incident_id, v_actor_id, OLD.status, NEW.status, v_comment);
    END IF;

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_incidents_audit_status ON siem.incidents;
CREATE TRIGGER trg_incidents_audit_status
    BEFORE UPDATE OF status ON siem.incidents
    FOR EACH ROW
    EXECUTE FUNCTION siem.fn_audit_incident_status();

COMMENT ON FUNCTION siem.fn_audit_incident_status()
    IS 'Триггер 2 (BEFORE UPDATE OF status ON incidents): проставляет closed_at и пишет запись в changelog';

-- -----------------------------------------------------------------------------
-- ХРАНИМЫЕ ФУНКЦИИ ДЛЯ АНАЛИТИКА (SECURITY DEFINER)
-- -----------------------------------------------------------------------------

-- 1. Смена статуса инцидента и назначение ответственного
CREATE OR REPLACE FUNCTION siem.fn_update_incident_status(
    p_incident_id       BIGINT,
    p_new_status        VARCHAR,
    p_comment           TEXT DEFAULT 'Статус обновлён аналитиком',
    p_assigned_username VARCHAR DEFAULT NULL
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = siem, pg_temp
AS $$
DECLARE
    v_assigned_id INT;
BEGIN
    IF p_new_status NOT IN ('open', 'investigating', 'closed') THEN
        RAISE EXCEPTION 'Недопустимый статус инцидента: %', p_new_status;
    END IF;

    IF p_assigned_username IS NOT NULL THEN
        SELECT a.account_id INTO v_assigned_id
        FROM siem.accounts a
        WHERE a.username = p_assigned_username;

        IF v_assigned_id IS NULL THEN
            RAISE EXCEPTION 'Учётная запись % не найдена в siem.accounts', p_assigned_username;
        END IF;
    END IF;

    PERFORM set_config('siem.actor_username', session_user, true);
    PERFORM set_config('siem.change_comment', COALESCE(NULLIF(trim(p_comment), ''), 'Статус обновлён аналитиком'), true);

    UPDATE siem.incidents
    SET status      = p_new_status,
        assigned_to = COALESCE(v_assigned_id, assigned_to)
    WHERE incident_id = p_incident_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Инцидент #% не найден', p_incident_id;
    END IF;
END;
$$;

COMMENT ON FUNCTION siem.fn_update_incident_status(BIGINT, VARCHAR, TEXT, VARCHAR)
    IS 'Безопасная смена статуса инцидента для роли sec_analyst (через Триггер 2 и changelog)';

-- 2. Ручное прикрепление события в качестве улики инцидента
CREATE OR REPLACE FUNCTION siem.fn_attach_evidence(
    p_incident_id BIGINT,
    p_event_id    BIGINT,
    p_verdict     VARCHAR DEFAULT 'supporting',
    p_risk_points SMALLINT DEFAULT NULL,
    p_reason      TEXT DEFAULT 'Прикреплено аналитиком вручную'
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = siem, pg_temp
AS $$
DECLARE
    v_actor_id     INT;
    v_default_risk SMALLINT;
BEGIN
    IF p_verdict NOT IN ('primary', 'supporting', 'noise') THEN
        RAISE EXCEPTION 'Недопустимый вердикт улики: %', p_verdict;
    END IF;

    v_actor_id := siem.fn_resolve_actor_id(session_user::varchar);

    SELECT COALESCE(p_risk_points, et.base_risk, 10)
    INTO v_default_risk
    FROM siem.events e
    JOIN siem.event_types et ON et.event_type_id = e.event_type_id
    WHERE e.event_id = p_event_id;

    IF v_default_risk IS NULL THEN
        RAISE EXCEPTION 'Событие #% не найдено', p_event_id;
    END IF;

    INSERT INTO siem.evidence (incident_id, event_id, added_by, verdict, risk_points, reason)
    VALUES (
        p_incident_id,
        p_event_id,
        v_actor_id,
        p_verdict,
        v_default_risk,
        COALESCE(NULLIF(trim(p_reason), ''), 'Прикреплено аналитиком вручную')
    )
    ON CONFLICT (incident_id, event_id) DO UPDATE
    SET verdict     = EXCLUDED.verdict,
        risk_points = EXCLUDED.risk_points,
        reason      = EXCLUDED.reason;
END;
$$;

COMMENT ON FUNCTION siem.fn_attach_evidence(BIGINT, BIGINT, VARCHAR, SMALLINT, TEXT)
    IS 'Прикрепляет событие к инциденту в таблице evidence от имени текущего аналитика';

-- 3. Изменение вердикта (primary/supporting/noise) и риска по существующей улике
CREATE OR REPLACE FUNCTION siem.fn_set_evidence_verdict(
    p_incident_id BIGINT,
    p_event_id    BIGINT,
    p_verdict     VARCHAR,
    p_risk_points SMALLINT DEFAULT NULL,
    p_reason      TEXT DEFAULT NULL
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = siem, pg_temp
AS $$
BEGIN
    IF p_verdict NOT IN ('primary', 'supporting', 'noise') THEN
        RAISE EXCEPTION 'Недопустимый вердикт улики: %', p_verdict;
    END IF;

    UPDATE siem.evidence
    SET verdict     = p_verdict,
        risk_points = COALESCE(p_risk_points, risk_points),
        reason      = COALESCE(NULLIF(trim(p_reason), ''), reason)
    WHERE incident_id = p_incident_id
      AND event_id = p_event_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Улика (incident_id=%, event_id=%) не найдена', p_incident_id, p_event_id;
    END IF;
END;
$$;

COMMENT ON FUNCTION siem.fn_set_evidence_verdict(BIGINT, BIGINT, VARCHAR, SMALLINT, TEXT)
    IS 'Изменяет вердикт и/или вес риска для существующей улики инцидента';

-- -----------------------------------------------------------------------------
-- ПРЕДСТАВЛЕНИЯ (VIEW)
-- -----------------------------------------------------------------------------

-- 1. Обогащённый журнал событий (зона источника вычисляется оператором src_ip <<= zones.subnet)
CREATE OR REPLACE VIEW siem.v_events_enriched AS
SELECT
    e.event_id,
    e.seq_no,
    e.occurred_at,
    et.facility,
    et.mnemonic,
    et.ios_level,
    et.base_risk,
    zp.name        AS zone_pair_name,
    zp.policy_map,
    ar.acl_name,
    ar.action      AS acl_action,
    ac.username    AS account_username,
    e.src_ip,
    COALESCE(
        sz.name,
        CASE WHEN e.src_ip IS NOT NULL THEN 'EXTERNAL' END
    )              AS src_zone,
    e.src_port,
    e.dst_ip,
    COALESCE(
        CASE WHEN r1_if.interface_id IS NOT NULL THEN 'SELF' END,
        dz.name,
        CASE WHEN e.dst_ip IS NOT NULL THEN 'EXTERNAL' END
    )              AS dst_zone,
    e.dst_port,
    e.protocol,
    e.raw_message
FROM siem.events e
JOIN siem.event_types et ON et.event_type_id = e.event_type_id
LEFT JOIN siem.zone_pairs zp ON zp.zone_pair_id = e.zone_pair_id
LEFT JOIN siem.acl_rules  ar ON ar.acl_rule_id  = e.acl_rule_id
LEFT JOIN siem.accounts   ac ON ac.account_id   = e.account_id
LEFT JOIN siem.zones      sz ON sz.subnet IS NOT NULL AND e.src_ip <<= sz.subnet
LEFT JOIN siem.zones      dz ON dz.subnet IS NOT NULL AND e.dst_ip <<= dz.subnet
LEFT JOIN (
    SELECT i.interface_id, host(i.ip_address)::inet AS ip_host
    FROM siem.interfaces i
    JOIN siem.hosts h ON h.host_id = i.host_id
    WHERE h.hostname = 'R1'
) r1_if ON r1_if.ip_host = e.dst_ip;

COMMENT ON VIEW siem.v_events_enriched IS 'Обогащённый журнал событий с вычисляемыми зонами источника и назначения';

-- 2. Сводка по инцидентам: итоговый risk_score (0..100) и сырая сумма raw_risk_sum (без noise)
DROP VIEW IF EXISTS siem.v_top_attackers;
DROP VIEW IF EXISTS siem.v_incidents_summary;
CREATE VIEW siem.v_incidents_summary AS
SELECT
    i.incident_id,
    dr.name                                                                AS rule_name,
    dr.severity,
    i.status,
    i.src_ip,
    COALESCE(sz.name, 'EXTERNAL')                                          AS src_zone,
    ac.username                                                            AS assigned_to,
    i.opened_at,
    i.closed_at,
    COUNT(ev.event_id)                                                     AS evidence_count,
    COUNT(ev.event_id) FILTER (WHERE ev.verdict <> 'noise')                AS active_evidence_count,
    CASE
        WHEN COUNT(ev.event_id) FILTER (WHERE ev.verdict <> 'noise') = 0 THEN 0
        ELSE LEAST(
            100,
            COALESCE(MAX(ev.risk_points) FILTER (WHERE ev.verdict <> 'noise'), 0)
            + GREATEST(COUNT(ev.event_id) FILTER (WHERE ev.verdict <> 'noise') - 1, 0) * 5
        )
    END::INT                                                               AS risk_score,
    COALESCE(SUM(ev.risk_points) FILTER (WHERE ev.verdict <> 'noise'), 0)  AS raw_risk_sum
FROM siem.incidents i
JOIN siem.detection_rules dr ON dr.rule_id = i.rule_id
LEFT JOIN siem.accounts   ac ON ac.account_id = i.assigned_to
LEFT JOIN siem.zones      sz ON sz.subnet IS NOT NULL AND i.src_ip <<= sz.subnet
LEFT JOIN siem.evidence   ev ON ev.incident_id = i.incident_id
GROUP BY
    i.incident_id, dr.name, dr.severity, i.status, i.src_ip, sz.name, ac.username, i.opened_at, i.closed_at;

COMMENT ON VIEW siem.v_incidents_summary IS 'Сводка по инцидентам: risk_score (шкала 0..100) и raw_risk_sum (сумма весов улик без noise)';

-- 3. Рейтинг наиболее активных источников нарушений и атак
DROP VIEW IF EXISTS siem.v_top_attackers;
CREATE VIEW siem.v_top_attackers AS
WITH event_stats AS (
    SELECT
        e.src_ip,
        COUNT(*)                                                    AS suspicious_events,
        COUNT(*) FILTER (WHERE et.mnemonic = 'DROP_PKT')            AS drop_events,
        COUNT(*) FILTER (WHERE et.mnemonic LIKE 'IPACCESSLOG%')     AS acl_deny_events,
        COUNT(*) FILTER (WHERE et.mnemonic = 'LOGIN_FAILED')        AS login_fail_events,
        MIN(e.occurred_at)                                          AS first_seen,
        MAX(e.occurred_at)                                          AS last_seen
    FROM siem.events e
    JOIN siem.event_types et ON et.event_type_id = e.event_type_id
    WHERE e.src_ip IS NOT NULL
      AND et.base_risk >= 25
    GROUP BY e.src_ip
),
inc_stats AS (
    SELECT
        s.src_ip,
        COUNT(*)                                                     AS incidents_total,
        COUNT(*) FILTER (WHERE s.status <> 'closed')                 AS incidents_open,
        COALESCE(MAX(s.risk_score), 0)                               AS max_risk_score,
        COALESCE(SUM(s.raw_risk_sum), 0)                             AS cumulative_risk_sum
    FROM siem.v_incidents_summary s
    GROUP BY s.src_ip
)
SELECT
    es.src_ip,
    COALESCE(sz.name, 'EXTERNAL')         AS src_zone,
    es.suspicious_events,
    es.drop_events,
    es.acl_deny_events,
    es.login_fail_events,
    COALESCE(ins.incidents_total, 0)      AS incidents_total,
    COALESCE(ins.incidents_open, 0)       AS incidents_open,
    COALESCE(ins.max_risk_score, 0)       AS max_risk_score,
    COALESCE(ins.cumulative_risk_sum, 0)  AS cumulative_risk_sum,
    es.first_seen,
    es.last_seen
FROM event_stats es
LEFT JOIN inc_stats  ins ON ins.src_ip = es.src_ip
LEFT JOIN siem.zones sz  ON sz.subnet IS NOT NULL AND es.src_ip <<= sz.subnet
ORDER BY COALESCE(ins.max_risk_score, 0) DESC, COALESCE(ins.cumulative_risk_sum, 0) DESC, es.suspicious_events DESC;

COMMENT ON VIEW siem.v_top_attackers IS 'Топ источников атак: максимальный risk_score (0..100) и накопленный cumulative_risk_sum';

-- 4. Матрица межсегментной политики безопасности (совпадает с таблицей в README.md)
CREATE OR REPLACE VIEW siem.v_zone_security_matrix AS
WITH zp_policy AS (
    SELECT
        sz.name AS src_zone,
        dz.name AS dst_zone,
        CASE
            WHEN zp.policy_map = 'PM-DROP-LOG' THEN 'DENY'
            WHEN zp.policy_map IN ('PM-INSPECT-ALL', 'PM-USERS-DMZ', 'PM-SELF-OUT') THEN 'ALLOW ALL'
            ELSE COALESCE(
                (
                    SELECT string_agg(
                        CASE
                            WHEN fr.dst_port IS NOT NULL THEN upper(fr.protocol) || ' ' || fr.dst_port::text
                            ELSE upper(fr.protocol)
                        END,
                        ', ' ORDER BY fr.protocol, fr.dst_port
                    )
                    FROM siem.firewall_rules fr
                    WHERE fr.zone_pair_id = zp.zone_pair_id
                      AND fr.action IN ('inspect', 'pass')
                ),
                'DENY'
            )
        END AS policy_cell
    FROM siem.zone_pairs zp
    JOIN siem.zones sz ON sz.zone_id = zp.src_zone_id
    JOIN siem.zones dz ON dz.zone_id = zp.dst_zone_id
)
SELECT
    z.name AS src_zone,
    COALESCE(MAX(CASE WHEN p.dst_zone = 'USERS'   THEN p.policy_cell END), '-') AS to_users,
    COALESCE(MAX(CASE WHEN p.dst_zone = 'SERVERS' THEN p.policy_cell END), '-') AS to_servers,
    COALESCE(MAX(CASE WHEN p.dst_zone = 'DMZ'     THEN p.policy_cell END), '-') AS to_dmz,
    COALESCE(MAX(CASE WHEN p.dst_zone = 'OUTSIDE' THEN p.policy_cell END), '-') AS to_outside,
    COALESCE(MAX(CASE WHEN p.dst_zone = 'SELF'    THEN p.policy_cell END), '-') AS to_self
FROM siem.zones z
LEFT JOIN zp_policy p ON p.src_zone = z.name
GROUP BY z.zone_id, z.name
ORDER BY CASE z.name
    WHEN 'USERS'   THEN 1
    WHEN 'SERVERS' THEN 2
    WHEN 'DMZ'     THEN 3
    WHEN 'OUTSIDE' THEN 4
    WHEN 'SELF'    THEN 5
    ELSE 6
END;

COMMENT ON VIEW siem.v_zone_security_matrix IS 'Матрица политики доступа между зонами ZBFW (соответствует таблице в README.md)';

-- 5. Улики инцидентов (read-only представление для роли sec_analyst и веб-панели)
CREATE OR REPLACE VIEW siem.v_incident_evidence AS
SELECT
    ev.incident_id,
    ev.event_id,
    ac.username      AS added_by,
    ev.verdict,
    ev.risk_points,
    ev.reason,
    ev.added_at,
    e.seq_no,
    e.occurred_at,
    et.facility,
    et.mnemonic,
    e.src_ip,
    e.dst_ip,
    e.dst_port,
    zp.name          AS zone_pair_name,
    e.raw_message
FROM siem.evidence ev
JOIN siem.events      e  ON e.event_id       = ev.event_id
JOIN siem.event_types et ON et.event_type_id = e.event_type_id
JOIN siem.accounts    ac ON ac.account_id    = ev.added_by
LEFT JOIN siem.zone_pairs zp ON zp.zone_pair_id = e.zone_pair_id;

COMMENT ON VIEW siem.v_incident_evidence IS 'Улики инцидентов с деталями исходного события (доступно sec_analyst)';

-- 6. История переходов статусов инцидентов (read-only для sec_analyst)
CREATE OR REPLACE VIEW siem.v_incident_changelog AS
SELECT
    cl.change_id,
    cl.incident_id,
    ac.username AS changed_by,
    cl.old_status,
    cl.new_status,
    cl.comment,
    cl.changed_at
FROM siem.changelog cl
JOIN siem.accounts ac ON ac.account_id = cl.changed_by;

COMMENT ON VIEW siem.v_incident_changelog IS 'Аудит смены статусов инцидентов с именем пользователя (доступно sec_analyst)';

-- 7. Инвентарь активов (hosts + interfaces + zones)
CREATE OR REPLACE VIEW siem.v_assets_inventory AS
SELECT
    h.host_id,
    h.hostname,
    h.cml_node,
    h.os,
    h.role,
    i.interface_id,
    i.if_name,
    i.ip_address,
    i.nat_mode,
    i.urpf_mode,
    z.name   AS zone_name,
    z.subnet AS zone_subnet
FROM siem.hosts h
LEFT JOIN siem.interfaces i ON i.host_id = h.host_id
LEFT JOIN siem.zones      z ON z.zone_id = i.zone_id
ORDER BY h.host_id, i.interface_id;

COMMENT ON VIEW siem.v_assets_inventory IS 'Инвентарь узлов стенда, интерфейсов, NAT и uRPF (доступно sec_analyst)';

-- 8. Правила ACL (read-only представление для вкладки Политики)
CREATE OR REPLACE VIEW siem.v_acl_rules AS
SELECT
    acl_rule_id,
    acl_name,
    seq_order,
    action,
    src_network,
    dst_port,
    log_enabled,
    description
FROM siem.acl_rules
ORDER BY acl_name, seq_order;

COMMENT ON VIEW siem.v_acl_rules IS 'Списки доступа R1 (OUTSIDE-IN, MGMT-ACCESS) в режиме только чтение';

-- 9. Правила корреляции (read-only представление; изменение разрешено только sec_admin)
CREATE OR REPLACE VIEW siem.v_detection_rules AS
SELECT
    dr.rule_id,
    dr.name,
    et.facility,
    et.mnemonic,
    zp.name AS zone_pair_name,
    dr.threshold,
    dr.window_sec,
    dr.severity,
    dr.risk_weight,
    dr.enabled,
    dr.description
FROM siem.detection_rules dr
JOIN siem.event_types et ON et.event_type_id = dr.event_type_id
LEFT JOIN siem.zone_pairs zp ON zp.zone_pair_id = dr.zone_pair_id
ORDER BY dr.rule_id;

COMMENT ON VIEW siem.v_detection_rules IS 'Правила корреляции SIEM (чтение для sec_analyst, редактирование только для sec_admin)';

COMMIT;
