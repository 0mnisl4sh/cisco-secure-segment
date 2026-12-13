-- =============================================================================
-- Этап 4.1: 10 демонстрационных аналитических запросов для защиты курсовой по БД
-- Все запросы работают на реальных 1183 событиях из r1_real.log в схеме siem.
-- Запуск: psql -v ON_ERROR_STOP=1 -f db/sql/05_queries_demo.sql
-- =============================================================================

\echo '=== Запрос 1: JOIN 5 таблиц (events -> event_types -> zone_pairs -> zones x2) ==='
-- Что показывает: распределение межсегментных событий (аудит и сбросы ZBFW) по парам зон и политикам.
-- Конструкции SQL: многотабличный INNER JOIN (5 таблиц), агрегация COUNT + FILTER.
SELECT
    zp.name                                                         AS zone_pair,
    sz.name                                                         AS src_zone,
    dz.name                                                         AS dst_zone,
    zp.policy_map,
    COUNT(*) FILTER (WHERE et.mnemonic = 'SESS_AUDIT_TRAIL_START')  AS sessions_started,
    COUNT(*) FILTER (WHERE et.mnemonic = 'SESS_AUDIT_TRAIL')        AS sessions_stopped,
    COUNT(*) FILTER (WHERE et.mnemonic = 'DROP_PKT')                AS packets_dropped,
    COUNT(*)                                                        AS total_fw_events
FROM siem.events e
JOIN siem.event_types et ON et.event_type_id = e.event_type_id
JOIN siem.zone_pairs  zp ON zp.zone_pair_id  = e.zone_pair_id
JOIN siem.zones       sz ON sz.zone_id       = zp.src_zone_id
JOIN siem.zones       dz ON dz.zone_id       = zp.dst_zone_id
GROUP BY zp.name, sz.name, dz.name, zp.policy_map
ORDER BY packets_dropped DESC, total_fw_events DESC;


\echo '=== Запрос 2: GROUP BY + HAVING (топ источников нарушений с порогом >= 2) ==='
-- Что показывает: IP-адреса, с которых зафиксировано не менее 2 подозрительных событий (base_risk >= 25).
-- Конструкции SQL: GROUP BY, HAVING, условная агрегация FILTER, оператор <<= для зоны источника.
SELECT
    e.src_ip,
    COALESCE(z.name, 'EXTERNAL')                                AS src_zone,
    COUNT(*)                                                    AS violation_events,
    COUNT(*) FILTER (WHERE et.mnemonic = 'DROP_PKT')            AS zbfw_drops,
    COUNT(*) FILTER (WHERE et.mnemonic LIKE 'IPACCESSLOG%')     AS acl_denies,
    COUNT(*) FILTER (WHERE et.mnemonic IN ('LOGIN_FAILED', 'QUIET_MODE_ON')) AS auth_alerts,
    MAX(et.base_risk)                                           AS max_event_risk
FROM siem.events e
JOIN siem.event_types et ON et.event_type_id = e.event_type_id
LEFT JOIN siem.zones  z  ON z.subnet IS NOT NULL AND e.src_ip <<= z.subnet
WHERE e.src_ip IS NOT NULL
  AND et.base_risk >= 25
GROUP BY e.src_ip, z.name
HAVING COUNT(*) >= 2
ORDER BY violation_events DESC, max_event_risk DESC;


\echo '=== Запрос 3: CTE (WITH) - хронология фаз активности и атаки с PC-USER (192.168.10.10) ==='
-- Что показывает: жизненный цикл активности одного хоста (рабочий фон -> опечатка -> подбор SSH -> quiet mode).
-- Конструкции SQL: CTE (WITH), CASE-классификация фаз, MIN/MAX временных меток.
WITH user_activity AS (
    SELECT
        e.occurred_at,
        et.facility,
        et.mnemonic,
        ac.username,
        CASE
            WHEN et.mnemonic = 'QUIET_MODE_ON' THEN '4. Блокировка (QUIET_MODE_ON)'
            WHEN et.mnemonic = 'LOGIN_FAILED'  THEN '3. Неудачные входы (опечатка / брутфорс)'
            WHEN et.mnemonic = 'DROP_PKT'      THEN '2. Нарушения политики (закрытые порты)'
            WHEN et.mnemonic = 'IPACCESSLOGP'  THEN '5. Попытка входа в тихом режиме (sl_def_acl)'
            ELSE '1. Штатная работа (веб, файлы, легитимный SSH)'
        END AS phase
    FROM siem.events e
    JOIN siem.event_types et ON et.event_type_id = e.event_type_id
    LEFT JOIN siem.accounts ac ON ac.account_id = e.account_id
    WHERE e.src_ip = '192.168.10.10'::inet
)
SELECT
    phase,
    COUNT(*)                                       AS events_cnt,
    string_agg(DISTINCT mnemonic, ', ' ORDER BY mnemonic) AS mnemonics,
    MIN(occurred_at)                               AS first_at,
    MAX(occurred_at)                               AS last_at
FROM user_activity
GROUP BY phase
ORDER BY phase;


\echo '=== Запрос 4: Оконная функция RANK() / ROW_NUMBER() по зонам назначения ==='
-- Что показывает: рейтинг источников трафика и нарушений внутри каждой зоны назначения.
-- Конструкции SQL: CTE + оконные функции RANK() OVER (PARTITION BY ...) и ROW_NUMBER() OVER (...).
WITH dst_activity AS (
    SELECT
        v.dst_zone,
        v.src_ip,
        v.src_zone,
        COUNT(*)                                         AS total_events,
        COUNT(*) FILTER (WHERE v.base_risk >= 25)        AS risky_events
    FROM siem.v_events_enriched v
    WHERE v.dst_zone IS NOT NULL
      AND v.src_ip IS NOT NULL
    GROUP BY v.dst_zone, v.src_ip, v.src_zone
),
ranked AS (
    SELECT
        dst_zone,
        RANK()       OVER (PARTITION BY dst_zone ORDER BY total_events DESC) AS rank_in_zone,
        ROW_NUMBER() OVER (PARTITION BY dst_zone ORDER BY total_events DESC, src_ip) AS row_num,
        src_ip,
        src_zone,
        total_events,
        risky_events
    FROM dst_activity
)
SELECT dst_zone, rank_in_zone, row_num, src_ip, src_zone, total_events, risky_events
FROM ranked
WHERE row_num <= 3
ORDER BY dst_zone, row_num;


\echo '=== Запрос 5: Временная агрегация date_trunc + generate_series (минуты без пропусков) ==='
-- Что показывает: поминутную гистограмму событий за всё время сбора (включая тихие минуты с 0 событий).
-- Конструкции SQL: date_trunc('minute', ...), generate_series, LEFT JOIN, COALESCE.
WITH bounds AS (
    SELECT
        date_trunc('minute', MIN(occurred_at)) AS min_ts,
        date_trunc('minute', MAX(occurred_at)) AS max_ts
    FROM siem.events
),
minutes AS (
    SELECT generate_series(b.min_ts, b.max_ts, interval '1 minute') AS minute_bucket
    FROM bounds b
),
per_min AS (
    SELECT
        date_trunc('minute', e.occurred_at) AS minute_bucket,
        COUNT(*)                            AS total_events,
        COUNT(*) FILTER (WHERE et.base_risk >= 25) AS alert_events
    FROM siem.events e
    JOIN siem.event_types et ON et.event_type_id = e.event_type_id
    GROUP BY 1
)
SELECT
    to_char(m.minute_bucket AT TIME ZONE 'Europe/Moscow', 'YYYY-MM-DD HH24:MI') AS minute_msk,
    COALESCE(p.total_events, 0) AS total_events,
    COALESCE(p.alert_events, 0) AS alert_events
FROM minutes m
LEFT JOIN per_min p ON p.minute_bucket = m.minute_bucket
ORDER BY m.minute_bucket;


\echo '=== Запрос 6: Оконная функция LAG() по seq_no - поиск пропусков syslog ==='
-- Что показывает: разрывы в нумерации service sequence-numbers Cisco IOS (потери UDP или rate-limit R1).
-- Конструкции SQL: оконная функция LAG() OVER (ORDER BY event_id), вычисление дельты missed_msgs.
WITH ordered_seq AS (
    SELECT
        event_id,
        seq_no,
        LAG(seq_no) OVER (ORDER BY event_id) AS prev_seq_no,
        occurred_at
    FROM siem.events
    WHERE seq_no IS NOT NULL
)
SELECT
    event_id,
    prev_seq_no,
    seq_no,
    (seq_no - prev_seq_no - 1) AS missed_messages,
    to_char(occurred_at AT TIME ZONE 'Europe/Moscow', 'HH24:MI:SS.MS') AS detected_at_msk
FROM ordered_seq
WHERE prev_seq_no IS NOT NULL
  AND seq_no - prev_seq_no > 1
ORDER BY event_id;


\echo '=== Запрос 7: Сетевой оператор <<= и LEFT JOIN interfaces (спуфинг и неизвестные узлы) ==='
-- Что показывает: IP-адреса из событий, которых нет среди легитимных интерфейсов стенда (спуфинг OUTSIDE-IN).
-- Конструкции SQL: оператор вхождения адреса в подсеть <<=, LEFT JOIN ... WHERE ... IS NULL.
SELECT
    e.src_ip,
    COALESCE(z.name, 'OUTSIDE_LAB_SUBNETS') AS matched_zone_by_subnet,
    ar.acl_name,
    ar.description                          AS acl_rule_reason,
    COUNT(*)                                AS blocked_packets
FROM siem.events e
JOIN siem.acl_rules ar ON ar.acl_rule_id = e.acl_rule_id
LEFT JOIN siem.zones z ON z.subnet IS NOT NULL AND e.src_ip <<= z.subnet
LEFT JOIN siem.interfaces i ON host(i.ip_address)::inet = e.src_ip
WHERE ar.acl_name = 'OUTSIDE-IN'
  AND (i.interface_id IS NULL OR e.src_ip IN ('203.0.113.1'::inet, '203.0.113.3'::inet))
GROUP BY e.src_ip, z.name, ar.acl_name, ar.description
ORDER BY blocked_packets DESC, e.src_ip
LIMIT 15;


\echo '=== Запрос 8: Подзапрос NOT EXISTS - пары зон без единого зафиксированного события ==='
-- Что показывает: пары зон и политики ZBFW, которые за период наблюдения не срабатывали (кандидаты на аудит).
-- Конструкции SQL: коррелированный подзапрос NOT EXISTS.
SELECT
    zp.name        AS unused_zone_pair,
    sz.name        AS src_zone,
    dz.name        AS dst_zone,
    zp.policy_map,
    COUNT(fr.rule_id) AS rules_defined
FROM siem.zone_pairs zp
JOIN siem.zones sz ON sz.zone_id = zp.src_zone_id
JOIN siem.zones dz ON dz.zone_id = zp.dst_zone_id
LEFT JOIN siem.firewall_rules fr ON fr.zone_pair_id = zp.zone_pair_id
WHERE NOT EXISTS (
    SELECT 1
    FROM siem.events e
    WHERE e.zone_pair_id = zp.zone_pair_id
)
GROUP BY zp.zone_pair_id, zp.name, sz.name, dz.name, zp.policy_map
ORDER BY zp.policy_map, zp.name;


\echo '=== Запрос 9: Агрегация риска инцидентов FILTER (WHERE verdict <> noise) + changelog ==='
-- Что показывает: сводку по инцидентам в разрезе критичности и статуса с подсчётом риска без шума и записей аудита.
-- Конструкции SQL: SUM(...) FILTER (WHERE ...), MAX/AVG, подзапрос к changelog.
SELECT
    s.severity,
    s.status,
    COUNT(*)                         AS incidents_cnt,
    SUM(s.active_evidence_count)     AS active_evidence_total,
    MAX(s.risk_score)                AS max_risk_score_100,
    ROUND(AVG(s.risk_score), 1)      AS avg_risk_score_100,
    SUM(s.raw_risk_sum)              AS total_raw_risk_sum,
    (
        SELECT COUNT(*)
        FROM siem.changelog cl
        JOIN siem.incidents i2 ON i2.incident_id = cl.incident_id
        JOIN siem.detection_rules dr2 ON dr2.rule_id = i2.rule_id
        WHERE dr2.severity = s.severity AND i2.status = s.status
    )                                AS changelog_entries
FROM siem.v_incidents_summary s
GROUP BY s.severity, s.status
ORDER BY CASE s.severity
    WHEN 'critical' THEN 1
    WHEN 'high'     THEN 2
    WHEN 'medium'   THEN 3
    ELSE 4
END, s.status;


\echo '=== Запрос 10: Сверка матрицы безопасности и итогового рейтинга инцидентов ==='
-- Что показывает: готовую матрицу доступа ZBFW и топ инцидентов по шкале risk_score (0..100).
-- Конструкции SQL: обращение к представлениям VIEW (доступно роли sec_analyst).
SELECT * FROM siem.v_zone_security_matrix;

SELECT
    incident_id,
    rule_name,
    severity,
    status,
    src_ip,
    src_zone,
    active_evidence_count AS evidence,
    risk_score,
    raw_risk_sum
FROM siem.v_incidents_summary
ORDER BY risk_score DESC, raw_risk_sum DESC, incident_id;
