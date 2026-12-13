-- =============================================================================
-- Этап 4.2: Демонстрация эффективности индекса EXPLAIN (ANALYZE, BUFFERS)
-- на 150 000 синтетических событий (до и после idx_events_occurred_src).
--
-- ВАЖНО: весь эксперимент выполняется внутри транзакции BEGIN ... ROLLBACK,
-- поэтому 150 000 синтетических строк НЕ попадают в живую БД и 1183 реальных
-- события остаются полностью нетронутыми.
-- Запуск: psql -v ON_ERROR_STOP=1 -f db/sql/06_explain_index_demo.sql
-- =============================================================================

BEGIN;

\echo '=== 1. Отключаем триггер корреляции внутри транзакции и генерируем 150 000 событий ==='
ALTER TABLE siem.events DISABLE TRIGGER trg_events_detect_incident;

INSERT INTO siem.events (
    seq_no,
    occurred_at,
    event_type_id,
    zone_pair_id,
    src_ip,
    src_port,
    dst_ip,
    dst_port,
    protocol,
    raw_message
)
SELECT
    100000 + g                                                     AS seq_no,
    TIMESTAMPTZ '2026-11-13 00:00:00+03'
        + ((g % 2592000) || ' seconds')::interval                  AS occurred_at,
    (SELECT event_type_id FROM siem.event_types
     WHERE facility = 'FW' AND mnemonic = 'SESS_AUDIT_TRAIL_START') AS event_type_id,
    (SELECT zone_pair_id FROM siem.zone_pairs
     WHERE name = 'ZP-USERS-DMZ')                                  AS zone_pair_id,
    CASE (g % 5)
        WHEN 0 THEN '192.168.10.10'::inet
        WHEN 1 THEN '192.168.11.10'::inet
        WHEN 2 THEN '192.168.20.10'::inet
        WHEN 3 THEN '203.0.113.2'::inet
        ELSE ('10.20.' || ((g / 250) % 250) || '.' || (1 + (g % 250)))::inet
    END                                                            AS src_ip,
    1024 + (g % 60000)                                             AS src_port,
    '192.168.20.10'::inet                                          AS dst_ip,
    CASE (g % 2) WHEN 0 THEN 80 ELSE 443 END                       AS dst_port,
    'tcp'                                                          AS protocol,
    'SYNTHETIC LOAD TEST EVENT #' || g                             AS raw_message
FROM generate_series(1, 150000) AS g;

SELECT COUNT(*) AS total_rows_during_test FROM siem.events;

\echo '=== 2. ТЕСТ ДО ИНДЕКСА: удаляем индексы по времени (внутри транзакции, восстановятся при ROLLBACK) ==='
DROP INDEX siem.idx_events_occurred_src;
DROP INDEX siem.idx_events_type_occurred;
ANALYZE siem.events;

EXPLAIN (ANALYZE, BUFFERS)
SELECT event_id, occurred_at, src_ip, dst_ip, dst_port
FROM siem.events
WHERE occurred_at >= TIMESTAMPTZ '2026-12-13 10:48:00+03'
  AND occurred_at <= TIMESTAMPTZ '2026-12-13 10:55:00+03'
  AND src_ip = '192.168.10.10'::inet
ORDER BY occurred_at DESC
LIMIT 50;

\echo '=== 3. ТЕСТ ПОСЛЕ ИНДЕКСА: создаём составной индекс (occurred_at DESC, src_ip) ==='
CREATE INDEX idx_events_occurred_src ON siem.events (occurred_at DESC, src_ip);
ANALYZE siem.events;

EXPLAIN (ANALYZE, BUFFERS)
SELECT event_id, occurred_at, src_ip, dst_ip, dst_port
FROM siem.events
WHERE occurred_at >= TIMESTAMPTZ '2026-12-13 10:48:00+03'
  AND occurred_at <= TIMESTAMPTZ '2026-12-13 10:55:00+03'
  AND src_ip = '192.168.10.10'::inet
ORDER BY occurred_at DESC
LIMIT 50;

\echo '=== 4. Откат транзакции: синтетика удаляется, живая БД остаётся чистой ==='
ROLLBACK;

SELECT COUNT(*) AS real_events_after_rollback FROM siem.events;
