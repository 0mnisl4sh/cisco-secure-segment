-- =============================================================================
-- Этап 2.4: Ролевая модель доступа (RBAC) для схемы siem
-- Пароли ролей НЕ хранятся в SQL-файлах: задаются после прогона из .env:
--   ALTER ROLE sec_admin       WITH PASSWORD '<CHANGE_ME>';
--   ALTER ROLE sec_analyst     WITH PASSWORD '<CHANGE_ME>';
--   ALTER ROLE syslog_ingestor WITH PASSWORD '<CHANGE_ME>';
-- =============================================================================

BEGIN;

-- 1. Создание ролей (идемпотентно, без захардкоженных паролей)
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sec_admin') THEN
        CREATE ROLE sec_admin LOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sec_analyst') THEN
        CREATE ROLE sec_analyst LOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'syslog_ingestor') THEN
        CREATE ROLE syslog_ingestor LOGIN;
    END IF;
END
$$;

-- 2. Закрываем доступ по умолчанию для PUBLIC
REVOKE ALL ON SCHEMA siem FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA siem FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA siem FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA siem FROM PUBLIC;

-- 3. Передаём владение схемой, таблицами, представлениями и функциями роли sec_admin
-- (SECURITY DEFINER функции выполняются с правами владельца sec_admin)
ALTER SCHEMA siem OWNER TO sec_admin;

DO $$
DECLARE
    obj RECORD;
BEGIN
    FOR obj IN
        SELECT tablename
        FROM pg_tables
        WHERE schemaname = 'siem'
    LOOP
        EXECUTE format('ALTER TABLE siem.%I OWNER TO sec_admin', obj.tablename);
    END LOOP;

    FOR obj IN
        SELECT viewname
        FROM pg_views
        WHERE schemaname = 'siem'
    LOOP
        EXECUTE format('ALTER VIEW siem.%I OWNER TO sec_admin', obj.viewname);
    END LOOP;

    FOR obj IN
        SELECT p.oid::regprocedure AS proc_sig
        FROM pg_proc p
        JOIN pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname = 'siem'
    LOOP
        EXECUTE format('ALTER FUNCTION %s OWNER TO sec_admin', obj.proc_sig);
    END LOOP;
END
$$;

-- 4. Подключение к текущей БД
DO $$
DECLARE
    v_db TEXT := current_database();
BEGIN
    EXECUTE format('GRANT CONNECT ON DATABASE %I TO sec_admin, sec_analyst, syslog_ingestor', v_db);
END
$$;

-- 5. Права роли syslog_ingestor:
--    - SELECT на 9 справочников (для кэширования в syslog_to_pg.py)
--    - ТОЛЬКО INSERT в siem.events (+ доступ к последовательности event_id)
--    - Никакого SELECT/UPDATE/DELETE на динамические таблицы и никакого EXECUTE на функции аналитика
REVOKE ALL ON ALL TABLES IN SCHEMA siem FROM syslog_ingestor;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA siem FROM syslog_ingestor;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA siem FROM syslog_ingestor;

GRANT USAGE ON SCHEMA siem TO syslog_ingestor;
GRANT SELECT ON
    siem.zones,
    siem.hosts,
    siem.interfaces,
    siem.zone_pairs,
    siem.firewall_rules,
    siem.acl_rules,
    siem.accounts,
    siem.event_types,
    siem.detection_rules
TO syslog_ingestor;

GRANT INSERT ON siem.events TO syslog_ingestor;
GRANT USAGE, SELECT ON SEQUENCE siem.events_event_id_seq TO syslog_ingestor;

-- 6. Права роли sec_analyst:
--    - SELECT ТОЛЬКО на 4 представления (v_*)
--    - EXECUTE ТОЛЬКО на 3 хранимые функции работы с инцидентами и уликами
--    - Никакого прямого SELECT/INSERT/UPDATE/DELETE на базовые таблицы
REVOKE ALL ON ALL TABLES IN SCHEMA siem FROM sec_analyst;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA siem FROM sec_analyst;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA siem FROM sec_analyst;

GRANT USAGE ON SCHEMA siem TO sec_analyst;
GRANT SELECT ON
    siem.v_events_enriched,
    siem.v_incidents_summary,
    siem.v_top_attackers,
    siem.v_zone_security_matrix,
    siem.v_incident_evidence,
    siem.v_incident_changelog,
    siem.v_assets_inventory,
    siem.v_acl_rules,
    siem.v_detection_rules
TO sec_analyst;

GRANT EXECUTE ON FUNCTION
    siem.fn_update_incident_status(BIGINT, VARCHAR, TEXT, VARCHAR),
    siem.fn_attach_evidence(BIGINT, BIGINT, VARCHAR, SMALLINT, TEXT),
    siem.fn_set_evidence_verdict(BIGINT, BIGINT, VARCHAR, SMALLINT, TEXT)
TO sec_analyst;

-- 7. Права владельца sec_admin (явно фиксируем EXECUTE на функции)
GRANT ALL ON SCHEMA siem TO sec_admin;
GRANT ALL ON ALL TABLES IN SCHEMA siem TO sec_admin;
GRANT ALL ON ALL SEQUENCES IN SCHEMA siem TO sec_admin;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA siem TO sec_admin;

COMMIT;
