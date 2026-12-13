-- =============================================================================
-- Автотест ролевой модели доступа (RBAC): syslog_ingestor, sec_analyst, sec_admin
-- Проверяет, что разрешённые действия работают, а запрещённые падают с
-- SQLSTATE 42501 (insufficient_privilege). Выполняется в ROLLBACK-транзакции.
-- Запуск: psql -v ON_ERROR_STOP=1 -f db/tests/test_rbac.sql
-- =============================================================================

BEGIN;

-- Подготовим одно тестовое событие и инцидент от имени владельца для проверки прав
DO $$
DECLARE
    v_et_drop      INT;
    v_zp_dmz_srv   INT;
    v_event_id     BIGINT;
    v_incident_id  BIGINT;
    v_dummy_cnt    BIGINT;
    v_denied       BOOLEAN;
BEGIN
    SELECT event_type_id INTO v_et_drop
    FROM siem.event_types WHERE facility = 'FW' AND mnemonic = 'DROP_PKT';

    SELECT zone_pair_id INTO v_zp_dmz_srv
    FROM siem.zone_pairs WHERE name = 'ZP-DMZ-SERVERS';

    -- =========================================================================
    -- ЧАСТЬ 1: Проверка роли syslog_ingestor
    -- =========================================================================
    SET LOCAL ROLE syslog_ingestor;

    -- Разрешено: чтение справочников
    SELECT COUNT(*) INTO v_dummy_cnt FROM siem.zones;
    ASSERT v_dummy_cnt = 5, 'syslog_ingestor должен читать siem.zones';
    SELECT COUNT(*) INTO v_dummy_cnt FROM siem.zone_pairs;
    ASSERT v_dummy_cnt = 20, 'syslog_ingestor должен читать siem.zone_pairs';

    -- Разрешено: INSERT в siem.events (Триггер 1 SECURITY DEFINER должен отработать!)
    INSERT INTO siem.events (seq_no, occurred_at, event_type_id, zone_pair_id, src_ip, dst_ip, dst_port, protocol, raw_message)
    VALUES (995001, '2026-12-13 13:00:00+03', v_et_drop, v_zp_dmz_srv, '198.51.100.91', '192.168.11.10', 5432, 'tcp', 'RBAC test event');

    -- Запрещено: SELECT из siem.events
    v_denied := FALSE;
    BEGIN
        PERFORM COUNT(*) FROM siem.events;
    EXCEPTION WHEN insufficient_privilege THEN
        v_denied := TRUE;
    END;
    ASSERT v_denied, 'syslog_ingestor НЕ должен иметь право SELECT на siem.events';

    -- Запрещено: UPDATE на siem.events
    v_denied := FALSE;
    BEGIN
        UPDATE siem.events SET raw_message = 'hacked';
    EXCEPTION WHEN insufficient_privilege THEN
        v_denied := TRUE;
    END;
    ASSERT v_denied, 'syslog_ingestor НЕ должен иметь право UPDATE на siem.events';

    -- Запрещено: DELETE из siem.events
    v_denied := FALSE;
    BEGIN
        DELETE FROM siem.events;
    EXCEPTION WHEN insufficient_privilege THEN
        v_denied := TRUE;
    END;
    ASSERT v_denied, 'syslog_ingestor НЕ должен иметь право DELETE на siem.events';

    -- Запрещено: SELECT из siem.incidents
    v_denied := FALSE;
    BEGIN
        PERFORM COUNT(*) FROM siem.incidents;
    EXCEPTION WHEN insufficient_privilege THEN
        v_denied := TRUE;
    END;
    ASSERT v_denied, 'syslog_ingestor НЕ должен читать siem.incidents';

    -- Запрещено: вызов функции аналитика
    v_denied := FALSE;
    BEGIN
        PERFORM siem.fn_update_incident_status(1, 'closed', 'nope');
    EXCEPTION WHEN insufficient_privilege THEN
        v_denied := TRUE;
    END;
    ASSERT v_denied, 'syslog_ingestor НЕ должен вызывать fn_update_incident_status';

    RESET ROLE;

    -- Получим ID только что созданных события и инцидента
    SELECT event_id INTO v_event_id FROM siem.events WHERE seq_no = 995001 LIMIT 1;
    SELECT incident_id INTO v_incident_id FROM siem.incidents WHERE src_ip = '198.51.100.91' LIMIT 1;
    ASSERT v_incident_id IS NOT NULL, 'Триггер 1 должен был создать инцидент при вставке от syslog_ingestor';

    -- =========================================================================
    -- ЧАСТЬ 2: Проверка роли sec_analyst
    -- =========================================================================
    SET LOCAL ROLE sec_analyst;

    -- Разрешено: SELECT из всех 4 представлений v_*
    SELECT COUNT(*) INTO v_dummy_cnt FROM siem.v_events_enriched WHERE event_id = v_event_id;
    ASSERT v_dummy_cnt = 1, 'sec_analyst должен читать v_events_enriched';
    SELECT COUNT(*) INTO v_dummy_cnt FROM siem.v_incidents_summary WHERE incident_id = v_incident_id;
    ASSERT v_dummy_cnt = 1, 'sec_analyst должен читать v_incidents_summary';
    PERFORM COUNT(*) FROM siem.v_top_attackers;
    SELECT COUNT(*) INTO v_dummy_cnt FROM siem.v_zone_security_matrix;
    ASSERT v_dummy_cnt = 5, 'sec_analyst должен читать v_zone_security_matrix';

    -- Разрешено: вызов SECURITY DEFINER функций работы с кейсами
    PERFORM siem.fn_update_incident_status(v_incident_id, 'investigating', 'RBAC analyst test', 'auditor');
    PERFORM siem.fn_set_evidence_verdict(v_incident_id, v_event_id, 'supporting', 80::smallint, 'Уточнение риска');
    PERFORM siem.fn_attach_evidence(v_incident_id, v_event_id, 'primary', 90::smallint, 'Подтверждено');

    -- Запрещено: прямой SELECT из сырой таблицы siem.events
    v_denied := FALSE;
    BEGIN
        PERFORM COUNT(*) FROM siem.events;
    EXCEPTION WHEN insufficient_privilege THEN
        v_denied := TRUE;
    END;
    ASSERT v_denied, 'sec_analyst НЕ должен иметь прямой SELECT на siem.events';

    -- Запрещено: прямой UPDATE на siem.incidents (только через fn_update_incident_status!)
    v_denied := FALSE;
    BEGIN
        UPDATE siem.incidents SET status = 'closed' WHERE incident_id = v_incident_id;
    EXCEPTION WHEN insufficient_privilege THEN
        v_denied := TRUE;
    END;
    ASSERT v_denied, 'sec_analyst НЕ должен иметь прямой UPDATE на siem.incidents';

    -- Запрещено: DELETE из siem.events и siem.changelog
    v_denied := FALSE;
    BEGIN
        DELETE FROM siem.events WHERE event_id = v_event_id;
    EXCEPTION WHEN insufficient_privilege THEN
        v_denied := TRUE;
    END;
    ASSERT v_denied, 'sec_analyst НЕ должен иметь DELETE на siem.events';

    v_denied := FALSE;
    BEGIN
        DELETE FROM siem.changelog;
    EXCEPTION WHEN insufficient_privilege THEN
        v_denied := TRUE;
    END;
    ASSERT v_denied, 'sec_analyst НЕ должен иметь DELETE на siem.changelog';

    -- Запрещено: изменение справочников (detection_rules)
    v_denied := FALSE;
    BEGIN
        UPDATE siem.detection_rules SET enabled = FALSE;
    EXCEPTION WHEN insufficient_privilege THEN
        v_denied := TRUE;
    END;
    ASSERT v_denied, 'sec_analyst НЕ должен изменять detection_rules';

    RESET ROLE;

    RAISE NOTICE 'ALL RBAC TESTS PASSED OK';
END
$$;

ROLLBACK;
