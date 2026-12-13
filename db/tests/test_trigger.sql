-- =============================================================================
-- Автотест триггеров корреляции, аудита статусов и функций аналитика
-- Выполняется в откатываемой транзакции (BEGIN ... ROLLBACK), не оставляет мусора.
-- Запуск: psql -v ON_ERROR_STOP=1 -f db/tests/test_trigger.sql
-- =============================================================================

BEGIN;

DO $$
DECLARE
    v_et_login_fail INT;
    v_et_drop       INT;
    v_zp_dmz_srv    INT;
    v_inc_cnt       INT;
    v_ev_cnt        INT;
    v_inc_id        BIGINT;
    v_inc_id_2      BIGINT;
    v_first_ev_id   BIGINT;
    v_closed_at     TIMESTAMPTZ;
    v_cl_cnt        INT;
    v_score_before  INT;
    v_score_after   INT;
    v_risk_before   BIGINT;
    v_risk_after    BIGINT;
    v_test_ip       INET := '198.51.100.55';
    v_dmz_test_ip   INET := '198.51.100.77';
BEGIN
    SELECT event_type_id INTO v_et_login_fail
    FROM siem.event_types WHERE facility = 'SEC_LOGIN' AND mnemonic = 'LOGIN_FAILED';

    SELECT event_type_id INTO v_et_drop
    FROM siem.event_types WHERE facility = 'FW' AND mnemonic = 'DROP_PKT';

    SELECT zone_pair_id INTO v_zp_dmz_srv
    FROM siem.zone_pairs WHERE name = 'ZP-DMZ-SERVERS';

    -- 1. Единичная опечатка (1 LOGIN_FAILED) НЕ должна открывать инцидент (порог 3 за 60 с)
    INSERT INTO siem.events (seq_no, occurred_at, event_type_id, src_ip, dst_ip, dst_port, protocol, raw_message)
    VALUES (990001, '2026-12-13 12:00:00+03', v_et_login_fail, v_test_ip, '192.168.10.1', 22, 'tcp', 'TEST typo 1')
    RETURNING event_id INTO v_first_ev_id;

    SELECT COUNT(*) INTO v_inc_cnt FROM siem.incidents WHERE src_ip = v_test_ip;
    ASSERT v_inc_cnt = 0, format('Ожидалось 0 инцидентов после 1 опечатки, получено %s', v_inc_cnt);

    -- 2. Ещё 2 неудачи в окне 60 с -> должен открыться ровно 1 инцидент с 3 уликами
    INSERT INTO siem.events (seq_no, occurred_at, event_type_id, src_ip, dst_ip, dst_port, protocol, raw_message) VALUES
        (990002, '2026-12-13 12:00:10+03', v_et_login_fail, v_test_ip, '192.168.10.1', 22, 'tcp', 'TEST brute 2'),
        (990003, '2026-12-13 12:00:20+03', v_et_login_fail, v_test_ip, '192.168.10.1', 22, 'tcp', 'TEST brute 3');

    SELECT COUNT(*), MIN(incident_id) INTO v_inc_cnt, v_inc_id
    FROM siem.incidents WHERE src_ip = v_test_ip;
    ASSERT v_inc_cnt = 1, format('Ожидался 1 инцидент после 3 неудач, получено %s', v_inc_cnt);

    SELECT COUNT(*) INTO v_ev_cnt FROM siem.evidence WHERE incident_id = v_inc_id;
    ASSERT v_ev_cnt = 3, format('Ожидалось 3 улики в evidence, получено %s', v_ev_cnt);

    -- 3. 4-я неудача НЕ создаёт дубль (частичный UNIQUE), а добавляет 4-ю улику в тот же инцидент
    INSERT INTO siem.events (seq_no, occurred_at, event_type_id, src_ip, dst_ip, dst_port, protocol, raw_message)
    VALUES (990004, '2026-12-13 12:00:25+03', v_et_login_fail, v_test_ip, '192.168.10.1', 22, 'tcp', 'TEST brute 4');

    SELECT COUNT(*) INTO v_inc_cnt FROM siem.incidents WHERE src_ip = v_test_ip;
    ASSERT v_inc_cnt = 1, format('Дедупликация нарушена: инцидентов %s вместо 1', v_inc_cnt);

    SELECT COUNT(*) INTO v_ev_cnt FROM siem.evidence WHERE incident_id = v_inc_id;
    ASSERT v_ev_cnt = 4, format('Ожидалось 4 улики после 4-го события, получено %s', v_ev_cnt);

    -- 4. Пометка одной улики как noise должна уменьшить и risk_score (0..100), и raw_risk_sum
    SELECT risk_score, raw_risk_sum INTO v_score_before, v_risk_before
    FROM siem.v_incidents_summary WHERE incident_id = v_inc_id;
    ASSERT v_score_before = 90 AND v_risk_before = 300,
        format('Ожидались risk_score=90 (75+3*5) и raw_risk_sum=300, получено %s / %s', v_score_before, v_risk_before);

    PERFORM siem.fn_set_evidence_verdict(v_inc_id, v_first_ev_id, 'noise', NULL, 'Ложное срабатывание');

    SELECT risk_score, raw_risk_sum INTO v_score_after, v_risk_after
    FROM siem.v_incidents_summary WHERE incident_id = v_inc_id;
    ASSERT v_score_after = 85 AND v_risk_after = 225,
        format('После noise ожидались risk_score=85 (75+2*5) и raw_risk_sum=225, получено %s / %s', v_score_after, v_risk_after);

    -- 5. Переходы статуса через fn_update_incident_status (Триггер 2 + closed_at + changelog)
    PERFORM siem.fn_update_incident_status(v_inc_id, 'investigating', 'Взято в работу', 'auditor');
    SELECT closed_at INTO v_closed_at FROM siem.incidents WHERE incident_id = v_inc_id;
    ASSERT v_closed_at IS NULL, 'У investigating closed_at должен быть NULL';

    PERFORM siem.fn_update_incident_status(v_inc_id, 'closed', 'Подтверждено и закрыто', 'auditor');
    SELECT closed_at INTO v_closed_at FROM siem.incidents WHERE incident_id = v_inc_id;
    ASSERT v_closed_at IS NOT NULL, 'У closed closed_at должен заполниться автоматически';

    SELECT COUNT(*) INTO v_cl_cnt FROM siem.changelog WHERE incident_id = v_inc_id;
    ASSERT v_cl_cnt = 3, format('Ожидалось 3 записи в changelog (open, investigating, closed), получено %s', v_cl_cnt);

    -- 6. Новая атака после закрытия должна открыть НОВЫЙ инцидент (частичный UNIQUE WHERE status <> closed)
    INSERT INTO siem.events (seq_no, occurred_at, event_type_id, src_ip, dst_ip, dst_port, protocol, raw_message) VALUES
        (990005, '2026-12-13 12:10:00+03', v_et_login_fail, v_test_ip, '192.168.10.1', 22, 'tcp', 'TEST wave2 1'),
        (990006, '2026-12-13 12:10:05+03', v_et_login_fail, v_test_ip, '192.168.10.1', 22, 'tcp', 'TEST wave2 2'),
        (990007, '2026-12-13 12:10:10+03', v_et_login_fail, v_test_ip, '192.168.10.1', 22, 'tcp', 'TEST wave2 3');

    SELECT COUNT(*), MAX(incident_id) INTO v_inc_cnt, v_inc_id_2
    FROM siem.incidents WHERE src_ip = v_test_ip;
    ASSERT v_inc_cnt = 2 AND v_inc_id_2 > v_inc_id,
        format('После закрытия должен открыться 2-й инцидент, получено %s', v_inc_cnt);

    -- 7. 1 пакет DMZ -> SERVERS (ZP-DMZ-SERVERS) сразу открывает critical-инцидент
    INSERT INTO siem.events (seq_no, occurred_at, event_type_id, zone_pair_id, src_ip, dst_ip, dst_port, protocol, raw_message)
    VALUES (990008, '2026-12-13 12:15:00+03', v_et_drop, v_zp_dmz_srv, v_dmz_test_ip, '192.168.11.10', 3306, 'tcp', 'TEST dmz->srv');

    SELECT COUNT(*) INTO v_inc_cnt
    FROM siem.v_incidents_summary
    WHERE src_ip = v_dmz_test_ip AND severity = 'critical' AND risk_score = 90 AND raw_risk_sum = 90;
    ASSERT v_inc_cnt = 1, 'Ожидался 1 critical инцидент (risk_score=90, raw_risk_sum=90) для ZP-DMZ-SERVERS';

    RAISE NOTICE 'ALL TRIGGER TESTS PASSED OK';
END
$$;

ROLLBACK;
