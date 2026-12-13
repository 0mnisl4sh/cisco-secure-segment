-- =============================================================================
-- Этап 2.1: Схема базы данных SIEM (13 таблиц, 3НФ) для PostgreSQL 18
-- Источник архитектуры: config/R1_running-config.txt и утверждённая ER-схема.
-- =============================================================================

CREATE SCHEMA IF NOT EXISTS siem;
COMMENT ON SCHEMA siem IS 'Схема SIEM для сетевого стенда cisco-secure-segment (Cisco IOSv R1)';

-- -----------------------------------------------------------------------------
-- СТАТИЧЕСКИЕ ТАБЛИЦЫ (9 справочников – строго по конфигурации стенда)
-- -----------------------------------------------------------------------------

-- 1. Зоны безопасности ZBFW
CREATE TABLE siem.zones (
    zone_id     SERIAL PRIMARY KEY,
    name        VARCHAR(32) NOT NULL UNIQUE,
    subnet      CIDR,
    description TEXT NOT NULL,
    CONSTRAINT chk_zones_self_subnet CHECK ((name = 'SELF') = (subnet IS NULL))
);

COMMENT ON TABLE  siem.zones IS 'Зоны безопасности ZBFW маршрутизатора R1 (4 сетевые зоны + SELF)';
COMMENT ON COLUMN siem.zones.subnet IS 'Подсеть зоны в формате CIDR (NULL только для зоны SELF)';

-- 2. Узлы сетевого стенда
CREATE TABLE siem.hosts (
    host_id   SERIAL PRIMARY KEY,
    hostname  VARCHAR(64) NOT NULL UNIQUE,
    cml_node  VARCHAR(64) NOT NULL,
    os        VARCHAR(64) NOT NULL,
    role      TEXT NOT NULL
);

COMMENT ON TABLE siem.hosts IS 'Активы (узлы) стенда CML 2.10: R1, PC-USER, PC-SRV, DMZ-WEB, ISP';

-- 3. Сетевые интерфейсы узлов
CREATE TABLE siem.interfaces (
    interface_id SERIAL PRIMARY KEY,
    host_id      INT NOT NULL REFERENCES siem.hosts(host_id) ON DELETE RESTRICT,
    zone_id      INT NOT NULL REFERENCES siem.zones(zone_id) ON DELETE RESTRICT,
    if_name      VARCHAR(32) NOT NULL,
    ip_address   INET NOT NULL UNIQUE,
    nat_mode     VARCHAR(16) NOT NULL DEFAULT 'none'
                 CHECK (nat_mode IN ('none', 'inside', 'outside', 'static_nat')),
    urpf_mode    VARCHAR(32) NOT NULL DEFAULT 'none'
                 CHECK (urpf_mode IN ('none', 'strict_rx', 'strict_rx_default')),
    CONSTRAINT uq_interfaces_host_if UNIQUE (host_id, if_name)
);

CREATE INDEX idx_interfaces_host_id ON siem.interfaces (host_id);
CREATE INDEX idx_interfaces_zone_id ON siem.interfaces (zone_id);

COMMENT ON TABLE siem.interfaces IS 'Сетевые интерфейсы, IP-адреса, режимы NAT и uRPF узлов стенда';

-- 4. Пары зон ZBFW (ровно 20 пар для 5 зон)
CREATE TABLE siem.zone_pairs (
    zone_pair_id SERIAL PRIMARY KEY,
    name         VARCHAR(64) NOT NULL UNIQUE,
    src_zone_id  INT NOT NULL REFERENCES siem.zones(zone_id) ON DELETE RESTRICT,
    dst_zone_id  INT NOT NULL REFERENCES siem.zones(zone_id) ON DELETE RESTRICT,
    policy_map   VARCHAR(64) NOT NULL,
    CONSTRAINT uq_zone_pairs_src_dst UNIQUE (src_zone_id, dst_zone_id),
    CONSTRAINT chk_zone_pairs_diff   CHECK (src_zone_id <> dst_zone_id)
);

CREATE INDEX idx_zone_pairs_src_zone ON siem.zone_pairs (src_zone_id);
CREATE INDEX idx_zone_pairs_dst_zone ON siem.zone_pairs (dst_zone_id);

COMMENT ON TABLE siem.zone_pairs IS 'Направленные пары зон ZBFW и привязанные policy-map (20 пар)';

-- 5. Правила межсетевого экрана ZBFW
CREATE TABLE siem.firewall_rules (
    rule_id      SERIAL PRIMARY KEY,
    zone_pair_id INT NOT NULL REFERENCES siem.zone_pairs(zone_pair_id) ON DELETE RESTRICT,
    class_map    VARCHAR(64) NOT NULL,
    protocol     VARCHAR(16) NOT NULL CHECK (protocol IN ('tcp', 'udp', 'icmp', 'any')),
    dst_port     INT CHECK (dst_port IS NULL OR (dst_port BETWEEN 1 AND 65535)),
    action       VARCHAR(16) NOT NULL CHECK (action IN ('inspect', 'pass', 'drop')),
    logging      VARCHAR(16) NOT NULL CHECK (logging IN ('audit_trail', 'drop_log', 'none')),
    CONSTRAINT uq_firewall_rules_entry UNIQUE NULLS NOT DISTINCT (zone_pair_id, class_map, protocol, dst_port)
);

CREATE INDEX idx_firewall_rules_zp ON siem.firewall_rules (zone_pair_id);

COMMENT ON TABLE siem.firewall_rules IS 'Атомарные правила классов ZBFW (протокол, порт, действие, аудит)';

-- 6. Правила списков доступа ACL (MGMT-ACCESS, OUTSIDE-IN)
CREATE TABLE siem.acl_rules (
    acl_rule_id SERIAL PRIMARY KEY,
    acl_name    VARCHAR(64) NOT NULL,
    seq_order   INT NOT NULL CHECK (seq_order > 0),
    action      VARCHAR(16) NOT NULL CHECK (action IN ('permit', 'deny')),
    src_network CIDR NOT NULL,
    dst_port    INT CHECK (dst_port IS NULL OR (dst_port BETWEEN 1 AND 65535)),
    log_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    description TEXT,
    CONSTRAINT uq_acl_rules_name_seq UNIQUE (acl_name, seq_order)
);

CREATE INDEX idx_acl_rules_name ON siem.acl_rules (acl_name);

COMMENT ON TABLE siem.acl_rules IS 'Правила списков доступа Cisco IOS (OUTSIDE-IN и MGMT-ACCESS)';

-- 7. Учётные записи (IOS + RBAC БД)
CREATE TABLE siem.accounts (
    account_id    SERIAL PRIMARY KEY,
    username      VARCHAR(64) NOT NULL UNIQUE,
    ios_privilege SMALLINT CHECK (ios_privilege IS NULL OR ios_privilege BETWEEN 0 AND 15),
    db_role       VARCHAR(64) NOT NULL,
    description   TEXT NOT NULL
);

COMMENT ON TABLE siem.accounts IS 'Учётные записи R1 и сервисные/аналитические роли БД (admin, auditor, syslog_ingestor)';

-- 8. Справочник типов событий Cisco IOS
CREATE TABLE siem.event_types (
    event_type_id SERIAL PRIMARY KEY,
    facility      VARCHAR(32) NOT NULL,
    mnemonic      VARCHAR(64) NOT NULL,
    ios_level     SMALLINT NOT NULL CHECK (ios_level BETWEEN 0 AND 7),
    base_risk     SMALLINT NOT NULL CHECK (base_risk BETWEEN 0 AND 100),
    description   TEXT NOT NULL,
    CONSTRAINT uq_event_types_fac_mnem UNIQUE (facility, mnemonic)
);

COMMENT ON TABLE  siem.event_types IS 'Справочник мнемоник Cisco IOS 15.9(3)M12 с уровнем важности и базовым риском';
COMMENT ON COLUMN siem.event_types.base_risk IS 'Базовый балл риска события (0..100), используется по умолчанию для улик';

-- 9. Правила корреляции (настройки для Триггера 1)
CREATE TABLE siem.detection_rules (
    rule_id       SERIAL PRIMARY KEY,
    name          VARCHAR(128) NOT NULL UNIQUE,
    event_type_id INT NOT NULL REFERENCES siem.event_types(event_type_id) ON DELETE RESTRICT,
    zone_pair_id  INT REFERENCES siem.zone_pairs(zone_pair_id) ON DELETE RESTRICT,
    threshold     INT NOT NULL CHECK (threshold >= 1),
    window_sec    INT NOT NULL CHECK (window_sec > 0),
    severity      VARCHAR(16) NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    risk_weight   SMALLINT NOT NULL CHECK (risk_weight BETWEEN 0 AND 100),
    enabled       BOOLEAN NOT NULL DEFAULT TRUE,
    description   TEXT NOT NULL
);

CREATE INDEX idx_detection_rules_event_type ON siem.detection_rules (event_type_id);
CREATE INDEX idx_detection_rules_zone_pair  ON siem.detection_rules (zone_pair_id);

COMMENT ON TABLE siem.detection_rules IS 'Пороговые правила корреляции событий для автоматического создания инцидентов';

-- -----------------------------------------------------------------------------
-- ДИНАМИЧЕСКИЕ ТАБЛИЦЫ (4 растущие таблицы)
-- -----------------------------------------------------------------------------

-- 10. Неизменяемый журнал событий (append-only: только INSERT)
CREATE TABLE siem.events (
    event_id      BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    seq_no        INT,
    occurred_at   TIMESTAMPTZ NOT NULL,
    event_type_id INT NOT NULL REFERENCES siem.event_types(event_type_id) ON DELETE RESTRICT,
    zone_pair_id  INT REFERENCES siem.zone_pairs(zone_pair_id) ON DELETE RESTRICT,
    acl_rule_id   INT REFERENCES siem.acl_rules(acl_rule_id) ON DELETE RESTRICT,
    account_id    INT REFERENCES siem.accounts(account_id) ON DELETE RESTRICT,
    src_ip        INET,
    src_port      INT CHECK (src_port IS NULL OR (src_port BETWEEN 0 AND 65535)),
    dst_ip        INET,
    dst_port      INT CHECK (dst_port IS NULL OR (dst_port BETWEEN 0 AND 65535)),
    protocol      VARCHAR(16),
    raw_message   TEXT NOT NULL
);

CREATE INDEX idx_events_occurred_src  ON siem.events (occurred_at DESC, src_ip);
CREATE INDEX idx_events_type_occurred ON siem.events (event_type_id, occurred_at);
CREATE INDEX idx_events_zone_pair     ON siem.events (zone_pair_id);
CREATE INDEX idx_events_acl_rule      ON siem.events (acl_rule_id);
CREATE INDEX idx_events_account       ON siem.events (account_id);
CREATE INDEX idx_events_seq_no        ON siem.events (seq_no);

COMMENT ON TABLE  siem.events IS 'Неизменяемый (append-only) журнал распарсенных событий syslog маршрутизатора R1';
COMMENT ON COLUMN siem.events.seq_no IS 'Порядковый номер сообщения Cisco IOS (service sequence-numbers)';

-- 11. Карточки инцидентов (создаются Триггером 1)
CREATE TABLE siem.incidents (
    incident_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    rule_id     INT NOT NULL REFERENCES siem.detection_rules(rule_id) ON DELETE RESTRICT,
    src_ip      INET NOT NULL,
    status      VARCHAR(16) NOT NULL DEFAULT 'open'
                CHECK (status IN ('open', 'investigating', 'closed')),
    assigned_to INT REFERENCES siem.accounts(account_id) ON DELETE SET NULL,
    opened_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    closed_at   TIMESTAMPTZ,
    CONSTRAINT chk_incidents_closed_at CHECK ((status = 'closed') = (closed_at IS NOT NULL))
);

-- Частичный уникальный индекс: не более одного открытого инцидента на пару (src_ip, rule_id)
CREATE UNIQUE INDEX uq_incidents_open_src_rule
    ON siem.incidents (src_ip, rule_id)
    WHERE status <> 'closed';

CREATE INDEX idx_incidents_rule_id     ON siem.incidents (rule_id);
CREATE INDEX idx_incidents_assigned_to ON siem.incidents (assigned_to);
CREATE INDEX idx_incidents_status      ON siem.incidents (status);

COMMENT ON TABLE siem.incidents IS 'Карточки инцидентов ИБ с дедупликацией открытых кейсов по (src_ip, rule_id)';

-- 12. Улики инцидента (атрибутивная связка M:N между incidents и events, без UPDATE по events)
CREATE TABLE siem.evidence (
    incident_id BIGINT NOT NULL REFERENCES siem.incidents(incident_id) ON DELETE CASCADE,
    event_id    BIGINT NOT NULL REFERENCES siem.events(event_id) ON DELETE RESTRICT,
    added_by    INT NOT NULL REFERENCES siem.accounts(account_id) ON DELETE RESTRICT,
    verdict     VARCHAR(16) NOT NULL DEFAULT 'primary'
                CHECK (verdict IN ('primary', 'supporting', 'noise')),
    risk_points SMALLINT NOT NULL CHECK (risk_points BETWEEN 0 AND 100),
    reason      TEXT NOT NULL,
    added_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (incident_id, event_id)
);

CREATE INDEX idx_evidence_event_id ON siem.evidence (event_id);
CREATE INDEX idx_evidence_added_by ON siem.evidence (added_by);

COMMENT ON TABLE siem.evidence IS 'Связка M:N улик инцидентов с оценкой риска и вердиктом аналитика (без изменения events)';

-- 13. Журнал аудита смены статусов инцидентов (ведётся Триггером 2)
CREATE TABLE siem.changelog (
    change_id   BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    incident_id BIGINT NOT NULL REFERENCES siem.incidents(incident_id) ON DELETE CASCADE,
    changed_by  INT NOT NULL REFERENCES siem.accounts(account_id) ON DELETE RESTRICT,
    old_status  VARCHAR(16) CHECK (old_status IS NULL OR old_status IN ('open', 'investigating', 'closed')),
    new_status  VARCHAR(16) NOT NULL CHECK (new_status IN ('open', 'investigating', 'closed')),
    comment     TEXT NOT NULL,
    changed_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_changelog_incident_id ON siem.changelog (incident_id);
CREATE INDEX idx_changelog_changed_by  ON siem.changelog (changed_by);

COMMENT ON TABLE siem.changelog IS 'Аудиторский след переходов статусов инцидентов (автозаполнение триггером)';
