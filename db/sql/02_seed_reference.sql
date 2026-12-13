-- =============================================================================
-- Этап 2.2: Заполнение 9 статических справочных таблиц строго по конфигурации R1
-- Источники: config/R1_running-config.txt, config/steps/01..07, config/hosts/*,
--            db/ingestor/tests/fixtures/r1_real.log
-- =============================================================================

BEGIN;

-- 1. Зоны безопасности (5 зон)
INSERT INTO siem.zones (name, subnet, description) VALUES
    ('USERS',   '192.168.10.0/24', 'Сегмент рабочих станций сотрудников и администраторов'),
    ('SERVERS', '192.168.11.0/24', 'Сегмент внутренних серверов (изолирован от DMZ и входящего трафика)'),
    ('DMZ',     '192.168.20.0/24', 'Демилитаризованная зона с опубликованным веб-сервером'),
    ('OUTSIDE', '203.0.113.0/29',  'Внешний сегмент провайдера TEST-NET-3 (RFC 5737)'),
    ('SELF',    NULL,              'Собственная зона управления маршрутизатора R1 (control plane)')
ON CONFLICT (name) DO NOTHING;

-- 2. Узлы стенда (5 узлов)
INSERT INTO siem.hosts (hostname, cml_node, os, role) VALUES
    ('R1',      'iosv',     'Cisco IOS 15.9(3)M12', 'Пограничный маршрутизатор и межсетевой экран ZBFW'),
    ('PC-USER', 'alpine-1', 'Alpine Linux 3.23',    'Рабочее место сотрудника и администратора (USERS)'),
    ('PC-SRV',  'alpine-2', 'Alpine Linux 3.23',    'Внутренний сервер приложений (SERVERS)'),
    ('DMZ-WEB', 'ubuntu-0', 'Ubuntu 24.04 LTS',     'Публичный веб-сервер nginx (снаружи 203.0.113.3)'),
    ('ISP',     'alpine-0', 'Alpine Linux 3.23',    'Провайдер, внешний клиент и источник тестовых атак')
ON CONFLICT (hostname) DO NOTHING;

-- 3. Интерфейсы узлов (8 интерфейсов)
INSERT INTO siem.interfaces (host_id, zone_id, if_name, ip_address, nat_mode, urpf_mode)
SELECT h.host_id, z.zone_id, v.if_name, v.ip_address::inet, v.nat_mode, v.urpf_mode
FROM (VALUES
    ('R1',      'SERVERS', 'GigabitEthernet0/0', '192.168.11.1/24',  'inside',     'strict_rx'),
    ('R1',      'USERS',   'GigabitEthernet0/1', '192.168.10.1/24',  'inside',     'strict_rx'),
    ('R1',      'DMZ',     'GigabitEthernet0/2', '192.168.20.1/24',  'inside',     'strict_rx'),
    ('R1',      'OUTSIDE', 'GigabitEthernet0/3', '203.0.113.1/29',   'outside',    'strict_rx_default'),
    ('PC-USER', 'USERS',   'eth0',               '192.168.10.10/24', 'none',       'none'),
    ('PC-SRV',  'SERVERS', 'eth0',               '192.168.11.10/24', 'none',       'none'),
    ('DMZ-WEB', 'DMZ',     'ens2',               '192.168.20.10/24', 'static_nat', 'none'),
    ('ISP',     'OUTSIDE', 'eth0',               '203.0.113.2/29',   'none',       'none')
) AS v(hostname, zone_name, if_name, ip_address, nat_mode, urpf_mode)
JOIN siem.hosts h ON h.hostname = v.hostname
JOIN siem.zones z ON z.name = v.zone_name
ON CONFLICT (host_id, if_name) DO NOTHING;

-- 4. Пары зон ZBFW (ровно 20 пар: 6 разрешённых + 6 запрещённых + 8 с SELF)
INSERT INTO siem.zone_pairs (name, src_zone_id, dst_zone_id, policy_map)
SELECT v.name, sz.zone_id, dz.zone_id, v.policy_map
FROM (VALUES
    -- Разрешённые межсегментные
    ('ZP-USERS-SERVERS',   'USERS',   'SERVERS', 'PM-USERS-SRV'),
    ('ZP-USERS-DMZ',       'USERS',   'DMZ',     'PM-USERS-DMZ'),
    ('ZP-USERS-OUTSIDE',   'USERS',   'OUTSIDE', 'PM-INSPECT-ALL'),
    ('ZP-SERVERS-OUTSIDE', 'SERVERS', 'OUTSIDE', 'PM-INSPECT-ALL'),
    ('ZP-DMZ-OUTSIDE',     'DMZ',     'OUTSIDE', 'PM-INSPECT-ALL'),
    ('ZP-OUTSIDE-DMZ',     'OUTSIDE', 'DMZ',     'PM-OUT-DMZ'),
    -- Запрещённые межсегментные
    ('ZP-SERVERS-USERS',   'SERVERS', 'USERS',   'PM-DROP-LOG'),
    ('ZP-SERVERS-DMZ',     'SERVERS', 'DMZ',     'PM-DROP-LOG'),
    ('ZP-DMZ-USERS',       'DMZ',     'USERS',   'PM-DROP-LOG'),
    ('ZP-DMZ-SERVERS',     'DMZ',     'SERVERS', 'PM-DROP-LOG'),
    ('ZP-OUTSIDE-USERS',   'OUTSIDE', 'USERS',   'PM-DROP-LOG'),
    ('ZP-OUTSIDE-SERVERS', 'OUTSIDE', 'SERVERS', 'PM-DROP-LOG'),
    -- Направления к/от маршрутизатора (SELF)
    ('ZP-OUTSIDE-SELF',    'OUTSIDE', 'SELF',    'PM-DROP-LOG'),
    ('ZP-SELF-OUTSIDE',    'SELF',    'OUTSIDE', 'PM-SELF-OUT'),
    ('ZP-SERVERS-SELF',    'SERVERS', 'SELF',    'PM-INSIDE-SELF'),
    ('ZP-SELF-SERVERS',    'SELF',    'SERVERS', 'PM-SELF-OUT'),
    ('ZP-DMZ-SELF',        'DMZ',     'SELF',    'PM-INSIDE-SELF'),
    ('ZP-SELF-DMZ',        'SELF',    'DMZ',     'PM-SELF-OUT'),
    ('ZP-USERS-SELF',      'USERS',   'SELF',    'PM-USERS-SELF'),
    ('ZP-SELF-USERS',      'SELF',    'USERS',   'PM-SELF-OUT')
) AS v(name, src_zone, dst_zone, policy_map)
JOIN siem.zones sz ON sz.name = v.src_zone
JOIN siem.zones dz ON dz.name = v.dst_zone
ON CONFLICT (name) DO NOTHING;

-- 5. Правила ZBFW (из 04_zone_firewall.txt + 07_logging_to_db.txt)
INSERT INTO siem.firewall_rules (zone_pair_id, class_map, protocol, dst_port, action, logging)
SELECT zp.zone_pair_id, v.class_map, v.protocol, v.dst_port, v.action, v.logging
FROM (VALUES
    -- ZP-USERS-SERVERS (PM-USERS-SRV + PAR-AUDIT)
    ('ZP-USERS-SERVERS',   'CM-USERS-SRV',  'tcp',  22,   'inspect', 'audit_trail'),
    ('ZP-USERS-SERVERS',   'CM-USERS-SRV',  'tcp',  80,   'inspect', 'audit_trail'),
    ('ZP-USERS-SERVERS',   'CM-USERS-SRV',  'tcp',  443,  'inspect', 'audit_trail'),
    ('ZP-USERS-SERVERS',   'CM-USERS-SRV',  'icmp', NULL, 'inspect', 'audit_trail'),
    ('ZP-USERS-SERVERS',   'class-default', 'any',  NULL, 'drop',    'drop_log'),
    -- ZP-USERS-DMZ (PM-USERS-DMZ + PAR-AUDIT)
    ('ZP-USERS-DMZ',       'CM-ALL',        'tcp',  NULL, 'inspect', 'audit_trail'),
    ('ZP-USERS-DMZ',       'CM-ALL',        'udp',  NULL, 'inspect', 'audit_trail'),
    ('ZP-USERS-DMZ',       'CM-ALL',        'icmp', NULL, 'inspect', 'audit_trail'),
    ('ZP-USERS-DMZ',       'class-default', 'any',  NULL, 'drop',    'drop_log'),
    -- Исходящие в Интернет (PM-INSPECT-ALL)
    ('ZP-USERS-OUTSIDE',   'CM-ALL',        'tcp',  NULL, 'inspect', 'none'),
    ('ZP-USERS-OUTSIDE',   'CM-ALL',        'udp',  NULL, 'inspect', 'none'),
    ('ZP-USERS-OUTSIDE',   'CM-ALL',        'icmp', NULL, 'inspect', 'none'),
    ('ZP-USERS-OUTSIDE',   'class-default', 'any',  NULL, 'drop',    'drop_log'),
    ('ZP-SERVERS-OUTSIDE', 'CM-ALL',        'tcp',  NULL, 'inspect', 'none'),
    ('ZP-SERVERS-OUTSIDE', 'CM-ALL',        'udp',  NULL, 'inspect', 'none'),
    ('ZP-SERVERS-OUTSIDE', 'CM-ALL',        'icmp', NULL, 'inspect', 'none'),
    ('ZP-SERVERS-OUTSIDE', 'class-default', 'any',  NULL, 'drop',    'drop_log'),
    ('ZP-DMZ-OUTSIDE',     'CM-ALL',        'tcp',  NULL, 'inspect', 'none'),
    ('ZP-DMZ-OUTSIDE',     'CM-ALL',        'udp',  NULL, 'inspect', 'none'),
    ('ZP-DMZ-OUTSIDE',     'CM-ALL',        'icmp', NULL, 'inspect', 'none'),
    ('ZP-DMZ-OUTSIDE',     'class-default', 'any',  NULL, 'drop',    'drop_log'),
    -- ZP-OUTSIDE-DMZ (PM-OUT-DMZ + PAR-AUDIT)
    ('ZP-OUTSIDE-DMZ',     'CM-DMZ-WEB',    'tcp',  80,   'inspect', 'audit_trail'),
    ('ZP-OUTSIDE-DMZ',     'CM-DMZ-WEB',    'tcp',  443,  'inspect', 'audit_trail'),
    ('ZP-OUTSIDE-DMZ',     'class-default', 'any',  NULL, 'drop',    'drop_log'),
    -- Полностью запрещённые пары (PM-DROP-LOG)
    ('ZP-SERVERS-USERS',   'class-default', 'any',  NULL, 'drop',    'drop_log'),
    ('ZP-SERVERS-DMZ',     'class-default', 'any',  NULL, 'drop',    'drop_log'),
    ('ZP-DMZ-USERS',       'class-default', 'any',  NULL, 'drop',    'drop_log'),
    ('ZP-DMZ-SERVERS',     'class-default', 'any',  NULL, 'drop',    'drop_log'),
    ('ZP-OUTSIDE-USERS',   'class-default', 'any',  NULL, 'drop',    'drop_log'),
    ('ZP-OUTSIDE-SERVERS', 'class-default', 'any',  NULL, 'drop',    'drop_log'),
    ('ZP-OUTSIDE-SELF',    'class-default', 'any',  NULL, 'drop',    'drop_log'),
    -- Доступ к R1 (SELF)
    ('ZP-USERS-SELF',      'CM-MGMT-SSH',   'tcp',  22,   'inspect', 'none'),
    ('ZP-USERS-SELF',      'CM-ICMP',       'icmp', NULL, 'inspect', 'none'),
    ('ZP-USERS-SELF',      'class-default', 'any',  NULL, 'drop',    'drop_log'),
    ('ZP-SERVERS-SELF',    'CM-ICMP',       'icmp', NULL, 'inspect', 'none'),
    ('ZP-SERVERS-SELF',    'class-default', 'any',  NULL, 'drop',    'drop_log'),
    ('ZP-DMZ-SELF',        'CM-ICMP',       'icmp', NULL, 'inspect', 'none'),
    ('ZP-DMZ-SELF',        'class-default', 'any',  NULL, 'drop',    'drop_log'),
    -- Собственный исходящий трафик R1 (PM-SELF-OUT)
    ('ZP-SELF-OUTSIDE',    'CM-ALL',        'tcp',  NULL, 'inspect', 'none'),
    ('ZP-SELF-OUTSIDE',    'CM-ALL',        'udp',  NULL, 'inspect', 'none'),
    ('ZP-SELF-OUTSIDE',    'CM-ALL',        'icmp', NULL, 'inspect', 'none'),
    ('ZP-SELF-OUTSIDE',    'class-default', 'any',  NULL, 'drop',    'drop_log'),
    ('ZP-SELF-SERVERS',    'CM-ALL',        'tcp',  NULL, 'inspect', 'none'),
    ('ZP-SELF-SERVERS',    'CM-ALL',        'udp',  NULL, 'inspect', 'none'),
    ('ZP-SELF-SERVERS',    'CM-ALL',        'icmp', NULL, 'inspect', 'none'),
    ('ZP-SELF-SERVERS',    'class-default', 'any',  NULL, 'drop',    'drop_log'),
    ('ZP-SELF-DMZ',        'CM-ALL',        'tcp',  NULL, 'inspect', 'none'),
    ('ZP-SELF-DMZ',        'CM-ALL',        'udp',  NULL, 'inspect', 'none'),
    ('ZP-SELF-DMZ',        'CM-ALL',        'icmp', NULL, 'inspect', 'none'),
    ('ZP-SELF-DMZ',        'class-default', 'any',  NULL, 'drop',    'drop_log'),
    ('ZP-SELF-USERS',      'CM-ALL',        'tcp',  NULL, 'inspect', 'none'),
    ('ZP-SELF-USERS',      'CM-ALL',        'udp',  NULL, 'inspect', 'none'),
    ('ZP-SELF-USERS',      'CM-ALL',        'icmp', NULL, 'inspect', 'none'),
    ('ZP-SELF-USERS',      'class-default', 'any',  NULL, 'drop',    'drop_log')
) AS v(zp_name, class_map, protocol, dst_port, action, logging)
JOIN siem.zone_pairs zp ON zp.name = v.zp_name
ON CONFLICT (zone_pair_id, class_map, protocol, dst_port) DO NOTHING;

-- 6. Правила ACL (MGMT-ACCESS и OUTSIDE-IN из 02_management.txt и 03_antispoofing.txt)
INSERT INTO siem.acl_rules (acl_name, seq_order, action, src_network, dst_port, log_enabled, description) VALUES
    ('MGMT-ACCESS', 10,  'permit', '192.168.10.0/24', 22,   FALSE, 'Разрешён SSH-доступ на vty 0 4 только из сети USERS'),
    ('MGMT-ACCESS', 20,  'deny',   '0.0.0.0/0',       22,   TRUE,  'Запрет и логирование попыток vty из прочих сетей'),
    ('OUTSIDE-IN',  10,  'deny',   '10.0.0.0/8',      NULL, TRUE,  'Антиспуфинг: приватная сеть RFC 1918 (10/8)'),
    ('OUTSIDE-IN',  20,  'deny',   '172.16.0.0/12',   NULL, TRUE,  'Антиспуфинг: приватная сеть RFC 1918 (172.16/12)'),
    ('OUTSIDE-IN',  30,  'deny',   '192.168.0.0/16',  NULL, TRUE,  'Антиспуфинг: приватная сеть RFC 1918 (192.168/16)'),
    ('OUTSIDE-IN',  40,  'deny',   '0.0.0.0/8',       NULL, TRUE,  'Антиспуфинг: спецдиапазон 0.0.0.0/8'),
    ('OUTSIDE-IN',  50,  'deny',   '127.0.0.0/8',     NULL, TRUE,  'Антиспуфинг: loopback 127.0.0.0/8'),
    ('OUTSIDE-IN',  60,  'deny',   '169.254.0.0/16',  NULL, TRUE,  'Антиспуфинг: link-local 169.254.0.0/16'),
    ('OUTSIDE-IN',  70,  'deny',   '224.0.0.0/4',     NULL, TRUE,  'Антиспуфинг: multicast 224.0.0.0/4'),
    ('OUTSIDE-IN',  80,  'deny',   '240.0.0.0/4',     NULL, TRUE,  'Антиспуфинг: зарезервированный диапазон 240.0.0.0/4'),
    ('OUTSIDE-IN',  90,  'deny',   '203.0.113.1/32',  NULL, TRUE,  'Антиспуфинг: собственный внешний адрес R1'),
    ('OUTSIDE-IN',  100, 'deny',   '203.0.113.3/32',  NULL, TRUE,  'Антиспуфинг: опубликованный static NAT адрес DMZ-WEB'),
    ('OUTSIDE-IN',  110, 'permit', '0.0.0.0/0',       NULL, FALSE, 'Пропуск остального трафика в ZBFW')
ON CONFLICT (acl_name, seq_order) DO NOTHING;

-- 7. Учётные записи (IOS + RBAC БД)
INSERT INTO siem.accounts (username, ios_privilege, db_role, description) VALUES
    ('admin',           15,   'sec_admin',       'Администратор R1 (privilege 15) и владелец схемы siem'),
    ('auditor',         5,    'sec_analyst',     'Аудитор R1 (privilege 5) и аналитик ИБ в SIEM'),
    ('syslog_ingestor', NULL, 'syslog_ingestor', 'Сервисная роль парсера syslog_to_pg.py (только INSERT в events)')
ON CONFLICT (username) DO NOTHING;

-- 8. Типы событий Cisco IOS (все 18 реальных мнемоник из r1_real.log + IPACCESSLOGS + OTHER)
INSERT INTO siem.event_types (facility, mnemonic, ios_level, base_risk, description) VALUES
    ('FW',        'SESS_AUDIT_TRAIL_START', 6, 0,  'Начало разрешённой сессии ZBFW (PAR-AUDIT)'),
    ('FW',        'SESS_AUDIT_TRAIL',       6, 0,  'Завершение сессии ZBFW в IOS 15.9 (Stop session, объём байт)'),
    ('FW',        'DROP_PKT',               6, 30, 'Пакет отброшен политикой ZBFW (drop log)'),
    ('SEC',       'IPACCESSLOGP',           6, 45, 'Срабатывание расширенного ACL (OUTSIDE-IN, антиспуфинг)'),
    ('SEC',       'IPACCESSLOGS',           6, 45, 'Срабатывание стандартного ACL (MGMT-ACCESS)'),
    ('SEC',       'IPACCESSLOGRL',          6, 30, 'Достигнут лимит логирования ACL (rate-limited/missed packets)'),
    ('SEC_LOGIN', 'LOGIN_SUCCESS',          5, 0,  'Успешный вход пользователя на маршрутизатор R1'),
    ('SEC_LOGIN', 'LOGIN_FAILED',           4, 35, 'Неудачная попытка входа на маршрутизатор R1'),
    ('SEC_LOGIN', 'QUIET_MODE_ON',          1, 90, 'Активирован тихий режим login block-for (подбор пароля)'),
    ('SEC_LOGIN', 'QUIET_MODE_OFF',         5, 10, 'Завершение периода блокировки тихого режима R1'),
    ('SSH',       'SSH2_SESSION',           5, 0,  'Установлена транспортная SSHv2-сессия с R1'),
    ('SSH',       'SSH2_USERAUTH',          5, 5,  'Завершена аутентификация пользователя по SSHv2'),
    ('SSH',       'SSH2_CLOSE',             5, 0,  'Закрыта SSHv2-сессия на R1'),
    ('PARSER',    'CFGLOG_LOGGEDCMD',       5, 10, 'Зафиксирована команда изменения конфигурации R1 (archive log)'),
    ('SYS',       'CONFIG_I',               5, 15, 'Завершён сеанс конфигурирования маршрутизатора R1'),
    ('SYS',       'LOGOUT',                 6, 0,  'Выход пользователя из сеанса vty/console на R1'),
    ('SYS',       'LOGGINGHOST_STARTSTOP',  6, 10, 'Запуск или остановка отправки syslog на внешний сервер'),
    ('SYS',       'CLOCKUPDATE',            6, 0,  'Синхронизация системных часов R1 по NTP'),
    ('SYS',       'TTY_EXPIRE_TIMER',       6, 0,  'Закрытие неактивного сеанса vty/console по exec-timeout'),
    ('SYS',       'RELOAD',                 5, 20, 'Перезагрузка маршрутизатора R1'),
    ('LINK',      'UPDOWN',                 3, 15, 'Изменение физического состояния интерфейса R1'),
    ('LINEPROTO', 'UPDOWN',                 5, 10, 'Изменение состояния канального протокола интерфейса R1'),
    ('NTP',       'PEERSYNC',               5, 0,  'Синхронизация с NTP-сервером установлена'),
    ('NTP',       'PEERUNREACH',            4, 15, 'Потеряна доступность NTP-сервера'),
    ('GRUB',      'CONFIG_WRITING',         5, 5,  'Начало сохранения конфигурации IOSv на диск'),
    ('GRUB',      'CONFIG_WRITTEN',         5, 5,  'Успешное сохранение конфигурации IOSv на диск'),
    ('OTHER',     'UNKNOWN',                6, 5,  'Прочее или нераспознанное сообщение syslog')
ON CONFLICT (facility, mnemonic) DO NOTHING;

-- 9. Правила корреляции (откалиброваны под реальную политику стенда и поведение IOSv 15.9)
INSERT INTO siem.detection_rules
    (name, event_type_id, zone_pair_id, threshold, window_sec, severity, risk_weight, enabled, description)
SELECT v.name, et.event_type_id, zp.zone_pair_id, v.threshold, v.window_sec, v.severity, v.risk_weight, TRUE, v.description
FROM (VALUES
    ('SSH Brute-Force Lockout (Quiet Mode)',
     'SEC_LOGIN', 'QUIET_MODE_ON', NULL, 1, 300, 'critical', 95,
     'Сработал login block-for 120: активный подбор пароля к R1'),
    ('SSH Password Brute-Force (3+ Failures)',
     'SEC_LOGIN', 'LOGIN_FAILED', NULL, 3, 60, 'high', 75,
     '3 и более неудачных попыток входа SSH за 60 с (единичная опечатка не срабатывает)'),
    ('DMZ Lateral Movement to SERVERS',
     'FW', 'DROP_PKT', 'ZP-DMZ-SERVERS', 1, 300, 'critical', 90,
     'Даже 1 попытка обращения из DMZ в сегмент SERVERS (возможная компрометация DMZ-WEB)'),
    ('DMZ Unauthorized Probe to USERS',
     'FW', 'DROP_PKT', 'ZP-DMZ-USERS', 1, 300, 'high', 70,
     'Попытка инициировать соединение из DMZ в пользовательский сегмент USERS'),
    ('DMZ Attempt to Access R1 Management',
     'FW', 'DROP_PKT', 'ZP-DMZ-SELF', 1, 300, 'high', 75,
     'Попытка подключения из DMZ к закрытым портам управления R1 (SSH)'),
    ('SERVERS Policy Violation to DMZ',
     'FW', 'DROP_PKT', 'ZP-SERVERS-DMZ', 2, 300, 'high', 65,
     'Повторные попытки обращения из SERVERS в DMZ (нарушение ключевого запрета политики)'),
    ('SERVERS Unauthorized Access to R1',
     'FW', 'DROP_PKT', 'ZP-SERVERS-SELF', 1, 300, 'medium', 55,
     'Попытка подключения из SERVERS к портам управления R1 (SSH)'),
    ('SERVERS Unauthorized Access to USERS',
     'FW', 'DROP_PKT', 'ZP-SERVERS-USERS', 1, 300, 'medium', 55,
     'Попытка инициировать соединение из SERVERS в сегмент USERS'),
    ('External Port Scan Against R1',
     'FW', 'DROP_PKT', 'ZP-OUTSIDE-SELF', 2, 300, 'high', 70,
     'Волны сканирования портов внешнего интерфейса R1 (ZP-OUTSIDE-SELF)'),
    ('Internal Port Scan (USERS -> SERVERS)',
     'FW', 'DROP_PKT', 'ZP-USERS-SERVERS', 3, 300, 'medium', 45,
     'Повторяющиеся обращения из USERS на запрещённые порты SERVERS (3306, 5432, 6379, 8080)'),
    ('Repeated Anti-Spoofing ACL Hit (OUTSIDE-IN)',
     'SEC', 'IPACCESSLOGP', NULL, 2, 600, 'high', 60,
     'Повторные пакеты с поддельным адресом источника, отброшенные ACL OUTSIDE-IN')
) AS v(name, fac, mnem, zp_name, threshold, window_sec, severity, risk_weight, description)
JOIN siem.event_types et ON et.facility = v.fac AND et.mnemonic = v.mnem
LEFT JOIN siem.zone_pairs zp ON zp.name = v.zp_name
ON CONFLICT (name) DO NOTHING;

COMMIT;
