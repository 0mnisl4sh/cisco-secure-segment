# Модуль базы данных SIEM (PostgreSQL 18)

Подсистема сбора, нормализации, корреляции и анализа событий безопасности маршрутизатора `R1` (Cisco IOSv 15.9(3)M12) для стенда `cisco-secure-segment`.

## Архитектура

```text
Cisco IOSv R1 (UDP 5140)
        │
        ▼
db/ingestor/syslog_to_pg.py  ──(роль syslog_ingestor: только INSERT в events)──►  PostgreSQL 18 (схема siem, 13 таблиц, 3НФ)
                                                                                         │
                                                     ┌───────────────────────────────────┴───────────────────────────────────┐
                                                     ▼                                                                       ▼
                                       Триггер 1 (AFTER INSERT)                                               Триггер 2 (BEFORE UPDATE)
                                 detection_rules → incidents + evidence                                     status → closed_at + changelog
                                                     │
                                                     ▼
                                       db/webapp/app.py (MaxPatrol-style SIEM)
                                 auditor (sec_analyst)  |  admin (sec_admin)
```

## Схема БД `siem` (13 таблиц, 3НФ)

**Статические справочники (9 таблиц – строго по конфигурации `R1`):**
1. `zones` – 5 зон безопасности (`USERS`, `SERVERS`, `DMZ`, `OUTSIDE`, `SELF`) с `CIDR`-подсетями (`NULL` только у `SELF`).
2. `hosts` – 5 узлов стенда (`R1`, `PC-USER`, `PC-SRV`, `DMZ-WEB`, `ISP`).
3. `interfaces` – 8 сетевых интерфейсов с `INET`-адресами, режимами NAT и uRPF.
4. `zone_pairs` – ровно 20 направленных пар зон ZBFW с `policy_map`.
5. `firewall_rules` – 54 атомарных правила классов ZBFW (протокол, порт, действие, аудит).
6. `acl_rules` – 13 правил списков доступа `OUTSIDE-IN` и `MGMT-ACCESS`.
7. `accounts` – 3 учётные записи (`admin`, `auditor`, `syslog_ingestor`).
8. `event_types` – 20 мнемоник Cisco IOS (все 18 реальных из `r1_real.log` + `IPACCESSLOGS` + `OTHER/UNKNOWN`) с `base_risk`.
9. `detection_rules` – 11 правил корреляции (порог, окно, критичность, вес риска).

**Динамические таблицы (4 таблицы):**
10. `events` – неизменяемый (`append-only`) журнал событий с `seq_no` (`service sequence-numbers`) и составными индексами `(occurred_at DESC, src_ip)`, `(event_type_id, occurred_at)`.
11. `incidents` – карточки атак с частичным уникальным индексом `UNIQUE (src_ip, rule_id) WHERE status <> 'closed'` и инвариантом `(status = 'closed') = (closed_at IS NOT NULL)`.
12. `evidence` – атрибутивная связка M:N между `incidents` и `events` (`added_by`, `verdict`: `primary`/`supporting`/`noise`, `risk_points` `0..100`, `reason`), без `UPDATE` по `events`.
13. `changelog` – аудиторский журнал всех переходов статусов инцидентов.

**Оценка риска инцидента (`v_incidents_summary`):**
- `risk_score` (шкала `0..100`): $\min(100,\; \max(\text{risk\_points}) + (\text{active\_evidence} - 1) \times 5)$ по уликам с `verdict <> 'noise'`.
- `raw_risk_sum`: накопительная сумма `SUM(risk_points) FILTER (WHERE verdict <> 'noise')`.

## Ролевая модель (RBAC)

| Учётная запись | Роль PostgreSQL | Разрешено | Запрещено БД (`42501`) |
|---|---|---|---|
| `syslog_ingestor` | `syslog_ingestor` | `SELECT` на 9 справочников, `INSERT` в `siem.events` | `SELECT`/`UPDATE`/`DELETE` на `events`, `incidents`, `evidence`, `changelog`, вызов функций аналитика |
| `auditor` | `sec_analyst` | `SELECT` на 9 представлений `v_*`, `EXECUTE` на `fn_update_incident_status`, `fn_attach_evidence`, `fn_set_evidence_verdict` | прямой `SELECT`/`UPDATE`/`DELETE` по базовым таблицам, изменение `detection_rules` |
| `admin` | `sec_admin` | владелец схемы `siem`, полный доступ, редактирование `detection_rules` | – |

## Быстрый старт (Windows + PostgreSQL 18)

1. Скопировать `.env.example` в `.env` и задать пароли (`PGADMIN_PASSWORD`, `SIEM_ADMIN_PASSWORD`, `SIEM_ANALYST_PASSWORD`, `SIEM_INGESTOR_PASSWORD`). Файл `.env` исключён из git.
2. Создать БД `siem` и применить скрипты по порядку:

   ```powershell
   $psql = "C:\Program Files\PostgreSQL\18\bin\psql.exe"
   & $psql -h 127.0.0.1 -U postgres -c "CREATE DATABASE siem WITH ENCODING 'UTF8';"
   & $psql -h 127.0.0.1 -U postgres -c "ALTER DATABASE siem SET timezone TO 'Europe/Moscow';"
   & $psql -h 127.0.0.1 -U postgres -d siem -v ON_ERROR_STOP=1 -f db/sql/01_schema.sql
   & $psql -h 127.0.0.1 -U postgres -d siem -v ON_ERROR_STOP=1 -f db/sql/02_seed_reference.sql
   & $psql -h 127.0.0.1 -U postgres -d siem -v ON_ERROR_STOP=1 -f db/sql/03_logic.sql
   & $psql -h 127.0.0.1 -U postgres -d siem -v ON_ERROR_STOP=1 -f db/sql/04_rbac.sql
   ```

   Затем задать пароли ролей `sec_admin`, `sec_analyst`, `syslog_ingestor` через `ALTER ROLE ... WITH PASSWORD '...'` в соответствии с `.env`.

3. Загрузить эталонный журнал (1 183 реальных события) или запустить live UDP-приёмник:

   ```powershell
   # Загрузка файла
   uv run --with psycopg2-binary python db/ingestor/syslog_to_pg.py --file db/ingestor/tests/fixtures/r1_real.log

   # Live-приём от R1 по UDP 5140
   uv run --with psycopg2-binary python db/ingestor/syslog_to_pg.py --host 0.0.0.0 --port 5140
   ```

4. Запустить веб-панель в стиле MaxPatrol SIEM (`http://127.0.0.1:8000`) и при необходимости живую демонстрацию на стенде CML:

   ```powershell
   pip install -r db/webapp/requirements.txt
   py db/webapp/app.py

   # В другом терминале – автоматический прогон живого трафика и атак в CML (~90 с):
   pip install -r db/activity/requirements.txt
   py db/activity/run_live_demo.py --with-ingestor
   ```

5. Проверки и тесты:

   ```powershell
   # Юнит-тесты парсера
   py -m unittest discover -s db/ingestor/tests -v

   # Автотесты триггеров и RBAC (откатываются через ROLLBACK)
   & $psql -h 127.0.0.1 -U postgres -d siem -v ON_ERROR_STOP=1 -f db/tests/test_trigger.sql
   & $psql -h 127.0.0.1 -U postgres -d siem -v ON_ERROR_STOP=1 -f db/tests/test_rbac.sql

   # 10 аналитических запросов и тест индекса на 150 тыс. строк (внутри ROLLBACK)
   & $psql -h 127.0.0.1 -U postgres -d siem -v ON_ERROR_STOP=1 -f db/sql/05_queries_demo.sql
   & $psql -h 127.0.0.1 -U postgres -d siem -v ON_ERROR_STOP=1 -f db/sql/06_explain_index_demo.sql
   ```
