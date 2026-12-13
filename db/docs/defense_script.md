# Сценарий защиты курсовой работы по БД (5–7 минут)

Практический план демонстрации БД `siem` (PostgreSQL 18) на живых данных стенда `cisco-secure-segment`.

## Подготовка до начала выступления (1 минута)

1. Проверить, что служба `postgresql-x64-18` запущена и БД `siem` содержит реальные события (`>= 1183`).
2. Запустить веб-панель и (в отдельном окне) live-приёмник syslog от R1:
   ```powershell
   py db/webapp/app.py
   # во втором терминале (или использовать флаг --with-ingestor ниже):
   py db/ingestor/syslog_to_pg.py --host 0.0.0.0 --port 5140
   ```
   Открыть в браузере `http://127.0.0.1:8000` и включить галочку **«Авто (10с)»**.
3. Для **живой демонстрации наполнения БД прямо на глазах комиссии** (при запущенной лабе `kursovaya-iosv` в CML 2.10) запустить одной командой:
   ```powershell
   py db/activity/run_live_demo.py
   ```
   Скрипт сам подключится ко всем 4 узлам CML (`PC-SRV`, `DMZ-WEB`, `ISP`, `PC-USER`), прогонит фоновый трафик, единичную опечатку, нарушения политики (`DMZ -> SERVERS`, `SERVERS -> DMZ`, закрытые порты), `nmap` + спуфинг `OUTSIDE-IN` и финальный подбор пароля SSH (`QUIET_MODE_ON`), а в веб-панели и pgAdmin 4 каждые 10 секунд будут появляться новые события, инциденты и записи аудита (~90 секунд).
4. Открыть окно терминала с `psql` (или pgAdmin 4) для быстрой демонстрации SQL-запросов и `EXPLAIN ANALYZE`.

---

## Ход защиты

### 1. Архитектура и ER-модель (1 минута)
- Показать доску FigJam / структуру [db/sql/01_schema.sql](../sql/01_schema.sql): **13 таблиц в 3НФ** – 9 статических справочников, заполненных строго из `R1_running-config.txt` (5 зон, 5 узлов, 8 интерфейсов, 20 пар зон, 54 правила ZBFW, 13 правил ACL), и 4 динамических таблицы (`events`, `incidents`, `evidence`, `changelog`).
- Подчеркнуть ключевые проектные решения:
  - `siem.events` строго **append-only** (у `syslog_ingestor` нет `UPDATE`/`DELETE`, а связь с инцидентами вынесена в M:N-таблицу `siem.evidence`);
  - частичный уникальный индекс `uq_incidents_open_src_rule` (`WHERE status <> 'closed'`) предотвращает дубли открытых инцидентов, но позволяет открыть новый кейс при повторной атаке после закрытия;
  - зона источника не дублируется в `events` (соблюдение 3НФ), а вычисляется оператором PostgreSQL `src_ip <<= zones.subnet`.

### 2. Живые данные и автоматическая корреляция (1.5 минуты)
- В веб-панели войти под **`auditor`** (подключение к PostgreSQL 18 под ролью `sec_analyst`).
- **Вкладка «События»:** показать гистограмму по минутам (`date_trunc + generate_series`), счётчики по категориям (`ZBFW DROP`, `ACL`, `SSH/Login`, `Config`, `Фон audit`), кликнуть на событие `QUIET_MODE_ON` или `DROP_PKT` на `ZP-DMZ-SERVERS` – показать правый инспектор с вычисленной зоной `src_ip <<= subnet` и исходной строкой Cisco IOS (`raw_message`).
- **Вкладка «Кейсы»:** показать 16 автоматически открытых инцидентов с оценкой риска **`risk_score` (0..100)** и суммой весов улик **`raw_risk_sum`**:
  - `95 / 100` (`critical`) – `SSH Brute-Force Lockout (Quiet Mode)`;
  - `90 / 100` (`critical`) – `DMZ Lateral Movement to SERVERS` (1 пакет -> критический инцидент);
  - `85 / 100` (`high`) – `SSH Password Brute-Force (3+ Failures)` (обратить внимание: единичная опечатка `auditor` в `10:50` инцидент не создала, а 3 быстрые ошибки `admin` в `10:54` – создали).

### 3. Триггер 2, улики M:N и аудит `changelog` (1 минута)
- В карточке инцидента (под `auditor` / `sec_analyst`):
  1. Пометить одну из улик вердиктом **`noise`** -> `risk_score` и `raw_risk_sum` пересчитываются мгновенно через `fn_set_evidence_verdict` (`FILTER (WHERE verdict <> 'noise')`), затем вернуть `primary`.
  2. Перевести статус инцидента `open` -> `investigating` -> `closed` с комментарием -> показать, что **Триггер 2** сам выставил `closed_at` и дописал переходы `old_status -> new_status` в ленту **`changelog`**.

### 4. Ролевая модель RBAC на уровне PostgreSQL (1 минута)
- **Вкладка «Политики» -> «Правила корреляции»** (оставаясь под `auditor` / `sec_analyst`):
  - Попробовать изменить порог правила и нажать «Сохранить» -> веб-панель вернёт реальную ошибку PostgreSQL **`403 / SQLSTATE 42501: permission denied for table detection_rules`**.
- Нажать «Сменить роль», войти под **`admin`** (`sec_admin`), повторить сохранение -> правило успешно обновляется.
- В терминале (опционально) прогнать автотест прав:
  ```powershell
  & "C:\Program Files\PostgreSQL\18\bin\psql.exe" -h 127.0.0.1 -U postgres -d siem -v ON_ERROR_STOP=1 -f db/tests/test_rbac.sql
  ```

### 5. Аналитические SQL-запросы и `EXPLAIN (ANALYZE, BUFFERS)` (1.5 минуты)
- Показать избранные запросы из [05_queries_demo.sql](../sql/05_queries_demo.sql):
  - **Запрос 6 (`LAG()` по `seq_no`):** обнаружение реальных пропусков сообщений Cisco IOS (разрывы `rate-limit` и пауза между сеансами).
  - **Запрос 7 (`<<=` + `LEFT JOIN interfaces`):** выявление спуфинга `OUTSIDE-IN` (RFC 1918 и подделка собственных IP `203.0.113.1`, `203.0.113.3`).
  - **Запрос 10:** совпадение `v_zone_security_matrix` с политикой доступа стенда из `README.md`.
- Запустить тест индекса [06_explain_index_demo.sql](../sql/06_explain_index_demo.sql) (150 000 синтетических строк внутри `BEGIN ... ROLLBACK`):
  ```powershell
  & "C:\Program Files\PostgreSQL\18\bin\psql.exe" -h 127.0.0.1 -U postgres -d siem -v ON_ERROR_STOP=1 -f db/sql/06_explain_index_demo.sql
  ```
  - Показать цифры: **до индекса** (`Parallel Seq Scan + Sort`, `2 504` буфера, `~71 ms`) против **после `idx_events_occurred_src`** (`Index Scan`, `9` буферов, `~0.23 ms` – **278× меньше I/O и ~300× быстрее**), и что после `ROLLBACK` в БД остались только реальные события без синтетики.
