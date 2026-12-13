# Генерация сетевой активности и сбор syslog R1 (Этап 1)

Набор лёгких инструментов для сбора эталонного журнала Cisco IOSv (`R1`) объёмом **1000+ реальных событий** за 3–5 минут с профилем «реального рабочего дня» и без ослабления политики ZBFW.

## Состав каталога

- `run_live_demo.py` – единый скрипт автоматической живой демонстрации с Windows-ПК: сам подключается к запущенному стенду CML (`kursovaya-iosv`), раскладывает скрипты на все 4 узла, запускает фон, нарушения и атаки и выводит живой счётчик записей в PostgreSQL 18 (пока вы смотрите в веб-панель `http://127.0.0.1:8000` или pgAdmin 4).
- `syslog_collector.py` – приёмник сырых UDP-датаграмм syslog от R1 (по умолчанию `0.0.0.0:5140` -> `db/ingestor/tests/fixtures/r1_real.log`) с выводом счётчика и разбивки по мнемоникам в реальном времени. Поддерживает режим `--summary-only <файл>`.
- `gen_isp.sh` – POSIX `/bin/sh` скрипт для `ISP` (`203.0.113.2`): неравномерные пачки HTTP/HTTPS-запросов и скачивание статики `256 КБ` с `203.0.113.3` (включая «длинные» сессии с `--limit-rate`), волны `nmap` на R1 (`203.0.113.1`) и `203.0.113.3`, спуфинг через `hping3` (ACL `OUTSIDE-IN`).
- `gen_pc_user.sh` – POSIX `/bin/sh` скрипт для `PC-USER` (`192.168.10.10`):
  - пачки веб-запросов и скачивание файлов с `DMZ-WEB` и `PC-SRV` (`128 КБ`, `512 КБ` с `--limit-rate`), выгрузка файла `64 КБ` на `PC-SRV` (`POST /cgi-bin/upload`);
  - легитимный SSH/SCP на `PC-SRV:22` и `DMZ-WEB:22`;
  - легитимные SSH-входы `admin`/`auditor` на R1, безопасный аудит в `configure terminal` (`%PARSER-5-CFGLOG_LOGGEDCMD`), единичная «опечатка» пароля без `QUIET_MODE_ON` (пароли передаются только через переменные окружения);
  - нарушения политики на закрытые порты `PC-SRV` (`3306`, `8080`, `5432`, `6379`) и `R1:23`;
  - в самом конце (отдельно от фоновых входов из-за `login block-for 120`) подбор пароля SSH (`LOGIN_FAILED` + `QUIET_MODE_ON`).
- `gen_pc_srv.sh` – POSIX `/bin/sh` скрипт для `PC-SRV` (`192.168.11.10`): поднимает временные лёгкие сервисы (`busybox httpd` на `:80` с файлами-заглушками и `/cgi-bin/upload`, слушатели `:443` и `:22`, очищаются по `trap`), выполняет фоновый `ping` к R1 и генерирует попытки нарушений в `DMZ`, `USERS` и на `R1:22`.
- `gen_dmz_web.sh` – POSIX `/bin/sh` скрипт для `DMZ-WEB` (`192.168.20.10`): кладёт временный файл `256 КБ` в `/var/www/html/siem_asset_256k.bin` (удаляется при завершении) и имитирует попытки горизонтального перемещения из DMZ в `SERVERS` (`ZP-DMZ-SERVERS`), `USERS` и `R1:22`.

## Порядок запуска

1. На Windows-хосте запустить приёмник (убедиться, что брандмауэр Windows разрешает входящий `UDP 5140` на интерфейсе `VMnet8`):

   ```powershell
   py db/activity/syslog_collector.py --host 0.0.0.0 --port 5140 --target 1000
   ```

2. Применить на `R1` команды из `config/steps/07_logging_to_db.txt`.
3. Запустить скрипты на узлах CML (`PC-SRV` и `DMZ-WEB` запускаются первыми, чтобы временные файлы и слушатели уже работали):

   ```sh
   # PC-SRV
   sh gen_pc_srv.sh

   # DMZ-WEB
   sh gen_dmz_web.sh

   # ISP
   sh gen_isp.sh

   # PC-USER (пароли задаются только в текущей сессии оболочки)
   R1_ADMIN_PASS='<пароль>' R1_AUDITOR_PASS='<пароль>' sh gen_pc_user.sh
   ```

4. После завершения прогона проверить статистику:

   ```powershell
   py db/activity/syslog_collector.py --summary-only db/ingestor/tests/fixtures/r1_real.log
   ```

## Автоматическая живая демонстрация одной командой (для защиты)

При запущенном стенде `kursovaya-iosv` в CML 2.10, заполненном `.env` (секции `SIEM_*` и `CML_*`) и открытой веб-панели `http://127.0.0.1:8000` (с галочкой «Авто (10с)»):

```powershell
# Вариант 1: live-парсер уже запущен в отдельном терминале (py db/ingestor/syslog_to_pg.py)
py db/activity/run_live_demo.py

# Вариант 2: скрипт сам поднимет live-парсер на время демонстрации (~90 секунд)
py db/activity/run_live_demo.py --with-ingestor

# Полный прогон (~4 минуты, генерирует 1000+ событий с нуля)
py db/activity/run_live_demo.py --profile full
```

## Масштабирование на n хостов через Unmanaged Switch

Все скрипты принимают переменные окружения `HOST_ID`, `START_OFFSET`, `ROUNDS`, `PAUSE_MIN`, `PAUSE_MAX`, `TARGET_*`:

```sh
HOST_ID=pc-user-2 START_OFFSET=2 ROUNDS=10 RUN_BRUTEFORCE=0 sh gen_pc_user.sh
```
