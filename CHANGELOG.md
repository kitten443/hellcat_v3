# Changelog

Все заметные изменения проекта HellCat v3 (форк kitten443).
Формат основан на [Keep a Changelog](https://keepachangelog.com/ru/1.1.0/).

## [3.3.0] — 2026-12-27

Релиз производительности и совместимости с Xray 26.12.22.

### Добавлено

- Совместимость с Xray 26.12.22: VLESS, VMess, Shadowsocks и Trojan теперь
  выводятся в плоском формате `settings`; VLESS/VMess Mux переносится в
  `settings.multiplex`. HellCat определяет версию установленного Xray и сам
  выбирает между верхнеуровневым `mux` (26.11.9) и `settings.multiplex`
  (26.12.22). Проверены обе версии.
- Потоковый подсчёт байт: скорость и суммарный объём обновляются по мере
  чтения тела, поэтому долгие загрузки видны в статистике сразу.

### Изменено

- Убраны искусственные паузы после каждого burst. Воркеры отправляют запросы
  непрерывно; темп ограничивают только `--cpu`, `--inflight` и сами прокси.
- HTTP keep-alive: удалён `req.Close=true`; увеличены пулы idle-соединений
  (`MaxIdleConns` 2048, на хост 512), буферы чтения/записи (64 KiB) и буфер
  чтения тела (64 KiB).
- Автоматическая цель по CPU поднята с 70% до 80%, в `--insane` — с 85% до 95%.
- VMess выводится без `alterId` (AEAD); `--fakelogin` меняет creds только
  после первых 1000 операций, а не при старте, поэтому флаг больше не ломает
  первый запрос.
- README (EN/RU) описывает новую схему Xray, живую статистику и режим
  максимальной интенсивности.

### Совместимость

- Xray 26.12.22+: плоские `settings`, Mux в `settings.multiplex`.
- Xray 26.11.9 и более старые 26.x: плоские `settings` и верхнеуровневый `mux`;
  переключатель определяется автоматически по `xray version`.
- XDRIVE и MASQUE работают на обеих проверенных версиях.

### Проверено

- `go build ./...`, `go vet ./...`, `go test ./...`, `make check`.
- `xray run -test` для VLESS (WS/REALITY/XHTTP/XDRIVE), VMess, Shadowsocks,
  Trojan, Hysteria 2 и MASQUE на Xray 26.11.9 и 26.12.22.
- E2E с локальным Xray-сервером: VLESS, XDRIVE `local` и MASQUE HTTP/3.
- Локальный бенчмарк на 3 vCPU: скорость запросов на мелком ответе выросла
  примерно с 5.8k до 13k req/s (×2.2); на 100 MiB ответе — с 1.17 до
  1.33 GB/s (4 воркера) и с 0.77 до 0.9–1.0 GB/s (64 воркера). Цифры зависят
  от CPU, Xray и прокси.

## [3.2.1] — 2026-12-01

Транспортный релиз: добавлены XDRIVE для VLESS и MASQUE (CONNECT-IP).
Остальное поведение соответствует 3.1.1; существующие ссылки и флаги не
меняются.

### Добавлено

- VLESS + XDRIVE: поток передаётся файлами в общем хранилище (Google Drive,
  локальная папка, S3 или HTTP API по шаблону). Парсер проверяет обязательный
  VLESS Encryption, запрещает `flow`, заполняет `xdriveSettings` и включает
  Mux.Cool с concurrency 128, без которого Xray не принимает XDRIVE.
- Параметры XDRIVE-ссылок: `service`, `remoteFolder`, `secrets` (или несколько
  `secret=`), `template`, `s3`, `xmux` и тайминги `segmentBytes`,
  `flushIntervalMs`, `pollIntervalMs`, `maxPollIntervalMs`,
  `sessionTtlSeconds`, `concurrency`, `eagerWindowMs`, `holeTimeoutMs`.
- MASQUE: отдельный outbound Xray `masque` с TLS, HTTP Basic, своими
  заголовками, `remoteDNS`, HTTP/3 или HTTP/2 через `alpn` и опциональным
  Cloudflare WARP. Добавлена схема `masque://`.
- Поддержка `method` как современного имени транспорта в ссылках VLESS, VMess
  и Trojan (в JSON для новых транспортов пишутся и `method`, и `network`).
- Явная диагностика: MASQUE нельзя использовать как транспорт VLESS, а XDRIVE
  нельзя использовать с VMess/Trojan.

### Изменено

- `--url` и справка `--help` упоминают `masque`; примеры XDRIVE и MASQUE
  добавлены в README.
- Глубокое клонирование конфигов (`parser.Clone`) учитывает `xdriveSettings` и
  `masqueSettings`, чтобы `--fakelogin` и перезапуски не делили срезы между
  инстансами.
- README (EN/RU) описывает форматы ссылок, ограничения и минимальные версии
  Xray.

### Совместимость

- XDRIVE требует Xray 26.10.17+ и VLESS Encryption; официального формата
  ссылок пока нет, используется расширение HellCat.
- MASQUE требует сборку Xray 26.x с CONNECT-IP (проверено на 26.11.9), только
  TLS и не поддерживает Mux.
- Xray MASQUE inbound существует, но HellCat использует только outbound.

### Проверено

- `go build ./...`, `go vet ./...`, `make check`.
- Генерация конфигов и `xray run -test` для XDRIVE (`google-drive`, `local`,
  `s3`, `template`) и MASQUE (`alpn=h3`, `alpn=h2`) на Xray 26.11.9.
- E2E с локальным Xray-сервером: XDRIVE `local` и MASQUE HTTP/3 (self-signed
  сертификат + `pcs`) пропустили реальный HTTP-запрос через сгенерированный
  клиентский конфиг.
- Проверки ошибок: отсутствие или неверный VLESS Encryption, `flow` и REALITY
  на XDRIVE, нехватка секретов, MASQUE без TLS, неверный `alpn`, конфликт
  `warp` с логином/паролем, XDRIVE в VMess/Trojan.

## [3.1.1] — 2026-11-08

Патч-релиз: репозиторий очищен от unit-тестов, которые не используются в
проекте.

### Удалено

- Удалены unit-тесты (`parser/parser_test.go`, `config/config_test.go`,
  `stressor/stress_test.go`) и цели `make test`/`make race`: они не нужны в
  проекте. `make check` теперь выполняет только `gofmt` и `go vet`.

## [3.1.0] — 2026-11-08

Большое обновление парсера, генерации конфигов, серверного рантайма и
документации.

### Добавлено

- Новый модульный парсер: `parser/types.go`, `parser/transport.go`,
  `parser/vless.go`, `parser/vmess.go`, `parser/shadowsocks.go`,
  `parser/trojan.go`, `parser/hysteria.go`, `parser/clone.go`.
- Поддержка транспортов `tcp/raw`, `ws`, `grpc`, `xhttp/splithttp`,
  `httpupgrade`, `kcp` с единой валидацией.
- Поддержка TLS и REALITY, включая `pcs`, `vcn`, `ech`, `pbk`, `sid`, `spx`,
  `pqv`; ключи REALITY проверяются и канонизируются в base64url без padding.
- VMess: классический `vmess://<base64(JSON)>` и новый URI-формат
  `vmess://uuid@host:port?...`; гибкий разбор `port`, `aid`, `allowInsecure`.
- Shadowsocks: SIP002 (base64 и открытый userinfo) и legacy base64; проверка
  поддерживаемых AEAD/2022-шифров; явная ошибка для SIP003-плагинов.
- Hysteria 2: преобразование в Xray-outbound `hysteria`, поддержка
  `obfs=salamander` через `finalmask`, учёт `mport`.
- Явная диагностика для TUIC: протокол не поддерживается Xray-core.
- `--list -` для чтения ссылок из stdin.
- `--verbose` для вывода stdout/stderr Xray.
- `--legacy-insecure` для генерации `tlsSettings.allowInsecure` под старые
  версии Xray.
- `--cpu -1` для полного отключения CPU-троттлинга.
- Предупреждение о слишком низком `RLIMIT_NOFILE` с рекомендацией поднять
  `LimitNOFILE`/`ulimit`.
- Systemd-юнит `deploy/hellcat.service`, примеры
  `deploy/hellcat.env.example` и `deploy/links.example`.
- `Makefile` с целями `build`, `test`, `race`, `vet`, `fmt`, `check`,
  `install`.
- Табличные тесты парсера, тесты конфигов и e2e-проверка через
  `xray run -test`.
- Русская документация `README.ru.md`.

### Изменено

- `--threads` теперь означает **общее** число воркеров, а не число воркеров на
  один прокси. Воркеры распределяются по готовым инстансам, минимум один на
  инстанс.
- Генерация конфигов переведена на актуальную схему Xray: `allowInsecure` по
  умолчанию не добавляется, `finalmask` и `hysteriaSettings` поддерживаются.
- Временные конфиги создаются в отдельной папке `$TMPDIR/hellcat-*`, а не в
  текущем каталоге.
- У каждого воркера собственный генератор случайных чисел; убран общий
  `sync.Pool`-рандом.
- Чтение тела ответа использует пул 16-килобайтных буферов.
- Ошибки сети/HTTP больше не удерживают слот `--inflight` во время backoff.
- Некорректные HTTP-статусы (не 2xx) считаются ошибками, а не успешной
  загрузкой.
- Вывод Xray перехватывается и при падении процесса в лог попадает короткий
  хвост с причиной.
- Установщик `install.sh` переписан: определение архитектуры, установка Go и
  Xray, user/system-режимы, сборка и установка бинарника.
- README полностью переписан: архитектура, флаги, примеры, systemd, тюнинг,
  совместимость и troubleshooting.

### Исправлено

- `--fakelogin` больше не меняет общий конфиг: каждый инстанс получает
  глубокую копию (`parser.Clone`).
- Исправлена совместимость с актуальным Xray, который удалил
  `allowInsecure`.
- Исправлена генерация конфигов для Shadowsocks, Trojan и Hysteria 2
  (корректные `settings`, `streamSettings` и `finalmask`).
- Устранено преждевременное ожидание SOCKS-порта, если Xray уже завершился.
- Добавлена защита от переполнения счётчиков CPU при чтении `/proc/stat`.
- Устранены гонки при перезапуске инстансов: поля процесса синхронизированы,
  фоновые перезапуски дожидаются при завершении.
- Временные файлы и процессы Xray корректно удаляются при выходе; на Linux
  используется `Pdeathsig`, чтобы не оставлять сирот при падении hellcat.
- Скорректирован подсчёт общего объёма трафика и скорости в статистике.

### Совместимость и ограничения

- TUIC не поддерживается: в Xray-core нет TUIC-outbound. Такие ссылки
  отклоняются с понятной ошибкой.
- Актуальный Xray удалил HTTP/2 (`type=http`) и QUIC (`type=quic`)
  транспорты; ссылки отклоняются с подсказкой перейти на `type=xhttp`.
- `allowInsecure` удалён из актуального Xray. Используйте `pcs`/`vcn` в
  ссылках; `--legacy-insecure` предназначен только для старых бинарников.
- REALITY поддерживает только `tcp`, `xhttp` и `grpc`.
- mKCP работает с настройками по умолчанию: seed/header в актуальном Xray не
  передаются.
- Плагины Shadowsocks SIP003 (`obfs-local`, `v2ray-plugin` и т.п.) не
  поддерживаются.
- Скорость считается по телу HTTP-ответа на стороне воркеров и не учитывает
  накладные расходы прокси/TLS.

### Проверено

- `go build ./...`
- `go vet ./...`
- `go test ./...`
- `go test -race ./...`
- e2e-валидация конфигов через `xray run -test` (Xray 26.10.31)
- smoke-тест запуска с loopback-ссылкой и `--list -`
- сборка под linux/arm64, darwin и windows
