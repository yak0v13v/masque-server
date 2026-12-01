# MASQUE-сервер на Rust: UDP + TCP, HTTP/3 + HTTP/2, Apple Relay, гексагональная архитектура

## Context

Репозиторий `/Users/yakovlev/RustroverProjects/masque-server` пустой: нет ни коммитов, ни `Cargo.toml`. Нужен свой MASQUE-прокси на Rust для UDP и TCP. Основной клиент — системный Apple Relay (NERelay / `.mobileconfig`, macOS 14+/iOS 17+): TCP он отправляет через классический `CONNECT`, UDP через `connect-udp` (RFC 9298), по HTTP/3 с запасным HTTP/2. Токен клиента передаётся в заголовке из `AdditionalHTTPHeaderFields`.

Решения пользователя:
- стек **tokio-quiche 0.23** (quiche 0.30 + BoringSSL);
- TCP в двух режимах: classic `CONNECT` и шаблонный `connect-tcp` (draft-ietf-httpbis-connect-tcp-18);
- **HTTP/3 + HTTP/2**;
- **гексагональная архитектура**;
- **защита от active probing**: всё, что не является авторизованным прокси-запросом, уходит в fallback (nginx из конфига), а если fallback не задан — 404 + HTML-страница;
- **REST API пользователей** (добавить/удалить) на отдельном порту; admin-токен необязателен, без него API работает без аутентификации;
- **статистика в API**: активные пользователи с текущим трафиком и скоростью, все пользователи с суммарным объёмом трафика (хранится в БД);
- пользователи хранятся в **SQLite**;
- **Prometheus**: scrape `/metrics` и/или push через remote_write, оба включаются в конфиге;
- **логи**: stdout (text/json для агента) и/или прямой push в **Loki**, выбирается в конфиге.

## Предусловия

- `brew install cmake`: `boring-sys` собирает BoringSSL через cmake, а cmake на машине нет. clang, go и Docker уже установлены, Rust 1.98.
- `.gitignore`: `target/`, `.idea/`, `certs/`, `*.mobileconfig`, `*.db*`.

## Архитектура (Cargo workspace)

```
Cargo.toml                 # [workspace] + [workspace.dependencies]
crates/
  domain/                  # чистая логика, только std (+uuid, thiserror)
  application/             # use cases + порты (traits)
  proto/                   # протокол MASQUE без сокетов: varint, капсулы, URI-шаблоны, классификация запросов, ошибки → status/Proxy-Status
  adapter-quic/            # inbound: HTTP/3 (tokio-quiche)
  adapter-http/            # inbound: HTTP/1.1 + HTTP/2 поверх TLS (tokio-boring + hyper)
  adapter-admin/           # inbound: REST API пользователей + /metrics + /healthz (axum)
  adapter-net/             # outbound: TargetConnector (DNS, TCP, UDP)
  adapter-sqlite/          # outbound: UserRepository (sqlx + встроенные миграции)
  adapter-fallback/        # outbound: FallbackPort — reverse proxy в nginx или 404 + HTML
  adapter-telemetry/       # outbound: ProxyMetrics (prometheus) + remote_write pusher; инициализация tracing (stdout text/json, Loki)
  server/                  # bin masque-server: config, composition root, CLI: serve | gen-cert | gen-profile
deploy/docker-compose.yml  # nginx (decoy), prometheus (scrape + --web.enable-remote-write-receiver), loki, grafana
```

**Правило зависимостей:** `domain ← application ← proto/adapters ← server`. Адаптеры друг от друга не зависят. В `application` разрешены только «словарные» крейты: `tokio` (io-трейты, sync, time), `tokio-util` (CancellationToken), `bytes`, `http`, `http-body`. tokio-quiche, hyper, sqlx, axum, prometheus и reqwest туда не попадают. Порты объявлены как traits; в composition root адаптеры передаются как `Arc<dyn Port>`. Для async-методов используется `async-trait`, если в Rust 1.98 нативный `dyn async fn` всё ещё требует боксинга.

### domain
- `User { id: UserId(Uuid), name, token_hash: TokenHash([u8;32]), created_at }` — токен 32 случайных байта в base64url, в базе лежит только SHA-256.
- `Target { host: Host::{Domain, Ip}, port }` — с валидацией.
- `AccessPolicy` — запрет SSRF-диапазонов (loopback, RFC1918, link-local, CGNAT 100.64/10, ULA fc00::/7, multicast, unspecified), флаг `allow_private_targets`, `fn permits(IpAddr) -> bool`.
- `TunnelKind { Udp, TcpClassic, TcpTemplated }`.
- `ProxyError { Forbidden, DnsFailure, Refused, Timeout, Limit, … }`.

### application — use cases (inbound-порты)
- **`ProxyService`**:
  - `admit(credential: Option<&str>) -> Admission::{Proxy(Principal), Camouflage}`. Это поиск по SHA-256 в in-memory индексе, поэтому время ответа не зависит от того, совпал ли токен.
  - `open_tcp(principal, target) -> TcpSession` и `open_udp(principal, target) -> UdpSession`: ACL до и после резолва, connect с таймаутом, регистрация в `SessionRegistry`, метрики.
  - `TcpSession::relay(client: AsyncRead+AsyncWrite) -> RelayOutcome::{Completed, Aborted}`: half-close в обе стороны, учёт байт, отмена.
  - `UdpSession::relay(client: impl DatagramChannel)`: idle-таймаут, учёт пакетов и байт. Если очередь переполнена, датаграмма отбрасывается.
  - `serve_fallback(req) -> resp`: делегирует в `FallbackPort` и увеличивает счётчик `probe`. Inbound-адаптер не вызывает fallback напрямую, только через этот метод.
- **`UserService`**: `create(name) -> (User, token)`, `delete(id)` (через `SessionRegistry` сразу рвёт активные туннели пользователя), `list()`, `get(id)`. При старте загружает индекс `token_hash → Principal` из репозитория и обновляет его при каждой записи.
- **`SessionRegistry`** (внутренний): `user_id → активные сессии` (CancellationToken, вид туннеля, цель, адрес клиента, время старта, `Arc<SessionCounters>`), плюс общий токен на shutdown.
- **`TrafficStats`** (use case статистики, подробности ниже): `active_users()`, `user_totals()`, `sampler` (раз в 1 с считает скорость), `flusher` (раз в `stats.flush_interval` пишет дельты в `TrafficRepository`, финальный flush при shutdown).
- Трейт **`DatagramChannel`** (`recv`/`send`) реализуют inbound-адаптеры: h3 flow или капсулы поверх h2.

### application — outbound-порты
`UserRepository` (insert/delete/list/get/all), `TrafficRepository` (add_batch(дельты + last_active_at), totals_all, totals(user)), `TargetConnector` (resolve, connect_tcp, bind_udp), `ProxyMetrics`, `FallbackPort` (`http::Request<BoxBody> → http::Response<BoxBody>`), `TokenGenerator`, `Clock`.

### proto (общий для h3 и h2)
- QUIC varint. Capsule Protocol: инкрементальный `tokio_util::codec`, `DATAGRAM=0x00`, `DATA`/`FINAL_DATA` для connect-tcp (в draft-18 это `0x08`/`0x09`, держим константами и сверяем с финальным RFC).
- `CapsuleStream<S>`: AsyncRead/AsyncWrite для connect-tcp, `FINAL_DATA` ↔ shutdown. `DATA` после `FINAL_DATA`, повторный `FINAL_DATA` или обрезанная капсула означают abort.
- `CapsuleDatagramChannel<S>`: connect-udp поверх h2.
- URI-шаблоны: `{target_host}`/`{target_port}` в сегментах пути и в query (`?h={target_host}&p={target_port}`, `{?target_host,target_port}`), percent-decoding (IPv6 `2001%3Adb8%3A%3A1`). По умолчанию `/.well-known/masque/udp/{target_host}/{target_port}/` и `/.well-known/masque/tcp/{target_host}/{target_port}/`; дополнительные шаблоны задаются в конфиге.
- `RequestHead { method, protocol, authority, path, headers }` → `Classified::{Proxy{kind, target, credential}, NotProxy}`.
  - нет `:protocol` → classic CONNECT, цель в `:authority`;
  - `connect-udp` / `connect-tcp` → цель из шаблона;
  - всё остальное → `NotProxy`.
- Маппинг `ProxyError` → 403/502/504 с `Proxy-Status` (`destination_ip_prohibited`, `dns_error`, `connection_refused`, `connection_timeout`). Эти ответы получает **только авторизованный** клиент.

## Статистика трафика пользователей

- **Учёт.** Relay при каждом чанке или датаграмме делает два `fetch_add(Relaxed)`: в `SessionCounters{up, down}` сессии и в `UserCounters{up, down}` пользователя. Пользовательские счётчики in-memory, монотонные с момента старта процесса. `up` — трафик клиент → цель, `down` — цель → клиент. В TCP считаются байты полезной нагрузки, в UDP — payload датаграмм без Context ID.
- **Скорость.** Фоновый `sampler` раз в 1 с считает `Δbytes/Δt` для каждого активного пользователя и сессии и сглаживает EWMA (α≈0.3). Отдаётся в байтах в секунду (`up_bps`, `down_bps`); пиковые значения не храним.
- **Персистентность.** `flusher` раз в `stats.flush_interval` (по умолчанию 10 с) берёт дельты против последнего сброса и одним транзакционным batch'ем выполняет `UPDATE user_traffic SET bytes_up = bytes_up + ?, bytes_down = bytes_down + ?, last_active_at = ?`. При graceful shutdown делается финальный flush. Итог в API = значение из БД + ещё не сброшенная дельта, то есть цифры видны в реальном времени. При крэше теряется не больше одного интервала.
- **Активный пользователь** — тот, у кого есть хотя бы одна открытая сессия в `SessionRegistry`. Для него известны `active_since` (старт первой текущей сессии), число сессий по видам (udp / tcp-classic / tcp-templated), адреса клиентов (peer addr QUIC/TCP-соединения), байты за текущую активность и скорость.
- Цели сессий (host:port) — чувствительные данные. В детализации они показываются только при `admin.show_session_targets = true` (по умолчанию `false`).

## Защита от active probing

1. Запрос без валидного токена (включая `CONNECT`/`connect-udp`/`connect-tcp`) или не-прокси запрос (GET и т.п.) уходит в `serve_fallback`. Ответов 401/407, `Proxy-Authenticate` и `Proxy-Status` сервер не отдаёт.
2. `fallback.upstream = "http://127.0.0.1:8080"`: потоковый reverse proxy (hyper-util client, HTTP/1.1). Метод, путь, заголовки и тело пересылаются, hop-by-hop заголовки вырезаются, `Host` = исходный `:authority`, добавляются `X-Forwarded-For/Proto` (настраивается). На CONNECT nginx ответит своим 400/405 — ровно так же, как ответил бы сам. Если upstream лежит, отдаём 502, как nginx.
3. Если fallback не задан: 404 и HTML из `fallback.not_found_page`. По умолчанию встроенная страница в стиле nginx, заголовок `Server` настраивается.
4. TCP-листенер говорит **HTTP/1.1 и HTTP/2** (ALPN `h2,http/1.1`), как обычный сайт. Classic CONNECT по HTTP/1.1 с токеном тоже работает. QUIC-листенер работает только с ALPN `h3`. Сертификат один для сайта и прокси. Ответам fallback по TCP добавляется `alt-svc: h3=":443"` (настраивается).
5. Admin API и `/metrics` доступны только на отдельном порту (по умолчанию `127.0.0.1:9090`). Если admin-токен не задан, а bind не loopback, в лог пишется громкое предупреждение.
6. Остаточный риск, описать в README: сервер объявляет `SETTINGS_ENABLE_CONNECT_PROTOCOL` и `H3_DATAGRAM`, а nginx этого не делает. По SETTINGS сервер выглядит как Caddy/Envoy, а не как nginx байт в байт.

## Inbound-адаптеры

**adapter-quic.** API сверено с исходниками `~/.cargo/registry/src/index.crates.io-*/tokio-quiche-0.23.0/`; документация на docs/context7 устарела.
- Запуск: `listen([UdpSocket], ConnectionParams::new_server(QuicSettings, TlsCertificatePaths{..X509}, Hooks::default()), DefaultMetrics)`, на каждое соединение `ServerH3Driver::new(Http3Settings{ enable_extended_connect: true, .. })`, затем `conn.start(driver)`. Образец: `examples/async_http3_server`.
- `ServerH3Event::Headers{incoming_headers}`: в `IncomingH3Headers` есть `stream_id`, `headers`, `send`, `recv` и **`dgram_flow: Option<DatagramFlowInfo{flow_id, send, recv}>`**. Драйвер создаёт флоу сам для любого `CONNECT` с `:protocol`, поэтому у connect-tcp и у fallback-запросов флоу нужно закрывать через `OutboundFrame::FlowShutdown`.
- Quarter Stream ID драйвер снимает и добавляет сам, а **Context ID** (varint) разбираем мы: `0` пересылаем, остальные отбрасываем. Исходящий буфер берётся из `BufFactory::get_max_dgram_buf()`. При переполнении очереди используется `PollSender::get_ref()?.try_send`, то есть датаграмма отбрасывается.
- `H3StreamIo` — AsyncRead/AsyncWrite поверх `InboundFrame::Body`/`OutboundFrame::Body(bytes, fin)`. Abort: `h3_cmd_sender().send(H3Command::ShutdownStream{ Both{0x010f, 0x010f} })`, где `0x010f` — `H3_CONNECT_ERROR`. В сторону цели abort означает `set_linger(Some(0))` + drop, то есть RST.
- Цикл соединения: `HashMap<stream_id, CancellationToken>` по `ResetStream`/`StreamClosed`, на shutdown отправляется GOAWAY.
- Fallback по h3: `InboundFrameStream` → `http_body::Body`, ответ отправляется как `OutboundFrame::Headers` + `Body`.
- QuicSettings: `alpn=[h3]`, `enable_dgram`, `discover_path_mtu`, окна flow control 16 MiB / 2 MiB, `initial_max_streams_bidi≈1000`, idle 60 s.
- Реэкспорты `tokio_quiche::quiche` и `tokio_quiche::datagram_socket`, отдельные зависимости на них не нужны.

**adapter-http.** `TcpListener` + `tokio-boring` (boring 5, тот же, что у tokio-quiche; PEM-файлы общие) + `hyper_util::server::conn::auto::Builder` с `http2().enable_connect_protocol()`. `:protocol` берётся из `hyper::ext::Protocol`. На успех отдаётся 200, дальше `hyper::upgrade::on` → `TokioIo` → то же ядро.

**adapter-admin** (axum 0.8, отдельный порт):
- `POST /api/v1/users {name}` → `201 {id, name, token, created_at}`; токен показывается один раз.
- **`GET /api/v1/users`** — все пользователи с объёмом трафика: `[{id, name, created_at, last_active_at, active: bool, traffic: {bytes_up, bytes_down, bytes_total}}]`. Можно отсортировать (`?sort=traffic|name|last_active`).
- **`GET /api/v1/users/active`** — активные пользователи с трафиком и скоростью: `[{id, name, active_since, client_addrs, sessions: {udp, tcp_classic, tcp_templated}, traffic: {bytes_up, bytes_down} (за текущую активность), traffic_total: {…} (за всё время), speed: {up_bps, down_bps}}]`. С `?sessions=true` добавляется детализация по сессиям: `{kind, http: h3|h2|h1, started_at, bytes_up, bytes_down, up_bps, down_bps, target?}`. Статический сегмент `active` у matchit в axum 0.8 имеет приоритет над `{id}`.
- `GET /api/v1/users/{id}` — то же, что элемент списка, плюс live-блок, если пользователь активен.
- `DELETE /api/v1/users/{id}` → 204, активные туннели пользователя рвутся, трафик удаляется каскадно.
- `GET /metrics` (если включён scrape), `GET /healthz`.
- Если задан `admin.token`, требуется `Authorization: Bearer …`, иначе API открыт.

## Outbound-адаптеры

- **adapter-net**: `tokio::net::lookup_host`, адреса по очереди с connect-таймаутом, UDP-сокет на туннель (`bind` в семействе цели, затем `connect`).
- **adapter-sqlite**: sqlx 0.9 (sqlite, runtime-tokio, migrate), WAL, `sqlx::migrate!`, `query_as` без compile-time проверок, чтобы сборке не нужен был `DATABASE_URL`. Таблицы: `users(id TEXT PK, name TEXT UNIQUE, token_hash BLOB UNIQUE, created_at)` и `user_traffic(user_id TEXT PK REFERENCES users ON DELETE CASCADE, bytes_up INTEGER, bytes_down INTEGER, last_active_at)`. Адаптер реализует оба порта: `UserRepository` и `TrafficRepository`.
- **adapter-fallback**: `UpstreamProxy` (hyper-util legacy client) или `StaticNotFound`, выбирается по конфигу.
- **adapter-telemetry**:
  - метрики на крейте `prometheus` 0.14:
    - `masque_tunnels_active{proto,mode,http}`
    - `masque_tunnels_total{proto,http,result}`
    - `masque_bytes_total{proto,direction[,user]}`
    - `masque_datagrams_dropped_total{reason}`
    - `masque_connect_duration_seconds{proto}`
    - `masque_fallback_requests_total{http,mode}`
    - `masque_connections_active{http}`
    - `masque_users`
  - метка `user` включается флагом `metrics.per_user_labels`;
  - scrape через `TextEncoder` для `/metrics`; remote_write — фоновая задача, раз в `interval` выполняет `registry.gather()` → `prometheus-reqwest-remote-write::WriteRequest::from_metric_families` → POST (snappy + protobuf), с опциональными basic/bearer-заголовками;
  - логи: `tracing-subscriber` со stdout в формате `text|json`; `tracing-loki` 0.2 (url, labels `service`/`instance`, extra fields, tenant `X-Scope-OrgID`) включается в конфиге, фоновая задача шлёт логи батчами. Значения auth-заголовков в логи не пишутся.

## Конфиг (`config.example.toml`, секции)

- `server`: `listen = "0.0.0.0:443"` (UDP для h3, TCP для h1/h2), `cert`, `key`, `enable_tcp = true`, `alt_svc`.
- `auth`: `header = "proxy-authorization"`, формат значения `Bearer <token>`.
- `proxy`: `udp_templates`, `tcp_templates`, `allow_private_targets`, `connect_timeout`, `udp_idle_timeout`, `max_tunnels_per_connection`.
- `fallback`: `upstream` (опционально), `not_found_page`, `server_header`, `forward_headers`.
- `admin`: `listen = "127.0.0.1:9090"`, `token` (опционально), `show_session_targets = false`.
- `stats`: `flush_interval = "10s"`, `sample_interval = "1s"`.
- `storage`: `sqlite_path`.
- `metrics`: `per_user_labels`, `scrape.enabled`, `remote_write { enabled, url, interval, basic_auth | bearer }`.
- `logging`: `level`, `stdout.format = "text"|"json"`, `loki { enabled, url, labels, tenant }`.

Если запрос не совпал ни с одним шаблоном, он логируется на уровне `debug` со всеми заголовками (кроме auth). Так при первом подключении станет видно, какой путь шлёт Apple, если `HTTP3RelayURL` задан простым URL.

## Задачи

> **Как вести этот файл.** План лежит в репозитории как `PLAN.md`. Агент, закончив задачу, меняет `- [ ]` на `- [x]` и коммитит это вместе с кодом задачи. Этап считается закрытым, когда отмечены все его пункты, включая «Проверка этапа». Задачи делаются по порядку: в каждом этапе есть только то, от чего зависят следующие. Если задача заблокирована, рядом с ней пишется `⚠️ blocked: <причина>`, и агент переходит к следующей независимой задаче. Если реализация разошлась с планом, это исправляется в соответствующем разделе выше, а не оставляется расхождением.

### Этап 0. Подготовка
- [x] Сохранить этот план в корень репозитория как `PLAN.md`
- [ ] Установить cmake: `brew install cmake`, проверить `cmake --version`
- [ ] Создать `.gitignore`: `target/`, `.idea/`, `certs/`, `*.mobileconfig`, `*.db*`
- [ ] Создать корневой `Cargo.toml` с `[workspace]` (resolver 3, edition 2024) и `[workspace.dependencies]` с версиями из раздела «Архитектура»
- [ ] Создать пустые крейты: `domain`, `application`, `proto`, `adapter-quic`, `adapter-http`, `adapter-admin`, `adapter-net`, `adapter-sqlite`, `adapter-fallback`, `adapter-telemetry`, `server` (bin `masque-server`)
- [ ] `server`: CLI на clap (`serve --config`, `gen-cert`, `gen-profile`), загрузка и валидация TOML-конфига со всеми секциями, `config.example.toml`
- [ ] `server`: базовый tracing в stdout
- [ ] Проверка этапа: `cargo build --workspace` проходит (BoringSSL собирается), `masque-server --help` работает

### Этап 1. Domain
- [ ] `UserId`, `User`, `TokenHash` (SHA-256), генерация и формат токена (32 байта, base64url)
- [ ] `Target` и `Host::{Domain, Ip}` с валидацией (порт ≠ 0, длина и символы домена)
- [ ] `AccessPolicy`: запрещённые диапазоны (loopback, RFC1918, link-local, CGNAT, ULA, multicast, unspecified), `allow_private_targets`
- [ ] `TunnelKind`, `HttpVersion`, `ProxyError`
- [ ] Проверка этапа: unit-тесты domain зелёные, в зависимостях нет tokio

### Этап 2. Application: порты и use cases
- [ ] Outbound-порты: `UserRepository`, `TrafficRepository`, `TargetConnector`, `ProxyMetrics`, `FallbackPort`, `TokenGenerator`, `Clock`
- [ ] Трейт `DatagramChannel` для inbound-адаптеров
- [ ] `SessionRegistry`: регистрация и снятие сессий, `CancellationToken` на сессию, отзыв всех сессий пользователя, общий shutdown-токен
- [ ] `ProxyService::admit`: in-memory индекс `token_hash → Principal`, `Admission::{Proxy, Camouflage}`
- [ ] `ProxyService::open_tcp` / `open_udp`: ACL до и после резолва, таймауты, лимиты, метрики
- [ ] `TcpSession::relay`: двунаправленное копирование с half-close, `RelayOutcome::{Completed, Aborted}`, отмена, учёт байт
- [ ] `UdpSession::relay`: idle-таймаут, учёт, отбрасывание при переполнении
- [ ] `ProxyService::serve_fallback` → `FallbackPort` + метрика
- [ ] `UserService`: create (токен возвращается один раз), delete (отзыв сессий), list, get; загрузка индекса при старте
- [ ] `TrafficStats`: `SessionCounters`/`UserCounters`, sampler со скоростью по EWMA, flusher с дельтами, итог = БД + несброшенное, `active_users()`, `user_totals()`, финальный flush
- [ ] In-memory фейки всех outbound-портов (модуль `testing` под `cfg(test)` или feature `test-fakes`)
- [ ] Проверка этапа: unit-тесты зелёные — admit/camouflage, ACL, delete рвёт сессии, relay TCP (half-close, abort) и UDP (idle) на `tokio::io::duplex`, EWMA и flusher с фейковым `Clock`, появление и исчезновение активных пользователей

### Этап 3. Proto
- [ ] QUIC varint (encode/decode)
- [ ] Capsule codec (`tokio_util::codec`), константы `DATAGRAM=0x00`, `DATA=0x08`, `FINAL_DATA=0x09` (сверить с финальным текстом connect-tcp)
- [ ] `CapsuleStream<S>` для connect-tcp с правилами `FINAL_DATA` и abort
- [ ] `CapsuleDatagramChannel<S>` для connect-udp поверх h2
- [ ] Матчер URI-шаблонов: путь, query, percent-decoding, IPv6
- [ ] `RequestHead` → `Classified::{Proxy{kind, target, credential}, NotProxy}`
- [ ] Маппинг `ProxyError` → status + `Proxy-Status`
- [ ] Проверка этапа: unit-тесты зелёные — частичный ввод, неизвестные капсулы, `DATA` после `FINAL_DATA`, шаблоны с IPv6/query, все ветки классификации

### Этап 4. Outbound: сеть и хранилище
- [ ] `adapter-net`: resolve, connect_tcp по адресам с таймаутом, bind_udp + connect, `set_linger(0)` для abort
- [ ] `adapter-sqlite`: пул (WAL), миграции `users` и `user_traffic` (ON DELETE CASCADE), `UserRepository` и `TrafficRepository` (batch-update в транзакции)
- [ ] Проверка этапа: контрактные тесты репозиториев на временной БД, тесты коннектора на локальных сокетах

### Этап 5. Inbound: HTTP/3 (adapter-quic)
- [ ] Listener: `listen(...)` + `ServerH3Driver` с `enable_extended_connect`, QuicSettings из раздела «Inbound-адаптеры»
- [ ] Цикл событий соединения: `Headers` → обработчик, `ResetStream`/`StreamClosed` → отмена, GOAWAY при shutdown
- [ ] `H3StreamIo` (AsyncRead/AsyncWrite поверх Body-фреймов) и abort через `ShutdownStream(H3_CONNECT_ERROR 0x010f)`
- [ ] `H3DatagramChannel` поверх `dgram_flow`: Context ID, `FlowShutdown` для лишних флоу, отбрасывание при переполнении
- [ ] Обработка запроса: classify → admit → open → ответ 200 (+`capsule-protocol: ?1`) → relay; адрес клиента передаётся в сессию
- [ ] Fallback по h3: тело в `http_body::Body` и обратно в Headers/Body фреймы
- [ ] `server`: composition root для h3, временный fallback `StaticNotFound`
- [ ] Debug-лог запросов, не совпавших с шаблонами (без значения auth-заголовка)
- [ ] Проверка этапа: e2e на `tokio_quiche::ClientH3Driver` — connect-udp ↔ UDP echo, CONNECT и connect-tcp ↔ TCP echo, half-close, 403 на ACL для авторизованного клиента

### Этап 6. Inbound: HTTP/1.1 + HTTP/2 (adapter-http)
- [ ] TLS на tokio-boring (ALPN `h2,http/1.1`, общие PEM-файлы)
- [ ] hyper-util `auto::Builder` с `enable_connect_protocol`; `:protocol` из `hyper::ext::Protocol`
- [ ] Ответ 200 → `hyper::upgrade::on` → relay TCP; connect-udp через `CapsuleDatagramChannel`
- [ ] Classic CONNECT по HTTP/1.1
- [ ] Заголовок `alt-svc` на ответах fallback
- [ ] Проверка этапа: e2e на hyper-клиенте (h2: CONNECT, connect-tcp, connect-udp; h1: CONNECT)

### Этап 7. Fallback и защита от active probing (adapter-fallback)
- [ ] `UpstreamProxy`: потоковый reverse proxy в `fallback.upstream`, вырезание hop-by-hop заголовков, `Host`, `X-Forwarded-*`, 502 при недоступном upstream
- [ ] `StaticNotFound`: 404 + HTML (по умолчанию встроенная страница в стиле nginx, или файл `not_found_page`), заголовок `Server`
- [ ] Неавторизованные `CONNECT`/`connect-udp`/`connect-tcp` уходят в fallback; ни один путь не отдаёт 401/407/`Proxy-Authenticate`
- [ ] Предупреждение в логе, если admin API без токена и bind не loopback
- [ ] Проверка этапа: e2e-probing по h3/h2/h1 — без токена или с неверным токеном ответ побайтно совпадает с ответом stub-«nginx»; без upstream приходит 404 + HTML

### Этап 8. Admin API (adapter-admin)
- [ ] axum-роутер на отдельном listener'е, опциональный admin Bearer-токен
- [ ] `POST /api/v1/users`, `GET /api/v1/users/{id}`, `DELETE /api/v1/users/{id}`
- [ ] `GET /api/v1/users`: все пользователи с `traffic` и сортировкой
- [ ] `GET /api/v1/users/active` (+`?sessions=true`): трафик и скорость, `target` только при `show_session_targets`
- [ ] `GET /healthz`; маппинг ошибок use cases в HTTP-коды
- [ ] Проверка этапа: e2e — создание и удаление с обрывом туннеля; `/users/active` во время передачи N байт и пусто после; `/users` = N байт до и после рестарта; admin-токен включён/выключен

### Этап 9. Наблюдаемость (adapter-telemetry)
- [ ] `ProxyMetrics` на крейте `prometheus`: все серии из раздела «Outbound-адаптеры», флаг `per_user_labels`
- [ ] `GET /metrics` в admin-роутере (если `metrics.scrape.enabled`)
- [ ] Pusher remote_write (`metrics.remote_write`): интервал, auth-заголовки, ретраи с backoff
- [ ] Логи: stdout `text|json` (`logging.stdout.format`), Loki через `tracing-loki` (`logging.loki`: url, labels, tenant), фоновая задача отправки
- [ ] Проверка этапа: тест `/metrics`; remote_write в stub-приёмник (декодирование snappy + proto); Loki в stub `/loki/api/v1/push`

### Этап 10. Инструменты и окружение
- [ ] `gen-cert`: rcgen, локальный CA + серверный сертификат (SAN, EKU serverAuth, ECDSA P-256, ≤ 398 дней)
- [ ] `gen-profile --token --h3-url --h2-url --ca`: plist с `com.apple.security.root` + relay payload (ключи сверить со страницей Apple «Relay payload settings»)
- [ ] `deploy/docker-compose.yml`: nginx :8080, prometheus (scrape + `--web.enable-remote-write-receiver`), loki, grafana с готовыми datasources
- [ ] README: запуск, конфиг, API, установка профиля и доверие CA (на iOS ещё Certificate Trust Settings), firewall для UDP+TCP, остаточные риски probing
- [ ] Проверка этапа: `gen-cert` и `gen-profile` создают валидные файлы, `plutil -lint relay.mobileconfig` проходит

### Этап 11. Харденинг и interop
- [ ] Лимиты: туннели на соединение, соединения, размеры буферов
- [ ] Graceful shutdown по Ctrl-C/SIGTERM: GOAWAY в h3, `GracefulShutdown` в h1/h2, финальный flush трафика
- [ ] `cargo clippy --workspace -- -D warnings` без замечаний
- [ ] Ручные проверки 1–5 из раздела ниже пройдены
- [ ] Interop с Apple Relay (проверка 6) пройден, при необходимости поправлены шаблоны в конфиге

## Ручная проверка

- [ ] 1. `cargo test --workspace` и `cargo clippy --workspace -- -D warnings`.
- [ ] 2. Запуск: `docker compose -f deploy/docker-compose.yml up -d` (nginx :8080, prometheus, loki, grafana), затем `cargo run -p server -- gen-cert --hosts localhost,127.0.0.1,<LAN-IP>` и `cargo run -p server -- serve --config config.example.toml`.
- [ ] 3. Probing:
  - `curl -k https://localhost:8443/` и `curl -k -p -x https://localhost:8443 https://example.com` (без токена) дают ответ nginx;
  - с закомментированным `fallback.upstream` приходит 404 + HTML;
  - по h3 это проверяют e2e-тесты (системный curl собран без HTTP/3).
- [ ] 4. Пользователи и статистика:
  - `curl -X POST localhost:9090/api/v1/users -d '{"name":"mac"}' -H 'content-type: application/json'` → получаем токен;
  - `curl --proxy-http2 -x https://localhost:8443 --proxy-cacert certs/ca.pem --proxy-header 'Proxy-Authorization: Bearer <token>' https://example.com` → работает;
  - во время длинной загрузки (`… -o /dev/null https://speed.cloudflare.com/__down?bytes=500000000`) `curl localhost:9090/api/v1/users/active?sessions=true` показывает пользователя, сессию и скорость, а `curl localhost:9090/api/v1/users` — растущий `bytes_down`;
  - `DELETE` → загрузка обрывается, следующий запрос получает ответ nginx.
- [ ] 5. Наблюдаемость: `curl localhost:9090/metrics`; в Prometheus видны серии в режимах scrape и remote_write (переключаются конфигом); в Grafana → Explore запрос `{service="masque-server"}` показывает логи (режим Loki), а в режиме `json` в stdout идёт JSON.
- [ ] 6. Apple Relay на этом Mac: `gen-profile` → установить профиль → Safari:
  - в логах видны `CONNECT` и `connect-udp`;
  - внешний IP проверяется сайтом;
  - при блокировке UDP клиент уходит на HTTP2RelayURL.
