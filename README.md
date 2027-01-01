# VWNpy v0.2.0

CLI-панель управления Xray-стеком на Linux (Debian/Ubuntu). Автоматическая установка, конфигурация и обслуживание VPN-сервера с тремя протоколами, многопользовательским режимом, туннелями и защитой.

## Установка в 1 строку

```bash
bash <(curl -sL https://github.com/HnDK0/VWNpy/raw/main/install.sh) --domain your.domain
```

Свежий сервер Debian/Ubuntu — больше ничего не нужно. Скрипт сам установит python3 и python3-venv, соберёт venv (на Debian 12 / Ubuntu 24.04 системный pip заблокирован PEP 668), поставит wheel туда и запустит установку.

Или локально из репозитория:

```bash
git clone https://github.com/HnDK0/VWNpy.git && cd VWNpy
sudo bash install.sh --domain your.domain --cert-method standalone --bbr --fail2ban
```

После установки сервисы запускаются автоматически. Подписка доступна по `https://your.domain/sub/<label>_<token>.txt`.

## Выбор ядра

Активное ядро хранится в `vwn.conf` (`CORE=xray|mihomo`). По умолчанию — Xray.

```bash
vwn core status
vwn core list
vwn core set mihomo     # staged switch с проверкой и откатом
vwn core set xray
vwn core update --version v1.19.33
vwn core rollback
```

- **Xray** — полный набор: Reality/XHTTP/gRPC/WS, VLESS Encryption, блокировка BitTorrent.
- **mihomo** — те же Reality/XHTTP/gRPC/WS и VLESS Encryption; отдельного правила BitTorrent нет. Ограничения видны в `vwn core status`.
- Подписки не меняются: `vless://` и mihomo-YAML ядро-независимы.
- Конфиги ядра — генерируемые артефакты: Xray JSON / mihomo YAML. Источник истины — `vwn.conf` + `users.conf`.

## Протоколы

| Протокол | Порт | Transport | Сервис |
|----------|------|-----------|--------|
| VLESS + Reality | 443 (публичный) | TCP (Vision) / XHTTP (self-steal, SNI=домен) | `xray-reality` |
| VLESS + gRPC + TLS | 50001 (loopback) | gRPC (`gun` / `multi`, h2) | `xray-grpc` |
| VLESS + XHTTP | 50002 (loopback) | XHTTP | `xray-xhttp` |
| VLESS + WS + TLS | 50003 (loopback) | WebSocket | `xray-ws` |

```
Порт 443
  └─ Xray Reality (self-steal: SNI = домен, target = nginx 127.0.0.1:8443)
       ├─ прошедшие Reality (Vision) → xray-reality (VLESS)
       └─ остальное → nginx 127.0.0.1:8443 (настоящий сертификат домена)
            ├─ /sub/*            — подписки
            ├─ /<serviceName>/*  → xray-grpc :50001 (grpc_pass, h2c)
            ├─ /<xhttp-path>     → xray-xhttp :50002 (grpc_pass, h2c)
            └─ /<ws-path>        → xray-ws :50003 (WebSocket)
```

## Self-steal (Reality)

SNI Reality всегда равен домену сервера (`--domain`): зонд получает ваш реальный
сайт с сертификатом, совпадающим с SNI. Отдельный «домен-камуфляж»
(`--reality-dest`) больше не используется; смена домена выполняется через
`vwn` меню («Сменить домен») или `update_domain()` и требует перевыпущенного
SSL-сертификата.

## Прямой доступ и CDN

По умолчанию без CDN публикуется только XHTTP (прямой) и Reality-XHTTP.
WS и gRPC публикуются только при включённом CDN. CDN терминирует TLS и видит
внешний VLESS-поток, поэтому для скрытия содержимого включайте VLESS
Encryption (по умолчанию для XHTTP/gRPC/WS; Reality остаётся `none`).
`support-x25519mlkem768` у Reality остаётся отдельным PQ key exchange.

### CDN и `noGRPCHeader`

Провайдер задаётся в `vwn.conf`: `CDN_PROVIDER=cloudflare|gcore` (по
умолчанию `cloudflare`). Управлять им вручную не нужно — значение меняет
мастер Gcore (финальный шаг) или «Вернуться на Cloudflare».

Для Cloudflare CDN XHTTP включается `noGRPCHeader=false`: Cloudflare
пропускает `stream-one` только как gRPC. Для direct XHTTP и Reality-XHTTP
остаётся `true`. Режимы direct/CDN настраиваются отдельно: `XHTTP_MODE` и
`XHTTP_CDN_MODE`. `stream-one` через CF работает только при
`noGRPCHeader=false` и включённом **Cloudflare Network → gRPC**. Если
проблемы — используйте `auto`/`packet-up` для CDN.

Для Gcore CDN-XHTTP публикуется с `noGRPCHeader=true` и режимом
`packet-up`; прямой XHTTP при активном Gcore тоже эффективно `packet-up`
(nginx-локация переводится на HTTP/1.1), сохранённые `XHTTP_MODE` и
`XHTTP_CDN_MODE` при этом не изменяются. gRPC-CDN через Gcore недоступен.

## Gcore CDN

Gcore — второй CDN-провайдер с отдельным доменом: основной `DOMAIN`
(например `vpn.example.com`, Cloudflare) не изменяется, для Gcore-ссылок
используется `GCORE_DOMAIN` (например `cdn.example.com`). DNS
основного домена не трогается; Gcore-домен обслуживается Gcore DNS.

### Активация и токен

1. Активируйте услугу CDN в панели Gcore (тариф/триал) — через API это
   невозможно.
2. Создайте API-токен: **Profile → API tokens → Create**. Role —
   **Administrators** (Engineer может не иметь прав на ресурсы/SSL;
   Managed DNS ролями не ограничен), Expiration — **Never expire** или
   длинный срок. Токен показывается один раз.
3. Введите токен в TUI (`CDN → Gcore: мастер настройки` или
   `CDN → Gcore: сменить API-токен`, ввод скрыт `getpass`) — он
   сохраняется в `vwn.conf` как `GCORE_API_KEY` (0600, в `vwn report`
   маскируется как `<set>`). Не передавайте токен в командную строку,
   чат и логи; для быстрого инсталла используйте `--gcore-token-file`
   или env `GCORE_API_KEY`. Можно вписать `GCORE_API_KEY=...` в
   `/usr/local/etc/xray/vwn.conf` вручную.

### Домен и DNS

- `GCORE_DOMAIN=cdn.example.com` — отдельный домен для Gcore CDN-ссылок
  (WS-CDN, XHTTP-CDN). Зона должна быть делегирована в Gcore DNS (NS
  `ns1.gcorelabs.net`, `ns2.gcdn.services`). `GCORE_DOMAIN` может совпадать
  с `DOMAIN`, но тогда DNS придётся перепривязать вручную — мастер
  предупредит, если домены совпадают.
- Gcore CDN-ссылки используют `GCORE_DOMAIN` как host/SNI/server; direct
  XHTTP и Reality остаются на `DOMAIN`.
- Origin для Gcore — `SERVER_IP:443` (мастер всегда задаёт явный `:443`;
  запись без порта исправляется), `originProtocol=HTTPS`,
  `proxy_ssl_enabled=false` (сертификат origin выпущен на `DOMAIN`, а SNI
  равен `GCORE_DOMAIN`; Gcore его не проверяет — осознанный риск).
  Запросы Gcore с SNI/Host `GCORE_DOMAIN` попадают в Reality-fallback →
  nginx default server → нужная локация.
- DNS (Gcore DNS API): мастер находит зону обходом меток, снимает
  неизменяемый снимок apex-записей (A/AAAA/CNAME, включая `meta`),
  запрашивает подтверждение удаления конфликтующих A/AAAA/CNAME и создаёт на apex
  CNAME `GCORE_DOMAIN → cl-*.gcorecdn.com` (TTL 300; нужен для выпуска LE
  DNS-01). После SSL и выбора edge IP мастер переводит apex на pinned
  **A** `GCORE_DOMAIN → <edge IP>` (TTL 300; state `dns.record_type=a`,
  `managed_ip`, `auto_pin=true`). Чужие apex-записи меняются только после
  подтверждения; A→A обновляется одним PUT, при сбое PUT возвращается CNAME
  target. Ручной режим (`manual`) выводит честную CNAME-инструкцию (CNAME
  flattening может выбрать проблемный edge) и ждёт продолжения мастера;
  после активации можно вручную поставить A на выбранный `connect_host`,
  авто-переключение в manual-режиме не выполняется.
- Pinned A осознанно отказывается от geo-маршрутизации Gcore и AAAA:
  один edge = SPoF, failover ограничен TTL (120–300 с) + кэшами резолверов
  + вотчером; IPv6-only клиенты не получают Gcore hostname (VPN-ссылки
  используют IPv4 `connect_host`). Вотчер сверяет крупный ответ через edge
  (HTML подписки) и синхронизирует A с `connect_host` даже при неизменном
  IP; ошибки Gcore DNS API не откатывают подписки/connect_host, а
  повторяются на следующем тике.
- Проверка: `dig +short A cdn.example.com @1.1.1.1` (ожидается ровно
  выбранный edge IP, без CNAME/AAAA) либо
  `dig +short CNAME cdn.example.com @1.1.1.1` для CNAME-режима.
- Для части Gcore/Cloudflare edge крупные ответы страдали от ECN-потерь
  (stall после ~8 КБ, retrans/RTO). При `CDN_PROVIDER=gcore` VWNpy
  отключает `net.ipv4.tcp_ecn=0` и сохраняет это в
  `/etc/sysctl.d/99-vwn-cdn-ecn.conf`; вотчер получает
  `TimeoutStartSec=120`, а крупный probe требует двух успешных проверок
  подряд.

### Сертификат Gcore-края

- Основной путь — Gcore Let's Encrypt с DNS-01
  (`use_dns01_le_challenge=true`): создание LE-сертификата (`automated:
  true`), pre-validate, привязка `AttachLECert` (`sslEnabled=true`) и
  опрос статуса (`DONE`/`FAILED`/`CANCELLED`/`FORBIDDEN`; `400`/пустой
  `latest_status` = ожидание; `429` — retry по `retry_after`; при
  `FAILED` — до 2 `force-retry`). По успеху resource показывает
  `sslEnabled=true`.
- Если проверка pre-validate вернула HTTP 400 (DNS ещё не разрезолвился),
  мастер не прерывает выпуск: Gcore запускает попытку, а её статус
  (`ValidationIssue`/`FAILED`) виден в опросе.
- Fallback custom: выпустите origin-сертификат на `GCORE_DOMAIN` отдельно
  (например acme.sh `dns_gcore` с `GCORE_Key`) и укажите пути cert/key в
  мастере — мастер загрузит его как custom (`automated:false`) и привяжет.
  Сертификат `DOMAIN` для `GCORE_DOMAIN` не подходит.
- «Gcore: повторить сертификат» в TUI перезапускает привязку/выпуск LE.

### Мастер и проверка

`vwn menu → CDN → Gcore: мастер настройки`: проверка токена и
`/cdn/clients/me` (`service.status=active|trial`), переиспользование
существующего resource по `cname` и его `originGroup` (фильтр `?cname=`
фильтруется на клиенте), origin group `vwn-<domain>` с source
`SERVER_IP:443`, resource/options (`websockets`, `hostHeader`, cache `0s`,
`gzipOn=false`, методы GET/HEAD/POST/OPTIONS, таймауты, `use_dns01_le_challenge`;
`brotli_compression` не передаётся, `forward_host_header` сбрасывается в
`null` при `hostHeader`; при существующем static `sni` выполняется отдельный
PATCH dynamic SNI (`custom_hostname=""`); PATCH options — merge с read-back),
DNS, SSL, выбор и проверка edge IP на `GCORE_DOMAIN`. Прогресс
сохраняется в `/usr/local/etc/xray/gcore_cdn_state.json` (0600);
мастер идемпотентен и возобновляем («Gcore: статус / продолжить»).
Расхождения в существующих source/options показываются как diff и требуют
подтверждения. Провайдер переключается на `gcore` только после DNS+SSL+IP.

Проверка после настройки:

```bash
dig +short A cdn.example.com @1.1.1.1
dig +short CNAME cdn.example.com @1.1.1.1   # для manual/CNAME-режима
curl --resolve cdn.example.com:443:<gcore_ip> https://cdn.example.com/sub/<label>_<token>.txt
vwn status
vwn report
```

Публичный список edge IP: `https://api.gcore.com/cdn/public-ip-list`
(кэш `cdn_gcore_ips.txt`), найденные IP — `cdn_found_gcore.txt`; каждый
выбранный IP проверяется HEAD-запросом к `gcore.com` и затем к `GCORE_DOMAIN`.

### Ограничения Gcore

- XHTTP через Gcore — только `packet-up` (и direct-XHTTP при активном
  Gcore); `stream-one`/`stream-up` не публикуются. nginx-локация XHTTP
  переводится на `proxy_pass http://127.0.0.1:50002` (HTTP/1.1,
  buffering off, таймауты 1w).
- gRPC-CDN через Gcore отсутствует (edge ходит к origin только по HTTP/1.1).
- Таймауты Gcore: фактический idle ~30 с (значение `proxy_read_timeout`
  `120s` принимается API, но на практике не действует вне подходящего
  тарифа/Enterprise; при HTTP 400 на PATCH options мастер деградирует на
  критичный набор с `30s`).
  `proxy_send_timeout`, `client_body_timeout`, `http2_idle_timeout` не
  настраиваются. Для WS нужен heartbeat на клиенте (в Xray-конфиге
  `heartbeatPeriod`; в share-URL не задаётся; поддержка heartbeat для WS
  в mihomo не подтверждена), для XHTTP простой >30 с рвёт сессию, активный
  трафик живёт. Не обещайте 120 с.
- `proxy_ssl_enabled=false` — TLS до origin без проверки сертификата.
- Cloudflare-раздел и поведение Cloudflare не меняются; Cloudflare DNS
  не автоматизируется.

### Возврат и teardown

- «Gcore: вернуть DNS на CNAME (rollback)»: явный PUT CNAME на
  `account_cname` (не из снимка), удаление нашего A, `record_type=cname`,
  `auto_pin=false`, `managed_ip=null`; вотчер больше не переписывает A.
- «Вернуться на Cloudflare»: `CDN_PROVIDER=cloudflare`, nginx снова
  `grpc_pass`, подписки/connect_host пересобираются; DNS `DOMAIN` и
  Gcore-ресурс не трогаются. A-запись Gcore-домена при этом остаётся;
  синхронизация Gcore DNS в вотчере отключается (guard по провайдеру),
  системный таймер продолжает работать для Cloudflare (если `CDN_MODE=auto_*`).
  Для отката DNS используйте отдельный rollback/teardown.
- «Удалить Gcore-ресурс (teardown)»: восстановление DNS-снимка
  `GCORE_DOMAIN` (включая `meta`; наш CNAME/target и managed A в снимок не
  попадают) или подтверждение ручного удаления CNAME →
  `PATCH resource {active:false}` → `DELETE resource` → удаление origin
  group только при `has_related_resources=false` → очистка state → возврат
  провайдера на Cloudflare. При сбое API удалите вручную CNAME
  `GCORE_DOMAIN` (manual-режим), ресурс и origin group в панели Gcore.
  Секреты/state покрыты backup (`/usr/local/etc/xray`) и маскируются в
  report.

### HTML подписок, Cloudflare и QR

- HTML-локация nginx отдаёт `Cache-Control: no-cache, no-store,
  must-revalidate, no-transform` — Cloudflare Email Address Obfuscation
  не переписывает `vless://uuid@host`; URL-блоки дополнительно обёрнуты в
  `<!--email_off-->...<!--/email_off-->`, сохраняется no-JS fallback.
- Копирование (`cp()`) читает `textContent`, использует Clipboard API только
  в secure context, затем textarea в viewport/`execCommand` → видимый
  textarea для ручного копирования. Для Gcore после SSL включается
  `redirect_http_to_https=true` (HTTP → HTTPS 301), чтобы страница не
  открывалась в insecure-контексте.
- `qrcode.min.js` (qrcodejs, MIT) self-host: `/sub/qrcode.min.js` из
  `vwn/data/qrcode.min.js` (копируется в каталог подписок при сборке),
  внешние CDN/Google Fonts не используются, используются системные шрифты.
  CSP: `default-src 'self'; script-src 'self' 'unsafe-inline'; style-src
  'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'none';
  base-uri 'none'; form-action 'none'`.
- gzip включён для HTML-подписок и корневой заглушки (CSS/JS): крупные
  ответы через CF/Gcore передаются сжатыми, что устраняет stall на
  нестабильных маршрутах (HTML ~40 КБ → ~8.5 КБ).

## VLESS Encryption

VLESS Encryption (`mlkem768x25519plus`) включена по умолчанию для
**XHTTP, gRPC и WS**. Для Reality она остаётся `none`: Reality уже даёт
TLS 1.3, и так же поступает X-Panel.

Существующие установки получают VE через `vwn rebuild`, если ключи ещё не
настроены. `VLESS_DECRYPTION=none` считается явным отключением и не
перезаписывается. Управление:

```bash
vwn vless-enc status
vwn vless-enc on [--force-new-keys]
vwn vless-enc off
```

`vwn vless-enc status` показывает раздельно: `XHTTP/gRPC/WS: on`,
`Reality: none`. `--force-new-keys` нужен только при потере
`VLESS_ENCRYPTION`. Включение — жёсткий переход для XHTTP/gRPC/WS: клиенты
должны поддерживать VE и переимпортировать подписку. Откат:
`vwn vless-enc off`, `vwn sub rebuild`, переимпорт. Если ядро не
поддерживает `xray vlessenc`, сначала `vwn update-xray`.

## Выключение Reality

Reality — публичный вход на 443. При выключении `vwn` переводит nginx с
`127.0.0.1:8443` на `0.0.0.0:443`, поэтому XHTTP/gRPC/WS и подписки
продолжают работать, а Reality-ссылка исчезает. При включении nginx
возвращается на loopback, а Xray Reality снова занимает 443.

```bash
vwn menu   # Reality → Отключить / Включить
```

Если nginx не может занять 443, операция завершится ошибкой проверки
`nginx -t`; сначала освободите порт.

## Переход с WebSocket на gRPC

На сервере со старой версией выполните `vwn rebuild`: сервис `xray-ws` и `config.json` удаляются, создаются `xray-grpc` и `grpc.json`, nginx и подписки пересобираются. Старые WS-ссылки перестанут работать — клиентам нужно обновить подписку.

## Системные требования

- Debian 12+ или Ubuntu 22.04 / 24.04
- Root-доступ
- Python 3 — устанавливается автоматически

## Аргументы установки

`vwn install` поддерживает флаги двух типов.

### Обязательные

| Флаг | Описание |
|------|----------|
| `--domain` | Ваш домен (A-запись на сервер) |

### Конфигурация

| Флаг | По умолчанию | Описание |
|------|-------------|----------|
| `--stub` | `https://httpbin.org/` | Сайт-заглушка для fallback |
| `--core` | `xray` | Ядро: `xray` / `mihomo` |
| `--xhttp-mode` | `auto` | Клиентский режим XHTTP: `auto` / `stream-one` / `stream-up` / `packet-up` / `none` |
| `--reality-mode` | по умолчанию | Транспорт Reality: `tcp` / `xhttp` |
| `--cert-method` | `standalone` | `standalone` / `cf` / `self` |
| `--cf-email` | — | Email Cloudflare (при `--cert-method cf`) |
| `--cf-key` | — | API Key Cloudflare (при `--cert-method cf`) |
| `--reality-port` | `443` | Публичный порт Reality |
| `--ssh-port` | `22` | Порт SSH |

### CDN / Gcore

| Флаг | Описание |
|------|----------|
| `--cdn-provider` | `cloudflare` / `gcore`; не задан — не менять. `gcore` запускает мастер Gcore; `cloudflare` на существующем gcore возвращает Cloudflare |
| `--gcore-domain` | Домен Gcore CDN (обязателен при `gcore`/`--gcore-*`) |
| `--gcore-dns-mode` | `gcore` (API) / `manual` (пауза и продолжение через меню) |
| `--gcore-token` | Gcore API-токен (не рекомендуется: виден в `ps`/history) |
| `--gcore-token-file` | Файл с Gcore API-токеном (рекомендуется) |
| `--gcore-cert`, `--gcore-key` | Пути к custom-сертификату и ключу (оба или ни одного) — fallback вместо Gcore LE |

Токен ищется в порядке: `--gcore-token` → `--gcore-token-file` → env
`GCORE_API_KEY` → сохранённый `GCORE_API_KEY` в `vwn.conf`. Токен не
печатается в выводе установки.

### Туннели

| Флаг | Описание |
|------|----------|
| `--psiphon` | Установить Psiphon tunnel |
| `--psiphon-country` | Страна Psiphon (2 буквы: `DE`, `NL`, `US`) |
| `--psiphon-warp` | Psiphon поверх WARP: ставит WARP `native` (socks 10808), если WARP нет, проверяет порт и подразумевает `--psiphon`; несовместимо с `--no-warp` |
| `--no-warp` | Не устанавливать WARP (удаляет существующий WARP) |
| `--no-vless-enc` | Отключить VLESS Encryption при установке |


### Безопасность

| Флаг | Описание |
|------|----------|
| `--bbr` | Включить BBR |
| `--fail2ban` | Установить и настроить Fail2Ban |
| `--jail` | Включить WebJail (nginx) |
| `--ipv6` | Не отключать IPv6 |
| `--cpu-guard` | Включить CPU Guard (CPUWeight) |

### Примеры

```bash
# Минимальная установка
vwn install --domain vpn.example.com

# Полная: BBR + Fail2Ban + Cloudflare cert
vwn install --domain vpn.example.com --bbr --fail2ban --cert-method cf --cf-email user@example.com --cf-key 123abc

# С туннелями
vwn install --domain vpn.example.com --psiphon --psiphon-country DE
```

### Быстрый инсталл Gcore CDN

```bash
# Gcore с токеном из файла (токен не светится в ps/history)
vwn install --domain vpn.example.com \
  --cdn-provider gcore --gcore-domain cdn.example.com \
  --gcore-token-file /root/.gcore_token

# Gcore с токеном из окружения
GCORE_API_KEY=... vwn install --domain vpn.example.com \
  --cdn-provider gcore --gcore-domain cdn.example.com

# Ручной DNS: CNAME создаётся вручную, установка не падает и просит продолжить
vwn install --domain vpn.example.com \
  --cdn-provider gcore --gcore-domain cdn.example.com \
  --gcore-dns-mode manual --gcore-token-file /root/.gcore_token
# затем: vwn menu → CDN → Gcore: статус / продолжить

# Существующий сервер с Gcore: вернуть Cloudflare
vwn install --domain vpn.example.com --cdn-provider cloudflare
```

На существующем сервере `--cdn-provider gcore` запускает мастер Gcore
(идемпотентно: существующие origin group/resource/сертификат
переиспользуются), а `--cdn-provider cloudflare` возвращает Cloudflare.
Быстрый инсталл не подтверждает молча деструктивные изменения: при
необходимости удалить apex A/AAAA/CNAME или изменить существующие source/options
он останавливается с diff и предлагает подтвердить через мастер
`vwn menu → CDN → Gcore: мастер настройки`.
При `--gcore-dns-mode manual` пауза на DNS-шаге (`dns_manual`/`dns_verify`)
завершается подсказкой продолжить через `vwn menu → CDN → Gcore: статус /
продолжить`; пауза на SSL/активации и любая пауза при `dns_mode=gcore`
считаются ошибкой установки. Все настройки Gcore (токен, домен, DNS,
custom cert, повторить сертификат, возврат, teardown, сканер) доступны в
`vwn menu → CDN`.

## CLI команды

```
vwn --version              Показать версию
vwn install [флаги...]     Установка стека
vwn status                 Диагностика (сервисы, сертификат, пользователи, подписки)
vwn menu                   TUI-меню (Rich)
vwn provision --domain <domain>   Перегенерация конфигов ядра (--domain обязателен)
vwn rebuild               Пересобрать конфиги; на старой установке с WS — переход на gRPC
vwn qr --type TYPE        QR-код первого конфига (reality, grpc, xhttp, xhttp-cdn, ws; по умолчанию reality)
vwn sub rebuild            Пересобрать подписки для всех пользователей
vwn backup                 Резервное копирование
vwn restore                Восстановление из бэкапа
vwn update                 Обновление VWNpy (wheel из GitHub Releases)
vwn update-xray            Обновление Xray-core до последней версии
vwn update-mihomo          Обновление mihomo до последней версии
vwn update-nginx           Обновление nginx (сборка из исходников nginx.org)
vwn open-80                Открыть порт 80 в UFW (хук acme.sh)
vwn close-80               Закрыть порт 80 в UFW (хук acme.sh)
```

## Пользователи

Конфигурация: `/usr/local/etc/xray/users.conf` (формат `UUID|label|token`).

Каждый пользователь получает:
- Уникальный UUID для Reality, gRPC и XHTTP
- Token подписки
- `.txt` (base64) + `.html` (с QR и ссылками)
- Имя конфига с флагом страны (`🇲🇩 VL-gRPC | phone`)

Управление через `vwn menu` или напрямую через `vwn.modules.users`.

## Туннели

| Модуль | Методы |
|--------|--------|
| WARP | native (wgcf, socks 10808), amnezia (kernel/userspace, 10809), warp-svc (legacy, 40000); порт Psiphon берётся по `WARP_METHOD` |
| Psiphon | socks5 прокси |
| Tor | obfs4 / snowflake / meek_lite, мосты, страны |
| Relay | vless / vmess / trojan / socks URL |

Режимы туннелей: Global, Split (по доменам), OFF.

## Модули проекта

| Модуль | Назначение |
|--------|-----------|
| `vwn.cli` | Click-диспетчер |
| `vwn.install` | Установщик (4 фазы) |
| `vwn.core.config` | CRUD `/usr/local/etc/xray/vwn.conf` |
| `vwn.core.shell` | subprocess (без shell=True) |
| `vwn.core.system` | Пакеты, nginx, xray, DNS, swap |
| `vwn.core.cert` | SSL (self / standalone / Cloudflare) |
| `vwn.modules.xray` | Генерация конфигов + systemd units |
| `vwn.modules.users` | Multi-user CRUD |
| `vwn.modules.sub` | Подписки (VLESS URL, base64, HTML) |
| `vwn.modules.warp` | WARP tunnel |
| `vwn.modules.psiphon` | Psiphon tunnel |
| `vwn.modules.tor` | Tor tunnel |
| `vwn.modules.relay` | Relay tunnel |
| `vwn.modules.cdn` | CDN: Cloudflare/Gcore (scanner, watchdog, провайдер) |
| `vwn.modules.gcore_cdn` | Gcore CDN API-клиент, мастер, state, teardown |
| `vwn.modules.cdn_dns` | Gcore DNS API + manual (снимок/restore CNAME) |
| `vwn.modules.security` | BBR, Fail2Ban, UFW, CPU Guard, IPv6 |
| `vwn.modules.privacy` | Privacy mode |
| `vwn.modules.diag` | Диагностика |
| `vwn.tui.menu` | Rich TUI (9 разделов главного меню, 5 вложенных подменю, 19 экранов действий) |

## Конфиги и пути

<details>
<summary>VWN / Xray — <code>/usr/local/etc/xray/</code></summary>

| Путь | Назначение |
|------|-----------|
| `/usr/local/etc/xray/vwn.conf` | главный конфиг VWN (ключ=значение, 0600 root) |
| `/usr/local/etc/xray/users.conf` | пользователи: `UUID\|label\|token` (0600 root) |
| `/usr/local/etc/xray/xray-reality.json` | конфиг Xray Reality (443), JSON Xray — 0640 root:xray |
| `/usr/local/etc/xray/grpc.json` | конфиг Xray gRPC (50001) |
| `/usr/local/etc/xray/xhttp.json` | конфиг Xray XHTTP (50002) |
| `/usr/local/etc/xray/sub/` | подписки: `.txt` (base64) + `.html` (QR) |
| `/usr/local/etc/xray/connect_host` | хост подключения |
| `/usr/local/etc/xray/gcore_cdn_state.json` | state мастера Gcore CDN (0600) |
| `/usr/local/etc/xray/cdn_gcore_ips.txt` | кэш edge IP Gcore |
| `/usr/local/etc/xray/cdn_found_gcore.txt` | найденные/проверенные Gcore IP |
| `/usr/local/etc/xray/relay.json`, `relay.conf` | relay-туннель |
| `/usr/local/etc/xray/psiphon.json`, `psiphon_config.json`, `psiphon_country`, `psiphon_mode` | Psiphon |
| `/usr/local/etc/xray/psiphon_countries.json` | кэш стран Psiphon (24 ч) |
| `/usr/local/etc/xray/tor_domains.txt` | домены Tor (split) |
| `/usr/local/etc/xray/tor_countries.json` | кэш стран Tor (24 ч) |
| `/usr/local/etc/xray/.dns_configured` | маркер настройки DNS |

</details>

<details>
<summary>Nginx — <code>/etc/nginx/</code></summary>

| Путь | Назначение |
|------|-----------|
| `/etc/nginx/nginx.conf` | основной конфиг nginx (при сборке восстанавливается из шаблона) |
| `/etc/nginx/nginx.conf.vwn-backup` | предыдущий nginx.conf перед сборкой/обновлением |
| `/etc/nginx/conf.d/xray.conf` | loopback: gRPC / XHTTP / sub |
| `/etc/nginx/conf.d/sub_map.conf` | маппинг подписок |
| `/etc/nginx/cert/` | сертификаты TLS |

</details>

<details>
<summary>Systemd — <code>/etc/systemd/</code></summary>

| Путь | Назначение |
|------|-----------|
| `/etc/systemd/system/xray-reality.service` (+ `.d/cpuguard.conf`, `no-journal.conf`) | сервис Reality |
| `/etc/systemd/system/xray-grpc.service` | сервис gRPC |
| `/etc/systemd/system/xray-xhttp.service` | сервис XHTTP |
| `/etc/systemd/system/nginx.service` | nginx |
| `/etc/systemd/system/psiphon.service` | Psiphon |
| `/etc/systemd/system/vwn-cdn-watch.service` / `.timer` | CDN watchdog |
| `/etc/systemd/system/var-log-xray.mount` | монтирование логов Xray |
| `/etc/systemd/system/user.slice.d/cpuguard.conf` | CPU Guard для юзер-слайса |
| `/etc/systemd/resolved.conf.d/99-vwn-dns.conf` | DNS-резолвер |

</details>

<details>
<summary>Безопасность / система</summary>

| Путь | Назначение |
|------|-----------|
| `/etc/fail2ban/jail.local` | Fail2Ban jail |
| `/etc/fail2ban/filter.d/nginx-probe.conf` | фильтр nginx-probe |
| `/etc/sysctl.d/99-vwn-ipv6.conf` | отключение IPv6 |
| `/etc/sysctl.conf` | BBR и прочие sysctl |
| `/etc/ssh/sshd_config` | SSH (порт) |
| `/etc/ssh/sshd_config.d/00-vwn.conf` | SSH hardening drop-in (PasswordAuthentication и т.п.) |
| `/etc/logrotate.d/xray` | ротация логов Xray |
| `/etc/cron.d/acme-renew`, `clear-logs` | cron-задачи |
| `/etc/tor/torrc` | Tor |
| `/etc/vwn/warp-keys.env` | ключи WARP |
| `/root/vwn_backups/` | резервные копии |

</details>

## Тесты

```bash
pip install -e ".[test]"
pytest                          # все локальные тесты
```

## Сборка wheel

```bash
pip install build
python -m build
# → dist/vwnpy-0.2.0-py3-none-any.whl
```

## Лицензия

MIT
