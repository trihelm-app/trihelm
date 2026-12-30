<div align="center">

<picture>
  <source media="(prefers-color-scheme: light)" srcset="assets/logo-light.svg">
  <img src="assets/logo.svg" alt="Trihelm" width="200">
</picture>

# Trihelm

**Своя панель управления домашним сервером**<br>
Rust-агент, типизированный helper и клиенты на Rune: desktop и веб с одним интерфейсом.

[![Версия](https://img.shields.io/github/v/release/trihelm-app/trihelm?include_prereleases&style=flat-square&label=версия&color=2d333b)](https://github.com/trihelm-app/trihelm/releases)
[![CI](https://img.shields.io/badge/CI-GitHub%20Actions-2d333b?style=flat-square&logo=githubactions&logoColor=white)](https://github.com/trihelm-app/trihelm/actions/workflows/ci.yml)
[![Rust](https://img.shields.io/badge/Rust-1.100-2d333b?style=flat-square&logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![Платформы](https://img.shields.io/badge/платформы-Linux%20·%20Windows%20·%20Web-2d333b?style=flat-square&logo=linux&logoColor=white)](https://github.com/trihelm-app/trihelm/releases)
[![Docker](https://img.shields.io/badge/Docker-safe%20profile-2d333b?style=flat-square&logo=docker&logoColor=white)](../deploy/docker/README.md)
[![Лицензия](https://img.shields.io/badge/лицензия-MIT-2d333b?style=flat-square)](../LICENSE)

[Установка](#установка) · [Экраны](#экраны) · [Возможности](#возможности) · [Управление](#управление) · [Безопасность](#безопасность) · [Настройка](#настройка) · [Документация](#документация) · [English](README.en.md)

[Сообщить об ошибке](https://github.com/trihelm-app/trihelm/issues/new?template=bug.yml) · [Предложить улучшение](https://github.com/trihelm-app/trihelm/issues/new?template=feature.yml) · [Обсуждения](https://github.com/trihelm-app/trihelm/discussions)

<br>

<img src="assets/app-overview.png" alt="Trihelm: обзор сервера" width="100%">

</div>

<br>

Trihelm — панель управления серверами на Debian 13: один хаб и подключённые к нему узлы,
мониторинг, службы systemd, полноценный терминал, Docker и Compose, сеть и топология,
firewall, файлы с корзиной, безопасность и аудит. Узлы подключаются к хабу сами (исходящее
соединение, без проброса портов). Для автоматизации и AI-агентов есть scoped API-токены,
HTTP JSON-RPC (`POST /api/v1/rpc`), MCP (`POST /api/v1/mcp`) и неинтерактивный `trihelmctl`.
Агент работает без root-прав, а привилегированные операции идут через типизированный
`trihelm-helper` по Unix-сокету — без shell и произвольных команд.

Один Rune-интерфейс собирается и как нативное desktop-приложение (Windows в первую очередь,
Linux для проверки), и как wasm32-веб-клиент, который раздаёт сам агент с того же origin.
Монохромная оболочка, светлая/тёмная/системная тема, адаптивная вёрстка для узких экранов и
общий протокол для desktop, веба и `trihelmctl`.

> [!NOTE]
> Проект в активной разработке. Готовность к публичному релизу определяется этапами из
> [docs/ROADMAP.md](../docs/ROADMAP.md); подписанные сборки и проверка артефактов описаны в
> [docs/RELEASE.md](../docs/RELEASE.md).

## Установка

### Сервер: systemd (полный функционал)

Нужны Debian 13, пользователь `admin` с `sudo` и пакет `nftables`.

Из релизного архива:

```sh
tar -xzf trihelm-server-linux-x64.tar.gz
cd trihelm-server-linux-x64-v0.1.0
sudo deploy/scripts/install.sh
trihelm-agent init          # пароль, TOTP, резервные коды
trihelm-agent fingerprint   # отпечаток TLS для desktop-клиента
```

Из исходников:

```sh
sudo apt-get install -y nftables git
git clone https://github.com/trihelm-app/trihelm.git
cd trihelm
sudo deploy/scripts/install.sh
trihelm-agent init
trihelm-agent fingerprint
```

Установщик атомарно ставит `trihelm-agent`, `trihelm-helper`, systemd-юниты и веб-бандл в
`/opt/trihelm`, включает socket helper-а и проверяет `/health`, а при ошибке откатывает
предыдущие бинарники. Ansible-роль и ручная установка описаны в [docs/RUNBOOK.md](../docs/RUNBOOK.md).

После установки откройте `https://<адрес-сервера>:9443/` в браузере или подключите desktop-клиент
по адресу и отпечатку. Для браузера без предупреждения о самоподписанном сертификате
настройте доверенный HTTPS (Caddy/nginx + ACME или внутренний CA) по
[docs/DEPLOYMENT.md](../docs/DEPLOYMENT.md).

### Docker (safe profile)

Один контейнер с агентом, `trihelmctl`, Docker CLI и встроенным веб-клиентом. Docker и
Compose работают, файлы доступны в смонтированных корнях, мониторинг/сеть/терминал —
в контексте контейнера; systemd-службы и firewall скрыты через capabilities.

```sh
cd deploy/docker
cp .env.example .env   # TRIHELM_UID, TRIHELM_GID, DOCKER_GID, TRIHELM_TLS_SAN_IPS
docker compose run --rm trihelm init
docker compose up -d
docker compose run --rm trihelm fingerprint
```

Подробная матрица возможностей, тома и ограничения: [deploy/docker/README.md](../deploy/docker/README.md).

### Desktop-клиент (Windows)

Готовые сборки выходят в [Releases](https://github.com/trihelm-app/trihelm/releases):

| Файл | Что это |
| --- | --- |
| `trihelm-setup-x64.exe` | Установщик для текущего пользователя (без прав администратора), ярлык в «Пуске» |
| `trihelm-windows-x64.zip` | Portable-сборка: достаточно распаковать `trihelm.exe` |

Клиент собран со статической CRT и запускается на чистой Windows 11 без Visual C++
Redistributable. Он проверяет подписанный манифест обновлений (Ed25519 + SHA-256) и умеет
обновляться из настроек. Проверка `SHA256SUMS` и `SHA256SUMS.sig` описана в
[docs/RELEASE.md](../docs/RELEASE.md).

Linux-клиент для проверки собирается из исходников:

```sh
cd client
cargo build --release --locked
./target/release/trihelm
```

### Веб-клиент

Отдельно ставить не нужно: агент раздаёт собранный wasm-бандл с того же origin
(`web_dir` / `TRIHELM_WEB_DIR`, в Docker — `/usr/share/trihelm/web`). Вход — пароль + TOTP или
код сопряжения; сессия хранится в `HttpOnly; Secure; SameSite=Strict` cookies, а desktop
сохраняет пиннинг сертификата. Сборка бандла:

```sh
./.github/scripts/web-build.sh --out dist/web
TRIHELM_WEB_DIR="$PWD/dist/web" trihelm-agent serve --config /etc/trihelm/trihelm.toml
```

<p align="right"><a href="#trihelm">наверх</a></p>

## Экраны

Все экраны — один и тот же Rune-интерфейс в desktop и вебе. Слева — сворачиваемая навигация
(208↔56 px), в шапке — состояние соединения с EKG и пингом, переключатель темы и панель команд
`Ctrl+K`; на узких экранах навигация уходит в шторку, а экраны перестраиваются в одну колонку.

<p align="center">
  <img src="assets/app-monitor.png" alt="Trihelm: монитор" width="49%">
  <img src="assets/app-docker.png" alt="Trihelm: Docker и Compose" width="49%">
</p>

| Экран | Что умеет |
| --- | --- |
| **Обзор** | CPU/память/диск/сеть, график загрузки, активные предупреждения и последние события аудита |
| **Серверы** | Флот: локальный хаб и подключённые узлы, статус, выдача одноразового join-токена, проверка удалённого узла через хаб, отзыв |
| **Монитор** | 1 Гц телеметрия, 24 ядра, память/swap/PSI, история 15 мин…90 д, процессы с сортировкой, фильтром, деталями и сигналами через step-up |
| **Службы** | systemd user/system, свойства юнита, журнал с фильтрами, start/stop/restart/reload/enable/disable/reset-failed |
| **Журнал** | Глобальный журнал systemd (system/user), фильтры по времени, приоритету, службе и тексту |
| **Пакеты** | Доступные обновления apt и обновление системы через trihelm-helper с подтверждением TOTP |
| **Пользователи ОС** | Локальные пользователи и группы через trihelm-helper: создание/удаление, shell, группы, блокировка пароля, step-up |
| **Терминал** | PTY-shell `admin` с `sudo` и `systemctl --user`, вкладки, TTY-режим, переподключение с докачкой вывода, SSH-профили |
| **Докер** | Контейнеры и Compose-проекты, детали без `Env`, порты/монтирования/сети, статистика, логи с фильтрами, действия с подтверждением |
| **Сеть** | Интерактивная топология хост → интерфейсы → Docker → контейнеры, порты, маршруты/DNS, соединения, firewall с confirm-to-keep |
| **Файлы** | Корни `[files] roots`, поиск, просмотр, mkdir/rename/move/copy с политикой конфликта, загрузка и скачивание чанками, корзина и восстановление, диски |
| **Ресурсы** | Сводка нагрузки, топ процессов по CPU и памяти |
| **Безопасность** | Смена пароля, перепривязка TOTP, резервные коды, устройства и отзыв, сопряжение, журнал аудита |
| **Настройки** | Сервер и сессия, удалённый доступ OpenTunnel в один клик, API-токены с project-scope, пользователи и команды, уведомления, горячие клавиши, проверка и установка подписанных обновлений, о программе |

<p align="center">
  <img src="assets/app-network.png" alt="Trihelm: топология сети" width="49%">
  <img src="assets/app-files.png" alt="Trihelm: файлы" width="49%">
</p>

<p align="center">
  <img src="assets/mobile-overview.png" alt="Trihelm на телефоне: обзор" width="19%">
  <img src="assets/mobile-monitor.png" alt="Trihelm на телефоне: монитор" width="19%">
  <img src="assets/mobile-docker.png" alt="Trihelm на телефоне: Docker" width="19%">
  <img src="assets/mobile-network.png" alt="Trihelm на телефоне: сеть" width="19%">
  <img src="assets/mobile-palette.png" alt="Trihelm на телефоне: палитра команд" width="19%">
</p>

Остальные снимки (desktop 1280×800, 1080×720 и mobile 390×844) лежат в
[docs/screenshots](../docs/screenshots/).

<p align="right"><a href="#trihelm">наверх</a></p>

## Возможности

<table>
<tr><th width="220">Область</th><th>Что внутри</th></tr>
<tr><td><b>Вход и сессии</b></td><td>Argon2id-пароль, обязательный TOTP и резервные коды, сопряжение по одноразовому коду, доверенные устройства, ротация refresh-токенов, отзыв, защита от перебора и повтора TOTP, аудит действий</td></tr>
<tr><td><b>Права</b></td><td>Агент работает от непривилегированного <code>admin</code>; системные службы и nftables — только через <code>trihelm-helper</code> с <code>SO_PEERCRED</code>, типизированным протоколом и подтверждением TOTP (step-up)</td></tr>
<tr><td><b>Клиенты</b></td><td>Rune desktop (Windows/Linux), Rune web (wasm32, WebGPU + CPU fallback), CLI <code>trihelmctl</code>; общий протокол HTTPS/1.1 + WebSocket JSON-RPC 2.0 и отдельный WS терминала</td></tr>
<tr><td><b>Палитра команд</b></td><td><code>Ctrl+K</code>: разделы, тема, сворачивание меню, обновление экрана, поиск по контейнерам, службам, файлам и портам, быстрые действия (открыть, перезапуск с подтверждением, новый терминал)</td></tr>
<tr><td><b>Движение и доступность</b></td><td>Пружины и кроссфейды Rune, Reduce Motion, фокус-кольца, семантические метки; структурный и контрастный аудит Rune проходит на всех сценах в 1280×800 и 390×844</td></tr>
<tr><td><b>Firewall</b></td><td>Собственная таблица <code>inet trihelm</code> (<code>managed-by:trihelm</code>), правила block/restrict по портам и CIDR, защищённые порты, предпросмотр ruleset, confirm-to-keep с откатом через 60 секунд</td></tr>
<tr><td><b>Данные и секреты</b></td><td><code>master.key</code> и SQLite в <code>/var/lib/trihelm</code>, SSH-профили без паролей, файловый jail с канонизацией и запретом симлинков, корзина с метаданными и атомарный overwrite</td></tr>
<tr><td><b>Развёртывание</b></td><td>systemd + Ansible + <code>install.sh</code> с откатом, Docker safe profile с capabilities, loopback HTTP listener для обратного прокси/туннеля, CI (Linux, Windows, wasm, Docker E2E и smoke)</td></tr>
</table>

> [!TIP]
> Если открыт только веб-клиент, для доверенного HTTPS используйте Caddy или nginx с ACME перед
> loopback-слушателем агента — примеры и проверка WebSocket есть в
> [docs/DEPLOYMENT.md](../docs/DEPLOYMENT.md).

<p align="right"><a href="#trihelm">наверх</a></p>

## Управление

Главные действия доступны в интерфейсе и из командной строки. Команды `trihelmctl` используют
те же права и step-up, что и UI; секреты читаются только из stdin.

<table>
<tr><th width="260">Действие</th><th width="360">В интерфейсе</th><th>Команда</th></tr>
<tr><td>Состояние сервера</td><td>Обзор или Монитор</td><td><code>trihelmctl --profile server status</code></td></tr>
<tr><td>Процессы</td><td>Монитор → таблица процессов</td><td><code>trihelmctl --profile server processes --sort cpu --limit 20</code></td></tr>
<tr><td>Службы systemd</td><td>Службы → свойства и журнал</td><td><code>trihelmctl --profile server services list --scope user</code></td></tr>
<tr><td>Терминал</td><td>Терминал → новая вкладка</td><td><code>trihelmctl --profile server ssh list</code></td></tr>
<tr><td>Docker и Compose</td><td>Докер → контейнер или проект</td><td><code>trihelmctl --profile server docker ps</code></td></tr>
<tr><td>Сеть и топология</td><td>Сеть → Топология / Порты / Интерфейсы</td><td><code>trihelmctl --profile server net topology</code></td></tr>
<tr><td>Firewall</td><td>Сеть → Защита → предпросмотр и применение</td><td><code>trihelmctl --profile server firewall status</code></td></tr>
<tr><td>Файлы и корзина</td><td>Файлы → Файлы / Диски / Корзина</td><td><code>trihelmctl --profile server files ls /home/admin</code></td></tr>
<tr><td>Диагностика</td><td>Настройки → сервер и сессия</td><td><code>trihelmctl --profile server doctor</code></td></tr>
<tr><td>Аудит</td><td>Безопасность → журнал аудита</td><td><code>trihelmctl --profile server audit</code></td></tr>
</table>

Вход из CLI (пароль и TOTP/резервный код — двумя строками через stdin):

```sh
cargo build --release --locked -p trihelmctl
printf '%s\n%s\n' "$TRIHELM_PASSWORD" "$TOTP_CODE" | target/release/trihelmctl login \
  --password-stdin --profile server --url https://192.0.2.10:9443 --pin "$TRIHELM_PIN"
target/release/trihelmctl --profile server --json services list --scope user
```

Горячие клавиши: <kbd>Ctrl</kbd>+<kbd>K</kbd> — палитра команд,
<kbd>Ctrl</kbd>+<kbd>1</kbd>…<kbd>0</kbd> — разделы, <kbd>Esc</kbd> — закрыть верхний слой.
В TTY-режиме терминала <kbd>Ctrl</kbd>+<kbd>Shift</kbd>+<kbd>Tab</kbd> возвращает строку ввода.

<p align="right"><a href="#trihelm">наверх</a></p>

## Безопасность

> [!WARNING]
> Терминал Trihelm — это настоящая оболочка `admin` с доступом к `sudo`, а Docker safe profile
> монтирует `/var/run/docker.sock`, что эквивалентно root-доступу к хосту через Docker API.
> Не публикуйте панель в интернет без HTTPS, сильного пароля и TOTP; для удалённого доступа
> используйте VPN или доверенный обратный прокси.

- Desktop-клиент доверяет ровно одному отпечатку TLS-сертификата агента (SHA-256 pinning).
  Браузер не умеет пиннинговать сертификаты, поэтому веб-клиент использует стандартную
  проверку HTTPS браузером и `HttpOnly; Secure; SameSite=Strict` cookies; cookie-запросы
  принимаются только с заголовком `X-Trihelm-Web: 1`, CORS отключён.
- Опасные действия (удаление, overwrite, сигналы процессам, системные службы, firewall,
  Compose) требуют подтверждения и свежий step-up TOTP; подтверждения по умолчанию фокусируют
  безопасную кнопку «Отмена».
- `trihelm-helper` принимает только валидированные типизированные запросы, проверяет
  `SO_PEERCRED`, не использует shell и работает под systemd-песочницей.
- Храните `master.key` и резервные копии `/var/lib/trihelm` так же бережно, как root-доступ;
  никогда не копируйте ключ в общие каталоги. Модель угроз, остаточные риски и чек-лист
  усиления — в [SECURITY.md](SECURITY.md).

<p align="right"><a href="#trihelm">наверх</a></p>

## Настройка

Основной конфиг — `/etc/trihelm/trihelm.toml` (или смонтированный файл в Docker). Все параметры
с пояснениями лежат в [deploy/trihelm.toml](../deploy/trihelm.toml) и
[deploy/docker/trihelm.toml](../deploy/docker/trihelm.toml).

<details>
<summary><b>Файловые корни и доступ</b></summary>

<br>

```toml
[files]
roots = ["/home/admin"]          # файловые операции не выходят за эти корни

bind = "0.0.0.0:9443"            # TLS-слушатель для LAN
health_bind = "127.0.0.1:8788"   # /health только на loopback
# loopback_bind = "127.0.0.1:8787" # plain HTTP только для обратного прокси/туннеля
web_dir = "/opt/trihelm/web"     # встроенный веб-клиент
```

Переменные окружения `TRIHELM_*` переопределяют пути, TLS SAN (`TRIHELM_TLS_SAN_IPS`,
`TRIHELM_TLS_SAN_DNS`) и корни файлов (`TRIHELM_FILES_ROOTS`). Корни канонизируются,
симлинки за пределы корней, `.ssh`, `.gnupg`, `/proc`, `/root` и состояние Trihelm закрыты.

</details>

<details>
<summary><b>Docker safe profile и capabilities</b></summary>

<br>

В Docker-профиле по умолчанию отключены системные службы и firewall:

```toml
[capabilities]
services = false
firewall = false
```

Агент сообщает capabilities в `GET /api/v1/info`, поэтому desktop и веб скрывают недоступные
разделы, кнопки и команды палитры вместо показа ошибок. Подключение хост-helper-а и
nftables — только явным opt-in; подробности в [deploy/docker/README.md](../deploy/docker/README.md).

</details>

<details>
<summary><b>HTTPS для браузера и обратный прокси</b></summary>

<br>

Веб-клиент открывается с того же origin, что и API. Для доверенного сертификата включите
`loopback_bind` и поставьте Caddy/nginx перед агентом; Caddy получает сертификат ACME
автоматически, nginx настраивается с `proxy_http_version 1.1` и заголовками WebSocket.
Готовые конфиги, доверие самоподписанному сертификату и чек-лист проверки:
[docs/DEPLOYMENT.md](../docs/DEPLOYMENT.md).

</details>

<details>
<summary><b>Обновления и подписанные сборки</b></summary>

<br>

Обновления выходят подписанными GitHub Releases и не требуют внешнего сервера обновлений.
Агент проверяет `latest.json` из `releases/latest/download/latest.json`, сверяет подпись Ed25519
и SHA-256, кэширует клиентский `.exe` для `/updates/` и по кнопке **«Обновить всё и перезапустить»**
в Настройках обновляет сервер через `trihelm-helper` (бэкап, проверка `/health`, откат при сбое)
и desktop-клиент. Веб-клиент умеет обновлять сервер одной кнопкой. Ручная сборка манифеста —
`.github/scripts/make-update.sh`; релизные архивы, `latest.json`, `SHA256SUMS.sig`, Windows-установщик
и dry-run workflow — в [docs/RELEASE.md](../docs/RELEASE.md).

</details>

<p align="right"><a href="#trihelm">наверх</a></p>

## Документация

- [docs/FLEET.md](../docs/FLEET.md) — мульти-серверный хаб, подключение узлов, API-токены, HTTP JSON-RPC и MCP
- [docs/NOTIFY.md](../docs/NOTIFY.md) — webhook-уведомления об алертах, подпись HMAC и проверка доставки
- [docs/AUTH.md](../docs/AUTH.md) — роли RBAC, OIDC/SSO, управление пользователями
- [docs/STACKS.md](../docs/STACKS.md) — каталог шаблонов и развёртывание compose-стеков из шаблона/compose/Git
- [docs/PACKAGES.md](../docs/PACKAGES.md) — обновления пакетов: read-only список и apt-get upgrade через helper со step-up
- [docs/FILES.md](../docs/FILES.md) — загрузка и скачивание файлов чанками (RPC, CLI, desktop UI)
- [docs/OPENTUNNEL.md](../docs/OPENTUNNEL.md) — удалённый доступ через встроенный OpenTunnel (кнопка в Настройках)
- [docs/HOST_USERS.md](../docs/HOST_USERS.md) — локальные пользователи и группы ОС через typed helper
- [docs/BACKUP.md](../docs/BACKUP.md) — резервные копии состояния Trihelm и отложенное восстановление
- [docs/PROFILES.md](../docs/PROFILES.md) — профили серверов в настольном клиенте (несколько серверов без хаба)
- [docs/POLICIES.md](../docs/POLICIES.md) — декларативные политики состояния и drift-проверки (RPC/MCP/CLI/UI)
- [docs/STORAGE.md](../docs/STORAGE.md) — операции RAID и LUKS через typed helper (step-up, CLI, UI)
- [docs/PLUGINS.md](../docs/PLUGINS.md) — внешние исполняемые плагины (JSON-RPC over stdio, RPC/MCP/CLI/UI)
- [docs/PROXY.md](../docs/PROXY.md) — встроенный TLS reverse proxy и ACME HTTP-01
- [docs/ADR-0001-fleet-control-plane.md](../docs/ADR-0001-fleet-control-plane.md) — критика модели против Cockpit/Portainer и принятое устройство
- [docs/RUNBOOK.md](../docs/RUNBOOK.md) — установка, эксплуатация, миграция с Panel, тесты и стенды
- [docs/DEPLOYMENT.md](../docs/DEPLOYMENT.md) — доверенный HTTPS, Caddy/nginx + ACME, Docker и прокси
- [docs/RELEASE.md](../docs/RELEASE.md) — релизный процесс, подписи, reproducible builds, обновления
- [docs/ARCHITECTURE.md](../docs/ARCHITECTURE.md) — компоненты, протокол и границы доверия
- [SECURITY.md](SECURITY.md) — политика безопасности, модель угроз и чек-лист усиления
- [CONTRIBUTING.md](CONTRIBUTING.md) — разработка, тесты, PR и правила мейнтейнеров
- [CHANGELOG.md](CHANGELOG.md) — изменения по версиям

<p align="right"><a href="#trihelm">наверх</a></p>

## Разработка

Корневой workspace использует Rust 1.100.1, клиент и веб — Rust 1.99.1 и закреплённую ревизию
Rune; для веба нужны `wasm32-unknown-unknown` и `wasm-bindgen-cli 0.2.130`.

```sh
# корневой workspace: агент, helper, модули, CLI
cargo +1.100.1 fmt --all --check
cargo +1.100.1 clippy --workspace --all-targets --locked -- -D warnings
cargo +1.100.1 test --workspace --locked

# Rune-клиент и снимки экранов
cd client
cargo +1.99.1 fmt --all --check
cargo +1.99.1 clippy --all-targets --locked -- -D warnings
cargo +1.99.1 test --locked
cargo +1.99.1 build --locked
./target/debug/trihelm --snap ../docs/screenshots/overview.png --scene overview --size 1280x800

# веб-клиент (wasm32)
cargo +1.99.1 clippy --lib --target wasm32-unknown-unknown --locked -- -D warnings
../.github/scripts/web-build.sh --out ../dist/web
cd ..

# Docker E2E и smoke
./.github/scripts/e2e.sh
./.github/scripts/docker-smoke.sh
```

Структура: `crates/{protocol,core,helper,agent,modules,cli,client-core,testkit}`, клиент в
`client/` (desktop + wasm/lib), развёртывание в `deploy/` (systemd, Ansible, Docker, VM-стенд),
снимки экранов в `docs/screenshots/`. Подробности — в [docs/ARCHITECTURE.md](../docs/ARCHITECTURE.md).

<p align="right"><a href="#trihelm">наверх</a></p>

## Поддержка

- Ошибки и идеи — [Issues](https://github.com/trihelm-app/trihelm/issues) по шаблонам.
- Вопросы по установке и настройке — [Discussions](https://github.com/trihelm-app/trihelm/discussions).
- Уязвимости — приватно через [GitHub Security Advisories](https://github.com/trihelm-app/trihelm/security/advisories/new), не в публичных issue.

## Лицензия

MIT — см. [LICENSE](../LICENSE). Сторонние шрифты и иконки сохраняют собственные лицензии
(Golos Text, JetBrains Mono, Iconoir Regular).
