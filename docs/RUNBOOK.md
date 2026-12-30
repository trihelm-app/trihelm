# Trihelm: runbook

## 1. Что где лежит

| Компонент | Где | Назначение |
| --- | --- | --- |
| `trihelm-agent` | `/opt/trihelm/bin/trihelm-agent`, CLI `trihelm-agent` / `trihelm` (legacy `panel-agent` / `panel` symlinks) | Служба на сервере: HTTPS API, WebSocket RPC, мониторинг, терминал |
| `trihelm-helper` | `/opt/trihelm/bin/trihelm-helper`, socket `/run/trihelm/helper.sock` | Привилегированный helper (root, systemd socket activation, `SO_PEERCRED` uid `admin`): типизированные JSON-запросы systemd-действий для system scope (start/stop/restart/reload/enable/disable/reset-failed) и nftables (`NftApply`/`NftRead` для firewall); shell не используется, запросы ограничены по размеру/времени |
| `trihelmctl` | `target/release/trihelmctl` (или установленный бинарь) | CLI-клиент: профили подключения, JSON/таблицы, те же RPC и права/step-up |
| Конфиг агента | `/etc/trihelm/trihelm.toml` | Адреса (включая `loopback_bind` — активный loopback-only plain HTTP API для OpenTunnel), `helper_socket`, `[files] roots`, TTL, параметры мониторинга/терминала; отдельных полей firewall нет (защищённые порты выводятся из конфигурации и стандартного набора), секретов нет, владелец `root:admin`, режим `0640` |
| Состояние | `/var/lib/trihelm/` | `trihelm.db` (SQLite), `master.key` (0600), `tls/` (сертификат и ключ), `ssh_profiles.json` (0600, без секретов), `firewall.json` (0600, правила/ревизия/ожидающая транзакция), `trash/` (корзина с `index.json`) |
| Логи | `/var/log/trihelm/` | `audit.jsonl` (аудит, JSONL) и stdout службы |
| systemd unit | `/etc/systemd/system/trihelm-agent.service` | `User=admin`, без `NoNewPrivileges`/`ProtectSystem`/ограничения capabilities, чтобы `sudo`, `apt` и `systemctl` работали в терминале |
| Клиент | `client/` (Rune, Rust) | Нативное приложение `trihelm.exe` (Windows/Linux); `client/src/web_core.rs` и `client/web/` — wasm32/веб-клиент |
| Веб-клиент | `/opt/trihelm/web` (`web_dir` / `TRIHELM_WEB_DIR`) | Статический Rune-бандл, который агент раздаёт с того же origin на `/` |
| E2E | `deploy/e2e/` | Два контейнера: агент и клиент-тест в разных netns |

Секреты и состояние **никогда** не пишутся в `/home/admin`. Состояние VM-стенда, ключ подписи обновлений и `init.txt` лежат в `/var/lib/trihelm-lab/` (каталог `0700`, владелец `admin`).

## 2. Установка агента на Debian 13

Требуется `admin` с sudo (пароль вводится интерактивно), Rust 1.100.1 в `~/.cargo/bin` и пакет `nftables` (`/usr/sbin/nft` или `nft` в PATH; `sudo apt-get install -y nftables`).

```bash
# из репозитория на сервере
sudo deploy/scripts/install.sh
```

Скрипт проверяет наличие пользователя и группы `admin`, наличие `nft` (иначе выводит подсказку про пакет `nftables` и завершается), собирает release-бинари `trihelm-agent`, `trihelm-helper` и `trihelmctl` (`cargo build --release --locked -p trihelm-agent -p trihelm-helper -p trihelmctl`, или берёт `TRIHELM_BINARY=...` / `TRIHELM_HELPER_BINARY=...` / `TRIHELM_CTL_BINARY=...`; `TRIHELM_SKIP_BUILD=1` требует готовые), атомарно ставит все три в `/opt/trihelm/bin` с резервными копиями `.bak`, создаёт symlink-и `trihelm`, `trihelm-agent`, `trihelm-helper`, `trihelmctl` (плюс legacy `panel`, `panel-agent`, `panel-helper`), создаёт `/etc/trihelm/trihelm.toml` только если его нет (существующий конфиг сохраняет и приводит права к `root:admin 0640`; в образце есть `helper_socket = "/run/trihelm/helper.sock"`, `web_dir = "/opt/trihelm/web"` и `[files] roots = ["/home/admin"]`), при наличии `dist/web` (или `TRIHELM_WEB_BUNDLE=/path/to/web`) ставит веб-бандл в `/opt/trihelm/web`, создаёт каталоги состояния/логов/обновлений (`/var/lib/trihelm/updates`), ставит и включает unit-ы `trihelm-agent.service`, `trihelm-helper.service`, `trihelm-helper.socket`, включает linger для `admin` (чтобы `systemctl --user` работал в терминале и модуле «Службы» без активного входа), запускает `trihelm-agent.service` и ждёт `systemctl is-active` и ответа `/health` на `127.0.0.1:8788` (`curl -fsS`, иначе TCP-проверка через `bash`). Для helper скрипт делает `daemon-reload`, `systemctl enable --now trihelm-helper.socket`, проверяет активность socket unit и наличие `/run/trihelm/helper.sock`; если `trihelm-helper.service` уже был активен, перезапускает его с новым бинарём. При ошибке запуска или health-check скрипт восстанавливает `trihelm-agent.bak`/`trihelm-helper.bak`/`trihelmctl.bak`, перезапускает службы и завершается с ненулевым кодом. Юнит `trihelm-agent` не использует `StateDirectory`/`LogsDirectory`: каталоги создают `install.sh`/Ansible, поэтому перенос в корзину между `/home/admin` и `/var/lib/trihelm` не ломается из-за bind-mount и безопасен между файловыми системами.

Корни файлового менеджера задаются в `[files] roots = ["/home/admin", ...]` или переменной `TRIHELM_FILES_ROOTS=/home/admin:/srv/share` (разделитель `:`; пустой список означает `$HOME` пользователя агента). Путь канонизируется, симлинк-побеги и `/var/lib/trihelm`, `/etc/trihelm`, `/proc`, `/sys/kernel`, `/root`, `~/.ssh`, `~/.gnupg`, `~/.config/trihelm` (и legacy `~/.config/panel`) запрещены. `fs.list` с пустым `path` открывает первый корень, ответ содержит поле `roots`, а хлебные крошки UI ограничены настроенными корнями. `fs.delete`, `fs.trash.delete`, `fs.trash.empty` и `fs.move`/`fs.copy` с `on_conflict=overwrite` требуют step-up TOTP; overwrite-перенос и копирование транзакционны (временное имя и commit), корзина атомарно хранит индекс и безопасно переносит элементы между файловыми системами.

`trihelm-helper` принимает system-scope systemd-действия и `NftApply`/`NftRead` для firewall через Unix-сокет `/run/trihelm/helper.sock` (0660 `root:admin`, проверка uid `admin` через `SO_PEERCRED`, без shell, таймауты и лимиты размера). Отдельных настроек firewall в `trihelm.toml` нет: защищённые порты это 22, 8787, 8788, 9443 плюс фактические `bind`, `health_bind` и `loopback_bind` агента; окно confirm-to-keep 60 секунд; правила, ревизия и ожидающая транзакция пишутся атомарно в `/var/lib/trihelm/firewall.json` (0600). Профили SSH хранятся в `/var/lib/trihelm/ssh_profiles.json` (0600) и не содержат паролей или ключей.

Идемпотентный вариант через Ansible (нужны Ansible на контроллере, Python на целевом хосте, `admin` с sudo и собранные `target/release/trihelm-agent`, `target/release/trihelm-helper` и `target/release/trihelmctl` на контроллере):

```bash
cargo build --release --locked -p trihelm-agent -p trihelm-helper -p trihelmctl
cd deploy/ansible
cp inventory.example inventory   # поправить адрес/пользователя
ansible-playbook -i inventory playbook.yml --ask-become-pass
```

Роль не перезаписывает существующий `/etc/trihelm/trihelm.toml`, но приводит его права к `root:admin 0640`, использует `trihelm_updates_dir` для каталога обновлений, сохраняет linger и перезапускает службу через handlers до финального `enable`/`start`. Она ставит `nftables`, все три бинаря (`trihelm_binary_src`, `trihelm_helper_binary_src` и `trihelm_ctl_binary_src`, по умолчанию `target/release/...`), при заданном `trihelm_web_bundle_src` копирует веб-бандл в `trihelm_web_dir` (`/opt/trihelm/web`), systemd-юниты `trihelm-agent.service`, `trihelm-helper.service` и `trihelm-helper.socket`, делает `daemon-reload`, включает и запускает socket, перезапускает helper при изменении бинаря/юнита и рендерит в конфиг `helper_socket` (`trihelm_helper_socket`, по умолчанию `/run/trihelm/helper.sock`), `web_dir` (`trihelm_web_dir`) и `[files] roots` (`trihelm_files_roots`, по умолчанию `["/home/admin"]`).

Проверка:

```bash
systemctl status trihelm-agent trihelm-helper.socket
systemctl is-active trihelm-helper.socket
ls -l /run/trihelm/helper.sock   # 0660 root:admin
curl -fsS http://127.0.0.1:8788/health
journalctl -u trihelm-agent -n 50 --no-pager
```

### 2.1 Docker safe profile

Production image and compose live in `deploy/docker/` (see `deploy/docker/README.md`). The container runs `trihelm-agent`, `trihelmctl` and the Docker CLI as an unprivileged `admin` user with a persistent `/var/lib/trihelm` volume, mounted file roots, and `/var/run/docker.sock`; `TRIHELM_UID`/`TRIHELM_GID`/`DOCKER_GID` in `.env` must match the host user and socket group. The image also contains the Rune web client (`TRIHELM_WEB_DIR=/usr/share/trihelm/web`), so after `docker compose up -d` open `https://<host>:9443/` in a browser. Initialize once with `docker compose run --rm trihelm init`, get the desktop pin with `docker compose run --rm trihelm fingerprint`.

Docker profile defaults to `[capabilities] services = false, firewall = false` in `deploy/docker/trihelm.toml`; the agent advertises this in `/api/v1/info` and both Rune clients hide unavailable sections/palette commands/firewall tab. Monitor/network/files/terminal reflect the container view; host helper/systemd integration is not implicit. `./.github/scripts/docker-smoke.sh` builds the image, runs init/serve, checks `/health`, TLS `/api/v1/info` flags, Docker socket access, fingerprint and the embedded web bundle (`/` and `/app_bg.wasm`). Compose validation: `docker compose -f deploy/docker/docker-compose.yml config`.

### 2.2 Переход с Panel на Trihelm

Полный технический переезд выполнен с совместимыми алиасами:

- `deploy/scripts/install.sh` при наличии старых `/etc/panel/panel.toml`, `/var/lib/panel`, `/var/log/panel`, `/opt/panel/web` или systemd-юнитов `panel-*` останавливает старые службы, переносит конфиг в `/etc/trihelm/trihelm.toml` (заменяя стандартные пути и добавляя `web_dir`), переносит состояние/логи/веб-бандл в новые каталоги, переименовывает `panel.db` → `trihelm.db`, удаляет старые unit-файлы и ставит новые; старые команды `panel-agent`, `panel`, `panel-helper` остаются symlink-алиасами на новые бинари.
- Агент читает `TRIHELM_*` и при отсутствии новых переменных — устаревшие `PANEL_*`; без `--config` сначала берётся `/etc/trihelm/trihelm.toml`, затем legacy `/etc/panel/panel.toml`; при старте в старом каталоге данных `panel.db` автоматически переименовывается в `trihelm.db`.
- Веб-клиент использует `X-Trihelm-Web`, cookies `trihelm_access`/`trihelm_refresh` и WebSocket-субпротокол `trihelm.rpc.v1`; сервер в переходный период принимает и старые `X-Panel-Web` / `panel_access` / `panel_refresh` / `panel.rpc.v1`, а logout очищает и новые, и старые cookies. Локальный конфиг веб-клиента читает старый ключ `panel.config.v1` как fallback.
- Desktop и CLI переносят старые каталоги конфигурации (`~/.config/panel` → `~/.config/trihelm`, `~/.config/panelctl` → `~/.config/trihelmctl`, `%APPDATA%\Panel` → `%APPDATA%\Trihelm`) при первом запуске; Windows Credential Manager переносит запись из службы `Panel` в `Trihelm`.
- Docker Compose переименовал проект/сервис/контейнер/volume (`trihelm`, `trihelm-data`) и понимает старые `PANEL_*` в `.env` как fallback. Готовый Docker-volume `panel-data` не переименовывается автоматически: остановите старый compose, скопируйте данные в новый volume (или временно подключите старый volume к `/var/lib/trihelm`) и запустите `docker compose -f deploy/docker/docker-compose.yml up -d`.
- Firewall теперь использует таблицу `inet trihelm`, комментарий `managed-by:trihelm` и префиксы правил `trihelm:*` / `trihelm:protected`. Старая таблица `inet panel` на хосте автоматически не удаляется: после проверки правил в Trihelm удалите её вручную (`sudo nft delete table inet panel`) либо оставьте, если она больше не нужна.
- Каталог репозитория и URL GitHub не переименовываются этим скриптом; при переименовании репозитория обновите ссылки и `Documentation=` в unit-файлах.

## 3. Первичная настройка

Выполняется локально на сервере (пароль и TOTP-секрет не передаются по сети):

```bash
trihelm-agent init
# ввести пароль (>= 12 символов), получить otpauth:// URI, QR и 10 резервных кодов
trihelm-agent fingerprint   # SHA-256 отпечаток TLS-сертификата для клиента
trihelm-agent pair          # одноразовый код сопряжения (TTL 5 минут), если нужен
```

- `trihelm-agent passwd`: сброс пароля офлайн (отзывает все устройства и сессии).
- `trihelm-agent totp`: текущий TOTP-код (локальная аварийная справка).
- `trihelm-agent unblock`: снять блокировку после серии неудачных попыток.
- `trihelm-agent status`: конфигурация, инициализация (`initialized` в JSON), отпечаток.
- В скриптах и лаборатории пароль передаётся в `trihelm-agent init` только через stdin (`printf '%s\n' "$TRIHELM_PASSWORD" | env -u TRIHELM_PASSWORD trihelm-agent init`), никогда не через argv.

Первый запуск агента сам создаёт самоподписанный сертификат в `/var/lib/trihelm/tls/` (SAN: localhost, hostname, 127.0.0.1, LAN-IP, `tls.san_ips`). Клиент доверяет ровно одному отпечатку SHA-256 (пиннинг).

## 4. Вход с клиента

1. Сборка клиента (Linux, для проверки): `cd client && cargo build` → `client/target/debug/trihelm`.
   Windows: `cd client && cargo build --release` (MSVC, Rust 1.99.1) → `trihelm.exe`; либо CI-артефакт `trihelm-windows-x64.zip`. Статическая CRT включена в `client/.cargo/config.toml`, поэтому Visual C++ Redistributable на Windows не требуется.
   Кросс-сборка с Linux (проверено): `rustup +1.99.1 target add x86_64-pc-windows-msvc`, `cargo install cargo-xwin --locked`, затем `PATH=/usr/lib/llvm-19/bin:$PATH cargo +1.99.1 xwin build --release --locked --target x86_64-pc-windows-msvc` → `client/target/x86_64-pc-windows-msvc/release/trihelm.exe` (нужны clang/lld-link/llvm-ar).
2. Запустить `trihelm.exe`. На экране подключения ввести адрес `192.0.2.10:9443` и отпечаток из `trihelm-agent fingerprint`.
3. Ввести пароль, затем 6-значный TOTP-код (или переключиться на резервный код).
4. После входа токен устройства сохраняется: на Windows в Windows Credential Manager, на Linux в `~/.config/trihelm/tokens.json` (0600; legacy `~/.config/panel` переносится автоматически); при следующем запуске сессия восстанавливается автоматически.

### 4.1 Веб-клиент

Соберите бандл и раздайте его агентом (или используйте Docker-образ, где он уже встроен):

```bash
./.github/scripts/web-build.sh --out dist/web
# web_dir = "/opt/trihelm/web" (или TRIHELM_WEB_DIR=/путь/к/dist/web) в trihelm.toml
# открыть https://192.0.2.10:9443/ в браузере
```

В релизном архиве `trihelm-server-linux-x64.tar.gz` веб-бандл уже лежит в `web/`: скопируйте его в `/opt/trihelm/web` (или укажите свой путь в `web_dir`). `deploy/scripts/install.sh` делает это автоматически, если рядом есть `dist/web`.

Адрес и отпечаток в браузере не вводятся: страница загружается с того же origin, TLS проверяет браузер (самоподписанному сертификату нужно один раз доверять либо поставить доверенный сертификат/обратный прокси с ACME). Вход — пароль + TOTP; для сопряжения по коду нажмите «Код сопряжения» на экране входа. Сессия живёт в HttpOnly/Secure/SameSite=Strict cookies и восстанавливается после перезагрузки; выход очищает cookies и отзывает устройство. Если `/` отвечает 404, проверьте `web_dir`/`TRIHELM_WEB_DIR` и что `dist/web/index.html` и `app_bg.wasm` существуют.

Оболочка «Signal deck» (нейтральная монохромная тема, непрерывные скругления и бесшовные вырезы, белые панели, сегментированные переключатели с кроссфейдом активного слота, линейные иконки Iconoir Regular): левая навигация 208 px (сворачивается в 56 px; шапка с Trihelm и хостом, кнопка «Команды Ctrl+K», группы: Обзор, Система — Монитор/Службы/Терминал/Ресурсы, Инфраструктура — Докер/Сеть/Файлы, Доступ — Безопасность; в подвале — соединение с EKG и пингом, тема, Настройки, Выйти и Свернуть). Верхней строки нет; глобальные элементы не дублируются в Настройках. Подвал компактный, на 1080×720 все разделы и утилиты видны без прокрутки; при сворачивании подписи исчезают сразу, при раскрытии появляются после 0.18 с, ширина едет по критически затухающей пружине 0.24 с, иконки остаются на общей оси, шеврон поворачивается; состояние сохраняется в конфиге. Движение: кроссфейд активного сегмента, fade + подъём 5 px при смене экрана, заливка и draw-анимация графиков 650 мс, сплошные модалки/палитра с scale 0.965–0.97 и scrim на всё окно (экранные модалки Файлов/Терминала монтируются в корне), закрытие одним кадром без призрака, inline-свопы вкладок/панелей +4 px, мягкий своп шагов входа и TTY-футера, тост +10 px, пружинный бегунок переключателя. Здоровые состояния не показываются зелёными точками; предупреждения и ошибки остаются цветными и подписаны текстом. При системном Reduce Motion пространственные эффекты отключаются или сводятся к коротким фейдам, нажатие не масштабируется.

- **Обзор**: статус сервера, KPI с графиками, активные предупреждения, последние действия, быстрые действия.
- **Монитор**: 1 Гц телеметрия, 24 ядра, память/PSI, сеть, диски, процессы (сортировка, фильтр, пауза), сигналы `SIGTERM`/`SIGKILL` (SIGKILL требует step-up TOTP), история 15м/1ч/24ч/7д/30д/90д.
- **Терминал**: полноценный shell `admin` (bash -l) с `sudo` и `systemctl --user`; вкладки, переподключение 60 с, кольцевой буфер 256 КиБ. Переключатель «TTY-режим» отправляет сырые байты клавиш в PTY (стрелки, Tab, Esc, Home/End, PgUp/PgDn, Ctrl+C и другие); в TTY-режиме строка ввода скрыта, а нижняя полоса с кнопкой «Выйти из TTY» и `Ctrl+Shift+Tab` возвращает фокус к строке ввода. Кнопка «Профили SSH» открывает список сохранённых профилей: подключение (создаёт сессию `ssh -tt`), добавление (имя, хост, порт, пользователь, необязательный путь к ключу на сервере) и удаление. Профили хранятся в `/var/lib/trihelm/ssh_profiles.json` (0600), паролей и ключей не содержат; аутентификация идёт интерактивно в PTY, приглашение пароля маскируется. Аргументы SSH передаются списком без shell-интерполяции; ключ должен быть абсолютным путём к существующему обычному файлу, принадлежащему `admin`. Проверка: `sudo -v`, `systemctl --user status demo-web`, `demo-web upgrade && systemctl --user restart demo-web`.
- **Безопасность**: смена пароля (отзывает другие устройства), перепривязка TOTP, резервные коды, сопряжение, отзыв устройств, журнал аудита.
- **Докер**: Compose-проекты, контейнеры с поиском, детали с вкладками Обзор/Порты/Монтирования/Сети/Логи/Статистика (`docker.container.get`, без `Env`), статистика (`docker.container.stats`), логи с `tail`/`since`/`timestamps` и фильтром, start/stop/restart с подтверждением, действия `docker.compose.list`/`docker.compose.action` (up/down/restart/stop/start/pull/build; подтверждение и step-up TOTP, вывод ограничен). Без Docker CLI/демона список возвращает `available=false` и понятную ошибку, остальные методы дают штатную ошибку без падения. Нужен доступ `admin` к `/var/run/docker.sock` (группа `docker`).
- **Службы**: список и журналы user/system (`services.list`, `services.logs` с `lines`/`since`/`priority`), детали (`services.show`: load/active/sub, fragment path, unit file state, MainPID, exec, память, задачи, результат). Действия `services.action`: `start|stop|restart|reload|enable|disable|reset-failed`; user scope через `systemctl --user` (linger + bus env), system scope только через `trihelm-helper` после свежего step-up TOTP и с аудитом; недоступный helper даёт понятную ошибку `trihelm-helper недоступен: ...`. В UI панель деталей, фильтры журнала, подтверждения и step-up для system scope.
- **Сеть**: вкладки Топология, Интерфейсы, Порты, Соединения, Защита. Интерфейсы, маршруты и DNS (`net.routes.list`), топология хост+интерфейсы+Docker (`net.topology.get`), единый инвентарь портов хост+Docker (`net.ports.inventory`), прослушиваемые порты и активные соединения. В таблице портов колонка Firewall заполняется по текущим правилам из `firewall.status` (block/restrict/нет правил), а вкладка «Защита» показывает статус/ревизию/pending/last_error, черновик правил, форму добавления, предпросмотр ruleset с предупреждениями, применение с подтверждением и step-up, баннер ожидающей транзакции с кнопками «Подтвердить» (step-up) и «Отменить».
- **Файлы**: вкладки Файлы, Диски, Корзина. Корни `[files] roots`/`TRIHELM_FILES_ROOTS` (по умолчанию `/home/admin`), пустой путь `fs.list` открывает первый корень, ответ содержит `roots`, хлебные крошки UI ограничены корнями; список/чтение/поиск по имени (`fs.search`, лимит 200), `fs.mkdir`/`fs.rename`/`fs.move`/`fs.copy` с политиками конфликта `fail`/`overwrite`/`keep_both`, удаление в корзину `/var/lib/trihelm/trash` с метаданными, `fs.trash.list`/`restore`/`delete`/`empty`; диски и монтирования read-only (`storage.disks.list`). `fs.delete`, `fs.trash.delete`, `fs.trash.empty` и overwrite-варианты `fs.move`/`fs.copy` требуют свежий step-up TOTP; overwrite транзакционен, корзина безопасно работает при переносе между файловыми системами. В UI диалоги операций с политикой конфликта, поиск, скрытые файлы, подтверждения удаления/очистки и step-up, просмотр устройств и занятости. Специальные файлы и закрытые пути отклоняются.
- **Ресурсы**: сводка нагрузки, дисков и топ процессов.
- **Firewall (UI/API/CLI)**: типизированные правила `block`/`restrict` для `tcp`/`udp` с CIDR-источниками, `firewall.status`/`preview`/`apply`/`confirm`/`cancel`. Ruleset для `table inet trihelm` содержит `pre_guard` (prerouting priority -250, сначала `iifname "lo" accept` и `ct state established,related accept`, затем drops), `input` (priority 0), `policy accept`, NDP/protected accepts и явные drops; никогда не делает `flush ruleset` и не трогает чужие таблицы. `trihelm-helper` дополнительно проверяет владение ruleset (`# managed-by:trihelm`, `comment "managed-by:trihelm"`, ожидаемые цепочки/хуки/защищённые строки и грамматику drop-правил) до запуска `nft -c -f -`/`nft -f -`. Защищённые порты 22, 9443, 8787, 8788 и настроенные bind/health/loopback порты нельзя блокировать или ограничивать. `apply`/`confirm` требуют step-up TOTP; `apply` сначала сохраняет durable pending на диск, затем применяет ruleset, после чего транзакция ждёт `confirm` до 60 секунд, иначе watchdog откатывает предыдущий ruleset; `cancel` откатывает сразу и step-up не требует. Состояние в `/var/lib/trihelm/firewall.json` (0600); при недоступном helper `apply` возвращает понятную ошибку и не сохраняет pending-транзакцию.
- **CLI `trihelmctl`**: `login` (пароль и TOTP/резервный код только из stdin, обязательный `--password-stdin`), `logout`, `info`, `doctor`, `status`, `monitor [--watch]`, `processes`, `services list|show|logs|start|stop|restart|enable|disable|reset-failed`, `docker ps|get|stats|logs|start|stop|restart|compose list|up|down|restart|pull`, `files ls|read|search|mkdir|rename|move|copy|rm|trash list|restore|delete|empty`, `net interfaces|routes|ports|inventory|connections|topology`, `ssh list|add|rm`, `firewall status|preview|apply|confirm|cancel`, `disks`, `audit`; глобальные флаги `--profile`, `--json`, `--timeout`, `--no-color`, `--yes`, `--step-up-stdin`. `trihelmctl ssh add --name ... --host ... --port ... --user ... [--key-path ...]` создаёт профиль, `ssh list` печатает таблицу или JSON, `ssh rm <id>` удаляет профиль. `trihelmctl firewall preview [--rules FILE|-]` без файла берёт текущие правила из статуса; `apply --rules FILE|-` принимает JSON-массив или `{"rules": [...]}`, печатает `tx_id` и срок подтверждения, затем нужен `confirm <tx_id>` в течение 60 секунд (иначе откат) или `cancel <tx_id>`. Мутирующие вызовы при ответе 1003 сами запрашивают код TOTP (в TTY или из stdin с `--step-up-stdin`), выполняют step-up и один раз повторяют RPC; для `--yes` опасные подтверждения пропускаются только явно, иначе в неинтерактивном режиме ошибка. Действуют минимальные таймауты для compose (180 с) и helper-операций (65 с); ошибки RPC содержат числовой код. Конфиг профилей: `$TRIHELMCTL_CONFIG_DIR`/`~/.config/trihelmctl/config.json`; на Unix токены каждого профиля лежат отдельно в `tokens-<profile>.json` (0600), legacy `tokens.json` читается один раз и мигрирует; на Windows — Credential Manager.
- **Настройки**: сведения о сервере и сессии (адрес, отпечаток, пользователь, устройство, версия агента, протокол), горячие клавиши, проверка и установка подписанных обновлений, о программе. Тема, соединение с пингом, палитра команд и выход находятся в боковой панели.

## 5. Сопряжение нового устройства

```bash
trihelm-agent pair
# или в клиенте: Безопасность → «Создать код сопряжения» (требует step-up TOTP)
```

На новом устройстве введите адрес, отпечаток и код. Код одноразовый, живёт 5 минут. В веб-клиенте адрес и отпечаток не нужны: на экране входа нажмите «Код сопряжения» и введите код. Альтернатива: обычный вход по паролю + TOTP.

## 6. Обновление клиента и сервера

Источник обновлений — подписанные GitHub Releases публичного репозитория (по умолчанию
`trihelm-app/trihelm`, переопределяется `[updates] github_repo` в `trihelm.toml` или
`TRIHELM_UPDATES_REPO`). Внешний сервер обновлений не используется, токен GitHub не нужен.

Агент по `updates.check` скачивает `latest.json` из `releases/latest/download/latest.json`,
проверяет подпись Ed25519 закреплённым публичным ключом `UPDATE_PUBLIC_KEY`, скачивает
`trihelm-<version>.exe`, сверяет SHA-256 и размер и кладёт проверенные файлы в `updates.dir`
(по умолчанию `/var/lib/trihelm/updates`). Агент раздаёт их по HTTPS: `/updates/latest.json`
и `/updates/<файл>`. Desktop-клиент проверяет обновления автоматически при входе и по кнопке
«Проверить обновления»; кнопка «Обновить всё и перезапустить» (или «Обновить сервер», если
клиент уже актуален) требует подтверждения TOTP и выполняет:

1. `updates.apply` загружает `SHA256SUMS`, `SHA256SUMS.sig` и
   `trihelm-server-linux-x64.tar.gz` того же тега `v<version>` и проверяет подпись и SHA-256.
2. `trihelm-helper` повторно проверяет подпись и SHA-256, безопасно распаковывает архив
   (без симлинков и обхода путей) и атомарно заменяет `/opt/trihelm/bin/{trihelm-agent,trihelm-helper,trihelmctl}`
   и `/opt/trihelm/web`, сохраняя копии в `/opt/trihelm/.update-backup`.
3. Отдельный watcher перезапускает `trihelm-agent` и проверяет `http://127.0.0.1:8788/health`
   (адрес берётся из `health_bind`); при ошибке или незапуске helper бинарники и веб-бандл
   откатываются, службы перезапускаются со старой версией, ошибка пишется в
   `/opt/trihelm/update-error.log`. После успеха перезапускается `trihelm-helper` и клиент
   (если он тоже обновлялся) заменяет свой `trihelm.exe` и перезапускается.

`trihelm-helper.service` получает `ReadWritePaths=-/opt/trihelm` и
`CapabilityBoundingSet=CAP_NET_ADMIN CAP_DAC_READ_SEARCH`, чтобы читать архив в каталоге
агента и писать только в `/opt/trihelm`; остальная ФС остаётся read-only. Docker safe profile
обновляется заменой образа, а не helper-ом.

RPC/MCP методы: `updates.status` и `updates.check` (`updates.read`), `updates.apply`
(`updates.control`, owner/admin/service, TOTP step-up). Методы доступны из CLI через
`trihelmctl rpc updates.status` / `rpc updates.check` / `rpc updates.apply` (последний
требует подтверждения TOTP). В веб-клиенте кнопка «Обновить сервер» делает то же самое без
перезапуска вкладки — после рестарта агента страница переподключается.

Ручная сборка манифеста (лаборатория/офлайн): `.github/scripts/make-update.sh <trihelm.exe> <version> [updates-dir] [notes]`.
Приватный ключ подписи **не** коммитить; храните его вне репозитория, например
`~/.config/trihelm/update-signing.key` (0600); в CI он задаётся секретом
`TRIHELM_RELEASE_SIGNING_KEY` (публичная половина должна совпадать с закреплённым ключом).
Секрет передаётся `update_tool` только через stdin, не через argv и не через окружение
`cargo`.

```bash
# новый ключ (публичный hex зашить в crates/protocol/src/update.rs)
cargo run --locked -q -p trihelm-client-core --example update_tool -- keygen

# проверить подпись манифеста и SHA256SUMS
cargo run --locked -q -p trihelm-client-core --example update_tool -- verify /var/lib/trihelm/updates/latest.json <public_hex>

# собрать и подписать манифест для нового trihelm.exe в каталог обновлений агента
./.github/scripts/make-update.sh trihelm.exe 0.2.0
./.github/scripts/make-update.sh trihelm.exe 0.2.0 /var/lib/trihelm/updates "Что нового"
# ключ по умолчанию: ~/.config/trihelm/update-signing.key; можно задать
# TRIHELM_UPDATE_SIGNING_KEY_FILE=/path/to/key или TRIHELM_UPDATE_SIGNING_KEY=<hex> в окружении
```

`make-update.sh` проверяет версию по SemVer, генерирует JSON через Python `json.dumps`,
собирает пакет и манифест во временном каталоге, подписывает, проверяет подпись и только
затем атомарно заменяет файлы; каталог блокируется через `flock`. Формат `latest.json`:

```json
{
  "version": "0.2.0",
  "url": "/updates/trihelm-0.2.0.exe",
  "sha256": "<hex>",
  "size": 12345678,
  "notes": "Что нового",
  "signature": "<hex ed25519 подписи canonical_manifest_bytes>"
}
```

Релизный процесс, секреты, ассеты и проверка подписей описаны в [RELEASE.md](RELEASE.md).

## 7. Тесты и проверка

```bash
# формат, линтер и тесты Rust из корня (агент, helper, модули, CLI, клиент-ядро)
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked

# клиент: юнит-тесты и headless-снимки экранов (Rune)
cd client
cargo test
# веб-клиент: wasm clippy и сборка бандла (нужны wasm32 target и wasm-bindgen-cli 0.2.130)
cargo +1.99.1 clippy --lib --target wasm32-unknown-unknown --locked -- -D warnings
../.github/scripts/web-build.sh --out ../dist/web
for sc in onboarding login overview overview-dark monitor terminal terminal-profiles terminal-tty security settings docker network network-interfaces network-ports network-firewall files files-disks files-trash files-search services resources confirm stepup palette collapsed; do
  ./target/debug/trihelm --snap ../docs/screenshots/$sc.png --scene $sc --size 1280x800
  ./target/debug/trihelm --snap ../docs/screenshots/${sc}-1080x720.png --scene $sc --size 1080x720
done

# E2E в двух изолированных контейнерах (агент и клиент в разных netns, TLS с пиннингом)
./.github/scripts/e2e.sh
```

`./.github/scripts/e2e.sh` собирает release-бинари внутри Docker-образов, поднимает `agent` и `client-test` в отдельной сети/контейнерах, печатает `E2E_OK` и удаляет контейнеры/тома (`down -v`); хост, systemd, Docker daemon и `trihelm-helper` не нужны. Сценарий не опирается на пустую общую корзину или отсутствие чужих SSH-профилей: используются уникальные префиксы, удаляются только собственные пути и `trash_id`, а проверка корзины ограничена своим префиксом; overwrite/delete/trash-cleanup требуют step-up, поэтому сессия поднимается один раз свежим TOTP. Сценарий `crates/testkit/src/main.rs`: info по пиннингу → отклонение неверного пина → вход пароль+TOTP → monitor.tick/снимок/процессы/история → PTY-терминал (`echo E2E_HELLO_42`, создание тестовых файлов под `$HOME` агента) → RPC фазы 1: `fs.mkdir`/`rename`/`copy`/`move` с `fail`/`keep_both` и step-up-гейты для `delete`/`overwrite`, `fs.search`, `storage.disks.list`, `docker.containers.list`/`get`/`stats`/`compose.list` с проверкой `available`/ошибок, валидация id/compose и ошибки, `net.topology.get`/`routes.list`/`ports.inventory`, `services.list`/`show` с недоступным systemd, валидация `services.action`/`services.logs`, step-up-гейты для `services.action` (system), `docker.compose.action` и `firewall.apply`/`confirm`, понятная ошибка `trihelm-helper недоступен` после step-up → проверки фазы 2 без helper/nft: `terminal.profiles.list`/`create` (валидация и создание с уникальным именем) / `delete`, отказ `terminal.sessions.create` с несуществующим/некорректным `ssh_profile`, `firewall.status`/`preview` (структура ruleset, защищённые порты, невалидные правила), после step-up overwrite/trash-операции только со своими id, валидация protected/invalid правил до helper и ошибка `trihelm-helper недоступен` без изменения состояния firewall → pairing → ротация refresh и отзыв при повторе → отзыв устройства → проверка подписанного обновления через агент → аудит → logout с закрытием WebSocket. Клиентские интеграционные тесты `crates/client-core/tests/e2e.rs` используют временный `data_dir` и отдельный временный файловый корень под OS temp (`tempfile`), проверяют `roots`/пустой путь, шаг step-up, overwrite/trash и фазу 2 без выхода за пределы temp-каталога. Юнит/интеграционные тесты Rust (`cargo test --workspace --locked`) покрывают helper-протокол и валидацию ownership ruleset, файловый jail/конфликты/лимиты/cross-FS корзину, рендерер/конечный автомат firewall с fake helper, валидацию и атомарное хранилище SSH-профилей, парсеры Docker/сети/служб, `trihelmctl ssh/firewall` и клиентские экраны/снимки.

В изолированном Docker также можно прогнать Rust-тесты в контейнере с Rust-тулчейном (нужны те же крейты и `build-essential`/`pkg-config`); штатная команда `./.github/scripts/e2e.sh` уже собирает release-версии агента и E2E-клиента в Docker и запускает их там.

## 8. Безопасность и эксплуатация

Веб-клиент: токены не доступны JavaScript и лежат только в HttpOnly/Secure/SameSite=Strict cookies (`trihelm_access` с `Path=/api/v1`, `trihelm_refresh` с `Path=/api/v1/auth`); cookie-аутентификация принимается только с заголовком `X-Trihelm-Web: 1`, CORS не настроен. Агент раздаёт статический бандл только из `web_dir` (обход каталога, скрытые файлы и абсолютные пути отклоняются), HTML отдаётся с `no-cache`, хэшированные `app*`/`snippets/*` — с `immutable`, для всех ассетов выставляются `nosniff`, `X-Frame-Options: DENY` и `frame-ancestors 'none'`. Для доступа извне используйте HTTPS; обычный HTTP допустим только на localhost.

- Наружу по умолчанию ничего не публикуется (только LAN). Удалённый доступ включается кнопкой **Настройки → Удалённый доступ (OpenTunnel)** (owner/admin + TOTP step-up): агент встраивает клиент `anomalyco/opentunnel`, сам открывает исходящий туннель без входящих портов и направляет его на loopback-слушатель (настроенный `loopback_bind` или динамический `127.0.0.1:8787`/ephemeral). Публичный URL `https://<random>.<id>.opentunnel.xyz` — не аутентификация: вход по паролю/TOTP, RBAC, scopes и аудит обязательны; loopback-слушатель не доверяет `Host`/IP. Детали и ограничения (HTTP/1.1 + WS, без HTTP/2/gRPC/UDP) — в `docs/OPENTUNNEL.md`.
- TOTP-секрет шифруется XChaCha20-Poly1305 ключом `master.key`; токены в БД только как HMAC-SHA-256 с pepper; TOTP-шаг защищён от повтора; refresh-токены ротируются, повтор старого отзывает устройство.
- Блокировка входа: 5 неудач → 30 с, далее 1/5/15/60 мин; глобальный лимит запросов; `trihelm-agent unblock` снимает блокировку.
- Аудит: таблица `audit_events` (append-only, триггеры запрещают UPDATE/DELETE) и `/var/log/trihelm/audit.jsonl`; секреты в аудит не пишутся.
- Резервная копия: `/var/lib/trihelm/trihelm.db`, `/var/lib/trihelm/master.key`, `/var/lib/trihelm/tls/`, `/var/lib/trihelm/ssh_profiles.json` (если есть), `/var/lib/trihelm/firewall.json` (если есть), `/etc/trihelm/trihelm.toml`, при необходимости корзина `/var/lib/trihelm/trash/`.
- Firewall backbone: собственная таблица `table inet trihelm` с комментарием `managed-by:trihelm`, цепочки `pre_guard` (prerouting priority -250, защита от обхода Docker DNAT) и `input` (priority 0, `policy accept`); в начале `pre_guard` идут исключения loopback (`iifname "lo" accept`) и established/related (`ct state established,related accept`), затем NDP/protected accepts и явные drops для IPv4/IPv6. Никогда не выполняется `flush ruleset` и не изменяются чужие таблицы; `trihelm-helper` перед `nft` проверяет ownership/структуру ruleset и грамматику drop-правил. Защищённые порты (22, 9443, 8787, 8788 и bind/health/loopback агента) нельзя блокировать/ограничивать, это проверяется до вызова helper. `firewall.preview` работает без helper; `firewall.apply`/`confirm` требуют свежий step-up TOTP и идут через `trihelm-helper` (`NftApply` -> `nft -c -f -`, затем `nft -f -`). Durable pending-транзакция сохраняется в `/var/lib/trihelm/firewall.json` (0600) до применения live ruleset; watchdog каждые 50 мс проверяет срок (60 секунд) и откатывает предыдущий ruleset; `confirm` фиксирует, `cancel` откатывает сразу. При недоступном helper `apply` возвращает понятную ошибку и не оставляет pending. UI-управление firewall реализовано во вкладке «Защита» экрана «Сеть»; drift-детект и DockerGuard пока не входят в реализацию.
- Ограничения: passkeys, runtime-плагины, редактор файлов, drift-детект и DockerGuard не входят в текущую реализацию (удалённый доступ OpenTunnel, загрузка/скачивание файлов, журнал, пакеты и стеки реализованы). Docker, файлы (с step-up для удаления/overwrite), сеть, службы, firewall и ресурсы реализованы в `trihelm-module-ops`; управление пользовательскими службами идёт через `systemctl --user`, системными только через `trihelm-helper` после step-up TOTP и с аудитом, без shell. `trihelm-helper` работает от root с ограниченными capabilities (`CAP_NET_ADMIN`), `ProtectSystem=strict` (кроме `/etc/systemd/system` для enable/disable), `ProtectHome`, `NoNewPrivileges` и `SO_PEERCRED`; `docker.container.get` не отдаёт `Config.Env`, файловые операции не выходят из корней и не следуют симлинкам за пределы jail, корзина/метаданные пишутся атомарно и безопасны между файловыми системами, overwrite транзакционен. Профили SSH не хранят секреты, ключ проверяется по пути/владельцу/чтению, SSH-сессии запускаются без shell-интерполяции. Windows-клиент проверен на чистой Windows 11 без Visual C++ Redistributable (DPI 100%; 125/150% и трей остаются на проверку).
- Терминал осознанно сделан полноценным shell `admin` с `sudo` (обновление сервера, рестарт сервисов). Поэтому systemd-юнит агента не использует `NoNewPrivileges`, `ProtectSystem`, `RestrictSUIDSGID` и пустой `CapabilityBoundingSet`: иначе `sudo`/`apt`/`dpkg` не смогли бы работать. Сам агент работает от непривилегированного `admin`; повышение прав происходит только по паролю ОС в PTY. Проверка на реальном хосте после установки: `sudo -v`, `sudo apt update`, `systemctl --user status demo-web`.
- Ограничения systemd-юнита для дочерних процессов терминала: `PrivateTmp=yes` даёт им приватные `/tmp` и `/var/tmp` (файлы не видны на хосте и пропадают при рестарте службы), а `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK` блокирует `AF_PACKET`, поэтому `tcpdump` в терминале не откроет сокет даже через `sudo`. Для диагностики запускайте `tcpdump` по SSH на хосте или осознанно ослабьте unit.

### 8.1 Производительность и большие данные

- Телеметрия обновляется раз в секунду; между тиками оболочка простаивает (headless debug
  кадр ~0.2–0.8 мс), обновление состояния — один кадр перестройки. В release-сборке кадры
  рисует GPU/WebGPU (fallback CPU).
- Списки процессов ограничены `proc_limit = 200` (`[monitor]`), каталог и корзина в UI
  показывают первые 200 строк с подсказкой использовать поиск или подкаталог (сервер отдаёт до
  2000 записей), палитра индексирует до 50 контейнеров, 100 служб, 40 файлов и 100 портов.
- Вывод терминала ограничен кольцом 256 КиБ на сервере и 24 тыс. символов в текстовом
  представлении; длинные журналы (до 1000 строк) и каталоги 2000 файлов проверены
  headless-рендером без зависаний.
- Автопроверка доступности: тест `accessibility_audit_is_clean_on_all_scenes_and_widths`
  прогоняет все сцены на 1280×800 и 390×844 через структурный и контрастный аудит Rune;
  контраст токенов сайдбара дополнительно проверяется в `theme::tests`.
- Доверенный HTTPS для браузера (ACME/reverse proxy/self-signed) описан в
  [DEPLOYMENT.md](DEPLOYMENT.md); релизные артефакты, подписи и проверка — в
  [RELEASE.md](RELEASE.md).

## 9. Тестовый стенд в Docker

Постоянный стенд для проверки клиента и сценариев:

```bash
./.github/scripts/lab.sh up      # агент на 127.0.0.1:19443 по умолчанию, данные в томах trihelm-lab-*
./.github/scripts/lab.sh creds   # отпечаток, TOTP-секрет, QR, коды восстановления
./.github/scripts/lab.sh test    # E2E-клиент из отдельного контейнера в сети стенда (https://agent:9443)
./.github/scripts/lab.sh logs    # логи агента
./.github/scripts/lab.sh reset   # удалить контейнеры и тома (down -v) и сразу поднять стенд заново (up)
./.github/scripts/lab.sh down    # остановить стенд
```

Контейнер агента публикует порт только на loopback (`127.0.0.1:19443`), поэтому с хоста клиент подключается по `https://127.0.0.1:19443`. Доступ с LAN включается явно: `TRIHELM_LAB_BIND=0.0.0.0 ./.github/scripts/lab.sh up` (переменная читается compose при пересоздании контейнера), после чего Windows-клиент может подключиться по адресу `192.0.2.10:19443`. Клиентский тест запускается в отдельном контейнере в сети стенда и ходит на `https://agent:9443`, LAN для него не нужен. Внутри контейнера работают монитор, терминал (включая TTY-режим и SSH-профили без реального SSH-подключения), сеть (включая топологию/маршруты/инвентарь портов), файлы (операции/поиск/корзина/диски), firewall status/preview/валидация, ресурсы и обновления; Docker, systemd и `trihelm-helper` без демонов/бинарей показывают штатные ошибки «недоступно»/«trihelm-helper недоступен», а `firewall.apply` после step-up не применяет реальный nft и возвращает ошибку helper. `./.github/scripts/lab.sh test` запускает тот же расширенный E2E-клиент, что и `./.github/scripts/e2e.sh`. `./.github/scripts/lab.sh status` проверяет контейнер и TCP-доступность health-порта через `/dev/tcp`, `curl` внутри образа не требуется. Пароль тестового стенда — фиксированная тестовая строка `trihelm-e2e-passphrase`; это только локальная лаборатория. Entrypoint-ы лаборатории и e2e передают пароль в `trihelm-agent init` через stdin (`env -u TRIHELM_PASSWORD`), не через argv.

## 10. Стенд из двух VM (Debian 13 + Windows 11)

Две настоящие QEMU/KVM-машины в Docker: `trihelm-vm-linux` (Debian 13 genericcloud, агент в systemd) и `trihelm-vm-windows` (Windows 11 LTSC, Rune-клиент на живом рабочем столе). Нужны `/dev/kvm`, около 12 ГиБ RAM и 30 ГиБ диска; диски, ключи и секреты лежат в `/var/lib/trihelm-lab` (по умолчанию, переопределяется `TRIHELM_VM_DIR`), вне репозитория и вне `/home/admin`. Каталог стенда должен иметь владельца `admin` и режим `0700`; если его ещё нет, создайте заранее: `sudo install -d -m 0700 -o admin -g admin /var/lib/trihelm-lab`. Подробнее: `deploy/vms/README.md`.

```bash
# с нуля
./.github/scripts/vm-lab.sh up              # поднять обе VM (первая установка Windows занимает 15-20 минут)
./.github/scripts/vm-lab.sh install-agent   # установить trihelm-agent в Debian VM через deploy/scripts/install.sh, init, systemd
./.github/scripts/vm-lab.sh provision-linux # Docker в Debian VM, контейнеры trihelm-demo/trihelm-idle/trihelm-once, trihelm-test.service, файлы для probe
./.github/scripts/vm-lab.sh probe           # собрать trihelm-lab-probe при необходимости и проверить все модули по HTTPS с пиннингом
./.github/scripts/vm-lab.sh setup-win       # после первого входа Windows: скопировать trihelm.exe и GUI-помощник, включить задачу TrihelmGui

./.github/scripts/vm-lab.sh status
./.github/scripts/vm-lab.sh creds           # адрес, отпечаток TLS, пароль и TOTP-секрет
./.github/scripts/vm-lab.sh win ssh 'dir C:\TrihelmLab'
./.github/scripts/vm-win.sh shot out.png script.ps1   # выполнить PowerShell на рабочем столе и снять окно Trihelm
./.github/scripts/vm-lab.sh down            # poweroff в гостях, ожидание выхода контейнеров до 90 с, затем docker stop
```

Порты: агент на loopback `127.0.0.1:19444` (в VM `9443`), SSH Debian `127.0.0.1:22022`, SSH Windows `127.0.0.1:2233`, noVNC `127.0.0.1:8017`, RDP `127.0.0.1:13399`. Пароль стенда генерируется при первом `up` в `/var/lib/trihelm-lab/lab-password` (0600) и переопределяется `TRIHELM_LAB_PASSWORD`. Вывод `trihelm-agent init` вместе с TOTP-секретом и резервными кодами сохраняется в `/var/lib/trihelm-lab/linux/init.txt` (0600).

`install-agent` проверяет инициализацию через `trihelm-agent status` (JSON-поле `initialized`), а не по наличию `trihelm.db` (его создаёт служба), и при необходимости инициализирует аккаунт на первом запуске: пароль идёт через stdin (`env -u TRIHELM_PASSWORD trihelm-agent init`), не через argv. Если `$TRIHELM_VM_DIR/ssh/id_ed25519` отсутствует, а диски уже существуют (`linux/disk.qcow2` или файлы в `windows/`), `prepare` отказывается генерировать новый ключ, который не будет внедрён в cloud-init/Windows, и просит восстановить ключ или удалить диски; на чистом стенде ключ создаётся заново.

Секреты и проверки стенда: `oem/password.txt` (0600), `linux/user-data` (0600, пароль и SSH-ключ рендерятся Python с YAML-экранированием), `linux/init.txt` (0600), `ssh/id_ed25519` (0600), известные хосты в `ssh/known_hosts` (`StrictHostKeyChecking=accept-new`, `IdentitiesOnly=yes`); при свежем ключе или новом диске записи известных хостов очищаются. Пароль ОС в SSH-командах не передаётся: он идёт через stdin в `sudo -S` и `trihelm-agent init`. Debian cloud image закреплён как релиз `20261217-2695` с проверкой SHA512, `dockurr/windows` закреплён по digest `6.06`; `oem/setup.ps1` работает fail-closed, проверяет установку и запуск `sshd`, открывает RDP 3389 и удаляет `C:\OEM\password.txt` после настройки.

Ограничения лаборатории: Windows VM использует plaintext-автологин (`DefaultPassword` в реестре), eval-лицензию и сгенерированный пароль стенда; файлы unattended-установки/ISO и OEM-каталог в `$TRIHELM_VM_DIR/windows` также могут содержать лабораторные учётные данные. Это допустимо только в изолированной сети и не для продакшена. `provision-linux` идемпотентно ставит `docker.io`, добавляет `admin` в группу `docker` (при изменении группы перезапускает `trihelm-agent`), создаёт контейнеры `trihelm-demo`, `trihelm-idle`, `trihelm-once`, пользовательский unit `trihelm-test.service` через linger, файлы `/home/admin/trihelm-lab-note.txt` и `/home/admin/trihelm-lab-delete-me.txt`; `probe` сам собирает `target/release/trihelm-lab-probe`, если его нет.

`trihelm-lab-probe` проверяет реальные Docker-контейнеры (`docker.container.get` без `Env`, `stats`, `compose.list`/`action` с graceful-ошибками и проверкой формы/ошибок, а не всегда-истинными предикатами), пользовательскую службу `trihelm-test.service` через `systemctl --user` (`services.show`, журнал с `priority`/`since`, разбор ответа действия), шаг step-up и system-scope действие через `trihelm-helper` на заведомо несуществующем unit-е (без перезапуска реальных служб; ошибка helper/systemctl должна быть понятной), новые файловые операции (`fs.mkdir`/`rename`/`move`/`search`, `fs.copy`, корзина list/restore/delete) только с собственными уникальными каталогами/файлами и отслеживаемыми `trash_id`; общая корзина не очищается и её пустота не проверяется — проверяется отсутствие только своих записей, `fs.list` отдаёт `roots`, `/var/lib/trihelm` закрыт. Проверяются `storage.disks.list`, сеть (`net.topology.get`, `net.routes.list`, `net.ports.inventory`), SSH-профили (`terminal.profiles.list`/`create`/`delete` с валидацией и уникальным временным профилем, отказ `terminal.sessions.create` с неверным профилем, без требования пустого списка), firewall (`firewall.status`/`preview`, структурные инварианты, защищённые порты, валидация правил, step-up-гейт apply/confirm и отклонение невалидных правил до helper; реальный nft не применяется), ресурсы, монитор, устройства и аудит. Для его запуска в VM должны быть контейнеры `trihelm-demo`, `trihelm-idle`, `trihelm-once`, пользовательская служба `trihelm-test.service` и файл `/home/admin/trihelm-lab-note.txt` (их создаёт `provision-linux`); `trihelm-lab-delete-me.txt` не требуется, probe не удаляет фикстурные файлы и не очищает общую корзину. `install-agent` копирует и ставит через `install.sh` оба бинаря (`trihelm-agent` и `trihelm-helper`) с helper socket/service.

Windows-клиент собран со статической CRT и запускается на чистой Windows 11 без Visual C++ Redistributable. Скрипты GUI-автоматизации (`C:\TrihelmLab\gui-agent.ps1`) работают в интерактивном сеансе `admin` через задачу `TrihelmGui` с `RunLevel Limited` (без повышения прав); SSH-сеанс используется только для доставки скриптов и файлов. Помощник берёт job id только из имени `run-<job>.flag`, проверяет `^[A-Za-z0-9._-]+$`, игнорирует содержимое flag и запускает только `cmd-<job>.ps1` внутри `C:\TrihelmLab` (полный путь проверяется).
