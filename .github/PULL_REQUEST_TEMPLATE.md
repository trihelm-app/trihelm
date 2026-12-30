<!--
Заголовок PR становится сообщением коммита: «тип: описание», например
«feat: адаптивная оболочка веб-клиента» или «fix: resize PTY в терминале».
-->

## Что и зачем

<!-- Что меняется и какую задачу это решает. Ссылка на issue: «Closes #123». -->

## Как проверено

<!-- Команды, тесты, Docker smoke/E2E, скриншоты до/после для изменений интерфейса. -->

## Чек-лист

- [ ] Корневой workspace: `cargo +1.100.1 fmt --all --check`, `clippy --workspace --all-targets --locked -- -D warnings`, `test --workspace --locked`
- [ ] Клиент: `cargo +1.99.1 fmt --check`, `clippy --all-targets --locked -- -D warnings`, `test --locked` (и wasm clippy для веба)
- [ ] Для изменений интерфейса обновлены снимки в `docs/screenshots/` (1280×800 и при необходимости 390×844)
- [ ] Для изменений Docker/агента: `./.github/scripts/docker-smoke.sh` (и `./.github/scripts/e2e.sh` при необходимости)
- [ ] `.github/CHANGELOG.md` обновлён под `Unreleased` для пользовательских изменений
- [ ] Документация обновлена (или не нужна)
- [ ] В коде, логах и тестах нет секретов, токенов и персональных данных
