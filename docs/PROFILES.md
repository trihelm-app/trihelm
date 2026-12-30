# Desktop server profiles

The native Trihelm desktop client keeps multiple saved server profiles on one device, so
an operator can switch between standalone agents without a hub and without re-entering
addresses or fingerprints. Fleet access through a hub remains available in parallel; the
two mechanisms are independent.

Web clients are served from one agent's origin and never expose the profile switcher.

## UI

**Настройки → Профили серверов** (native desktop client):

- the list shows every saved profile with its name, address and the `текущий` marker on
  the active one;
- **Переключиться** detaches the current session locally and restores the target
  profile; if that profile has no saved session (or the server returned `401`), the
  onboarding **Подключение** screen opens with its address and fingerprint prefilled so
  the operator can sign in again;
- **Добавить сервер** validates the address (`https://` only, plain HTTP allowed for
  loopback), requires a 64-hex SHA-256 certificate fingerprint, derives a default name
  from `host:port` when the name is empty and rejects a duplicate address+fingerprint
  pair;
- **Удалить** (with confirmation) removes a non-active profile, its config entry and its
  saved local token. The active profile cannot be deleted; switch away first. The server
  and its trusted devices are not changed;
- **Сервер и сессия** shows the active profile name next to the server address.

## Storage and migration

`config.json` stores `profiles: [{id, name, base_url, pin}]` and `active_profile`; the
existing `base_url`/`pin` fields stay as the current connection values for backward
compatibility. A legacy single-server config is migrated into profile `id: "default"` on
startup, so a token saved before profiles existed keeps working.

Refresh tokens are stored per profile `id` (`profile` field in `StoredTokens`):

- Windows: Credential Manager entries keyed by profile id (`Trihelm` / `<profile>`);
- Linux: `tokens.json` (mode `0600`, atomic temp-file rename) now holds
  `{version: 1, profiles: {id: StoredTokens}}`. The previous single-`StoredTokens` file is
  read transparently and rewritten in v2 when another profile is saved or one is cleared.
  A corrupt file or an unknown `version` is rejected instead of being overwritten or
  deleted.

## Switching semantics

Switching is deliberately local-only:

1. the current RPC/terminal connections are closed and pending login state is dropped;
2. the device is **not** revoked on the server and its refresh token is **not** cleared;
3. the target profile's token is restored through the normal `Session::restore` path
   (refresh-token rotation, pin check, 401 clears only that profile's stale token);
4. a successful login persists the normalized `base_url` and fingerprint into the active
   profile.

Therefore switching back to a previously used server reuses its saved session, while
`Выйти` (logout) continues to revoke the device and clear the local token as before.

## Tests

- `crates/client-core/src/store.rs`: multi-profile FileStore isolation/clear,
  legacy single-profile migration, 0600 permissions, corrupt/unknown version refusal.
- `client/src/app.rs`: legacy config migration, add validation/duplicates, switch command
  and field/config persistence, delete confirmation and token-clear command, active
  profile delete refusal, settings scene render check.
- Snapshot: `docs/screenshots/settings.png` and `docs/screenshots/mobile/settings.png`
  include the profiles panel.
