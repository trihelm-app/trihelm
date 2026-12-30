# Trihelm design system (incumbent)

Source: `client/src/theme.rs`, `client/src/ui.rs`, `client/src/screens/*`, `client/src/view.rs`.
Mode: **Operate** — a dense server instrument used daily; restraint and consistency beat
novelty. All new screens extend this system instead of introducing a competing look.

## Direction contract

- **Idea:** a monochrome instrument deck — graphite navigation rail, cool neutral canvas,
  white panels with hairline borders, ink-black primary actions; color appears only for
  semantic state (online/ok green, warning amber, destructive red).
- **Palette:** `Palette` in `theme.rs` (light: `#F3F3F5` canvas, `#FFFFFF` surface,
  `#111113` text/primary, `#62626B` muted, `#E1E1E6` border, `#15803D` ok, `#B45309` warn,
  `#B91C1C` danger; dark equivalents in `base_dark()`). Never hardcode colors in screens;
  never use purple/blue gradients, glows or decorative accents.
- **Typography:** Golos Text for UI, JetBrains Mono for data/identifiers/tokens/numbers.
  Helpers: `h1` 28/600, `h2` 15/600, body `muted` 13/400, `small` 11.5/400, mono 11–12.5.
  Sentence case for Russian labels; table column headers are the only uppercase micro-labels.
- **Layout rhythm:** screens use `px/py = screen_pad(cx)` and stack blocks with 16px gap;
  content blocks live in `panel(p)` (18px padding, 18px radius, 1px border). Tables are
  rows separated by 1px bottom borders, not nested cards. Detail panels use `kv` rows with
  `row_divider`. Compact (<760px) shows one column and moves actions under the row.
- **Signature detail:** the graphite sidebar with active white pill, live palette
  (`Ctrl+K`), and dense mono data lines. Every screen exposes loading, empty, error and
  disabled/busy states.
- **Do not:** add eyebrow/kicker labels, decorative badges/chips/pills for non-status info,
  nested cards, icon-tile grids, hero metric templates, gradient text, emoji, or new
  fonts. Status uses a small semantic dot/word, not a capsule.

## Screen inventory

Onboarding, Overview, Servers (fleet hub/nodes), Monitor, Terminal, Security, Docker,
Network, Files, Services, Resources, Settings. Navigation groups: top (`Обзор`, `Серверы`),
`Система`, `Инфраструктура`, `Доступ`; Settings is pinned at the bottom.

## Verification

Headless Rune scenes (`trihelm --scene <name> --snap <png> --size 1280x800|390x844`)
backed by deterministic fixtures in `client/src/mock.rs` (`DEMO_NOW_MS`).
