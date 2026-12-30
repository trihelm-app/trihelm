# Compose stacks and app catalog

Trihelm manages user stacks under `<data_dir>/stacks/<project>/` (`compose.yaml` plus a
`.trihelm-stack.json` metadata file). Existing Compose projects created outside Trihelm
remain listed and controllable via `docker.compose.list` / `docker.compose.action`.

## RPC methods

- `docker.templates.list` (`docker.read`) — built-in catalog: Nginx, Uptime Kuma,
  Vaultwarden, Redis with suggested project names and compose YAML.
- `docker.stacks.list` (`docker.read`) — managed stacks with source (`template`,
  `compose`, `git`), directory and compose file path.
- `docker.stack.deploy` (`docker.control`, TOTP step-up, audited):

```json
{
  "project": "my-app",
  "source": "template",          // template | compose | git
  "template_id": "nginx",        // for source=template
  "compose_yaml": "services:\n  ...", // for source=compose (<=64 KiB, needs services:)
  "git_url": "https://github.com/org/repo.git", // https/ssh/git@/loopback http/absolute path
  "git_ref": "main",             // optional branch/tag
  "compose_path": "deploy/compose.yaml", // optional path inside repo
  "env": {"APP_KEY": "secret", "TZ": "UTC"} // optional .env variables (max 100)
}
```

Environment variables are validated (`KEY` — `[A-Za-z_][A-Za-z0-9_]*`, value ≤4 KiB without
newlines/NUL), written to `<stack>/.env` with mode 0600, and exposed in
`docker.stacks.list` only as key names (`env_keys`); values are never returned by the
API. Git redeploys without `env` preserve the previous `.env` file.

Deploy writes/clones into the managed stack directory, then runs
`docker compose -p <project> -f <compose.yaml> up -d --remove-orphans` with the stack
directory as working directory. The response contains `ok`, `message`, `output`,
`project`, `source` and `compose_file`. Git clones use `--depth 1`; symlinks in the
repository are rejected; `.git` is not copied into the managed directory. Invalid
project names, paths with `..`, non-loopback plain HTTP Git URLs and branches starting
with `-` are rejected.

Example (owner/admin/operator with step-up elevation):

```sh
trihelmctl --json rpc docker.stack.deploy --params \
  '{"project":"demo","source":"git","git_url":"https://github.com/org/repo.git","git_ref":"main"}'
```

## UI

The Docker screen shows **Каталог стеков** with one-click template deploys (TOTP step-up
dialog on first action), a **Git-стек** form (project, Git URL, branch/tag, optional
compose path) for cloning/deploying or redeploying a repository, and the list of managed
stacks with an **Обновить** action for template/Git stacks (re-runs clone/template deploy
with the stored metadata). Deployment output appears in the existing compose output
panel. Inline compose deployments use the same RPC (CLI `trihelmctl rpc`, HTTP
`/api/v1/rpc`, MCP `trihelm_docker__stack__deploy`).

Requires Docker with the `docker compose` plugin; errors (daemon unavailable, port
conflict, compose parse failure) return `ok: false` with the command output.
