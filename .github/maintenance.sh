#!/usr/bin/env bash
# Periodic repository cleanup: merged/deleted bot branches, stale artifacts and caches.
# Runs from .github/workflows/maintenance.yml; locally use DRY=1.
set -euo pipefail

repo=${REPO:?REPO is required}
: "${GH_TOKEN:?GH_TOKEN is required}"
dry=${DRY:-0}
artifact_days=${ARTIFACT_DAYS:-14}
cache_days=${CACHE_DAYS:-14}

run() {
  if [ "$dry" = 1 ]; then
    printf 'dry-run:'
    printf ' %s' "$@"
    printf '\n'
  else
    "$@" >/dev/null
  fi
}

branches=$(gh api --paginate "repos/$repo/branches?per_page=100" --jq '.[] | [.name, .protected] | @tsv')
while IFS=$'\t' read -r branch protected; do
  [ -n "$branch" ] || continue
  [ "$branch" = main ] && continue
  [ "$protected" = false ] || continue
  case $branch in
    bot/* | dependabot/*) ;;
    *) continue ;;
  esac
  open=$(gh pr list --repo "$repo" --head "$branch" --state open --json number --jq 'length')
  if [ "$open" = 0 ]; then
    echo "Deleting merged branch without open PR: $branch"
    run gh api -X DELETE "repos/$repo/git/refs/heads/$branch"
  fi
done <<<"$branches"

cutoff=$(date -u -d "@$(( $(date -u +%s) - artifact_days * 86400 ))" +%Y-%m-%dT%H:%M:%SZ)
artifacts=$(gh api --paginate "repos/$repo/actions/artifacts?per_page=100" \
  --jq ".artifacts[] | select(.created_at < \"$cutoff\") | .id")
while IFS= read -r id; do
  [ -n "$id" ] || continue
  echo "Deleting old artifact: $id"
  run gh api -X DELETE "repos/$repo/actions/artifacts/$id"
done <<<"$artifacts"

cutoff=$(date -u -d "@$(( $(date -u +%s) - cache_days * 86400 ))" +%Y-%m-%dT%H:%M:%SZ)
caches=$(gh api --paginate "repos/$repo/actions/caches?per_page=100" \
  --jq ".actions_caches[] | select(.last_accessed_at < \"$cutoff\") | .id")
while IFS= read -r id; do
  [ -n "$id" ] || continue
  echo "Deleting old cache: $id"
  run gh api -X DELETE "repos/$repo/actions/caches/$id"
done <<<"$caches"
