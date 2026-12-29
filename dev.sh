#!/usr/bin/env bash
# ./dev.sh commit <name> "message"   commit and push ONE service to its dev branch, then record it here
# ./dev.sh release <name|root>       open a pull request from dev to main
# ./dev.sh sync                      get the latest dev of everything
# ./dev.sh up [name...]              start containers (all, or only the named ones)
set -euo pipefail
cd "$(dirname "$0")"

path_of() {
  for p in "services/$1" "services/$1-service" "mocks/$1" "$1"; do
    [ -e "$p/.git" ] && { echo "$p"; return; }
  done
  echo "Unknown service: $1" >&2; exit 1
}
branch_of() { git config -f .gitmodules "submodule.$1.branch"; }
on_branch() { git -C "$1" switch -q "$2" 2>/dev/null || git -C "$1" switch -q -c "$2" --track "origin/$2"; }

case "${1:-}" in
  commit)
    [ $# -eq 3 ] || { echo 'Usage: ./dev.sh commit <name> "message"'; exit 1; }
    p="$(path_of "$2")"
    b="$(branch_of "$p")"
    [ "$(git branch --show-current)" = dev ] || { echo "Run: git switch dev"; exit 1; }
    on_branch "$p" "$b"
    git -C "$p" add -A
    git -C "$p" diff --cached --quiet || git -C "$p" commit -qm "$3"
    git -C "$p" pull -q --rebase origin "$b"
    git -C "$p" push -q origin "$b"
    git add "$p"
    git diff --cached --quiet -- "$p" || git commit -qm "chore: update $p" -- "$p"
    git pull -q --rebase --autostash --no-recurse-submodules origin dev
    git push -q origin dev
    echo "Pushed $p to $b" ;;
  release)
    if [ "${2:-}" = root ]; then base=main; head=dev
    else
      p="$(path_of "${2:?name}")"
      head="$(branch_of "$p")"; base="${head%/dev}/main"
    fi
    gh pr create --base "$base" --head "$head" --title "Release $head $(date +%F)" --body "Release $head to production." ;;
  sync)
    on_branch . dev
    git pull -q --rebase --autostash --no-recurse-submodules origin dev
    git submodule sync --quiet
    git submodule update --init --quiet
    git submodule --quiet foreach '
      b=$(git config -f "$toplevel/.gitmodules" "submodule.$name.branch")
      git fetch -q origin
      git switch -q "$b" 2>/dev/null || git switch -q -c "$b" --track "origin/$b"
      git pull -q --ff-only'
    echo "Up to date" ;;
  up)
    shift
    [ -f .env ] || echo "DB_PASSWORD=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')" > .env
    docker compose --env-file .env -f deploy/compose.yaml up --build -d "$@" ;;
  *) sed -n '2,5p' "$0" ;;
esac
