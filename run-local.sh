#!/usr/bin/env bash
# Run the secaudit dashboard on this machine, audited by the local `claude`
# binary — your Claude subscription, no API key, nothing billed per audit.
#
#   ./run-local.sh            # then open http://127.0.0.1:8899
#   ./run-local.sh --install  # add a `secaudit-web` command to your shell
#
# Bound to loopback and running as a single owner, so there is no sign-in.
# Do not expose this port: it authenticates nobody. The hosted instance is the
# one with accounts.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
MARKER="# secaudit-web alias"

if [[ "${1:-}" == "--install" ]]; then
  case "${SHELL:-}" in *bash) RC="$HOME/.bashrc";; *) RC="$HOME/.zshrc";; esac
  if [[ -f "$RC" ]] && grep -qF "$MARKER" "$RC"; then
    echo "[=] Already installed in $RC — nothing changed."
  else
    printf '\n%s\nalias secaudit-web="%s/run-local.sh"\n' "$MARKER" "$HERE" >> "$RC"
    echo "[+] Added to $RC:"
    echo "    alias secaudit-web=\"$HERE/run-local.sh\""
  fi
  echo
  echo "    Open a new terminal (or: source $RC), then run: secaudit-web"
  exit 0
fi

PORT="${SECAUDIT_LOCAL_PORT:-8899}"
STATE="${SECAUDIT_LOCAL_STATE:-$HOME/.secaudit}"
mkdir -p "$STATE"

export DATABASE_URL="${DATABASE_URL:-sqlite:///$STATE/web.db}"
export SECAUDIT_BACKEND="${SECAUDIT_BACKEND:-claude-code}"
export SECAUDIT_SINGLE_USER="${SECAUDIT_SINGLE_USER:-$(whoami)}"
# The guest list is checked on every request, the runner's included. An empty
# list admits nobody, so name the one owner of this personal instance.
export SECAUDIT_ALLOWED_GITHUB_LOGINS="${SECAUDIT_ALLOWED_GITHUB_LOGINS:-$SECAUDIT_SINGLE_USER}"

# Only used if you store an API key from the panel; generated once and kept
# out of the repo. claude-code needs no key at all.
if [[ ! -f "$STATE/master.key" ]]; then
  (umask 077; openssl rand -hex 32 > "$STATE/master.key")
fi
export SECAUDIT_SECRET_KEY="$(cat "$STATE/master.key")"

cd "$(dirname "$0")"
python3 -m alembic upgrade head >/dev/null

if ! command -v claude >/dev/null && [[ -z "${CLAUDE_BIN:-}" ]]; then
  echo "warning: the 'claude' binary is not on PATH, so audits will fail." >&2
  echo "         Install Claude Code, or pick another backend in the panel." >&2
fi

echo "secaudit → http://127.0.0.1:$PORT   (backend: $SECAUDIT_BACKEND)"
python3 -m uvicorn web.main:app --host 127.0.0.1 --port "$PORT" &
SERVER=$!
RUNNER=""
cleanup() {
  [[ -n "$RUNNER" ]] && kill "$RUNNER" 2>/dev/null
  kill "$SERVER" 2>/dev/null
  wait 2>/dev/null
}
trap cleanup EXIT INT TERM

# The server never runs claude-code itself: it leaves those audits queued for a
# runner (see DEPLOY.md). Locally that runner is this same machine, so start
# one with a fresh token. The token only lives in this process's environment;
# each start replaces the previous one. SECAUDIT_LOCAL_NO_RUNNER=1 skips it.
if [[ "$SECAUDIT_BACKEND" == "claude-code" && -z "${SECAUDIT_LOCAL_NO_RUNNER:-}" ]]; then
  for _ in $(seq 1 60); do
    curl -fs "http://127.0.0.1:$PORT/api/health" >/dev/null 2>&1 && break
    sleep 0.5
  done
  TOKEN="$(curl -fs -X POST "http://127.0.0.1:$PORT/api/runner/token" \
             -H "Origin: http://127.0.0.1:$PORT" \
           | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])' 2>/dev/null || true)"
  if [[ -n "$TOKEN" ]]; then
    SECAUDIT_RUNNER_TOKEN="$TOKEN" python3 -u "$HERE/secaudit-runner.py" "http://127.0.0.1:$PORT" &
    RUNNER=$!
    unset TOKEN
  else
    echo "warning: could not start the local runner; claude-code audits will stay queued." >&2
  fi
fi

wait "$SERVER"
