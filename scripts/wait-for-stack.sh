#!/bin/sh
# Waits until the backend's health check and the dashboard answer on this computer.
# Used by `make up` after `docker compose up --wait`, to check the published ports too.
# Usage: sh scripts/wait-for-stack.sh [timeout-seconds]   (default 300)
set -eu

timeout=${1:-300}
backend_url=http://127.0.0.1:8000/health
dashboard_url=http://127.0.0.1:3000/login

if ! command -v curl >/dev/null 2>&1; then
  echo "curl not found: relying on the containers' own health checks."
  exit 0
fi

# The HTTP status of a URL, or 000 when nothing answers.
status() {
  curl -s -o /dev/null -w '%{http_code}' --max-time 60 "$1" 2>/dev/null || true
}

started=$(date +%s)
backend_ok=no
dashboard_ok=no
while :; do
  if [ "$backend_ok" = no ] && [ "$(status "$backend_url")" = 200 ]; then
    backend_ok=yes
    echo "backend: healthy ($backend_url)"
  fi
  if [ "$dashboard_ok" = no ]; then
    code=$(status "$dashboard_url")
    # Any answer below 500 means the dev server is up and compiled the page.
    case "$code" in
      [1-4]??) dashboard_ok=yes; echo "dashboard: answering ($dashboard_url)" ;;
    esac
  fi
  if [ "$backend_ok" = yes ] && [ "$dashboard_ok" = yes ]; then
    exit 0
  fi
  if [ $(($(date +%s) - started)) -ge "$timeout" ]; then
    [ "$backend_ok" = yes ] || echo "backend did not answer $backend_url within ${timeout}s"
    [ "$dashboard_ok" = yes ] || echo "dashboard did not answer $dashboard_url within ${timeout}s"
    echo "See what happened: make logs"
    exit 1
  fi
  sleep 2
done
