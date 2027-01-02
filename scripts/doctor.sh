#!/bin/sh
# `make doctor`: checks what the local stack needs and prints exactly what is missing.
# Changes nothing. Exit status 0 when `make up` can run, 1 otherwise.
set -u

cd "$(dirname "$0")/.."

problems=0
ok() { printf '  [ok]   %s\n' "$1"; }
fix() { printf '  [fix]  %s\n' "$1"; problems=$((problems + 1)); }
note() { printf '  [info] %s\n' "$1"; }
# Stands out, but does not stop `make up`: for things that only break a later, optional step.
warn() { printf '  [warn] %s\n' "$1"; }

echo "DataShield local stack: doctor"

# Docker, its daemon and Compose v2.
docker_running=no
if ! command -v docker >/dev/null 2>&1; then
  fix "Docker is not installed. Install Docker Desktop (macOS, Windows) or Docker Engine with the Compose plugin (Linux): https://docs.docker.com/get-docker/"
else
  ok "Docker is installed ($(command -v docker))"
  if docker info >/dev/null 2>&1; then
    docker_running=yes
    ok "Docker is running"
  else
    fix "Docker is installed but not running. Start Docker Desktop (or: sudo systemctl start docker), then run make doctor again."
  fi
  if version=$(docker compose version --short 2>/dev/null); then
    ok "Docker Compose $version"
  else
    fix "Docker Compose v2 is missing (\`docker compose\`). Update Docker Desktop, or install the docker-compose-plugin package."
  fi
fi

# True when a value is empty once surrounding whitespace, CR and quotes are removed:
# e.g. `KEY=`, `KEY=   `, `KEY=""` all count as "no value".
value_is_blank() {
  [ -z "$(printf '%s' "$1" | tr -d " \\t\\r\"'")" ]
}

# The raw value (everything after the first `=`) of KEY in a file, last line if repeated.
# $1 = KEY (only [A-Z0-9_], so it is a safe literal in the sed address), $2 = file.
env_value() {
  sed -n "s/^$1=//p" "$2" | tail -n 1
}

# .env, and any setting in .env.example that .env lacks or leaves without a value.
if [ ! -f .env ]; then
  fix ".env is missing. Create it with:  cp .env.example .env"
else
  missing=""
  blank=""
  for key in $(sed -n 's/^\([A-Z_][A-Z0-9_]*\)=.*/\1/p' .env.example); do
    if ! grep -q "^$key=" .env; then
      missing="$missing $key"
    elif value_is_blank "$(env_value "$key" .env)" \
         && ! value_is_blank "$(env_value "$key" .env.example)"; then
      # Present but empty, while .env.example ships a value for it: make up would fail later
      # (e.g. POSTGRES_PASSWORD's :? guard, or a blank JWT_SECRET) with a less obvious error.
      blank="$blank $key"
    fi
  done
  if [ -n "$missing" ]; then
    fix ".env lacks settings that .env.example has:$missing (copy those lines from .env.example)"
  fi
  if [ -n "$blank" ]; then
    fix ".env has settings with no value:$blank (fill each in; .env.example shows an example value)"
  fi
  if [ -z "$missing" ] && [ -z "$blank" ]; then
    ok ".env exists and every setting in .env.example has a value"
  fi
fi

# Ports. A port that this stack itself already uses is fine.
running=""
if [ "$docker_running" = yes ]; then
  running=$(${COMPOSE:-docker compose} ps --status running --services 2>/dev/null || true)
fi

# Some netcat builds (notably busybox) have no -z; calling `nc -z` there exits non-zero and
# would look like "port free", so only trust nc when its own help lists -z.
nc_has_z() {
  command -v nc >/dev/null 2>&1 && nc -h 2>&1 | grep -q -- '-z'
}

# Returns 0 when something on this computer listens on the port, 1 when free, 2 when unknown.
# Prefer tools that check for a LISTEN socket directly (lsof on macOS/Linux, ss on Linux);
# fall back to `nc -z` only when that nc actually supports it.
port_in_use() {
  if command -v lsof >/dev/null 2>&1; then
    lsof -nP -iTCP:"$1" -sTCP:LISTEN >/dev/null 2>&1 && return 0 || return 1
  elif command -v ss >/dev/null 2>&1; then
    ss -ltn "sport = :$1" 2>/dev/null | tail -n +2 | grep -q . && return 0 || return 1
  elif nc_has_z; then
    nc -z -w 1 127.0.0.1 "$1" >/dev/null 2>&1 && return 0 || return 1
  fi
  return 2
}

for pair in 3000:frontend:dashboard 8000:backend:API 5432:postgres:PostgreSQL 6379:redis:Redis; do
  port=${pair%%:*}
  rest=${pair#*:}
  service=${rest%%:*}
  label=${rest#*:}
  if printf '%s\n' "$running" | grep -qx "$service"; then
    ok "port $port ($label) is used by this stack, which is already running"
    continue
  fi
  port_in_use "$port"
  case $? in
    0) fix "port $port ($label) is taken by another program. Stop it (see: lsof -nP -iTCP:$port -sTCP:LISTEN), or stop a local $label." ;;
    1) ok "port $port ($label) is free" ;;
    *) note "port $port ($label): could not check (no lsof, ss, or nc with -z)" ;;
  esac
done

# AWS files for the cloud worker (optional).
if [ -d "$HOME/.aws" ]; then
  note "~/.aws found: the cloud worker gets it read-only (docker-compose.aws.yml)"
  # ~/.aws present means a cloud scan is likely; warn if the scanner principal is still the
  # placeholder. Non-fatal: device-only use never assumes a role, so this must not block make up.
  if [ -f .env ] && env_value AWS_SCANNER_PRINCIPAL_ARN .env | grep -q '000000000000'; then
    warn "AWS_SCANNER_PRINCIPAL_ARN in .env is still the 000000000000 placeholder. Set it to DataShield's real scanner role/user ARN before connecting an AWS account, or the first cloud scan fails with an AssumeRole 'access denied'. (Device-only use: leave it and ignore this.)"
  fi
else
  note "~/.aws not found: the stack runs; AWS scans need a profile (aws configure or aws sso login)"
fi

echo
if [ "$problems" -eq 0 ]; then
  echo "Ready. Start everything with:  make up"
  exit 0
fi
echo "$problems thing(s) to fix above, marked [fix]. Then run make doctor again."
exit 1
