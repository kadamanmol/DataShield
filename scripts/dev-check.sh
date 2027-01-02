#!/bin/sh
# Checks the local stack's Compose files without starting anything (no Docker daemon needed).
# Run by CI and by hand: sh scripts/dev-check.sh
#   1. `docker compose config -q` with .env.example, with and without the ~/.aws override,
#      and the ~/.aws override again with DATASHIELD_AWS_USER set (the Linux uid:gid variant);
#   2. every published port binds to 127.0.0.1 only;
#   3. no AWS key variable is set on any service (keys come only from the mounted ~/.aws);
#   4. the stack's shell scripts parse (sh -n).
set -eu

cd "$(dirname "$0")/.."

# Use the example settings in place of a developer's .env.
export DATASHIELD_ENV_FILE=.env.example
compose() {
  docker compose --env-file .env.example --profile tools "$@"
}

echo "compose config (docker-compose.yml)"
compose -f docker-compose.yml config -q

# The override needs ~/.aws to exist; use an empty, throwaway home so this never reads real
# AWS files.
fake_home=$(mktemp -d)
trap 'rm -rf "$fake_home"' EXIT
mkdir "$fake_home/.aws"
echo "compose config (docker-compose.yml + docker-compose.aws.yml)"
HOME="$fake_home" compose -f docker-compose.yml -f docker-compose.aws.yml config -q

# The Linux variant: the Makefile sets DATASHIELD_AWS_USER to id -u:id -g there, so the worker
# and API run as the host uid:gid to read mode-600 ~/.aws files. Check that config too.
echo "compose config (docker-compose.yml + docker-compose.aws.yml, Linux DATASHIELD_AWS_USER)"
HOME="$fake_home" DATASHIELD_AWS_USER="$(id -u):$(id -g)" \
  compose -f docker-compose.yml -f docker-compose.aws.yml config -q

echo "published ports and AWS variables"
HOME="$fake_home" compose -f docker-compose.yml -f docker-compose.aws.yml config --format json \
  | python3 -c '
import json, sys

config = json.load(sys.stdin)
problems = []
for name, service in config.get("services", {}).items():
    for port in service.get("ports", []):
        host_ip = port.get("host_ip") if isinstance(port, dict) else None
        if host_ip != "127.0.0.1":
            problems.append(f"{name}: port {port} is not bound to 127.0.0.1")
    for key in (service.get("environment") or {}):
        if key in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
            problems.append(f"{name}: sets {key}; AWS credentials come only from ~/.aws")
    for volume in service.get("volumes", []):
        if volume.get("target", "").endswith("/.aws") and not volume.get("read_only"):
            problems.append(f"{name}: ~/.aws is mounted writable")
for problem in problems:
    print("  " + problem)
sys.exit(1 if problems else 0)
'

echo "shell scripts parse"
for script in scripts/dev-check.sh scripts/doctor.sh scripts/wait-for-stack.sh; do
  sh -n "$script"
done

echo "dev-check: ok"
