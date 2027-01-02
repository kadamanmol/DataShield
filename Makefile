# DataShield developer commands. `make help` lists them; `make up` runs the whole local stack.
.PHONY: help up down logs reset doctor env-check migrate seed test lint fmt backend-dev cloud-worker

# Compose files: the base stack, plus ~/.aws read-only for the cloud worker when this computer
# has that folder (Compose cannot mount a folder only if it exists), plus your own
# docker-compose.override.yml when present (naming files with -f turns off its auto-loading).
COMPOSE_FILES := -f docker-compose.yml
ifneq ($(wildcard $(HOME)/.aws),)
COMPOSE_FILES += -f docker-compose.aws.yml
endif
ifneq ($(wildcard docker-compose.override.yml),)
COMPOSE_FILES += -f docker-compose.override.yml
endif
COMPOSE := docker compose $(COMPOSE_FILES)

# On Linux, mounted AWS files keep your user id and mode 600: the worker runs as you to read them.
ifeq ($(shell uname -s),Linux)
export DATASHIELD_AWS_USER := $(shell id -u):$(shell id -g)
endif

# `up` renews anonymous volumes so the dashboard's node_modules follow package-lock.json after
# a rebuild (the database is a named volume and is kept).
DASHBOARD_URL := http://localhost:3000
API_URL := http://localhost:8000

help:           ## List targets
	@grep -E '^[a-z-]+:.*##' $(MAKEFILE_LIST) | sed 's/:.*##/\t/'
env-check:
	@if [ ! -f .env ]; then \
	  echo "No .env file found, so this command was not run (Compose needs it). Create it from the example, then try again:"; \
	  echo; echo "    cp .env.example .env"; echo; exit 1; \
	fi
up: env-check   ## Start everything (database, API, cloud worker, dashboard), wait, load the demo login
	@command -v docker >/dev/null 2>&1 || { echo "Docker is not installed. Run make doctor."; exit 1; }
	$(COMPOSE) up -d --build --renew-anon-volumes --remove-orphans --wait --wait-timeout 600 \
	  || { echo; echo "The stack did not become healthy. See: make logs   (or: make doctor)"; $(COMPOSE) ps; exit 1; }
	@sh scripts/wait-for-stack.sh 300
	$(COMPOSE) run --rm --no-deps seed
	@echo
	@echo "DataShield is running."
	@echo "  Dashboard:  $(DASHBOARD_URL)"
	@echo "  API:        $(API_URL)/v1/docs"
	@echo "  Demo login: owner@synthetic.example / synthetic-demo-password (synthetic, dev only)"
	@echo "  Stop it with make down; follow logs with make logs."
down: env-check ## Stop the stack (keeps the database; `make reset` wipes it)
	$(COMPOSE) down --remove-orphans
logs: env-check ## Follow the logs of every service (one service: make logs s=backend)
	$(COMPOSE) logs -f --tail=200 $(s)
reset: env-check ## Stop the stack and DELETE the local database (asks first)
	@printf 'This stops the stack and deletes the local database volume (all local DataShield data). Continue? [y/N] '; \
	read answer; \
	case "$$answer" in \
	  [yY]|[yY][eE][sS]) $(COMPOSE) --profile tools down -v --remove-orphans && echo "Deleted. Start fresh with make up." ;; \
	  *) echo "Nothing deleted." ;; \
	esac
doctor:         ## Check Docker, .env and ports 3000/8000/5432/6379; prints what is missing
	@COMPOSE="$(COMPOSE)" sh scripts/doctor.sh
migrate:        ## Apply database migrations (as the owner role)
	$(COMPOSE) exec backend alembic upgrade head
seed:           ## Load the labeled SYNTHETIC demo organization and users (idempotent)
	$(COMPOSE) run --rm seed
test:           ## Backend tests (needs Postgres on localhost:5432; `docker compose up -d postgres`)
	cd backend && python -m pytest
lint:           ## Ruff lint + format check + Bandit
	cd backend && ruff check . && ruff format --check . && bandit -q -r app -c pyproject.toml
fmt:            ## Auto-format
	cd backend && ruff format . && ruff check . --fix
backend-dev:    ## Run the API on the host with autoreload (uses .env)
	cd backend && alembic upgrade head && uvicorn app.main:app --reload
cloud-worker:   ## Run the AWS scan worker on the host (uses .env and the AWS credential chain)
	cd backend && python -m app.cloud.worker
