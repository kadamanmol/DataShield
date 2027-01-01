.PHONY: help up down logs migrate seed test lint fmt backend-dev cloud-worker
help:           ## List targets
	@grep -E '^[a-z-]+:.*##' $(MAKEFILE_LIST) | sed 's/:.*##/\t/'
up:             ## Start the full local stack (postgres, redis, backend)
	docker compose up -d --build
down:           ## Stop the stack (keeps data); `docker compose down -v` also wipes it
	docker compose down
logs:           ## Tail backend logs
	docker compose logs -f backend
migrate:        ## Apply database migrations (as the owner role)
	docker compose exec backend alembic upgrade head
seed:           ## Load the labeled SYNTHETIC demo organization and users
	docker compose exec backend python /synthetic-environment/scripts/seed.py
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
