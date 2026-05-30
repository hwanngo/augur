.PHONY: install test engine demo demo-min up down logs neo4j-local grpc-demo clean hunt ui-dev ui-build

# Environment & dependencies are managed with uv (https://docs.astral.sh/uv/).
# `uv sync` creates the venv and installs the project + the default dev group.
install:
	uv sync

test:
	uv run pytest -q

# Headless: clean proof on the small 2-attack sample (great for CI / a quick look).
engine:
	uv run python -m futurescope.demo --no-serve

# Dashboard: serve the realistic ~2k-event "enterprise day" corpus (~20+ detections,
# 11 at 100%) so the console looks like a real SOC feed. Open http://127.0.0.1:8000
demo:
	uv run python -m futurescope.demo --logs sample_data/corpus/enterprise_day.jsonl

# Dashboard on the minimal 2-attack sample instead (crisp, easy to read).
demo-min:
	uv run python -m futurescope.demo

# ── Frontend ─────────────────────────────────────────────────────────────────
# Start the Vite dev server (proxies /api to localhost:8000).
ui-dev:
	cd frontend && pnpm dev

# Install deps and build the React SPA into frontend/dist.
ui-build:
	cd frontend && pnpm i && pnpm build

# ── Docker: full containerized stack (FastAPI app + Neo4j) ───────────────
# App: http://localhost:8000   Neo4j browser: http://localhost:7474
up: ui-build
	docker compose up -d --build

down:
	docker compose down

logs:
	docker compose logs -f app

# Polyglot slice: Go collector -> gRPC -> Python engine (see services/, docs/adr/0003).
grpc-demo:
	bash services/run-grpc-demo.sh

# Run ONLY Neo4j in Docker, with the engine/demo running locally against it.
neo4j-local:
	docker compose up -d neo4j
	FUTURESCOPE_BACKEND=neo4j NEO4J_URI=bolt://localhost:7687 uv run --extra neo4j python -m futurescope.demo

clean:
	rm -rf .pytest_cache **/__pycache__ src/*.egg-info

# Run a hunt: corpus -> engine -> stdout + out/detections.jsonl (see src/futurescope/connectors)
hunt:
	mkdir -p out
	uv run python -m futurescope.hunt \
	  --source jsonl --source-arg path=sample_data/corpus/enterprise_day.jsonl \
	  --sink stdout --sink jsonl --sink-arg jsonl:path=out/detections.jsonl \
	  --min-proximity 0.9
