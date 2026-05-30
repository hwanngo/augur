# FutureScope API/dashboard image — uv-managed, Python 3.14.
FROM python:3.14-slim AS runtime

# uv binary (pinned via the official distroless image)
COPY --from=ghcr.io/astral-sh/uv:latest /uv /uvx /bin/

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    PYTHONUNBUFFERED=1 \
    FUTURESCOPE_LOGS=sample_data/demo.jsonl

WORKDIR /app

# 1) Dependency layer (cached unless pyproject.toml / uv.lock change).
#    Install the Neo4j extra so the image can use either backend.
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-install-project --extra neo4j

# 2) Project sources + the data the engine reads at runtime.
COPY src ./src
COPY scenarios ./scenarios
COPY sample_data ./sample_data
RUN uv sync --frozen --extra neo4j

EXPOSE 8000

# Serve the FastAPI app (bind 0.0.0.0 so it is reachable outside the container).
CMD ["uv", "run", "--frozen", "--extra", "neo4j", \
     "uvicorn", "futurescope.api.app:create_app", "--factory", \
     "--host", "0.0.0.0", "--port", "8000"]
