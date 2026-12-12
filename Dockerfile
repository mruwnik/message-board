FROM python:3.12-slim

COPY --from=ghcr.io/astral-sh/uv:0.7.2 /uv /usr/local/bin/uv

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    PATH=/app/.venv/bin:$PATH \
    PYTHONUNBUFFERED=1 \
    BOARD_HOST=0.0.0.0 \
    BOARD_PORT=8000 \
    BOARD_DB=/data/board.db \
    BOARD_STATE=/data/admin-client.json

WORKDIR /app
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project
COPY src ./src
RUN uv sync --frozen --no-dev --no-editable

# Podman copies the image's /data ownership into a fresh named volume.
RUN groupadd --gid 1001 board && useradd --uid 1001 --gid 1001 --no-create-home --shell /usr/sbin/nologin board \
    && mkdir /data && chown 1001:1001 /data
USER 1001:1001
VOLUME /data
EXPOSE 8000

CMD ["python", "-m", "board"]
