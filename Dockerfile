FROM python:3.14-slim AS build
COPY --from=ghcr.io/astral-sh/uv:0.13 /uv /bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
WORKDIR /app
COPY pyproject.toml uv.lock ./
RUN uv sync --locked --no-dev --no-install-project
COPY --chmod=a+rX vulnprio ./vulnprio
RUN uv sync --locked --no-dev --no-editable

FROM python:3.14-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz-subset0 fonts-liberation \
    && rm -rf /var/lib/apt/lists/* \
    && pip uninstall -y pip \
    && useradd --uid 10001 --create-home app \
    && install -d -o app -g app /data
WORKDIR /app
COPY --from=build /app/.venv ./.venv
COPY --chmod=a+rX config ./config
COPY --chmod=a+rX templates ./templates
ENV PATH=/app/.venv/bin:$PATH PYTHONUNBUFFERED=1 VULNPRIO_HOME=/app DATA_DIR=/data HOST=0.0.0.0 PORT=8080
USER app
VOLUME /data
EXPOSE 8080
CMD ["vulnprio", "serve"]
