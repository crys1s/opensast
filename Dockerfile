# pysast scanner image.
#   docker build -t pysast .
#   docker run --rm -v "$PWD:/src:ro" pysast scan /src -f sarif -o /dev/stdout > pysast.sarif
#   docker run --rm -v "$PWD:/src:ro" pysast secrets /src --git
# Behind a TLS-intercepting proxy, pass its CA: --secret id=ca,src=/path/ca.crt (optional).
# --build-arg BASE=mirror.gcr.io/library/python:3.12-slim avoids Docker Hub rate limits.
# Stage 1 builds a wheel, stage 2 installs only the wheel, so tests/samples never ship.
ARG BASE=python:3.12-slim
FROM ${BASE} AS build
WORKDIR /w
COPY pyproject.toml README.md ./
COPY sast ./sast
RUN pip wheel --no-deps --wheel-dir /dist .

FROM ${BASE} AS base
# git is needed for `pysast secrets --git`; --build-arg WITH_GIT=0 leaves it out.
ARG WITH_GIT=1
RUN --mount=type=secret,id=ca,required=false \
    if [ -f /run/secrets/ca ]; then cp /run/secrets/ca /usr/local/share/ca-certificates/build-ca.crt && update-ca-certificates; fi; \
    if [ "$WITH_GIT" = 1 ]; then \
      apt-get update && apt-get install -y --no-install-recommends git && rm -rf /var/lib/apt/lists/* \
      && git config --system --add safe.directory '*'; \
    fi; \
    useradd --create-home --uid 10001 pysast
COPY --from=build /dist/*.whl /tmp/
RUN pip install --no-cache-dir /tmp/*.whl && rm /tmp/*.whl

# Benchmark image: the runtime plus the harness, Semgrep and the test suite.
#   docker build --target bench -t pysast-bench .
#   docker run --rm -v pysast-bench-cache:/cache pysast-bench --gate
FROM base AS bench
RUN --mount=type=secret,id=ca,required=false \
    if [ -f /run/secrets/ca ]; then export PIP_CERT=/run/secrets/ca; fi; \
    pip install --no-cache-dir semgrep==1.185.0 jsonschema
COPY --chown=pysast . /opt/pysast
WORKDIR /opt/pysast
ENV PYSAST_BENCH_CACHE=/cache
RUN mkdir /cache && chown pysast /cache
USER pysast
ENTRYPOINT ["python", "-m", "bench.run"]

# Default target (last stage): the scanner only.
FROM base AS runtime
USER pysast
WORKDIR /src
ENTRYPOINT ["pysast"]
CMD ["--help"]
