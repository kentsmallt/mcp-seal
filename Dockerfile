FROM python:3.12-slim

WORKDIR /app
COPY pyproject.toml LICENSE README.md ./
COPY mcp_seal ./mcp_seal
COPY benchmarks ./benchmarks
COPY nosana ./nosana

RUN pip install --no-cache-dir .

ENTRYPOINT ["mcp-seal"]
CMD ["--help"]
