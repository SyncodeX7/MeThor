FROM python:3.12-slim

WORKDIR /app

COPY pyproject.toml README.md ./
RUN pip install --no-cache-dir -e .

COPY methor ./methor
COPY tests ./tests
COPY examples ./examples

ENTRYPOINT ["methor"]
CMD ["--help"]
