ARG PYTHON_IMAGE=python:3.11-slim@sha256:07d4824036af339fa1b6ef769cc99d9c10a141769538b52b3b597c84f7a7b535
FROM ${PYTHON_IMAGE} AS runtime
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
ENV PYTHONUNBUFFERED=1 HOST=0.0.0.0

FROM runtime AS analyzer
COPY logwatch ./logwatch
COPY models ./models
CMD ["python", "-m", "logwatch.server"]

FROM runtime AS demo
COPY demo ./demo
CMD ["python", "-m", "demo.app"]
