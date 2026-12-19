FROM node:24-bookworm-slim AS frontend
WORKDIR /build/ARIA-Frontend
COPY ARIA-Frontend/package*.json ./
RUN --mount=type=cache,target=/root/.npm npm ci --prefer-offline --no-audit --no-fund --maxsockets=5 --fetch-retries=5
COPY LICENSE /build/
COPY licenses /build/licenses
COPY ARIA-Frontend ./
RUN npm run build

FROM python:3.14-slim AS base
LABEL org.opencontainers.image.source="https://github.com/KushalGupta05/ARIA" \
      org.opencontainers.image.licenses="MIT"
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 ARIA_STATE_DIR=/state
RUN useradd --uid 10001 --create-home aria && install -d -o aria -g aria /state
WORKDIR /app
COPY LICENSE THIRD_PARTY_NOTICES.md ./
COPY licenses ./licenses
COPY ML_Model/frontend_db_setup.py ML_Model/triage_policy.py ./ML_Model/

FROM base AS classifier
COPY ML_Model/requirements-ml.txt ./
RUN --mount=type=cache,target=/root/.cache/pip pip install -r requirements-ml.txt
COPY ML_Model/queue_store.py ML_Model/telemetry_schema.py ML_Model/aria_classifier_feed.py ML_Model/train_windows_model.py ./ML_Model/
USER aria
CMD ["python", "ML_Model/aria_classifier_feed.py"]

FROM base AS worker
WORKDIR /app/ML_Model/RAG_Pipeline
COPY ML_Model/RAG_Pipeline/requirements-onnx.txt ./
RUN --mount=type=cache,target=/root/.cache/pip pip install -r requirements-onnx.txt
ENV ARIA_BGE_BACKEND=onnx HF_HUB_CACHE=/models HF_HUB_DISABLE_TELEMETRY=1
RUN install -d -o aria -g aria /models data/chroma_db logs
COPY ML_Model/queue_store.py ../
COPY ML_Model/RAG_Pipeline/src ./src
COPY ML_Model/RAG_Pipeline/*.py ./
COPY examples/techniques.json ./data/raw/parsed_mitre_data.json
USER aria
CMD ["python", "aria_rag_consumer.py"]

FROM base AS console
COPY requirements.txt ./
RUN --mount=type=cache,target=/root/.cache/pip pip install -r requirements.txt
COPY ML_Model/frontend_api.py ML_Model/demo.py ./ML_Model/
COPY examples ./examples
COPY --from=frontend /build/ARIA-Frontend/dist ./ARIA-Frontend/dist
ENV ARIA_MITRE_JSON=/app/examples/techniques.json
USER aria
EXPOSE 8000
HEALTHCHECK --interval=10s --start-period=10s --timeout=5s \
  CMD ["python", "-c", "from urllib.request import urlopen; urlopen('http://127.0.0.1:8000/api/health', timeout=3).close()"]
CMD ["python", "ML_Model/demo.py", "--host", "0.0.0.0", "--state-dir", "/state"]
