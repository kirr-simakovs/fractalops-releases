# SPDX-License-Identifier: Apache-2.0
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 FOPS_OFFLINE_ONLY=1
WORKDIR /app
COPY scripts/ ./scripts/
USER nobody
ENTRYPOINT ["python3", "-B", "scripts/monosnap_visual_qa_mcp.py"]
